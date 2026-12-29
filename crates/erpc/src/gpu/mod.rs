// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc gpu`: NVIDIA GPU instances rented by the hour from ERPC Credit.
//!
//! Every argument is checked, and any command that needs a person's yes and
//! has no terminal is refused, before the stored session is touched. Reads and
//! mutations go through [`erpc_api::gpu`] and [`erpc_api::account`]; every
//! text value returned by the server passes through [`crate::storage::clean`]
//! before reaching a terminal, and JSON responses project only documented
//! public fields.

use core::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use erpc_api::gpu::{self as api, MAX_MINUTES, MIN_MINUTES};
use erpc_api::hourly::Reply;
use erpc_api::{ApiError, account};
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::{Map, Value, json};

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::storage::clean;

/// Public fields of a GPU instance passed on in `--json` output.
const PUBLIC_INSTANCE_FIELDS: &[&str] = &[
    "userGpuInstanceId",
    "status",
    "tier",
    "region",
    "provisioningModel",
    "hourlyCents",
    "spentEurCents",
    "maxBudgetEurCents",
    "maxRunDurationMinutes",
    "expiresAt",
    "hardCeilingAt",
    "remainingSeconds",
    "publicIp",
    "sshUser",
    "sshHost",
    "endHourlyEligible",
    "endHourlyBlockedReason",
    "terminalReason",
    "capacityWaitUntil",
    "createdAt",
    "activatedAt",
    "terminatedAt",
    "updatedAt",
];

/// Default maximum wait time in seconds for `erpc gpu wait` and `--wait`.
const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 600;
/// Poll interval during the initial fast-start window.
const FAST_POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Duration of the fast-start polling window before slowing down.
const FAST_POLL_WINDOW: Duration = Duration::from_secs(180);
/// Poll interval after the fast window or while waiting for capacity.
const SETTLED_POLL_INTERVAL: Duration = Duration::from_secs(15);
/// Consecutive transient read failures tolerated while polling.
const MAX_TRANSIENT_POLL_FAILURES: u32 = 3;

/// What `erpc gpu` does.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Show available GPU configurations, regions, hourly EUR prices and TTL bounds.
    #[command(visible_alias = "plans")]
    Catalog,
    /// List your GPU instances (live instances by default, or every instance with --all).
    #[command(visible_alias = "ls", visible_alias = "status")]
    List {
        /// Include ended, reclaimed and failed instances.
        #[arg(long)]
        all: bool,
    },
    /// Show every detail of one GPU instance, including its SSH login command.
    Show {
        /// The instance id, as `erpc gpu list` shows it.
        #[arg(allow_hyphen_values = true)]
        id: i64,
    },
    /// Start an hourly GPU instance from ERPC Credit, after showing its cost and asking.
    Start(Box<StartArgs>),
    /// Wait until a provisioning GPU instance becomes active and ready for SSH.
    Wait {
        /// The instance id, as `erpc gpu list` shows it.
        #[arg(allow_hyphen_values = true)]
        id: i64,
        /// Maximum seconds to wait before stopping the wait (30 to 1800).
        #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_WAIT_TIMEOUT_SECS,
              value_parser = clap::value_parser!(u64).range(30..=1800))]
        timeout: u64,
    },
    /// Add runtime to a provisioning or active GPU instance, after showing the new cap and asking.
    Extend(ExtendArgs),
    /// End a provisioning or active GPU instance and delete its boot disk.
    #[command(visible_alias = "stop")]
    End {
        /// The instance id, as `erpc gpu list` shows it.
        #[arg(allow_hyphen_values = true)]
        id: i64,
        /// End without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// Provisioning model on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ModelArg {
    /// Lower hourly price; can be reclaimed early without resume.
    #[value(name = "spot")]
    Spot,
    /// Not reclaimed before auto-end.
    #[value(name = "on_demand", alias = "on-demand")]
    OnDemand,
}

impl ModelArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Spot => "spot",
            Self::OnDemand => "on_demand",
        }
    }
}

/// Arguments to `erpc gpu start`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Args)]
pub(crate) struct StartArgs {
    /// GPU tier: `l4_24gb` (or `l4`), `a100_40gb` (or `a100`), `h100_80gb` (or `h100`).
    #[arg(long, value_name = "TIER")]
    tier: String,
    /// Region: europe, us or tokyo.
    #[arg(long, value_name = "REGION")]
    region: String,
    /// Use Spot capacity (default): lower price, can be reclaimed early.
    #[arg(long, conflicts_with_all = ["on_demand", "model"])]
    spot: bool,
    /// Use On-Demand capacity: not reclaimed before auto-end.
    #[arg(long, conflicts_with_all = ["spot", "model"])]
    on_demand: bool,
    /// Provisioning model: `spot` or `on_demand` (default: `spot`).
    #[arg(long, value_enum, value_name = "MODEL")]
    model: Option<ModelArg>,
    /// Auto-end timer from 30m to 24h (examples: 30m, 2h, 1h30m, 120).
    #[arg(long, value_name = "DURATION")]
    duration: String,
    /// Maximum budget cap in EUR (example: 5.00; default: hours rounded up times hourly rate).
    #[arg(long, value_name = "EUR")]
    budget: Option<String>,
    /// Idempotency key for safe retries after an interrupted request.
    #[arg(long, value_name = "KEY")]
    idempotency_key: Option<String>,
    /// Wait until SSH is ready and print the SSH login command.
    #[arg(long)]
    wait: bool,
    /// Maximum seconds to wait when --wait is set (30 to 1800).
    #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_WAIT_TIMEOUT_SECS,
          value_parser = clap::value_parser!(u64).range(30..=1800))]
    wait_timeout: u64,
    /// Start without asking.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// Arguments to `erpc gpu extend`.
#[derive(Args)]
pub(crate) struct ExtendArgs {
    /// The instance id, as `erpc gpu list` shows it.
    #[arg(allow_hyphen_values = true)]
    id: i64,
    /// Additional time to add, from 1m to 24h (examples: 30m, 1h, 2h).
    #[arg(long, value_name = "DURATION")]
    duration: String,
    /// New maximum budget cap in EUR (optional; cannot be lower than the current cap).
    #[arg(long, value_name = "EUR")]
    budget: Option<String>,
    /// Extend without asking.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// Validated command plan settled before touching credentials or the network.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Catalog,
    List { all: bool },
    Show { id: i64 },
    Start(StartPlan),
    Wait { id: i64, timeout_secs: u64 },
    Extend(ExtendPlan),
    End { id: i64, yes: bool },
}

#[derive(Debug, PartialEq, Eq)]
struct StartPlan {
    tier: String,
    region: String,
    provisioning_model: &'static str,
    minutes: u32,
    budget_cents: Option<u64>,
    idempotency_key: Option<String>,
    wait: bool,
    wait_timeout_secs: u64,
    yes: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct ExtendPlan {
    id: i64,
    additional_minutes: u32,
    budget_cents: Option<u64>,
    yes: bool,
}

/// Transport boundary for GPU commands so unit tests exercise every route,
/// refusal, retry and poll transition without network access.
trait GpuBackend {
    async fn catalog(&self) -> Result<Value, ApiError>;
    async fn status(&self) -> Result<Value, ApiError>;
    async fn ssh_keys(&self) -> Result<Reply, ApiError>;
    async fn credit_snapshot(&self) -> Result<Value, ApiError>;
    async fn start(&self, body: &Value, idempotency_key: &str) -> Result<Reply, ApiError>;
    async fn extend(
        &self,
        id: i64,
        additional_minutes: u32,
        max_budget_eur_cents: Option<u64>,
    ) -> Result<Reply, ApiError>;
    async fn end(&self, id: i64) -> Result<Reply, ApiError>;
    async fn sleep(&self, duration: Duration);
}

struct SignedBackend<'a> {
    client: &'a AuthClient,
    token: &'a SecretString,
}

impl GpuBackend for SignedBackend<'_> {
    async fn catalog(&self) -> Result<Value, ApiError> {
        api::catalog(self.client, self.token).await
    }

    async fn status(&self) -> Result<Value, ApiError> {
        api::status(self.client, self.token).await
    }

    async fn ssh_keys(&self) -> Result<Reply, ApiError> {
        api::ssh_keys(self.client, self.token).await
    }

    async fn credit_snapshot(&self) -> Result<Value, ApiError> {
        account::read(self.client, self.token, account::CREDIT_SNAPSHOT_URL).await
    }

    async fn start(&self, body: &Value, idempotency_key: &str) -> Result<Reply, ApiError> {
        api::start(self.client, self.token, body, idempotency_key).await
    }

    async fn extend(
        &self,
        id: i64,
        additional_minutes: u32,
        max_budget_eur_cents: Option<u64>,
    ) -> Result<Reply, ApiError> {
        api::extend(
            self.client,
            self.token,
            id,
            additional_minutes,
            max_budget_eur_cents,
        )
        .await
    }

    async fn end(&self, id: i64) -> Result<Reply, ApiError> {
        api::end(self.client, self.token, id).await
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

/// Runs `erpc gpu`.
pub(crate) async fn run(json: bool, action: Action) -> Outcome {
    let plan = match prepare(action, crate::account::session::has_terminal()) {
        Ok(plan) => plan,
        Err(e) => return e.into(),
    };
    let client = match AuthClient::new() {
        Ok(client) => client,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let token = match crate::storage::access_token(&client).await {
        Ok(token) => token,
        Err(outcome) => return outcome,
    };
    let backend = SignedBackend {
        client: &client,
        token: &token,
    };
    execute(&backend, json, plan, |yes, refused| {
        crate::node::common::go_ahead(yes, refused)
    })
    .await
    .unwrap_or_else(Outcome::from)
}

async fn execute<B, ConfirmFn>(
    backend: &B,
    json: bool,
    plan: Plan,
    mut confirm: ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: GpuBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    match plan {
        Plan::Catalog => run_catalog(backend, json).await,
        Plan::List { all } => run_list(backend, json, all).await,
        Plan::Show { id } => run_show(backend, json, id).await,
        Plan::Start(start) => run_start(backend, json, start, &mut confirm).await,
        Plan::Wait { id, timeout_secs } => run_wait(backend, json, id, timeout_secs).await,
        Plan::Extend(ext) => run_extend(backend, json, ext, &mut confirm).await,
        Plan::End { id, yes } => run_end(backend, json, id, yes, &mut confirm).await,
    }
}

mod format;
mod lifecycle;
mod parse;
mod start;
mod time_math;
mod views;
mod wait;

use format::{
    classify_read_error, dashboard_url, euros, euros_plain, fields, format_minutes,
    format_remaining_seconds, is_deliberate_api_error, is_live_status, model_display_name,
    refusal_from_reply, region_display_name, sanitize_catalog_json, sanitize_instance_json,
    status_display_name, table, text, tier_display_name, was_charged,
};
#[cfg(test)]
use lifecycle::format_end_summary;
use lifecycle::{run_end, run_extend};
#[cfg(test)]
use parse::{normalize_tier, parse_duration_minutes, parse_eur_cents};
use parse::{prepare, usage};
use start::run_start;
use time_math::compute_extension;
#[cfg(test)]
use views::show_text;
use views::{run_catalog, run_list, run_show};
use wait::{poll_until_ready, run_wait};

#[cfg(test)]
mod tests;
