// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc runner`: ephemeral GitHub Actions runners billed by the minute from
//! ERPC Credit.
//!
//! Every argument is checked, and any command that needs a person's yes and
//! has no terminal is refused, before the stored session is touched. Reads and
//! mutations go through [`erpc_api::runner`]; every text value returned by the
//! server passes through [`crate::storage::clean`] before reaching a terminal,
//! every verification or installation URL is checked against
//! [`erpc_core::endpoints::ensure_service_url`], and `--json` projects only
//! documented public fields.

use core::time::Duration;
use std::collections::BTreeSet;

use clap::{Args, Subcommand, ValueEnum};
use erpc_api::ApiError;
use erpc_api::hourly::Reply;
use erpc_api::runner::{
    self as api, DEFAULT_GITHUB_APP_INSTALL_URL, MAX_INSTALLATION_ID, MAX_RUN_ID, MAX_RUNS_LIMIT,
};
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::{Map, Value, json};

use crate::account::commands::Outcome;
use crate::cli::browser;
use crate::cli::error::{CliError, Code};
use crate::storage::clean;

/// Public fields of a runner execution passed on in `--json` output.
const PUBLIC_RUN_FIELDS: &[&str] = &[
    "id",
    "installationId",
    "repositoryId",
    "repositoryFullName",
    "size",
    "priceId",
    "status",
    "waitReason",
    "failureReason",
    "attempt",
    "triggerJobId",
    "executedJobId",
    "inProgressReceivedAt",
    "completedReceivedAt",
    "jobMinutes",
    "estimatedChargeCents",
    "billedCents",
    "createdAt",
    "updatedAt",
];

/// Default number of runs shown by `erpc runner runs`.
const DEFAULT_RUNS_LIMIT: u32 = 20;
/// Default maximum wait time in seconds for `erpc runner wait`.
const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 900;
/// Poll interval during the initial fast window of `erpc runner wait`.
const FAST_POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Duration of the fast polling window before slowing down.
const FAST_POLL_WINDOW: Duration = Duration::from_secs(180);
/// Poll interval after the fast window.
const SETTLED_POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Consecutive transient failures tolerated while polling.
const MAX_TRANSIENT_POLL_FAILURES: u32 = 3;

/// What `erpc runner` does.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Show account ERPC Credit headroom, 24-hour runner usage, limits and linked installations.
    #[command(visible_alias = "status")]
    Overview,
    /// Show available runner machine sizes, specs, per-minute EUR rates and workflow labels.
    #[command(visible_alias = "plans", visible_alias = "sizes")]
    Catalog,
    /// List GitHub App installations linked to your ERPC account.
    #[command(visible_alias = "ls")]
    Installations,
    /// Verify GitHub App ownership via secretless Device Flow and link an installation.
    Link(LinkArgs),
    /// Unlink a GitHub App installation from your ERPC account.
    Unlink {
        /// The GitHub App installation ID, as `erpc runner installations` shows it.
        #[arg(allow_hyphen_values = true)]
        installation_id: i64,
        /// Unlink without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// List recent ERPC Runner executions and per-minute ERPC Credit charges.
    #[command(visible_alias = "history")]
    Runs(RunsArgs),
    /// Show every detail of one ERPC Runner execution.
    Show {
        /// The run ID, as `erpc runner runs` shows it.
        #[arg(allow_hyphen_values = true)]
        id: i64,
    },
    /// Wait until an ERPC Runner execution reaches a terminal state.
    Wait {
        /// The run ID, as `erpc runner runs` shows it.
        #[arg(allow_hyphen_values = true)]
        id: i64,
        /// Maximum seconds to wait before stopping the wait (30 to 3600).
        #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_WAIT_TIMEOUT_SECS,
              value_parser = clap::value_parser!(u64).range(30..=3600))]
        timeout: u64,
    },
}

/// Arguments to `erpc runner link`.
#[derive(Args)]
pub(crate) struct LinkArgs {
    /// GitHub App installation ID to link once authorized.
    #[arg(long, value_name = "ID", allow_hyphen_values = true)]
    installation: Option<i64>,
    /// Print the GitHub verification URL and one-time code without opening a browser.
    #[arg(long)]
    no_browser: bool,
    /// Link without asking once GitHub Device Flow authorization succeeds.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// Arguments to `erpc runner runs`.
#[derive(Args)]
pub(crate) struct RunsArgs {
    /// Number of runs to fetch (1 to 100).
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_RUNS_LIMIT,
          value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_RUNS_LIMIT)))]
    limit: u32,
    /// Fetch runs older than this run ID (from a previous page's nextCursor).
    #[arg(long, value_name = "ID", allow_hyphen_values = true)]
    cursor: Option<i64>,
    /// Filter shown runs by status.
    #[arg(long, value_enum, value_name = "STATUS")]
    status: Option<RunStatusArg>,
}

/// Execution status filter on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum RunStatusArg {
    #[value(name = "queued")]
    Queued,
    #[value(name = "provisioning")]
    Provisioning,
    #[value(name = "registering")]
    Registering,
    #[value(name = "running")]
    Running,
    #[value(name = "cleaning")]
    Cleaning,
    #[value(name = "done")]
    Done,
    #[value(name = "failed")]
    Failed,
    #[value(name = "reaped")]
    Reaped,
}

impl RunStatusArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Provisioning => "provisioning",
            Self::Registering => "registering",
            Self::Running => "running",
            Self::Cleaning => "cleaning",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Reaped => "reaped",
        }
    }
}

/// Validated command plan settled before touching credentials or the network.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Overview,
    Catalog,
    Installations,
    Link(LinkPlan),
    Unlink { installation_id: u64, yes: bool },
    Runs(RunsPlan),
    Show { id: u32 },
    Wait { id: u32, timeout_secs: u64 },
}

#[derive(Debug, PartialEq, Eq)]
struct LinkPlan {
    installation_id: Option<u64>,
    no_browser: bool,
    yes: bool,
    has_terminal: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct RunsPlan {
    limit: u32,
    cursor: Option<u32>,
    status: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedInstallation {
    installation_id: u64,
    account_login: String,
    account_type: String,
    repository_selection: String,
    suspended: bool,
}

/// Transport boundary for ERPC Runner commands so unit tests exercise every
/// route, Device Flow transition, refusal and poll timeout without network
/// access.
trait RunnerBackend {
    async fn overview(&self) -> Result<Value, ApiError>;
    async fn runs(&self, limit: Option<u32>, cursor: Option<u32>) -> Result<Value, ApiError>;
    async fn run_by_id(&self, id: u32) -> Result<Option<Value>, ApiError>;
    async fn start_device(&self) -> Result<Reply, ApiError>;
    async fn poll_device(&self, device_session_token: &str) -> Result<Reply, ApiError>;
    async fn link(
        &self,
        installation_id: u64,
        verification_ticket: &str,
    ) -> Result<Reply, ApiError>;
    async fn unlink(&self, installation_id: u64) -> Result<Reply, ApiError>;
    fn present_device(&self, json: bool, no_browser: bool, verification_uri: &str, user_code: &str);
    async fn sleep(&self, duration: Duration);
}

struct SignedBackend<'a> {
    client: &'a AuthClient,
    token: &'a SecretString,
}

impl RunnerBackend for SignedBackend<'_> {
    async fn overview(&self) -> Result<Value, ApiError> {
        api::overview(self.client, self.token).await
    }

    async fn runs(&self, limit: Option<u32>, cursor: Option<u32>) -> Result<Value, ApiError> {
        api::runs(self.client, self.token, limit, cursor).await
    }

    async fn run_by_id(&self, id: u32) -> Result<Option<Value>, ApiError> {
        api::run_by_id(self.client, self.token, id).await
    }

    async fn start_device(&self) -> Result<Reply, ApiError> {
        api::start_github_device(self.client, self.token).await
    }

    async fn poll_device(&self, device_session_token: &str) -> Result<Reply, ApiError> {
        api::poll_github_device(self.client, self.token, device_session_token).await
    }

    async fn link(
        &self,
        installation_id: u64,
        verification_ticket: &str,
    ) -> Result<Reply, ApiError> {
        api::link_installation(
            self.client,
            self.token,
            installation_id,
            verification_ticket,
        )
        .await
    }

    async fn unlink(&self, installation_id: u64) -> Result<Reply, ApiError> {
        api::unlink_installation(self.client, self.token, installation_id).await
    }

    fn present_device(
        &self,
        json: bool,
        no_browser: bool,
        verification_uri: &str,
        user_code: &str,
    ) {
        let opened = match browser::decide(no_browser, |n| std::env::var_os(n)) {
            Ok(()) => match browser::open(verification_uri) {
                Ok(()) => true,
                Err(e) => {
                    if !json {
                        eprintln!("{}", t!("runner.link.browser_failed", reason = clean(&e)));
                    }
                    false
                }
            },
            Err(_) => false,
        };
        if json {
            crate::print_json(&json!({
                "status": "awaiting_approval",
                "verificationUri": verification_uri,
                "userCode": user_code,
                "browserOpened": opened,
            }));
        } else {
            if opened {
                eprintln!("{}", t!("runner.link.browser_opening"));
            }
            eprintln!("  {}  {}", t!("runner.label.open"), clean(verification_uri));
            eprintln!("  {}  {}", t!("runner.label.code"), clean(user_code));
            eprintln!("{}", t!("runner.link.waiting"));
        }
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

/// Runs `erpc runner`.
pub(crate) async fn run(json: bool, action: Action) -> Outcome {
    let interactive_terminal = crate::account::session::has_terminal() && !json;
    let plan = match prepare(action, interactive_terminal) {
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
    execute(
        &backend,
        json,
        plan,
        crate::node::common::go_ahead,
        |question, options, default| {
            crate::cli::prompt::pick(question, options, Some(default))
                .map_err(|reason| CliError::new(Code::Failed, clean(&reason)))
        },
    )
    .await
    .unwrap_or_else(Outcome::from)
}

async fn execute<B, ConfirmFn, PickFn>(
    backend: &B,
    json: bool,
    plan: Plan,
    mut confirm: ConfirmFn,
    mut pick: PickFn,
) -> Result<Outcome, CliError>
where
    B: RunnerBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
    PickFn: FnMut(&str, &[String], usize) -> Result<usize, CliError>,
{
    match plan {
        Plan::Overview => run_overview(backend, json).await,
        Plan::Catalog => run_catalog(backend, json).await,
        Plan::Installations => run_installations(backend, json).await,
        Plan::Link(link) => run_link(backend, json, link, &mut confirm, &mut pick).await,
        Plan::Unlink {
            installation_id,
            yes,
        } => run_unlink(backend, json, installation_id, yes, &mut confirm).await,
        Plan::Runs(runs) => run_runs(backend, json, &runs).await,
        Plan::Show { id } => run_show(backend, json, id).await,
        Plan::Wait { id, timeout_secs } => run_wait(backend, json, id, timeout_secs).await,
    }
}

mod device;
mod link;
mod runs;
mod validate;
mod views;

use device::{choose_installation, poll_until_authorized};
use link::{run_link, run_unlink};
use runs::{run_runs, run_show, run_wait};
use validate::{
    checked_public_url, euros, euros_signed, fields, format_ram_mib, format_run_charge,
    is_terminal_run_status, is_valid_github_url, is_valid_user_code, prepare, status_display,
    table, text, trust_tier_display, usage,
};
use views::{
    classify_read_error, is_deliberate_api_error, refusal_from_reply, run_catalog,
    run_installations, run_overview, sanitize_overview_json, sanitize_run_json,
};

#[cfg(test)]
mod tests;
