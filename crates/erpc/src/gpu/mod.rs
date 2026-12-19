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
use erpc_api::gpu::{self as api, MAX_BUDGET_EUR_CENTS, MAX_MINUTES, MIN_MINUTES};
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

fn usage(message: impl Into<String>) -> CliError {
    CliError::new(Code::Usage, message)
}

fn checked_id(id: i64) -> Result<i64, CliError> {
    if id > 0 {
        Ok(id)
    } else {
        Err(usage(t!("gpu.error.bad_id", id)).hint(t!("gpu.show.hint_list")))
    }
}

fn can_ask(yes: bool, has_terminal: bool, refused: &str) -> Result<(), CliError> {
    if yes || has_terminal {
        return Ok(());
    }
    Err(
        CliError::new(Code::NeedsTerminal, t!("tui.picker.no_terminal", refused))
            .hint(t!("tui.picker.pass_yes")),
    )
}

fn normalize_tier(raw: &str) -> Result<String, CliError> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    let mapped = match normalized.as_str() {
        "l4" | "l4_24gb" => "l4_24gb",
        "a100" | "a100_40gb" => "a100_40gb",
        "h100" | "h100_80gb" => "h100_80gb",
        "h200" | "h200_141gb" => "h200_141gb",
        other
            if !other.is_empty()
                && other.len() <= 40
                && other
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
        {
            other
        }
        _ => return Err(usage(t!("gpu.error.bad_tier", tier = clean(raw)))),
    };
    Ok(mapped.to_owned())
}

fn normalize_region(raw: &str) -> Result<String, CliError> {
    let normalized = raw.trim().to_ascii_lowercase();
    let mapped = match normalized.as_str() {
        "europe" | "eu" | "nl" | "netherlands" => "europe",
        "us" | "usa" | "iowa" => "us",
        "tokyo" | "jp" | "japan" | "asia-tokyo" | "asia_tokyo" => "tokyo",
        other
            if !other.is_empty()
                && other.len() <= 32
                && other
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            other
        }
        _ => return Err(usage(t!("gpu.error.bad_region", region = clean(raw)))),
    };
    Ok(mapped.to_owned())
}

/// Parses a duration such as `60`, `30m`, `+30m`, `2h`, or `1h30m` into whole
/// minutes.
fn parse_duration_minutes(raw: &str) -> Result<u32, CliError> {
    let bad = || usage(t!("gpu.error.bad_duration", input = clean(raw)));
    let trimmed = raw.trim().strip_prefix('+').unwrap_or_else(|| raw.trim());
    if trimmed.is_empty() {
        return Err(bad());
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u32>().map_err(|_| bad());
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut total_minutes: u32 = 0;
    let mut current_digits = String::new();
    let mut saw_hours = false;
    let mut saw_minutes = false;
    let mut chars = lower.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_digit() {
            current_digits.push(ch);
            continue;
        }
        if ch.is_ascii_whitespace() {
            continue;
        }
        if current_digits.is_empty() {
            return Err(bad());
        }
        let amount = current_digits.parse::<u32>().map_err(|_| bad())?;
        current_digits.clear();
        match ch {
            'h' if !saw_hours && !saw_minutes => {
                if chars.peek().is_some_and(char::is_ascii_alphabetic) {
                    // Reject unknown suffixes like `hr` unless `h` alone.
                    return Err(bad());
                }
                saw_hours = true;
                total_minutes = total_minutes
                    .checked_add(amount.checked_mul(60).ok_or_else(bad)?)
                    .ok_or_else(bad)?;
            }
            'm' if !saw_minutes => {
                // Accept `m` or `min`.
                if chars.peek() == Some(&'i') {
                    let _ = chars.next();
                    if chars.next() != Some('n') {
                        return Err(bad());
                    }
                }
                if chars.peek().is_some_and(char::is_ascii_alphabetic) {
                    return Err(bad());
                }
                saw_minutes = true;
                total_minutes = total_minutes.checked_add(amount).ok_or_else(bad)?;
            }
            _ => return Err(bad()),
        }
    }
    if !current_digits.is_empty() || (!saw_hours && !saw_minutes) {
        return Err(bad());
    }
    Ok(total_minutes)
}

/// Parses a positive EUR amount (`5`, `5.00`, `€1.56`, `2,50`) into integer
/// euro cents (`1..=MAX_BUDGET_EUR_CENTS`).
fn parse_eur_cents(raw: &str) -> Result<u64, CliError> {
    let bad = || usage(t!("gpu.error.bad_budget", input = clean(raw)));
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('€')
        .or_else(|| trimmed.strip_prefix("EUR"))
        .or_else(|| trimmed.strip_prefix("eur"))
        .unwrap_or(trimmed)
        .trim()
        .replace(',', ".");
    if stripped.is_empty() {
        return Err(bad());
    }
    let (whole_str, frac_str) = match stripped.split_once('.') {
        Some((w, f)) => (w, f),
        None => (stripped.as_str(), ""),
    };
    if whole_str.is_empty()
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || frac_str.len() > 2
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    let whole = whole_str.parse::<u64>().map_err(|_| bad())?;
    let frac = match frac_str.len() {
        0 => 0,
        1 => frac_str.parse::<u64>().map_err(|_| bad())? * 10,
        2 => frac_str.parse::<u64>().map_err(|_| bad())?,
        _ => return Err(bad()),
    };
    let cents = whole
        .checked_mul(100)
        .and_then(|c| c.checked_add(frac))
        .ok_or_else(bad)?;
    if cents == 0 || cents > MAX_BUDGET_EUR_CENTS {
        return Err(bad());
    }
    Ok(cents)
}

fn check_idempotency_key(raw: String) -> Result<String, CliError> {
    if !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Ok(raw)
    } else {
        Err(usage(t!("gpu.error.bad_idempotency_key")))
    }
}

fn prepare(action: Action, has_terminal: bool) -> Result<Plan, CliError> {
    match action {
        Action::Catalog => Ok(Plan::Catalog),
        Action::List { all } => Ok(Plan::List { all }),
        Action::Show { id } => Ok(Plan::Show {
            id: checked_id(id)?,
        }),
        Action::Start(args) => prepare_start(*args, has_terminal),
        Action::Wait { id, timeout } => Ok(Plan::Wait {
            id: checked_id(id)?,
            timeout_secs: timeout,
        }),
        Action::Extend(args) => prepare_extend(&args, has_terminal),
        Action::End { id, yes } => {
            let id = checked_id(id)?;
            can_ask(yes, has_terminal, &t!("gpu.end.not_ended", id))?;
            Ok(Plan::End { id, yes })
        }
    }
}

fn prepare_start(args: StartArgs, has_terminal: bool) -> Result<Plan, CliError> {
    let tier = normalize_tier(&args.tier)?;
    let region = normalize_region(&args.region)?;
    let provisioning_model = if args.on_demand {
        "on_demand"
    } else if args.spot {
        "spot"
    } else {
        args.model.unwrap_or(ModelArg::Spot).as_str()
    };
    let minutes = parse_duration_minutes(&args.duration)?;
    if !(MIN_MINUTES..=MAX_MINUTES).contains(&minutes) {
        return Err(usage(t!(
            "gpu.error.duration_range",
            minutes,
            min = MIN_MINUTES,
            max = MAX_MINUTES
        )));
    }
    let budget_cents = args.budget.as_deref().map(parse_eur_cents).transpose()?;
    let idempotency_key = args
        .idempotency_key
        .map(check_idempotency_key)
        .transpose()?;
    can_ask(args.yes, has_terminal, &t!("gpu.start.not_started"))?;
    Ok(Plan::Start(StartPlan {
        tier,
        region,
        provisioning_model,
        minutes,
        budget_cents,
        idempotency_key,
        wait: args.wait,
        wait_timeout_secs: args.wait_timeout,
        yes: args.yes,
    }))
}

fn prepare_extend(args: &ExtendArgs, has_terminal: bool) -> Result<Plan, CliError> {
    let id = checked_id(args.id)?;
    let additional_minutes = parse_duration_minutes(&args.duration)?;
    if additional_minutes == 0 || additional_minutes > MAX_MINUTES {
        return Err(usage(t!(
            "gpu.error.extend_range",
            minutes = additional_minutes,
            max = MAX_MINUTES
        )));
    }
    let budget_cents = args.budget.as_deref().map(parse_eur_cents).transpose()?;
    can_ask(args.yes, has_terminal, &t!("gpu.extend.not_extended", id))?;
    Ok(Plan::Extend(ExtendPlan {
        id,
        additional_minutes,
        budget_cents,
        yes: args.yes,
    }))
}

// ------------------------------------------------- formatting & projection

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn euros(cents: u64) -> String {
    format!("€{}.{:02}", cents / 100, cents % 100)
}

fn euros_plain(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

fn tier_display_name(tier: &str) -> String {
    if tier.is_empty() {
        "ERPC GPU".to_owned()
    } else {
        format!("NVIDIA {}", clean(tier).replace('_', " ").to_uppercase())
    }
}

fn region_display_name(region: &str) -> String {
    match region {
        "europe" => t!("gpu.region.europe"),
        "us" => t!("gpu.region.us"),
        "tokyo" => t!("gpu.region.tokyo"),
        other => clean(other),
    }
}

fn region_english_name(region: &str) -> String {
    match region {
        "europe" => "Europe (Netherlands)".to_owned(),
        "us" => "US (Iowa)".to_owned(),
        "tokyo" => "Asia (Tokyo)".to_owned(),
        other => other.to_owned(),
    }
}

fn model_display_name(model: &str) -> String {
    match model {
        "spot" => t!("gpu.model.spot"),
        "on_demand" => t!("gpu.model.on_demand"),
        other => clean(other),
    }
}

fn status_display_name(status: &str) -> String {
    match status {
        "provisioning" => t!("gpu.status.provisioning"),
        "active" => t!("gpu.status.active"),
        "stopping" => t!("gpu.status.stopping"),
        "terminated" => t!("gpu.status.terminated"),
        "preempted" => t!("gpu.status.preempted"),
        "failed" => t!("gpu.status.failed"),
        other => clean(other),
    }
}

fn format_minutes(minutes: u32) -> String {
    match (minutes / 60, minutes % 60) {
        (0, m) => t!("gpu.duration.minutes", m),
        (h, 0) => t!("gpu.duration.hours", h),
        (h, m) => t!("gpu.duration.hours_minutes", h, m),
    }
}

fn format_remaining_seconds(seconds: u64) -> String {
    if seconds == 0 {
        return "-".to_owned();
    }
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes:02}m")
    } else if minutes > 0 {
        format!("{minutes}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

fn is_live_status(status: &str) -> bool {
    matches!(status, "provisioning" | "active" | "stopping")
}

fn was_charged(row: &Value) -> bool {
    match row.get("spentEurCents").and_then(Value::as_i64) {
        Some(cents) => cents > 0,
        None => row
            .get("activatedAt")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
    }
}

fn sanitize_instance_json(row: &Value) -> Value {
    let mut out = Map::new();
    for field in PUBLIC_INSTANCE_FIELDS {
        if let Some(value) = row.get(*field) {
            out.insert((*field).to_owned(), value.clone());
        }
    }
    let tier = text(row, "tier");
    if !tier.is_empty() {
        out.insert("gpu".to_owned(), json!(tier_display_name(tier)));
    }
    let region = text(row, "region");
    if !region.is_empty() {
        out.insert("regionName".to_owned(), json!(region_english_name(region)));
    }
    Value::Object(out)
}

fn sanitize_catalog_json(raw: &Value) -> Value {
    let plans: Vec<Value> = raw
        .get("plans")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|plan| {
            let tier = text(plan, "tier");
            let region = text(plan, "region");
            let available = plan
                .get("launchAvailable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cents = plan.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
            let (hourly_val, eur_val) = if available {
                let eur = u32::try_from(cents).map_or(0.0, |c| f64::from(c) / 100.0);
                (json!(cents), json!(eur))
            } else {
                (Value::Null, Value::Null)
            };
            let display = plan
                .get("displayName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or_else(|| tier_display_name(tier), str::to_owned);
            json!({
                "tier": tier,
                "displayName": display,
                "region": region,
                "regionName": region_english_name(region),
                "provisioningModel": text(plan, "provisioningModel"),
                "hourlyCents": hourly_val,
                "eurPerHour": eur_val,
                "launchAvailable": available,
            })
        })
        .collect();
    let presets: Vec<Value> = raw
        .get("presets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|preset| {
            json!({
                "id": text(preset, "id"),
                "name": text(preset, "name"),
                "default": preset.get("default").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect();
    let min = raw
        .get("ttlMinutes")
        .and_then(|t| t.get("min"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(MIN_MINUTES));
    let max = raw
        .get("ttlMinutes")
        .and_then(|t| t.get("max"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(MAX_MINUTES));
    json!({
        "currency": "eur",
        "ttlMinutes": { "min": min, "max": max },
        "presets": presets,
        "plans": plans,
    })
}

fn fields(rows: &[(String, String)]) -> String {
    let width = rows
        .iter()
        .map(|(k, _)| console::measure_text_width(k))
        .max()
        .unwrap_or(0);
    rows.iter()
        .map(|(k, v)| {
            let pad = width.saturating_sub(console::measure_text_width(k)) + 2;
            format!("  {k}{}{v}", " ".repeat(pad))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn table(rows: &[Vec<String>]) -> String {
    let columns = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..columns)
        .map(|c| {
            rows.iter()
                .map(|r| console::measure_text_width(&r[c]))
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (c, cell) in row.iter().enumerate() {
                line.push_str(cell);
                if c + 1 < row.len() {
                    let pad = widths[c].saturating_sub(console::measure_text_width(cell)) + 2;
                    line.push_str(&" ".repeat(pad));
                }
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn dashboard_url(path: &str) -> String {
    let code = crate::cli::i18n::lang().code();
    format!("https://dashboard.erpc.global/{code}{path}")
}

fn classify_read_error(error: ApiError) -> CliError {
    match error {
        ApiError::Unauthorized => CliError::new(Code::NotSignedIn, t!("gpu.error.session_refused")),
        ApiError::Http(http) => crate::cli::error::classify(&http),
        other => CliError::new(Code::Failed, clean(&other.to_string())),
    }
}

fn is_deliberate_api_error(error: &ApiError) -> bool {
    match error {
        ApiError::Unauthorized | ApiError::NoAccount => true,
        ApiError::Http(http) => crate::cli::error::classify(http).code != Code::Network,
        ApiError::Status(status) | ApiError::Refused { status, .. } => (400..500).contains(status),
        _ => false,
    }
}

fn refusal_from_reply(reply: &Reply, id: Option<i64>) -> CliError {
    let code = text(&reply.body, "code");
    let raw_msg = text(&reply.body, "message");
    let base_msg = if raw_msg.is_empty() {
        t!("gpu.error.http_refused", status = reply.status)
    } else if code.is_empty() {
        clean(raw_msg)
    } else {
        format!("{} ({})", clean(raw_msg), clean(code))
    };
    let err = CliError::new(Code::Failed, base_msg);
    match code {
        "SSH_KEY_REQUIRED" | "SSH_KEY_INCOMPATIBLE" => err.hint(t!(
            "gpu.start.ssh_hint",
            url = dashboard_url("/user/settings/ssh")
        )),
        "PAYMENT_AUTH_REQUIRED" => err.hint(t!(
            "gpu.error.payment_auth_hint",
            url = dashboard_url("/user/gpu")
        )),
        "INSUFFICIENT_HEADROOM" => err.hint(t!(
            "gpu.error.credit_hint",
            url = dashboard_url("/user/billing")
        )),
        "GPU_SKU_LAUNCH_UNAVAILABLE" | "UNKNOWN_GPU_SKU" => {
            err.hint(t!("gpu.start.unavailable_hint"))
        }
        "GPU_NOT_FOUND" => err.hint(t!("gpu.show.hint_list")),
        "GPU_TTL_CEILING_REACHED" => {
            if let Some(id) = id {
                CliError::new(Code::Failed, t!("gpu.extend.ceiling_reached", id))
            } else {
                err
            }
        }
        "GPU_BUDGET_CAP_EXCEEDED" => err.hint(t!("gpu.error.budget_cap_exceeded_hint")),
        _ if reply.status == 400 && raw_msg.to_ascii_lowercase().contains("payment") => {
            err.hint(t!(
                "gpu.error.payment_auth_hint",
                url = dashboard_url("/user/gpu")
            ))
        }
        _ if reply.status >= 500 => err.hint(t!(
            "gpu.error.support_hint",
            url = dashboard_url("/user/support")
        )),
        _ => err,
    }
}

// ------------------------------------------------- RFC 3339 timestamp math

/// Parses an ISO-8601 / RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.sss]Z` or
/// `±HH:MM`) into Unix milliseconds, for clamping TTL extensions client-side
/// with the same formula as user-api.
fn parse_rfc3339_ms(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let rest = &s[19..];
    let (frac_ms, tz_part) = if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len];
        let ms: i64 = match frac.len() {
            1 => frac.parse::<i64>().ok()? * 100,
            2 => frac.parse::<i64>().ok()? * 10,
            _ => frac[..3].parse::<i64>().ok()?,
        };
        (ms, &after_dot[digits_len..])
    } else {
        (0, rest)
    };
    let offset_ms: i64 = if tz_part == "Z" || tz_part == "z" {
        0
    } else if tz_part.len() == 6
        && (tz_part.starts_with('+') || tz_part.starts_with('-'))
        && tz_part.as_bytes()[3] == b':'
    {
        let sign = if tz_part.starts_with('+') { 1 } else { -1 };
        let oh: i64 = tz_part[1..3].parse().ok()?;
        let om: i64 = tz_part[4..6].parse().ok()?;
        sign * (oh * 3600 + om * 60) * 1000
    } else {
        return None;
    };
    // Howard Hinnant's civil-from-days inverse.
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    Some(secs * 1000 + frac_ms - offset_ms)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExtensionCalc {
    clamped_minutes: u32,
    required_budget_cents: u64,
    ceiling_reached: bool,
}

fn compute_extension(row: &Value, requested_minutes: u32) -> Option<ExtensionCalc> {
    const MS_PER_MIN: i64 = 60_000;
    let anchor_str = row
        .get("activatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| row.get("createdAt").and_then(Value::as_str))?;
    let anchor_ms = parse_rfc3339_ms(anchor_str)?;
    let expires_ms = parse_rfc3339_ms(text(row, "expiresAt"))?;
    let ceiling_ms = parse_rfc3339_ms(text(row, "hardCeilingAt"))?;
    let hourly_cents = row.get("hourlyCents").and_then(Value::as_u64)?;
    let spent_cents = row
        .get("spentEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let max_24h_ms = anchor_ms + i64::from(MAX_MINUTES) * MS_PER_MIN;
    let effective_ceiling_ms = max_24h_ms.min(ceiling_ms);
    let max_additional = ((effective_ceiling_ms - expires_ms) / MS_PER_MIN).max(0);
    if max_additional == 0 {
        return Some(ExtensionCalc {
            clamped_minutes: 0,
            required_budget_cents: hourly_cents.max(spent_cents),
            ceiling_reached: true,
        });
    }
    let max_additional_u32 = u32::try_from(max_additional).unwrap_or(MAX_MINUTES);
    let clamped = requested_minutes.min(max_additional_u32);
    let new_expires_ms = expires_ms + i64::from(clamped) * MS_PER_MIN;
    let elapsed_ms = (new_expires_ms - anchor_ms).max(1);
    let hour_ms = 60 * MS_PER_MIN;
    let planned_hours = u64::try_from((elapsed_ms + hour_ms - 1) / hour_ms)
        .unwrap_or(1)
        .max(1);
    let required_budget_cents = planned_hours.saturating_mul(hourly_cents).max(spent_cents);
    Some(ExtensionCalc {
        clamped_minutes: clamped,
        required_budget_cents,
        ceiling_reached: false,
    })
}

// ------------------------------------------------- subcommand handlers

async fn run_catalog<B: GpuBackend>(backend: &B, json: bool) -> Result<Outcome, CliError> {
    let raw = backend.catalog().await.map_err(classify_read_error)?;
    let clean_json = sanitize_catalog_json(&raw);
    if json {
        crate::print_json(&clean_json);
        return Ok(Outcome::Done(String::new()));
    }
    let plans = clean_json
        .get("plans")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if plans.is_empty() {
        return Ok(Outcome::Done(t!("gpu.catalog.empty")));
    }
    let mut rows = vec![vec![
        t!("gpu.table.tier"),
        t!("gpu.table.gpu"),
        t!("gpu.table.region"),
        t!("gpu.table.model"),
        t!("gpu.table.price"),
        t!("gpu.table.availability"),
    ]];
    for plan in &plans {
        let available = plan
            .get("launchAvailable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let cents = plan.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
        let price_cell = if available {
            t!("gpu.catalog.per_hour", rate = euros(cents))
        } else {
            "-".to_owned()
        };
        let avail_cell = if available {
            t!("gpu.table.available")
        } else {
            t!("gpu.table.coming_soon")
        };
        rows.push(vec![
            clean(text(plan, "tier")),
            clean(text(plan, "displayName")),
            region_display_name(text(plan, "region")),
            model_display_name(text(plan, "provisioningModel")),
            price_cell,
            avail_cell,
        ]);
    }
    let mut out = table(&rows);
    let min = clean_json
        .get("ttlMinutes")
        .and_then(|v| v.get("min"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(MIN_MINUTES);
    let max = clean_json
        .get("ttlMinutes")
        .and_then(|v| v.get("max"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(MAX_MINUTES);
    let preset = clean_json
        .get("presets")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|p| p.get("default").and_then(Value::as_bool) == Some(true))
                .or_else(|| arr.first())
        })
        .map(|p| clean(text(p, "name")))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ERPC ML Ubuntu 24.04 (CUDA 12.8, PyTorch, uv)".to_owned());
    out.push_str("\n\n");
    out.push_str(&t!(
        "gpu.catalog.footer",
        min = format_minutes(min),
        max = format_minutes(max),
        preset
    ));
    Ok(Outcome::Done(out))
}

async fn run_list<B: GpuBackend>(backend: &B, json: bool, all: bool) -> Result<Outcome, CliError> {
    let reply = backend.status().await.map_err(classify_read_error)?;
    let every: Vec<&Value> = reply
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    let selected: Vec<&Value> = if all {
        every.clone()
    } else {
        every
            .iter()
            .copied()
            .filter(|row| is_live_status(text(row, "status")))
            .collect()
    };
    if json {
        let items: Vec<Value> = selected.into_iter().map(sanitize_instance_json).collect();
        crate::print_json(&Value::Array(items));
        return Ok(Outcome::Done(String::new()));
    }
    if selected.is_empty() {
        if all {
            return Ok(Outcome::Done(t!("gpu.list.empty_all")));
        }
        let ended = every.len();
        if ended > 0 {
            return Ok(Outcome::Done(t!("gpu.list.empty_live_with_ended", ended)));
        }
        return Ok(Outcome::Done(t!("gpu.list.empty_live")));
    }
    let mut rows = vec![vec![
        t!("gpu.table.id"),
        t!("gpu.table.gpu"),
        t!("gpu.table.region"),
        t!("gpu.table.model"),
        t!("gpu.table.status"),
        t!("gpu.table.remaining"),
        t!("gpu.table.spent_cap"),
        t!("gpu.table.ssh"),
    ]];
    for row in selected {
        let id = row
            .get("userGpuInstanceId")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let remaining = row
            .get("remainingSeconds")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let spent = row
            .get("spentEurCents")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cap = row
            .get("maxBudgetEurCents")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ssh = row
            .get("sshHost")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| "-".to_owned(), |h| format!("ssh {}", clean(h)));
        rows.push(vec![
            id.to_string(),
            tier_display_name(text(row, "tier")),
            region_display_name(text(row, "region")),
            model_display_name(text(row, "provisioningModel")),
            status_display_name(text(row, "status")),
            format_remaining_seconds(remaining),
            format!("{} / {}", euros(spent), euros(cap)),
            ssh,
        ]);
    }
    Ok(Outcome::Done(table(&rows)))
}

fn show_status_note(status: &str, row: &Value) -> Option<String> {
    if status == "provisioning"
        && let Some(wait_until) = row
            .get("capacityWaitUntil")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        return Some(t!("gpu.show.capacity_wait", until = clean(wait_until)));
    }
    if status == "failed" {
        let note = if text(row, "terminalReason") == "capacity_unavailable" {
            t!("gpu.show.no_capacity")
        } else if was_charged(row) {
            t!("gpu.show.failed_charged")
        } else {
            t!("gpu.show.failed_uncharged")
        };
        return Some(note);
    }
    None
}

async fn run_show<B: GpuBackend>(backend: &B, json: bool, id: i64) -> Result<Outcome, CliError> {
    let reply = backend.status().await.map_err(classify_read_error)?;
    let Some(row) = api::instance(&reply, id) else {
        return Err(CliError::new(Code::Failed, t!("gpu.show.not_found", id))
            .hint(t!("gpu.show.hint_list")));
    };
    if json {
        crate::print_json(&sanitize_instance_json(row));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(show_text(row)))
}

fn show_text(row: &Value) -> String {
    let id = row
        .get("userGpuInstanceId")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let status = text(row, "status");
    let hourly = row.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
    let spent = row
        .get("spentEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cap = row
        .get("maxBudgetEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let remaining = row
        .get("remainingSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut rows = vec![
        (t!("gpu.label.id"), id.to_string()),
        (t!("gpu.label.gpu"), tier_display_name(text(row, "tier"))),
        (t!("gpu.label.tier"), clean(text(row, "tier"))),
        (
            t!("gpu.label.region"),
            region_display_name(text(row, "region")),
        ),
        (
            t!("gpu.label.model"),
            model_display_name(text(row, "provisioningModel")),
        ),
        (t!("gpu.label.status"), status_display_name(status)),
        (
            t!("gpu.label.price"),
            t!("gpu.catalog.per_hour", rate = euros(hourly)),
        ),
        (
            t!("gpu.label.spent_cap"),
            format!("{} / {}", euros(spent), euros(cap)),
        ),
        (t!("gpu.label.auto_end"), clean(text(row, "expiresAt"))),
    ];
    if is_live_status(status) {
        rows.push((
            t!("gpu.label.remaining"),
            format_remaining_seconds(remaining),
        ));
        let ceiling = text(row, "hardCeilingAt");
        if !ceiling.is_empty() {
            rows.push((t!("gpu.label.extendable_until"), clean(ceiling)));
        }
    }
    if let Some(ssh) = row
        .get("sshHost")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("gpu.label.ssh"), format!("ssh {}", clean(ssh))));
        rows.push((
            t!("gpu.label.python"),
            "/opt/erpc-ml/.venv/bin/python".to_owned(),
        ));
    }
    if let Some(note) = show_status_note(status, row) {
        rows.push((t!("gpu.label.note"), note));
    }
    let created = text(row, "createdAt");
    if !created.is_empty() {
        rows.push((t!("gpu.label.created_at"), clean(created)));
    }
    if let Some(activated) = row
        .get("activatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("gpu.label.activated_at"), clean(activated)));
    }
    if let Some(terminated) = row
        .get("terminatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("gpu.label.terminated_at"), clean(terminated)));
    }
    fields(&rows)
}

struct ResolvedStartPlan {
    gpu_name: String,
    hourly_cents: u64,
    effective_budget_cents: u64,
}

fn resolve_catalog_start_plan(
    catalog: &Value,
    plan: &StartPlan,
) -> Result<ResolvedStartPlan, CliError> {
    let plans = catalog
        .get("plans")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let matched = plans.iter().find(|p| {
        text(p, "tier") == plan.tier
            && text(p, "region") == plan.region
            && text(p, "provisioningModel") == plan.provisioning_model
    });
    let available_plan = match matched {
        Some(p)
            if p.get("launchAvailable")
                .and_then(Value::as_bool)
                .unwrap_or(false) =>
        {
            p
        }
        _ => {
            let gpu_name = matched
                .and_then(|p| p.get("displayName").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .map_or_else(|| tier_display_name(&plan.tier), clean);
            let alternatives: Vec<String> = plans
                .iter()
                .filter(|p| {
                    text(p, "tier") == plan.tier
                        && p.get("launchAvailable")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                })
                .map(|p| {
                    format!(
                        "{} {}",
                        region_display_name(text(p, "region")),
                        model_display_name(text(p, "provisioningModel"))
                    )
                })
                .collect();
            let msg = t!(
                "gpu.start.unavailable",
                gpu = gpu_name,
                model = model_display_name(plan.provisioning_model),
                region = region_display_name(&plan.region)
            );
            let hint = if alternatives.is_empty() {
                t!("gpu.start.unavailable_hint")
            } else {
                t!(
                    "gpu.start.unavailable_try",
                    tier = plan.tier,
                    options = alternatives.join(", ")
                )
            };
            return Err(CliError::new(Code::Failed, msg).hint(hint));
        }
    };

    let hourly_cents = available_plan
        .get("hourlyCents")
        .and_then(Value::as_u64)
        .filter(|&c| c > 0)
        .ok_or_else(|| CliError::new(Code::Failed, t!("gpu.error.missing_price")))?;
    let gpu_name = available_plan
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(|| tier_display_name(&plan.tier), clean);

    let default_budget = u64::from(plan.minutes)
        .div_ceil(60)
        .saturating_mul(hourly_cents);
    let effective_budget_cents = plan.budget_cents.unwrap_or(default_budget);
    if effective_budget_cents < hourly_cents {
        return Err(usage(t!(
            "gpu.start.budget_below_hour",
            budget = euros(effective_budget_cents),
            gpu = gpu_name,
            hourly = euros(hourly_cents)
        )));
    }
    Ok(ResolvedStartPlan {
        gpu_name,
        hourly_cents,
        effective_budget_cents,
    })
}

async fn ensure_account_ssh_key<B: GpuBackend>(backend: &B) -> Result<(), CliError> {
    match backend.ssh_keys().await {
        Ok(ssh_reply) if ssh_reply.status == 200 => {
            if let Some((registered, compatible)) = api::count_compatible_ssh_keys(&ssh_reply.body)
                && compatible == 0
            {
                let msg = if registered == 0 {
                    t!("gpu.start.ssh_none")
                } else {
                    t!("gpu.start.ssh_incompatible")
                };
                return Err(CliError::new(Code::Failed, msg).hint(t!(
                    "gpu.start.ssh_hint",
                    url = dashboard_url("/user/settings/ssh")
                )));
            }
        }
        Err(ApiError::Unauthorized) => {
            return Err(CliError::new(
                Code::NotSignedIn,
                t!("gpu.error.session_refused"),
            ));
        }
        _ => {}
    }
    Ok(())
}

fn format_start_summary(
    plan: &StartPlan,
    resolved: &ResolvedStartPlan,
    credit_balance_cents: Option<u64>,
) -> String {
    let mut rows = vec![
        (t!("gpu.label.gpu"), resolved.gpu_name.clone()),
        (t!("gpu.label.region"), region_display_name(&plan.region)),
        (
            t!("gpu.label.model"),
            model_display_name(plan.provisioning_model),
        ),
        (
            t!("gpu.label.price"),
            t!(
                "gpu.start.price_line",
                hourly = euros(resolved.hourly_cents)
            ),
        ),
        (
            t!("gpu.label.auto_end"),
            t!(
                "gpu.start.auto_end_line",
                time = format_minutes(plan.minutes)
            ),
        ),
        (
            t!("gpu.label.budget_cap"),
            t!(
                "gpu.start.budget_line",
                budget = euros(resolved.effective_budget_cents)
            ),
        ),
    ];
    if let Some(balance) = credit_balance_cents {
        rows.push((t!("gpu.label.credit_balance"), euros(balance)));
    }
    if plan.provisioning_model == "spot" {
        rows.push((t!("gpu.label.note"), t!("gpu.start.spot_note")));
    }
    rows.push((t!("gpu.label.note"), t!("gpu.start.disk_note")));
    format!("{}\n{}", t!("gpu.start.heading"), fields(&rows))
}

async fn run_start<B, ConfirmFn>(
    backend: &B,
    json: bool,
    plan: StartPlan,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: GpuBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    let catalog = backend.catalog().await.map_err(classify_read_error)?;
    let resolved = resolve_catalog_start_plan(&catalog, &plan)?;
    ensure_account_ssh_key(backend).await?;

    let credit_balance_cents = backend.credit_snapshot().await.ok().and_then(|snap| {
        let val = snap
            .get("message")
            .and_then(|m| m.get("balance"))
            .and_then(|b| b.get("balanceCents"))?;
        val.as_u64()
            .or_else(|| val.as_i64().and_then(|n| u64::try_from(n.max(0)).ok()))
    });

    if !json || !plan.yes {
        crate::cli::interrupt::say(&format_start_summary(
            &plan,
            &resolved,
            credit_balance_cents,
        ));
    }
    confirm(plan.yes, &t!("gpu.start.not_started"))?;

    let key = match plan.idempotency_key {
        Some(k) => k,
        None => erpc_ai::actions::purchase_key().map_err(|e| CliError::new(Code::Failed, e))?,
    };
    let body = api::start_body(
        &plan.tier,
        &plan.region,
        plan.provisioning_model,
        plan.minutes,
        Some(resolved.effective_budget_cents),
    );
    let reply = match backend.start(&body, &key).await {
        Ok(reply) => reply,
        Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
        Err(e) => {
            return Err(CliError::new(
                Code::Network,
                t!("gpu.start.maybe_started", reason = clean(&e.to_string())),
            )
            .hint(t!("gpu.start.maybe_started_hint", key)));
        }
    };

    if !(200..300).contains(&reply.status)
        || reply.body.get("success").and_then(Value::as_bool) == Some(false)
    {
        if (400..500).contains(&reply.status) {
            return Err(refusal_from_reply(&reply, None));
        }
        let reason = text(&reply.body, "message");
        let reason = if reason.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            clean(reason)
        };
        return Err(
            CliError::new(Code::Failed, t!("gpu.start.maybe_started", reason))
                .hint(t!("gpu.start.maybe_started_hint", key)),
        );
    }

    let instance = reply.body.get("instance").unwrap_or(&Value::Null);
    let id = instance
        .get("userGpuInstanceId")
        .and_then(Value::as_i64)
        .unwrap_or(0);

    if plan.wait && id > 0 {
        return poll_until_ready(backend, json, id, plan.wait_timeout_secs, Some(instance)).await;
    }

    if json {
        let out = json!({
            "replayed": reply.body.get("replayed").and_then(Value::as_bool).unwrap_or(false),
            "idempotencyKey": key,
            "instance": sanitize_instance_json(instance),
        });
        crate::print_json(&out);
        return Ok(Outcome::Done(String::new()));
    }

    Ok(Outcome::Done(t!(
        "gpu.start.started",
        id,
        gpu = resolved.gpu_name,
        model = model_display_name(plan.provisioning_model),
        region = region_display_name(&plan.region),
        status = status_display_name(text(instance, "status")),
        expires_at = clean(text(instance, "expiresAt")),
        budget = euros(
            instance
                .get("maxBudgetEurCents")
                .and_then(Value::as_u64)
                .unwrap_or(resolved.effective_budget_cents)
        ),
    )))
}

async fn run_wait<B: GpuBackend>(
    backend: &B,
    json: bool,
    id: i64,
    timeout_secs: u64,
) -> Result<Outcome, CliError> {
    poll_until_ready(backend, json, id, timeout_secs, None).await
}

fn has_ssh_target(row: &Value) -> bool {
    !text(row, "sshHost").is_empty() || !text(row, "publicIp").is_empty()
}

fn wait_timeout_error(id: i64, status: &str, timeout_secs: u64, row: Option<&Value>) -> CliError {
    let err = if status == "active" {
        CliError::new(
            Code::Failed,
            t!("gpu.wait.timeout_ssh", id, seconds = timeout_secs),
        )
        .hint(t!("gpu.wait.timeout_ssh_hint", id))
    } else {
        CliError::new(
            Code::Failed,
            t!(
                "gpu.wait.timeout",
                id,
                status = status_display_name(status),
                seconds = timeout_secs
            ),
        )
        .hint(t!("gpu.wait.timeout_hint", id))
    };
    if let Some(row) = row {
        err.details(sanitize_instance_json(row))
    } else {
        err
    }
}

fn announce_poll_progress(
    json: bool,
    id: i64,
    status: &str,
    row: &Value,
    announced: &mut bool,
    announced_capacity: &mut bool,
) {
    if json {
        return;
    }
    if status == "provisioning"
        && let Some(until) = row
            .get("capacityWaitUntil")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        if !*announced_capacity {
            *announced_capacity = true;
            crate::cli::interrupt::say(&t!(
                "gpu.wait.waiting_capacity",
                id,
                region = region_display_name(text(row, "region")),
                until = clean(until),
            ));
        }
    } else if !*announced {
        *announced = true;
        crate::cli::interrupt::say(&t!(
            "gpu.wait.waiting",
            id,
            gpu = tier_display_name(text(row, "tier")),
            region = region_display_name(text(row, "region")),
        ));
    }
}

async fn poll_until_ready<B: GpuBackend>(
    backend: &B,
    json: bool,
    id: i64,
    timeout_secs: u64,
    initial_instance: Option<&Value>,
) -> Result<Outcome, CliError> {
    let mut waited = Duration::ZERO;
    let max_wait = Duration::from_secs(timeout_secs);
    let mut transient_failures = 0u32;
    let mut announced = false;
    let mut announced_capacity = false;
    let mut last_status = "provisioning".to_owned();

    if let Some(row) = initial_instance
        && text(row, "status") == "active"
        && has_ssh_target(row)
    {
        return Ok(ready_outcome(json, row));
    }

    loop {
        match backend.status().await {
            Ok(reply) => {
                transient_failures = 0;
                if let Some(row) = api::instance(&reply, id) {
                    let status = text(row, "status");
                    if !status.is_empty() {
                        last_status.clear();
                        last_status.push_str(status);
                    }
                    match status {
                        "active" if has_ssh_target(row) => return Ok(ready_outcome(json, row)),
                        "active" | "provisioning" => announce_poll_progress(
                            json,
                            id,
                            status,
                            row,
                            &mut announced,
                            &mut announced_capacity,
                        ),
                        "failed" => return Err(failed_wait_error(row, id)),
                        "preempted" => {
                            return Err(CliError::new(Code::Failed, t!("gpu.wait.preempted", id))
                                .details(sanitize_instance_json(row)));
                        }
                        "terminated" | "stopping" => {
                            return Err(CliError::new(Code::Failed, t!("gpu.wait.terminated", id))
                                .details(sanitize_instance_json(row)));
                        }
                        _ => {}
                    }
                    if waited >= max_wait {
                        return Err(wait_timeout_error(id, status, timeout_secs, Some(row)));
                    }
                } else if initial_instance.is_none() || waited >= Duration::from_secs(60) {
                    return Err(CliError::new(Code::Failed, t!("gpu.show.not_found", id))
                        .hint(t!("gpu.show.hint_list")));
                }
            }
            Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
            Err(e) => {
                transient_failures += 1;
                if transient_failures >= MAX_TRANSIENT_POLL_FAILURES {
                    return Err(classify_read_error(e));
                }
            }
        }

        let step = if waited < FAST_POLL_WINDOW && !announced_capacity {
            FAST_POLL_INTERVAL
        } else {
            SETTLED_POLL_INTERVAL
        };
        let pause = step.min(max_wait.saturating_sub(waited));
        if pause.is_zero() {
            return Err(wait_timeout_error(id, &last_status, timeout_secs, None));
        }
        backend.sleep(pause).await;
        waited += pause;
    }
}

fn ready_outcome(json: bool, row: &Value) -> Outcome {
    if json {
        crate::print_json(&sanitize_instance_json(row));
        return Outcome::Done(String::new());
    }
    let id = row
        .get("userGpuInstanceId")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let ssh = row
        .get("sshHost")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                let ip = text(row, "publicIp");
                let user = row
                    .get("sshUser")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("erpc");
                if ip.is_empty() {
                    "-".to_owned()
                } else {
                    format!("ssh {}@{}", clean(user), clean(ip))
                }
            },
            |h| format!("ssh {}", clean(h)),
        );
    let budget = euros(
        row.get("maxBudgetEurCents")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    );
    Outcome::Done(t!(
        "gpu.wait.ready",
        id,
        ssh,
        expires_at = clean(text(row, "expiresAt")),
        budget,
    ))
}

fn failed_wait_error(row: &Value, id: i64) -> CliError {
    let details = sanitize_instance_json(row);
    if text(row, "terminalReason") == "capacity_unavailable" {
        let model = text(row, "provisioningModel");
        let hint = if model == "spot" {
            t!("gpu.wait.no_capacity_spot_hint")
        } else {
            t!("gpu.wait.no_capacity_od_hint")
        };
        return CliError::new(
            Code::Failed,
            t!(
                "gpu.wait.no_capacity",
                id,
                gpu = tier_display_name(text(row, "tier")),
                model = model_display_name(model),
                region = region_display_name(text(row, "region")),
            ),
        )
        .hint(hint)
        .details(details);
    }
    if was_charged(row) {
        CliError::new(Code::Failed, t!("gpu.wait.failed_charged", id))
            .hint(t!(
                "gpu.error.support_hint",
                url = dashboard_url("/user/support")
            ))
            .details(details)
    } else {
        CliError::new(Code::Failed, t!("gpu.wait.failed_uncharged", id))
            .hint(t!(
                "gpu.error.support_hint",
                url = dashboard_url("/user/support")
            ))
            .details(details)
    }
}

fn decide_extend_budget(
    row: &Value,
    plan: &ExtendPlan,
) -> Result<(u64, u32, Option<u64>), CliError> {
    let status = text(row, "status");
    if !matches!(status, "provisioning" | "active") {
        return Err(CliError::new(
            Code::Failed,
            t!(
                "gpu.extend.not_extendable",
                id = plan.id,
                status = status_display_name(status)
            ),
        ));
    }

    let current_budget = row
        .get("maxBudgetEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if let Some(asked_budget) = plan.budget_cents
        && asked_budget < current_budget
    {
        return Err(usage(t!(
            "gpu.extend.budget_lowered",
            to = euros(asked_budget),
            from = euros(current_budget)
        )));
    }

    let calc = compute_extension(row, plan.additional_minutes);
    if let Some(c) = calc
        && c.ceiling_reached
    {
        return Err(CliError::new(
            Code::Failed,
            t!("gpu.extend.ceiling_reached", id = plan.id),
        ));
    }

    let effective_minutes = calc.map_or(plan.additional_minutes, |c| c.clamped_minutes);
    let required_budget = calc.map_or(current_budget, |c| c.required_budget_cents);

    let budget_to_send = match plan.budget_cents {
        Some(explicit) => {
            if explicit < required_budget {
                return Err(usage(t!(
                    "gpu.extend.budget_needed_with_yes",
                    id = plan.id,
                    time = format_minutes(effective_minutes),
                    from = euros(explicit),
                    needed = euros(required_budget),
                ))
                .hint(t!(
                    "gpu.extend.budget_needed_hint",
                    needed_plain = euros_plain(required_budget)
                )));
            }
            Some(explicit)
        }
        None if required_budget > current_budget => {
            if plan.yes {
                return Err(CliError::new(
                    Code::Failed,
                    t!(
                        "gpu.extend.budget_needed_with_yes",
                        id = plan.id,
                        time = format_minutes(effective_minutes),
                        from = euros(current_budget),
                        needed = euros(required_budget),
                    ),
                )
                .hint(t!(
                    "gpu.extend.budget_needed_hint",
                    needed_plain = euros_plain(required_budget)
                )));
            }
            Some(required_budget)
        }
        None => None,
    };
    Ok((current_budget, effective_minutes, budget_to_send))
}

fn format_extend_summary(
    row: &Value,
    plan: &ExtendPlan,
    current_budget: u64,
    effective_minutes: u32,
    budget_to_send: Option<u64>,
) -> String {
    let hourly = row.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
    let add_text = if effective_minutes < plan.additional_minutes {
        t!(
            "gpu.extend.clamped_add_line",
            clamped = format_minutes(effective_minutes),
            asked = format_minutes(plan.additional_minutes),
        )
    } else {
        t!(
            "gpu.extend.add_line",
            time = format_minutes(plan.additional_minutes)
        )
    };
    let budget_text = match budget_to_send {
        Some(new_cap) if new_cap > current_budget => t!(
            "gpu.extend.budget_raise",
            from = euros(current_budget),
            to = euros(new_cap)
        ),
        Some(same) => t!("gpu.extend.budget_keep", budget = euros(same)),
        None => t!("gpu.extend.budget_keep", budget = euros(current_budget)),
    };
    let rows = vec![
        (t!("gpu.label.gpu"), tier_display_name(text(row, "tier"))),
        (
            t!("gpu.label.region"),
            region_display_name(text(row, "region")),
        ),
        (
            t!("gpu.label.price"),
            t!("gpu.catalog.per_hour", rate = euros(hourly)),
        ),
        (
            t!("gpu.label.auto_end"),
            format!(
                "{} ({add_text})",
                t!(
                    "gpu.extend.ends_now_line",
                    expires_at = clean(text(row, "expiresAt"))
                )
            ),
        ),
        (t!("gpu.label.budget_cap"), budget_text),
    ];
    format!(
        "{}\n{}",
        t!("gpu.extend.heading", id = plan.id),
        fields(&rows)
    )
}

async fn run_extend<B, ConfirmFn>(
    backend: &B,
    json: bool,
    plan: ExtendPlan,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: GpuBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    let status_reply = backend.status().await.map_err(classify_read_error)?;
    let Some(row) = api::instance(&status_reply, plan.id) else {
        return Err(
            CliError::new(Code::Failed, t!("gpu.show.not_found", id = plan.id))
                .hint(t!("gpu.show.hint_list")),
        );
    };
    let (current_budget, effective_minutes, budget_to_send) = decide_extend_budget(row, &plan)?;

    if !json || !plan.yes {
        crate::cli::interrupt::say(&format_extend_summary(
            row,
            &plan,
            current_budget,
            effective_minutes,
            budget_to_send,
        ));
    }
    confirm(plan.yes, &t!("gpu.extend.not_extended", id = plan.id))?;

    let reply = match backend
        .extend(plan.id, plan.additional_minutes, budget_to_send)
        .await
    {
        Ok(reply) => reply,
        Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
        Err(e) => {
            return Err(CliError::new(
                Code::Network,
                t!("gpu.extend.maybe_extended", reason = clean(&e.to_string())),
            )
            .hint(t!("gpu.extend.maybe_extended_hint", id = plan.id)));
        }
    };

    if !(200..300).contains(&reply.status)
        || reply.body.get("success").and_then(Value::as_bool) == Some(false)
    {
        if (400..500).contains(&reply.status) {
            return Err(refusal_from_reply(&reply, Some(plan.id)));
        }
        let reason = text(&reply.body, "message");
        let reason = if reason.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            clean(reason)
        };
        return Err(
            CliError::new(Code::Failed, t!("gpu.extend.maybe_extended", reason))
                .hint(t!("gpu.extend.maybe_extended_hint", id = plan.id)),
        );
    }

    let updated = reply.body.get("instance").unwrap_or(row);
    let clamped = reply
        .body
        .get("clampedAdditionalMinutes")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(effective_minutes);
    let signal_delivered = reply
        .body
        .get("workflowSignalDelivered")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    if json {
        crate::print_json(&json!({
            "clampedAdditionalMinutes": clamped,
            "workflowSignalDelivered": signal_delivered,
            "instance": sanitize_instance_json(updated),
        }));
        return Ok(Outcome::Done(String::new()));
    }

    let new_cap = updated
        .get("maxBudgetEurCents")
        .and_then(Value::as_u64)
        .or(budget_to_send)
        .unwrap_or(current_budget);
    let mut out = t!(
        "gpu.extend.done",
        id = plan.id,
        added = format_minutes(clamped),
        expires_at = clean(text(updated, "expiresAt")),
        budget = euros(new_cap),
    );
    if !signal_delivered {
        out.push('\n');
        out.push_str(&t!("gpu.extend.signal_deferred"));
    }
    Ok(Outcome::Done(out))
}

fn format_end_summary(id: i64, row: &Value) -> String {
    let status = text(row, "status");
    let gpu_name = tier_display_name(text(row, "tier"));
    let region_name = region_display_name(text(row, "region"));
    let charge_note = if status != "active" && !was_charged(row) {
        t!("gpu.end.charged_provisioning")
    } else {
        t!("gpu.end.charged_active")
    };
    let rows = vec![
        (t!("gpu.label.gpu"), gpu_name),
        (t!("gpu.label.region"), region_name),
        (t!("gpu.label.status"), status_display_name(status)),
        (t!("gpu.label.note"), charge_note),
        (t!("gpu.label.note"), t!("gpu.end.disk_note")),
    ];
    format!("{}\n{}", t!("gpu.end.heading", id), fields(&rows))
}

async fn run_end<B, ConfirmFn>(
    backend: &B,
    json: bool,
    id: i64,
    yes: bool,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: GpuBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    let status_reply = backend.status().await.map_err(classify_read_error)?;
    let Some(row) = api::instance(&status_reply, id) else {
        return Err(CliError::new(Code::Failed, t!("gpu.show.not_found", id))
            .hint(t!("gpu.show.hint_list")));
    };
    let status = text(row, "status");
    if matches!(status, "terminated" | "preempted" | "failed") {
        return Err(CliError::new(
            Code::Failed,
            t!(
                "gpu.end.already_ended",
                id,
                status = status_display_name(status)
            ),
        ));
    }
    let eligible = row
        .get("endHourlyEligible")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| is_live_status(status));
    if !eligible {
        return Err(CliError::new(
            Code::Failed,
            t!(
                "gpu.end.not_endable",
                id,
                status = status_display_name(status)
            ),
        ));
    }

    let gpu_name = tier_display_name(text(row, "tier"));
    let region_name = region_display_name(text(row, "region"));
    if !json || !yes {
        crate::cli::interrupt::say(&format_end_summary(id, row));
    }

    confirm(yes, &t!("gpu.end.not_ended", id))?;

    let reply = match backend.end(id).await {
        Ok(reply) => reply,
        Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
        Err(e) => {
            return Err(CliError::new(
                Code::Network,
                t!("gpu.end.maybe_ended", reason = clean(&e.to_string())),
            )
            .hint(t!("gpu.end.maybe_ended_hint", id)));
        }
    };

    if !(200..300).contains(&reply.status)
        || reply.body.get("success").and_then(Value::as_bool) == Some(false)
    {
        if (400..500).contains(&reply.status) {
            return Err(refusal_from_reply(&reply, Some(id)));
        }
        let reason = text(&reply.body, "message");
        let reason = if reason.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            clean(reason)
        };
        return Err(
            CliError::new(Code::Failed, t!("gpu.end.maybe_ended", reason))
                .hint(t!("gpu.end.maybe_ended_hint", id)),
        );
    }

    let updated = reply.body.get("instance").unwrap_or(row);
    if json {
        crate::print_json(&json!({
            "alreadyTerminated": reply.body.get("alreadyTerminated").and_then(Value::as_bool).unwrap_or(false),
            "instance": sanitize_instance_json(updated),
        }));
        return Ok(Outcome::Done(String::new()));
    }

    Ok(Outcome::Done(t!(
        "gpu.end.done",
        id,
        gpu = gpu_name,
        region = region_name,
    )))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use clap::Parser;
    use erpc_core::i18n::Lang;
    use serde_json::json;

    use super::*;

    fn parse_gpu(args: &[&str]) -> Action {
        let mut full = vec!["erpc", "gpu"];
        full.extend_from_slice(args);
        let cli = crate::Cli::try_parse_from(full).expect("valid gpu command");
        let Some(crate::Command::Gpu { action }) = cli.command else {
            panic!("expected Command::Gpu");
        };
        action
    }

    #[derive(Default)]
    struct MockBackend {
        catalog: Mutex<VecDeque<Result<Value, ApiError>>>,
        status: Mutex<VecDeque<Result<Value, ApiError>>>,
        ssh: Mutex<VecDeque<Result<Reply, ApiError>>>,
        credit: Mutex<VecDeque<Result<Value, ApiError>>>,
        starts: Mutex<Vec<(Value, String)>>,
        start_replies: Mutex<VecDeque<Result<Reply, ApiError>>>,
        extends: Mutex<Vec<(i64, u32, Option<u64>)>>,
        extend_replies: Mutex<VecDeque<Result<Reply, ApiError>>>,
        ends: Mutex<Vec<i64>>,
        end_replies: Mutex<VecDeque<Result<Reply, ApiError>>>,
        slept: Mutex<Vec<Duration>>,
    }

    impl GpuBackend for MockBackend {
        fn catalog(&self) -> impl core::future::Future<Output = Result<Value, ApiError>> {
            core::future::ready(
                self.catalog
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Ok(sample_catalog())),
            )
        }

        fn status(&self) -> impl core::future::Future<Output = Result<Value, ApiError>> {
            core::future::ready(
                self.status
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Ok(json!({ "success": true, "totalCount": 0, "data": [] }))),
            )
        }

        fn ssh_keys(&self) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
            core::future::ready(self.ssh.lock().unwrap().pop_front().unwrap_or_else(|| {
                Ok(Reply {
                    status: 200,
                    body: json!({
                        "success": true,
                        "message": [{
                            "name": "mac",
                            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev@mac"
                        }]
                    }),
                })
            }))
        }

        fn credit_snapshot(&self) -> impl core::future::Future<Output = Result<Value, ApiError>> {
            core::future::ready(self.credit.lock().unwrap().pop_front().unwrap_or_else(|| {
                Ok(json!({
                    "success": true,
                    "message": { "balance": { "balanceCents": 2500 }, "burnRateCentsPerHour": 0 }
                }))
            }))
        }

        fn start(
            &self,
            body: &Value,
            idempotency_key: &str,
        ) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
            self.starts
                .lock()
                .unwrap()
                .push((body.clone(), idempotency_key.to_owned()));
            core::future::ready(
                self.start_replies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("a queued start reply"),
            )
        }

        fn extend(
            &self,
            id: i64,
            additional_minutes: u32,
            max_budget_eur_cents: Option<u64>,
        ) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
            self.extends
                .lock()
                .unwrap()
                .push((id, additional_minutes, max_budget_eur_cents));
            core::future::ready(
                self.extend_replies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("a queued extend reply"),
            )
        }

        fn end(&self, id: i64) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
            self.ends.lock().unwrap().push(id);
            core::future::ready(
                self.end_replies
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("a queued end reply"),
            )
        }

        fn sleep(&self, duration: Duration) -> impl core::future::Future<Output = ()> {
            self.slept.lock().unwrap().push(duration);
            core::future::ready(())
        }
    }

    fn sample_catalog() -> Value {
        json!({
            "success": true,
            "currency": "eur",
            "ttlMinutes": { "min": 30, "max": 1440 },
            "presets": [{
                "id": "erpc-ml-ubuntu2404-cuda128-py312",
                "name": "ERPC ML Ubuntu 24.04 (CUDA 12.8, PyTorch, uv)",
                "default": true
            }],
            "plans": [
                {
                    "tier": "l4_24gb",
                    "region": "europe",
                    "provisioningModel": "spot",
                    "productId": "internal_prod",
                    "hourlyCents": 78,
                    "displayName": "NVIDIA L4 24GB",
                    "launchAvailable": true
                },
                {
                    "tier": "l4_24gb",
                    "region": "europe",
                    "provisioningModel": "on_demand",
                    "productId": "internal_prod",
                    "hourlyCents": 128,
                    "displayName": "NVIDIA L4 24GB",
                    "launchAvailable": true
                },
                {
                    "tier": "h100_80gb",
                    "region": "europe",
                    "provisioningModel": "on_demand",
                    "productId": "internal_prod",
                    "hourlyCents": 1800,
                    "displayName": "NVIDIA H100 80GB",
                    "launchAvailable": false
                }
            ]
        })
    }

    fn sample_instance(status: &str) -> Value {
        json!({
            "userGpuInstanceId": 101,
            "status": status,
            "tier": "l4_24gb",
            "region": "europe",
            "provisioningModel": "spot",
            "hourlyCents": 78,
            "spentEurCents": if status == "active" { 78 } else { 0 },
            "maxBudgetEurCents": 156,
            "maxRunDurationMinutes": 120,
            "createdAt": "2026-12-18T10:00:00.000Z",
            "activatedAt": if status == "active" { Value::String("2026-12-18T10:02:00.000Z".into()) } else { Value::Null },
            "expiresAt": "2026-12-18T12:02:00.000Z",
            "hardCeilingAt": "2026-12-18T14:02:00.000Z",
            "terminatedAt": null,
            "updatedAt": "2026-12-18T10:02:00.000Z",
            "publicIp": if status == "active" { Value::String("203.0.113.42".into()) } else { Value::Null },
            "sshUser": "erpc",
            "sshHost": if status == "active" { Value::String("erpc@203.0.113.42".into()) } else { Value::Null },
            "remainingSeconds": if status == "active" { 7000 } else { 7100 },
            "endHourlyEligible": true,
            "endHourlyBlockedReason": null,
            "terminalReason": null,
            "capacityWaitUntil": null,
            "internalSecretField": "never-leaked"
        })
    }

    #[test]
    fn catalog_json_hides_placeholder_prices_for_unavailable_skus() {
        let out = sanitize_catalog_json(&sample_catalog());
        let plans = out["plans"].as_array().unwrap();
        assert_eq!(plans[0]["hourlyCents"], json!(78));
        assert_eq!(plans[2]["launchAvailable"], json!(false));
        assert_eq!(plans[2]["hourlyCents"], Value::Null);
        assert_eq!(plans[2]["eurPerHour"], Value::Null);
    }

    #[test]
    fn durations_and_eur_budgets_parse_and_reject_invalid_inputs() {
        assert_eq!(parse_duration_minutes("30").unwrap(), 30);
        assert_eq!(parse_duration_minutes("30m").unwrap(), 30);
        assert_eq!(parse_duration_minutes("+45min").unwrap(), 45);
        assert_eq!(parse_duration_minutes("2h").unwrap(), 120);
        assert_eq!(parse_duration_minutes("1h30m").unwrap(), 90);
        assert_eq!(parse_duration_minutes("24h").unwrap(), 1440);
        for bad in ["", "2h10", "30s", "abc", "1h2h", "-10m"] {
            assert!(parse_duration_minutes(bad).is_err(), "{bad}");
        }

        assert_eq!(parse_eur_cents("5").unwrap(), 500);
        assert_eq!(parse_eur_cents("1.56").unwrap(), 156);
        assert_eq!(parse_eur_cents("€2.5").unwrap(), 250);
        assert_eq!(parse_eur_cents("2,50").unwrap(), 250);
        for bad in ["", "0", "0.00", "-1", "1.234", "abc"] {
            assert!(parse_eur_cents(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn prepare_rejects_bad_arguments_and_headless_mutations_before_touching_session() {
        // Out-of-range duration (below 30m or above 24h).
        let below = prepare(
            parse_gpu(&[
                "start",
                "--tier",
                "l4",
                "--region",
                "europe",
                "--duration",
                "20m",
                "-y",
            ]),
            false,
        )
        .unwrap_err();
        assert_eq!(below.code, Code::Usage);

        // Missing --yes without a terminal is NeedsTerminal before reading credentials.
        let headless = prepare(
            parse_gpu(&[
                "start",
                "--tier",
                "l4",
                "--region",
                "europe",
                "--duration",
                "1h",
            ]),
            false,
        )
        .unwrap_err();
        assert_eq!(headless.code, Code::NeedsTerminal);

        // Non-positive instance id is Usage.
        let bad_id = prepare(parse_gpu(&["show", "0"]), false).unwrap_err();
        assert_eq!(bad_id.code, Code::Usage);
    }

    #[test]
    fn rfc3339_extension_clamping_matches_user_api_formula() {
        let row = sample_instance("active");
        // Activated 10:02, expires 12:02 (2h), hardCeiling 14:02 (+2h ceiling).
        // Asking +180m clamps to +120m (total 4h * 78c = 312c required).
        let calc = compute_extension(&row, 180).expect("valid timestamps");
        assert!(!calc.ceiling_reached);
        assert_eq!(calc.clamped_minutes, 120);
        assert_eq!(calc.required_budget_cents, 312);

        // Already at hardCeiling -> ceiling_reached.
        let mut at_ceiling = row;
        at_ceiling["expiresAt"] = json!("2026-12-18T14:02:00.000Z");
        let done = compute_extension(&at_ceiling, 30).expect("valid timestamps");
        assert!(done.ceiling_reached);
        assert_eq!(done.clamped_minutes, 0);
    }

    #[tokio::test]
    async fn start_blocks_missing_ssh_key_and_unavailable_sku_before_asking_or_sending() {
        // Unavailable SKU (H100 On-Demand).
        let backend = MockBackend::default();
        let plan = prepare(
            parse_gpu(&[
                "start",
                "--tier",
                "h100",
                "--region",
                "europe",
                "--on-demand",
                "--duration",
                "1h",
                "-y",
            ]),
            false,
        )
        .unwrap();
        let err = execute(&backend, false, plan, |_, _| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(err.code, Code::Failed);
        assert!(backend.starts.lock().unwrap().is_empty());

        // 0 registered SSH keys.
        let backend = MockBackend::default();
        backend.ssh.lock().unwrap().push_back(Ok(Reply {
            status: 200,
            body: json!({ "success": true, "message": [] }),
        }));
        let mut asked_confirm = false;
        let plan = prepare(
            parse_gpu(&[
                "start",
                "--tier",
                "l4",
                "--region",
                "europe",
                "--duration",
                "1h",
            ]),
            true,
        )
        .unwrap();
        let err = execute(&backend, false, plan, |_, _| {
            asked_confirm = true;
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(!asked_confirm, "must refuse before asking confirmation");
        assert!(
            err.hint
                .as_deref()
                .unwrap_or_default()
                .contains("/user/settings/ssh")
        );
        assert!(backend.starts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn start_with_wait_polls_until_active_and_strips_internal_fields() {
        let backend = MockBackend::default();
        backend.start_replies.lock().unwrap().push_back(Ok(Reply {
            status: 202,
            body: json!({
                "success": true,
                "replayed": false,
                "workflowId": "wf-101",
                "instance": sample_instance("provisioning"),
            }),
        }));
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [sample_instance("provisioning")],
        })));
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [sample_instance("active")],
        })));

        let plan = prepare(
            parse_gpu(&[
                "start",
                "--tier",
                "l4",
                "--region",
                "europe",
                "--spot",
                "--duration",
                "2h",
                "--idempotency-key",
                "retry-key-1",
                "--wait",
                "-y",
            ]),
            false,
        )
        .unwrap();
        let Outcome::Done(text) = execute(&backend, false, plan, |_, _| Ok(())).await.unwrap()
        else {
            panic!("expected Done");
        };
        assert!(text.contains("ssh erpc@203.0.113.42"), "{text}");
        assert!(text.contains("/opt/erpc-ml/.venv/bin/python"), "{text}");
        assert!(!text.contains("never-leaked"), "{text}");

        let sent = backend.starts.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, "retry-key-1");
        assert_eq!(
            sent[0].0,
            json!({
                "tier": "l4_24gb",
                "region": "europe",
                "provisioningModel": "spot",
                "maxRunDurationMinutes": 120,
                "maxBudgetEurCents": 156,
            })
        );
    }

    #[tokio::test]
    async fn ambiguous_start_error_never_claims_nothing_started_and_prints_retry_key() {
        let backend = MockBackend::default();
        backend.start_replies.lock().unwrap().push_back(Ok(Reply {
            status: 502,
            body: json!({ "success": false, "message": "upstream timeout" }),
        }));
        let plan = prepare(
            parse_gpu(&[
                "start",
                "--tier",
                "l4",
                "--region",
                "europe",
                "--duration",
                "1h",
                "--idempotency-key",
                "ambiguous-key-9",
                "-y",
            ]),
            false,
        )
        .unwrap();
        let err = execute(&backend, false, plan, |_, _| Ok(()))
            .await
            .unwrap_err();
        assert!(
            err.message.contains("may have been started"),
            "{}",
            err.message
        );
        assert!(
            err.hint
                .as_deref()
                .unwrap_or_default()
                .contains("ambiguous-key-9"),
            "{:?}",
            err.hint
        );
    }

    #[tokio::test]
    async fn extend_never_silently_raises_budget_under_yes_but_raises_interactively() {
        // Under --yes without --budget, extending 2h -> 3h requires €2.34 > €1.56: refused!
        let backend = MockBackend::default();
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [sample_instance("active")],
        })));
        let plan_yes = prepare(
            parse_gpu(&["extend", "101", "--duration", "1h", "-y"]),
            false,
        )
        .unwrap();
        let err = execute(&backend, false, plan_yes, |_, _| Ok(()))
            .await
            .unwrap_err();
        assert!(err.message.contains("€2.34"), "{}", err.message);
        assert!(
            err.hint
                .as_deref()
                .unwrap_or_default()
                .contains("--budget 2.34"),
            "{:?}",
            err.hint
        );
        assert!(backend.extends.lock().unwrap().is_empty());

        // Interactive (without --yes): raises cap to 234 cents and sends after confirm!
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [sample_instance("active")],
        })));
        let mut updated = sample_instance("active");
        updated["expiresAt"] = json!("2026-12-18T13:02:00.000Z");
        updated["maxBudgetEurCents"] = json!(234);
        backend.extend_replies.lock().unwrap().push_back(Ok(Reply {
            status: 200,
            body: json!({
                "success": true,
                "workflowId": "wf-101",
                "workflowSignalDelivered": true,
                "clampedAdditionalMinutes": 60,
                "instance": updated,
            }),
        }));
        let mut confirmed = false;
        let plan_interactive =
            prepare(parse_gpu(&["extend", "101", "--duration", "1h"]), true).unwrap();
        let Outcome::Done(out) = execute(&backend, false, plan_interactive, |yes, _| {
            assert!(!yes);
            confirmed = true;
            Ok(())
        })
        .await
        .unwrap() else {
            panic!("expected Done");
        };
        assert!(confirmed);
        assert!(out.contains("€2.34"), "{out}");
        assert_eq!(
            backend.extends.lock().unwrap().as_slice(),
            &[(101, 60, Some(234))]
        );
    }

    #[tokio::test]
    async fn wait_reports_capacity_unavailable_without_charge() {
        let backend = MockBackend::default();
        let mut failed_row = sample_instance("failed");
        failed_row["terminalReason"] = json!("capacity_unavailable");
        failed_row["spentEurCents"] = json!(0);
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [failed_row],
        })));
        let plan = prepare(parse_gpu(&["wait", "101"]), false).unwrap();
        let err = execute(&backend, false, plan, |_, _| Ok(()))
            .await
            .unwrap_err();
        assert!(
            err.message.contains("Nothing was charged"),
            "{}",
            err.message
        );
        assert!(
            err.hint
                .as_deref()
                .unwrap_or_default()
                .contains("--on-demand"),
            "{:?}",
            err.hint
        );
    }

    #[test]
    fn end_stops_active_instance_and_speaks_japanese() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let backend = MockBackend::default();
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [sample_instance("active")],
        })));
        let mut stopping = sample_instance("stopping");
        stopping["sshHost"] = Value::Null;
        backend.end_replies.lock().unwrap().push_back(Ok(Reply {
            status: 200,
            body: json!({
                "success": true,
                "workflowId": "wf-101",
                "alreadyTerminated": false,
                "instance": stopping,
            }),
        }));
        let ja_out = crate::cli::i18n::speaking(Lang::Ja, || {
            let plan = prepare(parse_gpu(&["end", "101", "-y"]), false).unwrap();
            match rt
                .block_on(execute(&backend, false, plan, |_, _| Ok(())))
                .unwrap()
            {
                Outcome::Done(text) => text,
                other => panic!("expected Done, got {other:?}"),
            }
        });
        assert!(
            ja_out.contains("101") && ja_out.contains("終了"),
            "{ja_out}"
        );
        assert_eq!(backend.ends.lock().unwrap().as_slice(), &[101]);
    }

    #[test]
    fn show_reports_failure_reasons_when_capacity_wait_until_remains_and_sanitizes_escapes() {
        let mut prov = sample_instance("provisioning");
        prov["capacityWaitUntil"] = json!("2026-12-18T11:30:00.000Z");
        let prov_text = show_text(&prov);
        assert!(
            prov_text.contains("looking for free GPU capacity"),
            "{prov_text}"
        );

        let mut no_cap = sample_instance("failed");
        no_cap["spentEurCents"] = json!(0);
        no_cap["terminalReason"] = json!("capacity_unavailable");
        no_cap["capacityWaitUntil"] = json!("2026-12-18T11:30:00.000Z");
        let no_cap_text = show_text(&no_cap);
        assert!(
            no_cap_text.contains("no GPU capacity was available in this region"),
            "{no_cap_text}"
        );
        assert!(
            !no_cap_text.contains("looking for free GPU capacity"),
            "{no_cap_text}"
        );

        let mut uncharged = sample_instance("failed");
        uncharged["spentEurCents"] = json!(0);
        uncharged["activatedAt"] = Value::Null;
        let uncharged_text = show_text(&uncharged);
        assert!(
            uncharged_text.contains("ended before becoming ready; nothing was charged"),
            "{uncharged_text}"
        );

        let mut charged = sample_instance("failed");
        charged["spentEurCents"] = json!(78);
        let charged_text = show_text(&charged);
        assert!(
            charged_text
                .contains("failed after becoming ready; the hour that had begun was charged"),
            "{charged_text}"
        );

        let mut hostile = sample_instance("active");
        hostile["sshHost"] = json!("erpc@\x1b[31m203.0.113.10\u{202e}");
        let hostile_text = show_text(&hostile);
        assert!(!hostile_text.contains('\x1b'), "{hostile_text:?}");
        assert!(!hostile_text.contains('\u{202e}'), "{hostile_text:?}");
    }

    #[tokio::test]
    async fn wait_keeps_polling_when_active_lacks_ssh_target_until_login_arrives() {
        let backend = MockBackend::default();
        let mut active_no_ip = sample_instance("active");
        active_no_ip["sshHost"] = Value::Null;
        active_no_ip["publicIp"] = Value::Null;
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [active_no_ip.clone()],
        })));
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [sample_instance("active")],
        })));
        let plan = prepare(parse_gpu(&["wait", "101", "--timeout", "30"]), false).unwrap();
        let out = match execute(&backend, false, plan, |_, _| Ok(())).await.unwrap() {
            Outcome::Done(text) => text,
            other => panic!("expected Done, got {other:?}"),
        };
        assert!(out.contains("ssh erpc@203.0.113.42"), "{out}");
        assert!(!out.contains("ssh        -"), "{out}");
        assert!(!backend.slept.lock().unwrap().is_empty());

        for _ in 0..15 {
            backend.status.lock().unwrap().push_back(Ok(json!({
                "success": true,
                "totalCount": 1,
                "data": [active_no_ip.clone()],
            })));
        }
        let timeout_plan = prepare(parse_gpu(&["wait", "101", "--timeout", "30"]), false).unwrap();
        let err = execute(&backend, false, timeout_plan, |_, _| Ok(()))
            .await
            .unwrap_err();
        assert!(
            err.message.contains("SSH address is still being assigned"),
            "{}",
            err.message
        );
        assert!(
            !err.message.contains("not charged until active"),
            "{}",
            err.message
        );
    }

    #[test]
    fn end_summary_distinguishes_uncharged_from_charged_and_h200_normalizes() {
        assert_eq!(normalize_tier("h200").unwrap(), "h200_141gb");
        assert_eq!(normalize_tier("H200-141GB").unwrap(), "h200_141gb");

        let mut prov = sample_instance("provisioning");
        prov["spentEurCents"] = json!(0);
        prov["activatedAt"] = Value::Null;
        let prov_summary = format_end_summary(101, &prov);
        assert!(prov_summary.contains("not active yet"), "{prov_summary}");

        let mut stopping = sample_instance("stopping");
        stopping["spentEurCents"] = json!(0);
        stopping["activatedAt"] = Value::Null;
        let stopping_summary = format_end_summary(101, &stopping);
        assert!(
            stopping_summary.contains("not active yet"),
            "{stopping_summary}"
        );

        let active = sample_instance("active");
        let active_summary = format_end_summary(101, &active);
        assert!(
            active_summary.contains("the current hour is already paid and is not refunded"),
            "{active_summary}"
        );
    }
}
