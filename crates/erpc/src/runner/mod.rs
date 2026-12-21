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

fn usage(message: impl Into<String>) -> CliError {
    CliError::new(Code::Usage, message)
}

fn checked_run_id(raw: i64) -> Result<u32, CliError> {
    if let Ok(id) = u32::try_from(raw)
        && (1..=MAX_RUN_ID).contains(&id)
    {
        return Ok(id);
    }
    Err(usage(t!("runner.error.bad_run_id", id = raw)).hint(t!("runner.show.hint_runs")))
}

fn checked_cursor(raw: i64) -> Result<u32, CliError> {
    if let Ok(cursor) = u32::try_from(raw)
        && (1..=MAX_RUN_ID).contains(&cursor)
    {
        return Ok(cursor);
    }
    Err(usage(t!("runner.error.bad_cursor", cursor = raw)))
}

fn checked_installation_id(raw: i64) -> Result<u64, CliError> {
    if let Ok(id) = u64::try_from(raw)
        && (1..=MAX_INSTALLATION_ID).contains(&id)
    {
        return Ok(id);
    }
    Err(usage(t!("runner.error.bad_installation_id", id = raw))
        .hint(t!("runner.installations.hint_list")))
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

fn prepare(action: Action, has_terminal: bool) -> Result<Plan, CliError> {
    match action {
        Action::Overview => Ok(Plan::Overview),
        Action::Catalog => Ok(Plan::Catalog),
        Action::Installations => Ok(Plan::Installations),
        Action::Link(args) => {
            let installation_id = args.installation.map(checked_installation_id).transpose()?;
            can_ask(args.yes, has_terminal, &t!("runner.link.not_linked"))?;
            Ok(Plan::Link(LinkPlan {
                installation_id,
                no_browser: args.no_browser,
                yes: args.yes,
                has_terminal,
            }))
        }
        Action::Unlink {
            installation_id,
            yes,
        } => {
            let installation_id = checked_installation_id(installation_id)?;
            can_ask(
                yes,
                has_terminal,
                &t!("runner.unlink.not_unlinked", id = installation_id),
            )?;
            Ok(Plan::Unlink {
                installation_id,
                yes,
            })
        }
        Action::Runs(args) => {
            let cursor = args.cursor.map(checked_cursor).transpose()?;
            Ok(Plan::Runs(RunsPlan {
                limit: args.limit,
                cursor,
                status: args.status.map(RunStatusArg::as_str),
            }))
        }
        Action::Show { id } => Ok(Plan::Show {
            id: checked_run_id(id)?,
        }),
        Action::Wait { id, timeout } => Ok(Plan::Wait {
            id: checked_run_id(id)?,
            timeout_secs: timeout,
        }),
    }
}

// ------------------------------------------------- formatting & projection

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn euros_signed(cents: i64) -> String {
    if cents < 0 {
        let abs = cents.unsigned_abs();
        format!("-€{}.{:02}", abs / 100, abs % 100)
    } else {
        euros(cents.unsigned_abs())
    }
}

fn euros(cents: u64) -> String {
    format!("€{}.{:02}", cents / 100, cents % 100)
}

fn format_ram_mib(ram_mib: u64) -> String {
    if ram_mib >= 1024 && ram_mib.is_multiple_of(1024) {
        format!("{} GiB", ram_mib / 1024)
    } else {
        format!("{ram_mib} MiB")
    }
}

fn is_valid_github_url(url: &str) -> bool {
    erpc_auth::device_flow::is_verification_url(url, "github.com")
        && erpc_core::endpoints::ensure_service_url(url).is_ok()
}

fn is_valid_user_code(code: &str) -> bool {
    (1..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn checked_public_url(candidate: &str, fallback: &'static str) -> String {
    let trimmed = candidate.trim();
    if is_valid_github_url(trimmed) {
        trimmed.to_owned()
    } else {
        fallback.to_owned()
    }
}

fn trust_tier_display(tier: &str) -> String {
    match tier {
        "new" => t!("runner.tier.new"),
        "established" => t!("runner.tier.established"),
        other => clean(other),
    }
}

fn status_display(status: &str) -> String {
    match status {
        "queued" => t!("runner.status.queued"),
        "provisioning" => t!("runner.status.provisioning"),
        "registering" => t!("runner.status.registering"),
        "running" => t!("runner.status.running"),
        "cleaning" => t!("runner.status.cleaning"),
        "done" => t!("runner.status.done"),
        "failed" => t!("runner.status.failed"),
        "reaped" => t!("runner.status.reaped"),
        other => clean(other),
    }
}

fn is_terminal_run_status(status: &str) -> bool {
    matches!(status, "done" | "failed" | "reaped")
}

fn format_run_charge(row: &Value) -> String {
    if let Some(billed) = row.get("billedCents").and_then(Value::as_u64) {
        return euros(billed);
    }
    let estimated = row
        .get("estimatedChargeCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if estimated > 0 {
        t!("runner.runs.estimated_charge", amount = euros(estimated))
    } else {
        "-".to_owned()
    }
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
        ApiError::Unauthorized => {
            CliError::new(Code::NotSignedIn, t!("runner.error.session_refused"))
                .hint(t!("runner.error.login_hint"))
        }
        ApiError::NoAccount => CliError::new(Code::NotSignedIn, t!("runner.error.no_account")),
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

fn refusal_from_reply(reply: &Reply, install_url: &str) -> CliError {
    let code = text(&reply.body, "code");
    let raw_msg = text(&reply.body, "message");
    let base_msg = if raw_msg.is_empty() {
        t!("runner.error.http_refused", status = reply.status)
    } else if code.is_empty() {
        clean(raw_msg)
    } else {
        format!("{} ({})", clean(raw_msg), clean(code))
    };
    let err = CliError::new(Code::Failed, base_msg);
    match code {
        "device_flow_disabled" => err.hint(t!(
            "runner.error.device_flow_disabled_hint",
            url = dashboard_url("/user/runner")
        )),
        "github_unavailable" => err.hint(t!("runner.error.github_unavailable_hint")),
        "device_session_expired" | "verification_ticket_expired" | "invalid_device_session" => {
            err.hint(t!("runner.link.retry_hint"))
        }
        "installation_not_verified" | "invalid_verification_ticket" => {
            err.hint(t!("runner.link.install_app_hint", url = install_url))
        }
        "installation_already_linked" => err.hint(t!(
            "runner.error.already_linked_other_hint",
            url = dashboard_url("/user/support")
        )),
        "installation_not_linked" => err.hint(t!("runner.installations.hint_list")),
        _ if reply.status >= 500 => err.hint(t!(
            "runner.error.support_hint",
            url = dashboard_url("/user/support")
        )),
        _ => err,
    }
}

fn sanitize_catalog_entry(entry: &Value) -> Value {
    let rate_cents = entry
        .get("rateCentsPerMinute")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let eur_per_min = u32::try_from(rate_cents).map_or(0.0, |c| f64::from(c) / 100.0);
    let price_id = text(entry, "priceId");
    json!({
        "size": entry.get("size").and_then(Value::as_u64).unwrap_or(0),
        "priceId": price_id,
        "vcpu": entry.get("vcpu").and_then(Value::as_u64).unwrap_or(0),
        "ramMib": entry.get("ramMib").and_then(Value::as_u64).unwrap_or(0),
        "diskGib": entry.get("diskGib").and_then(Value::as_u64).unwrap_or(0),
        "rateCentsPerMinute": rate_cents,
        "eurPerMinute": eur_per_min,
        "runsOn": ["self-hosted", price_id],
    })
}

fn sanitize_installation_entry(entry: &Value) -> Value {
    json!({
        "installationId": entry.get("installationId").and_then(Value::as_u64).unwrap_or(0),
        "createdAt": text(entry, "createdAt"),
        "updatedAt": text(entry, "updatedAt"),
    })
}

fn sanitize_overview_json(raw: &Value) -> Value {
    let data = raw.get("data").unwrap_or(raw);
    let limits = data.get("limits").unwrap_or(&Value::Null);
    let usage = data.get("usage").unwrap_or(&Value::Null);
    let installations: Vec<Value> = data
        .get("installations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(sanitize_installation_entry)
        .collect();
    let catalog: Vec<Value> = data
        .get("catalog")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(sanitize_catalog_entry)
        .collect();
    let install_url = checked_public_url(
        text(data, "githubAppInstallUrl"),
        DEFAULT_GITHUB_APP_INSTALL_URL,
    );
    json!({
        "currency": "eur",
        "trustTier": text(data, "trustTier"),
        "balanceCents": data.get("balanceCents").and_then(Value::as_i64).unwrap_or(0),
        "availableBalanceCents": data.get("availableBalanceCents").and_then(Value::as_u64).unwrap_or(0),
        "limits": {
            "concurrentRunners": limits.get("concurrentRunners").and_then(Value::as_u64).unwrap_or(0),
            "maxRunMinutes": limits.get("maxRunMinutes").and_then(Value::as_u64).unwrap_or(0),
            "minutesPer24h": limits.get("minutesPer24h").and_then(Value::as_u64).unwrap_or(0),
        },
        "usage": {
            "activeRunners": usage.get("activeRunners").and_then(Value::as_u64).unwrap_or(0),
            "minutesInWindow": usage.get("minutesInWindow").and_then(Value::as_u64).unwrap_or(0),
            "unbilledCents": usage.get("unbilledCents").and_then(Value::as_u64).unwrap_or(0),
        },
        "installations": installations,
        "catalog": catalog,
        "githubAppInstallUrl": install_url,
    })
}

fn sanitize_run_json(row: &Value) -> Value {
    let mut out = Map::new();
    for field in PUBLIC_RUN_FIELDS {
        if let Some(value) = row.get(*field) {
            out.insert((*field).to_owned(), value.clone());
        }
    }
    Value::Object(out)
}

// ------------------------------------------------- subcommand handlers

async fn run_overview<B: RunnerBackend>(backend: &B, json: bool) -> Result<Outcome, CliError> {
    let raw = backend.overview().await.map_err(classify_read_error)?;
    let clean_json = sanitize_overview_json(&raw);
    if json {
        crate::print_json(&clean_json);
        return Ok(Outcome::Done(String::new()));
    }

    let available = clean_json["availableBalanceCents"].as_u64().unwrap_or(0);
    let balance = clean_json["balanceCents"].as_i64().unwrap_or(0);
    let reserved = clean_json["usage"]["unbilledCents"].as_u64().unwrap_or(0);
    let active_runners = clean_json["usage"]["activeRunners"].as_u64().unwrap_or(0);
    let concurrent_limit = clean_json["limits"]["concurrentRunners"]
        .as_u64()
        .unwrap_or(0);
    let minutes_used = clean_json["usage"]["minutesInWindow"].as_u64().unwrap_or(0);
    let minutes_limit = clean_json["limits"]["minutesPer24h"].as_u64().unwrap_or(0);
    let max_run_min = clean_json["limits"]["maxRunMinutes"].as_u64().unwrap_or(0);
    let installations = clean_json["installations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let install_summary = if installations.is_empty() {
        t!("runner.overview.no_installations")
    } else {
        let ids: Vec<String> = installations
            .iter()
            .filter_map(|i| i.get("installationId").and_then(Value::as_u64))
            .map(|id| format!("#{id}"))
            .collect();
        format!("{} ({})", installations.len(), ids.join(", "))
    };

    let rows = vec![
        (
            t!("runner.label.available_credit"),
            t!(
                "runner.overview.credit_line",
                available = euros(available),
                total = euros_signed(balance),
                reserved = euros(reserved)
            ),
        ),
        (
            t!("runner.label.trust_tier"),
            trust_tier_display(text(&clean_json, "trustTier")),
        ),
        (
            t!("runner.label.active_runners"),
            format!("{active_runners} / {concurrent_limit}"),
        ),
        (
            t!("runner.label.minutes_24h"),
            t!(
                "runner.overview.minutes_line",
                used = minutes_used,
                limit = minutes_limit
            ),
        ),
        (
            t!("runner.label.max_run"),
            t!("runner.overview.max_run_line", minutes = max_run_min),
        ),
        (t!("runner.label.installations"), install_summary),
    ];

    let mut out = fields(&rows);
    if installations.is_empty() {
        let install_url = text(&clean_json, "githubAppInstallUrl");
        out.push_str("\n\n");
        out.push_str(&t!("runner.overview.setup_hint", url = clean(install_url)));
    }
    Ok(Outcome::Done(out))
}

async fn run_catalog<B: RunnerBackend>(backend: &B, json: bool) -> Result<Outcome, CliError> {
    let raw = backend.overview().await.map_err(classify_read_error)?;
    let clean_overview = sanitize_overview_json(&raw);
    let catalog = clean_overview["catalog"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let limits = clean_overview["limits"].clone();
    if json {
        crate::print_json(&json!({
            "currency": "eur",
            "limits": limits,
            "catalog": catalog,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if catalog.is_empty() {
        return Ok(Outcome::Done(t!("runner.catalog.empty")));
    }
    let mut rows = vec![vec![
        t!("runner.table.label"),
        t!("runner.table.vcpu"),
        t!("runner.table.ram"),
        t!("runner.table.ssd"),
        t!("runner.table.rate"),
        t!("runner.table.workflow"),
    ]];
    for entry in &catalog {
        let label = clean(text(entry, "priceId"));
        let vcpu = entry.get("vcpu").and_then(Value::as_u64).unwrap_or(0);
        let ram = entry.get("ramMib").and_then(Value::as_u64).unwrap_or(0);
        let disk = entry.get("diskGib").and_then(Value::as_u64).unwrap_or(0);
        let cents = entry
            .get("rateCentsPerMinute")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        rows.push(vec![
            label.clone(),
            format!("{vcpu} vCPU"),
            format_ram_mib(ram),
            format!("{disk} GiB"),
            t!("runner.catalog.per_minute", rate = euros(cents)),
            format!("runs-on: [self-hosted, {label}]"),
        ]);
    }
    let max_run = limits
        .get("maxRunMinutes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut out = table(&rows);
    out.push_str("\n\n");
    out.push_str(&t!("runner.catalog.footer", max_minutes = max_run));
    Ok(Outcome::Done(out))
}

async fn run_installations<B: RunnerBackend>(backend: &B, json: bool) -> Result<Outcome, CliError> {
    let raw = backend.overview().await.map_err(classify_read_error)?;
    let clean_overview = sanitize_overview_json(&raw);
    let installations = clean_overview["installations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let install_url = clean_overview["githubAppInstallUrl"]
        .as_str()
        .unwrap_or(DEFAULT_GITHUB_APP_INSTALL_URL)
        .to_owned();
    if json {
        crate::print_json(&json!({
            "githubAppInstallUrl": install_url,
            "installations": installations,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if installations.is_empty() {
        return Ok(Outcome::Done(t!(
            "runner.installations.empty",
            url = clean(&install_url)
        )));
    }
    let mut rows = vec![vec![
        t!("runner.table.installation_id"),
        t!("runner.table.linked_at"),
        t!("runner.table.updated_at"),
    ]];
    for item in &installations {
        let id = item
            .get("installationId")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        rows.push(vec![
            id.to_string(),
            clean(text(item, "createdAt")),
            clean(text(item, "updatedAt")),
        ]);
    }
    Ok(Outcome::Done(table(&rows)))
}

fn parse_verified_installations(data: &Value) -> Vec<VerifiedInstallation> {
    data.get("installations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let installation_id = item.get("installationId").and_then(Value::as_u64)?;
            if !(1..=MAX_INSTALLATION_ID).contains(&installation_id) {
                return None;
            }
            Some(VerifiedInstallation {
                installation_id,
                account_login: text(item, "accountLogin").to_owned(),
                account_type: text(item, "accountType").to_owned(),
                repository_selection: text(item, "repositorySelection").to_owned(),
                suspended: item
                    .get("suspended")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

fn format_verified_options(items: &[VerifiedInstallation]) -> String {
    items
        .iter()
        .map(|v| {
            format!(
                "{} (--installation {})",
                clean(&v.account_login),
                v.installation_id
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

async fn poll_until_authorized<B: RunnerBackend>(
    backend: &B,
    device_session_token: &str,
    expires_in_secs: u64,
    initial_interval_secs: u64,
    install_url: &str,
) -> Result<(String, Vec<VerifiedInstallation>), CliError> {
    const MIN_DEVICE_POLL_SECS: u64 = 5;
    const MAX_DEVICE_POLL_SECS: u64 = 60;
    let max_wait = Duration::from_secs(expires_in_secs.clamp(10, 1800));
    let mut interval_secs = initial_interval_secs.clamp(MIN_DEVICE_POLL_SECS, MAX_DEVICE_POLL_SECS);
    let mut waited = Duration::ZERO;
    let mut transient_failures: u32 = 0;

    loop {
        let pause = Duration::from_secs(interval_secs).min(max_wait.saturating_sub(waited));
        if pause.is_zero() {
            return Err(CliError::new(Code::Failed, t!("runner.link.expired"))
                .hint(t!("runner.link.retry_hint")));
        }
        backend.sleep(pause).await;
        waited += pause;

        match backend.poll_device(device_session_token).await {
            Ok(reply) if reply.status == 200 => {
                transient_failures = 0;
                let data = reply.body.get("data").unwrap_or(&reply.body);
                match text(data, "status") {
                    "pending" => {
                        if let Some(next) = data.get("intervalSeconds").and_then(Value::as_u64) {
                            interval_secs = next.clamp(MIN_DEVICE_POLL_SECS, MAX_DEVICE_POLL_SECS);
                        }
                    }
                    "slow_down" => {
                        let bumped = interval_secs.saturating_add(5);
                        let next = data
                            .get("intervalSeconds")
                            .and_then(Value::as_u64)
                            .unwrap_or(bumped)
                            .max(bumped);
                        interval_secs = next.clamp(MIN_DEVICE_POLL_SECS, MAX_DEVICE_POLL_SECS);
                    }
                    "denied" => {
                        return Err(CliError::new(Code::Failed, t!("runner.link.denied")));
                    }
                    "authorized" => {
                        let ticket = text(data, "verificationTicket").to_owned();
                        if ticket.is_empty() {
                            return Err(CliError::new(
                                Code::Failed,
                                t!("runner.error.malformed_device_reply"),
                            ));
                        }
                        let installations = parse_verified_installations(data);
                        return Ok((ticket, installations));
                    }
                    _ => {
                        return Err(CliError::new(
                            Code::Failed,
                            t!("runner.error.malformed_device_reply"),
                        ));
                    }
                }
            }
            Ok(reply) => return Err(refusal_from_reply(&reply, install_url)),
            Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
            Err(e) => {
                transient_failures += 1;
                if transient_failures >= MAX_TRANSIENT_POLL_FAILURES {
                    return Err(classify_read_error(e));
                }
            }
        }
    }
}

fn choose_installation<PickFn>(
    verified: &[VerifiedInstallation],
    already_linked: &BTreeSet<u64>,
    plan: &LinkPlan,
    json: bool,
    install_url: &str,
    pick: &mut PickFn,
) -> Result<VerifiedInstallation, CliError>
where
    PickFn: FnMut(&str, &[String], usize) -> Result<usize, CliError>,
{
    if verified.is_empty() {
        return Err(
            CliError::new(Code::Failed, t!("runner.link.no_installations"))
                .hint(t!("runner.link.install_app_hint", url = clean(install_url))),
        );
    }
    if let Some(wanted) = plan.installation_id {
        return verified
            .iter()
            .find(|v| v.installation_id == wanted)
            .cloned()
            .ok_or_else(|| {
                CliError::new(Code::Failed, t!("runner.link.not_in_verified", id = wanted)).hint(
                    t!(
                        "runner.link.verified_options_hint",
                        options = format_verified_options(verified)
                    ),
                )
            });
    }
    if verified.len() == 1 {
        return Ok(verified[0].clone());
    }

    let unlinked_active: Vec<&VerifiedInstallation> = verified
        .iter()
        .filter(|v| !already_linked.contains(&v.installation_id) && !v.suspended)
        .collect();
    if plan.yes || json || !plan.has_terminal {
        if unlinked_active.len() == 1 {
            return Ok(unlinked_active[0].clone());
        }
        return Err(usage(t!("runner.link.ambiguous")).hint(t!(
            "runner.link.verified_options_hint",
            options = format_verified_options(verified)
        )));
    }

    let default_idx = verified
        .iter()
        .position(|v| !already_linked.contains(&v.installation_id) && !v.suspended)
        .unwrap_or(0);
    let options: Vec<String> = verified
        .iter()
        .map(|v| {
            let mut tags = Vec::new();
            if already_linked.contains(&v.installation_id) {
                tags.push(t!("runner.link.tag_linked"));
            }
            if v.suspended {
                tags.push(t!("runner.link.tag_suspended"));
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            format!(
                "{} ({}, #{}, {}){}",
                clean(&v.account_login),
                clean(&v.account_type),
                v.installation_id,
                clean(&v.repository_selection),
                suffix
            )
        })
        .collect();
    let idx = pick(&t!("runner.link.pick_prompt"), &options, default_idx)?;
    verified
        .get(idx)
        .cloned()
        .ok_or_else(|| CliError::new(Code::Failed, t!("runner.link.not_linked")))
}

struct StartedDevice {
    token: String,
    uri: String,
    code: String,
    expires_in: u64,
    interval: u64,
}

fn parse_started_device(reply: &Reply, install_url: &str) -> Result<StartedDevice, CliError> {
    if reply.status != 200 {
        return Err(refusal_from_reply(reply, install_url));
    }
    let data = reply.body.get("data").unwrap_or(&reply.body);
    let token = text(data, "deviceSessionToken");
    let uri = text(data, "verificationUri");
    let code = text(data, "userCode");
    let expires_in = data
        .get("expiresInSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(900);
    let interval = data
        .get("intervalSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(5);
    if token.is_empty() || !is_valid_user_code(code) || !is_valid_github_url(uri) {
        return Err(CliError::new(
            Code::Failed,
            t!("runner.error.malformed_device_reply"),
        ));
    }
    Ok(StartedDevice {
        token: token.to_owned(),
        uri: uri.to_owned(),
        code: code.to_owned(),
        expires_in,
        interval,
    })
}

fn print_link_confirmation(chosen: &VerifiedInstallation) {
    let mut summary_rows = vec![
        (
            t!("runner.label.github_account"),
            format!(
                "{} ({})",
                clean(&chosen.account_login),
                clean(&chosen.account_type)
            ),
        ),
        (
            t!("runner.label.installation_id"),
            chosen.installation_id.to_string(),
        ),
        (
            t!("runner.label.repositories"),
            clean(&chosen.repository_selection),
        ),
    ];
    if chosen.suspended {
        summary_rows.push((t!("runner.label.note"), t!("runner.link.suspended_note")));
    }
    eprintln!(
        "{}\n{}",
        t!("runner.link.confirm_heading"),
        fields(&summary_rows)
    );
}

fn finish_link_outcome(json: bool, chosen: &VerifiedInstallation, reply: &Reply) -> Outcome {
    let link_data = reply.body.get("data").unwrap_or(&reply.body);
    let outcome = text(link_data, "outcome");
    let linked_id = link_data
        .get("installationId")
        .and_then(Value::as_u64)
        .unwrap_or(chosen.installation_id);

    if json {
        crate::print_json(&json!({
            "outcome": if outcome.is_empty() { "linked" } else { outcome },
            "installationId": linked_id,
            "accountLogin": chosen.account_login,
            "accountType": chosen.account_type,
            "repositorySelection": chosen.repository_selection,
            "suspended": chosen.suspended,
        }));
        return Outcome::Done(String::new());
    }

    let msg = if outcome == "unchanged" {
        t!(
            "runner.link.already_linked_same",
            id = linked_id,
            account = clean(&chosen.account_login)
        )
    } else {
        t!(
            "runner.link.done",
            id = linked_id,
            account = clean(&chosen.account_login)
        )
    };
    Outcome::Done(msg)
}

async fn run_link<B, ConfirmFn, PickFn>(
    backend: &B,
    json: bool,
    plan: LinkPlan,
    confirm: &mut ConfirmFn,
    pick: &mut PickFn,
) -> Result<Outcome, CliError>
where
    B: RunnerBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
    PickFn: FnMut(&str, &[String], usize) -> Result<usize, CliError>,
{
    let overview_raw = backend.overview().await.map_err(classify_read_error)?;
    let overview_clean = sanitize_overview_json(&overview_raw);
    let install_url = overview_clean["githubAppInstallUrl"]
        .as_str()
        .unwrap_or(DEFAULT_GITHUB_APP_INSTALL_URL)
        .to_owned();
    let already_linked: BTreeSet<u64> = overview_clean["installations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("installationId").and_then(Value::as_u64))
        .collect();

    let start_reply = backend.start_device().await.map_err(classify_read_error)?;
    let started = parse_started_device(&start_reply, &install_url)?;
    backend.present_device(json, plan.no_browser, &started.uri, &started.code);

    let (verification_ticket, verified) = poll_until_authorized(
        backend,
        &started.token,
        started.expires_in,
        started.interval,
        &install_url,
    )
    .await?;

    let chosen = choose_installation(&verified, &already_linked, &plan, json, &install_url, pick)?;
    if !plan.yes && !json {
        print_link_confirmation(&chosen);
    }
    confirm(plan.yes, &t!("runner.link.not_linked"))?;

    let link_reply = backend
        .link(chosen.installation_id, &verification_ticket)
        .await
        .map_err(classify_read_error)?;
    if link_reply.status != 200 {
        return Err(refusal_from_reply(&link_reply, &install_url));
    }
    Ok(finish_link_outcome(json, &chosen, &link_reply))
}

async fn run_unlink<B, ConfirmFn>(
    backend: &B,
    json: bool,
    installation_id: u64,
    yes: bool,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: RunnerBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    if !yes && !json {
        eprintln!(
            "{}",
            t!("runner.unlink.confirm_heading", id = installation_id)
        );
    }
    confirm(yes, &t!("runner.unlink.not_unlinked", id = installation_id))?;

    let reply = backend
        .unlink(installation_id)
        .await
        .map_err(classify_read_error)?;
    if reply.status != 200 {
        return Err(refusal_from_reply(&reply, DEFAULT_GITHUB_APP_INSTALL_URL));
    }
    let data = reply.body.get("data").unwrap_or(&reply.body);
    let unlinked_id = data
        .get("installationId")
        .and_then(Value::as_u64)
        .unwrap_or(installation_id);
    if json {
        crate::print_json(&json!({
            "outcome": "unlinked",
            "installationId": unlinked_id,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(t!("runner.unlink.done", id = unlinked_id)))
}

async fn run_runs<B: RunnerBackend>(
    backend: &B,
    json: bool,
    plan: &RunsPlan,
) -> Result<Outcome, CliError> {
    let raw = backend
        .runs(Some(plan.limit), plan.cursor)
        .await
        .map_err(classify_read_error)?;
    let data = raw.get("data").unwrap_or(&raw);
    let items: Vec<Value> = data
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|row| {
            plan.status
                .is_none_or(|wanted| text(row, "status") == wanted)
        })
        .map(sanitize_run_json)
        .collect();
    let next_cursor: Option<u32> = data
        .get("nextCursor")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=MAX_RUN_ID).contains(n));

    if json {
        crate::print_json(&json!({
            "items": items,
            "nextCursor": next_cursor,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if items.is_empty() {
        let mut empty = t!("runner.runs.empty");
        if let Some(cursor) = next_cursor {
            empty.push_str("\n\n");
            empty.push_str(&t!("runner.runs.next_page_hint", cursor));
        }
        return Ok(Outcome::Done(empty));
    }

    let mut rows = vec![vec![
        t!("runner.table.id"),
        t!("runner.table.repository"),
        t!("runner.table.label"),
        t!("runner.table.status"),
        t!("runner.table.minutes"),
        t!("runner.table.charge"),
        t!("runner.table.created_at"),
    ]];
    for row in &items {
        let id = row.get("id").and_then(Value::as_u64).unwrap_or(0);
        let minutes = row
            .get("jobMinutes")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |m| format!("{m}m"));
        rows.push(vec![
            id.to_string(),
            clean(text(row, "repositoryFullName")),
            clean(text(row, "priceId")),
            status_display(text(row, "status")),
            minutes,
            format_run_charge(row),
            clean(text(row, "createdAt")),
        ]);
    }
    let mut out = table(&rows);
    if let Some(cursor) = next_cursor {
        out.push_str("\n\n");
        out.push_str(&t!("runner.runs.next_page_hint", cursor));
    }
    Ok(Outcome::Done(out))
}

fn show_run_text(row: &Value) -> String {
    let id = row.get("id").and_then(Value::as_u64).unwrap_or(0);
    let install_id = row
        .get("installationId")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let trigger_job = row.get("triggerJobId").and_then(Value::as_u64).unwrap_or(0);
    let attempt = row.get("attempt").and_then(Value::as_u64).unwrap_or(1);
    let status = text(row, "status");

    let mut rows = vec![
        (t!("runner.label.id"), id.to_string()),
        (
            t!("runner.label.repository"),
            clean(text(row, "repositoryFullName")),
        ),
        (t!("runner.label.installation_id"), install_id.to_string()),
        (t!("runner.label.size"), clean(text(row, "priceId"))),
        (t!("runner.label.status"), status_display(status)),
        (t!("runner.label.github_job"), trigger_job.to_string()),
        (t!("runner.label.attempt"), attempt.to_string()),
    ];
    if let Some(exec_job) = row.get("executedJobId").and_then(Value::as_u64) {
        rows.push((t!("runner.label.executed_job"), exec_job.to_string()));
    }
    if let Some(wait_reason) = row
        .get("waitReason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.wait_reason"), clean(wait_reason)));
    }
    if let Some(fail_reason) = row
        .get("failureReason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.failure_reason"), clean(fail_reason)));
    }
    if let Some(minutes) = row.get("jobMinutes").and_then(Value::as_u64) {
        rows.push((
            t!("runner.label.billable_minutes"),
            t!("runner.show.minutes_value", minutes),
        ));
    }
    rows.push((t!("runner.label.charge"), format_run_charge(row)));
    let created = text(row, "createdAt");
    if !created.is_empty() {
        rows.push((t!("runner.label.created_at"), clean(created)));
    }
    if let Some(started) = row
        .get("inProgressReceivedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.started_at"), clean(started)));
    }
    if let Some(completed) = row
        .get("completedReceivedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.completed_at"), clean(completed)));
    }
    fields(&rows)
}

async fn run_show<B: RunnerBackend>(backend: &B, json: bool, id: u32) -> Result<Outcome, CliError> {
    let Some(row) = backend.run_by_id(id).await.map_err(classify_read_error)? else {
        return Err(CliError::new(Code::Failed, t!("runner.show.not_found", id))
            .hint(t!("runner.show.hint_runs")));
    };
    if json {
        crate::print_json(&sanitize_run_json(&row));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(show_run_text(&row)))
}

fn terminal_run_outcome(
    json: bool,
    id: u32,
    status: &str,
    row: &Value,
) -> Option<Result<Outcome, CliError>> {
    match status {
        "done" => {
            if json {
                crate::print_json(&sanitize_run_json(row));
                return Some(Ok(Outcome::Done(String::new())));
            }
            let minutes = row.get("jobMinutes").and_then(Value::as_u64).unwrap_or(0);
            let charge = format_run_charge(row);
            Some(Ok(Outcome::Done(t!(
                "runner.wait.done",
                id,
                repo = clean(text(row, "repositoryFullName")),
                size = clean(text(row, "priceId")),
                minutes,
                charge
            ))))
        }
        "failed" | "reaped" => {
            let reason = row
                .get("failureReason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or_else(|| status_display(status), clean);
            Some(Err(CliError::new(
                Code::Failed,
                t!(
                    "runner.wait.ended_unsuccessfully",
                    id,
                    status = status_display(status),
                    reason
                ),
            )
            .details(sanitize_run_json(row))))
        }
        _ => None,
    }
}

async fn run_wait<B: RunnerBackend>(
    backend: &B,
    json: bool,
    id: u32,
    timeout_secs: u64,
) -> Result<Outcome, CliError> {
    let max_wait = Duration::from_secs(timeout_secs);
    let mut waited = Duration::ZERO;
    let mut transient_failures: u32 = 0;
    let mut last_status = String::new();
    let mut last_row: Option<Value> = None;

    loop {
        match backend.run_by_id(id).await {
            Ok(Some(row)) => {
                transient_failures = 0;
                let status = text(&row, "status").to_owned();
                if !json && status != last_status && !is_terminal_run_status(&status) {
                    eprintln!(
                        "{}",
                        t!(
                            "runner.wait.progress",
                            id,
                            repo = clean(text(&row, "repositoryFullName")),
                            status = status_display(&status)
                        )
                    );
                }
                last_status.clone_from(&status);
                if let Some(outcome) = terminal_run_outcome(json, id, &status, &row) {
                    return outcome;
                }
                last_row = Some(row);
                if waited >= max_wait {
                    return Err(wait_timeout_error(
                        id,
                        &last_status,
                        timeout_secs,
                        last_row.as_ref(),
                    ));
                }
            }
            Ok(None) => {
                if last_row.is_none() || waited >= Duration::from_secs(30) {
                    return Err(CliError::new(Code::Failed, t!("runner.show.not_found", id))
                        .hint(t!("runner.show.hint_runs")));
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

        let step = if waited < FAST_POLL_WINDOW {
            FAST_POLL_INTERVAL
        } else {
            SETTLED_POLL_INTERVAL
        };
        let pause = step.min(max_wait.saturating_sub(waited));
        if pause.is_zero() {
            return Err(wait_timeout_error(
                id,
                &last_status,
                timeout_secs,
                last_row.as_ref(),
            ));
        }
        backend.sleep(pause).await;
        waited += pause;
    }
}

fn wait_timeout_error(id: u32, status: &str, timeout_secs: u64, row: Option<&Value>) -> CliError {
    let err = CliError::new(
        Code::Failed,
        t!(
            "runner.wait.timeout",
            id,
            seconds = timeout_secs,
            status = status_display(status)
        ),
    )
    .hint(t!("runner.wait.timeout_hint", id));
    if let Some(row) = row {
        err.details(sanitize_run_json(row))
    } else {
        err
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::*;

    struct FakeBackend {
        overview: RefCell<VecDeque<Result<Value, ApiError>>>,
        runs: RefCell<VecDeque<Result<Value, ApiError>>>,
        by_id: RefCell<VecDeque<Result<Option<Value>, ApiError>>>,
        device_starts: RefCell<VecDeque<Result<Reply, ApiError>>>,
        device_polls: RefCell<VecDeque<Result<Reply, ApiError>>>,
        links: RefCell<VecDeque<Result<Reply, ApiError>>>,
        unlinks: RefCell<VecDeque<Result<Reply, ApiError>>>,
        presented: RefCell<Vec<(String, String)>>,
        linked_calls: RefCell<Vec<(u64, String)>>,
        unlinked_calls: RefCell<Vec<u64>>,
    }

    impl Default for FakeBackend {
        fn default() -> Self {
            Self {
                overview: RefCell::new(VecDeque::new()),
                runs: RefCell::new(VecDeque::new()),
                by_id: RefCell::new(VecDeque::new()),
                device_starts: RefCell::new(VecDeque::new()),
                device_polls: RefCell::new(VecDeque::new()),
                links: RefCell::new(VecDeque::new()),
                unlinks: RefCell::new(VecDeque::new()),
                presented: RefCell::new(Vec::new()),
                linked_calls: RefCell::new(Vec::new()),
                unlinked_calls: RefCell::new(Vec::new()),
            }
        }
    }

    #[allow(clippy::unused_async_trait_impl)]
    impl RunnerBackend for FakeBackend {
        async fn overview(&self) -> Result<Value, ApiError> {
            self.overview
                .borrow_mut()
                .pop_front()
                .expect("queued overview")
        }

        async fn runs(&self, _limit: Option<u32>, _cursor: Option<u32>) -> Result<Value, ApiError> {
            self.runs.borrow_mut().pop_front().expect("queued runs")
        }

        async fn run_by_id(&self, _id: u32) -> Result<Option<Value>, ApiError> {
            self.by_id
                .borrow_mut()
                .pop_front()
                .expect("queued run_by_id")
        }

        async fn start_device(&self) -> Result<Reply, ApiError> {
            self.device_starts
                .borrow_mut()
                .pop_front()
                .expect("queued start_device")
        }

        async fn poll_device(&self, _device_session_token: &str) -> Result<Reply, ApiError> {
            self.device_polls
                .borrow_mut()
                .pop_front()
                .expect("queued poll_device")
        }

        async fn link(
            &self,
            installation_id: u64,
            verification_ticket: &str,
        ) -> Result<Reply, ApiError> {
            self.linked_calls
                .borrow_mut()
                .push((installation_id, verification_ticket.to_owned()));
            self.links.borrow_mut().pop_front().expect("queued link")
        }

        async fn unlink(&self, installation_id: u64) -> Result<Reply, ApiError> {
            self.unlinked_calls.borrow_mut().push(installation_id);
            self.unlinks
                .borrow_mut()
                .pop_front()
                .expect("queued unlink")
        }

        fn present_device(
            &self,
            _json: bool,
            _no_browser: bool,
            verification_uri: &str,
            user_code: &str,
        ) {
            self.presented
                .borrow_mut()
                .push((verification_uri.to_owned(), user_code.to_owned()));
        }

        async fn sleep(&self, _duration: Duration) {}
    }

    fn sample_overview() -> Value {
        json!({
            "success": true,
            "message": "ok",
            "data": {
                "userId": 42,
                "trustTier": "established",
                "limits": {
                    "concurrentRunners": 8,
                    "maxRunMinutes": 360,
                    "minutesPer24h": 4320
                },
                "balanceCents": 2500,
                "availableBalanceCents": 2496,
                "usage": {
                    "activeRunners": 1,
                    "minutesInWindow": 18,
                    "unbilledCents": 4
                },
                "installations": [
                    {
                        "installationId": 123_996_215,
                        "createdAt": "2026-12-17T14:00:00Z",
                        "updatedAt": "2026-12-17T14:00:00Z"
                    }
                ],
                "catalog": [
                    {
                        "size": 2,
                        "priceId": "erpc-2cpu",
                        "vcpu": 2,
                        "ramMib": 4096,
                        "diskGib": 30,
                        "rateCentsPerMinute": 1
                    },
                    {
                        "size": 4,
                        "priceId": "erpc-4cpu",
                        "vcpu": 4,
                        "ramMib": 8192,
                        "diskGib": 40,
                        "rateCentsPerMinute": 2
                    },
                    {
                        "size": 8,
                        "priceId": "erpc-8cpu",
                        "vcpu": 8,
                        "ramMib": 16384,
                        "diskGib": 60,
                        "rateCentsPerMinute": 4
                    }
                ],
                "githubAppInstallUrl": "https://github.com/apps/erpc-runner"
            }
        })
    }

    fn sample_run(id: u32, status: &str, billed: Option<u64>) -> Value {
        json!({
            "id": id,
            "installationId": 123_996_215,
            "repositoryId": 999_001,
            "repositoryFullName": "octo-org/octo-repo",
            "size": 2,
            "priceId": "erpc-2cpu",
            "status": status,
            "waitReason": null,
            "failureReason": if status == "failed" { json!("vm_boot_failed") } else { Value::Null },
            "attempt": 1,
            "triggerJobId": 777_001,
            "executedJobId": 777_001,
            "inProgressReceivedAt": "2026-12-21T10:00:05Z",
            "completedReceivedAt": if status == "done" { json!("2026-12-21T10:00:42Z") } else { Value::Null },
            "jobMinutes": if status == "done" { json!(1) } else { Value::Null },
            "estimatedChargeCents": 1,
            "billedCents": billed,
            "createdAt": "2026-12-21T10:00:00Z",
            "updatedAt": "2026-12-21T10:00:42Z"
        })
    }

    #[test]
    fn prepare_rejects_bad_ids_and_missing_terminal_before_touching_session() {
        assert_eq!(
            prepare(Action::Show { id: 0 }, false).unwrap_err().code,
            Code::Usage
        );
        assert_eq!(
            prepare(Action::Show { id: -3 }, false).unwrap_err().code,
            Code::Usage
        );
        assert_eq!(
            prepare(
                Action::Runs(RunsArgs {
                    limit: 20,
                    cursor: Some(0),
                    status: None,
                }),
                false
            )
            .unwrap_err()
            .code,
            Code::Usage
        );
        assert_eq!(
            prepare(
                Action::Unlink {
                    installation_id: 0,
                    yes: true
                },
                false
            )
            .unwrap_err()
            .code,
            Code::Usage
        );
        assert_eq!(
            prepare(
                Action::Unlink {
                    installation_id: 123,
                    yes: false
                },
                false
            )
            .unwrap_err()
            .code,
            Code::NeedsTerminal
        );
        assert_eq!(
            prepare(
                Action::Link(LinkArgs {
                    installation: Some(-1),
                    no_browser: true,
                    yes: true,
                }),
                false
            )
            .unwrap_err()
            .code,
            Code::Usage
        );
        assert_eq!(
            prepare(
                Action::Link(LinkArgs {
                    installation: None,
                    no_browser: true,
                    yes: false,
                }),
                false
            )
            .unwrap_err()
            .code,
            Code::NeedsTerminal
        );
    }

    #[tokio::test]
    async fn overview_and_catalog_format_credit_limits_and_rates() {
        let backend = FakeBackend::default();
        backend
            .overview
            .borrow_mut()
            .push_back(Ok(sample_overview()));
        backend
            .overview
            .borrow_mut()
            .push_back(Ok(sample_overview()));

        let Outcome::Done(overview_text) = execute(
            &backend,
            false,
            Plan::Overview,
            |_, _| Ok(()),
            |_, _, _| Ok(0),
        )
        .await
        .expect("overview succeeds") else {
            panic!("expected Outcome::Done");
        };
        assert!(overview_text.contains("€24.96"), "{overview_text}");
        assert!(overview_text.contains("#123996215"), "{overview_text}");

        let Outcome::Done(catalog_text) = execute(
            &backend,
            false,
            Plan::Catalog,
            |_, _| Ok(()),
            |_, _, _| Ok(0),
        )
        .await
        .expect("catalog succeeds") else {
            panic!("expected Outcome::Done");
        };
        assert!(catalog_text.contains("erpc-2cpu"), "{catalog_text}");
        assert!(catalog_text.contains("4 GiB"), "{catalog_text}");
        assert!(catalog_text.contains("€0.01/min"), "{catalog_text}");
        assert!(
            catalog_text.contains("runs-on: [self-hosted, erpc-8cpu]"),
            "{catalog_text}"
        );
    }

    #[tokio::test]
    async fn link_completes_device_flow_and_links_verified_installation() {
        let backend = FakeBackend::default();
        backend
            .overview
            .borrow_mut()
            .push_back(Ok(sample_overview()));
        backend.device_starts.borrow_mut().push_back(Ok(Reply {
            status: 200,
            body: json!({
                "success": true,
                "data": {
                    "deviceSessionToken": "sealed_device_token_1234567890",
                    "userCode": "ABCD-1234",
                    "verificationUri": "https://github.com/login/device",
                    "expiresInSeconds": 600,
                    "intervalSeconds": 5
                }
            }),
        }));
        backend.device_polls.borrow_mut().push_back(Ok(Reply {
            status: 200,
            body: json!({
                "success": true,
                "data": {
                    "status": "pending",
                    "intervalSeconds": 5
                }
            }),
        }));
        backend.device_polls.borrow_mut().push_back(Ok(Reply {
            status: 200,
            body: json!({
                "success": true,
                "data": {
                    "status": "authorized",
                    "verificationTicket": "sealed_verify_ticket_1234567890",
                    "installations": [
                        {
                            "installationId": 123_996_215,
                            "accountLogin": "existing-user",
                            "accountType": "User",
                            "repositorySelection": "selected",
                            "suspended": false
                        },
                        {
                            "installationId": 987_654_321,
                            "accountLogin": "octo-org",
                            "accountType": "Organization",
                            "repositorySelection": "all",
                            "suspended": false
                        }
                    ]
                }
            }),
        }));
        backend.links.borrow_mut().push_back(Ok(Reply {
            status: 200,
            body: json!({
                "success": true,
                "data": {
                    "outcome": "linked",
                    "installationId": 987_654_321,
                    "userId": 42
                }
            }),
        }));

        let Outcome::Done(text) = execute(
            &backend,
            false,
            Plan::Link(LinkPlan {
                installation_id: None,
                no_browser: true,
                yes: true,
                has_terminal: false,
            }),
            |_, _| Ok(()),
            |_, _, _| Ok(0),
        )
        .await
        .expect("link succeeds") else {
            panic!("expected Outcome::Done");
        };

        assert_eq!(
            *backend.presented.borrow(),
            vec![(
                "https://github.com/login/device".to_owned(),
                "ABCD-1234".to_owned()
            )]
        );
        // Picks the single unlinked active installation automatically under --yes!
        assert_eq!(
            *backend.linked_calls.borrow(),
            vec![(987_654_321, "sealed_verify_ticket_1234567890".to_owned())]
        );
        assert!(text.contains("987654321"), "{text}");
        assert!(text.contains("octo-org"), "{text}");
    }

    #[tokio::test]
    async fn link_refuses_non_github_loopback_metacharacter_or_bidi_device_payloads() {
        let untrusted_host = format!("{}evil.example/device", "https://");
        let loopback_url = format!("{}127.0.0.1:9222/json", "http://");
        for (bad_uri, bad_code) in [
            (untrusted_host.as_str(), "ABCD-1234"),
            (loopback_url.as_str(), "ABCD-1234"),
            ("https://dashboard.erpc.global/en", "ABCD-1234"),
            ("https://github.com/login/device?a=1&b=2", "ABCD-1234"),
            ("https://github.com/login/device", "ABCD\u{202e}1234"),
            ("https://github.com/login/device", "ABCD 1234"),
        ] {
            let backend = FakeBackend::default();
            backend
                .overview
                .borrow_mut()
                .push_back(Ok(sample_overview()));
            backend.device_starts.borrow_mut().push_back(Ok(Reply {
                status: 200,
                body: json!({
                    "success": true,
                    "data": {
                        "deviceSessionToken": "sealed_device_token_1234567890",
                        "userCode": bad_code,
                        "verificationUri": bad_uri,
                        "expiresInSeconds": 600,
                        "intervalSeconds": 5
                    }
                }),
            }));

            let err = execute(
                &backend,
                false,
                Plan::Link(LinkPlan {
                    installation_id: None,
                    no_browser: true,
                    yes: true,
                    has_terminal: false,
                }),
                |_, _| Ok(()),
                |_, _, _| Ok(0),
            )
            .await
            .unwrap_err();
            assert_eq!(err.code, Code::Failed, "{bad_uri} / {bad_code}");
            assert!(backend.presented.borrow().is_empty());
        }
    }

    #[tokio::test]
    async fn wait_polls_through_running_to_done_and_reports_settled_charge() {
        let backend = FakeBackend::default();
        backend
            .by_id
            .borrow_mut()
            .push_back(Ok(Some(sample_run(77, "provisioning", None))));
        backend
            .by_id
            .borrow_mut()
            .push_back(Ok(Some(sample_run(77, "running", None))));
        backend
            .by_id
            .borrow_mut()
            .push_back(Ok(Some(sample_run(77, "done", Some(1)))));

        let Outcome::Done(done_text) = execute(
            &backend,
            false,
            Plan::Wait {
                id: 77,
                timeout_secs: 120,
            },
            |_, _| Ok(()),
            |_, _, _| Ok(0),
        )
        .await
        .expect("wait completes") else {
            panic!("expected Outcome::Done");
        };
        assert!(done_text.contains("77"), "{done_text}");
        assert!(done_text.contains("€0.01"), "{done_text}");
    }

    #[tokio::test]
    async fn wait_fails_with_run_details_when_execution_fails() {
        let backend = FakeBackend::default();
        backend
            .by_id
            .borrow_mut()
            .push_back(Ok(Some(sample_run(88, "failed", Some(0)))));

        let err = execute(
            &backend,
            false,
            Plan::Wait {
                id: 88,
                timeout_secs: 60,
            },
            |_, _| Ok(()),
            |_, _, _| Ok(0),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, Code::Failed);
        assert!(err.message.contains("vm_boot_failed"), "{}", err.message);
    }
}
