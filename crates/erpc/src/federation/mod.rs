// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc federation`: the account's federation rules, each of which lets
//! one GitHub Actions workflow of one repository exchange its identity
//! token for a short-lived ERPC credential, with caps on what it may use.
//!
//! Everything goes through [`erpc_api::federation`] with the session
//! `erpc login` holds. `create` also asks GitHub for the repository's ids,
//! anonymously ([`github`]). `setup` is `create` asked step by step
//! ([`setup`]).
//!
//! Every value is checked, and a command that needs a yes and has nobody
//! to give one is refused, before the session is read: a mistake costs
//! nothing and sends nothing. What comes back from the account or GitHub
//! is printed through [`clean`].

pub(crate) mod git;
pub(crate) mod github;
pub(crate) mod setup;

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use erpc_api::federation::{
    self as api, DEFAULT_TTL_SECONDS, Event, FederationError, MAX_CAP_TOKENS, MAX_EXCHANGES_LIMIT,
    MAX_TTL_SECONDS, MIN_TTL_SECONDS, NewRule, Rule, RuleChange, Runner, Scope,
};
use erpc_auth::AuthClient;
use secrecy::SecretString;

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::storage::clean;
use github::LookupError;
use setup::{SetupArgs, SetupPlan};

/// What `erpc federation` does.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Create a rule for one workflow of one repository, after showing it
    /// and asking.
    ///
    /// The repository's GitHub ids are read from GitHub's public API
    /// without any credential. A private repository is not found that way:
    /// give its ids with --repository-id and --repository-owner-id (`gh api
    /// repos/OWNER/REPO --jq '.id, .owner.id'` prints them).
    Create(Box<CreateArgs>),
    /// Make a rule step by step, then print the lines that use it in a
    /// workflow.
    ///
    /// Takes the repository from the remote of the repository you are in,
    /// asks which workflow file, branch and events a run may come from and
    /// how many weighted tokens a run and a month may use, shows the whole
    /// rule, and asks before it makes it. Then it prints the two commands
    /// that store the rule's id and your account's id as variables of the
    /// repository, and the lines that call the GitHub Action in the
    /// workflow. It edits no file. It needs a terminal: `erpc federation
    /// create` takes every value on the command line, and is the form for
    /// scripts.
    Setup(Box<SetupArgs>),
    /// The account's rules, newest first, revoked ones included.
    #[command(visible_alias = "ls")]
    List,
    /// Every field of one rule.
    Show {
        /// The rule's id, as `erpc federation list` shows it.
        id: String,
    },
    /// Change a rule's label, caps or credential lifetime.
    ///
    /// The repository, branches, workflows, events, environment and runner
    /// a rule matches cannot change. To change them, create a new rule with
    /// `erpc federation create` and revoke this one with `erpc federation
    /// revoke`.
    Update(UpdateArgs),
    /// Revoke a rule: no new credential is issued under it. It cannot be
    /// undone.
    Revoke {
        /// The rule's id, as `erpc federation list` shows it.
        id: String,
        /// Revoke without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// The exchanges made under a rule, issued and refused, newest first.
    Events {
        /// The rule's id, as `erpc federation list` shows it.
        id: String,
        /// How many to show: 1 to 100.
        #[arg(long, default_value_t = 20,
              value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_EXCHANGES_LIMIT)))]
        limit: u32,
        /// Start after this point: the cursor the previous page printed.
        #[arg(long)]
        cursor: Option<String>,
    },
}

/// What `erpc federation create` takes.
#[derive(Args)]
pub(crate) struct CreateArgs {
    /// The repository, as owner/repo.
    #[arg(long, value_name = "OWNER/REPO")]
    repo: String,
    /// A branch a run may be on: a name, or refs/heads/<name>. Repeat for
    /// more, up to 10. Tags are not taken.
    #[arg(long, value_name = "BRANCH", required = true)]
    branch: Vec<String>,
    /// A workflow file a run may come from:
    /// .github/workflows/<file>.yml or .yaml. Repeat for more, up to 10.
    #[arg(long, value_name = "PATH", required = true)]
    workflow: Vec<String>,
    /// An event a run may come from. Repeat for more.
    #[arg(long, value_enum, required = true)]
    event: Vec<EventArg>,
    /// What scope a credential issued under this rule carries.
    #[arg(long, value_enum, default_value_t = ScopeArg::AiMessages)]
    scope: ScopeArg,
    /// The worker app name to deploy (required when `--scope worker.deploy`).
    #[arg(long, value_name = "NAME")]
    app: Option<String>,
    /// The worker environment name to deploy (required when `--scope worker.deploy`).
    #[arg(long, value_name = "ENV")]
    env: Option<String>,
    /// The weighted tokens one run may use (required when `--scope ai.messages`).
    #[arg(long, value_name = "TOKENS", value_parser = cap_parser())]
    per_run_cap: Option<u64>,
    /// The weighted tokens the rule may use in a UTC calendar month (required
    /// when `--scope ai.messages`).
    #[arg(long, value_name = "TOKENS", value_parser = cap_parser())]
    monthly_cap: Option<u64>,
    /// A name to tell the rule by, up to 100 characters.
    #[arg(long)]
    label: Option<String>,
    /// The GitHub environment a run must be in.
    #[arg(long, value_name = "NAME")]
    environment: Option<String>,
    /// Where a run may run.
    #[arg(long, value_enum, default_value_t = RunnerArg::GithubHosted)]
    runner: RunnerArg,
    /// How long a credential lasts, in seconds: 300 to 3600.
    #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_TTL_SECONDS,
          value_parser = ttl_parser())]
    ttl: u32,
    /// The repository's GitHub id, for a repository GitHub does not show
    /// without signing in. Give it with --repository-owner-id.
    #[arg(long, value_name = "DIGITS", requires = "repository_owner_id")]
    repository_id: Option<String>,
    /// The id of the repository's owner on GitHub. Give it with
    /// --repository-id.
    #[arg(long, value_name = "DIGITS", requires = "repository_id")]
    repository_owner_id: Option<String>,
    /// Create without asking.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// What `erpc federation update` takes: at least one change.
#[derive(Args)]
#[command(group(
    ArgGroup::new("change")
        .required(true)
        .multiple(true)
        .args(["label", "clear_label", "per_run_cap", "monthly_cap", "ttl"])
))]
pub(crate) struct UpdateArgs {
    /// The rule's id, as `erpc federation list` shows it.
    id: String,
    /// A new label, up to 100 characters.
    #[arg(long, conflicts_with = "clear_label")]
    label: Option<String>,
    /// Remove the label.
    #[arg(long)]
    clear_label: bool,
    /// A new per-run cap, in weighted tokens.
    #[arg(long, value_name = "TOKENS", value_parser = cap_parser())]
    per_run_cap: Option<u64>,
    /// A new monthly cap, in weighted tokens.
    #[arg(long, value_name = "TOKENS", value_parser = cap_parser())]
    monthly_cap: Option<u64>,
    /// A new credential lifetime, in seconds: 300 to 3600.
    #[arg(long, value_name = "SECONDS", value_parser = ttl_parser())]
    ttl: Option<u32>,
}

/// An event, as the command line names it: GitHub's own names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum EventArg {
    /// A scheduled run.
    #[value(name = "schedule")]
    Schedule,
    /// A run started by hand.
    #[value(name = "workflow_dispatch")]
    WorkflowDispatch,
    /// A run started by a push.
    #[value(name = "push")]
    Push,
}

impl From<EventArg> for Event {
    fn from(event: EventArg) -> Self {
        match event {
            EventArg::Schedule => Self::Schedule,
            EventArg::WorkflowDispatch => Self::WorkflowDispatch,
            EventArg::Push => Self::Push,
        }
    }
}

/// The credential scope a rule issues, as the command line names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum ScopeArg {
    /// ERPC AI (`ai.messages`).
    #[default]
    #[value(name = "ai.messages")]
    AiMessages,
    /// Deploying one worker app environment (`worker.deploy`).
    #[value(name = "worker.deploy")]
    WorkerDeploy,
}

impl From<ScopeArg> for Scope {
    fn from(scope: ScopeArg) -> Self {
        match scope {
            ScopeArg::AiMessages => Self::AiMessages,
            ScopeArg::WorkerDeploy => Self::WorkerDeploy,
        }
    }
}

/// Where a run may run, as the command line names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum RunnerArg {
    /// Only on a runner GitHub hosts.
    #[value(name = "github-hosted", alias = "github_hosted")]
    GithubHosted,
    /// Only on an ERPC-managed runner.
    #[value(name = "erpc-runner", alias = "erpc_runner")]
    ErpcRunner,
    /// On any runner, self-hosted included.
    Any,
}

impl From<RunnerArg> for Runner {
    fn from(runner: RunnerArg) -> Self {
        match runner {
            RunnerArg::GithubHosted => Self::GithubHosted,
            RunnerArg::ErpcRunner => Self::ErpcRunner,
            RunnerArg::Any => Self::Any,
        }
    }
}

/// A cap: a whole number of tokens from 1 to 2^53 − 1, read as an integer.
pub(crate) fn cap_parser() -> clap::builder::RangedU64ValueParser<u64> {
    clap::value_parser!(u64).range(1..=MAX_CAP_TOKENS)
}

/// A credential lifetime in seconds.
fn ttl_parser() -> clap::builder::RangedI64ValueParser<u32> {
    clap::value_parser!(u32).range(i64::from(MIN_TTL_SECONDS)..=i64::from(MAX_TTL_SECONDS))
}

/// What a command will do, settled before the session is read.
#[derive(Debug, PartialEq)]
enum Plan {
    Create {
        rule: Box<NewRule>,
        /// The repository to look up on GitHub; `None` when its ids were
        /// given.
        look_up: Option<(String, String)>,
        yes: bool,
    },
    Setup(Box<SetupPlan>),
    List,
    Show(String),
    Update(String, RuleChange),
    Revoke(String, bool),
    Events(String, u32, Option<String>),
}

/// Runs `erpc federation`.
pub(crate) async fn run(json: bool, action: Action) -> Outcome {
    let plan = match prepare(action, json, crate::account::session::has_terminal()) {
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
    let result = match plan {
        Plan::Setup(plan) => return setup::run(&client, token, *plan).await,
        Plan::Create { rule, look_up, yes } => {
            create(&client, &token, json, *rule, look_up, yes).await
        }
        Plan::List => list(&client, &token, json).await,
        Plan::Show(id) => show(&client, &token, json, &id).await,
        Plan::Update(id, change) => update(&client, &token, json, &id, &change).await,
        Plan::Revoke(id, yes) => revoke(&client, &token, json, &id, yes).await,
        Plan::Events(id, limit, cursor) => {
            events(&client, &token, json, &id, limit, cursor.as_deref()).await
        }
    };
    result.unwrap_or_else(Outcome::from)
}

pub(crate) fn usage(message: impl Into<String>) -> CliError {
    CliError::new(Code::Usage, message)
}

fn checked_id(id: String) -> Result<String, CliError> {
    if api::is_rule_id(&id) {
        Ok(id)
    } else {
        Err(usage(format!(
            "{:?} is not a federation rule id: erpcfr_ and 26 of a-z and 2-7",
            clean(&id)
        ))
        .hint("`erpc federation list` shows the account's rules"))
    }
}

/// Refuses, before anything is read or sent, a command that would ask and
/// has nobody to answer.
fn can_ask(yes: bool, has_terminal: bool, refused: &str) -> Result<(), CliError> {
    if yes || has_terminal {
        return Ok(());
    }
    // The words `node_common::go_ahead` says the same refusal in.
    Err(
        CliError::new(Code::NeedsTerminal, t!("tui.picker.no_terminal", refused))
            .hint(t!("tui.picker.pass_yes")),
    )
}

/// Checks a command line and settles what it does: every refusal it can
/// make without the session is made here.
fn prepare(action: Action, json: bool, has_terminal: bool) -> Result<Plan, CliError> {
    match action {
        Action::Create(args) => prepare_create(*args, has_terminal),
        Action::Setup(args) => {
            setup::prepare(*args, json, has_terminal).map(|plan| Plan::Setup(Box::new(plan)))
        }
        Action::List => Ok(Plan::List),
        Action::Show { id } => Ok(Plan::Show(checked_id(id)?)),
        Action::Update(args) => {
            let id = checked_id(args.id)?;
            let label = if args.clear_label {
                Some(None)
            } else {
                args.label.map(Some)
            };
            let change = RuleChange {
                label,
                per_run_cap_tokens: args.per_run_cap,
                monthly_cap_tokens: args.monthly_cap,
                credential_ttl_seconds: args.ttl,
            };
            change.check().map_err(|e| usage(clean(&e.to_string())))?;
            Ok(Plan::Update(id, change))
        }
        Action::Revoke { id, yes } => {
            let id = checked_id(id)?;
            can_ask(yes, has_terminal, "the rule was not revoked")?;
            Ok(Plan::Revoke(id, yes))
        }
        Action::Events { id, limit, cursor } => {
            let id = checked_id(id)?;
            if let Some(cursor) = &cursor
                && !api::is_cursor(cursor)
            {
                return Err(usage(
                    "that is not a cursor the account gave: give the one the last page printed",
                ));
            }
            Ok(Plan::Events(id, limit, cursor))
        }
    }
}

fn prepare_create(args: CreateArgs, has_terminal: bool) -> Result<Plan, CliError> {
    let scope = Scope::from(args.scope);
    match scope {
        Scope::AiMessages => {
            if args.app.is_some() || args.env.is_some() {
                return Err(usage(
                    "--app and --env are only accepted with --scope worker.deploy",
                ));
            }
            if args.per_run_cap.is_none() || args.monthly_cap.is_none() {
                return Err(usage(
                    "--per-run-cap and --monthly-cap are required for --scope ai.messages",
                ));
            }
        }
        Scope::WorkerDeploy => {
            if args.per_run_cap.is_some() || args.monthly_cap.is_some() {
                return Err(usage(
                    "--per-run-cap and --monthly-cap are not accepted with --scope worker.deploy",
                ));
            }
            if args.app.is_none() || args.env.is_none() {
                return Err(usage(
                    "--app <NAME> and --env <ENV> are required for --scope worker.deploy",
                ));
            }
        }
    }
    let (owner, repo) = github::split_repo(&args.repo).map_err(usage)?;
    let look_up = Some((owner.to_owned(), repo.to_owned()));
    let refs = args
        .branch
        .iter()
        .map(|b| api::branch_ref(b))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| usage(clean(&e)))?;
    let (ids, look_up) = match (args.repository_id, args.repository_owner_id) {
        (Some(id), Some(owner_id)) => {
            for (flag, value) in [
                ("--repository-id", &id),
                ("--repository-owner-id", &owner_id),
            ] {
                if !api::is_github_id(value) {
                    return Err(usage(format!(
                        "{flag} {:?} is not a GitHub id: decimal digits, not starting with 0",
                        clean(value)
                    )));
                }
            }
            ((id, owner_id), None)
        }
        (None, None) => ((String::new(), String::new()), look_up),
        _ => {
            return Err(usage(
                "give --repository-id and --repository-owner-id together, or neither",
            ));
        }
    };
    let rule = NewRule {
        scope,
        label: args.label,
        repository_id: ids.0,
        repository_owner_id: ids.1,
        repository_display: args.repo,
        refs,
        workflow_paths: args.workflow,
        events: args.event.into_iter().map(Event::from).collect(),
        environment: args.environment,
        runner_environment: args.runner.into(),
        credential_ttl_seconds: args.ttl,
        per_run_cap_tokens: args.per_run_cap,
        monthly_cap_tokens: args.monthly_cap,
        worker_app_name: args.app,
        worker_env_name: args.env,
    };
    rule.check_without_ids()
        .map_err(|e| usage(clean(&e.to_string())))?;
    if look_up.is_none() {
        rule.check().map_err(|e| usage(clean(&e.to_string())))?;
    }
    can_ask(args.yes, has_terminal, "no federation rule was created")?;
    Ok(Plan::Create {
        rule: Box::new(rule),
        look_up,
        yes: args.yes,
    })
}

/// A refusal from the account as the operator should read it, with what
/// to do next. `id` is the rule asked about, when there is one.
pub(crate) fn refused(e: FederationError, id: Option<&str>) -> CliError {
    match e {
        FederationError::Api(erpc_api::ApiError::Unauthorized) => {
            CliError::new(Code::NotSignedIn, "the session was refused")
        }
        FederationError::Api(erpc_api::ApiError::Http(e)) => crate::cli::error::classify(&e),
        FederationError::Invalid(message) => usage(clean(&message)),
        FederationError::AccessTokenNotAllowed => CliError::new(Code::NotSignedIn, e.to_string()),
        FederationError::RuleNotFound => CliError::new(
            Code::Failed,
            id.map_or_else(
                || e.to_string(),
                |id| format!("this account has no federation rule {id}"),
            ),
        )
        .hint("`erpc federation list` shows the account's rules"),
        FederationError::UserNotFound => {
            CliError::new(Code::Failed, e.to_string()).hint("create one with `erpc signup`")
        }
        FederationError::RuleLimitReached => CliError::new(Code::Failed, e.to_string()).hint(
            "revoke one that is no longer used with `erpc federation revoke <id>`; `erpc \
             federation list` shows them",
        ),
        FederationError::RuleRevoked => CliError::new(Code::Failed, e.to_string())
            .hint("create a new rule with `erpc federation create` instead"),
        FederationError::Unavailable => {
            CliError::new(Code::Failed, e.to_string()).hint("try again in a few minutes")
        }
        other => CliError::new(Code::Failed, clean(&other.to_string())),
    }
}

/// The change that failed, for saying what it left.
#[derive(Debug, Clone, Copy)]
enum Change<'a> {
    /// `create`.
    Create,
    /// `update` of the rule with this id.
    Update(&'a str),
    /// `revoke` of the rule with this id.
    Revoke(&'a str),
}

/// What to do when a revoke may have happened.
const LOST_REVOKE: &str = "the rule may have been revoked before the answer was lost; running \
                           the same `erpc federation revoke` again is safe, and answers with the \
                           rule as it is";

/// Whether `e` is the account deciding not to make the change, so that
/// nothing was changed: a refusal with a code, a 400 with its message, a
/// 4xx, a session refused, or a request that was never sent. Everything
/// else (an answer that could not be read, a 503, any other 5xx, a request
/// whose answer never came) may come after the change was made.
pub(crate) fn deliberate(e: &FederationError) -> bool {
    match e {
        FederationError::Invalid(_)
        | FederationError::AccessTokenNotAllowed
        | FederationError::RuleNotFound
        | FederationError::UserNotFound
        | FederationError::RuleLimitReached
        | FederationError::AccountClosed
        | FederationError::RuleRevoked
        | FederationError::BadRequest(_)
        | FederationError::Api(erpc_api::ApiError::Unauthorized | erpc_api::ApiError::NoAccount) => {
            true
        }
        // Refused before it was sent (a destination the session may not
        // go to), unless the request went out and no answer came back.
        FederationError::Api(erpc_api::ApiError::Http(http)) => {
            crate::cli::error::classify(http).code != Code::Network
        }
        FederationError::Refused { status, .. }
        | FederationError::Api(erpc_api::ApiError::Status(status)) => (400..500).contains(status),
        _ => false,
    }
}

/// A failed change as the operator should read it: what the account said,
/// and what that left. A deliberate refusal ([`deliberate`]) left everything
/// as it was; anything else may have come after the change was made, so
/// the operator is told it may have happened and where to look, never that
/// it did not.
fn failed_change(e: FederationError, change: Change<'_>) -> CliError {
    if let (Change::Revoke(id), FederationError::RuleRevoked) = (change, &e) {
        return CliError::new(
            Code::Failed,
            format!("federation rule {id} is already revoked; nothing was changed"),
        );
    }
    let id = match change {
        Change::Create => None,
        Change::Update(id) | Change::Revoke(id) => Some(id),
    };
    let deliberate = deliberate(&e);
    let mut error = refused(e, id);
    let (unchanged, maybe, hint) = match change {
        Change::Create => (
            "no federation rule was created",
            "a federation rule may have been made",
            "check `erpc federation list`, which shows the account's rules, before running create \
             again"
                .to_owned(),
        ),
        Change::Update(id) => (
            "nothing was changed",
            "the change may have been applied",
            format!("`erpc federation show {id}` shows the rule as it is"),
        ),
        Change::Revoke(_) => (
            "the rule was not revoked",
            "the rule may have been revoked",
            LOST_REVOKE.to_owned(),
        ),
    };
    if deliberate {
        error.message = format!("{}; {unchanged}", error.message);
        error
    } else {
        error.message = format!("{}; {maybe}", error.message);
        error.hint(hint)
    }
}

/// A failed create as the operator should read it.
pub(crate) fn create_failed(e: FederationError) -> CliError {
    failed_change(e, Change::Create)
}

/// A failed GitHub lookup as the operator should read it.
pub(crate) fn lookup_failed(e: &LookupError, owner: &str, repo: &str) -> CliError {
    let read_ids = format!(
        "read them with `gh api repos/{owner}/{repo} --jq '.id, .owner.id'` and pass them with \
         --repository-id and --repository-owner-id"
    );
    match e {
        LookupError::NotFound(_) => CliError::new(Code::Failed, e.to_string()).hint(format!(
            "erpc asks GitHub without a credential, so a private repository's ids are given by \
             hand: {read_ids}"
        )),
        LookupError::Refused {
            status: 403 | 429, ..
        } => CliError::new(Code::Failed, e.to_string()).hint(format!(
            "GitHub takes 60 anonymous requests an hour from one address; try again later, \
                 or {read_ids}"
        )),
        LookupError::Transport(_) => CliError::new(Code::Network, e.to_string()),
        _ => CliError::new(Code::Failed, clean(&e.to_string())).hint(read_ids),
    }
}

fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Lines of `label  value`, the labels padded to one width.
fn fields(rows: &[(&str, String)]) -> String {
    let width = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    rows.iter()
        .map(|(k, v)| format!("  {k:<width$}  {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What `create` is about to ask the account for, from the very rule it
/// sends.
///
/// `typed` is the repository as given on the command line when its ids
/// were read from GitHub, `None` when the ids were given. When GitHub
/// answers that name with another (a renamed or moved repository), the
/// summary says so, and warns when the owner is another one.
pub(crate) fn summary(rule: &NewRule, typed: Option<&str>) -> String {
    let ids = format!(
        "id {}, owner id {}, {}",
        rule.repository_id,
        rule.repository_owner_id,
        if typed.is_some() {
            "read from GitHub"
        } else {
            "as given"
        }
    );
    let mut rows = vec![
        (
            "repository",
            format!("{} ({ids})", clean(&rule.repository_display)),
        ),
        ("branches", clean(&rule.refs.join(", "))),
        ("workflows", clean(&rule.workflow_paths.join(", "))),
        (
            "events",
            rule.events
                .iter()
                .map(|e| e.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        (
            "environment",
            rule.environment
                .as_deref()
                .map_or_else(|| "any (none required)".to_owned(), clean),
        ),
        ("runner", rule.runner_environment.as_str().to_owned()),
        (
            "credential",
            format!("lasts {} seconds", rule.credential_ttl_seconds),
        ),
    ];
    match rule.scope {
        Scope::AiMessages => {
            if let Some(per_run) = rule.per_run_cap_tokens {
                rows.push(("per-run cap", format!("{} tokens", thousands(per_run))));
            }
            if let Some(monthly) = rule.monthly_cap_tokens {
                rows.push(("monthly cap", format!("{} tokens", thousands(monthly))));
            }
        }
        Scope::WorkerDeploy => {
            rows.push(("scope", rule.scope.as_str().to_owned()));
            rows.push((
                "worker",
                format!(
                    "{} (env {})",
                    or_dash(rule.worker_app_name.as_deref()),
                    or_dash(rule.worker_env_name.as_deref())
                ),
            ));
        }
    }
    rows.push((
        "label",
        rule.label
            .as_deref()
            .map_or_else(|| "(none)".to_owned(), clean),
    ));
    let mut out = format!("Create a federation rule:\n{}", fields(&rows));
    if let Some(note) = typed.and_then(|t| renamed(t, &rule.repository_display)) {
        out.push('\n');
        out.push_str(&note);
    }
    out
}

/// What to say when GitHub answered `typed` with the repository `found`:
/// nothing when it is the same name (in any case), a note when only the
/// repository's name differs, a warning when the owner does.
fn renamed(typed: &str, found: &str) -> Option<String> {
    if typed.eq_ignore_ascii_case(found) {
        return None;
    }
    let (typed, found) = (clean(typed), clean(found));
    if other_owner(&typed, &found) {
        Some(format!(
            "warning: GitHub answers {typed} as {found}, a repository under another owner ({}). \
             The rule would match runs of {found} only: check it is the repository you mean \
             before you say yes",
            owner(&found)
        ))
    } else {
        Some(format!(
            "note: GitHub answers {typed} as {found}, its name now (renamed or moved); the rule is \
             made for {found}"
        ))
    }
}

/// The owner part of `owner/repo`.
fn owner(name: &str) -> &str {
    name.split_once('/').map_or(name, |(o, _)| o)
}

/// Whether GitHub answered `typed` with a repository under another owner.
fn other_owner(typed: &str, found: &str) -> bool {
    !owner(typed).eq_ignore_ascii_case(owner(found))
}

/// Refuses a create with `--yes` that GitHub answered with a repository
/// under another owner than the one named: nobody would see the warning
/// and say yes to it. `typed` is the name given, when the ids were looked
/// up. A run that asks shows the warning and asks instead.
fn refuse_moved(typed: Option<&str>, found: &str, yes: bool) -> Result<(), CliError> {
    match typed {
        Some(typed) if yes && other_owner(typed, found) => Err(CliError::new(
            Code::Failed,
            format!(
                "GitHub answers {} as {}, a repository under another owner; no federation rule \
                 was created",
                clean(typed),
                clean(found)
            ),
        )
        .hint(format!(
            "if {} is the repository you mean, run it again with --repo {}",
            clean(found),
            clean(found)
        ))),
        _ => Ok(()),
    }
}

async fn create(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    mut rule: NewRule,
    look_up: Option<(String, String)>,
    yes: bool,
) -> Result<Outcome, CliError> {
    let typed = look_up.is_some().then(|| rule.repository_display.clone());
    if let Some((owner, repo)) = look_up {
        let found = github::lookup(&owner, &repo)
            .await
            .map_err(|e| lookup_failed(&e, &owner, &repo))?;
        rule.repository_id = found.id;
        rule.repository_owner_id = found.owner_id;
        rule.repository_display = found.full_name;
    }
    rule.check().map_err(|e| refused(e, None))?;
    refuse_moved(typed.as_deref(), &rule.repository_display, yes)?;
    if !json || !yes {
        crate::cli::interrupt::say(&summary(&rule, typed.as_deref()));
    }
    crate::node::common::go_ahead(yes, "no federation rule was created")?;
    let made = send(client, token, &rule).await?;
    if json {
        crate::print_json(&serde_json::to_value(&made).unwrap_or_default());
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(created_text(&made)))
}

/// Asks the account to make `rule`, and says what a failure left.
pub(crate) async fn send(
    client: &AuthClient,
    token: &SecretString,
    rule: &NewRule,
) -> Result<Rule, CliError> {
    api::create(client, token, rule)
        .await
        .map_err(|e| failed_change(e, Change::Create))
}

fn created_text(rule: &Rule) -> String {
    let id = clean(&rule.id);
    let organization = clean(&rule.organization_id);
    format!(
        "Created federation rule {id} for {}.\n  rule id          {id}\n  organization id  \
         {organization}\n\nNeither is a secret. A workflow sends the two together with its GitHub \
         identity token when it exchanges that token for an ERPC credential.",
        clean(&rule.repository_display)
    )
}

/// `text` cut to `max` characters, with `…` when it was longer.
fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Rows of cells as columns, each padded to its widest cell.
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
                    let pad = widths[c] - console::measure_text_width(cell) + 2;
                    line.push_str(&" ".repeat(pad));
                }
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn or_dash(value: Option<&str>) -> String {
    value.map_or_else(|| "-".to_owned(), clean)
}

fn list_text(rules: &[Rule]) -> String {
    if rules.is_empty() {
        return "No federation rules in this account.\n  Create one with `erpc federation create`."
            .to_owned();
    }
    let mut rows = vec![
        [
            "ID",
            "LABEL",
            "REPOSITORY",
            "SCOPE",
            "STATUS",
            "PER RUN",
            "MONTHLY",
            "LAST EXCHANGE",
        ]
        .map(str::to_owned)
        .to_vec(),
    ];
    for rule in rules {
        let scope_cell = match (&rule.worker_app_name, &rule.worker_env_name) {
            (Some(app), Some(env)) => {
                format!("{} ({}/{})", joined(&rule.scopes), clean(app), clean(env))
            }
            _ => joined(&rule.scopes),
        };
        rows.push(vec![
            clean(&rule.id),
            cut(&or_dash(rule.label.as_deref()), 24),
            clean(&rule.repository_display),
            scope_cell,
            clean(&rule.status),
            rule.per_run_cap_tokens
                .map_or_else(|| "-".to_owned(), thousands),
            rule.monthly_cap_tokens
                .map_or_else(|| "-".to_owned(), thousands),
            rule.last_exchange_at
                .as_deref()
                .map_or_else(|| "never".to_owned(), clean),
        ]);
    }
    table(&rows)
}

async fn list(client: &AuthClient, token: &SecretString, json: bool) -> Result<Outcome, CliError> {
    let rules = api::list(client, token)
        .await
        .map_err(|e| refused(e, None))?;
    if json {
        crate::print_json(&serde_json::to_value(&rules).unwrap_or_default());
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(list_text(&rules)))
}

fn joined(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_owned()
    } else {
        clean(&items.join(", "))
    }
}

fn show_text(rule: &Rule) -> String {
    let mut rows = vec![
        ("id", clean(&rule.id)),
        ("status", clean(&rule.status)),
        ("label", or_dash(rule.label.as_deref())),
        (
            "repository",
            format!(
                "{} (id {}, owner id {})",
                clean(&rule.repository_display),
                clean(&rule.repository_id),
                clean(&rule.repository_owner_id)
            ),
        ),
        ("branches", joined(&rule.refs)),
        ("workflows", joined(&rule.workflow_paths)),
        ("events", joined(&rule.events)),
        (
            "environment",
            rule.environment
                .as_deref()
                .map_or_else(|| "any (none required)".to_owned(), clean),
        ),
        ("runner", clean(&rule.runner_environment)),
        (
            "credential",
            format!("lasts {} seconds", rule.credential_ttl_seconds),
        ),
    ];
    if rule.worker_app_name.is_some() || rule.worker_env_name.is_some() {
        rows.push(("worker app", or_dash(rule.worker_app_name.as_deref())));
        rows.push(("worker env", or_dash(rule.worker_env_name.as_deref())));
    }
    if let Some(per_run) = rule.per_run_cap_tokens {
        rows.push(("per-run cap", format!("{} tokens", thousands(per_run))));
    }
    if let Some(monthly) = rule.monthly_cap_tokens {
        rows.push(("monthly cap", format!("{} tokens", thousands(monthly))));
    }
    rows.extend([
        ("organization id", clean(&rule.organization_id)),
        ("provider", clean(&rule.provider)),
        ("scopes", joined(&rule.scopes)),
        ("created", clean(&rule.created_at)),
        ("updated", clean(&rule.updated_at)),
        ("revoked", or_dash(rule.revoked_at.as_deref())),
        (
            "last exchange",
            rule.last_exchange_at
                .as_deref()
                .map_or_else(|| "never".to_owned(), clean),
        ),
    ]);
    fields(&rows)
}

fn rule_outcome(json: bool, rule: &Rule, text: String) -> Outcome {
    if json {
        crate::print_json(&serde_json::to_value(rule).unwrap_or_default());
        return Outcome::Done(String::new());
    }
    Outcome::Done(text)
}

async fn show(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
) -> Result<Outcome, CliError> {
    let rule = api::get(client, token, id)
        .await
        .map_err(|e| refused(e, Some(id)))?;
    Ok(rule_outcome(json, &rule, show_text(&rule)))
}

async fn update(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
    change: &RuleChange,
) -> Result<Outcome, CliError> {
    let rule = api::update(client, token, id, change)
        .await
        .map_err(|e| failed_change(e, Change::Update(id)))?;
    let text = format!("Changed federation rule {id}.\n{}", show_text(&rule));
    Ok(rule_outcome(json, &rule, text))
}

async fn revoke(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
    yes: bool,
) -> Result<Outcome, CliError> {
    if !yes {
        let rule = api::get(client, token, id)
            .await
            .map_err(|e| refused(e, Some(id)))?;
        crate::cli::interrupt::say(&format!(
            "Revoke federation rule {id} ({}{}), now {}. No new credential is issued under it, \
             and it cannot be undone.",
            clean(&rule.repository_display),
            rule.label
                .as_deref()
                .map_or_else(String::new, |l| format!(", {}", clean(l))),
            clean(&rule.status)
        ));
    }
    crate::node::common::go_ahead(yes, "the rule was not revoked")?;
    let rule = api::revoke(client, token, id)
        .await
        .map_err(|e| failed_change(e, Change::Revoke(id)))?;
    let text = format!("Revoked federation rule {id}.");
    Ok(rule_outcome(json, &rule, text))
}

fn events_text(id: &str, page: &api::ExchangePage, after_cursor: bool) -> String {
    if page.items.is_empty() {
        return if after_cursor {
            "No more exchanges.".to_owned()
        } else {
            "No exchanges under this rule yet.".to_owned()
        };
    }
    let mut rows = vec![
        ["CREATED", "OUTCOME", "REASON", "EVENT", "REF", "RUN", "SHA"]
            .map(str::to_owned)
            .to_vec(),
    ];
    for x in &page.items {
        let run = match (&x.run_id, x.run_attempt) {
            (Some(run), Some(attempt)) => format!("{}#{attempt}", clean(run)),
            (Some(run), None) => clean(run),
            (None, _) => "-".to_owned(),
        };
        rows.push(vec![
            clean(&x.created_at),
            clean(&x.outcome),
            or_dash(x.reason.as_deref()),
            or_dash(x.event_name.as_deref()),
            or_dash(x.git_ref.as_deref()),
            run,
            x.sha
                .as_deref()
                .map_or_else(|| "-".to_owned(), |s| cut(&clean(s), 12)),
        ]);
    }
    let mut out = table(&rows);
    if let Some(next) = &page.next_cursor {
        out.push_str("\n\nMore: erpc federation events ");
        out.push_str(id);
        out.push_str(" --cursor ");
        out.push_str(&clean(next));
    }
    out
}

async fn events(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
    limit: u32,
    cursor: Option<&str>,
) -> Result<Outcome, CliError> {
    let page = api::exchanges(client, token, id, Some(limit), cursor)
        .await
        .map_err(|e| refused(e, Some(id)))?;
    if json {
        crate::print_json(&serde_json::to_value(&page).unwrap_or_default());
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(events_text(id, &page, cursor.is_some())))
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use erpc_api::federation::{Event, MAX_CAP_TOKENS, Rule, RuleChange, Runner};

    use super::{Plan, prepare};
    use crate::cli::error::Code;

    const ID: &str = "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn action(args: &[&str]) -> Result<super::Action, clap::Error> {
        let mut line = vec!["erpc", "federation"];
        line.extend_from_slice(args);
        match crate::Cli::try_parse_from(line)?.command {
            Some(crate::Command::Federation { action }) => Ok(action),
            _ => panic!("not a federation command"),
        }
    }

    fn plan(args: &[&str], has_terminal: bool) -> Result<Plan, Code> {
        prepare(action(args).expect("parses"), false, has_terminal).map_err(|e| e.code)
    }

    const CREATE: &[&str] = &[
        "create",
        "--repo",
        "elsoul/erpc-cli",
        "--branch",
        "main",
        "--workflow",
        ".github/workflows/maintenance-agent-dependency-prs.yml",
        "--event",
        "schedule",
        "--event",
        "workflow_dispatch",
        "--per-run-cap",
        "2000000",
        "--monthly-cap",
        "20000000",
    ];

    fn create_with(extra: &[&str]) -> Vec<&'static str> {
        let mut args = CREATE.to_vec();
        for e in extra {
            args.push(Box::leak(e.to_string().into_boxed_str()));
        }
        args
    }

    #[test]
    fn the_example_command_line_is_the_rule_it_sends() {
        let Ok(Plan::Create { rule, look_up, yes }) = plan(CREATE, true) else {
            panic!("a create");
        };
        assert!(!yes);
        assert_eq!(
            look_up,
            Some(("elsoul".to_owned(), "erpc-cli".to_owned())),
            "the ids are looked up"
        );
        assert_eq!(rule.refs, ["refs/heads/main"]);
        assert_eq!(
            rule.workflow_paths,
            [".github/workflows/maintenance-agent-dependency-prs.yml"]
        );
        assert_eq!(rule.events, [Event::Schedule, Event::WorkflowDispatch]);
        assert_eq!(rule.per_run_cap_tokens, Some(2_000_000));
        assert_eq!(rule.monthly_cap_tokens, Some(20_000_000));
        assert_eq!(rule.credential_ttl_seconds, 900);
        assert_eq!(rule.runner_environment, Runner::GithubHosted);
        assert_eq!(rule.label, None);
        assert_eq!(rule.environment, None);
    }

    #[test]
    fn a_private_repository_is_created_from_the_ids_given_without_a_lookup() {
        let args = create_with(&[
            "--repository-id",
            "123456",
            "--repository-owner-id",
            "7890",
            "--runner",
            "any",
            "--ttl",
            "3600",
            "--yes",
        ]);
        let Ok(Plan::Create { rule, look_up, yes }) = plan(&args, false) else {
            panic!("a create");
        };
        assert_eq!(look_up, None);
        assert!(yes);
        assert_eq!(rule.repository_id, "123456");
        assert_eq!(rule.repository_owner_id, "7890");
        assert_eq!(rule.repository_display, "elsoul/erpc-cli");
        assert_eq!(rule.runner_environment, Runner::Any);
        assert_eq!(rule.credential_ttl_seconds, 3600);
        let body = serde_json::to_value(&rule).expect("serializes");
        assert_eq!(body["repositoryId"], "123456");
        assert_eq!(body["runnerEnvironment"], "any");
    }

    #[test]
    fn one_id_without_the_other_is_refused_by_the_command_line() {
        assert!(action(&create_with(&["--repository-id", "1"])).is_err());
        assert!(action(&create_with(&["--repository-owner-id", "1"])).is_err());
    }

    #[test]
    fn a_bad_value_is_a_usage_error_before_the_session_is_read() {
        for extra in [
            &["--repository-id", "0123", "--repository-owner-id", "1"][..],
            &["--label", ""],
            &["--environment", ""],
            &["--branch", "refs/tags/v1"],
            &["--branch", "main"],
            &[
                "--workflow",
                ".github/workflows/maintenance-agent-dependency-prs.yml",
            ],
            &["--event", "push", "--event", "push"],
        ] {
            assert_eq!(
                plan(&create_with(extra), true).err(),
                Some(Code::Usage),
                "{extra:?}"
            );
        }
        let mut bad_repo = CREATE.to_vec();
        bad_repo[2] = "octo-org/..";
        assert_eq!(plan(&bad_repo, true).err(), Some(Code::Usage));
        let mut bad_workflow = CREATE.to_vec();
        bad_workflow[6] = "maintenance.yml";
        assert_eq!(plan(&bad_workflow, true).err(), Some(Code::Usage));
    }

    #[test]
    fn caps_and_lifetimes_out_of_range_are_refused_by_the_command_line() {
        let with = |flag: &str, value: &str| {
            let mut args = CREATE.to_vec();
            let i = args.iter().position(|a| *a == flag);
            if let Some(i) = i {
                args[i + 1] = Box::leak(value.to_owned().into_boxed_str());
            } else {
                args.push(Box::leak(flag.to_owned().into_boxed_str()));
                args.push(Box::leak(value.to_owned().into_boxed_str()));
            }
            action(&args)
        };
        for (flag, value) in [
            ("--per-run-cap", "0"),
            ("--per-run-cap", "9007199254740992"),
            ("--per-run-cap", "1.5"),
            ("--per-run-cap", "1e6"),
            ("--per-run-cap", "-1"),
            ("--monthly-cap", "18446744073709551616"),
            ("--ttl", "299"),
            ("--ttl", "3601"),
            ("--event", "pull_request"),
            ("--event", "workflow-dispatch"),
            ("--runner", "self-hosted"),
        ] {
            assert!(with(flag, value).is_err(), "{flag} {value}");
        }
        assert!(with("--monthly-cap", "9007199254740991").is_ok());
        assert!(with("--runner", "github_hosted").is_ok());
        assert!(with("--runner", "erpc-runner").is_ok());
        assert!(with("--runner", "erpc_runner").is_ok());
        let Ok(super::Action::Create(args)) = with("--monthly-cap", "9007199254740991") else {
            panic!("a create");
        };
        assert_eq!(args.monthly_cap, Some(MAX_CAP_TOKENS));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "covers worker.deploy CLI planning, flag rejections, and rule rendering together"
    )]
    fn worker_deploy_scope_validates_flags_and_formats_list_and_show() {
        use erpc_api::federation::Scope;

        let deploy_args = &[
            "create",
            "--scope",
            "worker.deploy",
            "--app",
            "pump-bot",
            "--env",
            "prod",
            "--repo",
            "elsoul/erpc-cli",
            "--branch",
            "main",
            "--workflow",
            ".github/workflows/deploy.yml",
            "--event",
            "push",
            "--runner",
            "erpc-runner",
            "--repository-id",
            "123456",
            "--repository-owner-id",
            "7890",
            "--yes",
        ];
        let Ok(Plan::Create {
            rule: created_rule,
            yes,
            ..
        }) = plan(deploy_args, false)
        else {
            panic!("expected worker.deploy create plan");
        };
        assert!(yes);
        assert_eq!(created_rule.scope, Scope::WorkerDeploy);
        assert_eq!(created_rule.runner_environment, Runner::ErpcRunner);
        assert_eq!(created_rule.worker_app_name.as_deref(), Some("pump-bot"));
        assert_eq!(created_rule.worker_env_name.as_deref(), Some("prod"));
        assert_eq!(created_rule.per_run_cap_tokens, None);
        assert_eq!(created_rule.monthly_cap_tokens, None);
        let sum = super::summary(&created_rule, None);
        assert!(
            sum.contains("worker.deploy") && sum.contains("pump-bot (env prod)"),
            "{sum}"
        );

        // Cross-scope flag mismatches are refused with Code::Usage.
        assert_eq!(
            plan(&create_with(&["--app", "pump-bot"]), true).err(),
            Some(Code::Usage)
        );
        assert_eq!(
            plan(
                &[
                    "create",
                    "--scope",
                    "worker.deploy",
                    "--repo",
                    "elsoul/erpc-cli",
                    "--branch",
                    "main",
                    "--workflow",
                    ".github/workflows/deploy.yml",
                    "--event",
                    "push",
                ],
                true,
            )
            .err(),
            Some(Code::Usage)
        );
        assert_eq!(
            plan(
                &[
                    "create",
                    "--scope",
                    "worker.deploy",
                    "--app",
                    "pump-bot",
                    "--env",
                    "prod",
                    "--per-run-cap",
                    "1000",
                    "--repo",
                    "elsoul/erpc-cli",
                    "--branch",
                    "main",
                    "--workflow",
                    ".github/workflows/deploy.yml",
                    "--event",
                    "push",
                ],
                true,
            )
            .err(),
            Some(Code::Usage)
        );

        // Formatting a worker.deploy Rule with null caps in `list` and `show`.
        let mut r = rule();
        r.scopes = vec!["worker.deploy".to_owned()];
        r.runner_environment = "erpc_runner".to_owned();
        r.per_run_cap_tokens = None;
        r.monthly_cap_tokens = None;
        r.worker_app_name = Some("pump-bot".to_owned());
        r.worker_env_name = Some("prod".to_owned());
        let shown = super::show_text(&r);
        assert!(
            shown.contains("worker app") && shown.contains("pump-bot"),
            "{shown}"
        );
        assert!(
            shown.contains("worker env") && shown.contains("prod"),
            "{shown}"
        );
        assert!(
            shown.contains("worker.deploy") && shown.contains("erpc_runner"),
            "{shown}"
        );
        assert!(!shown.contains("per-run cap"), "{shown}");
        let listed = super::list_text(&[r]);
        assert!(listed.contains("worker.deploy (pump-bot/prod)"), "{listed}");
    }

    #[test]
    fn a_create_or_revoke_with_nobody_to_ask_is_refused_before_the_session_is_read() {
        assert_eq!(plan(CREATE, false).err(), Some(Code::NeedsTerminal));
        assert_eq!(
            plan(&["revoke", ID], false).err(),
            Some(Code::NeedsTerminal)
        );
        assert!(matches!(
            plan(&["revoke", ID, "--yes"], false),
            Ok(Plan::Revoke(_, true))
        ));
        assert!(matches!(
            plan(&["revoke", ID], true),
            Ok(Plan::Revoke(_, false))
        ));
    }

    #[test]
    fn an_update_needs_a_change_before_anything_is_sent() {
        assert!(action(&["update", ID]).is_err(), "no change");
        assert!(action(&["update", ID, "--label", "a", "--clear-label"]).is_err());
        assert_eq!(
            plan(&["update", ID, "--clear-label"], false),
            Ok(Plan::Update(
                ID.to_owned(),
                RuleChange {
                    label: Some(None),
                    ..RuleChange::default()
                }
            ))
        );
        assert_eq!(
            plan(&["update", ID, "--per-run-cap", "5", "--ttl", "600"], false),
            Ok(Plan::Update(
                ID.to_owned(),
                RuleChange {
                    per_run_cap_tokens: Some(5),
                    credential_ttl_seconds: Some(600),
                    ..RuleChange::default()
                }
            ))
        );
        assert_eq!(
            plan(&["update", ID, "--label", ""], false).err(),
            Some(Code::Usage)
        );
    }

    #[test]
    fn a_rule_id_is_checked_before_anything_is_sent() {
        for args in [
            &["show", "erpcfr_x"][..],
            &["update", "rule-1", "--clear-label"],
            &["revoke", "erpcfr_AAAAAAAAAAAAAAAAAAAAAAAAAA", "--yes"],
            &["events", "../x"],
        ] {
            assert_eq!(plan(args, true).err(), Some(Code::Usage), "{args:?}");
        }
        assert_eq!(plan(&["show", ID], false), Ok(Plan::Show(ID.to_owned())));
    }

    #[test]
    fn a_page_of_events_takes_a_bounded_limit_and_a_cursor_of_the_accounts_shape() {
        assert_eq!(
            plan(&["events", ID], false),
            Ok(Plan::Events(ID.to_owned(), 20, None))
        );
        assert_eq!(
            plan(
                &["events", ID, "--limit", "100", "--cursor", "MjAy_-"],
                false
            ),
            Ok(Plan::Events(ID.to_owned(), 100, Some("MjAy_-".to_owned())))
        );
        assert!(action(&["events", ID, "--limit", "0"]).is_err());
        assert!(action(&["events", ID, "--limit", "101"]).is_err());
        assert_eq!(
            plan(&["events", ID, "--cursor", "a&limit=1"], false).err(),
            Some(Code::Usage)
        );
    }

    fn rule() -> Rule {
        serde_json::from_value(serde_json::json!({
            "id": ID, "userId": 42, "organizationId": "42", "label": "agent\u{1b}[2J",
            "provider": "github_actions", "scopes": ["ai.messages"],
            "repositoryId": "123456", "repositoryOwnerId": "7890",
            "repositoryDisplay": "elsoul/erpc-cli", "refs": ["refs/heads/main"],
            "workflowPaths": [".github/workflows/a.yml"], "events": ["schedule"],
            "environment": null, "runnerEnvironment": "github_hosted",
            "credentialTtlSeconds": 900, "perRunCapTokens": 2_000_000,
            "monthlyCapTokens": 20_000_000, "status": "active",
            "createdAt": "2026-12-06T10:00:00.000Z", "updatedAt": "2026-12-06T10:00:00.000Z",
            "revokedAt": null, "lastExchangeAt": null
        }))
        .expect("a rule")
    }

    #[test]
    fn what_the_account_sends_is_printed_clean() {
        let rule = rule();
        for text in [
            super::show_text(&rule),
            super::list_text(std::slice::from_ref(&rule)),
        ] {
            assert!(!text.contains('\u{1b}'), "{text}");
            assert!(text.contains("2,000,000"), "{text}");
        }
        assert!(super::show_text(&rule).contains("organization id"));
        assert!(super::list_text(&[]).contains("erpc federation create"));
    }

    #[test]
    fn a_created_rule_prints_its_two_ids_and_no_recipe() {
        let text = super::created_text(&rule());
        assert!(text.contains(&format!("rule id          {ID}")), "{text}");
        assert!(text.contains("organization id  42"), "{text}");
        assert!(text.contains("Neither is a secret"), "{text}");
        assert!(!text.contains("ANTHROPIC_"), "{text}");
        assert!(!text.contains("://"), "{text}");
    }

    #[test]
    fn the_summary_says_where_the_ids_came_from() {
        let Ok(Plan::Create { mut rule, .. }) = plan(CREATE, true) else {
            panic!("a create");
        };
        rule.repository_id = "123456".to_owned();
        rule.repository_owner_id = "7890".to_owned();
        let looked_up = super::summary(&rule, Some("elsoul/erpc-cli"));
        assert!(looked_up.contains("id 123456, owner id 7890, read from GitHub"));
        assert!(looked_up.contains("2,000,000 tokens"));
        assert!(looked_up.contains("lasts 900 seconds"));
        assert!(looked_up.contains("schedule, workflow_dispatch"));
        assert!(!looked_up.contains("note:") && !looked_up.contains("warning:"));
        assert!(super::summary(&rule, None).contains("as given"));
    }

    #[test]
    fn a_renamed_or_moved_repository_is_said_before_the_question() {
        let Ok(Plan::Create { mut rule, .. }) = plan(CREATE, true) else {
            panic!("a create");
        };
        rule.repository_id = "123456".to_owned();
        rule.repository_owner_id = "7890".to_owned();
        // The same name in another case: nothing to say.
        rule.repository_display = "Octo-Org/Octo-Repo".to_owned();
        let same = super::summary(&rule, Some("octo-org/octo-repo"));
        assert!(
            !same.contains("note:") && !same.contains("warning:"),
            "{same}"
        );
        // Renamed under the same owner: a note.
        rule.repository_display = "octo-org/octo-repo-2".to_owned();
        let renamed = super::summary(&rule, Some("octo-org/octo-repo"));
        assert!(
            renamed.contains("note: GitHub answers octo-org/octo-repo as octo-org/octo-repo-2"),
            "{renamed}"
        );
        assert!(!renamed.contains("warning:"), "{renamed}");
        // Moved to another owner: a warning naming it.
        rule.repository_display = "other-org/octo-repo".to_owned();
        let moved = super::summary(&rule, Some("octo-org/octo-repo"));
        assert!(
            moved.contains("warning: GitHub answers octo-org/octo-repo as other-org/octo-repo"),
            "{moved}"
        );
        assert!(moved.contains("another owner (other-org)"), "{moved}");
    }

    #[test]
    fn a_refusal_is_told_with_what_to_do() {
        use erpc_api::federation::FederationError as E;
        let missing = super::refused(E::RuleNotFound, Some(ID));
        assert!(missing.message.contains(ID));
        assert!(
            missing
                .shown_hint()
                .is_some_and(|h| h.contains("erpc federation list"))
        );
        assert_eq!(
            super::refused(E::Api(erpc_api::ApiError::Unauthorized), None).code,
            Code::NotSignedIn
        );
        assert_eq!(
            super::refused(E::AccessTokenNotAllowed, None).code,
            Code::NotSignedIn
        );
        assert!(
            super::refused(E::RuleLimitReached, None)
                .shown_hint()
                .is_some_and(|h| h.contains("erpc federation revoke"))
        );
        assert!(
            super::refused(E::RuleRevoked, Some(ID))
                .shown_hint()
                .is_some_and(|h| h.contains("erpc federation create"))
        );
        assert_eq!(super::refused(E::AccountClosed, None).code, Code::Failed);
    }

    /// The error the account's answer `status` and `body` makes, read by
    /// erpc-api as a create, an update or a revoke reads it.
    fn answered(status: u16, body: &str) -> erpc_api::federation::FederationError {
        erpc_api::federation::rule_reply(status, body).expect_err("a failure")
    }

    fn coded(status: u16, code: &str) -> erpc_api::federation::FederationError {
        answered(
            status,
            &serde_json::json!({"success": false, "code": code, "message": "m"}).to_string(),
        )
    }

    #[test]
    fn a_refusal_says_the_change_was_not_made() {
        use super::{Change, failed_change};
        let limit = failed_change(coded(409, "rule_limit_reached"), Change::Create);
        assert_eq!(limit.code, Code::Failed);
        assert!(
            limit.message.ends_with("; no federation rule was created"),
            "{}",
            limit.message
        );
        assert!(
            limit
                .shown_hint()
                .is_some_and(|h| h.contains("erpc federation revoke"))
        );
        let missing = failed_change(coded(404, "rule_not_found"), Change::Update(ID));
        assert!(
            missing.message.contains(ID) && missing.message.ends_with("; nothing was changed"),
            "{}",
            missing.message
        );
        let invalid = failed_change(
            answered(
                400,
                r#"{"success":false,"message":"refs must not repeat a ref"}"#,
            ),
            Change::Create,
        );
        assert!(
            invalid
                .message
                .ends_with("; no federation rule was created"),
            "{}",
            invalid.message
        );
        let teapot = failed_change(answered(418, ""), Change::Revoke(ID));
        assert!(
            teapot.message.ends_with("; the rule was not revoked"),
            "{}",
            teapot.message
        );
    }

    #[test]
    fn an_answer_that_may_follow_the_change_never_says_it_was_not_made() {
        use super::{Change, failed_change};
        let unreadable = [
            ("an unreadable success", answered(200, "<!DOCTYPE html>")),
            (
                "an empty success",
                answered(200, r#"{"success":true,"message":"ok","data":{}}"#),
            ),
            ("a 502", answered(502, "")),
            ("a 504", answered(504, "<html>gateway timeout</html>")),
            (
                "a 503",
                answered(
                    503,
                    r#"{"success":false,"message":"Service temporarily unavailable"}"#,
                ),
            ),
        ];
        for (what, e) in unreadable {
            let create = failed_change(e, Change::Create);
            assert!(
                !create.message.contains("no federation rule was created"),
                "{what}: {}",
                create.message
            );
            assert!(
                create
                    .message
                    .ends_with("; a federation rule may have been made"),
                "{what}: {}",
                create.message
            );
            assert!(
                create
                    .shown_hint()
                    .is_some_and(|h| h.contains("erpc federation list")
                        && h.contains("before running create again")),
                "{what}"
            );
        }
        let update = failed_change(answered(504, ""), Change::Update(ID));
        assert!(
            update
                .message
                .ends_with("; the change may have been applied")
        );
        assert!(
            update
                .shown_hint()
                .is_some_and(|h| h.contains(&format!("erpc federation show {ID}")))
        );
        let revoke = failed_change(answered(502, ""), Change::Revoke(ID));
        assert!(revoke.message.ends_with("; the rule may have been revoked"));
        assert!(
            revoke
                .shown_hint()
                .is_some_and(|h| h.contains("again is safe"))
        );
        // A revoke answered with a rule that is not revoked.
        let not_revoked = erpc_api::federation::revoke_reply(
            200,
            &serde_json::json!({"success": true, "message": "ok", "data": {"id": ID, "status": "active"}})
                .to_string(),
        )
        .expect_err("not a revoke");
        let not_revoked = failed_change(not_revoked, Change::Revoke(ID));
        assert!(
            not_revoked
                .message
                .ends_with("; the rule may have been revoked"),
            "{}",
            not_revoked.message
        );
        // A request whose answer never came.
        let lost = failed_change(
            erpc_api::federation::FederationError::Api(erpc_api::ApiError::Http(
                erpc_auth::HttpError::Transport {
                    host: "user-api.erpc.global",
                    reason: "connection reset".to_owned(),
                },
            )),
            Change::Create,
        );
        assert_eq!(lost.code, Code::Network);
        assert!(
            lost.message
                .ends_with("; a federation rule may have been made")
        );
    }

    #[test]
    fn revoking_a_revoked_rule_says_it_is_revoked_already() {
        let e = super::failed_change(coded(409, "rule_revoked"), super::Change::Revoke(ID));
        assert_eq!(
            e.message,
            format!("federation rule {ID} is already revoked; nothing was changed")
        );
        assert!(!e.message.contains("was not revoked"));
        // On an update, the same code is a refusal of the change.
        let e = super::failed_change(coded(409, "rule_revoked"), super::Change::Update(ID));
        assert!(
            e.message.ends_with("; nothing was changed"),
            "{}",
            e.message
        );
    }

    #[test]
    fn a_repository_under_another_owner_is_refused_under_yes_only() {
        use super::refuse_moved;
        let moved = refuse_moved(Some("octo-org/octo-repo"), "other-org/octo-repo", true)
            .expect_err("refused");
        assert!(
            moved.message.contains("octo-org/octo-repo")
                && moved.message.contains("other-org/octo-repo"),
            "{}",
            moved.message
        );
        assert!(
            moved
                .shown_hint()
                .is_some_and(|h| h.contains("--repo other-org/octo-repo"))
        );
        // Asked at a terminal: the warning is shown and the person answers.
        assert!(refuse_moved(Some("octo-org/octo-repo"), "other-org/octo-repo", false).is_ok());
        // Renamed under the same owner, or the same in another case: not refused.
        assert!(refuse_moved(Some("octo-org/octo-repo"), "octo-org/octo-repo-2", true).is_ok());
        assert!(refuse_moved(Some("octo-org/octo-repo"), "Octo-Org/Octo-Repo", true).is_ok());
        // Ids given by hand: nothing was looked up.
        assert!(refuse_moved(None, "other-org/octo-repo", true).is_ok());
    }

    #[test]
    fn a_private_repository_is_told_how_to_read_its_ids() {
        let e = super::lookup_failed(
            &super::LookupError::NotFound("octo-org/hidden".to_owned()),
            "octo-org",
            "hidden",
        );
        assert!(e.message.contains("private"), "{}", e.message);
        let hint = e.shown_hint().expect("a hint");
        assert!(
            hint.contains("gh api repos/octo-org/hidden --jq '.id, .owner.id'"),
            "{hint}"
        );
        assert!(hint.contains("--repository-id") && hint.contains("--repository-owner-id"));
    }

    #[test]
    fn a_page_with_more_says_how_to_get_it() {
        let page: erpc_api::federation::ExchangePage = serde_json::from_value(serde_json::json!({
            "items": [{"id": "erpcfx_aaaaaaaaaaaaaaaaaaaaaaaaaa", "ruleId": ID, "userId": 42,
                       "outcome": "refused", "reason": "ref_mismatch", "createdAt": "t"}],
            "nextCursor": "MjAy"
        }))
        .expect("a page");
        let text = super::events_text(ID, &page, false);
        assert!(text.contains("ref_mismatch"), "{text}");
        assert!(
            text.contains(&format!("erpc federation events {ID} --cursor MjAy")),
            "{text}"
        );
    }
}
