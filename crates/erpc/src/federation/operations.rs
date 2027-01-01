// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, AuthClient, CliError, Code, CreateArgs, Event, FederationError, MAX_CAP_TOKENS,
    MAX_TTL_SECONDS, MIN_TTL_SECONDS, NewRule, Outcome, RuleChange, Runner, RunnerArg, Scope,
    SetupPlan, api, clean, create, events, github, list, revoke, setup, show, update,
};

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
pub(super) fn ttl_parser() -> clap::builder::RangedI64ValueParser<u32> {
    clap::value_parser!(u32).range(i64::from(MIN_TTL_SECONDS)..=i64::from(MAX_TTL_SECONDS))
}

/// What a command will do, settled before the session is read.
#[derive(Debug, PartialEq)]
pub(super) enum Plan {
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

pub(super) fn checked_id(id: String) -> Result<String, CliError> {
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
pub(super) fn can_ask(yes: bool, has_terminal: bool, refused: &str) -> Result<(), CliError> {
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
pub(super) fn prepare(action: Action, json: bool, has_terminal: bool) -> Result<Plan, CliError> {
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

pub(super) fn prepare_create(args: CreateArgs, has_terminal: bool) -> Result<Plan, CliError> {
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
pub(super) enum Change<'a> {
    /// `create`.
    Create,
    /// `update` of the rule with this id.
    Update(&'a str),
    /// `revoke` of the rule with this id.
    Revoke(&'a str),
}

/// What to do when a revoke may have happened.
pub(super) const LOST_REVOKE: &str = "the rule may have been revoked before the answer was lost; running \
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
