// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, CAPS, CliError, Code, DEFAULT_TTL_SECONDS, DEFAULTS, Event, Exchange,
    FederationError, INTRO, Instant, NewRule, Outcome, POLL_EVERY, Prompter, REPORT_EVERY, RefCell,
    Rule, Runner, SUGGESTED_MONTHLY_CAP, SUGGESTED_PER_RUN_CAP, Scope, SecretString, SetupPlan,
    Terminal, WAIT_LIMIT, World, api, branches, cap, clean, create_failed, deliberate, events, ids,
    or_dash, recipe, refused, repository, shell_word, summary, unanswered, version, workflow,
};

/// Runs `setup` over `world` and `prompter`.
pub(crate) async fn setup<W: World, P: Prompter>(
    world: &W,
    prompter: &mut P,
    plan: SetupPlan,
) -> Result<Outcome, CliError> {
    world.note(INTRO);
    let chosen = repository(world, prompter, &plan)?;
    let ids = ids(world, prompter, &plan, &chosen).await?;
    let workflow = workflow(world, prompter, &plan, &chosen)?;
    let refs = branches(world, prompter, &plan, &chosen, ids.default_branch)?;
    let events = events(world, prompter, &plan)?;
    if plan.per_run_cap.is_none() || plan.monthly_cap.is_none() {
        world.note(CAPS);
    }
    let per_run = cap(
        world,
        prompter,
        plan.per_run_cap,
        "Per-run cap in weighted tokens (a spending ceiling)",
        SUGGESTED_PER_RUN_CAP,
    )?;
    let monthly = cap(
        world,
        prompter,
        plan.monthly_cap,
        "Monthly cap in weighted tokens (a spending ceiling)",
        SUGGESTED_MONTHLY_CAP,
    )?;
    let rule = NewRule {
        scope: Scope::AiMessages,
        label: plan.label,
        repository_id: ids.id,
        repository_owner_id: ids.owner_id,
        repository_display: ids.display,
        refs,
        workflow_paths: vec![workflow],
        events,
        environment: None,
        runner_environment: Runner::GithubHosted,
        credential_ttl_seconds: DEFAULT_TTL_SECONDS,
        per_run_cap_tokens: Some(per_run),
        monthly_cap_tokens: Some(monthly),
        worker_app_name: None,
        worker_env_name: None,
    };
    rule.check().map_err(|e| refused(e, None))?;
    world.note(&format!(
        "{}\n{DEFAULTS}",
        summary(&rule, ids.typed.as_deref())
    ));
    if !prompter.confirm("Create this rule?").map_err(unanswered)? {
        let refused = "no federation rule was created";
        return Err(CliError::new(
            Code::Declined,
            t!("tui.picker.said_no_to", refused),
        ));
    }
    // A session the account refuses made nothing, so reading it again and
    // asking once more cannot make two rules.
    let made = match world.create(&rule).await {
        Err(FederationError::Api(erpc_api::ApiError::Unauthorized)) => {
            world.renew_session().await.map_err(|mut e| {
                e.message = format!("{}; no federation rule was created", e.message);
                e
            })?;
            world.create(&rule).await
        }
        other => other,
    }
    .map_err(create_failed)?;
    let text = recipe(&rule, &made, version())?;
    if !plan.wait {
        return Ok(Outcome::Done(text));
    }
    world.out(&text);
    wait(world, &rule, &made).await
}

/// Says a failure of the wait with what it left: the rule is there.
pub(super) fn after_create(mut e: CliError, id: &str) -> CliError {
    let join = if e.message.contains('\n') { "\n" } else { "; " };
    e.message = format!(
        "{}{join}federation rule {id} was created and stays as it is",
        e.message
    );
    e
}

/// What an exchange's run had, as a line.
pub(super) fn what_the_run_had(x: &Exchange) -> String {
    format!(
        "ref {}, event {}, workflow {}",
        or_dash(x.git_ref.as_deref()),
        or_dash(x.event_name.as_deref()),
        or_dash(x.workflow_ref.as_deref())
    )
}

/// What the rule allows, as a line.
pub(super) fn what_the_rule_allows(sent: &NewRule) -> String {
    format!(
        "branches {}, events {}, workflows {}",
        clean(&sent.refs.join(", ")),
        sent.events
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        clean(&sent.workflow_paths.join(", "))
    )
}

/// How the wait ended, from the exchange it saw first.
pub(super) fn ended(x: &Exchange, sent: &NewRule, id: &str) -> Result<Outcome, CliError> {
    if x.outcome == "issued" {
        let run = match (&x.run_id, x.run_attempt) {
            (Some(run), Some(attempt)) => format!("{}#{attempt}", clean(run)),
            (Some(run), None) => clean(run),
            (None, _) => "-".to_owned(),
        };
        return Ok(Outcome::Done(format!(
            "It worked: a run was given a credential under {id}.\n  run    {run}\n  ref    {}\n  \
             event  {}",
            or_dash(x.git_ref.as_deref()),
            or_dash(x.event_name.as_deref())
        )));
    }
    let message = format!(
        "the first exchange under {id} was {}: {}\n  the run had      {}\n  the rule allows  {}",
        clean(&x.outcome),
        or_dash(x.reason.as_deref()),
        what_the_run_had(x),
        what_the_rule_allows(sent)
    );
    Err(
        after_create(CliError::new(Code::Failed, message), id).hint(format!(
            "`erpc federation events {id}` lists every exchange under the rule"
        )),
    )
}

/// The end of a wait that saw nothing.
pub(super) fn timed_out(id: &str, trouble: Option<&str>) -> CliError {
    let minutes = WAIT_LIMIT.as_secs() / 60;
    let mut message = format!(
        "no exchange under {id} in {minutes} minutes; the rule was created and stays as it is.\n\
         A refusal before the rule is found is not recorded, and shows only in the run's log: a \
         wrong audience, a bad signature, an expired token, a rule id and account id that do not \
         belong together, or a job without `id-token: write`. Read the log of the run."
    );
    if let Some(trouble) = trouble {
        message = format!("{message}\nThe last look at the account failed: {trouble}");
    }
    CliError::new(Code::Failed, message).hint(format!(
        "`erpc federation events {id}` shows what the rule has recorded; run it again after a run"
    ))
}

/// What to say about starting a run: the command when a run may be started
/// by hand, else the events a run comes from.
pub(super) fn start_a_run(sent: &NewRule) -> String {
    let by_hand = sent.events.contains(&Event::WorkflowDispatch);
    let file = sent
        .workflow_paths
        .first()
        .and_then(|w| w.strip_prefix(api::WORKFLOW_DIR));
    let branch = sent
        .refs
        .first()
        .and_then(|r| r.strip_prefix(api::BRANCH_PREFIX));
    match (by_hand, file, branch) {
        (true, Some(file), Some(branch)) => format!(
            "Start a run now: gh workflow run {} --repo {} --ref {}",
            shell_word(file),
            sent.repository_display,
            shell_word(branch)
        ),
        _ => format!(
            "Start a run the way the workflow starts one: {}.",
            sent.events
                .iter()
                .map(|e| e.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Whether the account said to ask later (429): a pause, not a refusal.
pub(super) fn too_many_requests(e: &FederationError) -> bool {
    matches!(
        e,
        FederationError::Refused { status: 429, .. }
            | FederationError::Api(erpc_api::ApiError::Status(429))
    )
}

/// Waits for the first exchange under the rule `made`, and says how it
/// went: [`WAIT_LIMIT`] at most, looking every [`POLL_EVERY`]. The newest
/// exchange seen decides. A trouble that may pass is asked again; the
/// account refusing the request ends the wait, except that a refused
/// session is read again once first.
pub(crate) async fn wait<W: World>(
    world: &W,
    sent: &NewRule,
    made: &Rule,
) -> Result<Outcome, CliError> {
    let id = made.id.as_str();
    world.note(&format!(
        "Waiting up to {} minutes for the first exchange under {id}.\n{}\nCtrl-C stops the wait \
         and leaves the rule as it is.",
        WAIT_LIMIT.as_secs() / 60,
        start_a_run(sent)
    ));
    let began = world.elapsed();
    let mut next_report = REPORT_EVERY;
    let mut renewed = false;
    loop {
        let trouble = match world.exchanges(id).await {
            Ok(page) => {
                renewed = false;
                if let Some(newest) = page.items.first() {
                    return ended(newest, sent, id);
                }
                None
            }
            Err(FederationError::Api(erpc_api::ApiError::Unauthorized)) if !renewed => {
                renewed = true;
                world
                    .renew_session()
                    .await
                    .map_err(|e| after_create(e, id))?;
                continue;
            }
            Err(e) if deliberate(&e) && !too_many_requests(&e) => {
                return Err(after_create(refused(e, Some(id)), id));
            }
            Err(e) => Some(clean(&e.to_string())),
        };
        let waited = world.elapsed().saturating_sub(began);
        if waited >= WAIT_LIMIT {
            return Err(timed_out(id, trouble.as_deref()));
        }
        if waited >= next_report {
            world.note(&format!(
                "Still waiting for the first exchange ({} minutes so far).",
                waited.as_secs() / 60
            ));
            next_report += REPORT_EVERY;
        }
        world
            .sleep(POLL_EVERY.min(WAIT_LIMIT.saturating_sub(waited)))
            .await;
    }
}

/// Runs `erpc federation setup` at a terminal, with the session `token`.
pub(crate) async fn run(client: &AuthClient, token: SecretString, plan: SetupPlan) -> Outcome {
    let world = Live {
        client,
        token: RefCell::new(token),
        started: Instant::now(),
    };
    setup(&world, &mut Terminal, plan)
        .await
        .unwrap_or_else(Outcome::from)
}

/// The command as it runs: git, GitHub and the account for real.
pub(super) struct Live<'a> {
    pub(super) client: &'a AuthClient,
    /// The session's access token; read again when the account refuses it.
    pub(super) token: RefCell<SecretString>,
    pub(super) started: Instant,
}
