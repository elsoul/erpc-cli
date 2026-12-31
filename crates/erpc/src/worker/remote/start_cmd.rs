// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::access_issue::{
    access_target, issue_access_waiting, issued_access_secrets, resolved_of_policy,
    status_is_locked,
};
use super::delete_prompts::unreached;
use super::lifecycle_cmd::{Held, Steps, start_steps};
use super::status_cmd::{describe, done, positions_warning, reach};
use super::unlock_payload::{
    LocalSecrets, encode_unlock_request, read_local_secrets, unlock_request,
};
use super::{
    AccessTarget, Account, App, CliError, CtlCallResult, IssuedAccess, Kept, Manifest, Outcome,
    ResolvedAccess, Say, Session, UnitId, Value, Verb, ctl, ctl_call, ctl_ok, go_ahead, refusal,
};

/// Hands the key and the secrets over when the worker is locked.
pub(super) fn unlock_if_locked(
    m: &Manifest,
    id: &UnitId,
    session: &Session,
    say: &Say,
) -> Result<(), CliError> {
    let answer = ctl(session, id, Verb::Status, None)?;
    unlock_if_said_locked(m, &answer, id, session, say)
}

/// [`unlock_if_locked`], once the agent's status `answer` is read.
pub(super) fn unlock_if_said_locked(
    m: &Manifest,
    answer: &Value,
    id: &UnitId,
    session: &Session,
    say: &Say,
) -> Result<(), CliError> {
    if !status_is_locked(m, None, answer) {
        return Ok(());
    }
    say.line(&t!("worker_remote.unlocking"));
    let request = unlock_request(m)?;
    ctl_ok(session, id, Verb::Unlock, Some(&request))?;
    Ok(())
}

/// `erpc worker start` and `erpc worker restart`. For an environment kept
/// in the account (`held`), the account records that the app runs before
/// it is started, so that it never says the app is stopped while it runs.
pub(crate) async fn start(
    json: bool,
    app: &App,
    (yes, again): (bool, bool),
    held: Option<(&impl Account, &Kept)>,
) -> Outcome {
    let say = Say { quiet: json };
    let run = async || -> Result<Outcome, CliError> {
        let (m, id, session) = reach(app, held.map(|(_, kept)| kept))?;
        say.line(&if again {
            t!("worker_remote.start.restart_prompt", id = id.as_str())
        } else {
            t!("worker_remote.start.start_prompt", id = id.as_str())
        });
        if again {
            positions_warning(&m, app, &say);
        }
        go_ahead(yes, &start_refused(again))?;
        let verb = if again { Verb::Restart } else { Verb::Start };
        let stored_access = held
            .and_then(|(_, kept)| kept.record.facts.access.as_ref())
            .and_then(resolved_of_policy);
        let (answer, warning) = if let (Some((api, kept)), Some(access)) = (held, stored_access) {
            start_steps_with_access(
                (api, m.name.as_str(), kept),
                &m,
                &access,
                app,
                again,
                &say,
                || ctl(&session, &id, Verb::Status, None),
                || read_local_secrets(&m),
                |payload| ctl_call(&session, &id, Verb::Unlock, Some(payload)),
                || ctl_call(&session, &id, verb, None),
            )
            .await?
        } else {
            let answer = start_steps(
                held.map(|(api, kept)| (api, m.name.as_str(), kept)),
                app,
                again,
                Steps {
                    status: || ctl(&session, &id, Verb::Status, None),
                    unlock: |status: &Value| unlock_if_said_locked(&m, status, &id, &session, &say),
                    start: || ctl_ok(&session, &id, verb, None),
                },
            )
            .await?;
            (answer, None)
        };
        let mut text = format!("{}: {}", id.as_str(), describe(&answer["status"]));
        if let Some(warning) = warning {
            use std::fmt::Write as _;
            let _ = write!(text, "\nwarning: {warning}");
        }
        Ok(done(json, &answer, text))
    };
    run()
        .await
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// What a start, or a restart (`again`), says it did not do when nobody
/// said yes.
pub(super) fn start_refused(again: bool) -> String {
    if again {
        t!("worker_remote.start.restart_refused")
    } else {
        t!("worker_remote.start.refused")
    }
}

/// `start` / `restart` for an environment kept in the ERPC account with
/// `[access]` enabled:
/// - When the worker is already unlocked, starts/restarts without calling
///   `issue_access`.
/// - When the worker is locked (e.g. after a VPS reboot), reads local
///   `[wallet]`/`[secrets]` first, records running, mints fresh `[access]`
///   credentials, sends `Verb::Unlock`, runs `Start`/`Restart`, and settles
///   the lease (`commit_access` on success, `abandon_access(true)` if `Unlock`
///   answered `ok: false`, or `abandon_access(false)` on uncertain transport
///   failure or `Start`/`Restart` failure after `Unlock`).
#[allow(
    clippy::too_many_arguments,
    reason = "injectable step closures for deterministic unit testing"
)]
pub(crate) async fn start_steps_with_access<A, S, R, U, G>(
    (api, name, kept): Held<'_, A>,
    m: &Manifest,
    access: &ResolvedAccess,
    app: &App,
    again: bool,
    say: &Say,
    status_fn: S,
    read_secrets_fn: R,
    unlock_fn: U,
    start_fn: G,
) -> Result<(Value, Option<String>), CliError>
where
    A: Account,
    S: FnOnce() -> Result<Value, CliError>,
    R: FnOnce() -> Result<LocalSecrets, CliError>,
    U: FnOnce(&[u8]) -> CtlCallResult,
    G: FnOnce() -> CtlCallResult,
{
    crate::worker::deploy::check_effective_access_conflicts(m, app, access)?;
    let status = status_fn()?;
    let locked = status_is_locked(m, Some(access), &status);
    let local = if locked {
        Some(read_secrets_fn()?)
    } else {
        None
    };
    let has_server = crate::worker::account::has_server_in_use(&kept.record);
    if has_server {
        record_start_running(api, app, name, again).await?;
    }
    let add_running_note = |e: CliError| {
        if !has_server {
            return e;
        }
        let note = t!("worker_account.says_running", scope = app.scope());
        match e.hint.clone() {
            Some(hint) => e.hint(format!("{hint}{}{note}", t!("worker_account.hint_sep"))),
            None => e.hint(note),
        }
    };
    let target = access_target(&kept.record);
    let issued = match &local {
        Some(local) => Some(
            unlock_locked_with_access(api, m, app, name, &target, local, say, unlock_fn)
                .await
                .map_err(&add_running_note)?,
        ),
        None => None,
    };

    match start_fn() {
        CtlCallResult::Answered(ans) if ans["ok"].as_bool() != Some(false) => {
            let mut warning = None;
            if let Some(issued) = &issued
                && let Err(e) = api
                    .commit_access(name, &app.env, &target, issued.generation, &issued.lease_id)
                    .await
            {
                warning = Some(format!(
                    "minted [access] credentials are live, but committing generation {} failed ({e})",
                    issued.generation
                ));
            }
            Ok((ans, warning))
        }
        CtlCallResult::Answered(ans) => {
            if let Some(issued) = &issued {
                let _ = api
                    .abandon_access(
                        name,
                        &app.env,
                        &target,
                        issued.generation,
                        &issued.lease_id,
                        false,
                    )
                    .await;
            }
            Err(add_running_note(refusal(&ans)))
        }
        CtlCallResult::Transport(e) => {
            if let Some(issued) = &issued {
                let _ = api
                    .abandon_access(
                        name,
                        &app.env,
                        &target,
                        issued.generation,
                        &issued.lease_id,
                        false,
                    )
                    .await;
            }
            Err(add_running_note(e))
        }
    }
}

pub(super) async fn record_start_running<A: Account>(
    api: &A,
    app: &App,
    name: &str,
    again: bool,
) -> Result<(), CliError> {
    crate::worker::account::record_running(api, app, name, true)
        .await
        .map(drop)
        .map_err(|u| {
            let (env, error) = (app.env.as_str(), u.error.message.as_str());
            let said = CliError::new(
                u.error.code,
                if again {
                    t!("worker_account.not_recorded_restart", env, error)
                } else {
                    t!("worker_account.not_recorded_start", env, error)
                },
            );
            let maybe = u
                .unknown
                .then(|| t!("worker_account.may_say_running", scope = app.scope()));
            match (u.error.hint, maybe) {
                (Some(hint), Some(maybe)) => {
                    said.hint(format!("{hint}{}{maybe}", t!("worker_account.hint_sep")))
                }
                (Some(hint), None) | (None, Some(hint)) => said.hint(hint),
                (None, None) => said,
            }
        })
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal helper sharing start_steps_with_access parameters"
)]
pub(super) async fn unlock_locked_with_access<A, U>(
    api: &A,
    m: &Manifest,
    app: &App,
    name: &str,
    target: &AccessTarget,
    local: &LocalSecrets,
    say: &Say,
    unlock_fn: U,
) -> Result<IssuedAccess, CliError>
where
    A: Account,
    U: FnOnce(&[u8]) -> CtlCallResult,
{
    say.line(&t!("worker_remote.unlocking"));
    let issued = issue_access_waiting(api, app, name, target).await?;
    let (extra, _) = issued_access_secrets(m, Some(&issued));
    let payload = match encode_unlock_request(local, &extra) {
        Ok(p) => p,
        Err(e) => {
            let _ = api
                .abandon_access(
                    name,
                    &app.env,
                    target,
                    issued.generation,
                    &issued.lease_id,
                    true,
                )
                .await;
            return Err(e);
        }
    };
    match unlock_fn(&payload) {
        CtlCallResult::Answered(ans) if ans["ok"].as_bool() == Some(false) => {
            let _ = api
                .abandon_access(
                    name,
                    &app.env,
                    target,
                    issued.generation,
                    &issued.lease_id,
                    true,
                )
                .await;
            Err(refusal(&ans))
        }
        CtlCallResult::Transport(e) => {
            let _ = api
                .abandon_access(
                    name,
                    &app.env,
                    target,
                    issued.generation,
                    &issued.lease_id,
                    false,
                )
                .await;
            Err(e)
        }
        CtlCallResult::Answered(_) => Ok(issued),
    }
}
