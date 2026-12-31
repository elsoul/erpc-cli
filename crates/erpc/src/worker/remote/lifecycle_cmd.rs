// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_prompts::unreached;
use super::start_cmd::unlock_if_locked;
use super::status_cmd::{done, positions_warning, reach, still_charged_line};
use super::{
    Account, App, CliError, Code, Kept, Outcome, ReleaseId, Say, Value, Verb, ctl_ok, go_ahead,
    json,
};

/// An environment kept in the account, for a start or a stop: how to reach
/// the account, the app's name, and the account's record as read.
pub(super) type Held<'a, A> = (&'a A, &'a str, &'a Kept);

/// The steps of a start on the server, each run once, in order.
pub(crate) struct Steps<S, U, G> {
    /// Reads the agent's status: the first contact with the server.
    pub(crate) status: S,
    /// Hands the key and the secrets over when the status says the worker
    /// is locked, which starts an app that is wanted running.
    pub(crate) unlock: U,
    /// Starts (or restarts) the app.
    pub(crate) start: G,
}

/// What `start` and `restart` do once the person said yes, in this order:
/// 1. The agent's status is read: the server is reached before anything
///    is recorded.
/// 2. For an environment kept in the account (`held`) whose account names
///    a server in use, the account records that the app runs, so that it
///    never says the app is stopped while it runs. A record it does not
///    take hands nothing over and starts nothing.
/// 3. The key and the secrets are handed over when the worker is locked.
/// 4. The app is started (or restarted).
///
/// When 3 or 4 fails after 2, the account says the app runs, and that is
/// said too.
pub(crate) async fn start_steps<A: Account, S, U, G>(
    held: Option<Held<'_, A>>,
    app: &App,
    again: bool,
    steps: Steps<S, U, G>,
) -> Result<Value, CliError>
where
    S: FnOnce() -> Result<Value, CliError>,
    U: FnOnce(&Value) -> Result<(), CliError>,
    G: FnOnce() -> Result<Value, CliError>,
{
    let status = (steps.status)()?;
    let recorded =
        held.filter(|(_, _, kept)| crate::worker::account::has_server_in_use(&kept.record));
    if let Some((api, name, _)) = recorded {
        crate::worker::account::record_running(api, app, name, true)
            .await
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
                // A write whose outcome is not known may have been taken.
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
            })?;
    }
    let said = |e: CliError| {
        if recorded.is_none() {
            return e;
        }
        let note = t!("worker_account.says_running", scope = app.scope());
        match e.hint.clone() {
            Some(hint) => e.hint(format!("{hint}{}{note}", t!("worker_account.hint_sep"))),
            None => e.hint(note),
        }
    };
    (steps.unlock)(&status).map_err(said)?;
    (steps.start)().map_err(said)
}

/// What `stop` does once the server is reached and the person said yes:
/// `stop` stops (or locks) the app, then, for an environment kept in the
/// account (`held`), the account records that it no longer runs. Stopped
/// either way: a record that could not be written comes back as what to
/// say, and the answer carries `accountRecorded`.
pub(crate) async fn stop_steps<A: Account>(
    held: Option<Held<'_, A>>,
    app: &App,
    stop: impl FnOnce() -> Result<Value, CliError>,
) -> Result<(Value, Option<String>), CliError> {
    let mut answer = stop()?;
    // A server of the person's own has no state in the account to record.
    let Some((api, name, kept)) =
        held.filter(|(_, _, kept)| crate::worker::account::has_server_in_use(&kept.record))
    else {
        return Ok((answer, None));
    };
    let recorded = crate::worker::account::record_running(api, app, name, false).await;
    let said = recorded.as_ref().err().map(|u| {
        let error = u.error.message.as_str();
        // "Run it again" only where that can record it, and only when the
        // account did say the app runs.
        if u.sign_in {
            t!(
                "worker_account.stop_not_recorded_sign_in",
                error,
                scope = app.scope()
            )
        } else if u.unknown {
            t!(
                "worker_account.stop_may_be_recorded",
                error,
                scope = app.scope()
            )
        } else if u.again && crate::worker::account::says_running(&kept.record) {
            t!(
                "worker_account.not_recorded_stop",
                error,
                scope = app.scope()
            )
        } else {
            t!("worker_account.stop_not_recorded", error)
        }
    });
    if let Some(object) = answer.as_object_mut() {
        object.insert("accountRecorded".to_owned(), json!(recorded.is_ok()));
        if let Err(u) = &recorded {
            object.insert(
                "accountError".to_owned(),
                json!({
                    "code": u.error.code.as_str(),
                    "message": u.error.message,
                    "again": u.again,
                    "unknown": u.unknown,
                    "signIn": u.sign_in,
                }),
            );
        }
    }
    Ok((answer, said))
}

/// `erpc worker stop`. For an environment kept in the account (`held`),
/// the account records that the app no longer runs once it is stopped.
pub(crate) async fn stop(
    json: bool,
    app: &App,
    (lock, yes): (bool, bool),
    held: Option<(&impl Account, &Kept)>,
) -> Outcome {
    let run = async || -> Result<Outcome, CliError> {
        let (m, id, session) = reach(app, held.map(|(_, kept)| kept))?;
        positions_warning(&m, app, &Say { quiet: json });
        go_ahead(yes, &t!("worker_remote.stop.refused"))?;
        let verb = if lock { Verb::Lock } else { Verb::Stop };
        let (answer, unrecorded) = stop_steps(
            held.map(|(api, kept)| (api, m.name.as_str(), kept)),
            app,
            || ctl_ok(&session, &id, verb, None),
        )
        .await?;
        let mut text = if lock {
            t!("worker_remote.stop.locked", id = id.as_str())
        } else {
            t!("worker_remote.stop.stopped", id = id.as_str())
        };
        // Stopping the app ends none of what is charged by the hour.
        let charged = match held {
            Some((_, kept)) => crate::worker::account::still_charged(&kept.record, &app.scope()),
            None => m
                .env
                .get(&app.env)
                .and_then(|e| still_charged_line(e, &app.scope())),
        };
        if let Some(charged) = charged {
            text.push('\n');
            text.push_str(&charged);
        }
        if let Some(unrecorded) = unrecorded {
            text.push('\n');
            text.push_str(&unrecorded);
        }
        Ok(done(json, &answer, text))
    };
    run()
        .await
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// `erpc worker rollback`.
pub(crate) fn rollback(json: bool, app: &App, to: Option<&str>, yes: bool) -> Outcome {
    let say = Say { quiet: json };
    let run = || -> Result<Outcome, CliError> {
        let to = to
            .map(ReleaseId::new)
            .transpose()
            .map_err(|e| CliError::new(Code::Usage, e))?;
        let (m, id, session) = reach(app, None)?;
        positions_warning(&m, app, &say);
        go_ahead(yes, &t!("worker_remote.rollback.refused"))?;
        unlock_if_locked(&m, &id, &session, &say)?;
        let answer = ctl_ok(&session, &id, Verb::Rollback(to), None)?;
        let release = answer["release"].as_str().unwrap_or("?");
        let text = match answer["previous"].as_str() {
            Some(previous) => t!(
                "worker_remote.rollback.done_was",
                id = id.as_str(),
                release,
                previous
            ),
            None => t!("worker_remote.rollback.done", id = id.as_str(), release),
        };
        Ok(done(json, &answer, text))
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// `erpc worker releases`.
pub(crate) fn releases(json: bool, app: &App, kept: Option<&Kept>) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let (_, id, session) = reach(app, kept)?;
        let answer = ctl_ok(&session, &id, Verb::Releases, None)?;
        let (current, previous) = (
            t!("worker_remote.releases.current"),
            t!("worker_remote.releases.previous"),
        );
        let width = [&current, &previous]
            .iter()
            .map(|l| unicode_width::UnicodeWidthStr::width(l.as_str()))
            .max()
            .unwrap_or(0);
        let pad = |label: &str| {
            let have = unicode_width::UnicodeWidthStr::width(label);
            format!("{label}{}", " ".repeat(width.saturating_sub(have)))
        };
        let lines: Vec<String> = answer["releases"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let mark = if r["current"] == json!(true) {
                    pad(&current)
                } else if r["previous"] == json!(true) {
                    pad(&previous)
                } else {
                    pad("")
                };
                format!(
                    "{mark} {}  {}{}",
                    r["id"].as_str().unwrap_or("?"),
                    r["commit"].as_str().map_or("-", |c| &c[..c.len().min(12)]),
                    if r["dirty"] == json!(true) {
                        t!("worker_remote.releases.dirty")
                    } else {
                        String::new()
                    }
                )
            })
            .collect();
        let text = if lines.is_empty() {
            t!("worker_remote.releases.none")
        } else {
            lines.join("\n")
        };
        Ok(done(json, &answer, text))
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}
