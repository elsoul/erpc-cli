// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::revocation::Place;
use super::*;

/// `erpc worker backup off`: the keys revoked first, whether or not the
/// server answers, since they are what lets it in; then the timer and the
/// credentials off the server.
pub(crate) async fn off(json: bool, app: &App, yes: bool) -> Outcome {
    let run = async || -> Result<Outcome, CliError> {
        let place = Place::of(app)?;
        let whose = &place.whose;
        let recorded = place.env.backup.clone();
        let host = recorded
            .as_ref()
            .map_or_else(|| whose.host(), |b| b.host.clone());
        crate::cli::interrupt::say(&t!("worker_backup.off.ask", id = whose.id.as_str(), host));
        go_ahead(yes, &t!("worker_backup.nothing_changed"))?;
        let mut gone = Revoked::default();
        gone.access_signed_in(whose, recorded.as_ref().map(|b| b.access_key))
            .await;
        gone.restic_kept(&host, recorded.as_ref().map(|b| b.restic_key.as_str()))
            .await;
        let removed = place
            .server(app)
            .and_then(|t| open(&t))
            .and_then(|s| ctl_ok(&s, &whose.id, Verb::BackupRemove, None));
        match &removed {
            Err(e) => gone
                .left
                .push(t!("worker_backup.off.server_left", error = e.message)),
            // The server had a backup, none is on record, and no key of it
            // was found by label: it is not called done. A key on record
            // and not listed was revoked before.
            Ok(answer)
                if answer["removed"].as_bool() == Some(true)
                    && recorded.is_none()
                    && gone.access == 0
                    && gone.left.is_empty() =>
            {
                gone.left
                    .push(t!("worker_backup.off.unfound", label = whose.label()));
            }
            Ok(_) => {}
        }
        if gone.left.is_empty()
            && recorded.is_some()
            && let Err(e) = place.record(app, None)
        {
            gone.left
                .push(t!("worker_backup.off.still_recorded", error = e));
        }
        let mut text = t!(
            "worker_backup.off.summary",
            id = whose.id.as_str(),
            access = tn!("worker_backup.off.access", gone.access),
            restic = tn!("worker_backup.off.restic", gone.restic),
            server = if removed.is_ok() {
                t!("worker_backup.off.server_off")
            } else {
                String::new()
            }
        );
        for line in gone.lines(&whose.id) {
            text.push_str("\n  ");
            text.push_str(&line);
        }
        let answer = json!({
            "worker": whose.id.as_str(),
            "on": removed.is_err(),
            "revoked": gone.access,
            "removed": gone.restic,
            "server": removed.is_ok(),
            "left": gone.left,
            "kept": gone.restic_left,
        });
        if gone.left.is_empty() {
            Ok(done(json, &answer, text))
        } else {
            Err(failed(text)
                .hint(t!(
                    "worker_backup.off.hint",
                    by_hand = by_hand(),
                    scope = app.scope(),
                    stuck = stuck(&app.env)
                ))
                .details(answer))
        }
    };
    run().await.unwrap_or_else(Into::into)
}

/// What the server says about the backup, as lines.
pub(super) fn describe(answer: &Value) -> String {
    if answer["on"].as_bool() != Some(true) {
        return t!("worker_backup.status.off");
    }
    let last = &answer["last"];
    // systemd says a unit that has not run since boot succeeded with 0;
    // only the empty time of its exit tells it apart. A start that failed
    // before restic ran has no exit time either, and says so in its result.
    let ran = last["at"].as_str().is_some_and(|a| !a.is_empty());
    let result = last["result"].as_str();
    let outcome = match (result, last["exit"].as_i64()) {
        _ if !ran && matches!(result, Some("success" | "") | None) => {
            t!("worker_backup.status.never")
        }
        (_, None) | (Some(""), _) => t!("worker_backup.status.unknown"),
        (Some("success"), Some(0)) => t!("worker_backup.status.succeeded"),
        (Some("success"), Some(3)) => t!("worker_backup.status.partly"),
        (result, exit) => t!(
            "worker_backup.status.failed",
            result = result.unwrap_or("?"),
            exit = exit.unwrap_or(-1)
        ),
    };
    t!(
        "worker_backup.status.on",
        next = crate::storage::clean(answer["next"].as_str().unwrap_or("?")),
        outcome,
        at = last["at"]
            .as_str()
            .filter(|a| !a.is_empty())
            .map(|a| t!("worker_backup.status.at", at = crate::storage::clean(a)))
            .unwrap_or_default()
    )
}

/// `erpc worker backup status`.
pub(crate) fn status(json: bool, app: &App) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let (_, id, session) = reach(app, None)?;
        let answer = ctl_ok(&session, &id, Verb::BackupStatus, None)?;
        let text = t!(
            "worker_backup.status.line",
            id = id.as_str(),
            state = describe(&answer)
        );
        Ok(done(json, &answer, text))
    };
    run().unwrap_or_else(Into::into)
}

/// `erpc worker backup now`.
pub(crate) fn now(json: bool, app: &App) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let (_, id, session) = reach(app, None)?;
        crate::cli::interrupt::say(&t!("worker_backup.now.running", id = id.as_str()));
        let answer = ctl(&session, &id, Verb::BackupNow, None)?;
        if answer["ok"].as_bool() == Some(false) && answer["on"].is_null() {
            return Err(failed(answer["error"].as_str().map_or_else(
                || t!("worker_backup.now.refused"),
                ToOwned::to_owned,
            )));
        }
        let text = t!(
            "worker_backup.status.line",
            id = id.as_str(),
            state = describe(&answer)
        );
        if answer["ok"].as_bool() == Some(false) {
            return Err(failed(t!(
                "worker_backup.now.failed",
                text,
                unit = server::backup_service_name(id.as_str())
            )));
        }
        Ok(done(json, &answer, text))
    };
    run().unwrap_or_else(Into::into)
}
