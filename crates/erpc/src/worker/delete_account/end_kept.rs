// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::agreed::{Agreed, Asking, Local, agreed, ask, covers, end_and_delete, record_agreed};
use super::{
    Account, AccountCode, App, CliError, Code, EnvDetail, PAUSE, Say, WorkerError, account, ends,
    failed, ids, kept, live, not_found, parts, parts_said,
};

/// What else is, or may be, on the servers the delete ends, said as one:
/// such a server is ended only after a yes at a terminal, to a question
/// that names them. The server in use is compared with this machine's list
/// by its address; with no address on record, and for a server coming in
/// or going out (whose address the record does not hold), nothing can be
/// compared, and the server is one something may be on.
pub(super) fn shared(
    record: &EnvDetail,
    local: &Local<'_>,
    asking: Asking,
    app: &App,
) -> Result<Option<String>, CliError> {
    let ended: Vec<&account::Server> = record.servers.iter().filter(|s| live(&s.state)).collect();
    if ended.is_empty() {
        return Ok(None);
    }
    // What this machine's list names, and the servers nothing can be
    // compared by: said apart, since only the first comes from the list.
    let mut listed = Vec::new();
    let mut unmatched = Vec::new();
    let mut unread = false;
    if ended.iter().any(|s| s.slot == account::Slot::Active) {
        match record.facts.host.as_deref() {
            Some(at) => {
                let sharing = (local.sharing)(at)?;
                unread = sharing.unread;
                listed.extend(sharing.named);
            }
            None => unmatched.push(t!("worker_delete_account.no_address_server")),
        }
    }
    match ended
        .iter()
        .filter(|s| s.slot != account::Slot::Active)
        .count()
    {
        0 => {}
        1 => unmatched.push(t!("worker_delete_account.moving_server")),
        _ => unmatched.push(t!("worker_delete_account.moving_servers")),
    }
    if listed.is_empty() && unmatched.is_empty() {
        return Ok(None);
    }
    let sep = t!("worker_account.list_sep");
    let others = listed
        .iter()
        .chain(&unmatched)
        .cloned()
        .collect::<Vec<_>>()
        .join(&sep);
    if asking.yes || asking.json || !asking.terminal {
        let code = if asking.yes {
            Code::Usage
        } else {
            Code::NeedsTerminal
        };
        return Err(CliError::new(
            code,
            t!(
                "worker_delete_account.server_shared",
                env = app.env.as_str(),
                others
            ),
        )
        .hint(if unread {
            t!(
                "worker_delete_account.server_shared_unread_hint",
                scope = app.scope()
            )
        } else {
            t!(
                "worker_delete_account.server_shared_hint",
                scope = app.scope()
            )
        }));
    }
    let mut note = Vec::new();
    if !listed.is_empty() {
        note.push(t!(
            "worker_delete_account.shared_note",
            others = listed.join(&sep)
        ));
    }
    if !unmatched.is_empty() {
        note.push(t!(
            "worker_delete_account.cannot_tell_note",
            which = unmatched.join(&sep)
        ));
    }
    Ok(Some(note.join(&t!("worker_delete_account.sentence_sep"))))
}

/// How what a delete ends is said as it starts: on stderr, under `--json`
/// too, as the erpc.toml delete says it.
pub(super) const fn ending_say() -> Say {
    Say { quiet: false }
}

/// What a run agrees to of `record`, with what an earlier run of the same
/// agreement (`earlier`) agreed to added; and whether that earlier run
/// ended something the record no longer holds. A Bundle's line it took
/// off was not ended.
pub(super) fn agreement(
    record: &EnvDetail,
    (app_id, app_too): (String, bool),
    earlier: Option<Agreed>,
) -> (Agreed, bool) {
    let mut ids: Vec<String> = ids(record).into_iter().map(ToOwned::to_owned).collect();
    let mut parts: Vec<String> = parts(record).iter().map(|l| l.id.clone()).collect();
    let (earlier, earlier_parts) = earlier.map(|b| (b.ids, b.parts)).unwrap_or_default();
    let ended_earlier = earlier
        .iter()
        .any(|id| !ids.contains(id) && !earlier_parts.contains(id));
    for id in earlier {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    for id in earlier_parts {
        if !parts.contains(&id) {
            parts.push(id);
        }
    }
    let agreed = Agreed {
        app_id,
        host: record.facts.host.clone(),
        ids,
        parts,
        app_too,
    };
    (agreed, ended_earlier)
}

/// Asks about, ends and deletes `record`, the account's environment, and
/// says whether it is the app's last one there, whose record then goes
/// too. Whether what it ran on there was ended, now or by an earlier run of
/// the same agreement; and the app's id when its record is to go.
pub(super) async fn end_kept(
    api: &impl Account,
    app: &App,
    name: &str,
    record: &EnvDetail,
    local: &Local<'_>,
    asking: Asking,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(bool, Option<String>), CliError> {
    let env = app.env.as_str();
    let scope = app.scope();
    kept::current_format(app, record)?;
    let app_record = api
        .app(name)
        .await
        .map_err(|e| kept::worker_error(name, app, &e))?;
    let app_id = app_record.id;
    // The app's last environment there: its record goes with it.
    // Listed alone: a reply that lists none says nothing of the others.
    let last = matches!(app_record.envs.as_slice(), [only] if only.name == env);
    // Unreadable is read as nothing agreed to: asked, never taken as yes.
    let before = agreed(&local.agreed, &local.pin_key).ok().flatten();
    let agreed_before = covers(before.as_ref(), &app_id, record);
    let host = record.facts.host.as_deref().map(crate::storage::clean);
    let serverless = !kept::has_server_in_use(record) && host.is_some();
    let shared = shared(record, local, asking, app)?;
    let parts_note =
        parts_said(&parts(record)).map(|lines| t!("worker_delete_account.parts_note", lines));
    let last_note = last.then(|| t!("worker_delete_account.last_note", env, app = name));
    let note = [shared, parts_note, last_note]
        .into_iter()
        .flatten()
        .reduce(|a, b| format!("{a}{}{b}", t!("worker_delete_account.sentence_sep")));
    let noted = |question: String| match &note {
        Some(note) => format!(
            "{note}{}{question}",
            t!("worker_delete_account.sentence_sep")
        ),
        None => question,
    };
    let asked = if let (true, false, Some(host)) = (serverless, agreed_before, host.as_deref()) {
        // An ended server's address, or a server of the person's own: told
        // both, and asked at a terminal only.
        let question = match ends(record) {
            Some(ends) => t!(
                "worker_delete_account.question_unknown",
                env,
                app = name,
                host,
                ends
            ),
            None => t!(
                "worker_delete_account.question_unknown_nothing",
                env,
                app = name,
                host
            ),
        };
        let nobody = CliError::new(
            Code::NeedsTerminal,
            t!("worker_delete_account.unknown_server", env, host),
        )
        .hint(t!(
            "worker_delete_account.unknown_server_hint",
            scope = &scope
        ));
        ask(asking, false, &noted(question), nobody, confirm)
    } else {
        let question = match ends(record) {
            Some(ends) => t!("worker_delete_account.question", env, app = name, ends),
            None if !parts(record).is_empty() => {
                t!("worker_delete_account.question_parts_only", env, app = name)
            }
            None => t!("worker_delete_account.question_nothing", env, app = name),
        };
        let nobody = CliError::new(
            Code::NeedsTerminal,
            t!("worker_delete_account.needs_yes", env),
        )
        .hint(t!("worker_delete_account.needs_yes_hint", scope = &scope));
        ask(asking, true, &noted(question), nobody, confirm)
    };
    // A no undoes what an earlier run recorded as agreed to.
    if let Err(e) = &asked
        && e.code == Code::Declined
    {
        let _ = record_agreed(&local.agreed, &local.pin_key, None);
    }
    asked?;
    // What was agreed to, recorded before anything is sent; nothing is
    // sent when it cannot be.
    let (agreement, ended_earlier) = agreement(
        record,
        (app_id.clone(), last),
        before.filter(|_| agreed_before),
    );
    record_agreed(&local.agreed, &local.pin_key, Some(&agreement))
        .map_err(|error| failed(t!("worker_delete_account.not_agreed", env, error)))?;
    let say = Say { quiet: asking.json };
    let now = ends(record);
    // What it ends is said on stderr under --json too, as the erpc.toml
    // delete says it.
    if let Some(ends) = &now {
        ending_say().line(&t!("worker_delete_account.ending", env, ends));
    }
    // So is the app's record going, which `--yes` asked nobody about.
    if last {
        ending_say().line(&t!("worker_delete_account.ending_app", env, app = name));
    }
    end_and_delete(api, app, name, record, PAUSE, &say).await?;
    Ok((now.is_some() || ended_earlier, last.then_some(app_id)))
}

/// What became of the app's record after its last environment was deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AppRecord {
    /// Deleted, now or before.
    Gone,
    /// It stays: the account has an environment of it again, or names
    /// another app by that name.
    Stays,
}

/// How many times the app's delete is sent when the record moved under
/// it.
pub(super) const APP_TRIES: u32 = 3;

/// Deletes the record of the app named `name`, the one with id `app_id`
/// the person agreed to delete with its last environment, once the account
/// names it with no environment: read first, then deleted at the revision
/// read.
pub(super) async fn delete_app_record(
    api: &impl Account,
    app: &App,
    name: &str,
    app_id: &str,
) -> Result<AppRecord, CliError> {
    let env = app.env.as_str();
    let not_deleted = |e: &WorkerError| {
        let e = kept::worker_error(name, app, e);
        let why = e.message.as_str();
        CliError::new(
            e.code,
            t!(
                "worker_delete_account.app_not_deleted",
                env,
                app = name,
                why
            ),
        )
        .hint(t!("worker_delete_account.app_again", scope = app.scope()))
    };
    for _ in 0..APP_TRIES {
        let record = match api.app(name).await {
            Ok(record) => record,
            Err(e) if not_found(&e) => return Ok(AppRecord::Gone),
            Err(e) => return Err(not_deleted(&e)),
        };
        if record.id != app_id || !record.envs.is_empty() {
            return Ok(AppRecord::Stays);
        }
        match api.delete_app(name, record.revision).await {
            Ok(_) => return Ok(AppRecord::Gone),
            Err(e) if not_found(&e) => return Ok(AppRecord::Gone),
            // Moved since it was read: read again.
            Err(WorkerError::Refused(r)) if r.code == Some(AccountCode::RevisionConflict) => {}
            Err(e) => return Err(not_deleted(&e)),
        }
    }
    Err(CliError::new(
        Code::Failed,
        t!(
            "worker_delete_account.app_not_deleted",
            env,
            app = name,
            why = t!("worker_delete_account.app_moving")
        ),
    )
    .hint(t!("worker_delete_account.app_again", scope = app.scope())))
}
