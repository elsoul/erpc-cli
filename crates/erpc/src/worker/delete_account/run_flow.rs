// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::agreed::{Asking, Local, agreed, ask, record_agreed};
use super::end_kept::{AppRecord, delete_app_record, end_kept};
use super::{
    Account, App, CliError, Code, DeleteAsk, EnvDetail, Outcome, PinLeft, Say, Value, account,
    failed, json, kept, not_found, parts, parts_said, remote,
};

/// The delete, through `api`: read and checked, asked, ended and deleted
/// in the account, then put away here. An environment the account no
/// longer has is only put away here: at once when this machine trusted it
/// under this sign-in, asked first otherwise.
pub(crate) async fn run_with(
    api: &impl Account,
    app: &App,
    name: &str,
    local: &Local<'_>,
    (yes, json, terminal): (bool, bool, bool),
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(Value, String), CliError> {
    let env = app.env.as_str();
    let asking = Asking {
        yes,
        json,
        terminal,
    };
    // The Bundle's parts the delete takes off, read before it.
    let mut taken_off: Vec<String> = Vec::new();
    let mut taken_off_said = None;
    // The record it ends, as read before.
    let mut on_record: Option<EnvDetail> = None;
    // With the app whose record goes with its last environment, by its id.
    let (ended, app_to_go) = match api.env(name, env).await {
        Ok(record) => {
            let (ended, app_too) =
                end_kept(api, app, name, &record, local, asking, confirm).await?;
            let parts = parts(&record);
            taken_off = parts.iter().map(|l| l.kind.as_str().to_owned()).collect();
            taken_off_said = parts_said(&parts);
            on_record = Some(record);
            (Some(ended), app_too)
        }
        Err(e) if not_found(&e) => {
            // Signed in to another account, it would look the same: what
            // this machine never trusted under this sign-in is asked about.
            let pin = kept::pinned(&local.pins, &local.pin_key).ok().flatten();
            if pin.is_none() {
                let nobody = CliError::new(
                    Code::NeedsTerminal,
                    t!("worker_delete_account.gone_needs_yes", env),
                )
                .hint(t!(
                    "worker_delete_account.needs_yes_hint",
                    scope = app.scope()
                ));
                let question = t!("worker_delete_account.question_gone", env, app = name);
                ask(asking, true, &question, nobody, confirm)?;
            }
            // A run that deleted the environment and stopped before the
            // app's record, which the person agreed to delete with it, is
            // finished: the agreement stays until then.
            let app_too = agreed(&local.agreed, &local.pin_key)
                .ok()
                .flatten()
                .filter(|a| a.app_too)
                .map(|a| a.app_id);
            (None, app_too)
        }
        Err(e) => return Err(kept::worker_error(name, app, &e)),
    };
    // Read before what was agreed to is forgotten below, and before the
    // app's record, whose delete may stop the run.
    let left = forget_hosts(local, on_record.as_ref());
    let stopped = |e| remote::with_pin_left(e, left.as_ref(), &Say { quiet: json });
    // Before anything here is put away, so that the same command finishes
    // it when it stops.
    let app_record = match &app_to_go {
        Some(id) => Some(delete_app_record(api, app, name, id).await),
        None => None,
    };
    let app_record = app_record.transpose().map_err(stopped)?;
    let mut text = vec![match (ended, taken_off_said) {
        (None, _) => t!("worker_delete_account.already_gone", env),
        (Some(true), None) => t!("worker_delete_account.deleted", env),
        (Some(false), None) => t!("worker_delete_account.deleted_nothing", env),
        (Some(true), Some(lines)) => t!("worker_delete_account.deleted_but_parts", env, lines),
        (Some(false), Some(lines)) => t!("worker_delete_account.deleted_parts_only", env, lines),
    }];
    match app_record {
        Some(AppRecord::Gone) => text.push(t!("worker_delete_account.app_deleted", app = name)),
        Some(AppRecord::Stays) => text.push(t!("worker_delete_account.app_stays", app = name)),
        None => {}
    }
    // What was agreed to goes first: once the account no longer has the
    // environment, nothing may be finished under it again.
    let forgotten = record_agreed(&local.agreed, &local.pin_key, None)
        .and_then(|()| kept::unpin(&local.pins, &local.pin_key))
        .and_then(|()| {
            crate::worker::EnvRecord {
                path: local.path,
                app: name,
                env,
            }
            .forget(&crate::worker::EnvRecord::kept_in_account())
        });
    match &forgotten {
        Ok(()) => text.push(t!("worker_delete_account.forgotten_here")),
        Err(error) => text.push(format!(
            "warning: {}",
            t!(
                "worker_delete_account.not_forgotten",
                error,
                scope = app.scope()
            )
        )),
    }
    text.extend(left.as_ref().map(PinLeft::said));
    let answer = json!({
        "deleted": true,
        "env": env,
        "account": true,
        "already_gone": ended.is_none(),
        "ended": ended.unwrap_or(false),
        "bundle_parts_taken_off": taken_off,
        "app_deleted": app_record == Some(AppRecord::Gone),
        "erpc_toml": forgotten.is_ok(),
        "erpc_toml_error": forgotten.err(),
        "hosts_error": PinLeft::error(left.as_ref()),
    });
    Ok((answer, text.join("\n")))
}

/// Forgets the host keys pinned at a first login (`vps_hosts.json`) of
/// the account's servers the delete ended: the account hands their
/// addresses on, and a pin left there would stop the next server's first
/// login. They are the servers on `record`, the one it ended now, and the
/// rest of what was agreed to, by the account's id of each (an earlier run
/// ended them, and the account has taken them off the record since). A
/// line is no server: those `record` holds, and the Bundle's parts agreed
/// to, are left out. What was agreed to does not say which of its ids are
/// lines, so a line an earlier run ended that `record` no longer holds, or
/// with no `record`, is passed on as one that may be a server: it matches
/// no pin, though a pin that may stay can then be said. An environment
/// deleted elsewhere, with nothing agreed to here, was ended by no run of
/// this delete: its pins stay. Each is known by the account's id of it,
/// and the one this machine trusted by its host key at its address too
/// ([`kept::forget_ended_hosts`]). A step of its own: why a pin could not
/// be forgotten, which keeps nothing else from being put away. The
/// record's address is named only when the account gives it as the
/// address of a server in use there ([`in_use_at`]): with none, it may be
/// a server of the person's own.
pub(super) fn forget_hosts(local: &Local<'_>, record: Option<&EnvDetail>) -> Option<PinLeft> {
    let mut ended: Vec<String> = record
        .map(|r| r.servers.iter().map(|s| s.id.clone()).collect())
        .unwrap_or_default();
    let lines: Vec<&str> = record
        .map(|r| r.lines.iter().map(|l| l.id.as_str()).collect())
        .unwrap_or_default();
    if let Ok(Some(agreement)) = agreed(&local.agreed, &local.pin_key) {
        for id in agreement.ids {
            if !lines.contains(&id.as_str())
                && !agreement.parts.contains(&id)
                && !ended.contains(&id)
            {
                ended.push(id);
            }
        }
    }
    let host = record.and_then(in_use_at);
    kept::forget_ended_hosts(&local.hosts, (&local.pins, &local.pin_key), (&ended, host)).err()
}

/// The address `record` names, when the account gives it as the address of
/// a server in use there, as `server end` checks it before it clears one;
/// none when it gives another, or none.
pub(super) fn in_use_at(record: &EnvDetail) -> Option<&str> {
    let host = record.facts.host.as_deref()?;
    let at = host.parse::<std::net::Ipv4Addr>().ok()?;
    record
        .servers
        .iter()
        .filter(|s| s.slot == account::Slot::Active)
        .filter_map(|s| s.address.as_deref()?.parse::<std::net::Ipv4Addr>().ok())
        .any(|address| address == at)
        .then_some(host)
}

/// The refusals of flags, before anything is reached.
pub(super) fn refuse_flags(app: &App, ask: &DeleteAsk) -> Result<(), CliError> {
    let env = app.env.as_str();
    if ask.forget || !ask.forget_lines.is_empty() {
        return Err(CliError::new(
            Code::Usage,
            t!("worker_delete_account.no_forget", env),
        ));
    }
    if !ask.release_server {
        return Err(
            CliError::new(Code::Usage, t!("worker_delete_account.needs_release", env)).hint(t!(
                "worker_delete_account.needs_release_hint",
                scope = app.scope()
            )),
        );
    }
    Ok(())
}

/// The delete, signed in, with this machine's terminal.
pub(super) async fn run(
    json: bool,
    app: &App,
    ask: &DeleteAsk,
) -> Result<(Value, String), CliError> {
    let (path, m) = crate::worker::load(&app.dir)?;
    refuse_flags(app, ask)?;
    let signed = kept::Signed::open().await?;
    // What putting it away here needs is read before anything is ended.
    let uid = signed.uid().await?;
    let sharing = |host: &str| crate::worker::remote::sharing_host(&path, &m, &app.env, host);
    let local = Local {
        pins: kept::pins_path().map_err(failed)?,
        pin_key: kept::pin_key(&uid, &m.name, &app.env),
        agreed: crate::account::session::beside_config("worker_delete.json").map_err(failed)?,
        hosts: crate::ai::vps_access::pins_path().map_err(failed)?,
        path: &path,
        sharing: &sharing,
    };
    run_with(
        &signed,
        app,
        &m.name,
        &local,
        (ask.yes, json, crate::account::session::has_terminal()),
        crate::node::common::confirm,
    )
    .await
}

/// `erpc worker delete` of an environment kept in the account.
pub(crate) async fn delete(json: bool, app: &App, ask: &DeleteAsk) -> Outcome {
    match run(json, app, ask).await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}
