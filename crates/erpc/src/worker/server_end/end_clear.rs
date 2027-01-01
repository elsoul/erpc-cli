// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Account, AccountCode, App, Asking, BUSY_WAIT_MAX, CliError, Code, Duration, Ended, EnvDetail,
    Local, Plan, PutEnv, WRITE_TRIES, WorkerError, account, address_of, failed, kept, live,
    server_said,
};

/// Asks about the end of `server`: at a terminal, or not at all under
/// `--yes`. What this machine's list may have on it, by the address the
/// account gives for it, is named in the question, and then only a
/// terminal will do; a server with no address given is compared with
/// nothing.
pub(super) fn ask(
    server: &account::Server,
    local: &Local<'_>,
    asking: Asking,
    (app, name): (&App, &str),
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(), CliError> {
    let env = app.env.as_str();
    let scope = app.scope();
    // The server's own address, which the record's is when it names one.
    let sharing = match address_of(server) {
        Some(at) => (local.sharing)(&at.to_string())?,
        None => crate::worker::remote::Sharing::default(),
    };
    let what = server_said(server);
    let question = if live(&server.state) {
        t!("worker_server_end.question", env, app = name, what)
    } else {
        t!("worker_server_end.question_gone", env, app = name)
    };
    if !sharing.named.is_empty() {
        let others = sharing.named.join(&t!("worker_account.list_sep"));
        if asking.yes || asking.json || !asking.terminal {
            let code = if asking.yes {
                Code::Usage
            } else {
                Code::NeedsTerminal
            };
            return Err(
                CliError::new(code, t!("worker_server_end.shared", env, others)).hint(
                    if sharing.unread {
                        t!("worker_server_end.shared_unread_hint", scope = &scope)
                    } else {
                        t!("worker_server_end.shared_hint", scope = &scope)
                    },
                ),
            );
        }
        let note = t!("worker_server_end.shared_note", others);
        return said_yes(&format!("{note} {question}"), confirm);
    }
    if asking.yes {
        return Ok(());
    }
    if asking.json || !asking.terminal {
        return Err(
            CliError::new(Code::NeedsTerminal, t!("worker_server_end.needs_yes", env))
                .hint(t!("worker_server_end.needs_yes_hint", scope = &scope)),
        );
    }
    said_yes(&question, confirm)
}

pub(super) fn said_yes(
    question: &str,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(), CliError> {
    if confirm(question).map_err(failed)? {
        Ok(())
    } else {
        Err(CliError::new(
            Code::Declined,
            t!("worker_server_end.declined"),
        ))
    }
}

/// The wait a busy answer `r` is given: what it asks for, else `pause`,
/// and never more than [`BUSY_WAIT_MAX`].
pub(super) fn busy_wait(r: &account::Refusal, pause: Duration) -> Duration {
    r.retry_after()
        .map_or(pause, Duration::from_secs)
        .min(Duration::from_secs(BUSY_WAIT_MAX))
}

/// Why `e` failed, said in erpc's words: a refusal by its status, code and
/// reason, never by the account's own text (which may say to end
/// something); any other failure as erpc says it.
pub(super) fn why(e: &WorkerError, (app, name): (&App, &str)) -> CliError {
    match e {
        WorkerError::Refused(r) => {
            let code = r
                .code
                .as_ref()
                .map_or_else(|| "none".to_owned(), |c| crate::storage::clean(c.as_str()));
            let status = r.status;
            failed(match r.reason() {
                Some(reason) => t!("worker_server_end.refused_why_reason", status, code, reason),
                None => t!("worker_server_end.refused_why", status, code),
            })
        }
        _ => kept::worker_error(name, app, e),
    }
}

/// What the account's answer `e` to the end of a server still on the
/// record (as `state`) is said as, with what to do.
pub(super) fn still_there(
    e: &WorkerError,
    state: &account::State,
    (app, name): (&App, &str),
) -> CliError {
    let env = app.env.as_str();
    let scope = app.scope();
    let why = why(e, (app, name));
    let state = crate::storage::clean(state.as_str());
    let reason = match e {
        WorkerError::Refused(r) if r.code == Some(AccountCode::EndRefused) => r.reason(),
        _ => None,
    };
    let hint = match reason.as_deref() {
        Some("not_hourly") => Some(t!("worker_server_end.not_hourly_hint")),
        Some("operation_in_progress") => {
            let seconds = match e {
                WorkerError::Refused(r) => r.retry_after().unwrap_or(30),
                _ => 30,
            };
            Some(t!("worker_server_end.busy_hint", scope = &scope, seconds))
        }
        _ if matches!(e, WorkerError::Refused(_)) => {
            Some(t!("worker_server_end.status_hint", scope = &scope))
        }
        _ => why.hint.clone(),
    };
    let e = failed(t!(
        "worker_server_end.still_there",
        env,
        state,
        why = why.message.as_str()
    ));
    match hint {
        Some(hint) => e.hint(hint),
        None => e,
    }
}

/// Sends the end of `server`, and reads the record after it: from this
/// run's own 200, or read again after any other answer. The record with
/// the server off it, and whether it was this run's 200; or why the run
/// stops.
pub(super) async fn end(
    api: &impl Account,
    server: &account::Server,
    (app, name): (&App, &str),
) -> Result<(EnvDetail, bool), CliError> {
    let env = app.env.as_str();
    let scope = app.scope();
    let answer = api
        .end_server(name, env, &account::Slot::Active, &server.id)
        .await;
    let error = match answer {
        Ok(Ended::Done(after)) => return Ok((*after, true)),
        Ok(_) => None,
        Err(e) => Some(e),
    };
    let now = match api.env(name, env).await {
        Ok(now) => now,
        Err(read) => {
            let why = match &error {
                Some(e) => why(e, (app, name)).message,
                None => why(&read, (app, name)).message,
            };
            return Err(failed(t!("worker_server_end.end_unknown", env, why))
                .hint(t!("worker_server_end.status_hint", scope = &scope)));
        }
    };
    if let Some(still) = now.servers.iter().find(|s| s.id == server.id) {
        return Err(match &error {
            Some(e) => still_there(e, &still.state, (app, name)),
            None => failed(t!(
                "worker_server_end.pending",
                env,
                state = crate::storage::clean(still.state.as_str())
            ))
            .hint(t!("worker_server_end.again_hint", scope = &scope)),
        });
    }
    if !now.servers.is_empty() {
        return Err(failed(t!("worker_server_end.changed", env))
            .hint(t!("worker_server_end.status_hint", scope = &scope)));
    }
    Ok((now, false))
}

/// The facts of `record` with the server's address, host key and login
/// cleared.
pub(super) fn cleared(record: &EnvDetail) -> PutEnv {
    let mut facts = record.facts.clone();
    facts.host = None;
    facts.host_key = None;
    facts.ssh_user = None;
    facts.ssh_port = None;
    PutEnv::new(record.revision, facts).keeping_deploy(record)
}

/// What became of the address a run set out to clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Address {
    /// This run's write of the record without it was answered.
    Cleared,
    /// The record, as read, no longer holds it.
    Gone,
}

/// Clears the address `host` from `record`, a record with no server on
/// it: written at the revision read, after a busy answer again, and after
/// a revision conflict again while the record, read again, holds that
/// address and no server; after any other failure, said from the record
/// read again.
pub(super) async fn clear(
    api: &impl Account,
    mut record: EnvDetail,
    host: &str,
    (app, name): (&App, &str),
    pause: Duration,
) -> Result<Address, CliError> {
    let env = app.env.as_str();
    let scope = app.scope();
    let shown = crate::storage::clean(host);
    let changed = || {
        failed(t!(
            "worker_server_end.clear_changed",
            env,
            host = shown.as_str()
        ))
        .hint(t!("worker_server_end.status_hint", scope = &scope))
    };
    if !record.servers.is_empty() {
        return Err(changed());
    }
    match record.facts.host.as_deref() {
        None => return Ok(Address::Gone),
        Some(at) if at != host => return Err(changed()),
        Some(_) => {}
    }
    let mut write = 0;
    loop {
        write += 1;
        let Err(e) = api.put_env(name, env, &cleared(&record)).await else {
            return Ok(Address::Cleared);
        };
        if let WorkerError::Refused(r) = &e
            && r.code == Some(AccountCode::RateLimited)
            && write < WRITE_TRIES
        {
            tokio::time::sleep(busy_wait(r, pause)).await;
            continue;
        }
        let why = why(&e, (app, name)).message;
        let Ok(now) = api.env(name, env).await else {
            return Err(failed(t!("worker_server_end.clear_unknown", env, why))
                .hint(t!("worker_server_end.status_hint", scope = &scope)));
        };
        if !now.servers.is_empty() {
            return Err(changed());
        }
        match now.facts.host.as_deref() {
            None => return Ok(Address::Gone),
            Some(at) if at != host => return Err(changed()),
            Some(_) => {}
        }
        let conflict =
            matches!(&e, WorkerError::Refused(r) if r.code == Some(AccountCode::RevisionConflict));
        if !conflict || write == WRITE_TRIES {
            return Err(failed(t!(
                "worker_server_end.clear_failed",
                env,
                host = shown.as_str(),
                why
            ))
            .hint(t!("worker_server_end.clear_hint", scope = &scope)));
        }
        record = now;
    }
}

/// The server in use as decided on after the yes (`again`), when it is
/// the one asked about: the same server, as live or as gone as it was,
/// at the same address.
pub(super) fn asked_about(
    again: Plan,
    server: &account::Server,
    host: Option<&String>,
    app: &App,
) -> Result<account::Server, CliError> {
    match again {
        Plan::End { server: s, host: h }
            if s.id == server.id && h.as_ref() == host && live(&s.state) == live(&server.state) =>
        {
            Ok(s)
        }
        _ => Err(failed(t!(
            "worker_server_end.changed_asked",
            env = app.env.as_str()
        ))
        .hint(t!("worker_server_end.status_hint", scope = &app.scope()))),
    }
}
