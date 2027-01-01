// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AccountCode, App, Asking, CliError, Duration, EnvDetail, FirstLogin, Ipv4Addr, Logins,
    NotReady, PAUSE, PORT, PasswordStatus, Prepared, PutEnv, Reading, Say, WAIT_TRIES, WRITE_TRIES,
    WorkerError, failed, kept, ready_at, run_with, to_log_in,
};

/// Waits for the account to say server `id` of `record` is ready, and for
/// its SSH to answer; gives the address and what the SSH side prepared.
pub(super) async fn wait_ready(
    api: &impl Reading,
    logins: &impl Logins,
    (app, name): (&App, &str),
    mut record: EnvDetail,
    id: &str,
    pause: Duration,
    say: &Say,
) -> Result<(Ipv4Addr, Prepared), CliError> {
    let env = app.env.as_str();
    let secs = pause.as_secs().to_string();
    // At a terminal, a spinner with tips from the first round that finds
    // the server not ready until this returns ([`crate::worker::tips`]).
    let mut waiting: Option<crate::worker::tips::Busy> = None;
    for read in 1..=WAIT_TRIES {
        let server = to_log_in(&record).filter(|s| s.id == id).ok_or_else(|| {
            failed(t!("worker_first_login.changed", env))
                .hint(t!("worker_first_login.again_hint", scope = app.scope()))
        })?;
        if let Some(ip) = ready_at(server) {
            match logins.prepare(id, &ip.to_string()).await {
                Ok(prepared) => return Ok((ip, prepared)),
                Err(NotReady::Stop(why)) => {
                    return Err(failed(t!(
                        "worker_first_login.cannot_log_in",
                        env,
                        why = kept::shown(&why)
                    )));
                }
                Err(NotReady::Yet(_)) => {}
            }
        }
        if read == WAIT_TRIES {
            break;
        }
        let line = t!("worker_first_login.waiting", env, secs = secs.as_str());
        match &waiting {
            Some(waiting) => waiting.again(say, line),
            None => waiting = Some(crate::worker::tips::busy(say, line)),
        }
        tokio::time::sleep(pause).await;
        record = api
            .env(name, env)
            .await
            .map_err(|e| kept::worker_error(name, app, &e))?;
    }
    Err(failed(t!("worker_first_login.not_ready", env))
        .hint(t!("worker_first_login.again_hint", scope = app.scope())))
}

/// The server's first login from the account, read once.
pub(super) async fn read_login(
    api: &impl Reading,
    (app, name): (&App, &str),
    id: &str,
) -> Result<FirstLogin, CliError> {
    let env = app.env.as_str();
    api.first_login(name, env, id).await.map_err(|e| match &e {
        WorkerError::Refused(r) if r.code == Some(AccountCode::RateLimited) => failed(t!(
            "worker_first_login.busy",
            secs = r.retry_after().unwrap_or(60).to_string()
        ))
        .hint(t!("worker_first_login.again_hint", scope = app.scope())),
        WorkerError::Refused(r) if r.code == Some(AccountCode::CredentialUnavailable) => {
            let message = if r.reason().as_deref() == Some("server_gone") {
                t!("worker_first_login.gone", env)
            } else {
                t!("worker_first_login.no_machine", env)
            };
            failed(message).hint(t!("worker_first_login.again_hint", scope = app.scope()))
        }
        WorkerError::Refused(r) if r.code == Some(AccountCode::ServerNotFound) => {
            failed(t!("worker_first_login.changed", env))
                .hint(t!("worker_first_login.again_hint", scope = app.scope()))
        }
        // A reply that could not be read is not quoted: it may hold the
        // password.
        WorkerError::Api(erpc_api::ApiError::Malformed(_)) => {
            failed(t!("worker_first_login.unreadable", env))
        }
        _ => kept::worker_error(name, app, &e),
    })
}

/// Why `login` has no password to log in with, for the person.
pub(super) fn no_password(login: &FirstLogin) -> String {
    match login.password_status {
        PasswordStatus::Visible => t!("worker_first_login.no_password_empty"),
        PasswordStatus::Pending => t!("worker_first_login.no_password_pending"),
        PasswordStatus::Deleted => t!("worker_first_login.no_password_deleted"),
        _ => t!("worker_first_login.no_password_none"),
    }
}

/// Writes the address, `host_key` and `user` of server `id` at `ip` to the
/// account's record, expecting `record`'s revision. A busy account is
/// waited for; a record changed under the write is read again and written
/// again while it names the same server at the same address with no host
/// key. Each way it stops says that the key is on the server already.
pub(super) async fn write_facts(
    api: &impl Reading,
    (app, name): (&App, &str),
    mut record: EnvDetail,
    (id, ip): (&str, Ipv4Addr),
    (host_key, user): (&str, &str),
) -> Result<(), CliError> {
    let env = app.env.as_str();
    let stop = |key: &str| {
        failed(match key {
            "busy" => t!("worker_first_login.not_written_busy", env),
            _ => t!("worker_first_login.not_written", env),
        })
        .hint(t!("worker_first_login.again_hint", scope = app.scope()))
    };
    // Any other failure of the account's, said with the key on the server.
    // A failed write is said as not written only when it surely was not.
    let key_in = |e: &WorkerError, sent: bool| {
        let unknown = sent && !surely_not_written(e);
        let e = kept::worker_error(name, app, e);
        let hint = e
            .hint
            .clone()
            .unwrap_or_else(|| t!("worker_first_login.again_hint", scope = app.scope()));
        let why = e.message.as_str();
        let message = if unknown {
            t!("worker_first_login.not_written_unknown", env, why)
        } else {
            t!("worker_first_login.not_written_error", env, why)
        };
        CliError { message, ..e }.hint(hint)
    };
    let mut last = "changed";
    for write in 1..=WRITE_TRIES {
        let mut facts = record.facts.clone();
        facts.host = Some(ip.to_string());
        facts.host_key = Some(host_key.to_owned());
        facts.ssh_user = Some(user.to_owned());
        facts.ssh_port = (PORT != 22).then_some(PORT);
        let body = PutEnv::new(record.revision, facts).keeping_deploy(&record);
        match api.put_env(name, env, &body).await {
            Ok(_) => return Ok(()),
            Err(WorkerError::Refused(r)) if r.code == Some(AccountCode::RateLimited) => {
                last = "busy";
                if write < WRITE_TRIES {
                    tokio::time::sleep(Duration::from_secs(r.retry_after().unwrap_or(6).min(30)))
                        .await;
                }
            }
            Err(WorkerError::Refused(r)) if r.code == Some(AccountCode::RevisionConflict) => {
                last = "changed";
                if write == WRITE_TRIES {
                    break;
                }
                record = api.env(name, env).await.map_err(|e| key_in(&e, false))?;
                let same = to_log_in(&record)
                    .filter(|s| s.id == id)
                    .and_then(|s| s.address.as_deref())
                    == Some(ip.to_string().as_str());
                if !same {
                    return Err(stop("changed"));
                }
            }
            Err(e) => return Err(key_in(&e, true)),
        }
    }
    Err(stop(last))
}

/// Whether a write that failed with `e` surely was not taken: the account
/// refused it with a code (a 4xx), the session was refused (a 401), or it
/// was never sent. Anything else may have been taken: no answer, one that
/// could not be read, a 5xx, or a refusal with no code from in front of
/// the account.
pub(crate) fn surely_not_written(e: &WorkerError) -> bool {
    use erpc_api::ApiError;
    match e {
        WorkerError::Refused(r) => r.code.is_some() && (400..500).contains(&r.status),
        WorkerError::Api(
            ApiError::Unauthorized
            | ApiError::NoAccount
            | ApiError::Http(erpc_auth::HttpError::Client(_)),
        )
        | WorkerError::Session(_)
        | WorkerError::Name { .. }
        | WorkerError::WalletKey { .. }
        | WorkerError::StartKey
        | WorkerError::Id => true,
        _ => false,
    }
}

/// The first login before `erpc worker deploy` of environment `app.env`,
/// kept in the account, of the app named `name`.
pub(crate) async fn before_deploy(json: bool, app: &App, name: &str) -> Result<(), CliError> {
    let signed = kept::Signed::open().await?;
    run_with(
        &signed,
        &crate::ai::vps_access::AccountLogins,
        (app, name),
        Asking {
            json,
            terminal: crate::account::session::has_terminal(),
        },
        crate::node::common::confirm,
        PAUSE,
    )
    .await
}
