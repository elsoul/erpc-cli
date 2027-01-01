// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::end_clear::{Address, ask, asked_about, clear, end};
use super::{
    Account, App, Asking, CliError, Code, Duration, Ending, Local, Outcome, PinLeft, Plan, Say,
    Value, account, decide, ending, failed, json, keep_ending, kept, live,
};

/// The end, through `api`: read and decided, asked, read and decided
/// again, recorded here, ended in the account, the address cleared from
/// the record, and this machine's records of it put away. `pause` is the
/// wait after a busy answer that names none.
pub(crate) async fn run_with(
    api: &impl Account,
    (app, name): (&App, &str),
    local: &Local<'_>,
    asking: Asking,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
    pause: Duration,
) -> Result<(Value, String), CliError> {
    let env = app.env.as_str();
    let read = || async {
        let record = api
            .env(name, env)
            .await
            .map_err(|e| kept::worker_error(name, app, &e))?;
        kept::current_format(app, &record)?;
        let open = api
            .open_starts(name, env)
            .await
            .map_err(|e| kept::worker_error(name, app, &e))?;
        Ok::<_, CliError>((record, open))
    };
    let (record, open) = read().await?;
    let app_id = api
        .app(name)
        .await
        .map_err(|e| kept::worker_error(name, app, &e))?
        .id;
    // Unreadable is read as nothing being ended: an address is then not
    // cleared.
    let earlier = ending(&local.endings, &local.pin_key).ok().flatten();
    let plan = decide((&record, open), earlier.as_ref(), &app_id, app)?;
    let mut text = Vec::new();
    let (after, host, server, ours) = match plan {
        Plan::End { server, host } => {
            ask(&server, local, asking, (app, name), confirm)?;
            // The yes was given on the record read before the question:
            // the end goes only to the same server at the same address.
            let (now, open) = read().await?;
            let again = decide((&now, open), earlier.as_ref(), &app_id, app)?;
            let server = asked_about(again, &server, host.as_ref(), app)?;
            let what = Ending {
                app_id,
                server: server.id.clone(),
                host: host.clone(),
            };
            keep_ending(&local.endings, &local.pin_key, Some(&what))
                .map_err(|error| failed(t!("worker_server_end.not_recorded", env, error)))?;
            // Said on stderr under --json too: it cannot be undone.
            Say { quiet: false }.line(&t!("worker_server_end.ending", env));
            let (after, ours) = end(api, &server, (app, name)).await?;
            text.push(match (ours, live(&server.state)) {
                (true, true) => t!("worker_server_end.ended", env),
                (true, false) => t!("worker_server_end.taken_off", env),
                (false, _) => t!("worker_server_end.off_record", env),
            });
            (Some(after), host, Some(server), ours)
        }
        Plan::Clear { host } => {
            text.push(t!("worker_server_end.ended_before", env));
            (Some(record), Some(host), None, false)
        }
        Plan::Tidy => {
            text.push(t!("worker_server_end.tidied", env));
            (None, None, None, false)
        }
    };
    let left = forget_host(local, (server.as_ref(), earlier.as_ref()), host.as_ref());
    text.extend(left.as_ref().map(PinLeft::said));
    let address = match (after, &host) {
        (Some(after), Some(host)) => match clear(api, after, host, (app, name), pause)
            .await
            .map_err(|e| clear_stopped(e, &text, left.as_ref(), asking.json))?
        {
            Address::Cleared => {
                text.push(t!("worker_server_end.cleared"));
                "cleared"
            }
            Address::Gone => {
                text.push(t!("worker_server_end.address_gone"));
                "already_gone"
            }
        },
        _ => "none",
    };
    let forgotten = keep_ending(&local.endings, &local.pin_key, None)
        .and_then(|()| kept::unpin(&local.pins, &local.pin_key));
    if let Err(error) = &forgotten {
        text.push(format!(
            "warning: {}",
            t!("worker_server_end.not_forgotten", error)
        ));
    }
    let answer = json!({
        "env": env,
        "account": true,
        "ended": ours && server.as_ref().is_some_and(|s| live(&s.state)),
        "taken_off": ours,
        "server": server.map(|s| s.id),
        "address": address,
        "forgotten_here": forgotten.is_ok(),
        "hosts_error": PinLeft::error(left.as_ref()),
    });
    Ok((answer, text.join("\n")))
}

/// Forgets the host key pinned at a first login (`vps_hosts.json`) of
/// the account's server this machine ended ([`kept::forget_ended_hosts`]):
/// `server`, now, or the one it set out to end (`earlier`), which a run
/// again finds ended. The account hands its address on, and a pin left
/// there would stop the next server's first login. The pin it could not
/// forget, with the address whose entry it would be, when it is: the
/// record's (`host`), else the one this machine recorded for that server.
/// Its failure keeps nothing else from being done.
pub(super) fn forget_host(
    local: &Local<'_>,
    (server, earlier): (Option<&account::Server>, Option<&Ending>),
    host: Option<&String>,
) -> Option<PinLeft> {
    let ended = [server
        .map(|s| &s.id)
        .or(earlier.map(|e| &e.server))?
        .clone()];
    let host = host.or(earlier.and_then(|e| e.host.as_ref()));
    kept::forget_ended_hosts(
        &local.hosts,
        (&local.pins, &local.pin_key),
        (&ended, host.map(String::as_str)),
    )
    .err()
}

/// `e`, the clear stopping after the end: what the end did is said even
/// then (the first line of `text`), under `--json` too; a pin it left
/// (`left`) is in its details, and said on standard error as a delete
/// that stops says it, without `--json` only.
pub(super) fn clear_stopped(
    e: CliError,
    text: &[String],
    left: Option<&PinLeft>,
    json: bool,
) -> CliError {
    if let Some(first) = text.first() {
        Say { quiet: false }.line(first);
    }
    crate::worker::remote::with_pin_left(e, left, &Say { quiet: json })
}

/// The end, signed in, with this machine's terminal.
pub(super) async fn run(json: bool, app: &App, yes: bool) -> Result<(Value, String), CliError> {
    let (path, m) = crate::worker::load(&app.dir)?;
    if !kept::kept_there(&m, &app.env) {
        return Err(CliError::new(
            Code::Usage,
            t!("worker_server_end.in_erpc_toml", env = app.env.as_str()),
        ));
    }
    let signed = kept::Signed::open().await?;
    let uid = signed.uid().await?;
    let sharing = |host: &str| crate::worker::remote::sharing_host(&path, &m, &app.env, host);
    let local = Local {
        pins: kept::pins_path().map_err(failed)?,
        pin_key: kept::pin_key(&uid, &m.name, &app.env),
        endings: crate::account::session::beside_config("worker_server_end.json")
            .map_err(failed)?,
        hosts: crate::ai::vps_access::pins_path().map_err(failed)?,
        sharing: &sharing,
    };
    run_with(
        &signed,
        (app, &m.name),
        &local,
        Asking {
            yes,
            json,
            terminal: crate::account::session::has_terminal(),
        },
        crate::node::common::confirm,
        Duration::from_secs(6),
    )
    .await
}

/// `erpc worker server end`.
pub(crate) async fn end_server(json: bool, app: &App, yes: bool) -> Outcome {
    match run(json, app, yes).await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}
