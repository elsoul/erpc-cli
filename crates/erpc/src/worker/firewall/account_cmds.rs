// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_lists::{Unread, stops};
use super::account_put::{Going, account_lists_json, list_in, put_account, repair_account};
use super::account_write::{Change, Reached, account_edited};
use super::report::{report, report_as, reported_change};
use super::toml_cmds::unchanged;
use super::{
    App, Cidr, CliError, Env, IpAddr, Outcome, Port, Said, Say, Server, UnitId, failed, go_ahead,
    kept,
};

/// What `allow` and `deny` of an environment kept in the account say when
/// the list is as asked already ([`unchanged`]), with the account's lists
/// as it keeps them (`record`) under `account` in the JSON.
pub(super) fn unchanged_in_account(
    json: bool,
    worker: &str,
    (env, record): (&Env, &erpc_api::worker::EnvDetail),
    change: Change<'_>,
    scope: &str,
) -> Said {
    match unchanged(json, worker, env, change.addresses, change.allow, scope) {
        Said::Json(mut body) => {
            body["account"] = account_lists_json(record);
            Said::Json(body)
        }
        text @ Said::Text(_) => text,
    }
}

/// `erpc worker firewall allow|deny` of an environment kept in the
/// account, through `api` and `going`: checked before anything, the server
/// first, then the account's record of the lists; erpc.toml is not
/// changed. A `deny` that only takes entries off always lands: while
/// something else still stops the lists, in the account's record alone
/// ([`repair_account`]).
pub(super) async fn change_in<S, F, R>(
    api: &impl kept::Account,
    held: &kept::Kept,
    app: &App,
    change: Change<'_>,
    going: Going<'_, S, F, R>,
) -> Result<Outcome, CliError>
where
    S: Server,
    F: FnOnce() -> Result<(), CliError>,
    R: FnOnce(&Env) -> Result<(S, Option<IpAddr>), CliError>,
{
    let m = &held.manifest;
    let env = crate::worker::env_of(m, app)?.clone();
    let id = UnitId::new(&m.unit_id(&app.env)).map_err(failed)?;
    let scope = app.scope();
    let json = going.json;
    let say = going.say;
    let unread = Unread::of(&held.record);
    let Some((after, left)) = account_edited(m.waf.is_some(), &env, &unread, change)? else {
        // Nothing to change: what stops the lists, if anything does, is
        // said rather than "sync applies them again".
        let stopped = stops(m, &env, &unread);
        if !stopped.is_empty() {
            return Err(stopped.error(&scope));
        }
        let said = unchanged_in_account(json, id.as_str(), (&env, &held.record), change, &scope);
        return Ok(said.done());
    };
    let stopped = stops(m, &after, &left);
    if !stopped.is_empty() {
        if change.allow {
            return Err(stopped.error(&scope));
        }
        return repair_account(api, held, app, change, (&after, &left), &stopped, going).await;
    }
    let (id, synced) = put_account(api, held, app, &after, &left, going).await?;
    // Taking erpc's own address off SSH would lock this machine out: it
    // stays, and is said to.
    if change.to == Port::Ssh && !change.allow {
        for typed in change.addresses {
            if let Ok(cidr) = Cidr::parse_any(typed)
                && synced.ssh_allow.contains(&cidr.address())
            {
                say.line(&t!("worker_firewall.kept_own", address = cidr.address()));
            }
        }
    }
    let body = reported_change(id.as_str(), &synced);
    report_as(json, &id, m, &synced, &scope, body)
}

/// `erpc worker firewall sync` of an environment kept in the account,
/// through `api` and `going`: the server's firewall made what the
/// account's lists say, and erpc's own address written back when it was
/// added.
pub(super) async fn sync_in<S, F, R>(
    api: &impl kept::Account,
    held: &kept::Kept,
    app: &App,
    going: Going<'_, S, F, R>,
) -> Result<Outcome, CliError>
where
    S: Server,
    F: FnOnce() -> Result<(), CliError>,
    R: FnOnce(&Env) -> Result<(S, Option<IpAddr>), CliError>,
{
    let m = &held.manifest;
    let env = crate::worker::env_of(m, app)?.clone();
    let unread = Unread::of(&held.record);
    let json = going.json;
    let (id, synced) = put_account(api, held, app, &env, &unread, going).await?;
    report(json, &id, m, &synced, &app.scope())
}

/// What `erpc worker firewall` was asked to do, of which app.
#[derive(Debug, Clone)]
pub(crate) enum FirewallAsk {
    List,
    Sync {
        yes: bool,
    },
    Change {
        to: Port,
        addresses: Vec<String>,
        allow: bool,
        yes: bool,
    },
}

/// `erpc worker firewall` of an environment kept in the account, through
/// `api`, `pins` and `reach`, asking as `go_ahead` does (`--yes` answers).
pub(crate) async fn account<S, R>(
    json: bool,
    app: &App,
    ask: FirewallAsk,
    (api, held): (&impl kept::Account, &kept::Kept),
    pins: std::path::PathBuf,
    reach: R,
) -> Outcome
where
    S: Server,
    R: FnOnce(&Env) -> Result<(S, Option<IpAddr>), CliError>,
{
    let say = Say { quiet: json };
    let refused = t!("worker_firewall.nothing_changed");
    let held = &with_udp_line(held, app);
    let run = async {
        match ask {
            FirewallAsk::List => list_in(json, app, held, &pins, reach),
            FirewallAsk::Sync { yes } => {
                let going = Going::new(json, || go_ahead(yes, &refused), reach, pins, &say);
                sync_in(api, held, app, going).await
            }
            FirewallAsk::Change {
                to,
                addresses,
                allow,
                yes,
            } => {
                let going = Going::new(json, || go_ahead(yes, &refused), reach, pins, &say);
                let change = Change {
                    to,
                    addresses: &addresses,
                    allow,
                };
                change_in(api, held, app, change, going).await
            }
        }
    };
    run.await.unwrap_or_else(Into::into)
}

/// `held`, its environment with the first UDP Forwarding line the
/// account's record holds that has not ended, read as a deploy reads where
/// it sends and from where
/// ([`crate::worker::deploy_account::udp_for_firewall`]): what these
/// commands put on the server keeps the port a deploy opened for it, to
/// the addresses the record says it sends from. Its state, its port and a
/// second line are not read here, as the firewall commands of an
/// environment kept in `erpc.toml` do not read them: a line a deploy
/// refuses for one of those keeps its port open to its sources. One
/// pointed at no server has no port; one sending elsewhere, or with a
/// destination or a sending address erpc does not read, has its port
/// closed, said on stderr, under `--json` too, with why.
pub(super) fn with_udp_line(held: &kept::Kept, app: &App) -> kept::Kept {
    let mut held = held.clone();
    let line =
        crate::worker::deploy_account::udp_for_firewall(app, &held.record).unwrap_or_else(|e| {
            Say { quiet: false }.line(&format!(
                "warning: {}",
                t!("worker_firewall.account_udp_closed", why = e.message)
            ));
            None
        });
    if let (Some(line), Some(env)) = (line, held.manifest.env.get_mut(&app.env)) {
        env.lines.push(line);
    }
    held
}

/// [`account`], through `api` and this machine's pins at `pins`, reaching
/// the server over SSH.
pub(crate) async fn account_kept(
    json: bool,
    app: &App,
    ask: FirewallAsk,
    (api, held): (&impl kept::Account, &kept::Kept),
    pins: std::path::PathBuf,
) -> Outcome {
    let id = match UnitId::new(&held.manifest.unit_id(&app.env)).map_err(failed) {
        Ok(id) => id,
        Err(e) => return e.into(),
    };
    account(json, app, ask, (api, held), pins, |env: &Env| {
        Reached::open(app, env, &id)
    })
    .await
}
