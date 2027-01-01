// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::lines_udp::udp_line_said;
use super::missing_vps::{Asking, pending_vps, record_without_missing};
use super::starts_record::{Found, ServerStart, Waiting, line_name_in, server_named};
use super::*;

/// Buys a new hourly VPS and puts it on record at once; the caller waits
/// for it. Its request is on record from before it leaves (`start`), and
/// leaves the record in the write that puts the VPS there.
pub(super) async fn buy(
    api: Api,
    at: &Where,
    mut start: ServerStart<'_>,
    on_record: &RefCell<Vec<String>>,
    scope: &str,
    say: &Say,
) -> Result<Waiting, CliError> {
    let (region, plan) = (at.region.as_deref(), at.plan.as_deref());
    let resource = vps::buy(&api, region, plan, scope, say, &mut start).await?;
    let ServerStart {
        env: mut base,
        record: kept,
        ..
    } = start;
    base.starting.remove(&StartOf::Server);
    let save = |r: &Resource| {
        kept.save(
            &Env {
                resource: Some(r.clone()),
                ..base.clone()
            },
            None,
        )
    };
    on_record_then(resource, save, on_record, scope, |r| async move {
        Ok(Waiting::Vps(api, r))
    })
    .await
}

/// Puts `resource`, just bought, on record (`save`), then waits for it
/// (`ready`): in that order, so that whatever the wait does, the next
/// deploy finds it. A record that cannot be written says what is charged.
pub(super) async fn on_record_then<F, T>(
    resource: Resource,
    save: impl FnOnce(&Resource) -> Result<(), String>,
    on_record: &RefCell<Vec<String>>,
    scope: &str,
    ready: impl FnOnce(Resource) -> F,
) -> Result<T, CliError>
where
    F: core::future::Future<Output = Result<T, CliError>>,
{
    let id = resource.id.clone();
    save(&resource).map_err(|e| {
        let hint = t!("worker_deploy.vps.not_kept_hint", id, scope);
        failed(t!("worker_deploy.vps.not_kept", id, error = e)).hint(hint)
    })?;
    on_record.borrow_mut().push(server_named(&id));
    ready(resource).await
}

/// The server: the environment's, one on record that was bought and not
/// yet ready, or one chosen, started or named now.
pub(super) async fn server(
    m: &Manifest,
    app: &App,
    at: &Where,
    base: &Env,
    kept: &EnvRecord<'_>,
    on_record: &RefCell<Vec<String>>,
    say: &Say,
) -> Result<Found, CliError> {
    let env_name = app.env.as_str();
    let scope = &app.scope();
    let found = |server, new_env, bought| Found {
        server,
        new_env,
        bought,
    };
    if let Some(env) = m.env.get(env_name).filter(|e| e.host.is_some()) {
        let target = crate::worker::remote::target(app, env)?;
        let resource = env.resource.clone().unwrap_or(Resource {
            kind: erpc_worker::manifest::ResourceKind::Vps,
            id: String::new(),
            region: None,
            hourly: false,
        });
        return Ok(found(
            Waiting::Ready(Server { target, resource }),
            false,
            false,
        ));
    }
    // A VPS an earlier deploy bought and put on record, which stopped
    // before the VPS was ready: taken up rather than bought again. `base`
    // is the record, less a VPS the person took off it ([`drop_ended_vps`]).
    if let Some(resource) = pending_vps(Some(base)) {
        say.line(&t!("worker_deploy.vps.taking_up", id = resource.id));
        on_record.borrow_mut().push(server_named(&resource.id));
        let api = Api::open().await?.accepting(at.starts.accepted());
        return Ok(found(Waiting::Vps(api, resource.clone()), true, false));
    }
    if let Some(host) = &at.host {
        let port = at.port.unwrap_or(22);
        let host_key =
            crate::node::common::host_key(host, port, None, at.fingerprint.as_deref(), say)
                .map_err(failed)?;
        let identity = crate::ai::vps_access::login_identity().map_err(failed)?;
        return Ok(found(
            Waiting::Ready(Server {
                target: Target {
                    host: host.clone(),
                    port,
                    user: at.user.clone().unwrap_or_else(|| "root".to_owned()),
                    host_key,
                    identity,
                },
                resource: Resource {
                    kind: erpc_worker::manifest::ResourceKind::Vps,
                    id: String::new(),
                    region: None,
                    hourly: false,
                },
            }),
            true,
            false,
        ));
    }
    let api = Api::open().await?.accepting(at.starts.accepted());
    if let Some(id) = at.vps {
        return Ok(found(
            Waiting::Ready(vps::existing(&api, id, false).await?),
            true,
            false,
        ));
    }
    let start = || ServerStart {
        env: base.clone(),
        record: kept,
        fresh: !m.env.contains_key(env_name),
        scope,
    };
    if at.new_vps {
        let server = buy(api, at, start(), on_record, scope, say).await?;
        return Ok(found(server, true, true));
    }
    if !crate::account::session::has_terminal() {
        return Err(CliError::new(
            Code::NeedsTerminal,
            t!("worker_deploy.server.no_terminal", env = env_name),
        )
        .hint(t!("worker_deploy.server.no_terminal_hint")));
    }
    let region = vps::nearest_region();
    match pick(&api, t!("worker_deploy.server.new_vps", region)).await? {
        Picked::Server(id) => Ok(found(
            Waiting::Ready(vps::existing(&api, id, false).await?),
            true,
            false,
        )),
        Picked::New => {
            let server = buy_picked(api, at, region, start(), on_record, say).await?;
            Ok(found(server, true, true))
        }
    }
}

/// What the person picked to run a new environment on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Picked {
    /// A server of the account, by its id.
    Server(i64),
    /// A new one.
    New,
}

/// Asks at the terminal which server a new environment runs on: one of the
/// account's running servers, or a new one, offered last as `new` says.
pub(crate) async fn pick(api: &Api, new: String) -> Result<Picked, CliError> {
    let running = vps::running(api).await?;
    let mut options: Vec<String> = running
        .iter()
        .map(|(id, ip, region, spec)| format!("{}  {ip}  {region}", vps::worker_id(id, spec)))
        .collect();
    options.push(new);
    let question = t!("worker_deploy.server.which");
    let i = crate::cli::prompt::pick(&question, &options, None).map_err(failed)?;
    Ok(running
        .get(i)
        .map_or(Picked::New, |(id, ..)| Picked::Server(*id)))
}

/// Buys the new VPS picked at the terminal, in `--region`, else `nearest`:
/// first asked whether a UDP Forwarding line asked for sends from there
/// ([`udp_region_for_new_vps`]), since a VPS bought where its line cannot
/// be would be left charged.
pub(super) async fn buy_picked(
    api: Api,
    at: &Where,
    nearest: &str,
    start: ServerStart<'_>,
    on_record: &RefCell<Vec<String>>,
    say: &Say,
) -> Result<Waiting, CliError> {
    udp_region_for_new_vps(&api, at, nearest).await?;
    let scope = start.scope;
    buy(api, at, start, on_record, scope, say).await
}

/// A new VPS picked at the terminal, about to be bought in `--region`,
/// else `nearest`: where a UDP Forwarding line asked for would send from
/// is known now, and refused before the VPS is bought there when its plan
/// does not send from it. Nothing to ask without `--udp`, or with
/// `--udp-region`, which was checked before the server was chosen.
pub(super) async fn udp_region_for_new_vps(
    api: &Api,
    at: &Where,
    nearest: &str,
) -> Result<(), CliError> {
    match at.lines.iter().find(|(kind, _)| *kind == LineKind::Udp) {
        Some((_, plan)) if at.udp_region.is_none() => {
            let region = at.region.as_deref().unwrap_or(nearest);
            vps::udp_region_ready(api, plan.as_deref(), region).await
        }
        _ => Ok(()),
    }
}

/// What the summary says of a UDP Forwarding line besides its record.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct UdpState {
    /// `--udp-any-source`: its port is open to any IPv4 address when
    /// user-api names none it sends from.
    pub(super) any_source: bool,
    /// Whether a pending line is charged now, as the credit snapshot says;
    /// `None` when there is none, or the snapshot could not be read.
    pub(super) pending_charged: Option<bool>,
}

/// What the environment has on record and is charged for, as the end of a
/// deploy says it: each line and where it lets the server in from, and the
/// hourly server.
pub(super) fn on_record_said(
    lang: Lang,
    env: &Env,
    resource: &Resource,
    udp: UdpState,
    scope: &str,
) -> Vec<String> {
    let mut text = Vec::new();
    for line in &env.lines {
        if line.kind == LineKind::Udp {
            let charged = udp.pending_charged.filter(|_| line.is_pending());
            text.push(udp_line_said(lang, line, udp.any_source, charged, scope));
            continue;
        }
        let (name, endpoint) = (line_name_in(lang, line.kind, &line.id), &line.endpoint);
        text.push(if line.hourly {
            said_in!(
                lang,
                t!("worker_deploy.done.line_hourly", name, endpoint, scope)
            )
        } else {
            said_in!(lang, t!("worker_deploy.done.line", name, endpoint))
        });
    }
    if resource.hourly {
        text.push(said_in!(lang, t!("worker_deploy.done.hourly_vps", scope)));
    }
    text
}

/// Takes off the record (`kept`) a VPS an earlier deploy bought and never
/// reached that is missing from the account signed in to
/// ([`vps::on_account`]), once the person at the terminal says so:
/// it has ended outside erpc (in the dashboard, or by support), or it is
/// another account's, which only they can tell. Then this
/// deploy goes on as for an environment with no server, asking for one as
/// it would, instead of waiting for one that is not there. With nobody to
/// ask (no terminal, `--json`) it stops and says how to take it off the
/// record; `--yes` does not answer this. When the account cannot be read,
/// or has it, the record stays and the deploy takes the VPS up.
pub(super) async fn drop_ended_vps(
    env: &mut Env,
    kept: &EnvRecord<'_>,
    scope: &str,
    say: &Say,
) -> Result<(), CliError> {
    let Some(resource) = pending_vps(Some(env)).cloned() else {
        return Ok(());
    };
    let Ok(api) = Api::open().await else {
        return Ok(());
    };
    let seen = vps::on_account(&api, &resource, say).await;
    let asking = Asking {
        can_ask: vps::can_ask(say.quiet, crate::account::session::has_terminal()),
        ask: |question: &str| crate::node::common::confirm(question).map_err(failed),
    };
    let save = |without: &Env| kept.save(without, None);
    record_without_missing(env, &seen, scope, asking, save, say)
}
