// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    App, CliError, DeployedApp, DeployedSecret, DeployedWaf, EnvDetail, Line, LineKind, Manifest,
    NAMES_MAX, SecretRef, SecretSource, Service, account, ended, failed, handed_lines, kept,
    nothing_deployed,
};

/// [`handed_lines`] of `record`, said as refused before anything was
/// deployed: what stops a first deploy before it starts a line it owes,
/// when the deploy that follows would be refused for the record's lines.
pub(crate) fn refuse_lines(
    app: &App,
    record: &EnvDetail,
    run_port: Option<u16>,
) -> Result<(), CliError> {
    handed_lines(app, record, run_port)
        .map(drop)
        .map_err(nothing_deployed)
}

/// Refuses a UDP Forwarding line among `lines` whose port the server has in
/// use: SSH's, as `record` gives it, or the app's own (`run_port`). The
/// line's port is not erpc's to change there yet; `run.port` is, in
/// erpc.toml, and is said so.
pub(super) fn udp_port_clear(
    app: &App,
    record: &EnvDetail,
    run_port: Option<u16>,
    lines: &[Line],
) -> Result<(), CliError> {
    let ports = crate::worker::deploy::Ports {
        ssh: record.facts.ssh_port.unwrap_or(22),
        run: run_port,
        others_udp: Vec::new(),
    };
    for line in lines.iter().filter(|l| l.kind == LineKind::Udp) {
        let Some(port) = crate::worker::vps::udp_port(line) else {
            continue;
        };
        if let Some(taken) = crate::worker::deploy::udp_port_taken(port, &ports) {
            let scope = app.scope();
            let hint = if port == ports.ssh {
                t!("worker_deploy_account.udp_port_hint", scope)
            } else {
                t!("worker_deploy_account.udp_port_app_hint", scope)
            };
            return Err(failed(t!(
                "worker_deploy_account.udp_port_taken",
                env = app.env.as_str(),
                id = kept::shown(&line.id),
                port,
                taken
            ))
            .hint(hint));
        }
    }
    Ok(())
}

/// Why a line in `state`, not active, is not handed to the app, with what
/// is known to bring it back. A line is never said to be ended: a state
/// that could come back would be lost for good. Only what the account says
/// a state means is said of it: a line being set up comes up; one under
/// maintenance may be ERPC's maintenance or being ended, which the state
/// does not tell apart; one suspended is stopped, most often for ERPC
/// Credit or a payment, and said the same whatever its `hourly` says (a
/// line in a Bundle follows the Bundle's billing): it may resume once
/// what is due is met, by the hour, by the period or by card, as the
/// account decides; an Unlimited line can be ended if left so, and a gRPC
/// or Shreds line paid by the hour, or part of a bundle paid by the hour,
/// is normally ended at once, so it is said to act now; a line of a kind
/// this erpc does not know is said as any other state. A gRPC or Shreds
/// line available has no address registered yet. Any other state is said
/// as it is.
pub(super) fn not_active(app: &App, (kind, id): (&str, &str), state: &account::State) -> CliError {
    let env = app.env.as_str();
    let scope = app.scope();
    let state = state.as_str();
    let hint = match state {
        "provisioning" | "applying" => {
            return failed(t!(
                "worker_deploy_account.line_coming_up",
                env,
                kind,
                id,
                state
            ))
            .hint(t!("worker_deploy_account.line_coming_up_hint", scope));
        }
        "maintenance" => t!("worker_deploy_account.line_maintenance_hint", scope),
        // A suspended line is said the same, whatever its `hourly` says:
        // which way brings it back is the account's to decide, and a line
        // in a Bundle follows the Bundle's billing. Every way it may come
        // back is said, none as sure. A gRPC or Shreds line paid by the hour, or
        // part of a bundle paid by the hour, is normally ended at once.
        "suspended" if matches!(kind, "grpc" | "shreds") => {
            t!("worker_deploy_account.line_suspended_now_hint", scope)
        }
        "suspended" if kind == "unlimited" => {
            t!("worker_deploy_account.line_suspended_hint", scope)
        }
        "available" if matches!(kind, "grpc" | "shreds") => {
            t!("worker_deploy_account.line_available_hint", scope)
        }
        _ => t!("worker_deploy_account.line_other_hint", scope),
    };
    failed(t!(
        "worker_deploy_account.line_not_active",
        env,
        kind,
        id,
        state
    ))
    .hint(hint)
}

/// The lines `record` names that are in use, as [`with_lines`] hands them
/// to the app, or why one cannot be: a line not active (said by its
/// state), with no endpoint yet, of a kind this erpc does not know, with an
/// endpoint not in its form, or a second of a kind. A UDP Forwarding line
/// pointed at no server yet is refused before its state is read, and not
/// said to come up by itself: erpc cannot point one kept in the account
/// yet. One active is handed over as [`udp_line`] reads it.
pub(crate) fn lines_in_use(app: &App, record: &EnvDetail) -> Result<Vec<Line>, CliError> {
    let env = app.env.as_str();
    let mut lines: Vec<Line> = Vec::new();
    for l in record.lines.iter().filter(|l| !ended(&l.state)) {
        let udp = l.kind == account::LineKind::Udp;
        if udp && udp_unpointed(l) {
            return Err(failed(t!(
                "worker_deploy_account.udp_pending",
                env,
                id = kept::shown(&l.id)
            ))
            .hint(t!(
                "worker_deploy_account.udp_pending_hint",
                scope = app.scope()
            )));
        }
        let kind = l.kind.as_str();
        let hint = || t!("worker_deploy_account.line_hint", scope = app.scope());
        // A line not active is said by what its state is known to mean:
        // erpc never says to end a line whose state could come back.
        if l.state != account::State::Active {
            return Err(not_active(app, (kind, &kept::shown(&l.id)), &l.state));
        }
        if udp {
            let line = udp_line(app, record, l)?;
            if lines.iter().any(|have| have.kind == LineKind::Udp) {
                return Err(failed(t!("worker_deploy_account.line_twice", env, kind)).hint(hint()));
            }
            lines.push(line);
            continue;
        }
        let Some(given) = l
            .endpoint
            .clone()
            .filter(|e| !l.pending && !e.trim().is_empty())
        else {
            return Err(
                failed(t!("worker_deploy_account.line_pending", env, kind)).hint(t!(
                    "worker_deploy_account.line_pending_hint",
                    scope = app.scope()
                )),
            );
        };
        let kind = match kind {
            "grpc" => LineKind::Grpc,
            "shreds" => LineKind::Shreds,
            "unlimited" => LineKind::Unlimited,
            other => {
                return Err(
                    failed(t!("worker_deploy_account.line_unknown", env, kind = other))
                        .hint(hint()),
                );
            }
        };
        if lines.iter().any(|have| have.kind == kind) {
            return Err(failed(t!(
                "worker_deploy_account.line_twice",
                env,
                kind = l.kind.as_str()
            ))
            .hint(hint()));
        }
        // The account gives an endpoint as the line's product has it (gRPC
        // and Shreds as `http://<host>`): read as erpc.toml's lines are.
        let Some(endpoint) = crate::worker::vps::line_endpoint(kind, &given) else {
            return Err(failed(t!(
                "worker_deploy_account.line_endpoint",
                env,
                kind = l.kind.as_str()
            ))
            .hint(hint()));
        };
        lines.push(Line {
            kind,
            id: l.id.clone(),
            endpoint,
            hourly: l.hourly,
            sources: Vec::new(),
        });
    }
    Ok(lines)
}

/// Whether UDP Forwarding line `l` is pointed at no server yet: the account
/// says it is pending, or gives it no destination.
pub(super) fn udp_unpointed(l: &account::Line) -> bool {
    l.pending || l.endpoint.as_deref().is_none_or(|e| e.trim().is_empty())
}

/// UDP Forwarding line `l` of `record`, pointed at a server, as an
/// environment kept in `erpc.toml` has one: the app binds `0.0.0.0:<port>`
/// (`SHREDS_UDP_BIND`), the port the line sends to, and the server's
/// firewall lets in on that port the addresses it sends from, each read as
/// an IPv4 address ([`crate::worker::vps::udp_sources_given`]); none named,
/// none, and the port then stays closed unless `--udp-any-source` opens it
/// ([`crate::worker::firewall::udp_opening`]). The account gives where the
/// line sends to (`<address>:<port>`), not where the app binds. Its state
/// is not read here. Refused: a destination not an IPv4 address and a port
/// above 0; one that is not the environment's server, the address the
/// record gives for it (`host`), which the deploy reaches and whose
/// firewall it opens; a source that is not an IPv4 address.
pub(super) fn udp_line(app: &App, record: &EnvDetail, l: &account::Line) -> Result<Line, CliError> {
    let env = app.env.as_str();
    let id = kept::shown(&l.id);
    let given = l.endpoint.as_deref().unwrap_or_default().trim();
    let Some(destination) = given
        .parse::<std::net::SocketAddrV4>()
        .ok()
        .filter(|d| d.port() != 0)
    else {
        return Err(failed(t!(
            "worker_deploy_account.udp_destination",
            env,
            id,
            destination = kept::shown(given)
        ))
        .hint(t!("worker_deploy_account.line_hint", scope = app.scope())));
    };
    let server = record.facts.host.as_deref().unwrap_or_default();
    if server.parse::<std::net::Ipv4Addr>().ok() != Some(*destination.ip()) {
        return Err(failed(t!(
            "worker_deploy_account.udp_elsewhere",
            env,
            id,
            destination,
            host = kept::shown(server)
        ))
        .hint(t!(
            "worker_deploy_account.udp_elsewhere_hint",
            scope = app.scope()
        )));
    }
    let sources = crate::worker::vps::udp_sources_given(l.sources.as_deref().unwrap_or_default())
        .map_err(|source| {
        failed(t!(
            "worker_deploy_account.udp_bad_source",
            env,
            id,
            source = kept::shown(&source)
        ))
        .hint(t!("worker_deploy_account.line_hint", scope = app.scope()))
    })?;
    Ok(Line {
        kind: LineKind::Udp,
        id: l.id.clone(),
        endpoint: format!("0.0.0.0:{}", destination.port()),
        hourly: l.hourly,
        sources,
    })
}

/// The first UDP Forwarding line `record` holds that has not ended, as the
/// firewall commands open its port: read as a deploy reads where it sends
/// and from where ([`udp_line`]), whatever its state, its port or a second
/// line, as `erpc.toml`'s firewall commands open the port of the line on
/// record. `Ok(None)` when it holds none, or one pointed at no server yet,
/// whose port stays closed as a pending line's does in `erpc.toml`; the
/// refusal [`udp_line`] makes (sending elsewhere, a destination or a
/// source erpc does not read), whose port stays closed too.
pub(crate) fn udp_for_firewall(app: &App, record: &EnvDetail) -> Result<Option<Line>, CliError> {
    let Some(l) = record
        .lines
        .iter()
        .find(|l| l.kind == account::LineKind::Udp && !ended(&l.state))
    else {
        return Ok(None);
    };
    if udp_unpointed(l) {
        return Ok(None);
    }
    udp_line(app, record, l).map(Some)
}

/// Who may reach SSH as the account keeps it: each address with its prefix
/// length, as the firewall step put it in the environment.
pub(crate) fn allow_list(env: &erpc_worker::manifest::Env) -> Vec<String> {
    env.firewall
        .ssh_allow
        .iter()
        .map(crate::worker::firewall::account_text)
        .collect()
}

/// What a deploy of `m` ships, as the account keeps it: the names of its
/// settings and secrets, never their values, and where each secret comes
/// from.
pub(crate) fn deployed_app(m: &Manifest) -> Result<DeployedApp, CliError> {
    if m.vars.len() > NAMES_MAX || m.secrets.len() > NAMES_MAX {
        return Err(failed(t!(
            "worker_deploy_account.too_many",
            max = NAMES_MAX
        )));
    }
    let mut app = DeployedApp::default();
    app.chain = m.chain.to_string();
    app.template.clone_from(&m.template);
    app.run_port = m.run.port;
    app.waf = m.waf.as_ref().map(|waf| DeployedWaf::new(waf.port));
    if m.services.redis {
        app.services.push(Service::Redis);
    }
    if m.services.postgres {
        app.services.push(Service::Postgres);
    }
    app.var_names = m.vars.keys().cloned().collect();
    app.secrets = m
        .secrets
        .iter()
        .map(|(name, source)| {
            let kind = match source {
                SecretRef::OnePassword(_) => SecretSource::OnePassword,
                SecretRef::Keychain { .. } => SecretSource::Keychain,
                SecretRef::Keystore { .. } => SecretSource::Keystore,
            };
            DeployedSecret::new(name.clone(), kind)
        })
        .collect();
    Ok(app)
}
