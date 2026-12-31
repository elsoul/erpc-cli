// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::lines_step::{Ended, end_said};
use super::missing_vps::pending_vps;
use super::starts_record::line_name;
use super::*;

/// Where a new environment keeps its server facts: in a 1Password vault
/// when `--vault` names one, or when `erpc login` keeps the session in
/// 1Password and a vault is chosen; else in erpc.toml.
pub(super) fn new_inventory(at: &Where) -> Result<Option<Inventory>, CliError> {
    if at.inline {
        return Ok(None);
    }
    match crate::worker::secrets::choose(None, at.vault.as_deref()) {
        Ok(crate::worker::secrets::Store::OnePassword { vault }) => Ok(Some(Inventory { vault })),
        // --vault given, and not usable: said, not passed over.
        Err(e) if at.vault.is_some() => Err(CliError::new(Code::Usage, e)),
        _ => Ok(None),
    }
}

/// The server a line of `kind` is for: its address; for a UDP Forwarding
/// line, the port the shreds are sent to (`--udp-port`, else the port of
/// the line on record, else [`vps::DEFAULT_UDP_PORT`]) and the
/// region they are sent from (`--udp-region`, else the server's); for the
/// others, the server's region.
pub(super) fn line_target(
    kind: LineKind,
    at: &Where,
    ip: Ipv4Addr,
    region: Option<&str>,
    lines: &[Line],
) -> LineTarget {
    let region = region.map(ToOwned::to_owned);
    if kind != LineKind::Udp {
        return LineTarget {
            ip,
            udp_port: None,
            region,
        };
    }
    let on_record = lines
        .iter()
        .find(|l| l.kind == LineKind::Udp)
        .and_then(vps::udp_port);
    LineTarget {
        ip,
        udp_port: Some(at.udp_port.or(on_record).unwrap_or(vps::DEFAULT_UDP_PORT)),
        region: at.udp_region.clone().or(region),
    }
}

/// `e` with `more` after the hint it has: what the step that failed said of
/// its own trouble (a UDP line's destination that will never be taken, say)
/// is kept, and what becomes of the line is said after it.
pub(super) fn and_hint(e: CliError, more: String) -> CliError {
    match e.hint.clone() {
        Some(hint) => e.hint(format!("{hint}\n{more}")),
        None => e.hint(more),
    }
}

/// Refuses a server address UDP Forwarding cannot send to: one that is not
/// a public IPv4 address ([`erpc_api::udp::is_public_destination`]).
/// user-api would refuse to point the line there, after the line was
/// bought: the account bills a UDP Forwarding line from its purchase.
pub(super) fn udp_public(ip: Ipv4Addr) -> Result<(), CliError> {
    if erpc_api::udp::is_public_destination(ip) {
        return Ok(());
    }
    Err(
        CliError::new(Code::Usage, t!("worker_deploy.line.udp_not_public", ip))
            .hint(t!("worker_deploy.line.udp_not_public_hint")),
    )
}

/// The region a UDP Forwarding line of this deploy would send from, as far
/// as it is known before anything is bought, decided as [`server`] decides
/// the server: `--udp-region`; else the region of the server on record (a
/// server of the user's own has none, and needs `--udp-region`); else the
/// region of a VPS a stopped deploy left on record; a server named with
/// `--host` has none; one named with `--server` is read with it, and checked
/// before any line is started (`None` here); a new VPS is bought in
/// `--region`, else the nearest region. Chosen at a terminal from the
/// account's servers, it is checked before any line is started too.
pub(super) fn udp_region_before(at: &Where, env: &Env) -> Result<Option<String>, CliError> {
    if let Some(region) = &at.udp_region {
        return Ok(Some(region.clone()));
    }
    let on_record = env.resource.as_ref().and_then(|r| r.region.clone());
    if env.host.is_some() {
        return on_record.map(Some).ok_or_else(vps::udp_no_region);
    }
    if pending_vps(Some(env)).is_some() {
        return Ok(on_record);
    }
    if at.host.is_some() {
        return Err(vps::udp_no_region());
    }
    if at.new_vps {
        let region = at
            .region
            .clone()
            .unwrap_or_else(|| vps::nearest_region().to_owned());
        return Ok(Some(region));
    }
    Ok(None)
}

/// The server's address, where it is known before anything is bought, as
/// `server()` takes it: the one on record, else none while a VPS on record
/// is still to be reached (its address is checked once it is), else
/// `--host`. A host name is not judged.
pub(super) fn udp_host_before<'a>(at: &'a Where, env: &'a Env) -> Option<Ipv4Addr> {
    let host = match (&env.host, pending_vps(Some(env))) {
        (Some(host), _) => Some(host.as_str()),
        (None, Some(_)) => None,
        (None, None) => at.host.as_deref(),
    };
    host.and_then(|host| host.parse().ok())
}

/// What the UDP step would be refused for, asked before the server and the
/// other lines are bought (refused after them, they would be left charged):
/// the port, the server's address where it is known, the region, and what
/// user-api says of the plan and the product's lines ([`vps::udp_ready`]),
/// through the session `open` gives. Nothing when no UDP line is asked for,
/// and no session is opened then.
pub(super) async fn udp_before_buying<O, F>(
    at: &Where,
    env: &Env,
    run_port: Option<u16>,
    scope: &str,
    open: O,
) -> Result<(), CliError>
where
    O: FnOnce() -> F,
    F: core::future::Future<Output = Result<Api, CliError>>,
{
    let Some((_, plan)) = at.lines.iter().find(|(kind, _)| *kind == LineKind::Udp) else {
        return Ok(());
    };
    // A line `--forget-line` takes off the record is not the environment's
    // own any more.
    let on_record = env
        .lines
        .iter()
        .find(|l| l.kind == LineKind::Udp && !at.forget_lines.contains(&l.id));
    let port = at
        .udp_port
        .or_else(|| on_record.and_then(vps::udp_port))
        .unwrap_or(vps::DEFAULT_UDP_PORT);
    let ports = Ports {
        ssh: at.port.or(env.ssh_port).unwrap_or(22),
        run: run_port,
        others_udp: Vec::new(),
    };
    udp_port_free(port, &ports)?;
    if let Some(ip) = udp_host_before(at, env) {
        udp_public(ip)?;
    }
    let region = udp_region_before(at, env)?;
    let api = open().await?;
    let check = vps::UdpCheck {
        plan: plan.as_deref(),
        on_record: on_record.map(|l| l.id.as_str()),
        pending: env.starting.contains_key(&StartOf::Udp),
        region: region.as_deref(),
        nothing_bought: true,
        scope,
    };
    vps::udp_ready(&api, &check).await
}

/// The ports of the server a UDP Forwarding line's port is checked
/// against.
#[derive(Debug, Default)]
pub(crate) struct Ports {
    /// SSH's.
    pub(crate) ssh: u16,
    /// The app's own (`run.port`).
    pub(crate) run: Option<u16>,
    /// The UDP ports the server's other workers receive on, by worker, as
    /// its firewall has them.
    pub(crate) others_udp: Vec<(String, u16)>,
}

/// What of the server has UDP port `port` in use already, said: SSH's, the
/// app's own (`run.port`), or the one another worker on the server receives
/// on; `None` when nothing does.
pub(crate) fn udp_port_taken(port: u16, ports: &Ports) -> Option<String> {
    if port == ports.ssh {
        Some(t!("worker_deploy.line.udp_port_ssh"))
    } else if ports.run == Some(port) {
        Some(t!("worker_deploy.line.udp_port_app"))
    } else {
        ports
            .others_udp
            .iter()
            .find(|(_, p)| *p == port)
            .map(|(worker, _)| t!("worker_deploy.line.udp_port_worker", worker))
    }
}

/// Refuses a UDP port the server has in use already ([`udp_port_taken`]).
pub(super) fn udp_port_free(port: u16, ports: &Ports) -> Result<(), CliError> {
    let Some(taken) = udp_port_taken(port, ports) else {
        return Ok(());
    };
    Err(CliError::new(
        Code::Usage,
        t!("worker_deploy.line.udp_port_taken", port, taken),
    )
    .hint(t!("worker_deploy.line.udp_port_hint")))
}

/// The UDP ports the server's other workers receive on, from the openings
/// its firewall keeps (`firewall-show`): what a new UDP Forwarding line
/// must not be pointed at. The server's answer is read, not trusted to be
/// well formed: an opening without a UDP port names none.
pub(super) fn others_udp_ports(shown: &Value, me: &str) -> Vec<(String, u16)> {
    shown["openings"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(worker, _)| worker.as_str() != me)
        .filter_map(|(worker, opening)| {
            let port = u16::try_from(opening["udp"]["port"].as_u64()?).ok()?;
            Some((worker.clone(), port))
        })
        .collect()
}

/// Where the lines step keeps what it starts, and how it speaks.
#[derive(Clone, Copy)]
pub(super) struct Step<'a> {
    /// The environment's record, written as each line is named.
    pub(super) record: &'a EnvRecord<'a>,
    /// What this deploy has put on record that is charged.
    pub(super) on_record: &'a RefCell<Vec<String>>,
    /// The app and environment, as a hint's command names them.
    pub(super) scope: &'a str,
    pub(super) say: &'a Say,
}

/// Ends line `id` of `kind`, bought by this deploy ([`Came::Bought`]),
/// after a step failed with `e`: asked as every end is, since the line is
/// charged from its purchase and the step that failed may not pass on a
/// second try. Ended, it leaves the record; kept, the hint says how to
/// carry on with it. Never for a line this deploy did not buy
/// ([`taken_up_kept`]).
pub(super) async fn end_started(
    api: &Api,
    (kind, id): (LineKind, &str),
    env: &mut Env,
    step: Step<'_>,
    e: CliError,
) -> CliError {
    let Step {
        record,
        on_record,
        scope,
        say,
    } = step;
    say.line(&t!("worker_deploy.line.charged", message = e.message));
    let Some(line) = env.lines.iter().find(|l| l.kind == kind).cloned() else {
        return e;
    };
    let ended = match vps::end_line(api, &line, say).await {
        Ok(_) => {
            env.lines.retain(|l| l.kind != kind);
            let _ = record.save(env, None);
            let ended = line_name(kind, id);
            on_record.borrow_mut().retain(|w| *w != ended);
            Ended::Yes
        }
        // Refused for good: deploying again would not point it either, so it
        // is not among what the next deploy carries on with.
        Err(_) if vps::is_refused_for_good(&e) => {
            let kept = line_name(kind, id);
            on_record.borrow_mut().retain(|w| *w != kept);
            Ended::KeptRefused
        }
        Err(_) => Ended::Kept,
    };
    end_said(e, ended, id, scope)
}
