// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::agent::{Agent, agent_binary, upload};
use super::lines_step::lines;
use super::lines_udp::{
    others_udp, pending_udp_charged, refresh_udp_sources, say_forgotten, take_lines,
};
use super::preflight::index_root;
use super::server_pick::UdpState;
use super::starts_record::{Waiting, go_ahead_line, starts_left, starts_left_said};
use super::udp_preflight::{Ports, Step};
use super::*;

pub(super) fn open_deploying_account<'a, A: Account>(
    held: Option<(&'a A, &'a Kept)>,
    app_name: &'a str,
    pre_access: Option<&(
        Option<erpc_worker::manifest::ResolvedAccess>,
        Option<String>,
    )>,
) -> Result<Option<crate::worker::deploy_account::Deploying<'a, A>>, CliError> {
    match held {
        Some((api, held)) => {
            let pins = if api.is_federation() {
                PathBuf::new()
            } else {
                crate::worker::account::pins_path().map_err(failed)?
            };
            let mut deploying =
                crate::worker::deploy_account::Deploying::new(api, app_name, held, pins);
            if let Some((_, Some(policy_warning))) = pre_access {
                deploying.warnings.push(policy_warning.clone());
            }
            Ok(Some(deploying))
        }
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn confirm_server_and_starts(
    env_before: Env,
    bought: bool,
    asked_lines: &[(LineKind, Option<&str>)],
    app: &App,
    app_name: &str,
    id: &UnitId,
    server: &Waiting,
    yes: bool,
    say: &Say,
) -> Result<Env, CliError> {
    let env_before = if bought {
        let mut env = env_before;
        env.starting.remove(&StartOf::Server);
        env
    } else {
        env_before
    };
    for said in starts_left_said(
        crate::cli::i18n::lang(),
        &starts_left(&env_before, asked_lines),
        &env_before,
        &app.env,
    ) {
        say.line(&said);
    }
    if let Some(line) = go_ahead_line(server, bought, app_name, id.as_str()) {
        say.line(&line);
        go_ahead(yes, &t!("worker_deploy.nothing_deployed"))?;
    }
    Ok(env_before)
}

pub(super) async fn build_and_secure(
    m: &Manifest,
    path: &Path,
    server: Waiting,
    env_before: Env,
    id: &UnitId,
    say: &Say,
) -> Result<(crate::worker::build::Built, Server, ReleaseId, Agent, Env), CliError> {
    let building = {
        let (m, path, quiet) = (m.clone(), path.to_path_buf(), say.quiet);
        tokio::task::spawn_blocking(move || {
            crate::worker::build::for_servers(&m, &path, &Say { quiet })
        })
    };
    let (built, up) = tokio::join!(building, server.wait(say));
    let built = built.map_err(|e| failed(t!("worker_deploy.build_stopped", error = e)))??;
    up?;
    let server = server.secured().await?;
    let release = ReleaseId::new(&built.release.id).map_err(failed)?;
    let agent = agent_binary(&built.release.target)?;
    let env_before = Env {
        resource: env_before
            .resource
            .clone()
            .or_else(|| (!server.resource.id.is_empty()).then(|| server.resource.clone())),
        ..env_before
    };
    let to = format!("{}@{}", server.target.user, server.target.host);
    say.line(&t!(
        "worker_deploy.plan",
        name = &m.name,
        release = release.as_str(),
        to,
        worker = id.as_str()
    ));
    Ok((built, server, release, agent, env_before))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn sync_firewall_and_record<A: Account>(
    session: &Session,
    server: &Server,
    app_ctx: (&Manifest, &Path, &App, &Where),
    fw_ctx: (&UnitId, &Env, Option<std::net::IpAddr>, bool),
    kept: &EnvRecord<'_>,
    account: &mut Option<crate::worker::deploy_account::Deploying<'_, A>>,
    scope: &str,
    say: &Say,
) -> Result<
    (
        crate::worker::firewall::Synced,
        Vec<std::net::IpAddr>,
        Env,
        Result<(), String>,
    ),
    CliError,
> {
    let (m, path, app, at) = app_ctx;
    let (id, env_before, controller, is_federation) = fw_ctx;
    let ask = crate::worker::firewall::Ask {
        udp_any_source: at.udp_any_source,
        scope,
    };
    let firewall = crate::worker::firewall::Remote {
        session,
        target: &server.target,
        id,
    };
    let synced = crate::worker::firewall::sync_preserving_ssh(
        &firewall,
        m,
        &app.env,
        env_before,
        controller,
        ask,
        say,
        is_federation,
    )?;
    let ssh_allow = synced.ssh_allow().to_vec();
    let env = Env {
        resource: (!server.resource.id.is_empty()).then(|| server.resource.clone()),
        host: Some(server.target.host.clone()),
        ssh_user: Some(server.target.user.clone()),
        ssh_port: (server.target.port != 22).then_some(server.target.port),
        host_key: Some(server.target.host_key.to_openssh()),
        firewall: Firewall {
            ssh_allow: ssh_allow
                .iter()
                .filter_map(|a| Cidr::parse(&a.to_string()).ok())
                .collect(),
            app_allow: env_before.firewall.app_allow.clone(),
        },
        ..env_before.clone()
    };
    let saved = match account {
        Some(account) => {
            let allow = crate::worker::deploy_account::allow_list(&env);
            let written = account.write_firewall(app, &allow).await;
            for warning in &account.warnings {
                say.line(&format!("warning: {warning}"));
            }
            written
        }
        None => kept.save(&env, None),
    };
    if !is_federation {
        let root = index_root(path);
        let _ =
            crate::account::session::beside_config(erpc_worker::index::FILE_NAME).and_then(|p| {
                erpc_worker::index::update(&p, |i| Ok(((), i.remember(&m.name, &root)?)))
            });
    }
    Ok((synced, ssh_allow, env, saved))
}

pub(super) struct LineProvisionCtx<'a> {
    pub(super) m: &'a Manifest,
    pub(super) at: &'a Where,
    pub(super) asked_lines: &'a [(LineKind, Option<&'a str>)],
    pub(super) effective_access: Option<&'a erpc_worker::manifest::ResolvedAccess>,
}

pub(super) async fn provision_lines_and_launch(
    session: &Session,
    synced: &mut crate::worker::firewall::Synced,
    server: &Server,
    line_ctx: LineProvisionCtx<'_>,
    env_ctx: (&UnitId, &mut Env, &EnvRecord<'_>, &RefCell<Vec<String>>),
    scope: &str,
    say: &Say,
) -> Result<(Vec<Line>, UdpState, Launch), CliError> {
    let LineProvisionCtx {
        m,
        at,
        asked_lines,
        effective_access,
    } = line_ctx;
    let (id, env, kept, on_record) = env_ctx;
    let ask = crate::worker::firewall::Ask {
        udp_any_source: at.udp_any_source,
        scope,
    };
    let firewall = crate::worker::firewall::Remote {
        session,
        target: &server.target,
        id,
    };
    let forgotten = take_lines(env, &at.forget_lines)?;
    if let Some(said) = say_forgotten(&forgotten) {
        kept.save(env, None).map_err(failed)?;
        say.line(&said);
    }
    let udp_asked = asked_lines.iter().any(|(k, _)| *k == LineKind::Udp);
    let lined = if asked_lines.is_empty() {
        Ok(())
    } else {
        let ports = Ports {
            ssh: server.target.port,
            run: m.run.port,
            others_udp: if udp_asked {
                others_udp(&server.target, id, say)
            } else {
                Vec::new()
            },
        };
        let step = Step {
            record: kept,
            on_record,
            scope,
            say,
        };
        lines(at, &ports, server, env, step).await
    };
    if lined.is_ok() && !udp_asked {
        refresh_udp_sources(Api::open, env, kept, say).await?;
    }
    if let Err(e) = crate::worker::firewall::reopen(
        &firewall,
        synced,
        crate::worker::firewall::udp_opening(env, at.udp_any_source),
        &crate::worker::firewall::say_udp(env, ask),
        say,
    ) {
        if lined.is_ok() {
            return Err(e);
        }
        say.line(&format!(
            "warning: {}",
            t!(
                "worker_deploy.line.firewall_not_followed",
                error = e.message,
                scope
            )
        ));
    }
    lined?;
    let pending_udp = env
        .lines
        .iter()
        .find(|l| l.kind == LineKind::Udp && l.is_pending());
    let udp_state = UdpState {
        any_source: at.udp_any_source,
        pending_charged: match pending_udp {
            Some(line) => pending_udp_charged(line).await,
            None => None,
        },
    };
    let launch = Launch::for_app_with_access(m, env, effective_access).map_err(failed)?;
    Ok((forgotten, udp_state, launch))
}

pub(super) fn upload_and_install_release(
    target: &Target,
    path: &Path,
    id: &UnitId,
    release: &ReleaseId,
    built: &crate::worker::build::Built,
    launch: &Launch,
    say: &Say,
) -> Result<Session, CliError> {
    let session = open(target)?;
    let dir = format!("{UPLOADS}/{}/{}", id.as_str(), release.as_str());
    upload(
        &session,
        &format!("{dir}/{}", built.release.bin),
        &built.bytes,
    )?;
    let record = serde_json::to_vec_pretty(&built.release).map_err(|e| failed(e.to_string()))?;
    upload(
        &session,
        &format!("{dir}/{}", erpc_worker::release::FILE_NAME),
        &record,
    )?;
    let launch_json = serde_json::to_vec_pretty(launch).map_err(|e| failed(e.to_string()))?;
    upload(
        &session,
        &format!("{dir}/{}", erpc_worker::server::LAUNCH_FILE),
        &launch_json,
    )?;
    let root = crate::worker::build::app_root(path);
    for file in &built.release.files {
        let bytes = std::fs::read(root.join(&file.path)).map_err(|e| {
            let path = &file.path;
            failed(t!("worker_deploy.could_not_read", path, error = e))
        })?;
        upload(&session, &format!("{dir}/{}", file.path), &bytes)?;
    }
    ctl_ok(&session, id, Verb::Install(release.clone()), None)?;
    say.line(&t!("worker_deploy.installed", release = release.as_str()));
    Ok(session)
}
