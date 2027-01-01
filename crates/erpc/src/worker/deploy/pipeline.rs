// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::agent::{Agent, WaitingAgent, keep_agent, needrestart_said, remote_path, upload, value};
use super::missing_vps::EffectiveAccess;
use super::pipeline_finish::{
    ActivatedCtx, finish_activated, finish_prepared, hand_over_and_activate,
};
use super::pipeline_provision::{
    LineProvisionCtx, build_and_secure, confirm_server_and_starts, open_deploying_account,
    provision_lines_and_launch, sync_firewall_and_record, upload_and_install_release,
};
use super::preflight::{Ready, before_buying_for};
use super::server_pick::{drop_ended_vps, server};
use super::starts_record::Found;
use super::*;

pub(super) struct AgentSetup {
    pub(super) set_up: Value,
    pub(super) waiting: WaitingAgent,
    pub(super) agent_changed: bool,
    pub(super) controller: Option<std::net::IpAddr>,
}

pub(super) fn install_agent_and_services(
    session: &Session,
    unit: (&Manifest, &UnitId, &Agent),
    mode: (Upto, bool),
    scope: &str,
    say: &Say,
) -> Result<AgentSetup, CliError> {
    let (m, id, agent) = unit;
    let (upto, is_federation) = mode;
    let controller = if is_federation {
        None
    } else {
        crate::worker::firewall::controller(session)
    };
    let staged_agent = format!("{UPLOADS}/agent/erpc-worker-agent");
    upload(session, &staged_agent, &agent.bytes)?;
    let installed = session
        .run(
            &RemoteCommand::Worker(Worker::InstallAgent {
                staged: remote_path(&staged_agent)?,
                sha256: Digest::new(&agent.sha256).map_err(failed)?,
            }),
            None,
        )
        .map_err(|e| failed(t!("worker_deploy.agent.not_installed", error = e)))?;
    let agent_changed = value(&installed.stdout, "agent").as_deref() == Some("installed");
    say.line(&if agent_changed {
        t!("worker_deploy.agent.installed")
    } else {
        t!("worker_deploy.agent.unchanged")
    });
    // An agent that runs is left running here, whatever was replaced, and
    // one that does not run is started, locked (`keep_agent`).
    let (set_up, waiting) =
        keep_agent(upto, agent_changed, |verb| ctl_ok(session, id, verb, None))?;
    if waiting == WaitingAgent::Kept {
        say.line(&t!("worker_deploy.agent.kept"));
    }
    if let Some(said) = needrestart_said(&set_up, scope) {
        say.line(&said);
    }
    if !m.services.is_empty() {
        let names: Vec<&str> = [
            ("Redis", m.services.redis),
            ("PostgreSQL", m.services.postgres),
        ]
        .iter()
        .filter_map(|(n, on)| on.then_some(*n))
        .collect();
        say.line(&t!("worker_deploy.services", names = names.join(", ")));
        ctl_ok(
            session,
            id,
            Verb::Services {
                redis: m.services.redis,
                postgres: m.services.postgres,
            },
            None,
        )?;
    }
    Ok(AgentSetup {
        set_up,
        waiting,
        agent_changed,
        controller,
    })
}

struct PreparedDeploy {
    path: PathBuf,
    m: Manifest,
    id: UnitId,
    env_before: Env,
    effective_access: Option<erpc_worker::manifest::ResolvedAccess>,
    pre_access: Option<(
        Option<erpc_worker::manifest::ResolvedAccess>,
        Option<String>,
    )>,
    is_federation: bool,
}

async fn prepare_deploy<A: Account>(
    app: &App,
    at: &Where,
    held: Option<(&A, &Kept)>,
    scope: &str,
    say: &Say,
) -> Result<PreparedDeploy, CliError> {
    let pre_access = held.map(|(api, held)| {
        crate::worker::deploy_account::resolve_deploy_access(
            api,
            &held.manifest,
            &app.env,
            &held.record,
        )
    });
    let access_override = pre_access
        .as_ref()
        .map_or(EffectiveAccess::FromManifest, |(resolved, _)| {
            EffectiveAccess::Override(resolved.as_ref())
        });
    let is_federation = held.is_some_and(|(api, _)| api.is_federation());
    let Ready {
        path,
        m,
        id,
        env_before,
    } = before_buying_for(
        app,
        at,
        scope,
        (access_override, is_federation),
        || {
            if is_federation {
                crate::ai::vps_access::login_identity().map(drop)
            } else {
                crate::ai::vps_access::login_key().map(drop)
            }
        },
        async |env: &mut Env, kept: &EnvRecord<'_>| drop_ended_vps(env, kept, scope, say).await,
        || async { Ok(Api::open().await?.accepting(at.starts.accepted())) },
    )
    .await
    .map_err(|mut err| {
        if let Some((_, Some(policy_warning))) = &pre_access {
            err.message = format!("{}\nnote: {policy_warning}", err.message);
        }
        err
    })?;
    let effective_access = match &pre_access {
        Some((resolved, _)) => resolved.clone(),
        None => m.effective_access(&app.env),
    };
    Ok(PreparedDeploy {
        path,
        m,
        id,
        env_before,
        effective_access,
        pre_access,
        is_federation,
    })
}

pub(super) async fn run<A: Account>(
    say: &Say,
    lang: Lang,
    app: &App,
    at: &Where,
    yes: bool,
    on_record: &RefCell<Vec<String>>,
    held: Option<(&A, &Kept)>,
) -> Result<Value, CliError> {
    let scope = app.scope();
    let p = prepare_deploy(app, at, held, &scope, say).await?;
    let (path, m, id) = (&p.path, &p.m, &p.id);
    let kept = EnvRecord {
        path,
        app: &m.name,
        env: &app.env,
    };
    let asked_lines = at.lines();
    let mut account = open_deploying_account(held, &m.name, p.pre_access.as_ref())?;
    let shipped = account
        .as_ref()
        .map(|_| crate::worker::deploy_account::deployed_app(m))
        .transpose()?;

    // 2 & 3. Choose server before building, then build while the VPS gets ready.
    let Found {
        server,
        new_env,
        bought,
    } = server(m, app, at, &p.env_before, &kept, on_record, say).await?;
    let env_before = confirm_server_and_starts(
        p.env_before,
        bought,
        &asked_lines,
        (app, &m.name, id),
        &server,
        yes,
        say,
    )?;
    let (built, server, release, agent, env_before) =
        build_and_secure(m, path, server, env_before, id, say).await?;
    let session = open(&server.target)?;

    // 4–7. Agent, firewall, data lines, and release upload.
    let agent_setup = install_agent_and_services(
        &session,
        (m, id, &agent),
        (at.upto, p.is_federation),
        &scope,
        say,
    )?;
    let (mut synced, ssh_allow, mut env, saved) = sync_firewall_and_record(
        (&session, &server),
        (m, path, app, at),
        (id, &env_before, agent_setup.controller, p.is_federation),
        &kept,
        &mut account,
        &scope,
        say,
    )
    .await?;
    let (forgotten, udp_state, launch) = provision_lines_and_launch(
        &session,
        &mut synced,
        &server,
        LineProvisionCtx {
            m,
            at,
            asked_lines: &asked_lines,
            effective_access: p.effective_access.as_ref(),
        },
        (id, &mut env, &kept, on_record),
        &scope,
        say,
    )
    .await?;
    let session =
        upload_and_install_release(&server.target, path, id, &release, &built, &launch, say)?;

    // 8–10. Hand over secrets (unless --prepare), activate, and settle WAF.
    let (restarted, answer) = hand_over_and_activate(
        &mut account,
        (m, app, at.upto, p.effective_access.as_ref()),
        (&session, id, &release, agent_setup.waiting),
        &scope,
        say,
    )
    .await?;
    if at.upto.prepares() {
        return Ok(finish_prepared(
            lang,
            (m, app, id, release.as_str()),
            (&server, &agent, &agent_setup, &built.release),
            (&env, &ssh_allow, &forgotten, udp_state),
            (account.as_ref(), &saved, &scope),
        ));
    }
    finish_activated(
        (say, lang, &scope),
        (m, app, id, release.as_str(), new_env),
        (&session, &server, &synced, &ssh_allow),
        ActivatedCtx {
            agent: &agent,
            agent_setup: &agent_setup,
            restarted,
            answer,
            release_rec: built.release,
        },
        (&env, &kept, &forgotten, udp_state),
        (&mut account, shipped, saved),
    )
    .await
}

/// How a deploy that started the app ends: its step 10, the WAF and then
/// its port as erpc.toml asks ([`crate::worker::waf::Deploy::settle`],
/// handed `synced`, what the firewall step did), and its report. `said`
/// is what the deploy says before the WAF's lines and after them, and
/// `report` what it reports besides the WAF; the WAF's part of both is
/// added here, as `text` and as `waf`.
///
/// # Errors
///
/// When the last step fails: the WAF did not come up, or the server did
/// not take the opening. There is no report then, and the deploy fails.
pub(super) fn ended(
    waf: &crate::worker::waf::Deploy<'_>,
    (m, env_name, release): (&Manifest, &str, &str),
    synced: &crate::worker::firewall::Synced,
    said: (Vec<String>, Vec<String>),
    mut report: Value,
) -> Result<Value, CliError> {
    let settled = waf.settle(m, env_name, release, synced)?;
    let (before, after) = said;
    let text: Vec<String> = before
        .into_iter()
        .chain(settled.text)
        .chain(after)
        .collect();
    report["text"] = json!(text.join("\n"));
    report["waf"] = settled.json;
    Ok(report)
}

/// The release a deploy's last lines say `erpc worker rollback` goes back
/// to: the one that ran before (`previous`), and none for an environment
/// kept in the ERPC account (`kept_in_account`), where `rollback` does not
/// work yet and would only refuse it.
pub(super) fn rollback_to(previous: Option<&str>, kept_in_account: bool) -> Option<&str> {
    previous.filter(|_| !kept_in_account)
}
