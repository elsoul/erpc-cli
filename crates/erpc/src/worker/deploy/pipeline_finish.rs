// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::agent::{
    Agent, WaitingAgent, activation_failed, after_restart, agent_restarted, agent_said, hand_over,
};
use super::missing_vps::{both_written, kept_where};
use super::pipeline::{AgentSetup, ended, rollback_to};
use super::server_pick::{UdpState, on_record_said};
use super::starts_record::{starts_left, starts_left_said};
use super::*;

pub(super) async fn hand_over_and_activate<A: Account>(
    account: &mut Option<crate::worker::deploy_account::Deploying<'_, A>>,
    app_ctx: (
        &Manifest,
        &App,
        Upto,
        Option<&erpc_worker::manifest::ResolvedAccess>,
    ),
    agent_ctx: (&Session, &UnitId, &ReleaseId, WaitingAgent),
    scope: &str,
    say: &Say,
) -> Result<(bool, Option<Value>), CliError> {
    let (m, app, upto, effective_access) = app_ctx;
    let (session, id, release, waiting) = agent_ctx;
    if let Some(acct) = account.as_mut() {
        let rotated = crate::worker::deploy_account::rotate_and_activate(
            acct,
            m,
            app,
            effective_access,
            upto.prepares(),
            waiting == WaitingAgent::Restart,
            release,
            scope,
            crate::worker::remote::read_local_secrets,
            || {
                crate::worker::remote::positions_warning(m, app, say);
                say.line(&t!("worker_deploy.agent.restarting"));
            },
            |restarted| {
                if !restarted {
                    crate::worker::remote::positions_warning(m, app, say);
                }
                say.line(&t!("worker_deploy.starting"));
            },
            |verb, stdin| crate::worker::remote::ctl_call(session, id, verb, stdin),
            |e| after_restart(e, scope),
            agent_restarted,
            |ans| activation_failed(ans, release.as_str(), scope),
        )
        .await;
        let recorded = acct.recorded;
        let warned =
            (!acct.warnings.is_empty()).then(|| acct.warnings.join(&t!("worker_account.hint_sep")));
        let runs_said = |e: CliError| {
            let mut notes: Vec<String> = Vec::new();
            if recorded {
                notes.push(t!("worker_account.says_running", scope = app.scope()));
            }
            notes.extend(warned.clone());
            if notes.is_empty() {
                return e;
            }
            let note = notes.join(&t!("worker_account.hint_sep"));
            match e.hint.clone() {
                Some(hint) => e.hint(format!("{hint}{}{note}", t!("worker_account.hint_sep"))),
                None => e.hint(note),
            }
        };
        Ok(match rotated.map_err(runs_said)? {
            Some(done) => (done.0, Some(done.1)),
            None => (false, None),
        })
    } else {
        let handed = crate::worker::deploy_account::record_then_hand_over(
            None::<&mut crate::worker::deploy_account::Deploying<'_, A>>,
            app,
            upto.prepares(),
            || {
                hand_over(
                    upto,
                    waiting,
                    scope,
                    || unlock_request(m),
                    || {
                        crate::worker::remote::positions_warning(m, app, say);
                        say.line(&t!("worker_deploy.agent.restarting"));
                    },
                    |verb, stdin| ctl_ok(session, id, verb, stdin),
                )
            },
        )
        .await?;
        Ok(match handed {
            Some(restarted) => (restarted, None),
            None => (false, None),
        })
    }
}

pub(super) fn finish_prepared<A: Account>(
    lang: Lang,
    app_ctx: (&Manifest, &App, &UnitId, &str),
    rel_ctx: (&Server, &Agent, &AgentSetup, &erpc_worker::release::Release),
    env_ctx: (&Env, &[std::net::IpAddr], &[Line], UdpState),
    acct_ctx: (
        Option<&crate::worker::deploy_account::Deploying<'_, A>>,
        &Result<(), String>,
        &str,
    ),
) -> Value {
    let (m, app, id, rel) = app_ctx;
    let (server, agent, agent_setup, release) = rel_ctx;
    let (env, ssh_allow, forgotten, udp_state) = env_ctx;
    let (account, saved, scope) = acct_ctx;
    let (name, worker) = (&m.name, id.as_str());
    let host = &server.target.host;
    let from = ssh_allow
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mut text = vec![
        said_in!(
            lang,
            t!(
                "worker_deploy.done.prepared",
                name,
                release = rel,
                host,
                worker
            )
        ),
        said_in!(lang, t!("worker_deploy.done.prepared_next", scope)),
    ];
    if !from.is_empty() {
        text.push(said_in!(lang, t!("worker_deploy.done.ssh_only", from)));
    }
    if agent_setup.waiting == WaitingAgent::Kept {
        text.push(said_in!(lang, t!("worker_deploy.done.agent_kept", scope)));
    }
    text.extend(crate::worker::waf::prepared(lang, m));
    if let Some(account) = account {
        text.extend(account.warnings.iter().map(|w| format!("warning: {w}")));
    }
    if let Err(error) = saved {
        text.push(format!(
            "warning: {}",
            if account.is_some() {
                said_in!(lang, t!("worker_deploy_account.not_kept", error))
            } else {
                said_in!(lang, t!("worker_deploy.done.not_kept", error))
            }
        ));
    }
    if account.is_none() {
        text.extend(on_record_said(
            lang,
            env,
            &server.resource,
            udp_state,
            scope,
        ));
    }
    text.extend(starts_left_said(
        lang,
        &starts_left(env, &[]),
        env,
        &app.env,
    ));
    kept_where(
        json!({
            "text": text.join("\n"),
            "prepared": true,
            "release": release,
            "host": server.target.host,
            "worker": id.as_str(),
            "agent": agent_said(
                agent,
                &agent_setup.set_up,
                agent_setup.agent_changed,
                agent_setup.waiting == WaitingAgent::Kept,
                false,
            ),
            "ssh_allow": ssh_allow,
            "waf": m.waf.as_ref().map(|waf| json!({ "port": waf.port, "applied": false })),
            "lines": env.lines,
            "lines_forgotten": forgotten.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(),
            "starting": env.starting,
            "erpc_toml_updated": saved.is_ok(),
            "next": [format!("erpc worker deploy{scope}")],
        }),
        account.is_some(),
    )
}

pub(super) struct ActivatedCtx<'a> {
    pub(super) agent: &'a Agent,
    pub(super) agent_setup: &'a AgentSetup,
    pub(super) restarted: bool,
    pub(super) answer: Option<Value>,
    pub(super) release_rec: erpc_worker::release::Release,
}

pub(super) async fn finish_activated<A: Account>(
    io_ctx: (&Say, Lang, &str),
    app_ctx: (&Manifest, &App, &UnitId, &str, bool),
    net_ctx: (
        &Session,
        &Server,
        &crate::worker::firewall::Synced,
        &[std::net::IpAddr],
    ),
    act: ActivatedCtx<'_>,
    env_ctx: (&Env, &EnvRecord<'_>, &[Line], UdpState),
    acct_ctx: (
        &mut Option<crate::worker::deploy_account::Deploying<'_, A>>,
        Option<erpc_api::worker::DeployedApp>,
        Result<(), String>,
    ),
) -> Result<Value, CliError> {
    let (say, lang, scope) = io_ctx;
    let (m, app, id, rel, new_env) = app_ctx;
    let (session, server, synced, ssh_allow) = net_ctx;
    let (env, kept, forgotten, udp_state) = env_ctx;
    let (account, shipped, saved) = acct_ctx;
    let (name, worker) = (&m.name, id.as_str());
    let release = ReleaseId::new(rel).map_err(failed)?;
    let answer = if let Some(already_activated) = act.answer {
        already_activated
    } else {
        let restarted_said = |e: CliError| if act.restarted { agent_restarted(e) } else { e };
        if !act.restarted {
            crate::worker::remote::positions_warning(m, app, say);
        }
        say.line(&t!("worker_deploy.starting"));
        let ans = ctl(session, id, Verb::Activate(release), None).map_err(restarted_said)?;
        if ans["ok"].as_bool() != Some(true) {
            return Err(restarted_said(activation_failed(&ans, rel, scope)));
        }
        ans
    };
    let host = &server.target.host;
    let from = ssh_allow
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mut text = vec![said_in!(
        lang,
        t!("worker_deploy.done.runs", name, release = rel, host, worker)
    )];
    if !from.is_empty() {
        text.push(said_in!(lang, t!("worker_deploy.done.ssh_only", from)));
    }
    if let Some(previous) = rollback_to(answer["previous"].as_str(), account.is_some()) {
        text.push(said_in!(
            lang,
            t!("worker_deploy.done.rollback", scope, previous)
        ));
    }
    let saved = match (&saved, &env.inventory, account.as_mut(), shipped) {
        (_, _, Some(account), Some(shipped)) => {
            let deployed = account.write_deploy(app, rel, shipped).await;
            both_written(saved, deployed)
        }
        (Ok(()), Some(_), None, _) => {
            kept.save(env, Some(&crate::worker::inventory::deployed(rel)))
        }
        _ => saved,
    };
    let mut after = build_after_lines(
        lang,
        (m, app, new_env),
        (env, &server.resource, udp_state, scope),
        (&saved, account.as_ref()),
    );
    after.extend(starts_left_said(
        lang,
        &starts_left(env, &[]),
        env,
        &app.env,
    ));
    let report = json!({
        "release": act.release_rec,
        "host": server.target.host,
        "worker": id.as_str(),
        "activation": answer,
        "agent": agent_said(
            act.agent,
            &act.agent_setup.set_up,
            act.agent_setup.agent_changed,
            false,
            act.restarted,
        ),
        "ssh_allow": ssh_allow,
        "lines": env.lines,
        "lines_forgotten": forgotten.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(),
        "starting": env.starting,
        "erpc_toml_updated": saved.is_ok(),
    });
    let report = kept_where(report, account.is_some());
    ended(
        &crate::worker::waf::Deploy {
            server: &crate::worker::firewall::Remote {
                session,
                target: &server.target,
                id,
            },
            scope,
            lang,
            say,
        },
        (m, &app.env, rel),
        synced,
        (text, after),
        report,
    )
}

fn build_after_lines<A: Account>(
    lang: Lang,
    app_ctx: (&Manifest, &App, bool),
    env_ctx: (&Env, &Resource, UdpState, &str),
    save_ctx: (
        &Result<(), String>,
        Option<&crate::worker::deploy_account::Deploying<'_, A>>,
    ),
) -> Vec<String> {
    let (m, app, new_env) = app_ctx;
    let (env, resource, udp_state, scope) = env_ctx;
    let (saved, account) = save_ctx;
    let mut after = Vec::new();
    match (saved, &env.inventory) {
        (Ok(()), Some(i)) if new_env => {
            let (vault, title) = (&i.vault, erpc_worker::inventory::title(&m.name, &app.env));
            after.push(said_in!(
                lang,
                t!("worker_deploy.done.in_vault", vault, title)
            ));
        }
        (Ok(()), None) if new_env => {
            after.push(said_in!(
                lang,
                t!("worker_deploy.done.in_toml", env = app.env)
            ));
        }
        (Ok(()), _) => {}
        (Err(error), _) if account.is_some() => after.push(format!(
            "warning: {}",
            said_in!(lang, t!("worker_deploy_account.not_kept", error))
        )),
        (Err(error), _) => after.push(format!(
            "warning: {}",
            said_in!(lang, t!("worker_deploy.done.not_kept", error))
        )),
    }
    if let Some(account) = account {
        after.extend(account.warnings.iter().map(|w| format!("warning: {w}")));
    }
    if account.is_none() {
        after.extend(on_record_said(lang, env, resource, udp_state, scope));
    }
    after
}
