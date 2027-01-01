// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArcValidatorNode, ArgMatches, HISTORY_REQUIRED, Opened, Say, Session, Target, Value, deliver,
    flag, host, json, rpc, string, validator,
};

pub(super) fn deploy(
    opened: &Opened,
    session: &Session,
    target: &Target,
    node: &ArcValidatorNode,
    network: &str,
    facts: &rpc::Facts,
    say: &Say,
) -> Result<Value, String> {
    deliver(opened, session, node, network, false)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| "could not reserve a fresh Arc operation")?;
    let intent = nonce
        .iter()
        .fold(String::with_capacity(32), |mut text, value| {
            use std::fmt::Write as _;
            let _ = write!(text, "{value:02x}");
            text
        });
    host::invoke(
        session,
        node,
        network,
        "authorize",
        json!({"intent":intent,"target":crate::chains::arc::authority::source(&node.host,facts)?,"policy":host::policy(node,facts)?}),
    )?;
    let extra = serde_json::Map::from_iter([("arc_validator_intent".into(), json!(intent))]);
    let inventory = host::inventory(node, network, facts, extra)?;
    let preparation = host::bundle(&inventory)?;
    let prepared = host::run_play(session, target, &inventory, validator::plays::FIREWALL, say)?;
    let fresh =
        Session::open(target).map_err(|_| "fresh original SSH firewall confirmation failed")?;
    host::invoke(
        &fresh,
        node,
        network,
        "confirm-firewall",
        json!({"intent":intent,"firewall_run":prepared,"firewall_bundle":preparation.sha256}),
    )?;
    let run = erpc_ssh::RunId::new(&prepared).map_err(|e| e.to_string())?;
    let inventory = erpc_ops::firewall_inventory(&inventory, &run, &preparation.sha256)?;
    let run = host::run_play(session, target, &inventory, validator::plays::DEPLOY, say)?;
    let mut saved = node.clone();
    saved.host.last_run.clone_from(&run);
    saved.host.last_result = "observer-start-requested".into();
    if opened.store.update_arc_validator(&saved).is_err() {
        say.line("inventory  host operation completed; public run-result update must be retried");
    }
    Ok(
        json!({"run":run,"observer_start_requested":true,"validator_ready":false,"production_activation_available":false,"reason":HISTORY_REQUIRED}),
    )
}

pub(super) fn logs(session: &Session, sub: &ArgMatches, json_out: bool) -> Result<Value, String> {
    let layer = match string(sub, "layer").unwrap_or("both") {
        "execution" => erpc_ssh::arc::Layer::Execution,
        "consensus" => erpc_ssh::arc::Layer::Consensus,
        _ => erpc_ssh::arc::Layer::Both,
    };
    let lines = sub.get_one::<u32>("lines").copied().unwrap_or(100);
    session
        .stream(
            &erpc_ssh::RemoteCommand::ArcValidatorLogs {
                layer,
                lines,
                follow: flag(sub, "follow"),
            },
            &mut |stream, line| {
                if json_out {
                    crate::print_line(&json!({"kind":"journal","line":line}).to_string());
                } else {
                    match stream {
                        erpc_ssh::Stream::Stdout => crate::print_line(line),
                        erpc_ssh::Stream::Stderr => crate::cli::interrupt::say(line),
                    }
                }
            },
        )
        .map_err(|_| "Arc validator journal operation failed")?;
    Ok(json!({"kind":"complete","operation":"logs"}))
}
