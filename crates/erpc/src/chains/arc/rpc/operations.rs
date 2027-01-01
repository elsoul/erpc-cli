// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{RunVars, Say, Session, Target, Value, bundle, json};

/// Runs `play` on the node and follows it to its end. `again` is the
/// command that shows a lost run's end.
pub(crate) fn run_play(
    session: &Session,
    target: &Target,
    vars: &RunVars<'_>,
    play: &str,
    again: &str,
    say: &Say,
) -> Result<String, String> {
    erpc_chain_arc::authority::qualify_source(
        &vars.node.version,
        &vars.node.commit,
        &vars.node.archive_sha256,
        vars.facts.platform()?,
    )?;
    let mut inventory = vars.inventory_json()?;
    if [erpc_chain_arc::plays::DEPLOY, erpc_chain_arc::plays::UPDATE].contains(&play) {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "could not reserve an Arc deployment intent")?;
        let intent = nonce
            .iter()
            .fold(String::with_capacity(32), |mut value, byte| {
                use std::fmt::Write as _;
                let _ = write!(value, "{byte:02x}");
                value
            });
        crate::chains::arc::authority::invoke(
            session,
            vars.node,
            vars.network,
            "reserve",
            json!({
                "intent":intent,"target":crate::chains::arc::authority::source(vars.node,vars.facts)?,
                "policy":crate::chains::arc::authority::policy(vars.node,vars.facts)?
            }),
        )?;
        let mut document: Value =
            serde_json::from_str(&inventory).map_err(|_| "invalid Arc inventory")?;
        let host = document["all"]["hosts"][&vars.node.name]
            .as_object_mut()
            .ok_or("missing original Arc host")?;
        host.insert("arc_authority_intent".into(), json!(intent));
        host.insert(
            "arc_authority_contract".into(),
            crate::chains::arc::authority::contract(vars.node, vars.network)?,
        );
        host.insert(
            "arc_authority_helpers".into(),
            json!(erpc_chain_arc::authority::helper_hash()?),
        );
        inventory = document.to_string();
        let preparation = bundle(&inventory)?;
        let prepared = erpc_ops::run::start(session, &preparation, erpc_chain_arc::plays::FIREWALL)
            .map_err(|e| e.to_string())?;
        let result = crate::node::common::follow(
            target,
            &prepared,
            "Retry deployment to prepare the firewall again",
            say,
        )?;
        if !result.ok() {
            return Err("firewall preparation failed; deployment was not started".into());
        }
        let fresh = Session::open(target).map_err(|e| e.to_string())?;
        crate::chains::arc::authority::invoke(
            &fresh,
            vars.node,
            vars.network,
            "firewall-confirm",
            json!({
                "intent":intent,"operation":prepared.as_str(),"bundle":preparation.sha256
            }),
        )?;
        say.line("firewall   original operation confirmed over fresh SSH");
        inventory = erpc_ops::firewall_inventory(&inventory, &prepared, &preparation.sha256)?;
    }
    let built = bundle(&inventory)?;
    let run = erpc_ops::run::start(session, &built, play).map_err(|e| e.to_string())?;
    say.line(&format!(
        "run        {} on {}",
        run.as_str(),
        vars.node.name
    ));
    let result = crate::node::common::follow(target, &run, again, say)?;
    if result.ok() {
        Ok(run.as_str().to_owned())
    } else {
        Err(format!(
            "{play} failed on {} (run {}, exit {}){}. Fix it and run the same command again",
            vars.node.name,
            run.as_str(),
            result.exit_code,
            if result.message.is_empty() {
                String::new()
            } else {
                format!(": {}", result.message)
            }
        ))
    }
}
