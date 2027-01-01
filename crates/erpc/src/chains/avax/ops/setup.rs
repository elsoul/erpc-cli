// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AvaxNode, ExposeSecret, IdentityAction, Network, OpCli, RemoteCommand, Say, SecretString,
    Session, Store, Target, Value, checked_output, contract, json, run_play, status, vars,
};

pub(super) fn play(
    session: &Session,
    target: &Target,
    node: &AvaxNode,
    f: &crate::node::host::Facts,
    phase: &str,
    purge: bool,
    say: &Say,
) -> Result<String, String> {
    let mut inventory = vars(node, f, phase, purge)?;
    if ["init", "migrate-account", "destroy"].contains(&phase) {
        let path = if phase == "destroy" {
            "ansible/avax/destroy.yml"
        } else {
            "ansible/avax/init.yml"
        };
        return run_play(session, target, &inventory.to_string(), path, say)
            .map(|(run, _)| run.as_str().into());
    }
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).map_err(|_| "cannot create Avalanche deployment intent")?;
    let intent = format!("{:032x}", u128::from_be_bytes(entropy));
    inventory["all"]["hosts"][&node.name]["avax_intent"] = json!(intent);
    let (prepare, digest) = run_play(
        session,
        target,
        &inventory.to_string(),
        "ansible/avax/firewall.yml",
        say,
    )?;
    let token = erpc_ssh::avax::FirewallToken::new(prepare.clone(), &digest, &intent)?;
    Session::open(target)
        .map_err(|e| e.to_string())?
        .run(
            &RemoteCommand::AvaxFirewallConfirm {
                token,
                contract: contract(node)?,
            },
            None,
        )
        .map_err(|e| e.to_string())?;
    let confirmed = erpc_ops::firewall_inventory(&inventory.to_string(), &prepare, &digest)?;
    run_play(session, target, &confirmed, "ansible/avax/deploy.yml", say)
        .map(|(run, _)| run.as_str().into())
}

pub(super) fn identity(session: &Session, node: &mut AvaxNode, s: &Value) -> Result<(), String> {
    let id = s["identity"]["result"]["nodeID"]
        .as_str()
        .ok_or("node did not report its identity")?;
    if !erpc_chain_avax::registration::node_id_valid(id) {
        return Err("invalid NodeID reported".into());
    }
    let hashes = checked_output(
        session,
        &RemoteCommand::AvaxIdentity {
            action: IdentityAction::Hashes,
            contract: contract(node)?,
        },
    )?;
    let pop = s["identity"]["result"]["nodePOP"].clone();
    if !node.node_id.is_empty()
        && (node.node_id != id || node.identity_hashes != hashes || node.node_pop != pop)
    {
        return Err("live staking identity differs from inventory; refused".into());
    }
    node.node_id = id.into();
    node.node_pop = pop;
    node.identity_hashes = hashes;
    Ok(())
}

#[derive(serde::Deserialize)]
pub(super) struct BackupHeader {
    pub(super) hashes: Value,
}

pub(super) fn backup(
    session: &Session,
    store: &Store<OpCli>,
    node: &AvaxNode,
) -> Result<AvaxNode, String> {
    let out = session
        .run(
            &RemoteCommand::AvaxIdentity {
                action: IdentityAction::Backup,
                contract: contract(node)?,
            },
            None,
        )
        .map_err(|_| "could not export sealed identity")?;
    let secret =
        SecretString::from(String::from_utf8(out.stdout).map_err(|_| "invalid identity bundle")?);
    let header: BackupHeader = serde_json::from_str(secret.expose_secret())
        .map_err(|_| "invalid identity backup metadata")?;
    if header.hashes != node.identity_hashes {
        return Err("backup identity differs from pinned inventory".into());
    }
    // This payload never enters the run bundle, stdout to the user, logs or argv.
    store
        .backup_avax_identity(node, &secret)
        .map_err(|_| "could not save/verify identity backup in 1Password".into())
}

pub(super) fn observation(node: &AvaxNode, net: Network, s: &Value) -> Value {
    json!({"name":node.name,"network":net.name(),"identity_matches":s["identity"]["result"]["nodeID"]==node.node_id,"native_ready":status::native_ready(s,net) && s["identity"]["result"]["nodeID"]==node.node_id,"gateway_ready":status::gateway_ready(s,net) && s["identity"]["result"]["nodeID"]==node.node_id,"external_reachability":"not tested","ready":status::ready(s,net) && s["identity"]["result"]["nodeID"]==node.node_id,"validator_state":if node.validator{status::validator_state(s,&node.node_id,None,0)}else{"not a validator inventory role"},"reward_eligibility":"peer-measured uptime is observational; final reward is not guaranteed","observations":s})
}
