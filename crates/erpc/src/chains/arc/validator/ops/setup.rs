// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArcValidatorNode, ArgMatches, GovernanceIntent, HISTORY_REQUIRED, Opened, Say, Session, Value,
    deploy, find, flag, governance, host, json, key, list, login, logs, open, original_intent,
    path, public_file, rpc, string, validator,
};

pub(super) fn public_node(node: &ArcValidatorNode) -> Value {
    json!({"name":node.name,"address":node.address,"ssh_user":node.ssh_user,"ssh_port":node.ssh_port,
           "version":node.version,"commit":node.commit,"mode":node.participation,
           "controller":node.controller,"fee_recipient":node.fee_recipient,
           "peer_public_key":node.consensus_public_key,"consensus_public_key":node.signing_public_key,
           "last_run":node.last_run,"last_result":node.last_result,"production_activation_available":false})
}

pub(super) fn list_nodes(network: &str, say: &Say) -> Result<Value, String> {
    let config = crate::account::keyless::load(&crate::account::keyless::path()?)?;
    let nodes = if config.networks.contains_key(network) {
        open(network, None, say)?.nodes
    } else {
        Vec::new()
    };
    Ok(
        json!({"chain":"arc","role":"validator","network":network,"nodes":nodes.iter().map(public_node).collect::<Vec<_>>()}),
    )
}

pub(super) fn operate(
    verb: &str,
    sub: &ArgMatches,
    network: &str,
    say: &Say,
) -> Result<Value, String> {
    if verb == "list" {
        return list_nodes(network, say);
    }
    let opened = open(network, None, say)?;
    let name = string(sub, "name").ok_or("--name is required")?;
    let mut node = find(&opened, name)?;
    let original = host::contract(&node, network)?;
    if verb == "plan" {
        return Ok(
            json!({"contract":original,"source":{"version":node.version,"commit":node.commit},
            "preparation_available":true,"validator_ready":false,"ready":false,"reason":HISTORY_REQUIRED,
            "remote_signer":host::remote(&node)?,"private_consensus_key_on_host":false}),
        );
    }
    let intended = if ["prepare-registration", "validate-registration"].contains(&verb) {
        Some(validator::prepare_governance(
            &original,
            &governance(sub)?,
            string(sub, "from").ok_or("--from is required")?,
        )?)
    } else {
        None
    };
    if verb == "prepare-registration" {
        return serde_json::to_value(intended)
            .map_err(|_| "invalid public governance intent".into());
    }
    if ![
        "status",
        "health",
        "logs",
        "remote-public-key",
        "validate-registration",
    ]
    .contains(&verb)
    {
        crate::node::common::go_ahead(flag(sub, "yes"), "no Arc validator host change was made")
            .map_err(|error| error.to_string())?;
    }
    let target = rpc::target(&node.host, &login(sub))?;
    let session =
        Session::open(&target).map_err(|_| "could not open the original pinned Arc host")?;
    match verb {
        "status" | "health" => host::invoke(&session, &node, network, "status", json!({})),
        "remote-public-key" => host::invoke(
            &session,
            &node,
            network,
            "remote-public-key",
            json!({"remote_signer":host::remote(&node)?}),
        ),
        "validate-registration" => {
            validate_registration(sub, &session, &node, network, intended.as_ref())
        }
        "stop" | "destroy" => {
            host::invoke(&session, &node, network, verb, json!({})).or_else(|_| {
                say.line("recovery   retrying original shutdown through a freshly sealed helper");
                host::carried_shutdown(&session, &target, &node, network, verb, say)
            })
        }
        "start" => host::invoke(&session, &node, network, "start", json!({})),
        "restart" => {
            host::invoke(&session, &node, network, "stop", json!({}))?;
            host::invoke(&session, &node, network, "start", json!({}))
        }
        "reset-bootstrap" | "restore-peer-key" => {
            recover(verb, sub, network, &opened, &session, &node)
        }
        "deploy" | "update" | "update-config" => {
            let facts = rpc::facts(&session)?;
            if !facts.refusals().is_empty() {
                return Err(format!(
                    "Arc host preflight refused: {}",
                    facts.refusals().join("; ")
                ));
            }
            if verb == "update-config" {
                update_policy(&mut node, sub)?;
            }
            if verb == "update" {
                pin(&mut node, sub, &facts)?;
            }
            host::policy(&node, &facts)?;
            if node.participation != "observer" {
                return Err(HISTORY_REQUIRED.into());
            }
            node = opened
                .store
                .update_arc_validator(&node)
                .map_err(|error| error.to_string())?;
            deploy(&opened, &session, &target, &node, network, &facts, say)
        }
        "logs" => {
            host::invoke(&session, &node, network, "status", json!({}))?;
            logs(&session, sub, say.quiet)
        }
        _ => Err("unsupported dedicated Arc preparation operation".into()),
    }
}

pub(super) fn validate_registration(
    sub: &ArgMatches,
    session: &Session,
    node: &ArcValidatorNode,
    network: &str,
    intended: Option<&GovernanceIntent>,
) -> Result<Value, String> {
    let file = path(sub, "registration-file").ok_or("--registration-file is required")?;
    let value: GovernanceIntent = serde_json::from_str(&public_file(&file, 16384)?)
        .map_err(|_| "invalid bounded public governance intent")?;
    if Some(&value) != intended {
        return Err(
            "public governance intent differs from the original exact requested action".into(),
        );
    }
    host::invoke(
        session,
        node,
        network,
        "validate-registration",
        json!({"registration":value}),
    )
}

pub(super) fn recover(
    verb: &str,
    sub: &ArgMatches,
    network: &str,
    opened: &Opened,
    session: &Session,
    node: &ArcValidatorNode,
) -> Result<Value, String> {
    match verb {
        "reset-bootstrap" => {
            let intent = original_intent(sub)?;
            host::invoke(session, node, network, "stop", json!({}))?;
            host::invoke(
                session,
                node,
                network,
                "reset-bootstrap",
                json!({"bootstrap_intent":intent}),
            )
        }
        "restore-peer-key" => {
            host::invoke(session, node, network, "stop", json!({}))?;
            deliver(opened, session, node, network, true)?;
            Ok(json!({"peer_custody":"restored","started":false,"consensus_key_imported":false}))
        }
        _ => Err("unsupported Arc recovery operation".into()),
    }
}

pub(crate) fn update_policy(node: &mut ArcValidatorNode, sub: &ArgMatches) -> Result<(), String> {
    if let Some(value) = string(sub, "fee-recipient") {
        if !validator::address(value) {
            return Err("invalid external fee recipient".into());
        }
        node.fee_recipient = value.into();
    }
    if flag(sub, "admission-approved") {
        node.admission_approved = true;
    }
    if let Some(values) = list(sub, "execution-peer") {
        node.host.trusted_peers = values;
    }
    if let Some(values) = list(sub, "sentry-peer") {
        node.host.sentry_peers = values;
    }
    if let Some(values) = list(sub, "management-allow") {
        node.host.management_allow =
            crate::node::host::allow_list("--management-allow", &values, false)?;
    }
    if let Some(values) = list(sub, "monitoring-allow") {
        node.host.monitoring_allow =
            crate::node::host::allow_list("--monitoring-allow", &values, false)?;
    }
    Ok(())
}

pub(crate) fn pin(
    node: &mut ArcValidatorNode,
    sub: &ArgMatches,
    facts: &rpc::Facts,
) -> Result<(), String> {
    let snapshot = erpc_chain_arc::releases::snapshot();
    let release = erpc_chain_arc::releases::choose(
        &snapshot.releases,
        Some(string(sub, "version").unwrap_or(erpc_chain_arc::authority::VERSION)),
        facts.platform()?,
    )
    .map_err(|e| e.to_string())?;
    node.host.version.clone_from(&release.tag);
    node.host.commit.clone_from(&release.commit);
    node.host.archive_sha256 = release
        .digest(facts.platform()?)
        .ok_or("qualified native platform is absent")?
        .into();
    erpc_chain_arc::authority::qualify_source(
        &node.version,
        &node.commit,
        &node.archive_sha256,
        facts.platform()?,
    )?;
    Ok(())
}

pub(super) fn deliver(
    opened: &Opened,
    session: &Session,
    node: &ArcValidatorNode,
    network: &str,
    restore: bool,
) -> Result<(), String> {
    if !restore
        && host::invoke(session, node, network, "custody-status", json!({}))?["present"] == true
    {
        return Ok(());
    }
    let stored = key::StoredKey {
        public_key: node.consensus_public_key.clone(),
        reference: opened
            .store
            .arc_validator_key_reference(node)
            .map_err(|e| e.to_string())?
            .ok_or("original peer key binding is incomplete; resume init")?
            .to_string(),
    };
    let owner = key::validator::Owner {
        vault: &opened.vault,
        network,
        name: &node.name,
        item: node.id.as_deref().ok_or("original inventory missing")?,
    };
    let key = key::validator::read(&opened.runner, &owner, &stored)
        .map_err(|_| "original local peer custody qualification failed")?;
    host::import_peer_key(session, node, network, &key, restore)
}
