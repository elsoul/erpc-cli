// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Client, EthRpc, EthValidator, Facts, OpCli, Say, Session, Store, Value,
    checked_facts, common, connect, contract, flag, json, one, owner, path, pin, send, update_pins,
    validator,
};

pub(super) fn play(
    node: &EthValidator,
    network: validator::Network,
    phase: &str,
    session: &Session,
    target: &erpc_ssh::Target,
    say: &Say,
    renew_transport: bool,
) -> Result<String, String> {
    let facts = checked_facts(session)?;
    validator::release(Client::Reth, &node.node.reth_version, None)?;
    validator::release(Client::Lighthouse, &node.node.lighthouse_version, None)?;
    validator::address(&node.fee_recipient)?;
    let net = erpc_chain_eth::network::Network {
        name: network.name,
        client_name: network.name,
        chain_id: network.chain_id,
    };
    let mut vars = play_vars(node, &net, &facts, phase)?;
    if phase != "init" {
        let source = deployment_source(node, renew_transport);
        let observed = send(
            session,
            node,
            network.name,
            &json!({"owner":owner(node)?,"action":"deployment"}),
        )?;
        let intent = crate::chains::eth::authority::deployment_intent(&observed, &source, phase)?;
        let request = json!({"owner":owner(node)?,"action":"reserve-deploy","intent":intent,
            "target":source,"operation":phase});
        let authorized = send(session, node, network.name, &request)?;
        if authorized["authorized"] != true || authorized["intent"] != intent {
            return Err("original validator deployment was not authorized".into());
        }
        deployment_variables(&mut vars, &request)?;
    }
    crate::chains::eth::rpc::run_play(
        session,
        target,
        &vars,
        "validator/deploy.yml",
        "Repeat the same validator command to recover",
        say,
    )
}

pub(super) fn deployment_variables(
    vars: &mut crate::chains::eth::rpc::RunVars<'_>,
    request: &Value,
) -> Result<(), String> {
    let intent = request["intent"]
        .as_str()
        .ok_or("missing original validator deployment intent")?;
    if intent.len() != 32
        || !intent
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || request["action"] != "reserve-deploy"
        || request["owner"] != vars.extra["ev_owner"]
    {
        return Err("validator deployment variables do not match original authority".into());
    }
    let envelope = vars
        .extra
        .get_mut("ev_request")
        .ok_or("missing original validator contract")?;
    envelope["request"] = request.clone();
    vars.extra.insert("ev_intent".into(), json!(intent));
    Ok(())
}

pub(super) fn deployment_source(node: &EthValidator, renew_transport: bool) -> Value {
    json!({"pair":format!("reth-{}--lighthouse-{}",node.node.reth_version,node.node.lighthouse_version),
        "reth_commit":node.node.reth_commit,"lighthouse_commit":node.node.lighthouse_commit,
        "reth_archive":node.node.reth_sha256,"lighthouse_archive":node.node.lighthouse_sha256,
        "fee_recipient":node.fee_recipient,"renew_transport":renew_transport})
}

pub(super) fn play_vars<'a>(
    node: &'a EthValidator,
    network: &'a erpc_chain_eth::network::Network,
    facts: &'a Facts,
    phase: &str,
) -> Result<crate::chains::eth::rpc::RunVars<'a>, String> {
    let extra=json!({"ev_network":network.name,"ev_owner":owner(node)?,"ev_fee_recipient":node.fee_recipient,
        "ev_phase":phase,"ev_loader":erpc_chain_eth::authority::carried_loader(),
        "ev_request":{"contract":contract(node,network.name)?,"request":{"owner":owner(node)?,"action":"prepare"}}})
        .as_object().ok_or("invalid validator variables")?.clone();
    Ok(crate::chains::eth::rpc::RunVars {
        role: erpc_core::chain::Role::Validator,
        node: &node.node,
        network,
        facts,
        extra,
    })
}

pub(super) async fn init(
    sub: &ArgMatches,
    network: validator::Network,
    store: &Store<OpCli>,
    vault: &str,
    say: &Say,
) -> Result<Value, String> {
    let name = one(sub, "name").ok_or("init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    let existing = store
        .eth_validators()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|v| v.node.name == name);
    let migrating = flag(sub, "migrate-authority");
    if migrating && existing.is_none() {
        return Err(
            "legacy authority migration requires the original existing validator inventory".into(),
        );
    }
    let mut node = if let Some(node) = existing {
        if node.state != "prepared" && !migrating {
            return Err(
                "init cannot reinitialize validator custody; use deploy or update-config".into(),
            );
        }
        if one(sub, "host").is_some_and(|host| host != node.node.address)
            || one(sub, "fee-recipient").is_some_and(|value| value != node.fee_recipient)
        {
            return Err(
                "init cannot change host ownership or fee recipient; use update-config or migrate"
                    .into(),
            );
        }
        node
    } else {
        let host = one(sub, "host").ok_or("new validator requires --host")?;
        let fee = validator::address(
            one(sub, "fee-recipient").ok_or("new validator requires --fee-recipient")?,
        )?;
        let port = sub.get_one::<u16>("port").copied().unwrap_or(22);
        let host_key = common::host_key(host, port, None, one(sub, "fingerprint"), say)?;
        EthValidator {
            node: EthRpc {
                name: name.to_owned(),
                address: host.to_owned(),
                ssh_user: one(sub, "user").unwrap_or("ubuntu").to_owned(),
                ssh_port: port,
                host_key: host_key.to_openssh(),
                rpc_type: "full".into(),
                ..EthRpc::default()
            },
            fee_recipient: fee,
            state: "prepared".into(),
            ..EthValidator::default()
        }
    };
    let (target, session) = connect(&node, sub)?;
    let facts = checked_facts(&session)?;
    if migrating {
        return migrate_authority(
            &mut node,
            sub,
            network,
            (&session, &target),
            &facts,
            store,
            say,
        )
        .await;
    }
    if node.node.id.is_none() {
        let (version, commit, digest) =
            pin(Client::Reth, one(sub, "reth-version"), &facts, None).await?;
        node.node.reth_version = version;
        node.node.reth_commit = commit;
        node.node.reth_sha256 = digest;
        let (version, commit, digest) = pin(
            Client::Lighthouse,
            one(sub, "lighthouse-version"),
            &facts,
            None,
        )
        .await?;
        node.node.lighthouse_version = version;
        node.node.lighthouse_commit = commit;
        node.node.lighthouse_sha256 = digest;
    }
    common::go_ahead(flag(sub, "yes"), "no validator changes made").map_err(|e| e.to_string())?;
    if node.node.id.is_none() {
        node = store.add_eth_validator(&node).map_err(|e| e.to_string())?;
    }
    common::save_vault(network.name, vault)?;
    let run = play(&node, network, "init", &session, &target, say, false)?;
    node.node.last_run = run;
    node.node.last_result = "init ok".into();
    store
        .update_eth_validator(&node)
        .map_err(|e| e.to_string())?;
    Ok(
        json!({"name":name,"network":network.name,"state":"prepared","keys_imported":false,"deposit_submitted":false}),
    )
}

pub(super) async fn migrate_authority(
    node: &mut EthValidator,
    sub: &ArgMatches,
    network: validator::Network,
    connection: (&Session, &erpc_ssh::Target),
    facts: &Facts,
    store: &Store<OpCli>,
    say: &Say,
) -> Result<Value, String> {
    let original = contract(node, network.name)?;
    let proof = crate::chains::eth::authority_evidence::validator(
        &original,
        &node.pubkey,
        path(sub, "original-passwd")?,
        path(sub, "original-group")?,
        path(sub, "original-machine-id")?,
        path(sub, "original-client-record")?,
    )?;
    update_pins(node, sub, facts).await?;
    for (client, name, tag, commit) in [
        (
            Client::Reth,
            "reth",
            &node.node.reth_version,
            &node.node.reth_commit,
        ),
        (
            Client::Lighthouse,
            "lighthouse",
            &node.node.lighthouse_version,
            &node.node.lighthouse_commit,
        ),
    ] {
        let previous = proof["opened_sources"][name]["version"]
            .as_str()
            .ok_or("missing highest original client version")?;
        validator::release(client, tag, Some(previous))?;
        if tag == previous
            && proof["opened_sources"][name]["commit"].as_str() != Some(commit.as_str())
        {
            return Err(
                "qualified client differs at the highest original data-opening version".into(),
            );
        }
    }
    common::go_ahead(flag(sub, "yes"), "no legacy authority converted")
        .map_err(|e| e.to_string())?;
    let net = erpc_chain_eth::network::Network {
        name: network.name,
        client_name: network.name,
        chain_id: network.chain_id,
    };
    let mut vars = play_vars(node, &net, facts, "migration")?;
    vars.extra.insert("ev_request".into(),json!({"contract":original,"request":{"owner":owner(node)?,"action":"migrate-authority","proof":proof}}));
    let run = crate::chains::eth::rpc::run_play(
        connection.0,
        connection.1,
        &vars,
        "validator/migrate.yml",
        "Preserve the original backup evidence and repeat this explicit migration; no signer is started",
        say,
    )?;
    let observed = send(
        connection.0,
        node,
        network.name,
        &json!({"owner":owner(node)?,"action":"deployment"}),
    )?;
    if observed["migration"]["records"] != proof["records"] {
        return Err("original validator migration has not completed".into());
    }
    node.fee_recipient = validator::address(
        observed["migration"]["fee_recipient"]
            .as_str()
            .ok_or("original fee recipient unavailable")?,
    )?;
    node.node.last_run = run;
    node.node.last_result = "original authority converted; signer stopped".into();
    *node = store
        .update_eth_validator(node)
        .map_err(|e| e.to_string())?;
    Ok(
        json!({"migrated":true,"name":node.node.name,"network":network.name,"signing_started":false,
        "native_history_preserved":true,"next":"deploy the qualified supporting clients, then review readiness before explicit start"}),
    )
}
