// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Built, Bundle, Facts, OpCli, OpRunner, PolygonNode, PolygonSentry, Say,
    SecretString, Session, Store, Target, Value, common, contract, helpers, host_check, json, one,
    owner,
};

pub(super) fn open(network: &str, args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        network,
        one(args, "vault"),
        "erpc r --chain polygon init --network <mainnet|amoy> --vault <vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "polygon", network)?,
        vault,
    ))
}

pub(super) fn find(
    store: &Store<OpCli>,
    args: &ArgMatches,
    role: &str,
) -> Result<PolygonNode, String> {
    let name = one(args, "name").ok_or("Polygon operation requires --name")?;
    store
        .polygon_nodes(role)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name)
        .ok_or_else(|| "Polygon RPC node is not initialized in this network".into())
}

pub(super) fn access(args: &ArgMatches, name: &str, old: &[String]) -> Result<Vec<String>, String> {
    let values = args
        .try_get_many::<String>(name)
        .ok()
        .flatten()
        .map_or_else(|| old.to_vec(), |v| v.cloned().collect());
    erpc_chain_op::access::list(&values, false)
}

pub(super) fn advertise(value: &str) -> Result<String, String> {
    // Native configuration also applies the shared explicit IANA policy before use.
    value
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| "Polygon P2P advertisement requires a numeric public IP".into())
}

pub(super) fn operation_profile(node: &PolygonNode) -> Value {
    let mut profile = node.profile.clone();
    if let Some(validator) = &node.validator {
        profile["validator"] = json!({"phase":validator.phase,"signer":validator.signer,"sentries":validator.sentries});
    }
    profile
}

pub(super) fn variables(
    node: &PolygonNode,
    facts: Option<&Facts>,
    intent: &str,
    restore: bool,
) -> Result<Value, String> {
    let mut management = erpc_chain_op::access::list(&node.management_allow, false)?;
    if let Some(facts) = facts {
        host_check(facts, &node.network)?;
        if facts.machine != node.architecture {
            return Err("Polygon host architecture differs from its inventory".into());
        }
        let controller = facts.controller_ip()?.to_string();
        if !management.contains(&controller) {
            management.push(controller);
        }
    }
    let split = |values: Vec<String>| -> (Vec<String>, Vec<String>) {
        values.into_iter().partition(|v| !v.contains(':'))
    };
    let (management_v4, management_v6) = split(management);
    let (rpc_v4, rpc_v6) = split(erpc_chain_op::access::list(&node.rpc_allow, false)?);
    let (metrics_v4, metrics_v6) =
        split(erpc_chain_op::access::list(&node.monitoring_allow, false)?);
    Ok(
        json!({"ansible_connection":"local","polygon_network":node.network,"polygon_contract":contract(node)?,"polygon_profile":operation_profile(node),
        "polygon_helpers":helpers()?,"polygon_credential_condition":erpc_ssh::python::systemd_condition_command(&format!("/usr/local/lib/erpc/polygon/releases/{}/control.py",helpers()?))?,"polygon_service_guard":erpc_ssh::python::systemd_command(&format!("/usr/local/lib/erpc/polygon/releases/{}/control.py",helpers()?))?,"polygon_intent":intent,"polygon_advertise":advertise(&node.advertise_ip)?,"polygon_restore_keys":restore,
        "polygon_management_v4":management_v4,"polygon_management_v6":management_v6,"polygon_rpc_v4":rpc_v4,"polygon_rpc_v6":rpc_v6,
        "polygon_metrics_v4":metrics_v4,"polygon_metrics_v6":metrics_v6,"polygon_ssh_port":facts.map_or(node.ssh_port,|f|f.ssh_port)}),
    )
}

pub(super) fn inventory(node: &PolygonNode, vars: &Value) -> String {
    json!({"all":{"hosts":{node.name.clone():vars}}}).to_string()
}

pub(super) fn add_templates(dir: &include_dir::Dir<'_>, bundle: &mut Bundle) -> Result<(), String> {
    for file in dir.files() {
        bundle
            .add(
                file.path().to_str().ok_or("invalid template path")?,
                file.contents().to_vec(),
            )
            .map_err(|e| e.to_string())?;
    }
    for child in dir.dirs() {
        add_templates(child, bundle)?;
    }
    Ok(())
}

pub(super) fn bundle(inventory: &str) -> Result<Built, String> {
    let mut bundle = Bundle::new();
    add_templates(&erpc_chain_polygon::TEMPLATES, &mut bundle)?;
    for (name, bytes) in [
        ("inventory.yml", inventory.as_bytes()),
        (
            "scripts/upstreams.py",
            erpc_chain_rollup::UPSTREAM_PROXY.as_bytes(),
        ),
        ("rpc-firewall.py", erpc_ops::RPC_FIREWALL),
    ] {
        bundle
            .add(name, bytes.to_vec())
            .map_err(|e| e.to_string())?;
    }
    bundle.finish().map_err(|e| e.to_string())
}

pub(super) fn play(
    session: &Session,
    target: &Target,
    built: &Built,
    play: &str,
    say: &Say,
) -> Result<erpc_ssh::RunId, String> {
    let run = erpc_ops::run::start(session, built, play).map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Retry the stored Polygon target; original identities and consensus history are retained",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Polygon operation failed; ownership and data retained (run {})",
            run.as_str()
        ));
    }
    Ok(run)
}

pub(super) fn intent() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "cannot generate a deployment intent")?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub(super) fn validator_sentries(
    args: &ArgMatches,
    previous: &[PolygonSentry],
) -> Result<Vec<PolygonSentry>, String> {
    let Some(values) = args.try_get_many::<String>("sentry").ok().flatten() else {
        return if previous.is_empty() {
            Err("a validator requires at least one explicit --sentry IP,BOR_NODE_ID,HEIMDALL_NODE_ID".into())
        } else {
            Ok(previous.to_vec())
        };
    };
    let mut peers = Vec::new();
    let mut addresses = std::collections::BTreeSet::new();
    for value in values {
        let fields: Vec<_> = value.split(',').collect();
        if fields.len() != 3 {
            return Err("expected --sentry IP,BOR_NODE_ID,HEIMDALL_NODE_ID".into());
        }
        let address = advertise(fields[0])?;
        let hex = |value: &str, size: usize| {
            value.len() == size && value.bytes().all(|b| b.is_ascii_hexdigit())
        };
        if !hex(fields[1], 128) || !hex(fields[2], 40) || !addresses.insert(address.clone()) {
            return Err("invalid or duplicate Polygon sentry identity".into());
        }
        peers.push(PolygonSentry {
            address,
            bor_node_id: fields[1].to_ascii_lowercase(),
            heimdall_node_id: fields[2].to_ascii_lowercase(),
        });
    }
    if peers.is_empty() || peers.len() > 8 {
        return Err("select between one and eight distinct Polygon sentries".into());
    }
    Ok(peers)
}

pub(super) fn stake_owner(args: &ArgMatches) -> Result<String, String> {
    let value = one(args, "stake-owner")
        .ok_or("a fresh validator requires its external --stake-owner address")?;
    let parsed = erpc_wallet::evm::Address::parse(value)
        .map_err(|_| "invalid external Polygon stake-owner address")?;
    let normalized = parsed.to_string().to_ascii_lowercase();
    if normalized[2..].bytes().all(|b| b == b'0') {
        return Err("stake owner cannot be the zero address".into());
    }
    Ok(normalized)
}

pub(super) fn original_signer<R: OpRunner>(
    op: &R,
    node: &PolygonNode,
    vault: &str,
    fresh: Option<&SecretString>,
) -> Result<crate::chains::polygon::custody::Original, String> {
    let authority = node
        .validator
        .as_ref()
        .ok_or("Polygon validator authority is absent")?;
    let binding = crate::chains::polygon::custody::Binding {
        vault,
        network: &node.network,
        owner: owner(node)?,
        creation: &authority.creation,
        address: &authority.signer,
    };
    let original = crate::chains::polygon::custody::original(op, &binding, fresh)?;
    if authority.original_ready && authority.original_ref != original.reference {
        return Err("the original Polygon signer item cannot be reassigned".into());
    }
    Ok(original)
}

pub(super) fn reserve_validator<R: OpRunner>(
    store: &Store<R>,
    op: &impl OpRunner,
    vault: &str,
    mut node: PolygonNode,
    fresh: Option<&SecretString>,
) -> Result<PolygonNode, String> {
    if node.role != "validator" || node.validator.is_none() {
        return Err("expected dedicated validator reservation".into());
    }
    if node.id.is_some() && fresh.is_some() {
        return Err("an existing validator can only recover its original key".into());
    }
    if node.id.is_none() {
        if fresh.is_none() {
            return Err("a new validator needs freshly generated original material".into());
        }
        node = store.add_polygon_node(&node).map_err(|e| e.to_string())?;
    }
    let original = original_signer(op, &node, vault, fresh)?;
    if !node
        .validator
        .as_ref()
        .ok_or("missing validator authority")?
        .original_ready
    {
        let authority = node
            .validator
            .as_mut()
            .ok_or("missing validator authority")?;
        authority.original_ref = original.reference;
        authority.original_ready = true;
        node = store
            .update_polygon_node(&node)
            .map_err(|e| e.to_string())?;
    }
    // contract() is also the host-transfer barrier: a public reservation alone
    // cannot authorize remote initialization or secret transfer.
    contract(&node)?;
    Ok(node)
}
