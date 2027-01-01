// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, AvaxNode, CliError, Network, OpCli, PathBuf, Registration, Say, Session, Store,
    Value, allow_lists, common, facts, flag, identity, json, one, play, release, set_pin, status,
    target, verify_contract,
};

#[allow(clippy::too_many_arguments)]
pub(super) async fn init(
    store: &Store<OpCli>,
    nodes: &[AvaxNode],
    vault: &str,
    net: Network,
    name: &str,
    validator: bool,
    sub: &ArgMatches,
    say: &Say,
) -> Result<Value, CliError> {
    let existing = nodes.iter().find(|n| n.name == name);
    if flag(sub, "migrate-account") && existing.is_none() {
        return Err("account migration requires the existing pinned inventory record".into());
    }
    let mut node = existing.cloned().unwrap_or_else(|| AvaxNode {
        name: name.into(),
        network: net.name().into(),
        validator,
        rpc_type: one(sub, "type").unwrap_or_else(|| "full".into()),
        address: one(sub, "host").unwrap_or_default(),
        ssh_user: one(sub, "user").unwrap_or_else(|| "ubuntu".into()),
        ssh_port: sub.get_one::<u16>("port").copied().unwrap_or(22),
        ..AvaxNode::default()
    });
    if node.validator != validator
        || one(sub, "host").is_some_and(|h| h != node.address)
        || one(sub, "type").is_some_and(|t| t != node.rpc_type)
    {
        return Err("init cannot change existing role, host or history policy".into());
    }
    if node.address.is_empty()
        || nodes
            .iter()
            .any(|n| n.name != name && n.address == node.address)
    {
        return Err("pass an unused --host for the new node".into());
    }
    erpc_ssh::config::check_host(&node.address).map_err(|e| e.to_string())?;
    let seen = common::host_key(
        &node.address,
        node.ssh_port,
        existing.map(|n| n.host_key.as_str()),
        one(sub, "fingerprint").as_deref(),
        say,
    )?;
    node.host_key = seen.to_openssh();
    let target = target(&node, sub)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    verify_contract(&session, &node, true)?;
    common::check_ubuntu(&session)?;
    let f = facts(&session)?;
    let arch = match f.machine.as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err("unsupported Avalanche CPU architecture".into()),
    };
    if existing.is_none() {
        set_pin(
            &mut node,
            release::resolve(
                one(sub, "version")
                    .as_deref()
                    .unwrap_or(release::RECOMMENDED),
                arch,
            )
            .await?,
        );
    } else if one(sub, "version").is_some_and(|v| v != node.version) {
        return Err("use update to change a stored release".into());
    }
    allow_lists(&mut node, sub)?;
    if flag(sub, "migrate-account") {
        say.line("Verify and bind this existing account and pinned identity, stop the services, and require redeployment before restarting. Existing keys and data remain.");
    } else {
        say.line("Avalanche init reserves its original unprivileged account and persistent directories. Mount local NVMe at /var/lib/avalanchego; no disk will be formatted. Deploy generates the identity once and backs it up to 1Password.");
    }
    common::go_ahead(flag(sub, "yes"), "nothing changed")?;
    node = if existing.is_none() {
        store.add_avax_node(&node)
    } else {
        store.update_avax_node(&node)
    }
    .map_err(|e| e.to_string())?;
    common::save_vault(net.name(), vault)?;
    node.last_run = play(
        &session,
        &target,
        &node,
        &f,
        if flag(sub, "migrate-account") {
            "migrate-account"
        } else {
            "init"
        },
        false,
        say,
    )?;
    node.last_result = "initialized".into();
    store.update_avax_node(&node).map_err(|e| e.to_string())?;
    Ok(
        json!({"status":"initialized","name":node.name,"network":node.network,"version":node.version,"next":"deploy","validator_registration":"not submitted"}),
    )
}

pub(super) fn registration(
    session: &Session,
    node: &mut AvaxNode,
    net: Network,
    s: &Value,
    sub: &ArgMatches,
    verb: &str,
) -> Result<Value, CliError> {
    if node.node_id.is_empty() || !node.validator || !status::native_ready(s, net) {
        return Err("registration needs a fully bootstrapped healthy validator-intent node on the expected network".into());
    }
    identity(session, node, s)?;
    if status::validator_state(s, &node.node_id, None, 0) != "not active" {
        return Err(
            "node is active, or its current validator state is unknown; inspect externally submitted transactions separately".into(),
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is invalid")?
        .as_secs();
    let registration = if verb == "prepare-registration" {
        Registration {
            network: net,
            node_id: node.node_id.clone(),
            node_pop: node.node_pop.clone(),
            stake_navax: *sub.get_one::<u64>("stake-navax").ok_or("stake required")?,
            prepared_at: now,
            end: *sub.get_one::<u64>("end").ok_or("end required")?,
            rewards_address: one(sub, "rewards-address").ok_or("rewards address required")?,
            delegation_fee_bps: sub
                .get_one::<u16>("delegation-fee-bps")
                .copied()
                .unwrap_or(200),
        }
    } else {
        let path = sub.get_one::<PathBuf>("file").ok_or("file required")?;
        read_registration(path)?
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock is invalid")?
        .as_secs();
    registration.validate(net, &node.node_id, &node.node_pop, now)?;
    Ok(registration.review())
}

pub(super) fn read_registration(path: &std::path::Path) -> Result<Registration, CliError> {
    if std::fs::metadata(path).map_err(|e| e.to_string())?.len() > 16384 {
        return Err("registration file too large".into());
    }
    let value: Value = serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|_| "invalid registration JSON")?;
    serde_json::from_value(value.get("registration").unwrap_or(&value).clone())
        .map_err(|_| "invalid registration fields".into())
}
