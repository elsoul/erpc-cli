// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Args, CliError, Client, Done, EthRpc, Facts, FreeDisk, RpcType, RunVars, Say, Session,
    allow_lists, check_ubuntu, disk, facts, free_disks, gb, go_ahead, host_key, json, open, pin,
    plays, refusals, rpc_type, run_play, save_vault, server,
};

pub(super) fn connect_eth_init_host(
    (address, port, user, pinned): (&str, u16, &str, Option<&str>),
    rpc_allow: &[String],
    args: &Args,
    say: &Say,
) -> Result<(erpc_ssh::HostKey, erpc_ssh::Target, Session, Facts), CliError> {
    erpc_ssh::config::check_host(address).map_err(|e| e.to_string())?;
    let key_seen = host_key(address, port, pinned, args.fingerprint.as_deref(), say)?;
    let target =
        crate::node::host::checked_target(address, port, user, key_seen.clone(), &args.login)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let os = check_ubuntu(&session)?;
    let facts = facts(&session)?;
    say.line(&format!(
        "server     {address} as {user}: {os}, {} cpus, {} memory",
        facts.cpus,
        gb(facts.mem_kb)
    ));
    let refusals = refusals(&facts);
    if !refusals.is_empty() {
        return Err(format!(
            "this server cannot run an Ethereum node: {}. Nothing was changed",
            refusals.join("; ")
        )
        .into());
    }
    if rpc_allow.iter().any(|r| r == "0.0.0.0/0") {
        say.line("rpc        open to everyone (0.0.0.0/0)");
    }
    Ok((key_seen, target, session, facts))
}

pub(super) fn store_eth_rpc_item(
    opened: &crate::chains::eth::rpc::Opened,
    existing: Option<&EthRpc>,
    wanted: EthRpc,
    network: &str,
    say: &Say,
) -> Result<EthRpc, CliError> {
    let node = match existing {
        None => opened
            .store
            .add_eth_rpc(&wanted)
            .map_err(|e| e.to_string())?,
        Some(stored) => {
            let merged = EthRpc {
                id: stored.id.clone(),
                item_version: stored.item_version,
                last_run: stored.last_run.clone(),
                last_result: stored.last_result.clone(),
                ..wanted
            };
            if &merged == stored {
                merged
            } else {
                opened
                    .store
                    .update_eth_rpc(&merged)
                    .map_err(|e| e.to_string())?
            }
        }
    };
    say.line(&format!("inventory  {} stored", node.name));
    save_vault(network, &opened.vault)?;
    Ok(node)
}

pub(super) async fn init(args: &Args, say: &Say) -> Result<Done, CliError> {
    erpc_chain::inventory::check_name(&args.name).map_err(|e| e.to_string())?;
    let opened = open(&args.network, args.vault.as_deref(), say)?;
    let existing = opened.nodes.iter().find(|n| n.name == args.name).cloned();
    let others: Vec<EthRpc> = opened
        .nodes
        .iter()
        .filter(|n| n.name != args.name)
        .cloned()
        .collect();
    let (address, port, user, pinned) = server(existing.as_ref(), &others, args)?;
    let (rpc, management, monitoring) = allow_lists(existing.as_ref(), args)?;
    let kind = rpc_type(
        existing.as_ref().unwrap_or(&EthRpc::default()),
        existing.is_some(),
        args.rpc_type.as_deref(),
    )?;
    let (key_seen, target, session, facts) =
        connect_eth_init_host((&address, port, &user, pinned.as_deref()), &rpc, args, say)?;
    let data_disk = disk(&free_disks(&session)?, &facts, kind, say);
    let ((reth_version, reth_commit, reth_sha256), (lh_version, lh_commit, lh_sha256)) =
        match &existing {
            Some(node) => (
                (
                    node.reth_version.clone(),
                    node.reth_commit.clone(),
                    node.reth_sha256.clone(),
                ),
                (
                    node.lighthouse_version.clone(),
                    node.lighthouse_commit.clone(),
                    node.lighthouse_sha256.clone(),
                ),
            ),
            None => (
                pin(Client::Reth, args.reth_version.as_deref(), &facts, say).await?,
                pin(
                    Client::Lighthouse,
                    args.lighthouse_version.as_deref(),
                    &facts,
                    say,
                )
                .await?,
            ),
        };
    say.line(&format!(
        "plan       {} {} ({}) on {}: the node item into 1Password, then the host setup",
        if existing.is_some() {
            "resume"
        } else {
            "new node"
        },
        args.name,
        kind.as_str(),
        args.network,
    ));
    if kind == RpcType::Archive {
        say.line(
            "type       archive keeps every block and serves debug and trace: about 3 TB on disk \
             today, growing; keep --rpc-allow to your own proxies",
        );
    }
    if let Some(warning) = crate::node::host::lockout_warning(&management, &facts.controller) {
        say.line(&warning);
    }
    go_ahead(args.yes, "nothing was written")?;

    let wanted = EthRpc {
        name: args.name.clone(),
        address: address.clone(),
        ssh_user: user.clone(),
        ssh_port: port,
        host_key: key_seen.to_openssh(),
        rpc_type: kind.as_str().to_owned(),
        reth_version,
        reth_commit,
        reth_sha256,
        lighthouse_version: lh_version,
        lighthouse_commit: lh_commit,
        lighthouse_sha256: lh_sha256,
        rpc_allow: rpc,
        management_allow: management,
        monitoring_allow: monitoring,
        ..EthRpc::default()
    };
    let node = store_eth_rpc_item(&opened, existing.as_ref(), wanted, &args.network, say)?;
    run_eth_init_host_play(
        &opened,
        (session, &target),
        node,
        data_disk,
        &facts,
        &args.network,
        say,
    )
}

fn run_eth_init_host_play(
    opened: &crate::chains::eth::rpc::Opened,
    (session, target): (Session, &erpc_ssh::Target),
    node: EthRpc,
    data_disk: Option<FreeDisk>,
    facts: &Facts,
    network: &str,
    say: &Say,
) -> Result<Done, CliError> {
    let mut extra = serde_json::Map::new();
    extra.insert(
        "eth_disk".to_owned(),
        data_disk.map_or(
            serde_json::Value::Null,
            |d| json!({ "name": d.name, "wipe": d.wipe }),
        ),
    );
    let vars = RunVars {
        role: erpc_core::chain::Role::Rpc,
        node: &node,
        network: &opened.network,
        facts,
        extra,
    };
    say.line("host       preparing the server…");
    let run = run_play(
        &session,
        target,
        &vars,
        plays::INIT,
        "Run the same init again to see how it ended",
        say,
    )?;
    drop(session);
    let node = opened
        .store
        .update_eth_rpc(&EthRpc {
            last_run: run.clone(),
            last_result: "init ok".to_owned(),
            ..node
        })
        .map_err(|e| e.to_string())?;
    Ok(Done {
        network: network.to_owned(),
        node,
        run,
    })
}
