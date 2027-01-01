// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Args, CliError, Done, Facts, Outcome, RpcNode, RunVars, Say, Session, allow_lists,
    check_ubuntu, facts, gb, go_ahead, host_key, json, key, open, pin, plays, run_play, save_vault,
    server, with_kind,
};

pub(super) fn connect_arc_init_host(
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
        "server     {address} as {user}: {os}, {} cpus{}, {} memory, systemd {}{}",
        facts.cpus,
        if facts.cpu_max_mhz > 0 {
            format!(" up to {} MHz", facts.cpu_max_mhz)
        } else {
            String::new()
        },
        gb(facts.mem_kb),
        facts.systemd,
        if facts.tpm { ", TPM" } else { "" }
    ));
    let refusals = facts.refusals();
    if !refusals.is_empty() {
        return Err(format!(
            "this server cannot run an Arc node: {}. Nothing was changed",
            refusals.join("; ")
        )
        .into());
    }
    if rpc_allow.iter().any(|r| r == "0.0.0.0/0") {
        say.line("rpc        open to everyone (0.0.0.0/0)");
    }
    say.line(
        "storage    using the original pre-mounted /var/lib/arc filesystem; no disk is formatted",
    );
    Ok((key_seen, target, session, facts))
}

pub(super) fn confirm_arc_init_plan(
    args: &Args,
    existing: bool,
    kind: &RpcNode,
    management: &[String],
    controller: &str,
    say: &Say,
) -> Result<(), CliError> {
    say.line(&format!(
        "plan       {} {} ({}) on {}: {}",
        if existing { "resume" } else { "new node" },
        args.name,
        kind.rpc_type,
        args.network,
        if existing {
            "the host setup"
        } else {
            "consensus key and node item into 1Password, then the host setup"
        }
    ));
    match kind.rpc_type.as_str() {
        "archive" => say.line(
            "type       archive keeps every block, so the data only grows (both layers were \
             about 250 GB when Arc last measured); watch the disk with `status`",
        ),
        "provider" => say.line(&format!(
            "type       provider: peers with {} execution and {} consensus peers from onboarding; \
             30303 opens to all, 27000 to the sentries",
            kind.trusted_peers.len(),
            kind.sentry_peers.len()
        )),
        _ => {}
    }
    if kind.debug_api {
        say.line("rpc        debug and trace too: keep --rpc-allow to your own proxies");
    }
    if let Some(warning) = crate::node::host::lockout_warning(management, controller) {
        say.line(&warning);
    }
    go_ahead(args.yes, "nothing was written")
}

pub(super) async fn init(args: &Args, say: &Say) -> Result<Done, CliError> {
    // Checked before anything is written, the consensus key above all.
    erpc_chain::inventory::check_name(&args.name).map_err(|e| e.to_string())?;
    let opened = open(&args.network, args.vault.as_deref(), say)?;
    let existing = opened.nodes.iter().find(|n| n.name == args.name).cloned();
    let others: Vec<RpcNode> = opened
        .nodes
        .iter()
        .filter(|n| n.name != args.name)
        .cloned()
        .collect();
    let (address, port, user, pinned) = server(existing.as_ref(), &others, args)?;
    let (rpc, management, monitoring) = allow_lists(existing.as_ref(), args)?;
    let kind = with_kind(
        existing.as_ref().unwrap_or(&RpcNode::default()),
        existing.is_some(),
        &args.kind,
    )?;
    let (key_seen, target, session, facts) =
        connect_arc_init_host((&address, port, &user, pinned.as_deref()), &rpc, args, say)?;
    let (version, commit, digest) = match &existing {
        Some(node) => (
            node.version.clone(),
            node.commit.clone(),
            node.archive_sha256.clone(),
        ),
        None => pin(args.version.as_deref(), &facts, say).await?,
    };
    confirm_arc_init_plan(
        args,
        existing.is_some(),
        &kind,
        &management,
        &facts.controller,
        say,
    )?;
    crate::chains::arc::authority::preflight(
        &session,
        &target,
        existing.as_ref(),
        &opened.network,
        say,
    )?;
    let wanted = RpcNode {
        name: args.name.clone(),
        address: address.clone(),
        ssh_user: user.clone(),
        ssh_port: port,
        host_key: key_seen.to_openssh(),
        version,
        commit,
        archive_sha256: digest,
        consensus_public_key: existing
            .as_ref()
            .map_or_else(String::new, |v| v.consensus_public_key.clone()),
        rpc_type: kind.rpc_type,
        debug_api: kind.debug_api,
        trusted_peers: kind.trusted_peers,
        sentry_peers: kind.sentry_peers,
        rpc_allow: rpc,
        management_allow: management,
        monitoring_allow: monitoring,
        ..RpcNode::default()
    };
    erpc_chain_arc::authority::qualify_source(
        &wanted.version,
        &wanted.commit,
        &wanted.archive_sha256,
        facts.platform()?,
    )?;
    let node = crate::chains::arc::custody::provision(
        &opened.store,
        &opened.runner,
        &opened.vault,
        &args.network,
        wanted,
        existing.as_ref(),
        key::ConsensusKey::generate,
    )?;
    say.line(&format!("inventory  {} stored", node.name));
    save_vault(&args.network, &opened.vault)?;
    run_arc_init_host_play(&opened, session, &target, node, &facts, &args.network, say)
}

fn run_arc_init_host_play(
    opened: &crate::chains::arc::rpc::Opened,
    session: Session,
    target: &erpc_ssh::Target,
    node: RpcNode,
    facts: &Facts,
    network: &str,
    say: &Say,
) -> Result<Done, CliError> {
    let extra = serde_json::Map::new();
    let vars = RunVars {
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
        .update_rpc_node(&RpcNode {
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

pub(super) fn migrate(args: &Args, json_out: bool, say: &Say) -> Outcome {
    let result = (|| -> Result<_, CliError> {
        if args.host.is_some()
            || args.version.is_some()
            || args.kind.rpc_type.is_some()
            || args.rpc_allow.is_some()
            || args.management_allow.is_some()
            || args.monitoring_allow.is_some()
            || args.kind.debug_api.is_some()
            || args.kind.trusted_peers.is_some()
            || args.kind.sentry_peers.is_some()
        {
            return Err("Arc authority migration retains the original inventory host, source, policy and history profile".into());
        }
        let proof = crate::chains::arc::migration::evidence(&args.migration)?;
        let opened = open(&args.network, args.vault.as_deref(), say)?;
        let node = crate::chains::arc::rpc::find(&opened.nodes, &args.name, &args.network)?.clone();
        let target = crate::chains::arc::rpc::target(&node, &args.login)?;
        let session = Session::open(&target).map_err(|e| e.to_string())?;
        check_ubuntu(&session)?;
        let facts = facts(&session)?;
        if !facts.refusals().is_empty() {
            return Err("original Arc host does not meet its supported operating baseline".into());
        }
        say.line("migration  qualify original account/source evidence, preserve keys and data, and leave supported legacy services retired");
        go_ahead(args.yes, "nothing was changed")?;
        let mut extra = serde_json::Map::new();
        extra.insert("arc_migration_request".into(), crate::chains::arc::authority::request(&node,&opened.network,"migration-check",json!({
            "target":crate::chains::arc::authority::source(&node,&facts)?,"policy":crate::chains::arc::authority::policy(&node,&facts)?,
            "evidence":proof,"helpers":erpc_chain_arc::authority::helper_hash()?
        }))?);
        let run = run_play(
            &session,
            &target,
            &RunVars {
                node: &node,
                network: &opened.network,
                facts: &facts,
                extra,
            },
            "ansible/arc-rpc/migrate.yml",
            "Repeat the same explicit migration with its original records",
            say,
        )?;
        Ok((node, run))
    })();
    match result {
        Err(error) => Outcome::from(error),
        Ok((node, run)) => {
            if json_out {
                crate::print_json(
                    &json!({"migration":"recorded","name":node.name,"run":run,"runtime_started":false}),
                );
                Outcome::Done(String::new())
            } else {
                Outcome::Done("Original Arc authority is recorded. First migration leaves services retired; repeating a completed migration leaves runtime unchanged.".into())
            }
        }
    }
}
