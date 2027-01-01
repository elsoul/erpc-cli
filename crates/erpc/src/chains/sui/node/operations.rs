// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Args, CliError, Command, Facts, Network, Outcome, RemoteCommand, RunPhase, Say, Session,
    Status, SuiNode, Target, Value, allow_lists, common, contract, deployment_phase, facts,
    import_validator, initialize_validator, json, metadata, network, pin, preflight, public,
    registration, run_play, target, vars,
};

pub(super) fn execute_sui_init(
    (store, vault): (
        &erpc_chain::inventory::Store<erpc_auth::store::one_password::OpCli>,
        &str,
    ),
    existing: Option<&SuiNode>,
    net: Network,
    role: &str,
    args: &Args,
    say: &Say,
) -> Result<Value, CliError> {
    if args.migrate_account && existing.is_none() {
        return Err("account migration requires an existing Sui inventory record".into());
    }
    let mut node = if let Some(n) = existing {
        if args.host.as_ref().is_some_and(|h| h != &n.address) {
            return Err("stored Sui host is immutable".into());
        }
        n.clone()
    } else {
        SuiNode {
            name: args.name.clone(),
            address: args.host.clone().ok_or("new Sui nodes need --host")?,
            ssh_user: args.user.clone(),
            ssh_port: args.port,
            role: role.to_owned(),
            ..SuiNode::default()
        }
    };
    if args.validator {
        initialize_validator(&mut node, existing.is_some(), args)?;
    }
    allow_lists(&mut node, args)?;
    let key = common::host_key(
        &node.address,
        node.ssh_port,
        existing.map(|n| n.host_key.as_str()),
        args.fingerprint.as_deref(),
        say,
    )?;
    node.host_key = key.to_openssh();
    let target = target(&node, &args.login)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = facts(&session)?;
    preflight(&facts, existing.is_none(), args.validator)?;
    if existing.is_some() && node.architecture != facts.machine {
        return Err("Sui host architecture changed".into());
    }
    node.architecture.clone_from(&facts.machine);
    if existing.is_none() {
        pin(&mut node, net)?;
    }
    say.line("plan       reserve the host and prepare Sui directories; preserve disks and existing identities");
    common::go_ahead(args.yes, "Sui init was not started")?;
    node = if existing.is_none() {
        store.add_sui_node(&node)
    } else {
        store.update_sui_node(&node)
    }
    .map_err(|e| e.to_string())?;
    common::save_vault(&args.network, vault)?;
    node.last_run = run_play(
        &session,
        &target,
        &node,
        net,
        &facts,
        if args.migrate_account {
            "migrate-account"
        } else {
            "init"
        },
        say,
    )?;
    "init ok".clone_into(&mut node.last_result);
    let stored = store.update_sui_node(&node).map_err(|e| e.to_string())?;
    Ok(public(&stored, net))
}

pub(super) fn execute_sui_query_or_service(
    (verb, args, say): (&str, &Args, &Say),
    (session, target, store): (
        &Session,
        &Target,
        &erpc_chain::inventory::Store<erpc_auth::store::one_password::OpCli>,
    ),
    node: &mut SuiNode,
    net: Network,
) -> Result<Option<Value>, CliError> {
    if args.validator && verb == "registration" {
        return registration(
            session,
            node,
            net,
            args.registration_action.as_deref().unwrap_or("status"),
        )
        .map(Some)
        .map_err(Into::into);
    }
    if verb == "status" {
        let out = session
            .run(&RemoteCommand::Sui(Command::Status), None)
            .map_err(|e| e.to_string())?;
        let s = Status::parse(&String::from_utf8_lossy(&out.stdout));
        if args.validator {
            return Ok(Some(
                json!({"node":public(node,net),"local":s,"registration":registration(session,node,net,"status")?,"consensus_duties":"not inferred from service liveness"}),
            ));
        }
        return Ok(Some(
            json!({"node":public(node,net),"ready":s.ready(net.chain_id),"observation":s}),
        ));
    }
    if verb == "logs" {
        session
            .stream(
                &RemoteCommand::Sui(Command::Logs {
                    lines: args.lines,
                    follow: args.follow,
                }),
                &mut |_, line| {
                    if say.quiet {
                        crate::print_json(&json!({"journal":line}));
                    } else {
                        say.line(line);
                    }
                },
            )
            .map_err(|e| e.to_string())?;
        return Ok(Some(json!({"status":"journal complete"})));
    }
    if ["stop", "destroy"].contains(&verb) {
        common::go_ahead(args.yes, "Sui operation was not started")?;
        node.last_run = run_play(session, target, node, net, &Facts::default(), verb, say)?;
        node.last_result = format!("{verb} ok");
        let stored = store.update_sui_node(node).map_err(|e| e.to_string())?;
        return Ok(Some(public(&stored, net)));
    }
    if node.last_result.is_empty() {
        return Err("init has not completed; retry init first".into());
    }
    if args.recover_bootstrap {
        say.line("recovery   stop incomplete bootstrap, retain its database in quarantine, then restore a fresh verified snapshot (3.5 TB additional free space required)");
    }
    common::go_ahead(args.yes, "Sui operation was not started")?;
    if ["start", "stop", "restart"].contains(&verb) {
        let action = match verb {
            "start" => erpc_ssh::arc::Action::Start,
            "stop" => erpc_ssh::arc::Action::Stop,
            _ => erpc_ssh::arc::Action::Restart,
        };
        session
            .run(
                &RemoteCommand::Sui(Command::Service(action, contract(node, net)?)),
                None,
            )
            .map_err(|e| e.to_string())?;
        return Ok(Some(
            json!({"operation":verb,"name":node.name,"activation":"not inferred from process state"}),
        ));
    }
    Ok(None)
}

pub(super) fn execute(verb: &str, args: &Args, say: &Say) -> Result<Value, CliError> {
    let net = network::get(&args.network).ok_or("Sui supports mainnet and testnet")?;
    let phase = deployment_phase(verb, args.recover_bootstrap)?;
    if args.recover_bootstrap && (args.source_history.is_some() || args.restore_keys) {
        return Err(
            "bootstrap recovery must be separate from history migration or key restoration".into(),
        );
    }
    let source_history = args
        .source_history
        .as_deref()
        .map(crate::chains::sui::source::read)
        .transpose()?;
    if source_history.is_some() && verb != "update" {
        return Err("source history migration is an explicit update-only preparation".into());
    }
    let vault = common::vault_for(
        &args.network,
        args.vault.as_deref(),
        if args.validator {
            "erpc v --chain sui init --vault <vault ID>"
        } else {
            "erpc r --chain sui init --vault <vault ID>"
        },
    )?;
    let store = common::store(&common::op_runner()?, &vault, "sui", &args.network)?;
    let role = if args.validator {
        "validator"
    } else {
        "fullnode"
    };
    let nodes = store.sui_nodes(role).map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(json!({"nodes":nodes.iter().map(|n|public(n,net)).collect::<Vec<_>>()}));
    }
    erpc_chain::inventory::check_name(&args.name).map_err(|e| e.to_string())?;
    let existing = nodes.iter().find(|n| n.name == args.name);
    if verb == "init" {
        return execute_sui_init((&store, &vault), existing, net, role, args, say);
    }
    let mut node = existing
        .ok_or("no stored Sui node; run init first")?
        .clone();
    if verb == "plan" {
        return Ok(
            json!({"node":public(&node,net),"changes":["verify release archive and network genesis","preserve host-bound P2P identity","restore verified formal snapshot once",if args.validator { "retain original validator identities and private unindexed gRPC" } else { "enable indexed gRPC with 14 epoch retention" },"restrict access and confirm firewall through fresh SSH"],"live_acceptance":"deferred; no host contacted"}),
        );
    }
    if args.validator
        && verb == "registration"
        && args.registration_action.as_deref() == Some("prepare")
    {
        return Ok(metadata(&node)?.preparation(net.name));
    }
    let target = target(&node, &args.login)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if let Some(done) = execute_sui_query_or_service(
        (verb, args, say),
        (&session, &target, &store),
        &mut node,
        net,
    )? {
        return Ok(done);
    }
    if node.last_result.is_empty() {
        return Err("init has not completed; retry init first".into());
    }
    finish_sui_deploy_play(
        (verb, phase),
        (&session, &target, &store),
        node,
        net,
        source_history.as_ref(),
        args,
        say,
    )
}

fn finish_sui_deploy_play(
    (verb, phase): (&str, &str),
    (session, target, store): (
        &Session,
        &Target,
        &erpc_chain::inventory::Store<erpc_auth::store::one_password::OpCli>,
    ),
    mut node: SuiNode,
    net: Network,
    source_history: Option<&Value>,
    args: &Args,
    say: &Say,
) -> Result<Value, CliError> {
    let f = facts(session)?;
    preflight(&f, false, args.validator)?;
    if let Some(history) = source_history {
        let mut selected = node.clone();
        pin(&mut selected, net)?;
        let run = run_play(
            session,
            target,
            &selected,
            net,
            &f,
            RunPhase {
                name: "migrate-source-history",
                source_history: Some(history),
            },
            say,
        )?;
        return Ok(
            json!({"operation":"source-history-migration","run":run,"service":"stopped",
            "data_and_keys_retained":true,"next":"explicit update or deployment; inspect status first"}),
        );
    }
    if verb == "update" {
        pin(&mut node, net)?;
    }
    if verb == "update-config" {
        allow_lists(&mut node, args)?;
    }
    if !["deploy", "update", "update-config", "destroy"].contains(&verb) {
        return Err("unsupported Sui operation".into());
    }
    vars(&node, net, &f, phase)?;
    if args.validator && verb == "deploy" && !args.recover_bootstrap {
        run_play(session, target, &node, net, &f, "prepare-validator", say)?;
        import_validator(session, &node, net, args.restore_keys)?;
    }
    node.last_run = run_play(session, target, &node, net, &f, phase, say)?;
    node.last_result = format!("{verb} ok");
    let node = store.update_sui_node(&node).map_err(|e| {
        format!(
            "host operation finished, but inventory update failed: {e}; inspect run before retrying"
        )
    })?;
    Ok(
        json!({"node":public(&node,net),"readiness":"check status; bootstrap completion and activation are not implied by deploy success"}),
    )
}

pub(crate) fn run(verb: &str, args: &Args, json_out: bool) -> Outcome {
    match execute(verb, args, &Say { quiet: json_out }) {
        Ok(result) => {
            if json_out {
                crate::print_json(&result);
                Outcome::Done(String::new())
            } else {
                Outcome::Done(serde_json::to_string_pretty(&result).unwrap_or_default())
            }
        }
        Err(error) => Outcome::from(error),
    }
}
