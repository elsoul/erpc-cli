// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, Args, CliError, Command, Confirmation, FirewallToken, Network, Outcome, RemoteCommand,
    Say, Session, Target, TronNode, Value, allow_lists, common, facts, import_identity,
    initialize_identity, json, metadata, network, observation, ownership, pin, play, preflight,
    public, target, variables,
};

pub(super) fn execute_tron_init(
    (store, vault): (
        &erpc_chain::inventory::Store<erpc_auth::store::one_password::OpCli>,
        &str,
    ),
    existing: Option<&TronNode>,
    net: Network,
    role: &str,
    intent: Confirmation,
    args: &Args,
    say: &Say,
) -> Result<Value, CliError> {
    let mut node = existing.cloned().unwrap_or_else(|| TronNode {
        name: args.name.clone(),
        address: args.host.clone().unwrap_or_default(),
        role: role.into(),
        ssh_user: args.user.clone(),
        ssh_port: args.port,
        ..TronNode::default()
    });
    if node.address.is_empty() {
        return Err("new TRON nodes require --host".into());
    }
    if existing.is_some()
        && args
            .host
            .as_ref()
            .is_some_and(|value| value != &node.address)
    {
        return Err("stored host is immutable".into());
    }
    if args.validator {
        initialize_identity(&mut node, existing.is_some(), args)?;
    }
    allow_lists(&mut node, args)?;
    node.host_key = common::host_key(
        &node.address,
        node.ssh_port,
        existing.map(|n| n.host_key.as_str()),
        args.fingerprint.as_deref(),
        say,
    )?
    .to_openssh();
    let target = target(&node, &args.login)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = facts(&session)?;
    preflight(&facts, existing.is_none(), args.validator)?;
    if existing.is_some() && node.architecture != facts.machine {
        return Err("host architecture changed".into());
    }
    node.architecture.clone_from(&facts.machine);
    if existing.is_none() {
        pin(&mut node, net)?;
    }
    net.validate(
        &node.architecture,
        &node.version,
        &node.commit,
        &node.archive_sha256,
    )?;
    say.line(
        "plan       prepare Ubuntu/JDK and immutable ownership; no disk formatting or node signing",
    );
    common::go_ahead(args.yes, "TRON init was not started")?;
    node = if existing.is_none() {
        store.add_tron_node(&node)
    } else {
        store.update_tron_node(&node)
    }
    .map_err(|e| e.to_string())?;
    let inventory = variables(&node, net, &facts, intent)?;
    common::save_vault(net.name, vault)?;
    node.last_run = play(&session, &target, &inventory, "init", say)?
        .0
        .as_str()
        .into();
    node.last_result = "init ok".into();
    Ok(public(
        &store.update_tron_node(&node).map_err(|e| e.to_string())?,
        net,
    ))
}

pub(super) fn execute_tron_shutdown_or_deploy(
    verb: &str,
    (session, target, store): (
        &Session,
        &Target,
        &erpc_chain::inventory::Store<erpc_auth::store::one_password::OpCli>,
    ),
    mut node: TronNode,
    net: Network,
    intent: Confirmation,
    args: &Args,
    say: &Say,
) -> Result<Value, CliError> {
    if ["stop", "destroy"].contains(&verb) {
        if verb == "stop"
            && let Ok(result) = observation(session, Action::Stop, &node, net)
        {
            return Ok(result);
        }
        let inventory = json!({"all":{"hosts":{node.name.clone():{
            "ansible_connection":"local","tron_shutdown":verb,"tron_network":net.name,
            "tron_role":node.role,"tron_genesis":net.genesis,"tron_architecture":node.architecture,
            "tron_owner":node.owner,"tron_signer":node.signer,"tron_inventory_owner":node.id
        }}}})
        .to_string();
        let (run, _) = play(session, target, &inventory, "destroy", say)?;
        node.last_run = run.as_str().into();
        node.last_result = format!("{verb} ok; data retained");
        store
            .update_tron_node(&node)
            .map_err(|_| "TRON stopped but inventory update failed")?;
        return Ok(json!({"operation":verb,"stopped":true,"data_retained":true}));
    }
    if ["start", "restart"].contains(&verb) {
        let action = match verb {
            "start" => Action::Start,
            _ => Action::Restart,
        };
        return observation(session, action, &node, net).map_err(Into::into);
    }
    if !["deploy", "update", "update-config"].contains(&verb) {
        return Err("unsupported TRON operation".into());
    }
    let facts = facts(session)?;
    preflight(&facts, false, args.validator)?;
    if facts.machine != node.architecture {
        return Err("stored host architecture changed; no cross-platform adoption".into());
    }
    if verb == "update" {
        pin(&mut node, net)?;
    }
    if verb == "update-config" {
        allow_lists(&mut node, args)?;
    }
    let inventory = variables(&node, net, &facts, intent)?;
    let run = {
        play(session, target, &inventory, "prepare", say)?;
        if args.validator {
            import_identity(session, &node, net, intent, args.restore_keys)?;
        }
        let (prepared, digest) = play(session, target, &inventory, "firewall", say)?;
        Session::open(target)
            .map_err(|e| e.to_string())?
            .run(
                &RemoteCommand::Tron(Command::Confirm {
                    contract: ownership(&node, net)?,
                    intent,
                    token: FirewallToken::new(prepared.clone(), &digest)?,
                }),
                None,
            )
            .map_err(
                |_| "fresh firewall confirmation failed; this deployment was rolled back or superseded",
            )?;
        let activated = erpc_ops::firewall_inventory(&inventory, &prepared, &digest)?;
        play(session, target, &activated, "activate", say)?.0
    };
    node.last_run = run.as_str().into();
    node.last_result = format!("{verb} ok");
    let saved = store.update_tron_node(&node).map_err(
        |_| "host operation finished but inventory update failed; inspect the run before retrying",
    )?;
    Ok(
        json!({"node":public(&saved,net),"readiness":"use status for sync/election; deployment success does not imply block production"}),
    )
}

pub(super) fn execute(verb: &str, args: &Args, say: &Say) -> Result<Value, CliError> {
    let net = network::get(&args.network)
        .ok_or("TRON supports Mainnet and Nile; Shasta is closed to independent nodes")?;
    let vault = common::vault_for(
        &args.network,
        args.vault.as_deref(),
        "erpc r/v --chain tron init --vault <vault ID>",
    )?;
    let store = common::store(&common::op_runner()?, &vault, "tron", net.name)?;
    let role = if args.validator {
        "validator"
    } else {
        "fullnode"
    };
    let nodes = store.tron_nodes(role).map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(json!({"nodes":nodes.iter().map(|n|public(n,net)).collect::<Vec<_>>()}));
    }
    erpc_chain::inventory::check_name(&args.name).map_err(|e| e.to_string())?;
    let existing = nodes.iter().find(|n| n.name == args.name);
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| "could not create a unique deployment intent")?;
    let intent = Confirmation::new(random);
    if verb == "init" {
        return execute_tron_init((&store, &vault), existing, net, role, intent, args, say);
    }
    let node = existing
        .cloned()
        .ok_or("no stored TRON node; run init first")?;
    if verb == "plan" {
        return Ok(
            json!({"node":public(&node,net),"phases":["fence and gracefully stop","authenticate exact client/config and native key binding","confirm short firewall preparation","activate only matching receipt"],"bootstrap":"genesis replay; no unauthenticated database snapshot is imported","acceptance":"real-host tests deferred"}),
        );
    }
    if verb == "registration" && args.registration.as_deref() == Some("prepare") {
        return Ok(metadata(&node)?.preparation(net.name));
    }
    let target = target(&node, &args.login)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "status" {
        return observation(&session, Action::Status, &node, net).map_err(Into::into);
    }
    if verb == "registration" {
        let action = if args.registration.as_deref() == Some("validate") {
            Action::ValidateRegistration
        } else {
            Action::Registration
        };
        return observation(&session, action, &node, net).map_err(Into::into);
    }
    if verb == "logs" {
        session
            .stream(
                &RemoteCommand::Tron(Command::Logs {
                    contract: ownership(&node, net)?,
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
        return Ok(json!({"journal":"complete"}));
    }
    if node.last_result.is_empty() {
        return Err("init has not completed; retry init first".into());
    }
    common::go_ahead(args.yes, "TRON operation was not started")?;
    execute_tron_shutdown_or_deploy(
        verb,
        (&session, &target, &store),
        node,
        net,
        intent,
        args,
        say,
    )
}

pub(super) fn report(verb: &str, result: &Value, json_out: bool) -> Outcome {
    let text = if json_out {
        crate::print_json(result);
        String::new()
    } else {
        serde_json::to_string_pretty(result).unwrap_or_default()
    };
    if verb == "status" && result["ready"] != true {
        Outcome::Problems(text)
    } else {
        Outcome::Done(text)
    }
}

pub(crate) fn run(verb: &str, args: &Args, json_out: bool) -> Outcome {
    match execute(verb, args, &Say { quiet: json_out }) {
        Ok(result) => report(verb, &result, json_out),
        Err(error) => Outcome::from(error),
    }
}
