// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, HostCommand, Mode, Network, Outcome, Owner, RemoteCommand, Say, Session,
    ValidatorNode, Value, common, filesystem_recovery_inventory, import_key, init, inventory, json,
    material, request, required, rpc, settings, unsigned_plan, validate_plan, validator_facts,
};

pub(super) fn operation(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    json_out: bool,
) -> Result<Value, String> {
    let say = Say { quiet: json_out };
    if verb == "init" {
        return init(network, args, &say);
    }
    if verb == "plan" && rpc::one(args, "name").is_none() {
        if rpc::one(args, "step").is_some() {
            return Err(
                "an external action plan requires --name and its original public contract".into(),
            );
        }
        return Ok(
            json!({"network":network.name(),"role":"validator","qualified_profile":network.profile()?,
            "initial_mode":"follower","cpu_cores":32,"memory_gb":128,"storage_gb":1000,
            "hot_custody":"original dedicated key from a concealed 1Password field; encrypted host credential",
            "cold_authority":"external","financial_signing_by_erpc":false,"submission_by_erpc":false,"changed":false}),
        );
    }
    let (store, _) = rpc::open(network, args)?;
    let nodes = store.hyperliquid_validators().map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(
            json!({"nodes":nodes.iter().map(|node|json!({"name":node.host.name,"network":network.name(),
        "mode":node.mode,"identity":node.host.contract.validator,"last_result":node.host.last_result})).collect::<Vec<_>>()}),
        );
    }
    let name = required(args, "name")?;
    let mut node = nodes
        .into_iter()
        .find(|node| node.host.name == name)
        .ok_or("validator host is not initialized in this network")?;
    node.host.contract.validate()?;
    settings(&mut node, args)?;
    if verb == "plan" {
        return if rpc::one(args, "step").is_some() {
            unsigned_plan(&node, args)
        } else {
            Ok(
                json!({"contract":node.host.contract,"mode":node.mode,"qualified_profile":network.profile()?,
                "changed":false,"financial_signing_by_erpc":false,"submission_by_erpc":false}),
            )
        };
    }
    let target = rpc::target(&node.host, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "logs" {
        session.stream(&RemoteCommand::Hyperliquid(HostCommand::Logs{owner:Owner::new(&node.host.contract.owner)?,
            lines:args.get_one::<u32>("lines").copied().unwrap_or(100),follow:rpc::flag(args,"follow")}),&mut|stream,line|{
            if json_out{crate::print_line(&json!({"journal":line,"stream":match stream{erpc_ssh::Stream::Stdout=>"stdout",erpc_ssh::Stream::Stderr=>"stderr"}}).to_string())}
            else{say.line(line)}
        }).map_err(|_|"owned validator journal failed")?;
        return Ok(json!({"journal":"ended"}));
    }
    if verb == "status" {
        return rpc::control(
            &session,
            &json!({"action":"status","contract":node.host.contract}),
        );
    }
    common::go_ahead(
        rpc::flag(args, "yes"),
        "Hyperliquid validator host unchanged",
    )
    .map_err(|e| e.to_string())?;
    if let Some(original_uuid) = rpc::one(args, "recover-private-filesystem") {
        if verb != "update-config" {
            return Err("private filesystem recovery requires update-config".into());
        }
        let inventory =
            filesystem_recovery_inventory(&node.host.name, &node.host.contract, original_uuid)?;
        let (run, _) = rpc::play(
            &session,
            &target,
            &inventory,
            "recover-private-filesystem",
            &say,
        )?;
        return Ok(
            json!({"private_filesystem_upgraded":true,"stopped":true,"history_preserved":true,
            "next_action":"deploy the qualified current controller before starting","run":run.as_str()}),
        );
    }
    if rpc::flag(args, "restore-key") {
        if verb != "update-config" {
            return Err("restoration requires explicit update-config --restore-key".into());
        }
        return import_key(&session, &node, &material(&node.hot_key_ref)?, true, false);
    }
    if ["start", "stop", "restart", "destroy"].contains(&verb) {
        return rpc::control(
            &session,
            &json!({"action":if verb=="destroy"{"retire"}else{verb},"contract":node.host.contract}),
        );
    }
    if !["deploy", "update", "update-config"].contains(&verb) {
        return Err("unsupported validator operation".into());
    }
    deploy(verb, network, args, &say, &store, node, (&target, &session))
}

pub(super) fn deploy(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    say: &Say,
    store: &erpc_chain::inventory::Store<erpc_auth::store::one_password::OpCli>,
    mut node: ValidatorNode,
    connection: (&erpc_ssh::Target, &Session),
) -> Result<Value, String> {
    let (target, session) = connection;
    if rpc::flag(args, "activate-validator") {
        if verb != "deploy" {
            return Err(
                "validator activation requires explicit deploy --activate-validator".into(),
            );
        }
        node.mode = Mode::Validator;
    }
    let profile = network.profile()?;
    let sha = profile["supervisor"]["sha256"]
        .as_str()
        .ok_or("invalid qualified supervisor")?;
    let signed_at = profile["supervisor"]["signed_at"]
        .as_u64()
        .ok_or("invalid qualified signature time")?;
    if signed_at < node.host.signed_at {
        return Err("supervisor signature-time downgrade is refused".into());
    }
    if node.host.supervisor_sha256 != sha && verb != "update" {
        return Err("qualified supervisor changed; inspect plan then select update".into());
    }
    let facts = validator_facts(session)?;
    let intent = rpc::nonce()?;
    if rpc::flag(args, "recover-preparation") {
        rpc::control(
            session,
            &json!({"action":"recover-preparation","contract":node.host.contract}),
        )?;
    }
    rpc::control(session, &request(&node, "authorize", &intent)?)?;
    let vars = inventory(&node, &facts, &intent)?;
    rpc::play(session, target, &vars, "prepare", say)?;
    let (firewall_run, firewall_sha) = rpc::play(session, target, &vars, "firewall", say)?;
    let mut confirm = request(&node, "firewall-confirm", &intent)?;
    confirm["firewall"] = json!({"run":firewall_run.as_str(),"bundle":firewall_sha});
    let fresh = Session::open(target)
        .map_err(|_| "fresh SSH confirmation failed; firewall rollback remains armed")?;
    rpc::control(&fresh, &confirm)?;
    let activated = erpc_ops::firewall_inventory(&vars, &firewall_run, &firewall_sha)?;
    let (run, _) = rpc::play(&fresh, target, &activated, "activate", say)?;
    node.host.supervisor_sha256 = sha.into();
    node.host.signed_at = signed_at;
    node.host.last_run = run.as_str().into();
    node.host.last_result =
        "started; native health and public registration observation pending".into();
    store
        .update_hyperliquid_validator(&node)
        .map_err(|e| e.to_string())?;
    Ok(
        json!({"name":node.host.name,"network":network.name(),"mode":node.mode,"started":true,
        "ready":"inspect native status and external registration separately","financial_signing_by_erpc":false,"submitted_by_erpc":false}),
    )
}

/// CLI routing is behind the common explicit network/production mutation guards.
pub(crate) fn run(verb: &str, args: &ArgMatches, network: Option<&str>, json_out: bool) -> Outcome {
    let Some(network) = network.and_then(Network::parse) else {
        return Outcome::Usage(
            "Hyperliquid validator requires --network mainnet or testnet".into(),
        );
    };
    if !["plan", "list"].contains(&verb) && rpc::one(args, "name").is_none() {
        return Outcome::Usage("pass --name <validator inventory host>".into());
    }
    if verb == "plan"
        && let Err(error) = validate_plan(args)
    {
        return Outcome::Usage(error);
    }
    match operation(verb, network, args, json_out) {
        Ok(value) => {
            let not_ready = verb == "status" && value["ready"] != true;
            let text = if json_out {
                crate::print_line(&value.to_string());
                String::new()
            } else {
                serde_json::to_string_pretty(&value).unwrap_or_default()
            };
            if not_ready {
                Outcome::Problems(text)
            } else {
                Outcome::Done(text)
            }
        }
        Err(error) => Outcome::Failed(error),
    }
}
