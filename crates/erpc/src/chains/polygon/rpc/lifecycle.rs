// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Command, Contract, Network, OpRef, Outcome, PolygonNode, RemoteCommand, Say,
    Session, Value, access, advertise, bundle, common, control, deploy, emit_json, find, flag,
    init, intent, inventory, json, one, open, operation_profile, owner, play, request, reviewed,
    target, validator_sentries, variables,
};

pub(super) fn emit_log(
    stream: erpc_ssh::Stream,
    line: &str,
    json_out: bool,
    stdout: &mut impl FnMut(&str),
    stderr: &mut impl FnMut(&str),
) {
    if json_out {
        emit_json(
            &json!({"journal":line,"stream":match stream {
            erpc_ssh::Stream::Stdout=>"stdout",erpc_ssh::Stream::Stderr=>"stderr"}}),
            stdout,
        );
    } else {
        stderr(line);
    }
}

pub(super) fn logs(
    session: &Session,
    node: &PolygonNode,
    network: &str,
    args: &ArgMatches,
    json_out: bool,
) -> Result<Value, String> {
    let profile = Network::get(network)?;
    let contract = Contract::new(
        network,
        owner(node)?,
        &node.architecture,
        &profile.bor_genesis_hash,
        &profile.heimdall_genesis.sha256,
    )?;
    let contract = if node.role == "validator" {
        let validator = node
            .validator
            .as_ref()
            .ok_or("Polygon validator authority is missing")?;
        contract.validator(&validator.signer, &validator.stake_owner)?
    } else {
        contract
    };
    let command = Command::logs(
        &contract,
        one(args, "component").unwrap_or("all"),
        args.get_one::<u32>("lines").copied().unwrap_or(100),
        flag(args, "follow"),
    )?;
    let output = Say { quiet: false };
    session
        .stream(&RemoteCommand::Polygon(command), &mut |stream, line| {
            emit_log(
                stream,
                line,
                json_out,
                &mut crate::print_line,
                &mut |text| output.line(text),
            );
        })
        .map_err(|e| e.to_string())?;
    Ok(json!({"logs":"complete"}))
}

pub(super) fn runtime_action(node: &PolygonNode, verb: &str) -> Result<&'static str, String> {
    if verb == "stop" {
        return Ok("stop-v2");
    }
    reviewed(node)?;
    match verb {
        "start" => Ok("start-v3"),
        "restart" => Ok("restart-v3"),
        _ => Err("unsupported Polygon runtime action".into()),
    }
}

pub(super) fn change_target(
    node: &mut PolygonNode,
    verb: &str,
    network: &str,
    args: &ArgMatches,
) -> Result<(), String> {
    if verb == "update" {
        node.profile = serde_json::to_value(Network::get(network)?)
            .map_err(|_| "cannot encode reviewed target")?;
    }
    reviewed(node)?;
    if let Some(reference) = one(args, "l1-execution") {
        OpRef::parse(reference).map_err(|_| "invalid parent op reference")?;
        node.upstream_ref = reference.into();
    }
    if let Some(ip) = one(args, "advertise-ip") {
        node.advertise_ip = advertise(ip)?;
    }
    node.rpc_allow = access(args, "rpc-allow", &node.rpc_allow)?;
    node.management_allow = access(args, "management-allow", &node.management_allow)?;
    node.monitoring_allow = access(args, "monitoring-allow", &node.monitoring_allow)?;
    if let Some(authority) = node.validator.as_mut() {
        authority.sentries = validator_sentries(args, &authority.sentries)?;
        if flag(args, "activate-validator") {
            authority.phase = "active".into();
        }
    }
    Ok(())
}

pub(super) fn plan(
    mut node: PolygonNode,
    network: &str,
    args: &ArgMatches,
) -> Result<Value, String> {
    if one(args, "change") == Some("update") {
        node.profile = serde_json::to_value(Network::get(network)?)
            .map_err(|_| "cannot encode reviewed Polygon update")?;
    }
    if let Some(authority) = node.validator.as_mut()
        && flag(args, "activate-validator")
    {
        authority.phase = "active".into();
    }
    let mut value = json!({"name":node.name,"network":network,"change":one(args,"change").unwrap_or("deploy"),
        "desired_profile":operation_profile(&node),"reviewed_profile":Network::get(network)?,
        "sync_order":["heimdall","bor"],"bootstrap":"authenticated migrated genesis; no community snapshot",
        "destroy_preserves_data":true,"live_acceptance":"deferred"});
    if let Some(authority) = node.validator {
        value["validator_authority"] = json!({"phase":authority.phase,"stake_owner":authority.stake_owner,
            "signer":authority.signer,"original_custody_ready":authority.original_ready,"sentries":authority.sentries});
        value["active_precondition"] = json!(
            "healthy original observer and current admission/owner; fresh authorization before stop"
        );
        value["external_only"] = json!(["owner registration", "staking", "approval", "funding"]);
    }
    Ok(value)
}

pub(super) fn operation(
    role: &str,
    verb: &str,
    network: &str,
    args: &ArgMatches,
    say: &Say,
) -> Result<Value, String> {
    if verb == "init" {
        return init(role, network, args, say);
    }
    let (store, vault) = open(network, args)?;
    if verb == "list" {
        return Ok(json!({"nodes":store.polygon_nodes(role).map_err(|e|e.to_string())?}));
    }
    let mut node = find(&store, args, role)?;
    if verb == "plan" {
        return plan(node, network, args);
    }
    if flag(args, "restore-keys")
        && flag(args, "activate-validator")
        && node
            .validator
            .as_ref()
            .is_some_and(|value| value.phase == "observing")
    {
        return Err("restore and restart the original observer first, then request --activate-validator after it is healthy".into());
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "status" {
        return control(&session, &request(&node, "status")?);
    }
    if verb == "logs" {
        return logs(&session, &node, network, args, say.quiet);
    }
    if verb == "registration" {
        if role != "validator" {
            return Err("registration requires the validator role".into());
        }
        let mut body = request(&node, "registration")?;
        body["registration_action"] =
            json!(one(args, "action").ok_or("registration requires --action")?);
        return control(&session, &body);
    }
    common::go_ahead(flag(args, "yes"), "no Polygon host changed").map_err(|e| e.to_string())?;
    match verb {
        "deploy" | "update" | "update-config" => {
            change_target(&mut node, verb, network, args)?;
            // Active phase is committed only after host admission succeeds,
            // and always before any new native preparation or credential grant.
            node.last_run = deploy(&session, &target, &mut node, &store, &vault, args, say)?;
            node.last_result = format!("{verb} complete; Heimdall synchronization precedes Bor");
            store
                .update_polygon_node(&node)
                .map_err(|e| e.to_string())?;
            Ok(
                json!({"name":node.name,"accepted":true,"synchronization":"inspect status; clients start asynchronously","run":node.last_run}),
            )
        }
        "start" | "stop" | "restart" => {
            // An old installed helper cannot acknowledge the new startup
            // protocol and silently start its pre-Karwar release pair.
            let action = runtime_action(&node, verb)?;
            let result = match control(&session, &request(&node, action)?) {
                Ok(value) => value,
                Err(_) if verb == "stop" => {
                    // An old or incomplete installed helper cannot enforce the
                    // current account protocol. A sealed carried stop never
                    // adopts accounts or publishes a replacement helper.
                    let vars = variables(&node, None, &intent()?, false)?;
                    node.last_run = play(
                        &session,
                        &target,
                        &bundle(&inventory(&node, &vars))?,
                        "ansible/polygon/stop.yml",
                        say,
                    )?
                    .as_str()
                    .into();
                    json!({"stopped":true,"data_retained":true})
                }
                Err(error) => return Err(error),
            };
            node.last_result = format!("{verb} complete");
            store
                .update_polygon_node(&node)
                .map_err(|e| e.to_string())?;
            Ok(result)
        }
        "destroy" => {
            // A carried guarded controller also retires an interrupted first preparation.
            let vars = variables(&node, None, &intent()?, false)?;
            node.last_run = play(
                &session,
                &target,
                &bundle(&inventory(&node, &vars))?,
                "ansible/polygon/destroy.yml",
                say,
            )?
            .as_str()
            .into();
            node.last_result =
                "retired; original encrypted identities and all history retained".into();
            store
                .update_polygon_node(&node)
                .map_err(|e| e.to_string())?;
            Ok(json!({"retired":true,"data_retained":true}))
        }
        _ => Err("unsupported Polygon RPC operation".into()),
    }
}

pub(crate) fn report_status(
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    crate::node::report::status(result, "/ready", json_out, output)
}

pub(crate) fn run_role(
    role: &str,
    verb: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
) -> Outcome {
    if !["fullnode", "validator"].contains(&role) {
        return Outcome::Usage("unsupported Polygon role".into());
    }
    let Some(network) = network.filter(|n| ["mainnet", "amoy"].contains(n)) else {
        return Outcome::Usage("Polygon requires explicit --network mainnet or amoy".into());
    };
    let say = Say { quiet: json_out };
    let result = operation(role, verb, network, args, &say);
    if verb == "status" {
        return report_status(result, json_out, &mut crate::print_line);
    }
    match result {
        Ok(value) => {
            let unhealthy = verb == "registration"
                && one(args, "action") == Some("validate")
                && value["eligible"] != true;
            if json_out {
                emit_json(&value, &mut crate::print_line);
            } else {
                say.line(&serde_json::to_string_pretty(&value).unwrap_or_default());
            }
            if unhealthy {
                Outcome::Failed(if value["observer_ready"] == true {
                    "Polygon observer is ready; external admission and explicit --activate-validator are still required".into()
                } else if verb == "registration" {
                    "Polygon original signer is not currently validated for both chain views and the separate owner".into()
                } else {
                    "Polygon is not ready; inspect separate Heimdall, Bor and parent progress"
                        .into()
                })
            } else {
                Outcome::Done(String::new())
            }
        }
        Err(error) => Outcome::Failed(error),
    }
}
