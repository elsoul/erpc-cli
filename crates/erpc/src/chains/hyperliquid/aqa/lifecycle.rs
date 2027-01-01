// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
    if verb == "plan" && shared::one(args, "name").is_none() {
        return plan(None, args);
    }
    let (store, _) = shared::open(network, args)?;
    let nodes = store.hyperliquid_publishers().map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(json!({"publishers":nodes.iter().map(public).collect::<Vec<_>>()}));
    }
    let name = required(args, "name")?;
    let mut node = nodes
        .into_iter()
        .find(|n| n.name == name)
        .ok_or("AQA publisher is not initialized in this network")?;
    node.contract.validate()?;
    settings(&mut node, args)?;
    if verb == "plan" {
        return plan(Some(&node), args);
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "logs" {
        return logs(&session, &node, args, json_out, &say);
    }
    if verb == "status" {
        return control(
            &session,
            &json!({"action":"status","contract":node.contract}),
        );
    }
    common::go_ahead(shared::flag(args, "yes"), "AQA publisher unchanged")
        .map_err(|e| e.to_string())?;
    if ["start", "stop", "restart", "destroy"].contains(&verb) {
        let result = if ["stop", "destroy"].contains(&verb) {
            stop_with_carried_fallback(&session, &target, &node, verb, &say)?
        } else {
            control(&session, &json!({"action":verb,"contract":node.contract}))?
        };
        node.last_result = format!("{verb} complete; original agent retained");
        store
            .update_hyperliquid_publisher(&node)
            .map_err(|e| e.to_string())?;
        return Ok(result);
    }
    if verb == "update-config" && shared::flag(args, "restore-key") {
        let key = material(&node.agent_key_ref)?;
        let result = import_agent(&session, &node, &key, true, false)?;
        node.last_result = "original agent restored; publisher remains stopped".into();
        store
            .update_hyperliquid_publisher(&node)
            .map_err(|e| e.to_string())?;
        return Ok(result);
    }
    if !["deploy", "update", "update-config"].contains(&verb) {
        return Err("unsupported publisher operation".into());
    }
    let result = deploy(&mut node, &session, &target, verb, args, &say)?;
    store
        .update_hyperliquid_publisher(&node)
        .map_err(|e| e.to_string())?;
    Ok(result)
}

pub(crate) fn run(matches: &ArgMatches, source: Source, json_out: bool) -> Outcome {
    let Some((name, args)) = matches.subcommand() else {
        return Outcome::Usage("AQA needs a lifecycle verb; inspect aqa --help".into());
    };
    let Some(verb) = COMMON_VERBS.iter().find(|verb| verb.name == name) else {
        return Outcome::Usage("unsupported AQA lifecycle verb".into());
    };
    let Some(network) = shared::one(args, "network").and_then(Network::parse) else {
        return Outcome::Usage("AQA requires --network mainnet or testnet".into());
    };
    if let Err(error) = guard_mainnet(verb, Chain::Hyperliquid, source, Some(network.name())) {
        return Outcome::Usage(error);
    }
    if !["list", "plan"].contains(&name) && shared::one(args, "name").is_none() {
        return Outcome::Usage("pass --name <original publisher>".into());
    }
    report_operation(
        name,
        operation(name, network, args, json_out),
        json_out,
        &mut |report| {
            if json_out || name == "status" {
                crate::print_line(report);
            } else {
                Say { quiet: false }.line(report);
            }
        },
    )
}

pub(crate) fn report_status(
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    crate::node::report::status(result, "/publisher_service_ready", json_out, output)
}

pub(super) fn report_operation(
    name: &str,
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    if name == "status" {
        return report_status(result, json_out, output);
    }
    match result {
        Ok(value) => {
            output(&if json_out {
                value.to_string()
            } else {
                serde_json::to_string_pretty(&value).unwrap_or_default()
            });
            Outcome::Done(String::new())
        }
        Err(error) => Outcome::Failed(error),
    }
}
