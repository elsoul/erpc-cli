// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Network, Node, Outcome, Say, Session, Value, authorize_deploy, common, control,
    deploy, find, host_check, init, json, logs, management, one, open, owned, plan, play, target,
    variables, yes,
};

pub(super) fn operation(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    say: &Say,
    json_out: bool,
    validator: bool,
) -> Result<Value, String> {
    if verb == "init" {
        return init(network, args, say, validator);
    }
    let (store, vault) = open(network, args)?;
    if verb == "list" {
        let nodes = owned::list(&store, validator)
            .map_err(|e| e.to_string())?
            .iter()
            .map(Node::public)
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(json!({"nodes":nodes}));
    }
    let mut node = find(&store, args, validator)?;
    if verb == "plan" {
        return plan(&node, network, args);
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let before = control(&session, &node, network, "status")?;
    if verb == "status" {
        return Ok(before);
    }
    if verb == "logs" {
        return logs(&session, args, json_out);
    }
    if args
        .try_get_one::<bool>("restore-custody")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
    {
        common::go_ahead(yes(args), "no signer material changed").map_err(|e| e.to_string())?;
        return crate::chains::bsc::signer::restore(&session, &node, network);
    }
    if before["phase"] == "installing" && !["deploy", "stop", "destroy"].contains(&verb) {
        return Err("resume deploy at the stored target before another operation".into());
    }
    common::go_ahead(yes(args), "no BSC host changed").map_err(|e| e.to_string())?;
    match verb {
        "deploy" | "update" | "update-config" => {
            let facts = crate::node::host::facts(&session)?;
            host_check(&facts, node.is_validator(), network)?;
            if verb == "update" {
                let wanted = one(args, "version").ok_or("update requires --version")?;
                let qualified = network.qualify(wanted)?;
                let numbers = |value: &str| {
                    value
                        .split('.')
                        .map(str::parse::<u16>)
                        .collect::<Result<Vec<_>, _>>()
                };
                if numbers(wanted).map_err(|_| "invalid wanted version")?
                    < numbers(&node.version).map_err(|_| "invalid current version")?
                {
                    return Err("BSC database downgrades are refused".into());
                }
                node.version = wanted.into();
                node.commit = qualified["commit"]
                    .as_str()
                    .ok_or("missing source pin")?
                    .into();
            }
            node.management_allow = management(args, &node.management_allow)?;
            owned::save(&store, &mut node).map_err(|e| e.to_string())?;
            let mut vars = variables(&node, network, &facts)?;
            let intent = authorize_deploy(&session, &node, network)?;
            vars["bsc_request"]["intent"] = json!(intent);
            vars["bsc_prepare_action"] = json!("begin-install");
            let inventory = json!({"all":{"hosts":{node.name.clone():vars}}}).to_string();
            // The carried controller understands this CLI's release catalog. It
            // fences/stops the old owner before replacing the installed helper.
            play(&session, &target, &inventory, "node/prepare.yml", say)?;
            node.last_run = deploy(&session, &target, &node, network, &inventory, say)?;
            node.last_result = format!("{verb} complete; synchronization observed separately");
            owned::save(&store, &mut node).map_err(|e| e.to_string())?;
            crate::chains::bsc::signer::finish(&session, &mut node, network, &store, &vault)
        }
        "start" | "stop" | "restart" | "destroy" => {
            let result = control(&session, &node, network, verb)?;
            node.last_result = format!("{verb} complete; data retained");
            owned::save(&store, &mut node).map_err(|e| e.to_string())?;
            Ok(result)
        }
        _ => Err("unsupported BSC operation".into()),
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
    verb: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
    validator: bool,
) -> Outcome {
    let Some(network) = network.and_then(Network::parse) else {
        return Outcome::Usage("BSC requires an explicit mainnet or chapel network".into());
    };
    let say = Say { quiet: json_out };
    let result = operation(verb, network, args, &say, json_out, validator);
    if verb == "status" {
        return report_status(result, json_out, &mut crate::print_line);
    }
    match result {
        Ok(value) => {
            if json_out {
                if verb == "logs" {
                    crate::print_line(&value.to_string());
                } else {
                    crate::print_json(&value);
                }
            } else {
                say.line(&serde_json::to_string_pretty(&value).unwrap_or_default());
            }
            Outcome::Done(String::new())
        }
        Err(error) => Outcome::Failed(error),
    }
}
