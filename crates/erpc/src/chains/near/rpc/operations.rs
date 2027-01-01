// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, ArgMatches, Bundle, NearRpc, Network, Outcome, RemoteCommand, Say, Session, Target,
    Value, bundle, common, control, deploy, find, init, json, network, observed_status, open,
    preparation_variables, ranges, registration_action, runtime_qualified,
};

pub(super) fn operation(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    say: &Say,
    validator: bool,
) -> Result<Value, String> {
    if verb == "init" {
        return init(network, args, say, validator);
    }
    let (store, _) = open(network, args)?;
    if verb == "list" {
        return Ok(json!({"nodes":store.near_nodes(validator).map_err(|e|e.to_string())?}));
    }
    let mut node = find(&store, args, validator)?;
    if verb == "plan" {
        return Ok(
            json!({"name":node.name,"network":network.name,"current_version":node.version,"qualified_version":network.version,"source_commit":network.commit,
            "image":network.image,"role":if validator {"validator"} else {"RPC follower"},"retention":"five epochs, all shards","rpc":"loopback unless trusted ranges selected","identity":"encrypted host credential; retained on destroy","live_acceptance":"deferred"}),
        );
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "registration" {
        return registration_action(&session, &node, network, args);
    }
    let before = control(&session, &node, network, Action::Status)?;
    if verb == "status" {
        return observed_status(network, before);
    }
    if verb == "logs" {
        session
            .stream(
                &RemoteCommand::NearLogs {
                    lines: args.get_one::<u32>("lines").copied().unwrap_or(100),
                    follow: args.get_flag("follow"),
                },
                &mut |_, line| {
                    journal(line, say.quiet, crate::print_line, |value| say.line(value));
                },
            )
            .map_err(|e| e.to_string())?;
        return Ok(json!({"logs":"complete"}));
    }
    if before["phase"] == "installing" && !["deploy", "update", "stop", "destroy"].contains(&verb) {
        return Err("resume the same NEAR deploy before another mutation".into());
    }
    if matches!(verb, "start" | "restart") && !runtime_qualified(network, &before) {
        return Err("the installed NEAR source/image is outside this CLI's network qualification; use a CLI qualified for it or explicitly upgrade the original node, never downgrade its database".into());
    }
    common::go_ahead(yes(args), "no NEAR host changed").map_err(|e| e.to_string())?;
    match verb {
        "deploy" | "update" | "update-config" => {
            if verb == "update" {
                if one(args, "version") != Some(network.version) {
                    return Err("select this network's reviewed NEAR release; update the CLI catalog for other versions".into());
                }
                node.version = network.version.into();
                node.commit = network.commit.into();
            }
            if node.version != network.version || node.commit != network.commit {
                return Err(
                    "stored release differs from this CLI's qualified target; use update --version"
                        .into(),
                );
            }
            node.management_allow = ranges(args, "management-allow", &node.management_allow)?;
            node.rpc_allow = ranges(args, "rpc-allow", &node.rpc_allow)?;
            node.metrics_allow = ranges(args, "metrics-allow", &node.metrics_allow)?;
            let facts = crate::node::host::facts(&session)?;
            let vars = preparation_variables(&node, network, &facts, verb)?;
            node = store.update_near_rpc(&node).map_err(|e| e.to_string())?;
            let inventory = json!({"all":{"hosts":{node.name.clone():vars}}}).to_string();
            node.last_run = deploy(&session, &target, &node, network, &inventory, say, args)?;
            node.last_result = format!("{verb} complete; synchronization observed separately");
            store.update_near_rpc(&node).map_err(|e| e.to_string())?;
            control(&session, &node, network, Action::Status)
        }
        "start" | "stop" | "restart" | "destroy" => {
            let action = match verb {
                "start" => Action::Start,
                "restart" => Action::Restart,
                "destroy" => Action::Retire,
                _ => Action::Stop,
            };
            let result = control(&session, &node, network, action)?;
            node.last_result = format!("{verb} complete; data and identity retained");
            store.update_near_rpc(&node).map_err(|e| e.to_string())?;
            Ok(result)
        }
        _ => Err("unsupported NEAR operation".into()),
    }
}

pub(crate) fn report_status(
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    crate::node::report::status(result, "/ready", json_out, output)
}

pub(crate) fn run(
    verb: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
    validator: bool,
) -> Outcome {
    if verb == "registration"
        && let Err(error) = crate::chains::near::tree::validate_registration_inputs(args)
    {
        return Outcome::Usage(error);
    }
    let Some(network) = network.and_then(network::get) else {
        return Outcome::Usage("NEAR requires mainnet or testnet explicitly".into());
    };
    let say = Say { quiet: json_out };
    let result = operation(verb, network, args, &say, validator);
    if verb == "status" {
        return report_status(result, json_out, &mut crate::print_line);
    }
    match result {
        Ok(value) => {
            if json_out {
                crate::print_json(&value);
            } else {
                say.line(&serde_json::to_string_pretty(&value).unwrap_or_default());
            }
            Outcome::Done(String::new())
        }
        Err(error) => Outcome::Failed(error),
    }
}

pub(super) fn one<'a>(args: &'a ArgMatches, name: &str) -> Option<&'a str> {
    args.try_get_one::<String>(name)
        .ok()
        .flatten()
        .map(String::as_str)
}

pub(super) fn yes(args: &ArgMatches) -> bool {
    args.try_get_one::<bool>("yes")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

pub(super) fn owner(node: &NearRpc) -> Result<&str, String> {
    node.id
        .as_deref()
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 80
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        .ok_or_else(|| "invalid NEAR inventory owner".into())
}

pub(super) fn target(node: &NearRpc, args: &ArgMatches) -> Result<Target, String> {
    crate::node::host::target(
        crate::node::host::Endpoint {
            address: &node.address,
            port: node.ssh_port,
            user: &node.ssh_user,
            host_key: &node.host_key,
        },
        &crate::node::host::Login::from_args(args),
    )
}

pub(super) fn add_templates(dir: &include_dir::Dir<'_>, bundle: &mut Bundle) -> Result<(), String> {
    for file in dir.files() {
        bundle
            .add(
                file.path().to_str().ok_or("invalid carried path")?,
                file.contents().to_vec(),
            )
            .map_err(|e| e.to_string())?;
    }
    for child in dir.dirs() {
        add_templates(child, bundle)?;
    }
    Ok(())
}

pub(super) fn play(
    session: &Session,
    target: &Target,
    inventory: &str,
    play: &str,
    say: &Say,
) -> Result<String, String> {
    let built = bundle(inventory)?;
    let run = erpc_ops::run::start(session, &built, play).map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Resume NEAR deployment using its stored owner and release",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "NEAR play failed; data and ownership retained (run {})",
            run.as_str()
        ));
    }
    Ok(run.as_str().into())
}

pub(super) fn journal(
    line: &str,
    json: bool,
    mut stdout: impl FnMut(&str),
    mut stderr: impl FnMut(&str),
) {
    if json {
        stdout(&json!({"journal":line}).to_string());
    } else {
        stderr(line);
    }
}
