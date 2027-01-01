// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Network, OpRef, Outcome, Say, Session, Value, authorize_deploy, common, control,
    control_play, credential, deploy, find, host_check, init, journal, json, management, one, open,
    play, recover, release, request, send_credential, target, variables, yes,
};

pub(super) fn operation(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    say: &Say,
) -> Result<Value, String> {
    if verb == "init" {
        return init(network, args, say);
    }
    let (store, _) = open(network, args)?;
    if verb == "list" {
        return Ok(json!({"nodes":store.nitro_rpcs().map_err(|e|e.to_string())?}));
    }
    let mut node = find(&store, args)?;
    if verb == "plan" {
        let wanted = one(args, "version").unwrap_or(&node.version);
        release::qualify(wanted)?;
        return Ok(
            json!({"name":node.name,"family":network.family(),"network":network.name(),"change":one(args,"change").unwrap_or("deploy"),"current_version":node.version,"version":wanted,"storage":"PathDB full follower with online pruning","rpc":"loopback HTTP/WS","validator":false,"destroy_preserves_data":true,"financial_transactions":"external tools only"}),
        );
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if matches!(verb, "stop" | "destroy") {
        common::go_ahead(yes(args), "no Nitro host changed").map_err(|e| e.to_string())?;
        let result = recover(&session, &target, &mut node, network, verb, say)?;
        node.last_result = format!("{verb} complete; data retained");
        store.update_nitro_rpc(&node).map_err(|e| e.to_string())?;
        return Ok(result);
    }
    let before = control(&session, &node, network, "status")?;
    if verb == "status" {
        return Ok(before);
    }
    if verb == "logs" {
        return journal(&session, network, args, say.quiet);
    }
    if before["phase"] == "installing" && verb != "deploy" {
        return Err("resume deploy at the stored target before another operation".into());
    }
    let facts = crate::node::host::facts(&session)?;
    host_check(&facts)?;
    common::go_ahead(yes(args), "no Nitro host changed").map_err(|e| e.to_string())?;
    match verb {
        "deploy" | "update" | "update-config" => {
            let existing = node.clone();
            if verb == "update" {
                let wanted = release::update(
                    &node.version,
                    one(args, "version").ok_or("update requires --version")?,
                )?;
                node.version = wanted.version.into();
                node.commit = wanted.commit.into();
            }
            if let Some(reference) = one(args, "l1-upstreams") {
                OpRef::parse(reference).map_err(|_| "invalid L1 upstream op reference")?;
                node.upstreams_ref = reference.into();
            }
            node.management_allow = management(args, &node.management_allow)?;
            let secret = credential(&common::op_runner()?, &node.upstreams_ref)?;
            send_credential(
                &session,
                &existing,
                network,
                &secret,
                "validate-upstreams",
                None,
            )?;
            // Keep the desired reference before remote mutation so an interrupted
            // encrypted credential rotation resumes exactly that intended source.
            node = store.update_nitro_rpc(&node).map_err(|e| e.to_string())?;
            let intent = authorize_deploy(&session, &target, &node, network, &before, say)?;
            let mut vars = variables(&node, network, &facts)?;
            vars["nitro_request"]["intent"] = json!(intent);
            vars["nitro_prepare_action"] = json!("begin-install");
            let inventory = json!({"all":{"hosts":{node.name.clone():vars}}}).to_string();
            // The carried controller understands this CLI's release catalog. It
            // fences/stops the old owner before replacing the installed helper.
            play(&session, &target, &inventory, "node/prepare.yml", say)?;
            send_credential(
                &session,
                &node,
                network,
                &secret,
                "install-upstreams",
                Some(&intent),
            )?;
            node.last_run = deploy(&session, &target, &node, network, &inventory, say)?;
            node.last_result = format!("{verb} complete; synchronization observed separately");
            store.update_nitro_rpc(&node).map_err(|e| e.to_string())?;
            control(&session, &node, network, "status")
        }
        "start" | "restart" => {
            let mut startup = request(&node, network, &format!("operator-{verb}"))?;
            startup["generation"] = before
                .get("generation")
                .cloned()
                .unwrap_or_else(|| json!(0));
            node.last_run = control_play(&session, &target, &node, &startup, say)?;
            let result = control(&session, &node, network, "status")?;
            node.last_result = format!("{verb} complete; data retained");
            store.update_nitro_rpc(&node).map_err(|e| e.to_string())?;
            Ok(result)
        }
        _ => Err("unsupported Nitro operation".into()),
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
    family: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
) -> Outcome {
    let Some(network) = network.and_then(|n| Network::parse(family, n)) else {
        return Outcome::Usage(
            "Nitro requires an explicit supported network for its chain family".into(),
        );
    };
    let say = Say { quiet: json_out };
    let result = operation(verb, network, args, &say);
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
