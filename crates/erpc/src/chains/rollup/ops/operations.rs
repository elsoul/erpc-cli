// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Family, NodeCommand, Outcome, Profile, RemoteCommand, Say, Session, Value, bundle,
    common, control, deploy, find, flag, init, json, one, preflight, profile, release, settings,
    store, target,
};

pub(super) async fn operation(
    verb: &str,
    profile: Profile,
    args: &ArgMatches,
    say: &Say,
    json_out: bool,
) -> Result<Value, String> {
    if verb == "init" {
        return init(profile, args, say).await;
    }
    let (store, _) = store(profile, args)?;
    if verb == "list" {
        return Ok(json!({"nodes": store.rollup_rpcs().map_err(|e| e.to_string())?}));
    }
    let mut node = find(&store, args)?;
    settings(&mut node, args)?; // Revalidate public records before any interpolation or secret read.
    if verb == "plan" {
        let change = one(args, "change").unwrap_or("deploy");
        let pair = if change == "update" {
            serde_json::to_value(release::recommended(
                profile.family,
                bundle::architecture(&node)?,
            ))
            .map_err(|_| "cannot encode reviewed pair")?
        } else {
            node.pair.clone()
        };
        return Ok(
            json!({"name":node.name,"family":node.family,"network":node.network,"change":change,"pair":pair,"history":node.history,
            "rpc_allow":node.rpc_allow,"monitoring_allow":node.monitoring_allow,"bootstrap":node.bootstrap,
            "provider_credentials":"concealed field; encrypted host credential","automatic_database_rollback":false,"destroy_preserves_data":true}),
        );
    }
    if ["deploy", "update", "update-config"].contains(&verb) {
        return deploy(verb, profile, args, &mut node, &store, say).await;
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    preflight(&session, &node)?;
    if verb == "status" {
        return control(&session, &node, "status");
    }
    if verb == "logs" {
        let family =
            erpc_ssh::rollup::Family::parse(&node.family).ok_or("invalid follower family")?;
        session.stream(&RemoteCommand::Rollup(NodeCommand::Logs { family, lines: args.get_one::<u32>("lines").copied().unwrap_or(100), follow: flag(args, "follow") }),
            &mut |stream, line| { if json_out { crate::print_json(&json!({"journal":line,"stream":match stream {erpc_ssh::Stream::Stdout=>"stdout",erpc_ssh::Stream::Stderr=>"stderr"}})); } else { say.line(line); } })
            .map_err(|_| "follower journal read failed")?;
        return Ok(json!({"logs":"complete"}));
    }
    if ["start", "stop", "restart", "destroy"].contains(&verb) {
        common::go_ahead(flag(args, "yes"), "no follower service changed")
            .map_err(|e| e.to_string())?;
        let result = control(&session, &node, verb)?;
        node.last_result = format!("{verb} ok; data retained");
        store.update_rollup_rpc(&node).map_err(|e| e.to_string())?;
        return Ok(result);
    }
    Err("unsupported follower operation".into())
}

pub(crate) fn report_status(
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    crate::node::report::status(result, "/readiness/ready", json_out, output)
}

pub(crate) async fn run(
    chain: erpc_core::chain::Chain,
    verb: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
) -> Outcome {
    let family = match chain {
        erpc_core::chain::Chain::Optimism => Family::Optimism,
        erpc_core::chain::Chain::Base => Family::Base,
        erpc_core::chain::Chain::Soneium => Family::Soneium,
        _ => return Outcome::Usage("unsupported follower family".into()),
    };
    let Some(profile) = network.and_then(|network| profile::get(family, network)) else {
        return Outcome::Usage("select an explicit supported follower network".into());
    };
    let say = Say { quiet: json_out };
    let result = operation(verb, profile, args, &say, json_out).await;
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
