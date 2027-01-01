// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Contract, HostCommand, HyperliquidNode, Network, Outcome, Owner, RemoteCommand,
    Say, Session, Value, common, control, facts, flag, inventory, json, nonce, one, open, play,
    request, settings, target,
};

pub(super) fn init(network: Network, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let name = one(args, "name").ok_or("pass --name <inventory host>")?;
    let (store, vault) = open(network, args)?;
    let previous = store
        .hyperliquid_nodes()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|node| node.name == name);
    let profile = network.profile()?;
    let mut node = if let Some(node) = previous.as_ref() {
        for (flag, stored) in [
            ("host", node.address.as_str()),
            ("user", node.ssh_user.as_str()),
            ("public-ip", node.contract.public_ip.as_str()),
        ] {
            if one(args, flag).is_some_and(|value| value != stored) {
                return Err(
                    "original Hyperliquid host and peer advertisement cannot change".into(),
                );
            }
        }
        if args
            .try_get_one::<u16>("port")
            .ok()
            .flatten()
            .is_some_and(|port| *port != node.ssh_port)
        {
            return Err("original SSH port cannot change".into());
        }
        node.clone()
    } else {
        HyperliquidNode {
            id: None,
            item_version: 0,
            name: name.into(),
            address: one(args, "host").ok_or("pass --host <server>")?.into(),
            ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: args
                .try_get_one::<u16>("port")
                .ok()
                .flatten()
                .copied()
                .unwrap_or(22),
            host_key: String::new(),
            contract: Contract {
                owner: nonce()?,
                network,
                role: "rpc".into(),
                validator: None,
                public_ip: one(args, "public-ip")
                    .ok_or("pass --public-ip <native public IPv4>")?
                    .into(),
            },
            supervisor_sha256: profile["supervisor"]["sha256"]
                .as_str()
                .ok_or("invalid compiled supervisor")?
                .into(),
            signed_at: profile["supervisor"]["signed_at"]
                .as_u64()
                .ok_or("invalid signature timestamp")?,
            rpc_allow: vec![],
            management_allow: vec![],
            last_run: String::new(),
            last_result: String::new(),
        }
    };
    node.contract.validate()?;
    settings(&mut node, args)?;
    erpc_ssh::config::check_host(&node.address).map_err(|e| e.to_string())?;
    node.host_key = common::host_key(
        &node.address,
        node.ssh_port,
        previous.as_ref().map(|n| n.host_key.as_str()),
        one(args, "fingerprint"),
        say,
    )?
    .to_openssh();
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = facts(&session)?;
    say.line("Reserve a dedicated non-validator host and persistent numeric service identities. Native wallet funding and validator signing are not part of this RPC operation.");
    common::go_ahead(flag(args, "yes"), "Hyperliquid host unchanged").map_err(|e| e.to_string())?;
    let vars = inventory(&node, &facts, &nonce()?)?;
    play(&session, &target, &vars, "preflight", say)?;
    node = if previous.is_some() {
        store.update_hyperliquid_node(&node)
    } else {
        store.add_hyperliquid_node(&node)
    }
    .map_err(|e| e.to_string())?;
    let (run, _) = play(&session, &target, &vars, "initialize", say)?;
    node.last_run = run.as_str().into();
    node.last_result = "initialized".into();
    store
        .update_hyperliquid_node(&node)
        .map_err(|e| e.to_string())?;
    common::save_vault(network.name(), &vault)?;
    Ok(
        json!({"name":name,"network":network.name(),"role":"rpc","phase":"initialized","started":false}),
    )
}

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
    if verb == "plan" && one(args, "name").is_none() {
        return Ok(
            json!({"network":network.name(),"role":"rpc","qualified_profile":network.profile()?,"child_update_policy":"vendor-managed","changed":false}),
        );
    }
    let (store, _) = open(network, args)?;
    let nodes = store.hyperliquid_nodes().map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(
            json!({"nodes":nodes.iter().map(|n|json!({"name":n.name,"network":network.name(),"supervisor_sha256":n.supervisor_sha256,"last_result":n.last_result})).collect::<Vec<_>>()}),
        );
    }
    let name = one(args, "name").ok_or("pass --name <inventory host>")?;
    let mut node = nodes
        .into_iter()
        .find(|n| n.name == name)
        .ok_or("Hyperliquid host is not initialized in this network")?;
    node.contract.validate()?;
    settings(&mut node, args)?;
    if verb == "plan" {
        return Ok(
            json!({"contract":node.contract,"current_supervisor_sha256":node.supervisor_sha256,"qualified_profile":network.profile()?,"rpc_allow":node.rpc_allow,"management_allow":node.management_allow,"changed":false}),
        );
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "logs" {
        session.stream(&RemoteCommand::Hyperliquid(HostCommand::Logs{owner:Owner::new(&node.contract.owner)?,lines:args.get_one::<u32>("lines").copied().unwrap_or(100),follow:flag(args,"follow")}),&mut|stream,line|{
            if json_out{crate::print_line(&json!({"journal":line,"stream":match stream{erpc_ssh::Stream::Stdout=>"stdout",erpc_ssh::Stream::Stderr=>"stderr"}}).to_string());}else{say.line(line);}
        }).map_err(|e|e.to_string())?;
        return Ok(json!({"journal":"ended"}));
    }
    if verb == "status" {
        return control(
            &session,
            &json!({"action":"status","contract":node.contract}),
        );
    }
    common::go_ahead(flag(args, "yes"), "Hyperliquid host unchanged").map_err(|e| e.to_string())?;
    if ["start", "stop", "restart", "destroy"].contains(&verb) {
        let action = if verb == "destroy" { "retire" } else { verb };
        return control(&session, &json!({"action":action,"contract":node.contract}));
    }
    if !["deploy", "update", "update-config"].contains(&verb) {
        return Err("unsupported Hyperliquid RPC operation".into());
    }
    let profile = network.profile()?;
    let sha = profile["supervisor"]["sha256"]
        .as_str()
        .ok_or("invalid qualified supervisor")?;
    let signed_at = profile["supervisor"]["signed_at"]
        .as_u64()
        .ok_or("invalid qualified signature time")?;
    if signed_at < node.signed_at {
        return Err("supervisor signature-time downgrade is refused".into());
    }
    if node.supervisor_sha256 != sha && verb != "update" {
        return Err(
            "qualified supervisor changed; inspect plan then select update explicitly".into(),
        );
    }
    let facts = facts(&session)?;
    let intent = nonce()?;
    if flag(args, "recover-preparation") {
        control(
            &session,
            &json!({"action":"recover-preparation","contract":node.contract}),
        )?;
    }
    control(&session, &request(&node, "authorize", &intent)?)?;
    let vars = inventory(&node, &facts, &intent)?;
    play(&session, &target, &vars, "prepare", &say)?;
    let (firewall_run, firewall_sha) = play(&session, &target, &vars, "firewall", &say)?;
    let mut confirm = request(&node, "firewall-confirm", &intent)?;
    confirm["firewall"] = json!({"run":firewall_run.as_str(),"bundle":firewall_sha});
    // A new SSH connection proves the just-applied management policy still
    // permits the caller before its exact candidate can become durable.
    let fresh = Session::open(&target)
        .map_err(|_| "fresh SSH confirmation failed; operation rollback remains armed")?;
    control(&fresh, &confirm)?;
    let activated = erpc_ops::firewall_inventory(&vars, &firewall_run, &firewall_sha)?;
    let (run, _) = play(&fresh, &target, &activated, "activate", &say)?;
    node.supervisor_sha256 = sha.into();
    node.signed_at = signed_at;
    node.last_run = run.as_str().into();
    node.last_result = "started; synchronization observation pending".into();
    store
        .update_hyperliquid_node(&node)
        .map_err(|e| e.to_string())?;
    Ok(
        json!({"name":node.name,"network":network.name(),"supervisor_sha256":sha,"started":true,"child_update_policy":"vendor-managed","ready":"inspect status after synchronization"}),
    )
}

pub(crate) fn run(verb: &str, args: &ArgMatches, network: Option<&str>, json_out: bool) -> Outcome {
    let Some(network) = network.and_then(Network::parse) else {
        return Outcome::Usage("Hyperliquid RPC requires --network mainnet or testnet".into());
    };
    if !["list", "plan"].contains(&verb) && one(args, "name").is_none() {
        return Outcome::Usage("pass --name <inventory host>".into());
    }
    match operation(verb, network, args, json_out) {
        Ok(value) => {
            let unready = verb == "status" && value["ready"] != true;
            let text = if json_out {
                crate::print_line(&value.to_string());
                String::new()
            } else {
                serde_json::to_string_pretty(&value).unwrap_or_default()
            };
            if unready {
                Outcome::Problems(text)
            } else {
                Outcome::Done(text)
            }
        }
        Err(error) => Outcome::Failed(error),
    }
}
