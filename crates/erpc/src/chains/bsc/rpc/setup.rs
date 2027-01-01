// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, BscRpc, Network, Node, RemoteCommand, Say, Session, Target, Value, bundle, common,
    control, control_request, host_check, json, management, one, open, owned, request, target,
    variables, yes,
};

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
        "Resume BSC deployment using its stored owner and release",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "BSC play failed; data and ownership retained (run {})",
            run.as_str()
        ));
    }
    Ok(run.as_str().into())
}

pub(super) fn deploy(
    session: &Session,
    target: &Target,
    node: &Node,
    network: Network,
    inventory: &str,
    say: &Say,
) -> Result<String, String> {
    // Short policy application completes before confirmation. No slow image/snapshot
    // work holds the run lock while its rollback timer is awaiting confirmation.
    let preparation = bundle(inventory)?;
    let prepared = erpc_ops::run::start(session, &preparation, "node/firewall.yml")
        .map_err(|e| e.to_string())?;
    let result = common::follow(target, &prepared, "Retry BSC firewall preparation", say)?;
    if !result.ok() {
        return Err("BSC firewall preparation failed; deployment did not start".into());
    }
    let fresh = Session::open(target).map_err(|e| e.to_string())?;
    // A new connection also verifies that the same immutable node owns this host.
    control(&fresh, node, network, "status")?;
    fresh
        .run(
            &RemoteCommand::BscFirewallConfirm {
                control: erpc_ssh::bsc::Control::new()?,
                token: erpc_ssh::firewall::FirewallToken::new(
                    prepared.clone(),
                    &preparation.sha256,
                )?,
            },
            None,
        )
        .map_err(|_| "BSC firewall confirmation failed; await rollback before retrying")?;
    let confirmed = erpc_ops::firewall_inventory(inventory, &prepared, &preparation.sha256)?;
    play(session, target, &confirmed, "node/deploy.yml", say)
}

pub(super) fn init(
    network: Network,
    args: &ArgMatches,
    say: &Say,
    validator: bool,
) -> Result<Value, String> {
    let (store, vault) = open(network, args)?;
    let name = one(args, "name").ok_or("init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    let existing = owned::list(&store, validator)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name);
    let mut node = if let Some(node) = existing {
        if one(args, "host").is_some_and(|v| v != node.address)
            || one(args, "storage").is_some_and(|v| v != node.storage)
            || one(args, "version").is_some_and(|v| v != node.version)
        {
            return Err(
                "init cannot retarget an owned node; host and retention are immutable".into(),
            );
        }
        node
    } else {
        let version = one(args, "version").unwrap_or(network.recommended());
        let qualified = network.qualify(version)?;
        let storage = one(args, "storage").unwrap_or("full");
        let snapshot = network.catalog()["recommended_snapshots"][storage]
            .as_str()
            .ok_or("invalid BSC storage mode")?;
        let host = one(args, "host").ok_or("new node requires --host")?;
        let port = args.get_one::<u16>("port").copied().unwrap_or(22);
        let host_key = common::host_key(host, port, None, one(args, "fingerprint"), say)?;
        let common = BscRpc {
            name: name.into(),
            address: host.into(),
            ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: port,
            host_key: host_key.to_openssh(),
            version: version.into(),
            commit: qualified["commit"]
                .as_str()
                .ok_or("missing source pin")?
                .into(),
            storage: storage.into(),
            snapshot: snapshot.into(),
            management_allow: management(args, &[])?,
            ..BscRpc::default()
        };
        if validator {
            Node::Validator(erpc_chain::inventory::bsc_validator::BscValidator {
                node: common,
                operator: erpc_chain_bsc::validator::address(
                    one(args, "operator")
                        .ok_or("new validator requires its external --operator address")?,
                )?,
                custody: "unprovisioned".into(),
                ..erpc_chain::inventory::bsc_validator::BscValidator::default()
            })
        } else {
            Node::Rpc(common)
        }
    };
    if let Some(value) = one(args, "operator") {
        let canonical = erpc_chain_bsc::validator::address(value)?;
        if Some(canonical.as_str()) != node.operator() {
            return Err("BSC operator address is immutable".into());
        }
    }
    network.qualify(&node.version)?;
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = crate::node::host::facts(&session)?;
    let platform = host_check(&facts, node.is_validator(), network)?;
    if node.id.is_some() && node.platform != platform {
        return Err("stored BSC platform differs from host".into());
    }
    node.platform = platform.into();
    common::go_ahead(yes(args), "no BSC host changed").map_err(|e| e.to_string())?;
    if node.id.is_none() {
        node = owned::add(&store, &node).map_err(|e| e.to_string())?;
    }
    let vars = variables(&node, network, &facts)?;
    let inventory = json!({"all":{"hosts":{node.name.clone():vars}}}).to_string();
    node.last_run = play(&session, &target, &inventory, "node/prepare.yml", say)?;
    let status = control(&session, &node, network, "status")?;
    node.last_result = "prepared; deploy required".into();
    owned::save(&store, &mut node).map_err(|e| e.to_string())?;
    common::save_vault(network.name(), &vault)?;
    Ok(json!({"name":node.name,"family":"bsc","network":network.name(),"state":status["phase"]}))
}

pub(super) fn authorize_deploy(
    session: &Session,
    node: &Node,
    network: Network,
) -> Result<String, String> {
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).map_err(|_| "cannot create BSC deployment intent")?;
    let intent = format!("{:032x}", u128::from_be_bytes(entropy));
    let mut authorization = request(node, network, "authorize-deploy")?;
    authorization["intent"] = json!(intent);
    control_request(session, &authorization)?;
    Ok(intent)
}

pub(super) fn emit_log(
    stream: erpc_ssh::Stream,
    line: &str,
    json_out: bool,
    stdout: &mut impl FnMut(&str),
    stderr: &mut impl FnMut(&str),
) {
    if json_out {
        stdout(
            &json!({"journal":line,"stream":match stream { erpc_ssh::Stream::Stdout=>"stdout", erpc_ssh::Stream::Stderr=>"stderr" }}).to_string(),
        );
    } else {
        stderr(line);
    }
}

pub(super) fn logs(session: &Session, args: &ArgMatches, json_out: bool) -> Result<Value, String> {
    let output = Say { quiet: false };
    session
        .stream(
            &RemoteCommand::BscLogs {
                lines: args.get_one::<u32>("lines").copied().unwrap_or(100),
                follow: args.get_flag("follow"),
            },
            &mut |stream, line| {
                emit_log(
                    stream,
                    line,
                    json_out,
                    &mut crate::print_line,
                    &mut |text| output.line(text),
                );
            },
        )
        .map_err(|e| e.to_string())?;
    Ok(json!({"logs":"complete"}))
}

pub(super) fn plan(node: &Node, network: Network, args: &ArgMatches) -> Result<Value, String> {
    if one(args, "change") == Some("register") {
        let target = target(node, args)?;
        let session = Session::open(&target).map_err(|e| e.to_string())?;
        return crate::chains::bsc::signer::registration(&session, node, network);
    }
    let wanted = one(args, "version").unwrap_or(&node.version);
    network.qualify(wanted)?;
    let snapshot = &network.catalog()["snapshots"][&node.snapshot];
    let initial_free = snapshot["files"]
        .as_array()
        .ok_or("stored snapshot is outside the catalog")?
        .iter()
        .try_fold(200_000_000_000u64, |sum, file| {
            file["estimated_bytes"]
                .as_u64()
                .and_then(|size| size.checked_add(32_000_000))
                .and_then(|size| size.checked_mul(2))
                .and_then(|size| sum.checked_add(size))
                .ok_or("snapshot capacity metadata is invalid")
        })?;
    Ok(
        json!({"name":node.name,"family":"bsc","network":network.name(),"change":one(args,"change").unwrap_or("deploy"),"current_version":node.version,"version":wanted,"recommended_version":network.recommended(),"network_upgrade":network.catalog()["network_upgrade"],"storage":node.storage,"snapshot":node.snapshot,"initial_free_bytes_before_allocated_data":initial_free,"rpc":if node.is_validator(){"disabled; private IPC only"}else{"loopback HTTP/WS"},"validator":node.is_validator(),"destroy_preserves_data":true,"financial_transactions":"external tools only"}),
    )
}
