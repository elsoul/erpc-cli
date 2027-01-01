// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Built, Bundle, Network, NitroRpc, Platform, RemoteCommand, Say, Session, Target,
    Value, add_templates, common, control, credential, host_check, json, management, one, open,
    release, request, send_credential, target, variables, yes,
};

pub(super) fn bundle(inventory: &str) -> Result<Built, String> {
    let mut bundle = Bundle::new();
    add_templates(&erpc_chain_nitro::TEMPLATES, &mut bundle)?;
    bundle
        .add("inventory.yml", inventory.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add(
            "node/upstreams.py",
            erpc_chain_rollup::UPSTREAM_PROXY.as_bytes().to_vec(),
        )
        .map_err(|e| e.to_string())?;
    bundle
        .add("rpc-firewall.py", erpc_ops::RPC_FIREWALL.to_vec())
        .map_err(|e| e.to_string())?;
    bundle.finish().map_err(|e| e.to_string())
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
        "Resume Nitro deployment using its stored owner and release",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Nitro play failed; data and ownership retained (run {})",
            run.as_str()
        ));
    }
    Ok(run.as_str().into())
}

pub(super) fn control_play(
    session: &Session,
    target: &Target,
    node: &NitroRpc,
    request: &Value,
    say: &Say,
) -> Result<String, String> {
    let check = if request["action"] == "authorize-deploy" {
        "check-authorize"
    } else {
        "check-owner"
    };
    let inventory = json!({"all":{"hosts":{node.name.clone():{
        "ansible_connection":"local", "nitro_request":request, "nitro_control_check":check
    }}}})
    .to_string();
    play(session, target, &inventory, "node/control.yml", say)
}

pub(super) fn authorize_deploy(
    session: &Session,
    target: &Target,
    node: &NitroRpc,
    network: Network,
    observed: &Value,
    say: &Say,
) -> Result<String, String> {
    let generation = match observed.get("generation") {
        None => 0, // A pre-migration owner has no cancellation generation.
        Some(value) => value
            .as_u64()
            .ok_or("invalid observed Nitro lifecycle generation")?,
    };
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).map_err(|_| "cannot create Nitro deployment intent")?;
    let intent = format!("{:032x}", u128::from_be_bytes(entropy));
    let mut request = request(node, network, "authorize-deploy")?;
    request["generation"] = json!(generation);
    request["intent"] = json!(intent);
    control_play(session, target, node, &request, say)?;
    Ok(intent)
}

pub(super) fn deploy(
    session: &Session,
    target: &Target,
    node: &NitroRpc,
    network: Network,
    inventory: &str,
    say: &Say,
) -> Result<String, String> {
    // Short policy application completes before confirmation. No slow image/snapshot
    // work holds the run lock while its rollback timer is awaiting confirmation.
    let preparation = bundle(inventory)?;
    let prepared = erpc_ops::run::start(session, &preparation, "node/firewall.yml")
        .map_err(|e| e.to_string())?;
    let result = common::follow(target, &prepared, "Retry Nitro firewall preparation", say)?;
    if !result.ok() {
        return Err("Nitro firewall preparation failed; deployment did not start".into());
    }
    let fresh = Session::open(target).map_err(|e| e.to_string())?;
    // A new connection also verifies that the same immutable node owns this host.
    control(&fresh, node, network, "status")?;
    fresh
        .run(
            &RemoteCommand::NitroFirewallConfirm {
                robinhood: network.family() == "robinhood",
                token: erpc_ssh::firewall::FirewallToken::new(
                    prepared.clone(),
                    &preparation.sha256,
                )?,
            },
            None,
        )
        .map_err(|_| "Nitro firewall confirmation failed; await rollback before retrying")?;
    let confirmed = erpc_ops::firewall_inventory(inventory, &prepared, &preparation.sha256)?;
    play(session, target, &confirmed, "node/deploy.yml", say)
}

pub(super) fn init(network: Network, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let (store, vault) = open(network, args)?;
    let name = one(args, "name").ok_or("init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    let existing = store
        .nitro_rpcs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name);
    let mut node = if let Some(node) = existing {
        if one(args, "host").is_some_and(|v| v != node.address)
            || one(args, "l1-upstreams").is_some_and(|v| v != node.upstreams_ref)
            || one(args, "version").is_some_and(|v| v != node.version)
        {
            return Err(
                "init cannot retarget an owned node; use update-config for upstream rotation"
                    .into(),
            );
        }
        node
    } else {
        let qualified = release::get(one(args, "version").unwrap_or(release::VERSION))?;
        let host = one(args, "host").ok_or("new node requires --host")?;
        let port = args.get_one::<u16>("port").copied().unwrap_or(22);
        let host_key = common::host_key(host, port, None, one(args, "fingerprint"), say)?;
        NitroRpc {
            name: name.into(),
            address: host.into(),
            ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: port,
            host_key: host_key.to_openssh(),
            version: qualified.version.into(),
            commit: qualified.commit.into(),
            upstreams_ref: one(args, "l1-upstreams")
                .ok_or("new node requires --l1-upstreams with an op reference")?
                .into(),
            management_allow: management(args, &[])?,
            ..NitroRpc::default()
        }
    };
    release::qualify(&node.version)?;
    let secret = credential(&common::op_runner()?, &node.upstreams_ref)?;
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = crate::node::host::facts(&session)?;
    let platform = host_check(&facts)?;
    if node.id.is_some() && Platform::parse(&node.platform) != Some(platform) {
        return Err("stored Nitro platform differs from host".into());
    }
    node.platform = platform.name().into();
    common::go_ahead(yes(args), "no Nitro host changed").map_err(|e| e.to_string())?;
    if node.id.is_none() {
        node = store.add_nitro_rpc(&node).map_err(|e| e.to_string())?;
    }
    let vars = variables(&node, network, &facts)?;
    let inventory = json!({"all":{"hosts":{node.name.clone():vars}}}).to_string();
    node.last_run = play(&session, &target, &inventory, "node/prepare.yml", say)?;
    // Init retry must not mutate a running owner's credentials; deploy/update-config
    // performs a fenced refresh. A prepared host has no listener to interrupt.
    let status = control(&session, &node, network, "status")?;
    if status["phase"] == "prepared" {
        send_credential(&session, &node, network, &secret, "install-upstreams", None)?;
    }
    node.last_result = "prepared; deploy required".into();
    store.update_nitro_rpc(&node).map_err(|e| e.to_string())?;
    common::save_vault(network.name(), &vault)?;
    Ok(
        json!({"name":node.name,"family":network.family(),"network":network.name(),"state":status["phase"]}),
    )
}

pub(super) fn recover(
    session: &Session,
    target: &Target,
    node: &mut NitroRpc,
    network: Network,
    verb: &str,
    say: &Say,
) -> Result<Value, String> {
    // A compatible installed helper needs no new bundle/storage to stop. The
    // carried fallback also recovers an old helper left by an interrupted upgrade.
    let compatible = control(session, node, network, "capabilities")
        .is_ok_and(|value| value["controller_protocol"] == 2);
    if compatible {
        control(session, node, network, verb)
    } else {
        node.last_run = control_play(session, target, node, &request(node, network, verb)?, say)?;
        let observed = control(session, node, network, "status")?;
        Ok(json!({"phase":observed["phase"],"data_preserved":true,"startup_revoked":true}))
    }
}

pub(super) fn journal_output(
    json_out: bool,
    stream: impl FnOnce(&mut dyn FnMut(erpc_ssh::Stream, &str)) -> Result<(), String>,
    mut stdout: impl FnMut(&str),
    mut stderr: impl FnMut(&str),
) -> Result<Value, String> {
    stream(&mut |_, line| {
        if json_out {
            stdout(&json!({"journal": line}).to_string());
        } else {
            stderr(line);
        }
    })?;
    Ok(json!({"logs":"complete"}))
}

pub(super) fn journal(
    session: &Session,
    network: Network,
    args: &ArgMatches,
    json_out: bool,
) -> Result<Value, String> {
    let output = Say { quiet: false };
    journal_output(
        json_out,
        |sink| {
            session
                .stream(
                    &RemoteCommand::NitroLogs {
                        robinhood: network.family() == "robinhood",
                        lines: args.get_one::<u32>("lines").copied().unwrap_or(100),
                        follow: args.get_flag("follow"),
                    },
                    sink,
                )
                .map_err(|e| e.to_string())
        },
        crate::print_line,
        |line| output.line(line),
    )
}
