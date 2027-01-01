// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Built, Bundle, KaiaRpc, Network, Node, OpCli, RemoteCommand, Say, Session, Store,
    Target, Value, common, control, control_request, host_check, json, management, one, open,
    owned, request, systemd_control, target, variables, yes,
};

pub(super) fn add_templates(dir: &include_dir::Dir<'_>, bundle: &mut Bundle) -> Result<(), String> {
    for file in dir.files() {
        bundle
            .add(
                file.path().to_str().ok_or("invalid carried path")?,
                if file.path().to_string_lossy() == "node/erpc-kaia.service" {
                    file.contents_utf8()
                        .ok_or("invalid Kaia unit")?
                        .replace("@ERPC_KAIA_CONTROL@", &systemd_control()?)
                        .into_bytes()
                } else {
                    file.contents().to_vec()
                },
            )
            .map_err(|e| e.to_string())?;
    }
    for child in dir.dirs() {
        add_templates(child, bundle)?;
    }
    Ok(())
}

pub(super) fn bundle(inventory: &str) -> Result<Built, String> {
    let mut bundle = Bundle::new();
    add_templates(&erpc_chain_kaia::TEMPLATES, &mut bundle)?;
    bundle
        .add("inventory.yml", inventory.as_bytes().to_vec())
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
        "Resume Kaia deployment using its stored owner and release",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Kaia play failed; data and ownership retained (run {})",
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
    let result = common::follow(target, &prepared, "Retry Kaia firewall preparation", say)?;
    if !result.ok() {
        return Err("Kaia firewall preparation failed; deployment did not start".into());
    }
    let fresh = Session::open(target).map_err(|e| e.to_string())?;
    // A new connection also verifies that the same immutable node owns this host.
    control(&fresh, node, network, "status")?;
    fresh
        .run(
            &RemoteCommand::KaiaFirewallConfirm {
                control: erpc_ssh::kaia::Control::new()?,
                token: erpc_ssh::firewall::FirewallToken::new(
                    prepared.clone(),
                    &preparation.sha256,
                )?,
            },
            None,
        )
        .map_err(|_| "Kaia firewall confirmation failed; await rollback before retrying")?;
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
        crate::chains::kaia::signer::check_init(&node, args)?;
        node
    } else {
        let version = one(args, "version").unwrap_or(network.recommended());
        let qualified = network.qualify(version)?;
        let storage =
            one(args, "storage").unwrap_or(if validator && one(args, "node-kind") == Some("cn") {
                "full"
            } else {
                "pruned"
            });
        let snapshot = if storage == "full" {
            "genesis"
        } else {
            network.catalog()["recommended_snapshot"]
                .as_str()
                .ok_or("missing reviewed Kaia snapshot")?
        };
        let host = one(args, "host").ok_or("new node requires --host")?;
        let port = args.get_one::<u16>("port").copied().unwrap_or(22);
        let host_key = common::host_key(host, port, None, one(args, "fingerprint"), say)?;
        let base = KaiaRpc {
            name: name.into(),
            network: network.name().into(),
            genesis: network.genesis().into(),
            image: erpc_chain_kaia::release::IMAGE.into(),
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
            ..KaiaRpc::default()
        };
        if validator {
            Node::validator(crate::chains::kaia::signer::fresh(base, args)?)
        } else {
            Node::rpc(base)
        }
    };
    network.qualify(&node.version)?;
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = crate::node::host::facts(&session)?;
    let platform = host_check(&facts)?;
    if node.id.is_some() && node.platform != platform {
        return Err("stored Kaia platform differs from host".into());
    }
    node.platform = platform.into();
    common::go_ahead(yes(args), "no Kaia host changed").map_err(|e| e.to_string())?;
    if node.id.is_none() {
        node = owned::add(&store, &node).map_err(|e| e.to_string())?;
    }
    let vars = variables(&node, network, &facts)?;
    let inventory = json!({"all":{"hosts":{node.name.clone():vars}}}).to_string();
    node.last_run = play(&session, &target, &inventory, "node/prepare.yml", say)?;
    if node.is_validator() {
        crate::chains::kaia::signer::finish(&session, &mut node, network, &store, &vault)?;
    }
    let status = control(&session, &node, network, "status")?;
    node.last_result = "prepared; deploy required".into();
    owned::save(&store, &mut node).map_err(|e| e.to_string())?;
    common::save_vault(network.name(), &vault)?;
    Ok(
        json!({"name":node.name,"family":"kaia","network":network.name(),"state":status["phase"],"registration":crate::chains::kaia::signer::registration(&node)}),
    )
}

pub(super) fn authorize_deploy(
    session: &Session,
    node: &Node,
    network: Network,
) -> Result<String, String> {
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).map_err(|_| "cannot create Kaia deployment intent")?;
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
            &RemoteCommand::KaiaLogs {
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

pub(super) trait DeploymentOperations {
    fn is_validator(&self) -> bool;
    fn restore(&mut self) -> Result<(), String>;
    fn configure(&mut self, verb: &str, args: &ArgMatches) -> Result<(), String>;
    fn authorize_and_prepare(&mut self) -> Result<(), String>;
    fn deploy(&mut self) -> Result<(), String>;
    fn finish(&mut self, verb: &str) -> Result<Value, String>;
}

pub(super) fn run_deployment(
    verb: &str,
    args: &ArgMatches,
    operations: &mut impl DeploymentOperations,
) -> Result<Value, String> {
    if !["deploy", "update", "update-config"].contains(&verb) {
        return Err("unsupported Kaia deployment operation".into());
    }
    if operations.is_validator()
        && args.try_get_one::<bool>("restore-custody").ok().flatten() == Some(&true)
    {
        operations.restore()?;
    }
    operations.configure(verb, args)?;
    operations.authorize_and_prepare()?;
    operations.deploy()?;
    operations.finish(verb)
}

pub(super) struct HostDeployment<'a> {
    pub(super) store: &'a Store<OpCli>,
    pub(super) node: &'a mut Node,
    pub(super) session: &'a Session,
    pub(super) target: &'a Target,
    pub(super) network: Network,
    pub(super) say: &'a Say,
    pub(super) variables: Option<Value>,
    pub(super) inventory: Option<String>,
}
