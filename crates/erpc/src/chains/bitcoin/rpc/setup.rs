// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Authenticated, BitcoinRpc, Bundle, Network, OpCli, Platform, Say, Session, Store,
    Target, Value, Version, common, control, control_request, deployment_request, download,
    host_check, json, migration_action, one, release, request, storage, target, yes,
};

pub(super) fn open(network: Network, args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        network.name(),
        one(args, "vault"),
        "erpc r --chain bitcoin init --network <network> --vault <vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "bitcoin", network.name())?,
        vault,
    ))
}

pub(super) fn find(store: &Store<OpCli>, args: &ArgMatches) -> Result<BitcoinRpc, String> {
    let name = one(args, "name").ok_or("Bitcoin operation requires --name")?;
    store
        .bitcoin_rpcs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name)
        .ok_or_else(|| "Bitcoin node is not initialized in this network".into())
}

pub(super) fn pin_node(node: &mut BitcoinRpc, release: &Authenticated) {
    node.version = release.pin.version.to_string();
    node.commit.clone_from(&release.pin.commit);
    node.sha256.clone_from(&release.pin.sha256);
    node.platform = match release.pin.platform {
        Platform::X86_64 => "x86_64",
        Platform::Aarch64 => "aarch64",
    }
    .into();
}

pub(super) fn add_templates(dir: &include_dir::Dir<'_>, bundle: &mut Bundle) -> Result<(), String> {
    for file in dir.files() {
        let path = file.path().to_str().ok_or("invalid carried path")?;
        let content = if path == "node/control.py" {
            erpc_chain_bitcoin::CONTROLLER.as_bytes()
        } else {
            file.contents()
        };
        bundle
            .add(path, content.to_vec())
            .map_err(|e| e.to_string())?;
    }
    for child in dir.dirs() {
        add_templates(child, bundle)?;
    }
    Ok(())
}

pub(super) fn play(
    node: &BitcoinRpc,
    network: Network,
    phase: &str,
    release: &Authenticated,
    session: &Session,
    target: &Target,
    say: &Say,
) -> Result<String, String> {
    let retention = storage(node)?;
    let version = &release.pin.version;
    let platform = release.pin.platform;
    let request = if phase == "init" {
        request(node, network, "prepare")?
    } else {
        let before = control(session, node, network, "status")?;
        let request = deployment_request(node, network, &before)?;
        control_request(session, &request)?;
        request
    };
    let variables = json!({"ansible_connection":"local","btc_version":version.as_str(),"btc_platform":platform.target(),"btc_archive":platform.archive(version),"btc_archive_url":release::archive_url(version,platform),"btc_sha256":release.pin.sha256,"btc_request":request,"btc_config":retention.config(network).map_err(str::to_owned)?,"btc_phase":phase});
    let mut bundle = Bundle::new();
    add_templates(&erpc_chain_bitcoin::TEMPLATES, &mut bundle)?;
    bundle
        .add(
            "inventory.yml",
            json!({"all":{"hosts":{node.name.clone():variables}}})
                .to_string()
                .into_bytes(),
        )
        .map_err(|e| e.to_string())?;
    bundle
        .add("node/SHA256SUMS", release.manifest.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add(
            "node/SHA256SUMS.asc",
            release.signatures.as_bytes().to_vec(),
        )
        .map_err(|e| e.to_string())?;
    let built = bundle.finish().map_err(|e| e.to_string())?;
    let run =
        erpc_ops::run::start(session, &built, "node/deploy.yml").map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Repeat init or deploy using the stored desired release",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Bitcoin {phase} failed; data is preserved. Resume the same target with init/deploy (run {})",
            run.as_str()
        ));
    }
    Ok(run.as_str().into())
}

pub(super) async fn authenticated(
    node: &BitcoinRpc,
    wanted: Option<&str>,
) -> Result<Authenticated, String> {
    let version = Version::parse(wanted.unwrap_or(&node.version)).map_err(|e| e.to_string())?;
    if !version.at_least(&Version::parse(&node.version).map_err(|e| e.to_string())?) {
        return Err("Bitcoin database downgrade is not a valid plan".into());
    }
    let platform = Platform::parse(&node.platform).ok_or("invalid Bitcoin platform")?;
    let fetched = download::fetch(version, platform).await?;
    if wanted.is_none() && (fetched.pin.commit != node.commit || fetched.pin.sha256 != node.sha256)
    {
        return Err(
            "upstream tag or manifest differs from the stored release; refusing silent re-pin"
                .into(),
        );
    }
    Ok(fetched)
}

pub(super) async fn init(network: Network, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let (store, vault) = open(network, args)?;
    let name = one(args, "name").ok_or("init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    let existing = store
        .bitcoin_rpcs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name);
    let mut node = if let Some(node) = existing {
        if one(args, "host").is_some_and(|host| host != node.address)
            || one(args, "type").is_some_and(|kind| kind != node.storage)
            || args
                .try_get_one::<u64>("prune-mib")
                .ok()
                .flatten()
                .is_some_and(|size| *size != node.prune_mib)
            || one(args, "version")
                .is_some_and(|v| Version::parse(v).map_or(true, |v| v.as_str() != node.version))
        {
            return Err("init cannot change an owned host, retention or release; use update for a new release".into());
        }
        node
    } else {
        let address = one(args, "host").ok_or("new node requires --host")?;
        let port = args.get_one::<u16>("port").copied().unwrap_or(22);
        let key = common::host_key(address, port, None, one(args, "fingerprint"), say)?;
        let kind = one(args, "type").unwrap_or("full");
        let prune = args.try_get_one::<u64>("prune-mib").ok().flatten().copied();
        if kind == "full" && prune.is_some() {
            return Err("full transaction indexing cannot be combined with pruning".into());
        }
        BitcoinRpc {
            name: name.into(),
            address: address.into(),
            ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: port,
            host_key: key.to_openssh(),
            version: one(args, "version").unwrap_or(release::RECOMMENDED).into(),
            storage: kind.into(),
            prune_mib: if kind == "pruned" {
                prune.unwrap_or(10_240)
            } else {
                0
            },
            ..BitcoinRpc::default()
        }
    };
    storage(&node)?;
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = crate::node::host::facts(&session)?;
    let platform = host_check(&facts)?;
    let verified = if node.id.is_none() {
        download::fetch(
            Version::parse(&node.version).map_err(|e| e.to_string())?,
            platform,
        )
        .await?
    } else {
        authenticated(&node, None).await?
    };
    if verified.pin.platform != platform {
        return Err("host architecture differs from its stored release platform".into());
    }
    pin_node(&mut node, &verified);
    common::go_ahead(yes(args), "no Bitcoin host changed").map_err(|e| e.to_string())?;
    if node.id.is_none() {
        node = store.add_bitcoin_rpc(&node).map_err(|e| e.to_string())?;
    }
    common::save_vault(network.name(), &vault)?;
    node.last_run = play(&node, network, "init", &verified, &session, &target, say)?;
    node.last_result = "init ok".into();
    store.update_bitcoin_rpc(&node).map_err(|e| e.to_string())?;
    Ok(json!({"name":node.name,"network":network.name(),"state":"prepared","wallet_enabled":false}))
}

pub(super) fn readiness(
    network: Network,
    node: &BitcoinRpc,
    mut response: Value,
) -> Result<Value, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "invalid controller clock")?
        .as_secs();
    let health = erpc_chain_bitcoin::status::evaluate(network, storage(node)?, &response, now);
    response["readiness"] = serde_json::to_value(health).map_err(|_| "cannot encode readiness")?;
    Ok(response)
}

pub(super) async fn change(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    node: &mut BitcoinRpc,
    store: &Store<OpCli>,
    say: &Say,
) -> Result<Value, String> {
    let target = target(node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if let Some(result) = migration_action(verb, args, node, network, |request| {
        control_request(&session, request)
    })? {
        // Migration terminates the command without entering deployment.
        return Ok(result);
    }
    // Emergency cancellation is authenticated by the carried original-host
    // controller. It must not depend on RPC health, deployment capacity or a
    // successful status/facts call before attempting owned shutdown.
    if matches!(verb, "stop" | "destroy") {
        common::go_ahead(yes(args), "no Bitcoin service changed").map_err(|e| e.to_string())?;
        let response = control(&session, node, network, verb)?;
        node.last_result = format!("{verb} ok; data retained");
        *node = store.update_bitcoin_rpc(node).map_err(|e| e.to_string())?;
        return Ok(response);
    }
    let platform = host_check(&crate::node::host::facts(&session)?)?;
    if Platform::parse(&node.platform) != Some(platform) {
        return Err("host architecture differs from the stored release".into());
    }
    // Verify remote ownership BEFORE updating any desired inventory pin.
    let before = control(&session, node, network, "status")?;
    if before["phase"] == "installing" && !["deploy", "stop", "destroy"].contains(&verb) {
        return Err("resume deploy at the stored target before another operation".into());
    }
    match verb {
        "deploy" | "update" | "update-config" => {
            let verified = authenticated(
                node,
                if verb == "update" {
                    one(args, "version")
                } else {
                    None
                },
            )
            .await?;
            let stored_version = Version::parse(&node.version).map_err(|e| e.to_string())?;
            if !verified.pin.version.at_least(&stored_version) {
                return Err(
                    "Bitcoin database downgrades are refused before changing inventory".into(),
                );
            }
            if let Some(installed) = before["installed"]["version"].as_str()
                && !verified
                    .pin
                    .version
                    .at_least(&Version::parse(installed).map_err(|e| e.to_string())?)
            {
                return Err(
                    "requested release is older than the host's installed database owner".into(),
                );
            }
            common::go_ahead(yes(args), "no Bitcoin configuration changed")
                .map_err(|e| e.to_string())?;
            let mut wanted = node.clone();
            pin_node(&mut wanted, &verified);
            *node = store
                .update_bitcoin_rpc(&wanted)
                .map_err(|e| e.to_string())?;
            node.last_run = play(node, network, verb, &verified, &session, &target, say)?;
            node.last_result = format!("{verb} ok");
            *node = store.update_bitcoin_rpc(node).map_err(|e| e.to_string())?;
            readiness(network, node, control(&session, node, network, "status")?)
        }
        "start" | "restart" => {
            common::go_ahead(yes(args), "no Bitcoin service changed").map_err(|e| e.to_string())?;
            let mut desired = request(node, network, verb)?;
            if matches!(verb, "start" | "restart") {
                desired["generation"] = before["generation"].clone();
            }
            let response = control_request(&session, &desired)?;
            node.last_result = format!("{verb} ok; data retained");
            *node = store.update_bitcoin_rpc(node).map_err(|e| e.to_string())?;
            Ok(response)
        }
        _ => Err("unsupported Bitcoin mutation".into()),
    }
}
