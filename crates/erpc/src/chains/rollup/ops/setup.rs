// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Architecture, ArgMatches, OpCli, Prepared, Profile, RollupRpc, RunId, Say, Session, Store,
    Value, bundle, common, control, control_intent, facts, firewall, flag, follow, json, one,
    preflight, provision_upstreams, release, settings, snapshot, store, target,
};

pub(super) async fn init(profile: Profile, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let (store, vault) = store(profile, args)?;
    let name = one(args, "name").ok_or("init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    let existing = store
        .rollup_rpcs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|node| node.name == name);
    let mut node = if let Some(node) = existing {
        if one(args, "host").is_some_and(|v| v != node.address)
            || one(args, "type").is_some_and(|v| v != node.history)
            || one(args, "l1-upstreams").is_some_and(|v| v != node.upstream_ref)
            || one(args, "advertise-ip").is_some_and(|v| v != node.advertise_ip)
        {
            return Err(
                "init cannot retarget an existing follower; use update-config for mutable settings"
                    .into(),
            );
        }
        node
    } else {
        let address = one(args, "host").ok_or("new follower requires --host")?;
        let port = args.get_one::<u16>("port").copied().unwrap_or(22);
        let key = common::host_key(address, port, None, one(args, "fingerprint"), say)?;
        RollupRpc {
            name: name.into(),
            address: address.into(),
            ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: port,
            host_key: key.to_openssh(),
            family: profile.family.name().into(),
            network: profile.network.into(),
            history: one(args, "type").unwrap_or("full").into(),
            ..RollupRpc::default()
        }
    };
    let original = node.clone();
    settings(&mut node, args)?;
    if node.id.is_some() && original != node {
        return Err("init cannot change follower settings; use update-config".into());
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let before = preflight(&session, &node)?; // A failed other-network init cannot reserve authority.
    if node.id.is_some()
        && ["installed", "installing", "bootstrapping"]
            .contains(&before["phase"].as_str().unwrap_or_default())
    {
        return Ok(
            json!({"name":node.name,"family":node.family,"network":node.network,"phase":before["phase"],"unchanged":true}),
        );
    }
    let (facts, architecture) = facts(&session)?;
    if node.id.is_some() && bundle::architecture(&node)? != architecture {
        return Err("stored host architecture changed".into());
    }
    let prepared = if node.id.is_none() {
        snapshot::prepare(profile, node.history == "archive").await?
    } else {
        Prepared {
            pin: serde_json::from_value(node.bootstrap.clone())
                .map_err(|_| "invalid bootstrap pin")?,
            manifest: None,
        }
    };
    if node.id.is_none() {
        node.pair = serde_json::to_value(release::recommended(profile.family, architecture))
            .map_err(|_| "cannot encode reviewed pair")?;
        node.bootstrap =
            serde_json::to_value(&prepared.pin).map_err(|_| "cannot encode bootstrap pin")?;
    }
    common::go_ahead(flag(args, "yes"), "no follower host changed").map_err(|e| e.to_string())?;
    if node.id.is_none() {
        node = store.add_rollup_rpc(&node).map_err(|e| e.to_string())?;
    }
    common::save_vault(profile.network, &vault)?;
    let built = bundle::build(&node, profile, &facts, None, None, None)?;
    let run = follow(&session, &target, &built, "ansible/op/init.yml", say)?;
    node.last_run = run.as_str().into();
    node.last_result = "init ok".into();
    store.update_rollup_rpc(&node).map_err(|e| e.to_string())?;
    Ok(
        json!({"name":node.name,"family":node.family,"network":node.network,"phase":if before["owned"] == true { before["phase"].clone() } else { json!("prepared") },"services_started_by_init":false}),
    )
}

pub(super) fn no_downgrade(wanted: &Value, previous: &Value) -> Result<(), String> {
    fn version(value: &Value) -> Result<Vec<u16>, String> {
        let text = value.as_str().ok_or("stored client version missing")?;
        let numbers: Vec<u16> = text
            .split('.')
            .map(|p| {
                p.parse::<u16>()
                    .map_err(|_| "invalid client version".to_owned())
            })
            .collect::<Result<_, _>>()?;
        if numbers.len() != 3 {
            return Err("client version must have three numeric components".into());
        }
        Ok(numbers)
    }
    for role in ["execution", "consensus"] {
        if version(&wanted[role]["version"])? < version(&previous[role]["version"])? {
            return Err(
                "client/database downgrade refused before inventory or host changes".into(),
            );
        }
    }
    Ok(())
}

pub(super) async fn desired(
    verb: &str,
    profile: Profile,
    args: &ArgMatches,
    node: &RollupRpc,
    before: &Value,
    architecture: Architecture,
) -> Result<(RollupRpc, Option<Prepared>), String> {
    let mut wanted = node.clone();
    if verb == "update-config" {
        settings(&mut wanted, args)?;
    }
    if verb == "update" {
        wanted.pair = serde_json::to_value(release::recommended(profile.family, architecture))
            .map_err(|_| "cannot encode reviewed pair")?;
    }
    let prepared: Option<Prepared> = if before["phase"] == "prepared"
        || (before["phase"] == "retired" && before["pair"].is_null())
    {
        Some(snapshot::prepare(profile, wanted.history == "archive").await?)
    } else if before["bootstrap_done"] != true {
        Some(
            snapshot::resume(
                profile,
                wanted.history == "archive",
                serde_json::from_value(wanted.bootstrap.clone())
                    .map_err(|_| "invalid bootstrap pin")?,
            )
            .await?,
        )
    } else {
        None
    };
    if let Some(prepared) = &prepared {
        wanted.bootstrap =
            serde_json::to_value(&prepared.pin).map_err(|_| "cannot encode bootstrap source")?;
    }
    no_downgrade(&wanted.pair, &node.pair)?;
    if !before["pair"].is_null() {
        no_downgrade(&wanted.pair, &before["pair"])?;
    }
    if verb == "update-config" && !before["pair"].is_null() && wanted.pair != before["pair"] {
        return Err("resume the desired client pair with deploy before changing settings".into());
    }
    Ok((wanted, prepared))
}

pub(super) fn deployment_intent() -> Result<RunId, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "cannot create deployment intent")?;
    RunId::new(&format!("r-{:032x}", u128::from_be_bytes(bytes)))
        .map_err(|_| "cannot encode deployment intent".into())
}

pub(super) async fn deploy(
    verb: &str,
    profile: Profile,
    args: &ArgMatches,
    node: &mut RollupRpc,
    store: &Store<OpCli>,
    say: &Say,
) -> Result<Value, String> {
    let target = target(node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    preflight(&session, node)?;
    let mut before = control(&session, node, "status")?;
    if flag(args, "reset-bootstrap") {
        if before["bootstrap_done"] == true {
            return Err("completed databases cannot be reset by bootstrap recovery".into());
        }
        common::go_ahead(
            flag(args, "yes"),
            "incomplete bootstrap data was not quarantined",
        )
        .map_err(|e| e.to_string())?;
        let recovery = control(&session, node, "reset-bootstrap")?;
        say.line(&format!(
            "Incomplete bootstrap data retained at {}",
            recovery["quarantine"]
        ));
        before = control(&session, node, "status")?;
    }
    if before["phase"] == "resetting" {
        return Err("resume interrupted recovery with deploy --reset-bootstrap".into());
    }
    if before["phase"] == "bootstrapping" {
        if verb != "deploy" {
            return Err("resume the current bootstrap with start/deploy before changing clients or settings".into());
        }
        common::go_ahead(flag(args, "yes"), "bootstrap was not resumed")
            .map_err(|e| e.to_string())?;
        return control(&session, node, "start");
    }
    if before["phase"] == "installing" && verb != "deploy" {
        return Err("resume the stored installation with deploy before another change".into());
    }
    let (facts, architecture) = facts(&session)?;
    if architecture != bundle::architecture(node)? {
        return Err("host architecture differs from its inventory".into());
    }
    let (mut wanted, prepared) = desired(verb, profile, args, node, &before, architecture).await?;
    bundle::vars(
        &wanted,
        profile,
        &facts,
        prepared.as_ref().is_some_and(|p| p.manifest.is_some()),
    )?;
    common::go_ahead(flag(args, "yes"), "no follower configuration changed")
        .map_err(|e| e.to_string())?;
    wanted.last_result = format!("{verb} pending; desired pair may not be installed yet");
    *node = store
        .update_rollup_rpc(&wanted)
        .map_err(|e| e.to_string())?;
    let intent = deployment_intent()?;
    control_intent(&session, node, "authorize-deploy", Some(intent.as_str()))?;
    let receipt = firewall(
        node,
        profile,
        &facts,
        &session,
        &target,
        say,
        intent.as_str(),
    )?;
    provision_upstreams(&session, node, (&receipt.0, &receipt.1), intent.as_str())?;
    let built = bundle::build(
        node,
        profile,
        &facts,
        prepared.as_ref(),
        Some((&receipt.0, &receipt.1)),
        Some(intent.as_str()),
    )?;
    let run = follow(&session, &target, &built, "ansible/op/deploy.yml", say)?;
    node.last_run = run.as_str().into();
    node.last_result = format!("{verb} submitted; inspect readiness");
    *node = store.update_rollup_rpc(node).map_err(|e| e.to_string())?;
    control(&session, node, "status")
}
