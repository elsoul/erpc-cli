// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Network, OpCli, PolygonNode, PolygonValidator, Say, SecretString, Session, Store,
    Target, Value, access, advertise, bundle, common, control, credential, facts, flag, host_check,
    intent, inventory, json, one, open, original_signer, play, request, reserve_validator,
    reviewed, send_credential, send_secret_action, send_signer, stake_owner, target,
    validator_sentries, variables,
};

pub(super) fn initial_node(
    store: &Store<OpCli>,
    role: &str,
    network: &str,
    args: &ArgMatches,
    say: &Say,
) -> Result<PolygonNode, String> {
    let name = one(args, "name").ok_or("Polygon init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    let existing = store
        .polygon_nodes(role)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name);
    let node = if let Some(node) = existing {
        if one(args, "host").is_some_and(|v| v != node.address)
            || one(args, "l1-execution").is_some_and(|v| v != node.upstream_ref)
            || one(args, "advertise-ip").is_some_and(|v| v != node.advertise_ip)
        {
            return Err("init cannot retarget an owned Polygon host; use update-config for policy or credential rotation".into());
        }
        node
    } else {
        let host = one(args, "host").ok_or("new Polygon node requires --host")?;
        let port = args.get_one::<u16>("port").copied().unwrap_or(22);
        let key = common::host_key(host, port, None, one(args, "fingerprint"), say)?;
        PolygonNode {
            name: name.into(),
            address: host.into(),
            ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: port,
            host_key: key.to_openssh(),
            network: network.into(),
            role: role.into(),
            advertise_ip: advertise(
                one(args, "advertise-ip").ok_or("new Polygon node requires --advertise-ip")?,
            )?,
            upstream_ref: one(args, "l1-execution")
                .ok_or("new Polygon node requires --l1-execution")?
                .into(),
            profile: serde_json::to_value(Network::get(network)?)
                .map_err(|_| "cannot encode reviewed profile")?,
            rpc_allow: access(args, "rpc-allow", &[])?,
            management_allow: access(args, "management-allow", &[])?,
            monitoring_allow: access(args, "monitoring-allow", &[])?,
            ..PolygonNode::default()
        }
    };
    Ok(node)
}

pub(super) fn init(
    role: &str,
    network: &str,
    args: &ArgMatches,
    say: &Say,
) -> Result<Value, String> {
    let (store, vault) = open(network, args)?;
    let mut node = initial_node(&store, role, network, args, say)?;
    let public_validator = if role == "validator" {
        if let Some(authority) = node.validator.as_ref() {
            if one(args, "stake-owner").is_some() && stake_owner(args)? != authority.stake_owner {
                return Err("the external Polygon stake owner is immutable".into());
            }
            if args
                .try_get_many::<String>("sentry")
                .ok()
                .flatten()
                .is_some()
                && validator_sentries(args, &authority.sentries)? != authority.sentries
            {
                return Err("init cannot change sentries; use update-config".into());
            }
            None
        } else {
            Some((stake_owner(args)?, validator_sentries(args, &[])?))
        }
    } else {
        None
    };
    // Validate concealed schema before reserving the host; init never imports or rotates it.
    let _secret = credential(&common::op_runner()?, &node.upstream_ref)?;
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = facts(&session)?;
    host_check(&facts, network)?;
    if node.id.is_some() && node.architecture != facts.machine {
        return Err("stored Polygon architecture differs from host".into());
    }
    node.architecture.clone_from(&facts.machine);
    reviewed(&node)?;
    common::go_ahead(flag(args, "yes"), "no Polygon host changed").map_err(|e| e.to_string())?;
    let mut fresh_key = None;
    if node.id.is_none() {
        if let Some((stake_owner, sentries)) = public_validator {
            let key = erpc_wallet::evm::EvmKey::generate()
                .map_err(|_| "cannot generate a fresh dedicated Polygon signer")?;
            let signer = key.address().to_string().to_ascii_lowercase();
            if signer == stake_owner {
                return Err("hot signer must differ from the external stake owner".into());
            }
            fresh_key = Some(SecretString::from(key.secret_hex().to_string()));
            node.validator = Some(PolygonValidator {
                phase: "observing".into(),
                stake_owner,
                signer,
                creation: intent()?,
                original_ref: String::new(),
                original_ready: false,
                sentries,
            });
        }
        if role == "fullnode" {
            node = store.add_polygon_node(&node).map_err(|e| e.to_string())?;
        }
    }
    if role == "validator" {
        // Public binding read-back precedes original secret creation, and the
        // ready transition follows exact concealed-key read-back.
        node = reserve_validator(
            &store,
            &common::op_runner()?,
            &vault,
            node,
            fresh_key.as_ref(),
        )?;
    }
    // The stable item ID exists before constructing any remote ownership contract.
    let vars = variables(&node, Some(&facts), &intent()?, false)?;
    node.last_run = play(
        &session,
        &target,
        &bundle(&inventory(&node, &vars))?,
        "ansible/polygon/init.yml",
        say,
    )?
    .as_str()
    .into();
    if node.last_result.is_empty() {
        node.last_result = "initialized; deploy required".into();
    }
    store
        .update_polygon_node(&node)
        .map_err(|e| e.to_string())?;
    common::save_vault(network, &vault)?;
    Ok(
        json!({"name":node.name,"network":network,"initialized":true,"deployment":"explicit deploy required"}),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeploymentStep {
    Init,
    RestoreOriginal,
    AuthorizeActive,
    PersistTarget,
    Prepare,
    ImportParent,
    ImportSigner,
    FinalizeValidator,
    ApplyFirewall,
    ConfirmFirewall,
    Activate,
}

pub(super) fn deployment_steps(
    phase: Option<&str>,
    restore: bool,
    mut step: impl FnMut(DeploymentStep) -> Result<String, String>,
) -> Result<String, String> {
    if phase.is_some_and(|value| !["observing", "active"].contains(&value)) {
        return Err("unsupported Polygon validator phase".into());
    }
    step(DeploymentStep::Init)?;
    if restore && phase == Some("active") {
        step(DeploymentStep::RestoreOriginal)?;
    }
    if phase == Some("active") {
        step(DeploymentStep::AuthorizeActive)?;
    }
    step(DeploymentStep::PersistTarget)?;
    step(DeploymentStep::Prepare)?;
    step(DeploymentStep::ImportParent)?;
    if phase.is_some() {
        step(DeploymentStep::ImportSigner)?;
        step(DeploymentStep::FinalizeValidator)?;
    }
    step(DeploymentStep::ApplyFirewall)?;
    step(DeploymentStep::ConfirmFirewall)?;
    step(DeploymentStep::Activate)
}

pub(super) fn deploy(
    session: &Session,
    target: &Target,
    node: &mut PolygonNode,
    store: &Store<OpCli>,
    vault: &str,
    args: &ArgMatches,
    say: &Say,
) -> Result<String, String> {
    reviewed(node)?;
    let op = common::op_runner()?;
    let secret = credential(&op, &node.upstream_ref)?;
    let original = if node.role == "validator" {
        Some(original_signer(&op, node, vault, None)?)
    } else {
        None
    };
    let facts = facts(session)?;
    let vars = variables(node, Some(&facts), &intent()?, flag(args, "restore-keys"))?;
    let inventory = inventory(node, &vars);
    let built = bundle(&inventory)?;
    let mut body = request(node, "credential")?;
    for (key, variable) in [
        ("profile", "polygon_profile"),
        ("helpers", "polygon_helpers"),
        ("intent", "polygon_intent"),
    ] {
        body[key] = vars[variable].clone();
    }
    let phase = node.validator.as_ref().map(|value| value.phase.clone());
    let mut pending = None;
    let mut confirmed = None;
    deployment_steps(phase.as_deref(), flag(args, "restore-keys"), |step| {
        let play_name = match step {
            DeploymentStep::Init => Some("ansible/polygon/init.yml"),
            DeploymentStep::Prepare => Some("ansible/polygon/prepare.yml"),
            DeploymentStep::FinalizeValidator => Some("ansible/polygon/validator-finalize.yml"),
            _ => None,
        };
        if let Some(name) = play_name {
            return Ok(play(session, target, &built, name, say)?.as_str().into());
        }
        match step {
            DeploymentStep::RestoreOriginal => {
                let mut recovery = body.clone();
                recovery["action"] = json!("recover-original");
                control(session, &recovery)?;
            }
            DeploymentStep::PersistTarget => {
                *node = store
                    .update_polygon_node(node)
                    .map_err(|error| error.to_string())?;
            }
            DeploymentStep::AuthorizeActive => {
                let mut authorization = body.clone();
                authorization["action"] = json!("authorize-active");
                send_secret_action(session, &authorization, &secret)?;
            }
            DeploymentStep::ImportParent => send_credential(session, &body, &secret)?,
            DeploymentStep::ImportSigner => send_signer(
                session,
                &body,
                &original
                    .as_ref()
                    .ok_or("original Polygon signer is missing")?
                    .secret,
            )?,
            DeploymentStep::ApplyFirewall => {
                // Every original/credential read, download and native preparation
                // has completed before the bounded firewall transaction begins.
                pending = Some(play(
                    session,
                    target,
                    &built,
                    "ansible/polygon/firewall.yml",
                    say,
                )?);
            }
            DeploymentStep::ConfirmFirewall => {
                let run = pending
                    .as_ref()
                    .ok_or("no exact Polygon firewall candidate")?;
                let fresh = Session::open(target).map_err(|error| error.to_string())?;
                let mut confirmation = body.clone();
                confirmation["action"] = json!("confirm");
                confirmation["firewall"] = json!({"run":run.as_str(),"bundle":built.sha256});
                control(&fresh, &confirmation)?;
                confirmed = Some(bundle(&erpc_ops::firewall_inventory(
                    &inventory,
                    run,
                    &built.sha256,
                )?)?);
            }
            DeploymentStep::Activate => {
                return Ok(play(
                    session,
                    target,
                    confirmed
                        .as_ref()
                        .ok_or("Polygon firewall was not confirmed")?,
                    "ansible/polygon/activate.yml",
                    say,
                )?
                .as_str()
                .into());
            }
            _ => return Err("unsupported Polygon deployment step".into()),
        }
        Ok(String::new())
    })
}

pub(super) fn emit_json(value: &Value, stdout: &mut impl FnMut(&str)) {
    stdout(&value.to_string());
}
