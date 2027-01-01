// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, ExposeSecret, OpCli, OpRef, Phase, RemoteCommand, Say, SecretString, Session,
    Store, Target, Validator, Value, WalletStageDecision, WalletStagePermit, bundle, carried,
    carried_proof, common, custody, deploy, flag, intent, json, one, open, private_body, request,
    stage_wallet_with, target, validator, wallet_stage_request,
};

pub(super) fn stage_wallet(
    session: &Session,
    target: &Target,
    node: &Validator,
    vault: &str,
    intent: &str,
    args: &ArgMatches,
    say: &Say,
) -> Result<(), String> {
    let restore = flag(args, "restore-custody");
    let public = wallet_stage_request(node, intent, restore)?;
    stage_wallet_with(
        || {
            let (run, bundle, result) = carried_proof(session, target, &node.name, &public, say)?;
            if result.as_object().is_none_or(|fields| fields.len() != 6)
                || result["contract"] != public["contract"]
                || result["wallet"] != node.wallet
                || result["intent"] != intent
                || result["restore"].as_bool() != Some(restore)
            {
                return Err("original wallet staging authorization differs".into());
            }
            let needed = result["requires_import"]
                .as_bool()
                .ok_or("missing original wallet staging decision")?;
            let observing = result["observer_required"]
                .as_bool()
                .ok_or("missing original observer requirement")?;
            if observing {
                if needed {
                    return Err("conflicting custody staging decision".into());
                }
                return Ok(WalletStageDecision::ObserverRequired);
            }
            if !needed {
                return Ok(WalletStageDecision::Ready);
            }
            Ok(WalletStageDecision::Import(WalletStagePermit {
                run,
                bundle,
                helpers: bundle::helpers()?,
                request: validator::request_digest(&public)?,
            }))
        },
        || {
            // Only the host's no-history decision permits this non-financial
            // bootstrap. Its own transition guard independently rejects any
            // already activated signer. The public desired mode stays active.
            let mut observer = node.clone();
            observer.desired = Phase::Observing;
            deploy(session, target, &observer, args, vault, say).map(|_| ())
        },
        || original(node, vault, None),
        |permit, secret| {
            let mut private = public.clone();
            private["action"] = json!("wallet-stage-import");
            let body = private_body(private, secret)?;
            let result = session
                .run(
                    &RemoteCommand::NitroValidatorStage {
                        run: permit.run,
                        bundle: permit.bundle,
                        helpers: permit.helpers,
                        request: permit.request,
                    },
                    Some(body.expose_secret().as_bytes()),
                )
                .map_err(|_| "original root-encrypted wallet staging failed")?;
            let _stdout = zeroize::Zeroizing::new(result.stdout);
            let _stderr = zeroize::Zeroizing::new(result.stderr);
            Ok(())
        },
    )
}

pub(super) fn provider_stage_request(node: &Validator, intent: &str) -> Result<Value, String> {
    let mut public = request(node, "provider-stage-authorize")?;
    public["intent"] = json!(intent);
    Ok(public)
}

pub(super) fn stage_upstreams(
    session: &Session,
    target: &Target,
    node: &Validator,
    intent: &str,
    say: &Say,
) -> Result<(), String> {
    let public = provider_stage_request(node, intent)?;
    let (run, bundle, result) = carried_proof(session, target, &node.name, &public, say)?;
    if result.as_object().is_none_or(|fields| fields.len() != 3)
        || result["contract"] != public["contract"]
        || result["intent"] != intent
        || result["requires_import"] != true
    {
        return Err("original parent recovery authorization differs".into());
    }
    // Read provider material only after the original host has durably stopped.
    let upstream = crate::node::credentials::read_l1_upstream(
        &common::op_runner()?,
        &OpRef::parse(&node.upstreams_ref).map_err(|_| "invalid original parent reference")?,
    )?;
    let mut private = public.clone();
    private["action"] = json!("provider-stage-import");
    let body = private_body(private, upstream.secret())?;
    let output = session
        .run(
            &RemoteCommand::NitroValidatorStage {
                run,
                bundle,
                helpers: bundle::helpers()?,
                request: validator::request_digest(&public)?,
            },
            Some(body.expose_secret().as_bytes()),
        )
        .map_err(|_| "original stopped parent credential recovery failed")?;
    let _stdout = zeroize::Zeroizing::new(output.stdout);
    let _stderr = zeroize::Zeroizing::new(output.stderr);
    Ok(())
}

pub(super) fn account_binding<'a>(
    node: &'a Validator,
    vault: &'a str,
) -> Result<custody::Binding<'a>, String> {
    Ok(custody::Binding {
        vault,
        network: "mainnet",
        owner: node
            .id
            .as_deref()
            .ok_or("missing original inventory reservation")?,
        creation: &node.creation,
        address: &node.wallet,
    })
}

pub(super) fn original(
    node: &Validator,
    vault: &str,
    fresh: Option<&SecretString>,
) -> Result<custody::Original, String> {
    let value = custody::original(&common::op_runner()?, &account_binding(node, vault)?, fresh)?;
    if !node.signer_ref.is_empty() && node.signer_ref != value.reference {
        return Err("original concealed signer reference changed".into());
    }
    Ok(value)
}

pub(super) fn host_check(facts: &crate::node::host::Facts) -> Result<(), String> {
    if facts.os != "ubuntu 24.04"
        || facts.machine != "x86_64"
        || !facts.sudo
        || facts.mem_kb < 120 * 1024 * 1024
        || facts.cpus < 16
        || facts.ssh_port == 0
    {
        return Err("Arbitrum assertion validators require dedicated Ubuntu24.04 x86-64, 128GB RAM, 16 cores, sudo and an observed SSH listener".into());
    }
    Ok(())
}

pub(super) fn initialize(args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let (store, vault) = open(args)?;
    let name = one(args, "name").ok_or("init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|_| "invalid inventory name")?;
    let existing = store
        .arbitrum_validators()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|v| v.name == name);
    if let Some(node) = &existing
        && (one(args, "host").is_some_and(|v| v != node.address)
            || one(args, "l1-upstreams").is_some_and(|v| v != node.upstreams_ref))
    {
        return Err("init cannot retarget an original validator".into());
    }
    let address = existing
        .as_ref()
        .map(|v| v.address.as_str())
        .or(one(args, "host"))
        .ok_or("fresh init requires --host")?;
    let port = existing.as_ref().map_or_else(
        || args.get_one::<u16>("port").copied().unwrap_or(22),
        |v| v.ssh_port,
    );
    let user = existing.as_ref().map_or_else(
        || one(args, "user").unwrap_or("ubuntu"),
        |v| v.ssh_user.as_str(),
    );
    let key = if let Some(node) = &existing {
        node.host_key.clone()
    } else {
        common::host_key(address, port, None, one(args, "fingerprint"), say)?.to_openssh()
    };
    let target = target(address, user, port, &key, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    host_check(&crate::node::host::facts(&session)?)?;
    // A retry can have durable public custody before remote init exists. It
    // keeps that original contract and lets init verify/recover partial host
    // authority; only a new reservation uses the fresh empty-host preflight.
    let observed = if existing.is_none() {
        carried(&session, &target, name, &json!({"action":"preflight"}), say)?
    } else {
        Value::Null
    };
    common::go_ahead(
        flag(args, "yes"),
        "no validator inventory, key or host changed",
    )
    .map_err(|e| e.to_string())?;
    let mut node = custody_stage(
        existing,
        || reserve_pending(&store, name, args, &target, &observed),
        |node, fresh| original(node, &vault, fresh),
        |node| {
            store
                .update_arbitrum_validator(node)
                .map_err(|e| e.to_string())
        },
    )?;
    let result = carried(&session, &target, name, &request(&node, "init")?, say)?;
    node.last_result = "initialized; observing deployment required".into();
    store
        .update_arbitrum_validator(&node)
        .map_err(|e| e.to_string())?;
    common::save_vault("mainnet", &vault)?;
    Ok(result)
}

pub(super) fn custody_stage(
    existing: Option<Validator>,
    reserve: impl FnOnce() -> Result<(Validator, SecretString), String>,
    read: impl FnOnce(&Validator, Option<&SecretString>) -> Result<custody::Original, String>,
    save: impl FnOnce(&Validator) -> Result<Validator, String>,
) -> Result<Validator, String> {
    let (mut node, fresh) = if let Some(node) = existing {
        (node, None)
    } else {
        let (node, secret) = reserve()?;
        (node, Some(secret))
    };
    let original = read(&node, fresh.as_ref())?;
    if !node.signer_ref.is_empty() && node.signer_ref != original.reference {
        return Err("original signer reference changed".into());
    }
    node.signer_ref = original.reference;
    save(&node)
}

pub(super) fn reserve_pending(
    store: &Store<OpCli>,
    name: &str,
    args: &ArgMatches,
    target: &Target,
    observed: &Value,
) -> Result<(Validator, SecretString), String> {
    let reference = one(args, "l1-upstreams").ok_or("fresh init requires --l1-upstreams")?;
    OpRef::parse(reference)
        .map_err(|_| "parent credentials require an identifier-only reference")?;
    let keypair =
        erpc_wallet::evm::EvmKey::generate().map_err(|_| "fresh signer entropy unavailable")?;
    let wallet = keypair.address().to_string().to_lowercase();
    let secret = SecretString::from(keypair.secret_hex().to_string());
    let host_key = target.host_key.to_openssh();
    let node = Validator {
        id: None,
        item_version: 0,
        name: name.into(),
        address: target.host.clone(),
        ssh_user: target.user.clone(),
        ssh_port: target.port,
        host_binding: validator::host_binding(&target.host, &target.user, target.port, &host_key)?,
        host_key,
        data_uuid: observed["data_uuid"]
            .as_str()
            .ok_or("preflight omitted original data UUID")?
            .into(),
        wallet,
        creation: intent()?,
        signer_ref: String::new(),
        upstreams_ref: reference.into(),
        desired: Phase::Observing,
        management_allow: management(args, &[])?,
        last_run: String::new(),
        last_result: "custody-pending".into(),
    };
    Ok((
        store
            .add_arbitrum_validator(&node)
            .map_err(|e| e.to_string())?,
        secret,
    ))
}

pub(super) fn management(args: &ArgMatches, old: &[String]) -> Result<Vec<String>, String> {
    let values = args
        .try_get_many::<String>("management-allow")
        .ok()
        .flatten()
        .map_or_else(|| old.to_vec(), |v| v.cloned().collect());
    crate::node::host::allow_list("management", &values, false)
}
