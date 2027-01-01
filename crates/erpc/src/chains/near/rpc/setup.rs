// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn deploy(
    session: &Session,
    target: &Target,
    node: &NearRpc,
    network: Network,
    inventory: &str,
    say: &Say,
    args: &ArgMatches,
) -> Result<String, String> {
    // Artifact download and native identity initialization precede the short
    // firewall confirmation window. The host remains durably fenced meanwhile.
    play(session, target, inventory, "node/prepare.yml", say)?;
    if node.validator.is_some() {
        let vars: Value =
            serde_json::from_str(inventory).map_err(|_| "invalid public deployment variables")?;
        let intent = vars["all"]["hosts"][&node.name]["near_prepare"]["intent"]
            .as_str()
            .ok_or("missing deployment intent")?;
        import_validator(session, node, network, args, intent, false)?;
    }
    let prepared = bundle(inventory)?;
    let run =
        erpc_ops::run::start(session, &prepared, "node/firewall.yml").map_err(|e| e.to_string())?;
    let result = common::follow(target, &run, "Retry NEAR firewall preparation", say)?;
    if !result.ok() {
        return Err("NEAR firewall preparation failed; node remains fenced".into());
    }
    let fresh = Session::open(target).map_err(|e| e.to_string())?;
    control(&fresh, node, network, Action::Status)?;
    fresh
        .run(
            &RemoteCommand::NearFirewallConfirm {
                token: erpc_ssh::firewall::FirewallToken::new(run.clone(), &prepared.sha256)?,
            },
            None,
        )
        .map_err(|_| "NEAR firewall confirmation failed; wait for rollback before retrying")?;
    let confirmed = erpc_ops::firewall_inventory(inventory, &run, &prepared.sha256)?;
    play(session, target, &confirmed, "node/activate.yml", say)
}

pub(super) fn import_validator(
    session: &Session,
    node: &NearRpc,
    network: Network,
    args: &ArgMatches,
    intent: &str,
    restore: bool,
) -> Result<Value, String> {
    #[derive(serde::Serialize)]
    struct Import<'a> {
        key_file: &'a str,
        keys_unhosted: bool,
        restore: bool,
        intent: &'a str,
        policy_sha256: String,
    }
    let reservation = registration(node, network)?;
    let validator = node
        .validator
        .as_ref()
        .ok_or("validator metadata is missing")?;
    let reference = erpc_secret::OpRef::parse(&validator.key_ref)
        .map_err(|_| "invalid consensus key reference")?;
    let secret = crate::node::credentials::read_concealed(&common::op_runner()?, &reference)?;
    erpc_chain_near::validator::validate_key(
        &secret,
        &reservation.validator_account,
        &reservation.staking_public_key,
    )?;
    let request = Zeroizing::new(
        serde_json::to_string(&Import {
            key_file: secret.expose_secret(),
            keys_unhosted: args
                .try_get_one::<bool>("keys-unhosted")
                .ok()
                .flatten()
                .copied()
                .unwrap_or(false),
            restore,
            intent,
            policy_sha256: policy(node)?,
        })
        .map_err(|_| "cannot encode consensus import")?,
    );
    let output = session
        .run(
            &RemoteCommand::NearControl {
                action: Action::ImportValidator,
                contract: contract(node, network)?,
            },
            Some(request.as_bytes()),
        )
        .map_err(|_| "consensus import refused; original custody and deployment fences remain")?;
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "invalid public consensus import response".into())
}

pub(super) fn registration_action(
    session: &Session,
    node: &NearRpc,
    network: Network,
    args: &ArgMatches,
) -> Result<Value, String> {
    let reservation = registration(node, network)?;
    match one(args, "action") {
        Some("restore-key") => {
            common::go_ahead(yes(args), "validator key was not restored")
                .map_err(|e| e.to_string())?;
            import_validator(session, node, network, args, "", true)
        }
        Some("status") => control(session, node, network, Action::Registration),
        Some("validate") => control(session, node, network, Action::ValidateRegistration),
        Some("prepare") => {
            let observed = control(session, node, network, Action::ValidateRegistration)?;
            let step = one(args, "step").ok_or("prepare requires an explicit --step")?;
            reservation.prepare_observed(step, one(args, "amount-yocto"), &observed)
        }
        _ => Err("unsupported read-only registration or explicit restoration action".into()),
    }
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
    let existing = store
        .near_nodes(validator)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name);
    let mut node = if let Some(node) = existing {
        if one(args, "host").is_some_and(|v| v != node.address) {
            return Err("init cannot retarget an owned NEAR host".into());
        }
        node
    } else {
        let host = one(args, "host").ok_or("new node requires --host")?;
        let port = args.get_one::<u16>("port").copied().unwrap_or(22);
        let key = common::host_key(host, port, None, one(args, "fingerprint"), say)?;
        NearRpc {
            name: name.into(),
            address: host.into(),
            ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: port,
            host_key: key.to_openssh(),
            version: network.version.into(),
            commit: network.commit.into(),
            platform: "x86_64".into(),
            management_allow: ranges(args, "management-allow", &[])?,
            rpc_allow: ranges(args, "rpc-allow", &[])?,
            metrics_allow: ranges(args, "metrics-allow", &[])?,
            validator: if validator {
                Some(Validator {
                    account_id: one(args, "validator-account")
                        .ok_or("validator init requires --validator-account")?
                        .into(),
                    owner_account: one(args, "owner-account")
                        .ok_or("validator init requires --owner-account")?
                        .into(),
                    public_key: one(args, "staking-public-key")
                        .ok_or("validator init requires --staking-public-key")?
                        .into(),
                    key_ref: one(args, "validator-key")
                        .ok_or("validator init requires --validator-key op:// reference")?
                        .into(),
                    commission_basis_points: *args
                        .get_one::<u16>("commission-bps")
                        .ok_or("validator init requires explicit --commission-bps")?,
                })
            } else {
                None
            },
            ..NearRpc::default()
        }
    };
    if node.validator.is_some() {
        registration(&node, network)?;
        if !node.rpc_allow.is_empty() {
            return Err("dedicated validators keep RPC on loopback".into());
        }
        erpc_secret::OpRef::parse(&node.validator.as_ref().ok_or("missing validator")?.key_ref)
            .map_err(|_| "validator key requires an identifier-only 1Password reference")?;
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = crate::node::host::facts(&session)?;
    host_check(&facts, network, validator)?;
    common::go_ahead(yes(args), "no NEAR host changed").map_err(|e| e.to_string())?;
    if node.id.is_none() {
        node = store.add_near_rpc(&node).map_err(|e| e.to_string())?;
    }
    let inventory =
        json!({"all":{"hosts":{node.name.clone():variables(&node,network,&facts)?}}}).to_string();
    node.last_run = play(&session, &target, &inventory, "node/init.yml", say)?;
    node.last_result = "prepared; deploy required".into();
    store.update_near_rpc(&node).map_err(|e| e.to_string())?;
    common::save_vault(network.name, &vault)?;
    Ok(json!({"name":node.name,"network":network.name,"phase":"prepared"}))
}

pub(super) fn runtime_qualified(network: Network, observed: &Value) -> bool {
    let installed = &observed["installed"];
    installed["version"] == network.version
        && installed["commit"] == network.commit
        && installed["image"] == network.image
}

pub(super) fn observed_status(network: Network, mut observed: Value) -> Result<Value, String> {
    let qualified = runtime_qualified(network, &observed);
    let fields = observed
        .as_object_mut()
        .ok_or("invalid original NEAR status structure")?;
    fields.insert("release_qualified".into(), json!(qualified));
    fields.insert("qualified_version".into(), json!(network.version));
    if !qualified {
        fields.insert("ready".into(), json!(false));
        if fields.contains_key("producer_eligible") {
            fields.insert("producer_eligible".into(), json!(false));
        }
    }
    Ok(observed)
}
