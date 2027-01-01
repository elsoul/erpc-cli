// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Contract, HotMaterial, HyperliquidNode, Mode, Network, Say, Session, ValidatorNode,
    Value, common, import_key, inventory, json, material, required, rpc, settings,
};

pub(super) fn initial_record(
    network: Network,
    args: &ArgMatches,
    name: &str,
    previous: Option<&ValidatorNode>,
    key: &HotMaterial,
) -> Result<ValidatorNode, String> {
    let profile = network.profile()?;
    let node = if let Some(node) = previous {
        let identity = node
            .host
            .contract
            .validator
            .as_ref()
            .ok_or("missing original validator identity")?;
        for (flag, stored) in [
            ("host", node.host.address.as_str()),
            ("user", node.host.ssh_user.as_str()),
            ("public-ip", node.host.contract.public_ip.as_str()),
            ("validator-address", identity.validator.as_str()),
            ("max-hot-usdc", identity.max_hot_usdc.as_str()),
            ("hot-key-ref", node.hot_key_ref.as_str()),
        ] {
            if rpc::one(args, flag).is_some_and(|v| v != stored) {
                return Err("original validator host and custody contract are immutable".into());
            }
        }
        if args
            .get_one::<u16>("port")
            .is_some_and(|p| *p != node.host.ssh_port)
        {
            return Err("original SSH port cannot change".into());
        }
        node.clone()
    } else {
        if !rpc::flag(args, "keys-unhosted") {
            return Err(
                "first custody requires --keys-unhosted; never duplicate an operating signer"
                    .into(),
            );
        }
        ValidatorNode {
            host: HyperliquidNode {
                id: None,
                item_version: 0,
                name: name.into(),
                address: required(args, "host")?.into(),
                ssh_user: rpc::one(args, "user").unwrap_or("ubuntu").into(),
                ssh_port: args.get_one::<u16>("port").copied().unwrap_or(22),
                host_key: String::new(),
                contract: Contract {
                    owner: rpc::nonce()?,
                    network,
                    role: "validator".into(),
                    public_ip: required(args, "public-ip")?.into(),
                    validator: Some(
                        key.identity(
                            required(args, "validator-address")?,
                            required(args, "max-hot-usdc")?,
                        )
                        .map_err(str::to_owned)?,
                    ),
                },
                supervisor_sha256: profile["supervisor"]["sha256"]
                    .as_str()
                    .ok_or("invalid supervisor")?
                    .into(),
                signed_at: profile["supervisor"]["signed_at"]
                    .as_u64()
                    .ok_or("invalid signature time")?,
                rpc_allow: vec![],
                management_allow: vec![],
                last_run: String::new(),
                last_result: String::new(),
            },
            hot_key_ref: required(args, "hot-key-ref")?.into(),
            mode: Mode::Follower,
        }
    };
    Ok(node)
}

pub(super) fn init(network: Network, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let name = required(args, "name")?;
    let (store, vault) = rpc::open(network, args)?;
    let previous = store
        .hyperliquid_validators()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.host.name == name);
    let key = material(previous.as_ref().map_or_else(
        || required(args, "hot-key-ref"),
        |n| Ok(n.hot_key_ref.as_str()),
    )?)?;
    let mut node = initial_record(network, args, name, previous.as_ref(), &key)?;
    node.host.contract.validate()?;
    settings(&mut node, args)?;
    erpc_ssh::config::check_host(&node.host.address).map_err(|e| e.to_string())?;
    node.host.host_key = common::host_key(
        &node.host.address,
        node.host.ssh_port,
        previous.as_ref().map(|n| n.host.host_key.as_str()),
        rpc::one(args, "fingerprint"),
        say,
    )?
    .to_openssh();
    let target = rpc::target(&node.host, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = validator_facts(&session)?;
    common::go_ahead(
        rpc::flag(args, "yes"),
        "Hyperliquid validator host unchanged",
    )
    .map_err(|e| e.to_string())?;
    let vars = inventory(&node, &facts, &rpc::nonce()?)?;
    rpc::play(&session, &target, &vars, "preflight", say)?;
    node = if previous.is_some() {
        store.update_hyperliquid_validator(&node)
    } else {
        store.add_hyperliquid_validator(&node)
    }
    .map_err(|e| e.to_string())?;
    let (run, _) = rpc::play(&session, &target, &vars, "initialize", say)?;
    let imported = import_key(
        &session,
        &node,
        &key,
        false,
        rpc::flag(args, "keys-unhosted"),
    )?;
    node.host.last_run = run.as_str().into();
    node.host.last_result = "initialized; original hot custody imported".into();
    store
        .update_hyperliquid_validator(&node)
        .map_err(|e| e.to_string())?;
    common::save_vault(network.name(), &vault)?;
    Ok(
        json!({"name":name,"role":"validator","network":network.name(),"mode":"follower","started":false,"custody":imported}),
    )
}

pub(super) fn validator_facts(session: &Session) -> Result<crate::node::host::Facts, String> {
    let facts = rpc::facts(session)?;
    if facts.cpus < 32 {
        return Err(
            "Hyperliquid validator requires 32 CPU cores,128GB RAM and a1TB-class native volume"
                .into(),
        );
    }
    Ok(facts)
}

pub(super) fn amount(args: &ArgMatches) -> Result<u64, String> {
    let text = required(args, "amount-wei")?;
    if text.is_empty()
        || text.len() > 20
        || !text.bytes().all(|b| b.is_ascii_digit())
        || text.starts_with('0')
    {
        return Err("amount-wei must be an explicit positive canonical integer".into());
    }
    text.parse::<u64>()
        .map_err(|_| "amount-wei exceeds the native unsigned bound".into())
}

pub(super) fn validate_plan(args: &ArgMatches) -> Result<(), String> {
    let step = rpc::one(args, "step");
    let financial = step.is_some_and(|value| {
        ["register", "deposit", "delegate", "undelegate", "withdraw"].contains(&value)
    });
    if financial {
        amount(args)?;
    } else if rpc::one(args, "amount-wei").is_some() {
        return Err("this action does not accept an amount".into());
    }
    if step == Some("register") {
        let name = required(args, "validator-name")?;
        let description = required(args, "description")?;
        if name.is_empty()
            || name.len() > 64
            || description.len() > 1024
            || name
                .chars()
                .chain(description.chars())
                .any(char::is_control)
        {
            return Err("bounded printable validator name and description required".into());
        }
    } else if rpc::one(args, "validator-name").is_some() || rpc::one(args, "description").is_some()
    {
        return Err("public profile fields belong only to --step register".into());
    }
    Ok(())
}

pub(super) fn unsigned_plan(node: &ValidatorNode, args: &ArgMatches) -> Result<Value, String> {
    validate_plan(args)?;
    let identity = node
        .host
        .contract
        .validator
        .as_ref()
        .ok_or("missing original validator identity")?;
    let step = required(args, "step")?;
    let mut result = json!({"step":step,"network":node.host.contract.network.name(),"validator":identity.validator,
        "signer":identity.signer,"signing_authority":if ["jail","unjail"].contains(&step){"dedicated consensus signer"}else{"external validator/funds wallet"},
        "signed":false,"submitted":false,"source":"https://github.com/hyperliquid-dex/node/blob/405cc08b17a727ee51b0f9128918955a84439915/README.md",
        "execution":"External signing workstation only; ERPC never reads the cold key or submits this action"});
    let tokens = match step {
        "register" => {
            let name = required(args, "validator-name")?;
            let description = required(args, "description")?;
            result["unsigned_action"] = json!({"type":"CValidatorAction","register":{"profile":{"node_ip":{"Ip":node.host.contract.public_ip},
                "signer":identity.signer,"name":name,"description":description},"initial_wei":amount(args)?}});
            vec![
                "send-signed-action".to_owned(),
                result["unsigned_action"].to_string(),
            ]
        }
        "jail" | "unjail" => {
            let mut action = json!({"type":"CSignerAction"});
            action[if step == "jail" {
                "jailSelf"
            } else {
                "unjailSelf"
            }] = Value::Null;
            result["unsigned_action"] = action;
            vec![
                "send-signed-action".to_owned(),
                result["unsigned_action"].to_string(),
            ]
        }
        "deposit" => vec!["staking-deposit".into(), amount(args)?.to_string()],
        "withdraw" => vec!["staking-withdrawal".into(), amount(args)?.to_string()],
        "delegate" | "undelegate" => {
            let mut tokens = vec![
                "delegate".into(),
                identity.validator.clone(),
                amount(args)?.to_string(),
            ];
            if step == "undelegate" {
                tokens.push("--undelegate".into());
            }
            tokens
        }
        _ => return Err("unsupported external validator action".into()),
    };
    result["native_subcommand_arguments"] = json!(tokens);
    result["native_chain"] = json!(if node.host.contract.network == Network::Mainnet {
        "Mainnet"
    } else {
        "Testnet"
    });
    result["operator_checks"] = json!([
        "Use the externally selected original authority and current public registration state",
        "Registration is initially jailed; first inspect synchronized native consensus output before external unjail",
        "Before planned shutdown, externally jail and wait to leave the active set; emergency local stop remains available",
        "Amounts and current staking/admission rules require external confirmation; this plan never reserves funds"
    ]);
    Ok(result)
}
