// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, HostCommand, MonadNode, OpCli, Outcome, PathBuf, Registration, RemoteCommand, Role,
    Say, Session, Store, Target, Value, common, control, facts, flag, import, init, inventory,
    json, material, new_intent, one, open, pin, play, recovery_inventory, request, settings,
    target,
};

pub(super) fn handle_monad_registration(
    verb: &str,
    role: &str,
    session: &Session,
    node: &MonadNode,
    args: &ArgMatches,
) -> Result<Value, String> {
    if role != "validator" {
        return Err("registration requires validator role".into());
    }
    if control(session, &request(node, "status"))?["ready"] != true {
        return Err(
            "registration preparation requires a fresh synchronized node on the reserved network"
                .into(),
        );
    }
    control(session, &request(node, "check-identity"))?;
    if verb == "prepare-registration" {
        control(session, &request(node, "registration-preflight"))?;
    }
    let intent = if verb == "prepare-registration" {
        Registration {
            contract: node.contract.clone(),
            stake_wei: one(args, "stake-wei")
                .ok_or("explicit stake wei required")?
                .into(),
            commission: *args
                .get_one::<u64>("commission")
                .ok_or("explicit commission required")?,
        }
    } else {
        let path = args
            .get_one::<PathBuf>("file")
            .ok_or("registration file required")?;
        if std::fs::metadata(path)
            .map_err(|_| "cannot inspect registration file")?
            .len()
            > 16384
        {
            return Err("registration file exceeds limit".into());
        }
        let value: Value = serde_json::from_slice(
            &std::fs::read(path).map_err(|_| "cannot read registration file")?,
        )
        .map_err(|_| "invalid public registration file")?;
        Registration::parse_prepared(value)?
    };
    if intent.contract != node.contract {
        return Err("registration does not match this node/role/network".into());
    }
    intent.review()
}

pub(super) fn deploy_monad_release(
    verb: &str,
    (session, target, store): (&Session, &Target, &Store<OpCli>),
    mut node: MonadNode,
    compiled: &Value,
    args: &ArgMatches,
    say: &Say,
) -> Result<Value, String> {
    let selected = compiled["version"].as_str().ok_or("invalid catalog")?;
    if node.version == selected
        && (node.consensus_commit != compiled["consensus_commit"]
            || node.execution_commit != compiled["execution_commit"])
    {
        return Err("same-version native source substitution is refused".into());
    }
    let version_parts = |value: &str| {
        value
            .split('.')
            .map(str::parse::<u16>)
            .collect::<Result<Vec<_>, _>>()
    };
    if version_parts(selected).map_err(|_| "invalid catalog version")?
        < version_parts(&node.version).map_err(|_| "invalid stored version")?
    {
        return Err("native downgrade is refused".into());
    }
    if verb != "update" && node.version != selected {
        return Err(
            "this CLI has a newer qualified release; choose update --version explicitly".into(),
        );
    }
    let f = facts(session)?;
    let secret = material(&node)?;
    let intent = new_intent()?;
    let mut authorize = request(&node, "authorize");
    authorize["intent"] = json!(intent);
    authorize["target"] = compiled.clone();
    control(session, &authorize)?;
    let vars = inventory(&node, &f, &intent, false, flag(args, "initialize-device"))?;
    play(session, target, &vars, "prepare", say)?;
    import(session, &node, &secret, &intent, false)?;
    let (fw, digest) = play(session, target, &vars, "firewall", say)?;
    let fresh = Session::open(target).map_err(|e| e.to_string())?;
    let mut confirm = request(&node, "firewall-confirm");
    confirm["intent"] = json!(intent);
    confirm["run"] = json!(fw.as_str());
    confirm["bundle"] = json!(digest);
    control(&fresh, &confirm)?;
    let confirmed = erpc_ops::firewall_inventory(&vars, &fw, &digest)?;
    let (run, _) = play(&fresh, target, &confirmed, "activate", say)?;
    node.version = compiled["version"]
        .as_str()
        .ok_or("invalid catalog")?
        .into();
    node.consensus_commit = compiled["consensus_commit"]
        .as_str()
        .ok_or("invalid catalog")?
        .into();
    node.execution_commit = compiled["execution_commit"]
        .as_str()
        .ok_or("invalid catalog")?
        .into();
    node.last_run = run.as_str().into();
    node.last_result = format!("{verb} completed; synchronization observed separately");
    store.update_monad_node(&node).map_err(|e| e.to_string())?;
    control(&fresh, &request(&node, "status"))
}

pub(super) fn operation(
    verb: &str,
    network: &str,
    role: &str,
    args: &ArgMatches,
    json_out: bool,
) -> Result<Value, String> {
    let say = Say { quiet: json_out };
    if verb == "init" {
        return init(network, role, args, &say);
    }
    let (store, _) = open(network, args)?;
    let nodes = store.monad_nodes(role).map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(
            json!({"nodes":nodes.iter().map(|n|json!({"name":n.name,"network":network,"role":role,"version":n.version,"public_keys":{"secp":n.contract.secp,"bls":n.contract.bls},"last_result":n.last_result})).collect::<Vec<_>>()}),
        );
    }
    let name = one(args, "name").ok_or("pass --name <inventory node>")?;
    let mut node = nodes
        .into_iter()
        .find(|n| n.name == name)
        .ok_or("Monad node is not initialized in this network/role scope")?;
    node.contract.validate()?;
    settings(&mut node, args)?;
    let compiled = pin()?;
    if ["update", "plan"].contains(&verb)
        && one(args, "version").is_some_and(|v| Some(v) != compiled["version"].as_str())
    {
        return Err("version is not in this CLI's reviewed native catalog".into());
    }
    if verb == "plan" {
        return Ok(
            json!({"contract":node.contract,"current_version":node.version,"qualified_target":compiled,"change":one(args,"change").unwrap_or("deploy"),"device":"preserve; explicit first initialization only", "financial_signing":"external", "rpc_allow":node.rpc_allow,"monitoring_allow":node.monitoring_allow,"changed":false}),
        );
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "logs" {
        let command = RemoteCommand::Monad(HostCommand::Logs {
            owner: erpc_ssh::monad::Owner::new(&node.contract.owner)?,
            lines: args.get_one::<u32>("lines").copied().unwrap_or(100),
            follow: flag(args, "follow"),
        });
        session
            .stream(&command, &mut |stream, line| {
                if json_out {
                    crate::print_line(
                        &json!({"journal":line,"stream":match stream{erpc_ssh::Stream::Stdout=>"stdout",erpc_ssh::Stream::Stderr=>"stderr"}})
                            .to_string(),
                    );
                } else {
                    say.line(line);
                }
            })
            .map_err(|e| e.to_string())?;
        return Ok(json!({"status":"journal ended"}));
    }
    if ["status", "check-identity", "registration-status"].contains(&verb) {
        let mut value = request(&node, verb);
        if verb == "registration-status" {
            value["validator_id"] = json!(
                *args
                    .get_one::<u64>("validator-id")
                    .ok_or("validator ID required")?
            );
        }
        return control(&session, &value);
    }
    if ["prepare-registration", "validate-registration"].contains(&verb) {
        return handle_monad_registration(verb, role, &session, &node, args);
    }
    common::go_ahead(flag(args, "yes"), "Monad host unchanged").map_err(|e| e.to_string())?;
    if verb == "recover-data-filesystem" {
        let vars = recovery_inventory(
            &node.name,
            &node.contract,
            one(args, "original-uuid").ok_or("original filesystem UUID is required")?,
        )?;
        let (run, _) = play(&session, &target, &vars, "recover-data-filesystem", &say)?;
        return Ok(
            json!({"filesystem_identity_upgraded":true,"stopped":true,"history_preserved":true,"next_action":"resume original init if incomplete, otherwise deploy the qualified controller before starting","run":run.as_str()}),
        );
    }
    if ["start", "stop", "restart", "destroy", "recover-device"].contains(&verb) {
        return control(&session, &request(&node, verb));
    }
    if verb == "identity-restore" {
        let key = material(&node)?;
        return import(&session, &node, &key, "", true);
    }
    if !["deploy", "update", "update-config"].contains(&verb) {
        return Err("unsupported Monad operation".into());
    }
    deploy_monad_release(
        verb,
        (&session, &target, &store),
        node,
        &compiled,
        args,
        &say,
    )
}

pub(crate) fn run(
    role: Role,
    verb: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
) -> Outcome {
    let Some(network) = network.filter(|n| ["mainnet", "testnet"].contains(n)) else {
        return Outcome::Usage("Monad requires explicit mainnet or testnet".into());
    };
    let role = if role == Role::Validator {
        "validator"
    } else {
        "rpc"
    };
    match operation(verb, network, role, args, json_out) {
        Ok(value) => {
            let text = if json_out {
                crate::print_line(&value.to_string());
                String::new()
            } else {
                serde_json::to_string_pretty(&value).unwrap_or_default()
            };
            if verb == "status" && value["ready"] != true {
                Outcome::Problems(text)
            } else {
                Outcome::Done(text)
            }
        }
        Err(message) => Outcome::Failed(message),
    }
}
