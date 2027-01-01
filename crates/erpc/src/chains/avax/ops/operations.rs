// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, ArgMatches, AvaxNode, CliError, ExposeSecret, IdentityAction, Network, OpCli, PathBuf,
    RemoteCommand, Role, Say, SecretString, Session, Store, Target, Value, allow_lists, backup,
    checked_output, common, contract, facts, flag, identity, init, json, json_journal,
    mutator_preflight, observation, one, pin, play, read_registration, registration, release,
    run_play, set_pin, status, target, verify_contract,
};

pub(super) struct AvaxExec<'a> {
    pub(super) session: &'a Session,
    pub(super) target: &'a Target,
    pub(super) store: &'a Store<OpCli>,
    pub(super) sub: &'a ArgMatches,
    pub(super) say: &'a Say,
    pub(super) net: Network,
}

pub(super) fn handle_avax_immediate_verb(
    verb: &str,
    ctx: &AvaxExec<'_>,
    node: &mut AvaxNode,
    json_out: bool,
) -> Result<Option<Value>, CliError> {
    if verb == "logs" {
        let command = RemoteCommand::AvaxLogs {
            lines: ctx.sub.get_one::<u32>("lines").copied().unwrap_or(100),
            follow: flag(ctx.sub, "follow"),
        };
        ctx.session
            .stream(&command, &mut |stream, line| {
                if json_out {
                    crate::print_json(&json_journal(line, stream));
                } else {
                    println!("{line}");
                }
            })
            .map_err(|e| e.to_string())?;
        return Ok(Some(json!({"status":"logs ended"})));
    }
    if verb == "identity-restore" {
        if node.node_id.is_empty() {
            return Err("no pinned identity to restore".into());
        }
        ctx.say.line("Restore the pinned identity on this host only; AvalancheGo must already be stopped. Existing different identity files will not be overwritten.");
        common::go_ahead(flag(ctx.sub, "yes"), "identity was not restored")?;
        let secret = ctx
            .store
            .avax_identity_backup(node)
            .map_err(|_| "identity backup unavailable")?;
        let input = SecretString::from(format!(
            "{{\"expected_hashes\":{},\"bundle\":{}}}",
            node.identity_hashes,
            secret.expose_secret()
        ));
        ctx.session
            .run(
                &RemoteCommand::AvaxIdentity {
                    action: IdentityAction::Restore,
                    contract: contract(node)?,
                },
                Some(input.expose_secret().as_bytes()),
            )
            .map_err(|_| "identity recovery refused; host must be stopped and backup must match")?;
        return Ok(Some(
            json!({"status":"identity restored","service":"stopped","node_id":node.node_id}),
        ));
    }
    if ["stop", "destroy"].contains(&verb) {
        ctx.say.line(&format!(
            "{verb} Avalanche node {} on {}; preserve identity, inventory and ingress policy{}",
            node.name,
            node.network,
            if flag(ctx.sub, "purge-data") {
                "; explicitly delete only its verified database and logs"
            } else {
                ""
            }
        ));
        common::go_ahead(flag(ctx.sub, "yes"), "nothing changed")?;
        let inventory = json!({"all":{"hosts":{node.name.clone():{
            "ansible_connection":"local","avax_owner":contract(node)?.owner_label().ok_or("missing inventory owner")?,"avax_network":node.network,"avax_type":node.rpc_type,
            "avax_validator":node.validator,"avax_purge_data":flag(ctx.sub,"purge-data")
        }}}});
        let path = if verb == "stop" {
            "ansible/avax/stop.yml"
        } else {
            "ansible/avax/destroy.yml"
        };
        let (run, _) = run_play(
            ctx.session,
            ctx.target,
            &inventory.to_string(),
            path,
            ctx.say,
        )?;
        node.last_run = run.as_str().into();
        node.last_result = format!("{verb} completed; identity retained");
        ctx.store
            .update_avax_node(node)
            .map_err(|e| e.to_string())?;
        return Ok(Some(
            json!({"status":verb,"identity_preserved":true,"run":run.as_str()}),
        ));
    }
    Ok(None)
}

pub(super) fn handle_avax_observed_verb(
    verb: &str,
    ctx: &AvaxExec<'_>,
    node: &mut AvaxNode,
    s: &Value,
) -> Result<Option<Value>, CliError> {
    if verb == "status" {
        let mut report = observation(node, ctx.net, s);
        if let Some(path) = ctx
            .sub
            .try_get_one::<PathBuf>("registration")
            .ok()
            .flatten()
        {
            let prepared = read_registration(path)?;
            if prepared.network != ctx.net
                || prepared.node_id != node.node_id
                || prepared.node_pop != node.node_pop
            {
                return Err("registration file does not match this node".into());
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "system clock invalid")?
                .as_secs();
            report["validator_state"] = json!(status::validator_state(
                s,
                &node.node_id,
                Some(prepared.end),
                now
            ));
            report["intended_end"] = json!(prepared.end);
            report["seconds_to_intended_end"] = json!(prepared.end.saturating_sub(now));
        }
        return Ok(Some(report));
    }
    if ["prepare-registration", "validate-registration"].contains(&verb) {
        return registration(ctx.session, node, ctx.net, s, ctx.sub, verb).map(Some);
    }
    if verb == "identity-backup" {
        identity(ctx.session, node, s)?;
        common::go_ahead(flag(ctx.sub, "yes"), "identity not backed up")?;
        *node = ctx
            .store
            .update_avax_node(node)
            .map_err(|e| e.to_string())?;
        backup(ctx.session, ctx.store, node)?;
        return Ok(Some(
            json!({"status":"identity backed up and read back","node_id":node.node_id}),
        ));
    }
    if ["start", "stop", "restart"].contains(&verb) {
        ctx.say.line(&format!(
            "{verb} AvalancheGo and its gateway on {} ({}); validator state: {}. Interrupting an active validator can reduce rewards.",
            node.name,
            ctx.net.name(),
            status::validator_state(s, &node.node_id, None, 0)
        ));
        common::go_ahead(flag(ctx.sub, "yes"), "services unchanged")?;
        let action = match verb {
            "start" => Action::Start,
            "stop" => Action::Stop,
            _ => Action::Restart,
        };
        ctx.session
            .run(
                &RemoteCommand::AvaxService {
                    action,
                    contract: contract(node)?,
                },
                None,
            )
            .map_err(|e| e.to_string())?;
        return Ok(Some(
            json!({"status":"service command completed","action":verb,"registration_changed":false}),
        ));
    }
    Ok(None)
}

pub(super) async fn execute_avax_play_or_plan(
    verb: &str,
    ctx: &AvaxExec<'_>,
    mut node: AvaxNode,
    s: &Value,
) -> Result<Value, CliError> {
    let f = facts(ctx.session)?;
    let phase = if verb == "plan" {
        one(ctx.sub, "change").unwrap_or_else(|| "deploy".into())
    } else {
        verb.into()
    };
    if phase == "update" {
        let tag = one(ctx.sub, "version")
            .ok_or("update requires --version; upgrades never follow latest automatically")?;
        let candidate = release::resolve(&tag, &node.arch).await?;
        release::update_allowed(&pin(&node), &candidate)?;
        set_pin(&mut node, candidate);
    }
    if verb == "plan" {
        return Ok(
            json!({"change":phase,"node":node.name,"network":node.network,"release":pin(&node),"history":node.rpc_type,"rpc_allow":node.rpc_allow,"monitoring_allow":node.monitoring_allow,"identity":if node.node_id.is_empty(){"generate once on first deploy"}else{"verify and preserve"},"registration":"external; not submitted","current":s,"changed":false}),
        );
    }
    ctx.say.line(&format!(
        "{verb} {} on {} using {}; identity preserved, RPC allowed {:?}, metrics allowed {:?}{}",
        node.name,
        ctx.net.name(),
        node.version,
        node.rpc_allow,
        node.monitoring_allow,
        if flag(ctx.sub, "purge-data") {
            "; DELETE chain database and logs"
        } else {
            ""
        }
    ));
    if node.management_allow.is_empty() {
        ctx.say.line("SSH will be admitted only from the current controller; use a stable --management-allow range before its address changes.");
    }
    common::go_ahead(flag(ctx.sub, "yes"), "nothing changed")?;
    let phase = if verb == "update-config" {
        "config"
    } else {
        verb
    };
    node.last_result = format!("{phase} requested; completion unverified");
    node = ctx
        .store
        .update_avax_node(&node)
        .map_err(|e| e.to_string())?;
    let run = play(
        ctx.session,
        ctx.target,
        &node,
        &f,
        phase,
        flag(ctx.sub, "purge-data"),
        ctx.say,
    )?;
    if verb != "destroy" {
        let s = checked_output(ctx.session, &RemoteCommand::AvaxStatus)?;
        identity(ctx.session, &mut node, &s)?;
    }
    node.last_run = run;
    node.last_result = if verb == "destroy" {
        "destroyed; identity preserved"
    } else {
        "service installed; bootstrap/validation observed separately"
    }
    .into();
    node = ctx
        .store
        .update_avax_node(&node)
        .map_err(|e| e.to_string())?;
    if verb != "destroy" {
        node = backup(ctx.session, ctx.store, &node)?;
    }
    Ok(
        json!({"status":"ok","name":node.name,"node_id":node.node_id,"run":node.last_run,"result":node.last_result,"registration_submitted":false}),
    )
}

pub(crate) async fn run(
    role: Role,
    verb: &str,
    sub: &ArgMatches,
    network: Option<&str>,
    name: Option<&str>,
    json_out: bool,
) -> Result<Value, CliError> {
    let net = Network::parse(network.ok_or("pass --network mainnet or fuji")?)
        .ok_or("unsupported Avalanche network")?;
    let say = Say { quiet: json_out };
    let vault = common::vault_for(
        net.name(),
        one(sub, "vault").as_deref(),
        "erpc r --chain avax init --network fuji --vault <vault>",
    )?;
    let runner = common::op_runner()?;
    let store = common::store(&runner, &vault, "avax", net.name())?;
    let nodes = store.avax_nodes().map_err(|e| e.to_string())?;
    let validator = role == Role::Validator;
    if verb == "list" {
        return Ok(
            json!({"network":net.name(),"nodes":nodes.iter().filter(|n|n.validator==validator).map(|n|json!({"name":n.name,"type":n.rpc_type,"validator":n.validator,"version":n.version,"node_id":n.node_id,"last_result":n.last_result})).collect::<Vec<_>>()}),
        );
    }
    let name = name.ok_or("pass --name <inventory node>")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    if verb == "init" {
        return init(&store, &nodes, &vault, net, name, validator, sub, &say).await;
    }
    let mut node = nodes
        .into_iter()
        .find(|n| n.name == name)
        .ok_or("node not found; run init first")?;
    if node.validator != validator {
        return Err("role mismatch: use the role recorded at init; RPC/node are aliases".into());
    }
    allow_lists(&mut node, sub)?;
    release::validate(&pin(&node))?;
    let target = target(&node, sub)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    mutator_preflight(&node, verb, || {
        verify_contract(&session, &node, ["stop", "destroy"].contains(&verb))
    })?;
    let ctx = AvaxExec {
        session: &session,
        target: &target,
        store: &store,
        sub,
        say: &say,
        net,
    };
    if let Some(done) = handle_avax_immediate_verb(verb, &ctx, &mut node, json_out)? {
        return Ok(done);
    }
    let s = checked_output(&session, &RemoteCommand::AvaxStatus)?;
    if let Some(done) = handle_avax_observed_verb(verb, &ctx, &mut node, &s)? {
        return Ok(done);
    }
    execute_avax_play_or_plan(verb, &ctx, node, &s).await
}
