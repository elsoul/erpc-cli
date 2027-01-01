// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Client, EthValidator, Facts, OpCli, Outcome, RemoteCommand, Say, Session, Store,
    Value, backup, common, connect, deployment_source, deposit_review, find, flag, import, init,
    journal_line, json, migrate, one, open, owner, pin, play, print, restore_backup, send,
    validator,
};

pub(super) async fn update_pins(
    node: &mut EthValidator,
    sub: &ArgMatches,
    facts: &Facts,
) -> Result<(), String> {
    let (version, commit, digest) = pin(
        Client::Reth,
        one(sub, "reth-version"),
        facts,
        Some(&node.node.reth_version),
    )
    .await?;
    node.node.reth_version = version;
    node.node.reth_commit = commit;
    node.node.reth_sha256 = digest;
    let (version, commit, digest) = pin(
        Client::Lighthouse,
        one(sub, "lighthouse-version"),
        facts,
        Some(&node.node.lighthouse_version),
    )
    .await?;
    node.node.lighthouse_version = version;
    node.node.lighthouse_commit = commit;
    node.node.lighthouse_sha256 = digest;
    Ok(())
}

pub(super) fn service(
    verb: &str,
    node: &mut EthValidator,
    sub: &ArgMatches,
    network: validator::Network,
    session: &Session,
    store: &Store<OpCli>,
) -> Result<Value, String> {
    if ["start", "restart"].contains(&verb) {
        let owners = store.eth_validators().map_err(|e| e.to_string())?;
        if node.pubkey.is_empty()
            || node.state != "imported"
            || owners
                .iter()
                .filter(|v| v.pubkey == node.pubkey && v.state != "fenced")
                .count()
                != 1
        {
            return Err("signing requires one completed, unique managed owner; recover the import or migration first".into());
        }
    }
    common::go_ahead(flag(sub, "yes"), "no validator service changed")
        .map_err(|e| e.to_string())?;
    let result = send(
        session,
        node,
        network.name,
        &json!({"owner":owner(node)?,"action":verb}),
    )?;
    if verb == "destroy" {
        node.state = "fenced".into();
        store
            .update_eth_validator(node)
            .map_err(|e| e.to_string())?;
    }
    Ok(result)
}

pub(super) fn logs(session: &Session, sub: &ArgMatches, json_out: bool) -> Result<Value, String> {
    let log_output = Say { quiet: false };
    session
        .stream(
            &RemoteCommand::EthValidatorLogs {
                lines: sub.get_one::<u32>("lines").copied().unwrap_or(100),
                follow: flag(sub, "follow"),
            },
            &mut |_, line| journal_line(json_out, line, &log_output),
        )
        .map_err(|e| e.to_string())?;
    Ok(json!({"logs":"complete"}))
}

pub(super) fn recover(
    node: &EthValidator,
    network: &str,
    sub: &ArgMatches,
    session: &Session,
) -> Result<Option<Value>, String> {
    let Some(intent) = one(sub, "recover-cutover") else {
        return Ok(None);
    };
    if intent.len() != 32
        || !intent
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
    {
        return Err(
            "recovery requires the original 32-character lowercase hexadecimal intent from plan"
                .into(),
        );
    }
    common::go_ahead(flag(sub, "yes"), "no original deployment recovered")
        .map_err(|e| e.to_string())?;
    send(
        session,
        node,
        network,
        &json!({"owner":owner(node)?,"action":"recover","intent":intent}),
    )
    .map(Some)
}

pub(super) fn deployment_retry(
    node: &EthValidator,
    sub: &ArgMatches,
    verb: &str,
    observed: &Value,
) -> Result<bool, String> {
    let pending = &observed["pending"];
    if pending.is_null() {
        return Ok(false);
    }
    if observed["pending_current"] != true
        || pending["action"] != verb
        || pending["target"] != deployment_source(node, flag(sub, "renew-transport"))
        || one(sub, "fee-recipient").is_some_and(|value| {
            validator::address(value).ok().as_deref() != Some(node.fee_recipient.as_str())
        })
        || one(sub, "reth-version").is_some_and(|value| value != node.node.reth_version)
        || one(sub, "lighthouse-version").is_some_and(|value| value != node.node.lighthouse_version)
    {
        return Err("resume the exact original validator operation and configuration, or explicitly recover its recorded intent first".into());
    }
    Ok(true)
}

pub(super) async fn operation(
    verb: &str,
    sub: &ArgMatches,
    network: validator::Network,
    say: &Say,
    json_out: bool,
) -> Result<Value, String> {
    let (store, vault) = open(network.name, sub)?;
    if verb == "init" {
        return init(sub, network, &store, &vault, say).await;
    }
    let nodes = store.eth_validators().map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(json!(nodes.iter().map(|v|json!({"name":v.node.name,"state":v.state,"pubkey":v.pubkey,"network":network.name})).collect::<Vec<_>>()));
    }
    let mut node = find(
        &nodes,
        one(sub, "name").ok_or("validator command requires --name")?,
    )?;
    let (target, session) = connect(&node, sub)?;
    if verb == "plan" {
        let observed = send(
            &session,
            &node,
            network.name,
            &json!({"owner":owner(&node)?,"action":"deployment"}),
        )?;
        return Ok(
            json!({"name":node.node.name,"network":network.name,"desired":deployment_source(&node,false),
            "observed":observed,"signing_requires_explicit_start":true,"deploy_submits_deposit":false,
            "destroy_preserves_custody":true,"read_only":true}),
        );
    }
    match verb {
        "keys-import" => import(&mut node, sub, network, &session, &store),
        "keys-backup" => backup(&node, network.name, sub, &session),
        "keys-restore" => restore_backup(&node, network.name, sub, &session),
        "migrate" => migrate(&mut node, network.name, sub, &session, &store),
        "deposit-review" => deposit_review(sub, network, &node, &session),
        "status" => send(
            &session,
            &node,
            network.name,
            &json!({"owner":owner(&node)?,"action":"status"}),
        ),
        "logs" => {
            let scope = send(
                &session,
                &node,
                network.name,
                &json!({"owner":owner(&node)?,"action":"log-authority"}),
            )?;
            if scope["original_journal_authorized"] != true {
                return Err("original validator journal scope was not verified".into());
            }
            logs(&session, sub, json_out)
        }
        "start" | "stop" | "restart" | "destroy" => {
            service(verb, &mut node, sub, network, &session, &store)
        }
        "deploy" | "update" | "update-config" => {
            if let Some(result) = recover(&node, network.name, sub, &session)? {
                return Ok(result);
            }
            let state = send(
                &session,
                &node,
                network.name,
                &json!({"owner":owner(&node)?,"action":"deployment"}),
            )?;
            let retry = deployment_retry(&node, sub, verb, &state)?;
            if verb == "update" && !retry {
                update_pins(&mut node, sub, &crate::node::host::facts(&session)?).await?;
            }
            if let Some(fee) = one(sub, "fee-recipient") {
                node.fee_recipient = validator::address(fee)?;
            }
            common::go_ahead(flag(sub, "yes"), "no configuration changed")
                .map_err(|e| e.to_string())?;
            node = store
                .update_eth_validator(&node)
                .map_err(|e| e.to_string())?;
            let run = play(
                &node,
                network,
                verb,
                &session,
                &target,
                say,
                flag(sub, "renew-transport"),
            )?;
            node.node.last_run = run;
            node.node.last_result = format!("{verb} ok; signer stopped");
            store
                .update_eth_validator(&node)
                .map_err(|e| e.to_string())?;
            Ok(
                json!({"name":node.node.name,"supporting_clients":"started","signer":"stopped","deposit_submitted":false}),
            )
        }
        _ => Err("unsupported Ethereum validator operation".into()),
    }
}

pub(super) fn observation_problem(verb: &str, value: &Value) -> bool {
    value["pending"] == true
        || (matches!(verb, "status" | "start" | "restart") && value["ready"] != true)
}

pub(crate) async fn run(verb: &str, sub: &ArgMatches, network: &str, json_out: bool) -> Outcome {
    let Some(network) = validator::network(network) else {
        return Outcome::Usage("unsupported validator network".into());
    };
    let say = Say { quiet: json_out };
    match operation(verb, sub, network, &say, json_out).await {
        Ok(value) => {
            let problems = observation_problem(verb, &value);
            print(&value, json_out, problems)
        }
        Err(error) => Outcome::Failed(error),
    }
}
