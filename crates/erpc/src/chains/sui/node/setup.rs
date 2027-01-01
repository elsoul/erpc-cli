// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn run_play<'a>(
    session: &Session,
    target: &Target,
    node: &SuiNode,
    net: Network,
    facts: &Facts,
    phase: impl Into<RunPhase<'a>>,
    say: &Say,
) -> Result<String, String> {
    let request = phase.into();
    let phase = request.name;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| "could not make a unique Sui deployment intent")?;
    let confirmation = Confirmation::new(nonce);
    let bundle = run_bundle(node, net, facts, &request, confirmation)?;
    let play = match phase {
        "init" | "migrate-account" => "init",
        "destroy" => "destroy",
        "stop" => "stop",
        "migrate-source-history" => "migrate-source-history",
        _ => "deploy",
    };
    let run = erpc_ops::run::start(
        session,
        &bundle.finish().map_err(|e| e.to_string())?,
        &format!("ansible/sui-node/{play}.yml"),
    )
    .map_err(|e| e.to_string())?;
    say.line(&format!("run        {}", run.as_str()));
    let result = common::follow(
        target,
        &run,
        "Inspect this run before retrying the operation",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Sui {phase} failed (run {}, exit {}); data and identity were retained",
            run.as_str(),
            result.exit_code
        ));
    }
    if ![
        "init",
        "migrate-account",
        "stop",
        "destroy",
        "prepare-validator",
        "migrate-source-history",
    ]
    .contains(&phase)
    {
        Session::open(target)
            .map_err(|e| e.to_string())?
            .run(
                &RemoteCommand::Sui(Command::ConfirmFirewall(contract(node, net)?, confirmation)),
                None,
            )
            .map_err(|e| {
                format!(
                    "firewall confirmation failed; deployment was rolled back or superseded: {e}"
                )
            })?;
        Session::open(target)
            .map_err(|e| e.to_string())?
            .run(
                &RemoteCommand::Sui(Command::StartConfirmed(contract(node, net)?, confirmation)),
                None,
            )
            .map_err(|e| e.to_string())?;
    }
    Ok(run.as_str().to_owned())
}

pub(super) fn public(node: &SuiNode, net: Network) -> Value {
    json!({"name":node.name,"role":node.role,"network":net.name,"version":node.version,"commit":node.commit,"archive_sha256":node.archive_sha256,"genesis_sha256":net.genesis_sha256,"last_run":node.last_run,"last_result":node.last_result})
}

pub(super) fn contract(node: &SuiNode, net: Network) -> Result<Contract, String> {
    Contract::new(
        net.name,
        if node.role == "validator" {
            "validator"
        } else {
            "fullnode"
        },
        net.genesis_sha256,
    )
}

pub(super) fn metadata(node: &SuiNode) -> Result<Metadata, String> {
    let value = node
        .validator_metadata
        .as_ref()
        .ok_or("validator metadata is missing")?;
    Metadata::parse(&value.to_string())
}

pub(super) fn initialize_validator(
    node: &mut SuiNode,
    stored: bool,
    args: &Args,
) -> Result<(), String> {
    let supplied = if let Some(path) = &args.validator_info {
        if std::fs::metadata(path)
            .map_err(|_| "could not read validator metadata")?
            .len()
            > 32768
        {
            return Err("validator metadata exceeds 32 KiB".to_owned());
        }
        Some(Metadata::parse(
            &std::fs::read_to_string(path).map_err(|_| "could not read validator metadata")?,
        )?)
    } else {
        None
    };
    if stored {
        let previous = metadata(node)?;
        if supplied.as_ref().is_some_and(|s| s != &previous)
            || args
                .key_references
                .iter()
                .zip(&node.key_references)
                .any(|(new, old)| new.as_ref().is_some_and(|v| v != old))
        {
            return Err(
                "validator keys and metadata are immutable; do not repurpose an existing signer"
                    .to_owned(),
            );
        }
        return Ok(());
    }
    if !args.keys_unhosted {
        return Err(
            "new validator imports require --keys-unhosted; live signer migration is refused"
                .to_owned(),
        );
    }
    let info = supplied
        .ok_or("new validators require --validator-info with public official metadata JSON")?;
    for (flag, stored) in args.key_references.iter().zip(&mut node.key_references) {
        let field = flag
            .as_deref()
            .ok_or("all three protocol/network/worker 1Password references are required")?;
        validator::reference(field)?;
        field.clone_into(stored);
    }
    node.validator_metadata =
        Some(serde_json::to_value(info).map_err(|_| "could not encode public metadata")?);
    Ok(())
}

pub(super) fn import_validator(
    session: &Session,
    node: &SuiNode,
    net: Network,
    restore: bool,
) -> Result<(), String> {
    metadata(node)?;
    let expected = contract(node, net)?;
    if !restore
        && session
            .run(&RemoteCommand::Sui(Command::ValidatorCheck(expected)), None)
            .is_ok()
    {
        // Redeployment never needs to re-read healthy private material.
        return Ok(());
    }
    let runner = common::op_runner()?;
    let mut payload = Zeroizing::new(String::from("{"));
    for (index, (name, reference)) in ["protocol", "network", "worker"]
        .iter()
        .zip(&node.key_references)
        .enumerate()
    {
        let secret = validator::read_key(&runner, reference)?;
        let value = secret.expose_secret().trim();
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Err("1Password key field is not a base64 Sui key file".to_owned());
        }
        if index > 0 {
            payload.push(',');
        }
        payload.push('"');
        payload.push_str(name);
        payload.push_str("\":\"");
        payload.push_str(value);
        payload.push('"');
    }
    payload.push('}');
    session
        .run(
            &RemoteCommand::Sui(if restore {
                Command::ValidatorRestore(expected)
            } else {
                Command::ValidatorImport(expected)
            }),
            Some(payload.as_bytes()),
        )
        .map_err(
            |_| "validator key import failed; no owner key or on-chain transaction was used",
        )?;
    Ok(())
}

pub(super) fn registration(
    session: &Session,
    node: &SuiNode,
    net: Network,
    action: &str,
) -> Result<Value, String> {
    let meta = metadata(node)?;
    let expected = contract(node, net)?;
    if action == "validate" {
        session
            .run(&RemoteCommand::Sui(Command::ValidatorCheck(expected)), None)
            .map_err(|_| "stored validator keys could not be verified")?;
    }
    let out = session
        .run(
            &RemoteCommand::Sui(Command::ValidatorStatus(expected)),
            None,
        )
        .map_err(|_| "validator network status is unavailable; admission is unknown")?;
    let observed: Value = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| serde_json::from_str(line).ok())
        .ok_or("unreadable validator observation")?;
    if observed["membership"] == "active" && observed["keys_match"] != true {
        return Err(
            "the active validator's public keys differ from this host's reserved metadata"
                .to_owned(),
        );
    }
    Ok(
        json!({"observation":observed,"key_binding_checked":action=="validate","official_detail_command":["sui","validator","--client.env",net.name,"display-metadata",meta.info.account_address,"--json","true"],"transaction_submission":"external official tooling only"}),
    )
}

pub(super) fn deployment_phase(verb: &str, recovery: bool) -> Result<&str, String> {
    match (verb, recovery) {
        ("update", true) => Ok("recover-update"),
        ("deploy", true) => Ok("recover-deploy"),
        (_, true) => Err("bootstrap recovery is only available with deploy or update".into()),
        (_, false) => Ok(verb),
    }
}
