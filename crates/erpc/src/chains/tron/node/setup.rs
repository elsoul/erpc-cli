// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn variables(
    node: &TronNode,
    net: Network,
    facts: &Facts,
    intent: Confirmation,
) -> Result<String, String> {
    net.validate(
        &node.architecture,
        &node.version,
        &node.commit,
        &node.archive_sha256,
    )?;
    ownership(node, net)?;
    if facts.ssh_port == 0 {
        return Err("cannot establish the SSH server port for TRON ingress".into());
    }
    if node.role == "fullnode"
        && (!node.candidate_url.is_empty()
            || node.credential_references.iter().any(|s| !s.is_empty()))
    {
        return Err("query-only nodes cannot contain signer references".into());
    }
    for (name, list) in [
        ("stored API ranges", &node.rpc_allow),
        ("stored management ranges", &node.management_allow),
        ("stored metrics ranges", &node.monitoring_allow),
    ] {
        crate::node::host::allow_list(name, list, false)?;
    }
    if node.role == "validator" && !node.rpc_allow.is_empty() {
        return Err("SR APIs must remain private".into());
    }
    let mut management = node.management_allow.clone();
    management.push(facts.controller_ip()?.to_string());
    management.sort();
    management.dedup();
    let artifact = net.artifact(&node.architecture)?;
    Ok(json!({"all":{"hosts":{node.name.clone():{
        "ansible_connection":"local", "tron_network":net.name,"tron_role":node.role,"tron_architecture":node.architecture,
        "tron_service_guard":erpc_ssh::python::systemd_command("/usr/local/lib/erpc/tron/control.py")?,
        "tron_firewall_guard":erpc_ssh::python::systemd_command("/usr/local/lib/erpc/rpc-firewall.py")?,
        "tron_genesis":net.genesis,"tron_contract":contract(node,net),"tron_intent":intent.text(),"tron_release_target":release_target(node,net),
        "tron_owner":node.owner,"tron_signer":node.signer,"tron_inventory_owner":node.id,"tron_tag":net.tag,"tron_client_version":net.version,
        "tron_jar_url":artifact.url,"tron_jar_sha256":artifact.sha256,"tron_signature_url":artifact.signature_url,
        "tron_signature_sha256":artifact.signature_sha256,"tron_config_url":net.config_url(),"tron_config_sha256":net.config_sha256,
        "tron_primary_fingerprint":net.primary_fingerprint,"tron_signing_fingerprint":net.signing_fingerprint,
        "tron_java":artifact.java,"tron_javac":artifact.javac,"tron_java_major":artifact.java_major,"tron_java_package":artifact.java_package,
        "tron_database":artifact.database,"tron_ssh_port":facts.ssh_port,"tron_management_allow":management,
        "tron_rpc_allow":node.rpc_allow,"tron_monitoring_allow":node.monitoring_allow
    }}}}).to_string())
}

pub(super) fn play(
    session: &Session,
    target: &Target,
    inventory: &str,
    phase: &str,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String), String> {
    let mut bundle = Bundle::new();
    for file in erpc_chain_tron::files() {
        bundle
            .add(
                file,
                erpc_chain_tron::file(file)
                    .ok_or("missing TRON template")?
                    .to_vec(),
            )
            .map_err(|e| e.to_string())?;
    }
    bundle
        .add("rpc-firewall.py", erpc_ops::RPC_FIREWALL.to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add("inventory.yml", inventory.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let built = bundle.finish().map_err(|e| e.to_string())?;
    let run = erpc_ops::run::start(session, &built, &format!("ansible/tron/{phase}.yml"))
        .map_err(|e| e.to_string())?;
    say.line(&format!("run        {} ({phase})", run.as_str()));
    let result = common::follow(
        target,
        &run,
        "Inspect this run before retrying; ownership and original identity are retained",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "TRON {phase} failed in run {}; startup remains guarded",
            run.as_str()
        ));
    }
    Ok((run, built.sha256))
}

#[derive(Serialize)]
pub(super) struct Payload<'a> {
    pub(super) keystore: &'a str,
    pub(super) password: &'a str,
}

pub(super) fn credential(
    runner: &impl erpc_auth::store::one_password::OpRunner,
    raw: &str,
    maximum: usize,
) -> Result<SecretString, String> {
    let reference = erpc_secret::OpRef::parse(raw)
        .map_err(|_| "invalid identifier-only TRON credential reference")?;
    let value = crate::node::credentials::read_concealed(runner, &reference)?;
    if value.expose_secret().len() > maximum {
        return Err("TRON concealed credential exceeds its size limit".into());
    }
    Ok(value)
}

pub(super) fn import_identity(
    session: &Session,
    node: &TronNode,
    net: Network,
    intent: Confirmation,
    restore: bool,
) -> Result<(), String> {
    let expected = ownership(node, net)?;
    if !restore
        && session
            .run(
                &RemoteCommand::Tron(Command::Operation(Action::CheckKeys, expected.clone())),
                None,
            )
            .is_ok()
    {
        return Ok(());
    }
    let runner = common::op_runner()?;
    let encrypted = credential(&runner, &node.credential_references[0], 16384)?;
    // Inspect only the encrypted document's declared public address before
    // reading its password or transferring anything to the host.
    let public: Value = serde_json::from_str(encrypted.expose_secret())
        .map_err(|_| "expected a native encrypted TRON keystore")?;
    if public["address"] != node.signer || public["version"] != 3 {
        return Err("the encrypted keystore does not declare the reserved witness address".into());
    }
    let password = credential(&runner, &node.credential_references[1], 1024)?;
    let payload = SecretString::from(
        serde_json::to_string(&Payload {
            keystore: encrypted.expose_secret(),
            password: password.expose_secret(),
        })
        .map_err(|_| "could not encode the private credential transport")?,
    );
    session.run(&RemoteCommand::Tron(Command::Import {contract:expected, intent, restore}), Some(payload.expose_secret().as_bytes()))
        .map_err(|_| "TRON identity import was not verified; original credentials and data were retained")?;
    Ok(())
}

pub(super) fn public(node: &TronNode, net: Network) -> Value {
    json!({"name":node.name,"network":net.name,"role":node.role,"version":node.version,"commit":node.commit,
        "archive_sha256":node.archive_sha256,"genesis":net.genesis,"owner":node.owner,"witness_signer":node.signer,
        "last_run":node.last_run,"last_result":node.last_result})
}

pub(super) fn observation(
    session: &Session,
    action: Action,
    node: &TronNode,
    net: Network,
) -> Result<Value, String> {
    let output = session
        .run(
            &RemoteCommand::Tron(Command::Operation(action, ownership(node, net)?)),
            None,
        )
        .map_err(|_| "TRON host/network observation could not be verified")?;
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid TRON observation response".into())
}
