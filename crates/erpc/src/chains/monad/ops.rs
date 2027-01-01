// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0
//! Native Monad orchestration with exact ownership and external financial signing.

use crate::{
    account::commands::Outcome,
    node::common::{self, Say},
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, monad::MonadNode};

use erpc_chain_monad::{contract::Contract, registration::Registration};

use erpc_core::chain::Role;

use erpc_secret::OpRef;

use erpc_ssh::{RemoteCommand, Session, Target, monad::Command as HostCommand};

use secrecy::{ExposeSecret as _, SecretString};

use serde_json::{Value, json};

use std::path::PathBuf;

fn one<'a>(args: &'a ArgMatches, key: &str) -> Option<&'a str> {
    args.try_get_one::<String>(key)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn flag(args: &ArgMatches, key: &str) -> bool {
    args.try_get_one::<bool>(key)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn catalog() -> Result<Value, String> {
    serde_json::from_slice(
        erpc_chain_monad::file("node/catalog.json").ok_or("compiled Monad catalog is missing")?,
    )
    .map_err(|_| "invalid compiled Monad catalog".into())
}

fn pin() -> Result<Value, String> {
    let c = catalog()?;
    Ok(
        json!({"version":c["version"],"consensus_commit":c["consensus_commit"],"execution_commit":c["execution_commit"]}),
    )
}

fn open(network: &str, args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        network,
        one(args, "vault"),
        "initialize with --vault <network vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "monad", network)?,
        vault,
    ))
}

fn target(node: &MonadNode, args: &ArgMatches) -> Result<Target, String> {
    crate::node::host::target(
        crate::node::host::Endpoint {
            address: &node.address,
            port: node.ssh_port,
            user: &node.ssh_user,
            host_key: &node.host_key,
        },
        &crate::node::host::Login::from_args(args),
    )
}

fn request(node: &MonadNode, operation: &str) -> Value {
    json!({"contract":node.contract,"operation":operation})
}

fn control(session: &Session, request: &Value) -> Result<Value, String> {
    let output = session
        .run(
            &RemoteCommand::Monad(HostCommand::Control),
            Some(request.to_string().as_bytes()),
        )
        .map_err(|_| "Monad control operation refused; inspect the owned state before retrying")?;
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid public Monad response".into())
}

fn settings(node: &mut MonadNode, args: &ArgMatches) -> Result<(), String> {
    for (name, public, list) in [
        ("rpc-allow", true, &mut node.rpc_allow),
        ("management-allow", false, &mut node.management_allow),
        ("monitoring-allow", false, &mut node.monitoring_allow),
    ] {
        if let Some(values) = args.try_get_many::<String>(name).ok().flatten() {
            *list = values.cloned().collect();
        }
        *list = erpc_chain_op::access::list(list, public)?;
    }
    Ok(())
}

fn facts(session: &Session) -> Result<crate::node::host::Facts, String> {
    let f = crate::node::host::facts(session)?;
    if f.os != "ubuntu 24.04"
        || f.machine != "x86_64"
        || !f.sudo
        || f.mem_kb < 30_000_000
        || f.cpus < 16
        || f.root_free_kb < 12_000_000
    {
        return Err("Monad requires Ubuntu 24.04 x86-64, passwordless sudo, 32 GB RAM, 16 physical CPUs and 12 GB free system space; host preflight also checks bare metal and disabled SMT".into());
    }
    Ok(f)
}

fn inventory(
    node: &MonadNode,
    f: &crate::node::host::Facts,
    intent: &str,
    initial: bool,
    initialize_device: bool,
) -> Result<String, String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for range in &node.management_allow {
        if range.contains(':') {
            v6.push(range.clone());
        } else {
            v4.push(range.clone());
        }
    }
    match f.controller_ip()? {
        std::net::IpAddr::V4(ip) => v4.push(ip.to_string()),
        std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    Ok(json!({"all":{"hosts":{node.name.clone():{"ansible_connection":"local","monad_initial":initial,
 "monad_request":{"contract":node.contract,"target":pin()?,"intent":intent},"monad_initialize_device":initialize_device,
 "monad_ssh_port":node.ssh_port,"monad_management_v4":v4,"monad_management_v6":v6,
 "monad_rpc_allow":node.rpc_allow,"monad_monitoring_allow":node.monitoring_allow}}}}).to_string())
}

fn recovery_inventory(
    name: &str,
    contract: &impl serde::Serialize,
    original_uuid: &str,
) -> Result<String, String> {
    let parts: Vec<_> = original_uuid.split('-').collect();
    if parts.iter().map(|value| value.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12]
        || !parts.iter().all(|value| {
            value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        || original_uuid.bytes().all(|byte| b"0-".contains(&byte))
    {
        return Err("pass the independently recorded original lowercase filesystem UUID, not the raw execution PARTUUID".into());
    }
    Ok(json!({"all":{"hosts":{name:{"ansible_connection":"local",
        "monad_request":{"contract":contract,"original_uuid":original_uuid}}}}})
    .to_string())
}

fn bundle(inventory: &str) -> Result<erpc_ops::bundle::Built, String> {
    let mut bundle = erpc_ops::bundle::Bundle::new();
    for path in erpc_chain_monad::files() {
        bundle
            .add(
                path,
                erpc_chain_monad::file(path)
                    .ok_or("missing embedded Monad file")?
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
    bundle.finish().map_err(|e| e.to_string())
}

fn play(
    session: &Session,
    target: &Target,
    inventory: &str,
    phase: &str,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String), String> {
    let built = bundle(inventory)?;
    let entry = match phase {
        "preflight" => "ansible/monad/preflight.yml",
        "prepare" => "ansible/monad/prepare.yml",
        "firewall" => "ansible/monad/firewall.yml",
        "activate" => "ansible/monad/activate.yml",
        "recover-data-filesystem" => "ansible/monad/recover-data-filesystem.yml",
        _ => return Err("unknown Monad phase".into()),
    };
    let run = erpc_ops::run::start(session, &built, entry).map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Retry the same target to recover; raw device initialization never repeats automatically",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Monad {phase} failed in {}; retained data and identity were preserved",
            run.as_str()
        ));
    }
    Ok((run, built.sha256))
}

fn new_intent() -> Result<String, String> {
    let mut value = [0; 16];
    getrandom::fill(&mut value).map_err(|_| "cannot create operation identity")?;
    Ok(erpc_chain_monad::contract::hex(&value))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeKey {
    public_key: String,
    keystore_base64: SecretString,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeBundle {
    schema: u8,
    secp: NativeKey,
    bls: NativeKey,
}

mod operations;
mod setup;

pub(crate) use operations::run;
use setup::{import, init, material};

#[cfg(test)]
mod filesystem_recovery_tests {
    use super::*;
    #[test]
    fn carried_recovery_inventory_contains_only_explicit_public_original_authority() {
        let contract = json!({"owner":"public-fixture","network":"testnet","role":"rpc"});
        let original = "00000000-0000-0000-0000-000000000001";
        let inventory = recovery_inventory("fixture", &contract, original).unwrap();
        let value: Value = serde_json::from_str(&inventory).unwrap();
        assert_eq!(
            value["all"]["hosts"]["fixture"]["monad_request"],
            json!({"contract":contract,"original_uuid":original})
        );
        assert!(!inventory.contains("initialize_device"));
        assert!(!inventory.contains("intent"));
        let built = bundle(&inventory).unwrap();
        assert!(!built.sha256.is_empty());
        let play = std::str::from_utf8(
            erpc_chain_monad::file("ansible/monad/recover-data-filesystem.yml").unwrap(),
        )
        .unwrap();
        assert!(play.contains("recover-data-filesystem"));
        assert!(!play.contains("publish-helpers"));
        for invalid in [
            "",
            "/dev/nvme0n1",
            "00000000-0000-0000-0000-000000000000",
            "abcd",
            "00000000-0000-0000-0000-00000000000G",
        ] {
            assert!(recovery_inventory("fixture", &contract, invalid).is_err());
        }
    }
}
