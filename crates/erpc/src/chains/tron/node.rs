// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! TRON lifecycle with immutable ownership and external owner signing.

use crate::node::host::Login;

use crate::{
    account::commands::Outcome,
    cli::error::CliError,
    node::common::{self, Say},
    node::host::Facts,
};

use erpc_chain::inventory::tron::TronNode;

use erpc_chain_tron::{
    network::{self, Network},
    witness::{self, Witness},
};

use erpc_ops::bundle::Bundle;

use erpc_ssh::{
    RemoteCommand, Session, Target,
    firewall::FirewallToken,
    sui::Confirmation,
    tron::{Action, Command, Contract},
};

use secrecy::{ExposeSecret as _, SecretString};

use serde::Serialize;

use serde_json::{Value, json};

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Independent CLI switches.
pub(crate) struct Args {
    pub validator: bool,
    pub network: String,
    pub name: String,
    pub host: Option<String>,
    pub user: String,
    pub port: u16,
    pub fingerprint: Option<String>,
    pub vault: Option<String>,
    pub login: Login,
    pub yes: bool,
    pub rpc_allow: Option<Vec<String>>,
    pub management_allow: Option<Vec<String>>,
    pub monitoring_allow: Option<Vec<String>>,
    pub owner: Option<String>,
    pub signer: Option<String>,
    pub candidate_url: Option<String>,
    pub references: [Option<String>; 2],
    pub keys_unhosted: bool,
    pub restore_keys: bool,
    pub registration: Option<String>,
    pub lines: u32,
    pub follow: bool,
}

fn metadata(node: &TronNode) -> Result<Witness, String> {
    let value = Witness {
        owner: node.owner.clone(),
        signer: node.signer.clone(),
        url: node.candidate_url.clone(),
    };
    value.validate()?;
    Ok(value)
}

fn ownership(node: &TronNode, net: Network) -> Result<Contract, String> {
    if node.role == "validator" {
        metadata(node)?;
    }
    Contract::new(
        net.name,
        &node.role,
        net.genesis,
        &node.architecture,
        &node.owner,
        &node.signer,
        node.id
            .as_deref()
            .ok_or("TRON requires a persisted inventory owner before host operations")?,
    )
}

fn contract(node: &TronNode, net: Network) -> Value {
    json!({"network":net.name,"role":node.role,"genesis":net.genesis,"architecture":node.architecture,"owner":node.owner,"signer":node.signer,"inventory_owner":node.id})
}

fn initialize_identity(node: &mut TronNode, existing: bool, args: &Args) -> Result<(), String> {
    if existing {
        metadata(node)?;
        if [&args.owner, &args.signer, &args.candidate_url]
            .iter()
            .zip([&node.owner, &node.signer, &node.candidate_url])
            .any(|(supplied, old)| supplied.as_ref().is_some_and(|value| value != old))
            || args
                .references
                .iter()
                .zip(&node.credential_references)
                .any(|(new, old)| new.as_ref().is_some_and(|value| value != old))
        {
            return Err("TRON owner, signer and credential references are immutable; no implicit signer migration".into());
        }
        return Ok(());
    }
    if !args.keys_unhosted {
        return Err(
            "new SR imports require --keys-unhosted; live signer migration is refused".into(),
        );
    }
    node.owner = args
        .owner
        .clone()
        .ok_or("new SR nodes require --owner-address")?;
    node.signer = args
        .signer
        .clone()
        .ok_or("new SR nodes require a separate --witness-address")?;
    node.candidate_url = args
        .candidate_url
        .clone()
        .ok_or("new SR nodes require --candidate-url")?;
    metadata(node)?;
    for (value, stored) in args.references.iter().zip(&mut node.credential_references) {
        let reference = value
            .as_deref()
            .ok_or("new SR nodes require --keystore-ref and --password-ref")?;
        witness::reference(reference)?;
        reference.clone_into(stored);
    }
    Ok(())
}

fn target(node: &TronNode, login: &Login) -> Result<Target, String> {
    crate::node::host::target(
        crate::node::host::Endpoint {
            address: &node.address,
            port: node.ssh_port,
            user: &node.ssh_user,
            host_key: &node.host_key,
        },
        login,
    )
}

fn facts(session: &Session) -> Result<Facts, String> {
    let output = session
        .run(&RemoteCommand::Tron(Command::Facts), None)
        .map_err(|e| e.to_string())?;
    Ok(Facts::parse(&String::from_utf8_lossy(&output.stdout)))
}

fn preflight(value: &Facts, fresh: bool, validator: bool) -> Result<(), String> {
    if value.os != "ubuntu 24.04"
        || !value.sudo
        || value.mem_kb < if validator { 60_000_000 } else { 30_000_000 }
        || value.cpus < if validator { 32 } else { 16 }
    {
        return Err("TRON requires Ubuntu 24.04, passwordless sudo, 32 GB/16 CPUs for a query node or 64 GB/32 CPUs for an SR".into());
    }
    if fresh && value.data_free_kb.unwrap_or(value.root_free_kb) < 3_500_000_000 {
        return Err("TRON requires at least 3.5 TB free for chain data; prepare SSD storage before init, which never formats disks".into());
    }
    value.controller_ip()?;
    Ok(())
}

fn allow_lists(node: &mut TronNode, args: &Args) -> Result<(), String> {
    for (input, output, flag) in [
        (&args.rpc_allow, &mut node.rpc_allow, "--rpc-allow"),
        (
            &args.management_allow,
            &mut node.management_allow,
            "--management-allow",
        ),
        (
            &args.monitoring_allow,
            &mut node.monitoring_allow,
            "--monitoring-allow",
        ),
    ] {
        if let Some(values) = input {
            *output = crate::node::host::allow_list(flag, values, false)?;
        }
    }
    if node.role == "validator" && !node.rpc_allow.is_empty() {
        return Err("SR APIs must remain private".into());
    }
    Ok(())
}

fn pin(node: &mut TronNode, net: Network) -> Result<(), String> {
    net.tag.clone_into(&mut node.version);
    net.commit.clone_into(&mut node.commit);
    net.artifact(&node.architecture)?
        .sha256
        .clone_into(&mut node.archive_sha256);
    Ok(())
}

fn release_target(node: &TronNode, net: Network) -> Value {
    json!({"network":net.name,"architecture":node.architecture,"genesis":net.genesis,"version":net.version,
        "tag":node.version,"commit":node.commit,"jar_sha256":node.archive_sha256,"config_sha256":net.config_sha256})
}

mod operations;
mod setup;

#[cfg(test)]
use operations::report;
pub(crate) use operations::run;
#[cfg(test)]
use setup::credential;
use setup::{import_identity, observation, play, public, variables};

#[cfg(test)]
mod tests {
    use super::*;
    use erpc_auth::store::{
        StoreError,
        one_password::{OpOutput, OpRunner},
    };
    struct Fake {
        kind: &'static str,
        value: String,
    }
    impl OpRunner for Fake {
        fn run(&self, args: &[&str], _: Option<&str>) -> Result<OpOutput, StoreError> {
            assert_eq!(&args[..2], &["item", "get"]);
            assert!(
                args.windows(2)
                    .any(|pair| pair == ["--fields", "label=witness"])
            );
            assert!(!args.join(" ").contains(&self.value));
            Ok(OpOutput {
                success: true,
                stdout:
                    json!({"id":"witness","label":"witness","type":self.kind,"value":self.value})
                        .to_string(),
                stderr: String::new(),
            })
        }
    }
    #[test]
    fn status_reports_problems_until_readiness_is_explicitly_true() {
        for result in [json!({"ready":false}), json!({}), json!({"ready":"true"})] {
            assert!(matches!(
                report("status", &result, false),
                Outcome::Problems(_)
            ));
        }
        assert!(matches!(
            report("status", &json!({"ready":true}), false),
            Outcome::Done(_)
        ));
        assert!(matches!(
            report("registration", &json!({"membership":"candidate"}), false),
            Outcome::Done(_)
        ));
    }

    #[test]
    fn witness_fields_are_selected_concealed_bounded_and_never_in_arguments() {
        let reference = format!("op://{}/{}/witness", "a".repeat(26), "b".repeat(26));
        let op = Fake {
            kind: "CONCEALED",
            value: "fixture passphrase".into(),
        };
        assert_eq!(
            credential(&op, &reference, 1024)
                .expect("concealed")
                .expose_secret(),
            "fixture passphrase"
        );
        assert!(credential(&op, &reference, 4).is_err());
        assert!(
            credential(
                &Fake {
                    kind: "STRING",
                    value: op.value
                },
                &reference,
                1024
            )
            .is_err()
        );
    }
    #[test]
    fn public_inventory_bundle_contains_no_credential_references_or_password_fields() {
        let net = network::get("nile").unwrap();
        let mut node = TronNode {
            name: "tron1".into(),
            id: Some("i".repeat(26)),
            architecture: "x86_64".into(),
            role: "fullnode".into(),
            ssh_port: 2222,
            ..TronNode::default()
        };
        pin(&mut node, net).unwrap();
        let mut facts = Facts::parse("");
        facts.controller = "192.0.2.1".into();
        facts.ssh_port = 22;
        let inventory = variables(&node, net, &facts, Confirmation::new([3; 16])).unwrap();
        let parsed: Value = serde_json::from_str(&inventory).unwrap();
        let host = &parsed["all"]["hosts"]["tron1"];
        assert_eq!(host["tron_genesis"], net.genesis);
        assert_eq!(host["tron_ssh_port"], 22);
        assert_eq!(
            node.ssh_port, 2222,
            "external SSH forwarding port stays in inventory"
        );
        assert_eq!(host["tron_inventory_owner"], "i".repeat(26));
        assert_eq!(host["tron_contract"]["inventory_owner"], "i".repeat(26));
        assert_eq!(host["tron_database"], "LEVELDB");
        assert_eq!(host["tron_java_major"], 8);
        assert!(!inventory.contains("password"));
        assert!(!inventory.contains("op://"));
        node.credential_references[0] = "forbidden reference".into();
        assert!(variables(&node, net, &facts, Confirmation::new([3; 16])).is_err());
    }
}
