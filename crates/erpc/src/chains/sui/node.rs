// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Sui orchestration using the existing pinned SSH, remote runs and 1Password store.

use crate::node::host::Login;

use crate::{
    account::commands::Outcome,
    cli::error::CliError,
    node::common::{self, Say},
    node::host::Facts,
};

use erpc_chain::inventory::sui::SuiNode;

use erpc_chain_sui::validator::{self, Metadata};

use erpc_chain_sui::{
    network::{self, Network},
    status::Status,
};

use erpc_ops::bundle::Bundle;

use erpc_ssh::sui::{Command, Confirmation, Contract};

use erpc_ssh::{RemoteCommand, Session, Target};

use secrecy::ExposeSecret as _;

use serde_json::{Value, json};

use zeroize::Zeroizing;

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Independent CLI switches, not persistent state.
pub(crate) struct Args {
    pub(crate) validator: bool,
    pub(crate) restore_keys: bool,
    pub(crate) migrate_account: bool,
    pub(crate) source_history: Option<std::path::PathBuf>,
    pub(crate) validator_info: Option<std::path::PathBuf>,
    pub(crate) keys_unhosted: bool,
    pub(crate) key_references: [Option<String>; 3],
    pub(crate) registration_action: Option<String>,
    pub(crate) network: String,
    pub(crate) name: String,
    pub(crate) host: Option<String>,
    pub(crate) user: String,
    pub(crate) port: u16,
    pub(crate) fingerprint: Option<String>,
    pub(crate) vault: Option<String>,
    pub(crate) login: Login,
    pub(crate) yes: bool,
    pub(crate) rpc_allow: Option<Vec<String>>,
    pub(crate) management_allow: Option<Vec<String>>,
    pub(crate) monitoring_allow: Option<Vec<String>>,
    pub(crate) lines: u32,
    pub(crate) follow: bool,
    pub(crate) recover_bootstrap: bool,
}

fn target(node: &SuiNode, login: &Login) -> Result<Target, String> {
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
    let out = session
        .run(&RemoteCommand::Sui(Command::Facts), None)
        .map_err(|e| e.to_string())?;
    Ok(Facts::parse(&String::from_utf8_lossy(&out.stdout)))
}

fn preflight(f: &Facts, fresh: bool, validator: bool) -> Result<(), String> {
    if f.os != "ubuntu 24.04"
        || !f.sudo
        || f.mem_kb < 120_000_000
        || f.cpus < if validator { 48 } else { 16 }
    {
        return Err("Sui requires the reviewed Ubuntu 24.04 profile, passwordless sudo, 128 GB RAM and 16 logical CPUs (48 for validators)".to_owned());
    }
    if fresh && f.data_free_kb.unwrap_or(f.root_free_kb) < 3_500_000_000 {
        return Err("Sui needs a mounted 4 TB NVMe data volume at /var/lib/sui with at least 3.5 TB free; init never formats disks".to_owned());
    }
    f.controller_ip()?;
    Ok(())
}

fn allow_lists(node: &mut SuiNode, args: &Args) -> Result<(), String> {
    for (flag, field, name) in [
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
        if let Some(values) = flag {
            *field = crate::node::host::allow_list(name, values, false)?;
        }
    }
    Ok(())
}

fn pin(node: &mut SuiNode, net: Network) -> Result<(), String> {
    net.version.clone_into(&mut node.version);
    net.commit.clone_into(&mut node.commit);
    node.archive_sha256 = net.archive(&node.architecture)?.1.to_owned();
    Ok(())
}

fn vars(node: &SuiNode, net: Network, facts: &Facts, phase: &str) -> Result<Value, String> {
    if ["stop", "destroy"].contains(&phase) {
        return Ok(json!({"all":{"hosts":{node.name.clone():{
            "ansible_connection":"local", "sui_network":net.name, "sui_role":node.role,
            "sui_genesis_sha256":net.genesis_sha256, "sui_phase":phase
        }}}}));
    }
    net.validate_pin(
        &node.version,
        &node.commit,
        &node.archive_sha256,
        &node.architecture,
    )?;
    for (name, list) in [
        ("stored RPC ranges", &node.rpc_allow),
        ("stored management ranges", &node.management_allow),
        ("stored monitoring ranges", &node.monitoring_allow),
    ] {
        crate::node::host::allow_list(name, list, false)?;
    }

    if node.role == "validator" {
        metadata(node)?;
        if !node.rpc_allow.is_empty() {
            return Err("validator RPC must remain private".to_owned());
        }
    } else if node.validator_metadata.is_some() {
        return Err("full nodes cannot carry validator metadata".to_owned());
    }
    if facts.ssh_port == 0 {
        return Err("cannot determine the actual host SSH listener port".into());
    }
    let mut management = node.management_allow.clone();
    let mut v6 = Vec::new();
    match facts.controller_ip()? {
        std::net::IpAddr::V4(ip) => management.push(ip.to_string()),
        std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    management.sort();
    management.dedup();
    Ok(json!({"all":{"hosts":{node.name.clone():{
        "ansible_connection":"local", "sui_network":net.name,"sui_role":node.role,
        "sui_version":node.version,"sui_commit":node.commit,"sui_archive_sha256":node.archive_sha256,
        "sui_release_pin":{"version":node.version,"commit":node.commit,"architecture":node.architecture,"archive_sha256":node.archive_sha256},
        "sui_archive_url":net.archive(&node.architecture)?.0,
        "sui_genesis_url":net.genesis_url(),"sui_genesis_sha256":net.genesis_sha256,
        "sui_validator_metadata":node.validator_metadata,"sui_rpc_allow":node.rpc_allow,"sui_monitoring_allow":node.monitoring_allow,
        "sui_fw_management_v4":management,"sui_fw_management_v6":v6,"sui_ssh_port":facts.ssh_port,"sui_phase":phase,"sui_migrate_account":phase=="migrate-account",
        "sui_service_guard":erpc_ssh::python::systemd_command("/usr/local/lib/erpc/sui/erpc-sui-control.py")?,
        "sui_identity_guard":erpc_ssh::python::systemd_command("/usr/local/lib/erpc/sui/erpc-sui-identity.py")?,
        "sui_credential_condition":erpc_ssh::python::systemd_condition_command("/usr/local/lib/erpc/sui/erpc-sui-control.py")?
    }}}}))
}

struct RunPhase<'a> {
    name: &'a str,
    source_history: Option<&'a Value>,
}

impl<'a> From<&'a str> for RunPhase<'a> {
    fn from(name: &'a str) -> Self {
        Self {
            name,
            source_history: None,
        }
    }
}

fn run_bundle(
    node: &SuiNode,
    net: Network,
    facts: &Facts,
    request: &RunPhase<'_>,
    confirmation: Confirmation,
) -> Result<Bundle, String> {
    let mut bundle = Bundle::new();
    for file in erpc_chain_sui::files() {
        bundle
            .add(
                file,
                erpc_chain_sui::file(file)
                    .ok_or("missing template")?
                    .to_vec(),
            )
            .map_err(|e| e.to_string())?;
    }
    bundle
        .add(
            "inventory.yml",
            serde_json::to_vec(&{
                let mut inventory = vars(node, net, facts, request.name)?;
                inventory["all"]["hosts"][&node.name]["sui_source_history"] =
                    json!(request.source_history);
                inventory["all"]["hosts"][&node.name]["sui_confirmation_id"] =
                    json!(confirmation.text());
                inventory
            })
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
    Ok(bundle)
}

mod operations;
mod setup;

pub(crate) use operations::run;
use setup::{
    contract, deployment_phase, import_validator, initialize_validator, metadata, public,
    registration, run_play,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn source_fixture_node(role: &str) -> SuiNode {
        let mut node = SuiNode {
            name: "fixture".into(),
            role: role.into(),
            architecture: "x86_64".into(),
            ..Default::default()
        };
        if role == "validator" {
            node.validator_metadata = Some(
                json!({"info":{"name":"inert fixture","account-address":format!("0x{}", "01".repeat(32)),
                "protocol-key":"A".repeat(128),"network-key":format!("{}=", "A".repeat(43)),"worker-key":format!("{}=", "A".repeat(43)),
                "gas-price":1000,"commission-rate":0,"network-address":"/dns/fullnode.testnet.sui.io/tcp/8080/http",
                "p2p-address":"/dns/fullnode.testnet.sui.io/udp/8084","narwhal-primary-address":"/dns/fullnode.testnet.sui.io/udp/8081",
                "narwhal-worker-address":"/dns/fullnode.testnet.sui.io/udp/8082","description":"inert public metadata","image-url":"","project-url":""},
                "proof_of_possession":"A".repeat(64)}),
            );
        }
        node
    }

    #[cfg(unix)]
    #[test]
    fn compiled_original_history_bundle_routes_migration_without_deployment() {
        use std::io::Write as _;
        let mut documents = Vec::new();
        for network in ["mainnet", "testnet"] {
            let net = network::get(network).unwrap();
            for role in ["fullnode", "validator"] {
                let mut node = source_fixture_node(role);
                pin(&mut node, net).unwrap();
                let original = network::historical(
                    network,
                    if network == "testnet" {
                        "testnet-v1.82.2"
                    } else {
                        net.version
                    },
                )
                .unwrap();
                let history = json!({"format":1,"database_state":"native-opened","contract":{"network":network,"role":role,"genesis":net.genesis_sha256},"service_uid":999,"service_gid":999,
                    "highest_opened":{"version":original.version,"commit":original.commit,"architecture":"x86_64","archive_sha256":original.amd64_sha256}});
                let facts = Facts {
                    controller: "192.0.2.20".into(),
                    ssh_port: 22,
                    ..Default::default()
                };
                let request = RunPhase {
                    name: "migrate-source-history",
                    source_history: Some(&history),
                };
                let bundle = run_bundle(&node, net, &facts, &request, Confirmation::new([1; 16]))
                    .unwrap()
                    .finish()
                    .unwrap();
                documents.push(
                    json!({"operation":"migrate-source-history","network":network,"role":role,"history":history,"bundle":bundle.bytes}),
                );
                let command = crate::node::tree::command(
                    if role == "validator" {
                        erpc_core::chain::Role::Validator
                    } else {
                        erpc_core::chain::Role::Rpc
                    },
                    erpc_core::chain::Chain::Sui,
                )
                .try_get_matches_from(["node", "update", "--recover-bootstrap"])
                .unwrap();
                let recovery = command
                    .subcommand_matches("update")
                    .unwrap()
                    .get_flag("recover-bootstrap");
                let request = RunPhase {
                    name: deployment_phase("update", recovery).unwrap(),
                    source_history: None,
                };
                assert_eq!(request.name, "recover-update");
                let bundle = run_bundle(&node, net, &facts, &request, Confirmation::new([2; 16]))
                    .unwrap()
                    .finish()
                    .unwrap();
                let mut origin = history.clone();
                origin["database_state"] = json!("bootstrap-only");
                documents.push(json!({"operation":"recover-update","network":network,"role":role,"history":null,"origin":origin,"bundle":bundle.bytes}));
            }
        }
        let raw = serde_json::to_vec(&documents).unwrap();
        if let Some(path) = std::env::var_os("ERPC_TEST_SUI_CAPTURE") {
            std::fs::write(path, &raw).unwrap();
        }
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-sui/tests/release_play.py");
        let mut child = std::process::Command::new(
            std::env::var_os("ERPC_TEST_SUI_PYTHON").unwrap_or_else(|| "python3".into()),
        )
        .arg("-B")
        .arg(script)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
        child.stdin.take().unwrap().write_all(&raw).unwrap();
        assert!(child.wait().unwrap().success());
    }
    #[cfg(unix)]
    #[test]
    fn actual_external_sui_entrypoints_fail_before_unsafe_helper_bytes() {
        use std::io::Write as _;
        let node = SuiNode {
            name: "sui1".into(),
            role: "fullnode".into(),
            architecture: "x86_64".into(),
            ..SuiNode::default()
        };
        let net = network::get("testnet").expect("network");
        let mut pinned = node;
        pin(&mut pinned, net).expect("pin");
        let facts = Facts {
            controller: "192.0.2.1".into(),
            ssh_port: 22,
            ..Facts::default()
        };
        let inventory = vars(&pinned, net, &facts, "deploy").expect("inventory");
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-sui/tests/entrypoints.py");
        let mut child = std::process::Command::new("python3")
            .arg("-B")
            .arg(script)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("Python required");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(&serde_json::to_vec(&inventory["all"]["hosts"]["sui1"]).unwrap())
            .unwrap();
        assert!(child.wait().expect("fixture exits").success());
    }

    #[test]
    fn stop_inventory_needs_no_readiness_facts_and_firewall_uses_observed_port() {
        let mut node = SuiNode {
            name: "sui1".into(),
            role: "fullnode".into(),
            architecture: "x86_64".into(),
            ssh_port: 2222,
            ..SuiNode::default()
        };
        let net = network::get("testnet").expect("network");
        pin(&mut node, net).expect("pin");
        for phase in ["stop", "destroy"] {
            assert!(vars(&node, net, &Facts::default(), phase).is_ok());
        }
        let facts = Facts {
            controller: "192.0.2.1".into(),
            ssh_port: 22,
            ..Facts::default()
        };
        let prepared = vars(&node, net, &facts, "deploy").unwrap();
        assert_eq!(prepared["all"]["hosts"]["sui1"]["sui_ssh_port"], 22);
        assert!(
            vars(
                &node,
                net,
                &Facts {
                    ssh_port: 0,
                    ..facts
                },
                "deploy"
            )
            .is_err()
        );
    }

    #[test]
    fn preflight_refuses_small_hosts_and_cross_network_bundle_pins() {
        assert!(preflight(&Facts::default(), true, false).is_err());
        let net = network::get("testnet").expect("testnet");
        let mut node = SuiNode {
            name: "sui1".to_owned(),
            role: "fullnode".to_owned(),
            architecture: "x86_64".to_owned(),
            ..SuiNode::default()
        };
        pin(&mut node, net).expect("pin");
        let f = Facts {
            controller: "192.0.2.1".to_owned(),
            ssh_port: 22,
            ..Facts::default()
        };
        assert!(
            vars(
                &node,
                network::get("mainnet").expect("mainnet"),
                &f,
                "deploy"
            )
            .is_err()
        );
        assert!(
            !vars(&node, net, &f, "deploy")
                .expect("vars")
                .to_string()
                .contains("host_key")
        );
        assert!(
            allow_lists(
                &mut node,
                &Args {
                    rpc_allow: Some(vec!["0.0.0.0/0".to_owned()]),
                    ..Args::default()
                }
            )
            .is_err()
        );
    }
}
