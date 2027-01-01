// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Avalanche lifecycle with pinned host/identity, in-memory custody and external staking.

use crate::{
    cli::error::CliError,
    node::common::{self, Say},
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, avax::AvaxNode};

use erpc_chain_avax::{
    Network,
    registration::Registration,
    release::{self, Pin},
    status,
};

use erpc_core::chain::Role;

use erpc_ssh::{RemoteCommand, Session, Target, arc::Action, avax::IdentityAction};

use secrecy::{ExposeSecret, SecretString};

use serde_json::{Value, json};

use sha2::{Digest, Sha256};

use std::path::PathBuf;

fn contract(node: &AvaxNode) -> Result<erpc_ssh::avax::Contract, String> {
    let network = Network::parse(&node.network).ok_or("invalid stored network")?;
    if !["full", "archive"].contains(&node.rpc_type.as_str()) {
        return Err("invalid stored history policy".into());
    }
    Ok(erpc_ssh::avax::Contract {
        mainnet: network == Network::Mainnet,
        validator: node.validator,
        archive: node.rpc_type == "archive",
        owner: node.id.as_ref().map(|id| {
            let mut digest = Sha256::new();
            digest.update(b"erpc/avax/inventory-owner/v1\0");
            digest.update(id.as_bytes());
            digest.finalize().into()
        }),
    })
}

fn verify_contract(session: &Session, node: &AvaxNode, allow_missing: bool) -> Result<(), String> {
    session
        .run(
            &RemoteCommand::AvaxCheckContract {
                contract: contract(node)?,
                allow_missing,
            },
            None,
        )
        .map_err(|_| "remote network/role/history contract mismatch or missing".to_owned())?;
    Ok(())
}

fn mutator_preflight(
    node: &AvaxNode,
    verb: &str,
    verify: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if [
        "logs",
        "status",
        "plan",
        "prepare-registration",
        "validate-registration",
    ]
    .contains(&verb)
    {
        return Ok(());
    }
    if node.last_result.is_empty() && !["stop", "destroy"].contains(&verb) {
        return Err("init did not finish; retry init before changing this host".into());
    }
    verify()
}

fn json_journal(line: &str, stream: erpc_ssh::Stream) -> Value {
    json!({"journal": line, "stream": match stream { erpc_ssh::Stream::Stdout => "stdout", erpc_ssh::Stream::Stderr => "stderr" }})
}

fn one(sub: &ArgMatches, id: &str) -> Option<String> {
    sub.try_get_one::<String>(id).ok().flatten().cloned()
}

fn flag(sub: &ArgMatches, id: &str) -> bool {
    sub.try_get_one::<bool>(id)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn target(node: &AvaxNode, sub: &ArgMatches) -> Result<Target, String> {
    crate::node::host::target(
        crate::node::host::Endpoint {
            address: &node.address,
            port: node.ssh_port,
            user: &node.ssh_user,
            host_key: &node.host_key,
        },
        &crate::node::host::Login::from_args(sub),
    )
}

fn checked_output(session: &Session, cmd: &RemoteCommand) -> Result<Value, String> {
    let out = session.run(cmd, None).map_err(|e| e.to_string())?;
    serde_json::from_slice(&out.stdout).map_err(|_| "unreadable Avalanche node response".into())
}

fn pin(node: &AvaxNode) -> Pin {
    Pin {
        version: node.version.clone(),
        commit: node.commit.clone(),
        arch: node.arch.clone(),
        sha256: node.archive_sha256.clone(),
    }
}

fn set_pin(node: &mut AvaxNode, p: Pin) {
    node.version = p.version;
    node.commit = p.commit;
    node.arch = p.arch;
    node.archive_sha256 = p.sha256;
}

fn allow_lists(node: &mut AvaxNode, sub: &ArgMatches) -> Result<(), String> {
    for (name, public, list) in [
        ("rpc-allow", true, &mut node.rpc_allow),
        ("management-allow", false, &mut node.management_allow),
        ("monitoring-allow", false, &mut node.monitoring_allow),
    ] {
        if let Some(items) = sub.try_get_many::<String>(name).ok().flatten() {
            *list =
                crate::node::host::allow_list(name, &items.cloned().collect::<Vec<_>>(), public)?;
        }
        // Revalidate values read from inventory, too.
        *list = crate::node::host::allow_list(name, list, public)?;
    }
    Ok(())
}

fn facts(session: &Session) -> Result<crate::node::host::Facts, String> {
    let f = crate::node::host::facts(session)?;
    if !f.os.starts_with("ubuntu 24.") && !f.os.starts_with("ubuntu 26.") {
        return Err("Avalanche backend requires Ubuntu 24.04 or 26.04".into());
    }
    if !f.sudo || f.mem_kb < 15_000_000 || f.cpus < 8 {
        return Err("Avalanche requires passwordless sudo, 16 GB RAM and 8 logical CPUs".into());
    }
    Ok(f)
}

fn vars(
    node: &AvaxNode,
    f: &crate::node::host::Facts,
    phase: &str,
    purge: bool,
) -> Result<Value, String> {
    release::validate(&pin(node))?;
    let owner = contract(node)?
        .owner_label()
        .ok_or("reserve the inventory owner before host operations")?;
    if f.ssh_port == 0 {
        return Err("observed SSH listener is unavailable".into());
    }
    let mut v4 = node.management_allow.clone();
    let mut v6 = Vec::new();
    match f.controller_ip()? {
        std::net::IpAddr::V4(ip) => v4.push(ip.to_string()),
        std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    Ok(json!({"all":{"hosts":{node.name.clone():{
        "ansible_connection":"local","avax_owner":owner,"avax_network":node.network,"avax_type":node.rpc_type,"avax_validator":node.validator,
        "avax_version":node.version,"avax_commit":node.commit,"avax_sha256":node.archive_sha256,"avax_url":release::archive_url(&node.version,&node.arch)?,"avax_fingerprint":release::FINGERPRINT,
        "avax_rpc_allow":node.rpc_allow,"avax_monitoring_allow":node.monitoring_allow,"avax_fw_management_v4":v4,"avax_fw_management_v6":v6,"avax_ssh_port":f.ssh_port,
        "avax_new_identity":node.node_id.is_empty(),"avax_phase":phase,"avax_purge_data":purge,
        "avax_migrate_account":phase=="migrate-account","avax_expected_identity":node.identity_hashes,
        "avax_control_unit":erpc_ssh::python::systemd_command("/usr/local/lib/erpc/avax/control.py")?,
        "avax_control_condition":erpc_ssh::python::systemd_condition_command("/usr/local/lib/erpc/avax/control.py")?
    }}}}))
}

fn run_play(
    session: &Session,
    target: &Target,
    inventory: &str,
    path: &str,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String), String> {
    let mut bundle = erpc_ops::bundle::Bundle::new();
    for (path, bytes) in erpc_chain_avax::files() {
        bundle
            .add(path, bytes.to_vec())
            .map_err(|e| e.to_string())?;
    }
    bundle
        .add("rpc-firewall.py", erpc_ops::RPC_FIREWALL.to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add("inventory.yml", inventory.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let built = bundle.finish().map_err(|e| e.to_string())?;
    let run = erpc_ops::run::start(session, &built, path).map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Retry the same desired operation; identity and data are retained",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Avalanche operation failed (run {}); no database rollback was attempted",
            run.as_str()
        ));
    }
    Ok((run, built.sha256))
}

mod lifecycle;
mod operations;
mod setup;

use lifecycle::{init, read_registration, registration};
pub(crate) use operations::run;
use setup::{backup, identity, observation, play};

#[cfg(test)]
mod regression_tests {
    use super::*;
    #[test]
    fn actual_report_keeps_native_progress_when_gateway_is_unavailable() {
        let node = AvaxNode {
            name: "fixture".into(),
            node_id: "NodeID-fixture".into(),
            ..AvaxNode::default()
        };
        let mut s = json!({"authority":{"verified":true},"network":{"result":{"networkID":"5"}},"identity":{"result":{"nodeID":"NodeID-fixture"}},"chain_id":{"result":"0xa869"},"health":{"result":{"healthy":true}},"bootstrap":{"P":{"result":{"isBootstrapped":true}},"X":{"result":{"isBootstrapped":true}},"C":{"result":{"isBootstrapped":true}}}});
        let report = observation(&node, Network::Fuji, &s);
        assert_eq!(report["native_ready"], true);
        assert_eq!(report["gateway_ready"], false);
        assert_eq!(report["ready"], false);
        assert_eq!(report["external_reachability"], "not tested");
        s["gateway"] = s.clone();
        assert_eq!(observation(&node, Network::Fuji, &s)["ready"], true);
        let other = AvaxNode {
            node_id: "NodeID-other".into(),
            ..node
        };
        let report = observation(&other, Network::Fuji, &s);
        assert_eq!(report["native_ready"], false);
        assert_eq!(report["gateway_ready"], false);
    }

    #[test]
    fn failed_initialization_and_cross_scope_reject_all_mutators() {
        let failed = AvaxNode {
            network: "fuji".into(),
            rpc_type: "full".into(),
            ..AvaxNode::default()
        };
        for verb in [
            "deploy",
            "start",
            "stop",
            "restart",
            "update",
            "update-config",
            "destroy",
            "identity-backup",
            "identity-restore",
        ] {
            if ["stop", "destroy"].contains(&verb) {
                assert!(mutator_preflight(&failed, verb, || Ok(())).is_ok());
                assert!(mutator_preflight(&failed, verb, || Err("foreign scope".into())).is_err());
            } else {
                assert!(
                    mutator_preflight(&failed, verb, || panic!("failed init must not dispatch"))
                        .is_err()
                );
            }
            let initialized = AvaxNode {
                last_result: "initialized".into(),
                ..failed.clone()
            };
            assert!(
                mutator_preflight(&initialized, verb, || Err("remote is mainnet".into())).is_err()
            );
            assert!(mutator_preflight(&initialized, verb, || Ok(())).is_ok());
        }
    }
    #[cfg(unix)]
    #[test]
    fn actual_original_runtime_entrypoints_and_translated_ssh_listener() {
        use std::io::Write;
        let node = AvaxNode {
            name: "fixture".into(),
            id: Some("fixture-owner".into()),
            validator: true,
            network: "fuji".into(),
            rpc_type: "full".into(),
            version: "v1.15.2".into(),
            commit: "a".repeat(40),
            archive_sha256: "b".repeat(64),
            arch: "amd64".into(),
            ssh_port: 2222,
            ..AvaxNode::default()
        };
        let mut facts = crate::node::host::Facts {
            controller: "192.0.2.1".into(),
            ssh_port: 22,
            ..crate::node::host::Facts::default()
        };
        let inventory = vars(&node, &facts, "deploy", false).unwrap();
        let value = &inventory["all"]["hosts"]["fixture"];
        assert_eq!(value["avax_ssh_port"], 22);
        let other = AvaxNode {
            id: Some("other-fixture-owner".into()),
            ..node.clone()
        };
        assert_ne!(
            contract(&node).unwrap().owner_label(),
            contract(&other).unwrap().owner_label()
        );
        assert_eq!(
            value["avax_owner"],
            contract(&node).unwrap().owner_label().unwrap()
        );
        facts.ssh_port = 0;
        assert!(vars(&node, &facts, "deploy", false).is_err());
        let mut child = std::process::Command::new("python3")
            .arg("-B")
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../erpc-chain-avax/tests/entrypoints.py"),
            )
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(value).unwrap())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn json_logs_escape_arbitrary_journal_data_and_identify_stream() {
        let line = "quotes \" and newline\n control \u{1b}";
        let value = json_journal(line, erpc_ssh::Stream::Stderr);
        let encoded = serde_json::to_string(&value).unwrap();
        assert_eq!(encoded.lines().count(), 1);
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["journal"], line);
        assert_eq!(parsed["stream"], "stderr");
    }
}
