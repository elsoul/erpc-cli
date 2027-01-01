// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0
//! Dedicated NEAR follower lifecycle with persistent original identity.

use crate::{
    account::commands::Outcome,
    node::common::{self, Say},
    node::host::Facts,
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{
    Store,
    near::{NearRpc, Validator},
};

use erpc_chain_near::network::{self, Network};

use erpc_ops::bundle::{Built, Bundle};

use erpc_ssh::{
    RemoteCommand, Session, Target,
    near::{Action, Contract},
};

use secrecy::ExposeSecret as _;

use serde_json::{Value, json};

use sha2::{Digest, Sha256};

use zeroize::Zeroizing;

fn registration(
    node: &NearRpc,
    network: Network,
) -> Result<erpc_chain_near::staking::Registration, String> {
    let value = node
        .validator
        .as_ref()
        .ok_or("validator reservation is missing")?;
    let registration = erpc_chain_near::staking::Registration {
        network: network.name.into(),
        validator_account: value.account_id.clone(),
        owner_account: value.owner_account.clone(),
        staking_public_key: value.public_key.clone(),
        commission_basis_points: value.commission_basis_points,
    };
    registration.validate()?;
    Ok(registration)
}

fn contract(node: &NearRpc, network: Network) -> Result<Contract, String> {
    let mut value = json!({"owner":owner(node)?,"network":network.name,"role":"rpc","genesis_hash":network.genesis_hash});
    if node.validator.is_some() {
        let reservation = registration(node, network)?;
        value["role"] = json!("validator");
        value["validator_account"] = json!(reservation.validator_account);
        value["owner_account"] = json!(reservation.owner_account);
        value["staking_public_key"] = json!(reservation.staking_public_key);
        value["commission_basis_points"] = json!(reservation.commission_basis_points);
    }
    Contract::new(&serde_json::to_vec(&value).map_err(|_| "cannot encode NEAR owner")?)
}

fn control(
    session: &Session,
    node: &NearRpc,
    network: Network,
    action: Action,
) -> Result<Value, String> {
    let request = json!({"policy_sha256":policy(node)?}).to_string();
    let output = session
        .run(
            &RemoteCommand::NearControl {
                action,
                contract: contract(node, network)?,
            },
            Some(request.as_bytes()),
        )
        .map_err(|e| e.to_string())?;
    if output.stdout.is_empty() {
        return Ok(json!({"operation":"complete"}));
    }
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid NEAR control response".into())
}

fn host_check(facts: &Facts, network: Network, validator: bool) -> Result<(), String> {
    let ubuntu = facts
        .os
        .strip_prefix("ubuntu ")
        .and_then(|v| v.split_once('.'))
        .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
        .is_some_and(|v| v >= (24, 4));
    let minimum = if validator {
        60_000_000
    } else if network.name == "mainnet" {
        30_000_000
    } else {
        15_000_000
    };
    if !ubuntu || !facts.sudo || facts.mem_kb < minimum || facts.cpus < 16 {
        return Err("NEAR requires Ubuntu 24.04+, passwordless sudo, 16 CPU cores and 64 GB validator / 32 GB mainnet RPC / 16 GB testnet RPC RAM".into());
    }
    network.platform(&facts.machine)
}

fn open(network: Network, args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        network.name,
        one(args, "vault"),
        "erpc r --chain near init --network <network> --vault <vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "near", network.name)?,
        vault,
    ))
}

fn find(store: &Store<OpCli>, args: &ArgMatches, validator: bool) -> Result<NearRpc, String> {
    let name = one(args, "name").ok_or("NEAR operation requires --name")?;
    store
        .near_nodes(validator)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name)
        .ok_or_else(|| "NEAR node is not initialized in this network".into())
}

fn ranges(args: &ArgMatches, name: &str, old: &[String]) -> Result<Vec<String>, String> {
    let clear = match name {
        "rpc-allow" => "clear-rpc-allow",
        "metrics-allow" => "clear-metrics-allow",
        _ => "unused",
    };
    if args
        .try_get_one::<bool>(clear)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
    {
        if args.try_get_many::<String>(name).ok().flatten().is_some() {
            return Err("cannot set and clear the same ingress range".into());
        }
        return Ok(Vec::new());
    }
    let values = args
        .try_get_many::<String>(name)
        .ok()
        .flatten()
        .map_or_else(|| old.to_vec(), |v| v.cloned().collect());
    crate::node::host::allow_list(name, &values, false)
}

fn policy(node: &NearRpc) -> Result<String, String> {
    let bytes = serde_json::to_vec(&(
        &node.management_allow,
        &node.rpc_allow,
        &node.metrics_allow,
        node.ssh_port,
    ))
    .map_err(|_| "invalid NEAR policy")?;
    Ok(base16ct::lower::encode_string(&Sha256::digest(bytes)))
}

fn variables(node: &NearRpc, network: Network, facts: &Facts) -> Result<Value, String> {
    host_check(facts, network, node.validator.is_some())?;
    if facts.ssh_port == 0 {
        return Err("cannot establish the host SSH listener port".into());
    }
    let mut random = [0_u8; 16];
    getrandom::fill(&mut random).map_err(|_| "cannot create a unique deployment intent")?;
    let intent = erpc_ssh::sui::Confirmation::new(random);
    if node.platform != facts.machine {
        return Err("NEAR host architecture changed".into());
    }
    let mut v4 = crate::node::host::allow_list("management", &node.management_allow, false)?;
    let mut v6 = Vec::new();
    match facts.controller_ip()? {
        std::net::IpAddr::V4(ip) => {
            if !v4.contains(&ip.to_string()) {
                v4.push(ip.to_string());
            }
        }
        std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    let rpc = crate::node::host::allow_list("RPC", &node.rpc_allow, false)?;
    let metrics = crate::node::host::allow_list("metrics", &node.metrics_allow, false)?;
    let (config, genesis) = erpc_core::endpoints::near_artifacts(network.name, network.commit)
        .ok_or("unsupported NEAR artifact network")?;
    Ok(
        json!({"ansible_connection":"local","near_contract":contract(node,network)?.encoded(),"near_network":network.name,"near_validator":node.validator.is_some(),"near_systemd_control":erpc_ssh::python::systemd_command("/usr/local/lib/erpc/near/control.py")?,
        "near_management_v4":v4,"near_management_v6":v6,"near_ssh_port":facts.ssh_port,"near_rpc_allow":rpc,"near_metrics_allow":metrics,
        "near_prepare":{"intent":intent.text(),"config_url":config,"genesis_url":genesis,"bootstrap_url":erpc_core::endpoints::near_bootstrap(network.name).ok_or("unsupported bootstrap network")?,"rpc_public":!node.rpc_allow.is_empty(),"metrics_public":!node.metrics_allow.is_empty(),"policy_sha256":policy(node)?,"allow_pending_upgrade":false}}),
    )
}

fn bundle(inventory: &str) -> Result<Built, String> {
    let mut bundle = Bundle::new();
    add_templates(&erpc_chain_near::TEMPLATES, &mut bundle)?;
    bundle
        .add("inventory.yml", inventory.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add("rpc-firewall.py", erpc_ops::RPC_FIREWALL.to_vec())
        .map_err(|e| e.to_string())?;
    bundle.finish().map_err(|e| e.to_string())
}

fn preparation_variables(
    node: &NearRpc,
    network: Network,
    facts: &Facts,
    verb: &str,
) -> Result<Value, String> {
    let mut vars = variables(node, network, facts)?;
    vars["near_prepare"]["allow_pending_upgrade"] = json!(verb == "update");
    Ok(vars)
}

mod operations;
mod setup;

#[cfg(test)]
use operations::journal;
#[cfg(test)]
pub(crate) use operations::report_status;
pub(crate) use operations::run;
use operations::{add_templates, one, owner, play, target, yes};
use setup::{deploy, init, observed_status, registration_action, runtime_qualified};

#[cfg(test)]
mod journal_tests {
    #[test]
    fn original_status_requires_the_exact_current_network_release_without_erasing_its_receipt() {
        for name in ["mainnet", "testnet"] {
            let network = erpc_chain_near::network::get(name).unwrap();
            let original = serde_json::json!({"ready":true,"producer_eligible":true,"installed":{
                "version":network.version,"commit":network.commit,"image":network.image}});
            assert!(super::runtime_qualified(network, &original));
            assert_eq!(
                super::observed_status(network, original.clone()).unwrap()["ready"],
                true
            );
            for field in ["version", "commit", "image"] {
                let mut old = original.clone();
                old["installed"][field] = serde_json::json!("original-older-value");
                assert!(!super::runtime_qualified(network, &old));
                let report = super::observed_status(network, old.clone()).unwrap();
                assert_eq!(report["installed"], old["installed"]);
                assert_eq!(report["release_qualified"], false);
                assert_eq!(report["ready"], false);
                assert_eq!(report["producer_eligible"], false);
            }
            for malformed in [
                serde_json::Value::Null,
                serde_json::json!([]),
                serde_json::json!(true),
            ] {
                assert!(super::observed_status(network, malformed).is_err());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn parsed_update_reaches_the_carried_forward_recovery_with_original_data() {
        use std::io::Write as _;
        let network = erpc_chain_near::network::get("mainnet").unwrap();
        let node = erpc_chain::inventory::near::NearRpc {
            id: Some("fixtureowner".into()),
            name: "fixture".into(),
            version: network.version.into(),
            commit: network.commit.into(),
            platform: "x86_64".into(),
            ssh_port: 22,
            ..Default::default()
        };
        let facts = crate::node::host::Facts::parse(
            "os=ubuntu 24.04\nmachine=x86_64\nmem_kb=131072000\ncpus=16\nsudo=yes\ncontroller=192.0.2.1\nssh_port=22\n",
        );
        for verb in ["deploy", "update", "update-config"] {
            let mut arguments = vec!["rpc", "--chain", "near", "--network", "mainnet", verb];
            if verb == "update" {
                arguments.extend(["--version", network.version]);
            }
            let parsed = crate::node::tree::command(
                erpc_core::chain::Role::Rpc,
                erpc_core::chain::Chain::Near,
            )
            .try_get_matches_from(arguments)
            .unwrap();
            let (selected, _) = parsed.subcommand().unwrap();
            let vars = super::preparation_variables(&node, network, &facts, selected).unwrap();
            assert_eq!(
                vars["near_prepare"]["allow_pending_upgrade"],
                verb == "update"
            );
            if verb != "update" {
                continue;
            }
            let inventory = serde_json::json!({"all":{"hosts":{"fixture":vars}}}).to_string();
            let built = super::bundle(&inventory).unwrap();
            let python =
                std::env::var("ERPC_TEST_ANSIBLE_PYTHON").unwrap_or_else(|_| "python3".into());
            let mut child = std::process::Command::new(python)
                .args(["-I", "-B"])
                .arg(
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("tests/near_forward_play.py"),
                )
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&built.bytes).unwrap();
            let result = child.wait_with_output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let result: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(result["version"], "2.14.0");
            assert_eq!(result["original_data_preserved"], true);
            if std::env::var_os("ERPC_TEST_ANSIBLE_PYTHON").is_some() {
                assert_eq!(result["templated"], true);
            }
        }
    }

    #[test]
    fn firewall_uses_host_listener_across_port_translation_and_refuses_unknown_ports() {
        let network = erpc_chain_near::network::get("testnet").unwrap();
        let node = erpc_chain::inventory::near::NearRpc {
            id: Some("fixtureowner".into()),
            version: network.version.into(),
            commit: network.commit.into(),
            platform: "x86_64".into(),
            ssh_port: 2222,
            ..Default::default()
        };
        let observed = "os=ubuntu 24.04\nmachine=x86_64\nmem_kb=32000000\ncpus=16\nsudo=yes\ncontroller=192.0.2.1\n";
        for port in [22, 2222] {
            let facts = crate::node::host::Facts::parse(&format!("{observed}ssh_port={port}\n"));
            let vars = super::variables(&node, network, &facts).unwrap();
            assert_eq!(vars["near_ssh_port"], port);
            assert_eq!(node.ssh_port, 2222);
        }
        for value in ["", "0", "invalid", "65536"] {
            let facts = crate::node::host::Facts::parse(&format!("{observed}ssh_port={value}\n"));
            assert!(
                super::variables(&node, network, &facts)
                    .unwrap_err()
                    .contains("SSH listener")
            );
        }
        assert!(
            super::variables(&node, network, &crate::node::host::Facts::parse(observed)).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn rendered_startup_authenticates_paths_before_interpreting_helper_bytes() {
        use std::io::Write;
        let built = super::bundle("all: {hosts: {fixture: {ansible_connection: local}}}").unwrap();
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-near/tests/entrypoints.py");
        let mut child = std::process::Command::new("python3")
            .arg("-I")
            .arg("-B")
            .arg(script)
            .arg(erpc_ssh::python::systemd_command("/usr/local/lib/erpc/near/control.py").unwrap())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&built.bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["rendered_entries"], 4);
        assert_eq!(report["inert_execution_scenarios"], 28);
    }

    #[test]
    fn json_journal_records_never_emit_unencoded_lines_on_either_stream() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        for line in ["node started", "quoted \"value\" and\nnewline"] {
            super::journal(
                line,
                true,
                |s| out.push(s.to_owned()),
                |s| err.push(s.to_owned()),
            );
        }
        assert!(err.is_empty());
        assert_eq!(out.len(), 2);
        for record in out {
            assert_eq!(record.lines().count(), 1);
            assert!(
                serde_json::from_str::<serde_json::Value>(&record).expect("NDJSON")["journal"]
                    .is_string()
            );
        }
        super::journal(
            "plain",
            false,
            |_| panic!("human logs stay on stderr"),
            |s| err.push(s.to_owned()),
        );
        assert_eq!(err, ["plain"]);
    }
}
