// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Dedicated Kaia RPC nodes with fixed network/retention and official snapshot bootstrap.

use crate::{
    account::commands::Outcome,
    chains::kaia::owned::{self, Node},
    node::common::{self, Say},
    node::host::Facts,
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, kaia::KaiaRpc};

use erpc_chain_kaia::Network;

use erpc_ops::bundle::{Built, Bundle};

use erpc_ssh::{RemoteCommand, Session, Target};

use serde_json::{Value, json};

use sha2::{Digest, Sha256};

fn one<'a>(args: &'a ArgMatches, name: &str) -> Option<&'a str> {
    args.try_get_one::<String>(name)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn yes(args: &ArgMatches) -> bool {
    args.try_get_one::<bool>("yes")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

pub(crate) fn owner(node: &Node) -> Result<&str, String> {
    node.id
        .as_deref()
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 80
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        .ok_or_else(|| "invalid Kaia inventory owner".into())
}

pub(crate) fn request(node: &Node, network: Network, action: &str) -> Result<Value, String> {
    if node.network != network.name()
        || node.genesis != network.genesis()
        || node.platform != "amd64"
    {
        return Err("stored Kaia network/platform contract differs".into());
    }
    let identity = serde_json::to_vec(&(&node.management_allow, node.ssh_port))
        .map_err(|_| "cannot encode Kaia configuration identity")?;
    let mut value = json!({"owner":owner(node)?,"network":network.name(),"role":"rpc","version":node.version,"commit":node.commit,"platform":node.platform,"storage":node.storage,"snapshot":node.snapshot,"genesis":node.genesis,"image":node.image,"action":action,"config_id":base16ct::lower::encode_string(&Sha256::digest(identity))});
    if let Node::Validator(cell) = node {
        value["role"] = json!("validator");
        for (key, field) in [
            ("node_kind", json!(cell.node_kind)),
            ("advertise", json!(cell.advertise)),
            ("peers", json!(cell.peers)),
            ("reward_address", json!(cell.reward_address)),
            ("manager_address", json!(cell.manager_address)),
            ("staking_address", json!(cell.staking_address)),
            ("gc_id", json!(cell.gc_id)),
        ] {
            value[key] = field;
        }
        value["config_id"] = json!(base16ct::lower::encode_string(&Sha256::digest(
            serde_json::to_vec(&(
                &node.management_allow,
                node.ssh_port,
                &cell.peers,
                &cell.reward_address,
                &cell.manager_address,
                &cell.staking_address,
                &cell.gc_id
            ))
            .map_err(|_| "cannot bind core-cell configuration")?
        )));
    }
    Ok(value)
}

fn reviewed(node: &Node, network: Network) -> Result<(), String> {
    network.qualify(&node.version)?;
    if node.commit != erpc_chain_kaia::release::COMMIT
        || node.image != erpc_chain_kaia::release::IMAGE
    {
        return Err("Kaia source/image differs from the reviewed catalog".into());
    }
    network.initial_capacity(&node.storage, &node.snapshot)?;
    Ok(())
}

pub(crate) fn control(
    session: &Session,
    node: &Node,
    network: Network,
    action: &str,
) -> Result<Value, String> {
    control_request(session, &request(node, network, action)?)
}

pub(crate) fn control_request(session: &Session, request: &Value) -> Result<Value, String> {
    let body = request.to_string();
    let output = session
        .run(
            &RemoteCommand::KaiaControl(erpc_ssh::kaia::Control::new()?),
            Some(body.as_bytes()),
        )
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid Kaia controller response".into())
}

fn target(node: &Node, args: &ArgMatches) -> Result<Target, String> {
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

fn host_check(facts: &Facts) -> Result<&'static str, String> {
    let ubuntu = facts
        .os
        .strip_prefix("ubuntu ")
        .and_then(|v| v.split_once('.'))
        .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
        .is_some_and(|v| v >= (24, 4));
    if !ubuntu || !facts.sudo || facts.mem_kb < 60_000_000 || facts.cpus < 8 {
        return Err(
            "Kaia hosts require Ubuntu 24.04+, passwordless sudo, 64 GB RAM and eight CPU cores"
                .into(),
        );
    }
    match facts.machine.as_str() {
        "x86_64" => Ok("amd64"),
        _ => Err("The reviewed Kaia OCI image supports Linux x86-64 only".into()),
    }
}

fn open(network: Network, args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        network.name(),
        one(args, "vault"),
        "erpc r --chain kaia init --network <network> --vault <vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "kaia", network.name())?,
        vault,
    ))
}

fn find(store: &Store<OpCli>, args: &ArgMatches, validator: bool) -> Result<Node, String> {
    let name = one(args, "name").ok_or("Kaia operation requires --name")?;
    owned::list(store, validator)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name)
        .ok_or_else(|| "Kaia node is not initialized in this network".into())
}

fn management(args: &ArgMatches, old: &[String]) -> Result<Vec<String>, String> {
    let values = args
        .try_get_many::<String>("management-allow")
        .ok()
        .flatten()
        .map_or_else(|| old.to_vec(), |v| v.cloned().collect());
    crate::node::host::allow_list("management", &values, false)
}

fn helper_sha() -> Result<String, String> {
    let mut hash = Sha256::new();
    for path in [
        "node/control.py",
        "node/bootstrap.py",
        "node/custody.py",
        "node/corecell.py",
        "node/coreaccount.py",
    ] {
        hash.update(
            erpc_chain_kaia::TEMPLATES
                .get_file(path)
                .ok_or("missing Kaia helper")?
                .contents(),
        );
    }
    hash.update(erpc_chain_kaia::CATALOG_BYTES);
    Ok(base16ct::lower::encode_string(&hash.finalize()))
}

fn systemd_control() -> Result<String, String> {
    erpc_ssh::python::systemd_command(&format!(
        "/usr/local/lib/erpc/kaia/releases/{}/control.py",
        helper_sha()?
    ))
}

fn variables(node: &Node, network: Network, facts: &Facts) -> Result<Value, String> {
    reviewed(node, network)?;
    let platform = host_check(facts)?;
    if let Node::Validator(cell) = node {
        let kind = erpc_chain_kaia::corecell::Kind::parse(&cell.node_kind)
            .ok_or("invalid core-cell kind")?;
        if facts.cpus < kind.threads() || facts.mem_kb < kind.memory_kib() {
            return Err(
                "host does not meet the documented CN/PN CPU and memory recommendation".into(),
            );
        }
    }
    if platform != node.platform {
        return Err("host platform differs from immutable Kaia inventory".into());
    }
    if facts.ssh_port == 0 {
        return Err("cannot establish the host SSH listener port".into());
    }
    let mut v4 = crate::node::host::allow_list("management", &node.management_allow, false)?;
    let mut v6 = Vec::new();
    match facts.controller_ip()? {
        std::net::IpAddr::V4(ip) => {
            let ip = ip.to_string();
            if !v4.contains(&ip) {
                v4.push(ip);
            }
        }
        std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    Ok(
        json!({"ansible_connection":"local","kaia_request":request(node,network,"prepare")?,"kaia_prepare_action":"prepare","kaia_helper_sha":helper_sha()?,"kaia_systemd_control":systemd_control()?,"kaia_management_v4":v4,"kaia_management_v6":v6,"kaia_ssh_port":facts.ssh_port}),
    )
}

mod operations;
mod setup;

#[cfg(test)]
pub(crate) use operations::report_status;
pub(crate) use operations::run;
#[cfg(all(test, unix))]
use setup::bundle;
#[cfg(test)]
use setup::emit_log;
use setup::{
    DeploymentOperations, HostDeployment, authorize_deploy, deploy, init, logs, play,
    run_deployment,
};

#[cfg(test)]
mod tests {
    struct InertOperations {
        events: Vec<&'static str>,
        fail: Option<&'static str>,
        started: bool,
    }
    impl InertOperations {
        fn step(&mut self, name: &'static str) -> Result<(), String> {
            self.events.push(name);
            if self.fail == Some(name) {
                Err("inert remote failure".into())
            } else {
                Ok(())
            }
        }
    }
    impl DeploymentOperations for InertOperations {
        fn is_validator(&self) -> bool {
            true
        }
        fn restore(&mut self) -> Result<(), String> {
            assert!(!self.started);
            self.step("custody-restore")
        }
        fn configure(&mut self, verb: &str, _args: &ArgMatches) -> Result<(), String> {
            assert_eq!(verb, "deploy");
            self.step("configure")
        }
        fn authorize_and_prepare(&mut self) -> Result<(), String> {
            self.step("authorize-and-prepare")
        }
        fn deploy(&mut self) -> Result<(), String> {
            self.step("deploy")?;
            self.started = true;
            Ok(())
        }
        fn finish(&mut self, verb: &str) -> Result<Value, String> {
            assert_eq!(verb, "deploy");
            self.step("finish")?;
            Ok(json!({"startup_requested":self.started}))
        }
    }

    #[test]
    fn parsed_restore_deploy_runs_the_real_orchestrator_and_stops_after_restore_errors() {
        let spec = erpc_core::chain::Verb {
            name: "deploy",
            about: "fixture",
            read_only: false,
        };
        let command = crate::chains::kaia::tree::args(clap::Command::new("deploy"), &spec, true);
        let restored = command
            .clone()
            .try_get_matches_from(["deploy", "--restore-custody", "--yes"])
            .unwrap();
        for fail in [Some("custody-restore"), Some("configure"), None] {
            let mut operations = InertOperations {
                events: Vec::new(),
                fail,
                started: false,
            };
            let result = run_deployment("deploy", &restored, &mut operations);
            match fail {
                Some("custody-restore") => assert_eq!(operations.events, ["custody-restore"]),
                Some("configure") => {
                    assert_eq!(operations.events, ["custody-restore", "configure"]);
                }
                None => assert_eq!(
                    operations.events,
                    [
                        "custody-restore",
                        "configure",
                        "authorize-and-prepare",
                        "deploy",
                        "finish"
                    ]
                ),
                _ => unreachable!(),
            }
            assert_eq!(result.is_ok(), fail.is_none());
            assert_eq!(operations.started, fail.is_none());
        }
        let normal = command.try_get_matches_from(["deploy", "--yes"]).unwrap();
        let mut operations = InertOperations {
            events: Vec::new(),
            fail: None,
            started: false,
        };
        run_deployment("deploy", &normal, &mut operations).unwrap();
        assert_eq!(
            operations.events,
            ["configure", "authorize-and-prepare", "deploy", "finish"]
        );
        let rpc = crate::chains::kaia::tree::args(clap::Command::new("deploy"), &spec, false);
        assert!(
            rpc.try_get_matches_from(["deploy", "--restore-custody"])
                .is_err()
        );
        for verb in ["start", "stop", "destroy", "update"] {
            let spec = erpc_core::chain::Verb {
                name: verb,
                about: "fixture",
                read_only: false,
            };
            assert!(
                crate::chains::kaia::tree::args(clap::Command::new(verb), &spec, true)
                    .try_get_matches_from([verb, "--restore-custody"])
                    .is_err()
            );
        }
    }

    #[test]
    fn candidate_uses_observed_ssh_listener_and_refuses_unknown_port() {
        let node = Node::rpc(KaiaRpc {
            id: Some("fixtureowner".into()),
            network: "kairos".into(),
            genesis: Network::Kairos.genesis().into(),
            image: erpc_chain_kaia::release::IMAGE.into(),
            version: Network::Kairos.recommended().into(),
            commit: erpc_chain_kaia::release::COMMIT.into(),
            platform: "amd64".into(),
            storage: "full".into(),
            snapshot: "genesis".into(),
            ssh_port: 2222,
            ..KaiaRpc::default()
        });
        let observed = "os=ubuntu 24.04\nmachine=x86_64\nmem_kb=64000000\ncpus=8\nsudo=yes\ncontroller=192.0.2.1\n";
        let candidate = variables(
            &node,
            Network::Kairos,
            &Facts::parse(&format!("{observed}ssh_port=22\n")),
        )
        .unwrap();
        assert_eq!(candidate["kaia_ssh_port"], 22);
        assert_eq!(node.ssh_port, 2222);
        for value in ["", "0", "invalid", "65536"] {
            let facts = Facts::parse(&format!("{observed}ssh_port={value}\n"));
            assert!(
                variables(&node, Network::Kairos, &facts)
                    .unwrap_err()
                    .contains("SSH listener")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rendered_startup_authenticates_paths_before_interpreting_helper_bytes() {
        use std::io::Write;
        let built = bundle("all: {hosts: {fixture: {ansible_connection: local}}}").unwrap();
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-kaia/tests/entrypoints.py");
        let mut child = std::process::Command::new("python3")
            .arg("-I")
            .arg("-B")
            .arg(script)
            .arg(systemd_control().unwrap())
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
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["rendered_entries"], 4);
        assert_eq!(report["inert_execution_scenarios"], 28);
    }

    use super::*;
    #[test]
    fn json_journal_lines_use_stdout_and_text_uses_the_diagnostic_sink() {
        let message = "first\nsecond\"\t";
        for (stream, name) in [
            (erpc_ssh::Stream::Stdout, "stdout"),
            (erpc_ssh::Stream::Stderr, "stderr"),
        ] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            emit_log(
                stream,
                message,
                true,
                &mut |v| stdout.push(v.to_string()),
                &mut |text| stderr.push(text.to_owned()),
            );
            assert!(stderr.is_empty());
            assert_eq!(stdout.len(), 1);
            assert_eq!(stdout[0].lines().count(), 1);
            let parsed: Value = serde_json::from_str(&stdout[0]).expect("NDJSON record");
            assert_eq!(parsed, json!({"journal":message,"stream":name}));
        }
        let mut stderr = Vec::new();
        emit_log(
            erpc_ssh::Stream::Stdout,
            message,
            false,
            &mut |_| panic!("text must not reach the JSON sink"),
            &mut |text| stderr.push(text.to_owned()),
        );
        assert_eq!(stderr, [message]);
    }
    #[test]
    fn public_request_binds_snapshot_retention_and_configuration() {
        let mut node = Node::rpc(KaiaRpc {
            id: Some("fixtureowner".into()),
            network: "mainnet".into(),
            genesis: Network::Mainnet.genesis().into(),
            version: erpc_chain_kaia::release::VERSION.into(),
            commit: erpc_chain_kaia::release::COMMIT.into(),
            image: erpc_chain_kaia::release::IMAGE.into(),
            platform: "amd64".into(),
            storage: "full".into(),
            snapshot: "genesis".into(),
            ..KaiaRpc::default()
        });
        let before = request(&node, Network::Mainnet, "status").expect("public request");
        node.management_allow.push("192.0.2.1".into());
        assert_ne!(
            before["config_id"],
            request(&node, Network::Mainnet, "status").expect("changed request")["config_id"]
        );
        assert!(request(&node, Network::Kairos, "status").is_err());
    }
}
