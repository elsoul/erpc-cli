// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What the `erpc r --chain arc` verbs share: the network's vault and RPC
//! nodes, reaching a node, its facts, the allow lists, the variables and
//! bundle of a run, and running a play to its end.

use std::net::IpAddr;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{RpcNode, Store};

use erpc_chain_arc::kind;

use erpc_chain_arc::network::Network;

use erpc_chain_arc::releases::{self, Platform};

use erpc_ops::bundle::{Built, Bundle};

use erpc_ssh::{RemoteCommand, Session, Target};

use serde_json::{Map, Value, json};

use crate::node::common::{Say, op_runner, store, vault_for};

use crate::node::host::Login;

/// The chain, as the inventory names it.
pub(crate) const CHAIN: &str = "arc";

/// Memory below which a node is refused: Arc asks for 64 GB, and a 64 GB
/// machine reports a little less.
pub(crate) const MIN_MEMORY_KB: u64 = 60_000_000;

/// The source-qualified credential-recipient ordering used by this profile.
pub(crate) const SUPPORTED_SYSTEMD: u32 = 255;

/// The network's vault, its store, and the RPC nodes in it.
pub(crate) struct Opened {
    pub(crate) vault: String,
    pub(crate) runner: OpCli,
    pub(crate) store: Store<OpCli>,
    pub(crate) nodes: Vec<RpcNode>,
    pub(crate) network: Network,
}

/// Opens the network's vault and reads its RPC nodes.
pub(crate) fn open(network: &str, vault_flag: Option<&str>, say: &Say) -> Result<Opened, String> {
    let net = erpc_chain_arc::network::get(network)
        .ok_or_else(|| format!("Arc has no network {network}"))?;
    let vault = vault_for(
        network,
        vault_flag,
        &format!("erpc r --chain arc init -n {network} --vault <vault id>"),
    )?;
    let runner = op_runner()?;
    let store = store(&runner, &vault, CHAIN, network)?;
    say.line("1Password  reading the inventory…");
    let nodes = store.rpc_nodes().map_err(|e| e.to_string())?;
    Ok(Opened {
        vault,
        runner,
        store,
        nodes,
        network: net,
    })
}

/// The stored node called `name`.
pub(crate) fn find<'a>(
    nodes: &'a [RpcNode],
    name: &str,
    network: &str,
) -> Result<&'a RpcNode, String> {
    nodes.iter().find(|n| n.name == name).ok_or_else(|| {
        format!("there is no Arc RPC node {name} on {network}; `erpc r --chain arc list -n {network}` shows them")
    })
}

/// The target that logs in to a stored node with its pinned host key.
pub(crate) fn target(node: &RpcNode, login: &Login) -> Result<Target, String> {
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

/// A host's facts, from [`RemoteCommand::NodeFacts`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) machine: String,
    pub(crate) mem_kb: u64,
    pub(crate) cpus: u32,
    pub(crate) cpu_max_mhz: u32,
    pub(crate) root_free_kb: u64,
    pub(crate) data_free_kb: Option<u64>,
    /// What is mounted at /var/lib/arc, when something is: a disk an
    /// earlier init gave the data.
    pub(crate) data_mount: String,
    pub(crate) systemd: u32,
    pub(crate) tpm: bool,
    pub(crate) controller: String,
    pub(crate) ssh_port: u16,
    pub(crate) sudo: bool,
}

impl Facts {
    pub(crate) fn parse(text: &str) -> Self {
        let mut f = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key {
                "machine" => value.clone_into(&mut f.machine),
                "mem_kb" => f.mem_kb = value.parse().unwrap_or(0),
                "cpus" => f.cpus = value.parse().unwrap_or(0),
                "cpu_max_mhz" => f.cpu_max_mhz = value.parse().unwrap_or(0),
                "root_free_kb" => f.root_free_kb = value.parse().unwrap_or(0),
                "data_free_kb" => f.data_free_kb = value.parse().ok(),
                "data_mount" => value.clone_into(&mut f.data_mount),
                "systemd" => f.systemd = value.parse().unwrap_or(0),
                "tpm" => f.tpm = value == "yes",
                "controller" => value.clone_into(&mut f.controller),
                "ssh_port" => f.ssh_port = value.parse().unwrap_or(0),
                "sudo" => f.sudo = value == "yes",
                _ => {}
            }
        }
        f
    }

    /// The release platform, from the machine.
    pub(crate) fn platform(&self) -> Result<Platform, String> {
        Platform::from_uname(&self.machine).ok_or_else(|| {
            format!(
                "the server is {}; arc-node is released for x86_64 and aarch64",
                self.machine
            )
        })
    }

    /// What stops an Arc node here, if anything.
    pub(crate) fn refusals(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.sudo {
            out.push("the login user cannot run sudo without a password".to_owned());
        }
        if self.systemd != SUPPORTED_SYSTEMD {
            out.push(format!(
                "systemd {} is outside the qualified original Arc profile (Ubuntu 24.04 / systemd {SUPPORTED_SYSTEMD})",
                self.systemd
            ));
        }
        if self.mem_kb < MIN_MEMORY_KB {
            out.push(format!(
                "{} GB of memory; Arc asks for 64 GB",
                self.mem_kb / 1_000_000
            ));
        }
        if let Err(e) = self.platform() {
            out.push(e);
        }
        out
    }

    /// The controller's address, as the node sees erpc's connection.
    pub(crate) fn controller_ip(&self) -> Result<IpAddr, String> {
        self.controller.parse().map_err(|_| {
            format!(
                "could not read the address erpc connects from ({:?}); the firewall needs it",
                self.controller
            )
        })
    }
}

/// Reads the host's facts.
pub(crate) fn facts(session: &Session) -> Result<Facts, String> {
    let out = session
        .run(&RemoteCommand::NodeFacts, None)
        .map_err(|e| e.to_string())?;
    Ok(Facts::parse(&String::from_utf8_lossy(&out.stdout)))
}

/// The type flags: `None` keeps what is stored.
#[derive(Debug, Clone, Default)]
pub(crate) struct KindFlags {
    /// `--type`.
    pub(crate) rpc_type: Option<String>,
    /// `--debug-api`.
    pub(crate) debug_api: Option<bool>,
    /// `--trusted-peers`.
    pub(crate) trusted_peers: Option<Vec<String>>,
    /// `--sentry-peers`.
    pub(crate) sentry_peers: Option<Vec<String>>,
}

mod operations;
mod setup;

pub(crate) use operations::run_play;
#[cfg(test)]
pub(crate) use setup::management;
pub(crate) use setup::{RunVars, bundle, with_kind};

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use erpc_chain::inventory::RpcNode;
    use serde_json::Value;

    use super::{Facts, KindFlags, RunVars, management, with_kind};

    #[cfg(unix)]
    #[test]
    fn actual_original_entrypoints_reject_unsafe_bytes_before_interpretation() {
        use std::io::Write as _;
        let command = erpc_ssh::RemoteCommand::ArcControl(
            erpc_ssh::arc::Control::new(&erpc_chain_arc::authority::profile()).unwrap(),
        )
        .line();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-arc/tests/authority_entrypoints.py");
        let mut child = std::process::Command::new("python3")
            .args(["-B"])
            .arg(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(serde_json::json!({"ssh":command}).to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn a_type_is_checked_and_fixed_once_stored() {
        let new = RpcNode {
            name: "arc1".to_owned(),
            ..RpcNode::default()
        };
        let full = with_kind(&new, false, &KindFlags::default()).expect("full by default");
        assert_eq!((full.rpc_type.as_str(), full.debug_api), ("full", false));
        let archive = with_kind(
            &new,
            false,
            &KindFlags {
                rpc_type: Some("archive".to_owned()),
                debug_api: Some(true),
                ..KindFlags::default()
            },
        )
        .expect("archive with debug");
        assert!(archive.debug_api);
        let kept = with_kind(&archive, true, &KindFlags::default()).expect("kept");
        assert_eq!((kept.rpc_type.as_str(), kept.debug_api), ("archive", true));
        let moved = with_kind(
            &archive,
            true,
            &KindFlags {
                rpc_type: Some("full".to_owned()),
                ..KindFlags::default()
            },
        );
        assert!(moved.expect_err("fixed").contains("cannot"));
        assert!(
            with_kind(
                &new,
                false,
                &KindFlags {
                    rpc_type: Some("Archive".to_owned()),
                    ..KindFlags::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn a_provider_needs_its_peers_and_no_debug_api() {
        let new = RpcNode::default();
        let flags = |debug: bool, peers: bool| KindFlags {
            rpc_type: Some("provider".to_owned()),
            debug_api: Some(debug),
            trusted_peers: peers.then(|| {
                vec![
                    format!("enode://{}@192.0.2.7:30303", "ab".repeat(64)),
                    format!("enode://{}@192.0.2.7:30303", "ab".repeat(64)),
                ]
            }),
            sentry_peers: peers
                .then(|| vec!["/ip4/192.0.2.8/tcp/27000/p2p/12D3KooWabc".to_owned()]),
        };
        let provider = with_kind(&new, false, &flags(false, true)).expect("provider");
        assert_eq!(provider.trusted_peers.len(), 1, "duplicates go");
        assert!(with_kind(&new, false, &flags(true, true)).is_err());
        assert!(with_kind(&new, false, &flags(false, false)).is_err());
        let peers_on_full = KindFlags {
            rpc_type: None,
            ..flags(false, true)
        };
        assert!(with_kind(&new, false, &peers_on_full).is_err());
    }

    fn facts() -> Facts {
        Facts::parse(
            "machine=x86_64\nmem_kb=65800000\ncpus=16\ncpu_max_mhz=5000\nroot_free_kb=400000000\n\
             data_free_kb=\nsystemd=255\ntpm=no\ncontroller=203.0.113.7\nssh_port=22\nsudo=yes\n",
        )
    }

    fn node() -> RpcNode {
        RpcNode {
            id: Some("iiiiiiiiiiiiiiiiiiiiiiiiii".into()),
            host_key: "inert-original-host-key".into(),
            consensus_public_key: "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".into(),
            rpc_type: "full".into(),
            name: "arc1".to_owned(),
            address: "192.0.2.10".to_owned(),
            ssh_user: "ubuntu".to_owned(),
            ssh_port: 22,
            version: "v0.8.1".to_owned(),
            commit: "ab09dbfd9".to_owned(),
            archive_sha256: "a".repeat(64),
            rpc_allow: vec!["198.51.100.0/24".to_owned()],
            management_allow: vec!["192.0.2.50".to_owned()],
            ..RpcNode::default()
        }
    }

    #[test]
    fn the_facts_read_and_a_small_or_old_host_is_refused() {
        let f = facts();
        assert_eq!(f.systemd, 255);
        assert_eq!(f.data_free_kb, None);
        assert_eq!(f.data_mount, "");
        assert_eq!(
            Facts::parse("data_mount=/dev/nvme0n1\n").data_mount,
            "/dev/nvme0n1"
        );
        assert!(f.refusals().is_empty(), "{:?}", f.refusals());
        let old = Facts {
            systemd: 249,
            mem_kb: 32_000_000,
            sudo: false,
            machine: "riscv64".to_owned(),
            ..f
        };
        assert_eq!(old.refusals().len(), 4);
    }

    #[test]
    fn the_firewall_always_admits_the_controller() {
        let v4: IpAddr = "203.0.113.7".parse().expect("ip");
        assert_eq!(management(&node(), v4).0, ["192.0.2.50", "203.0.113.7"]);
        let v6: IpAddr = "2001:db8::7".parse().expect("ip");
        let (four, six) = management(&node(), v6);
        assert_eq!(four, ["192.0.2.50"]);
        assert_eq!(six, ["2001:db8::7"]);
    }

    #[cfg(unix)]
    #[test]
    fn actual_ansible_request_and_register_fields_match_the_original_controller() {
        use std::io::Write as _;
        let network = erpc_chain_arc::network::get("testnet").unwrap();
        let node = node();
        let facts = facts();
        let variables = RunVars {
            node: &node,
            network: &network,
            facts: &facts,
            extra: serde_json::Map::new(),
        }
        .host_vars()
        .unwrap();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-arc/tests/authority_play.py");
        let payload = serde_json::to_string(&variables).unwrap();
        let mut child = std::process::Command::new("python3")
            .arg("-B")
            .arg(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Written beside the wait: a child that ends before it reads all of
        // its input is reported with its exit status and output.
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || stdin.write_all(payload.as_bytes()));
        let output = child.wait_with_output().unwrap();
        let written = writer.join().unwrap();
        assert!(
            written.is_ok() && output.status.success(),
            "input: {written:?}; {}; stdout: {}; stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if let Some(path) = std::env::var_os("ERPC_ARC_PUBLIC_TEST_VARS") {
            std::fs::write(path, serde_json::to_vec(&variables).unwrap()).unwrap();
        }
    }

    #[test]
    fn the_run_inventory_has_the_node_run_locally_and_not_its_address() {
        let network = erpc_chain_arc::network::get("testnet").expect("testnet");
        let n = node();
        let f = facts();
        let vars = RunVars {
            node: &n,
            network: &network,
            facts: &f,
            extra: serde_json::Map::new(),
        };
        let text = vars.inventory_json().expect("inventory");
        assert!(!text.contains("192.0.2.10"), "{text}");
        let doc: Value = serde_json::from_str(&text).expect("JSON");
        let host = &doc["all"]["hosts"]["arc1"];
        assert_eq!(host["ansible_connection"], "local");
        assert_eq!(host["arc_chain"], "arc-testnet");
        assert_eq!(host["arc_chain_id"], 5_042_002);
        assert_eq!(host["arc_follow"].as_array().expect("follow").len(), 3);
        assert_eq!(host["arc_fw_management_v4"][1], "203.0.113.7");
        assert!(
            host["arc_archive_url"]
                .as_str()
                .expect("url")
                .ends_with("arc-node-v0.8.1-x86_64-unknown-linux-gnu.tar.gz")
        );
        let built = super::bundle(&text).expect("bundle");
        assert_eq!(built.sha256.len(), 64);
    }
}
