// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc r --chain eth list`, `status`, `logs`, `start`, `stop` and
//! `restart`: reading and running an Ethereum RPC node.
//!
//! The node is judged by its own two layers: Reth's head against the block
//! Lighthouse's head carries, both layers done syncing, and Lighthouse
//! reaching Reth over the engine API. No public endpoint is asked.

use std::fmt::Write as _;

use erpc_chain::inventory::EthRpc;

use erpc_ssh::arc::{Action, Layer};

use erpc_ssh::{RemoteCommand, Session, Stream};

use serde_json::{Value, json};

use crate::account::commands::Outcome;

use crate::chains::eth::rpc::{find, open, target};

use crate::cli::error::CliError;

use crate::node::common::{Say, go_ahead};

use crate::node::host::{Login, gb};

/// The networks erpc runs Ethereum RPC nodes on, in the order they are listed.
const NETWORKS: [&str; 1] = ["mainnet"];

/// Max blocks Reth's head may trail Lighthouse's head and still count as caught up.
pub(crate) const CAUGHT_UP_BLOCKS: u64 = 2;

/// Less free space than this for the chain data is a problem.
const LOW_DISK_KB: u64 = 200_000_000;

/// What one of these verbs is asked about.
#[derive(Debug, Clone, Default)]
pub(crate) struct Args {
    pub network: String,
    pub name: String,
    pub login: Login,
}

/// Runs `erpc r --chain eth list`, for one network or every network with a vault.
pub(crate) fn list(network: Option<&str>, json_out: bool) -> Outcome {
    let say = Say { quiet: true };
    let keyless =
        match crate::account::keyless::path().and_then(|p| crate::account::keyless::load(&p)) {
            Ok(k) => k,
            Err(e) => return Outcome::Failed(e),
        };
    let networks: Vec<&str> = NETWORKS
        .into_iter()
        .filter(|n| network.is_none_or(|w| w == *n))
        .filter(|n| keyless.networks.contains_key(*n))
        .collect();
    let mut all = Vec::new();
    for n in networks {
        match open(n, None, &say) {
            Ok(opened) => all.push((n.to_owned(), opened.nodes)),
            Err(e) => return Outcome::Failed(format!("{n}: {e}")),
        }
    }
    if json_out {
        let nodes: Vec<Value> = all
            .iter()
            .flat_map(|(network, nodes)| {
                nodes.iter().map(move |n| {
                    json!({
                        "network": network,
                        "name": n.name,
                        "type": n.rpc_type,
                        "address": n.address,
                        "reth_version": n.reth_version,
                        "lighthouse_version": n.lighthouse_version,
                        "rpc_allow": n.rpc_allow,
                        "last_result": n.last_result,
                    })
                })
            })
            .collect();
        crate::print_json(&json!({ "nodes": nodes }));
        return Outcome::Done(String::new());
    }
    Outcome::Done(render_list(&all))
}

fn render_list(all: &[(String, Vec<EthRpc>)]) -> String {
    if all.iter().all(|(_, nodes)| nodes.is_empty()) {
        return "no Ethereum RPC nodes yet: create one with `erpc r --chain eth init -n mainnet --name <name> --host <address> --type full|archive`"
            .to_owned();
    }
    let mut out = String::new();
    for (network, nodes) in all {
        for n in nodes {
            let _ = writeln!(
                out,
                "{network}  {:<16} {:<8} {:<16} reth {:<8} lighthouse {:<8} {}",
                n.name,
                n.rpc_type,
                n.address,
                n.reth_version,
                n.lighthouse_version,
                if n.last_result.is_empty() {
                    "not deployed"
                } else {
                    &n.last_result
                }
            );
        }
    }
    out.trim_end().to_owned()
}

/// An Ethereum node's state, from [`RemoteCommand::EthStatus`].
// A report read from the node, one field per line it prints.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) execution: String,
    pub(crate) consensus: String,
    pub(crate) snapshot_unit: String,
    pub(crate) current: String,
    pub(crate) client_version: String,
    pub(crate) chain_id: Option<u64>,
    pub(crate) head: Option<u64>,
    pub(crate) syncing: String,
    pub(crate) peers: Option<u64>,
    /// Lighthouse: still syncing, `None` when it did not answer.
    pub(crate) cl_syncing: Option<bool>,
    pub(crate) cl_optimistic: bool,
    pub(crate) cl_el_offline: bool,
    pub(crate) cl_head_slot: Option<u64>,
    pub(crate) cl_peers: Option<u64>,
    /// The execution block Lighthouse's head carries.
    pub(crate) cl_head_block: Option<u64>,
    pub(crate) data_used_kb: Option<u64>,
    pub(crate) data_free_kb: Option<u64>,
    pub(crate) mem_execution: Option<u64>,
    pub(crate) mem_consensus: Option<u64>,
    pub(crate) restarts_execution: String,
    pub(crate) restarts_consensus: String,
    pub(crate) since_execution: String,
    pub(crate) firewall_table: bool,
    pub(crate) firewall_armed: bool,
    pub(crate) firewall_revoked: bool,
    pub(crate) jwt: bool,
    pub(crate) snapshot_done: bool,
}

/// The `result` of a JSON-RPC answer.
fn rpc_result(text: &str) -> Option<Value> {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("result").cloned())
}

/// A quantity a JSON-RPC answer gives as hex.
fn rpc_quantity(text: &str) -> Option<u64> {
    rpc_result(text)
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|h| h.strip_prefix("0x"))
        .and_then(|h| u64::from_str_radix(h, 16).ok())
}

/// A field of a beacon API answer's `data`: numbers come as strings.
fn beacon_data(text: &str) -> Option<Value> {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("data").cloned())
}

fn beacon_number(data: Option<&Value>, key: &str) -> Option<u64> {
    data?.get(key)?.as_str()?.parse().ok()
}

mod operations;
mod setup;

#[cfg(test)]
use operations::{after_start, journal_line};
pub(crate) use operations::{logs, service, status};
pub(crate) use setup::{head_line, read_status};
use setup::{render_status, status_json};

#[cfg(test)]
mod tests {
    #[test]
    fn actual_journal_route_emits_compact_json_on_stdout_for_both_remote_streams() {
        for stream in [erpc_ssh::Stream::Stdout, erpc_ssh::Stream::Stderr] {
            let (stdout, line) = super::journal_line(stream, "one\r\ntwo\"", true);
            assert!(stdout);
            assert_eq!(line.lines().count(), 1);
            let value: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value["line"], "one\r\ntwo\"");
        }
        assert!(!super::journal_line(erpc_ssh::Stream::Stderr, "ordinary diagnostic", false).0);
    }

    use erpc_chain::inventory::EthRpc;
    use erpc_ssh::arc::Layer;

    use super::{Status, after_start, render_list};

    const SAMPLE: &str = "unit_reth=active\nunit_lighthouse=active\nunit_reth-snapshot=inactive\n\
        unit_erpc-eth-firewall=active\ncurrent=/opt/ethereum/reth-v2.8.1--lighthouse-v8.3.2\n\
        client_version={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"reth/v2.8.1-d763342/x86_64-unknown-linux-gnu\"}\n\
        chain_id={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1\"}\n\
        head={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x190a4fd\"}\n\
        syncing={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":false}\n\
        peers={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x32\"}\n\
        cl_syncing={\"data\":{\"head_slot\":\"13000000\",\"sync_distance\":\"0\",\"is_syncing\":false,\"is_optimistic\":false,\"el_offline\":false}}\n\
        cl_peers={\"data\":{\"disconnected\":\"10\",\"connecting\":\"0\",\"connected\":\"80\",\"disconnecting\":\"0\"}}\n\
        cl_head_block=26256638\n\
        data_used_kb=1000000000\ndata_free_kb=900000000\nmem_execution=20000000000\nmem_consensus=\n\
        restarts_execution=0\nrestarts_consensus=0\nsince_execution=Sat 2026-10-24 10:00:00 UTC\n\
        firewall_table=yes\nfirewall_armed=no\njwt=yes\nsnapshot=done\n";

    fn node() -> EthRpc {
        EthRpc {
            name: "eth1".to_owned(),
            address: "192.0.2.10".to_owned(),
            rpc_type: "full".to_owned(),
            reth_version: "v2.8.1".to_owned(),
            lighthouse_version: "v8.3.2".to_owned(),
            ..EthRpc::default()
        }
    }

    #[test]
    fn the_status_reads_and_a_healthy_node_has_no_problems() {
        let s = Status::parse(SAMPLE);
        assert_eq!(s.chain_id, Some(1));
        assert_eq!(s.head, Some(26_256_637));
        assert_eq!(s.lag(), Some(1));
        assert_eq!((s.peers, s.cl_peers), (Some(50), Some(80)));
        assert_eq!(s.cl_head_slot, Some(13_000_000));
        assert!(s.caught_up());
        assert!(
            s.problems(&node(), 1).is_empty(),
            "{:?}",
            s.problems(&node(), 1)
        );
    }

    #[test]
    fn a_syncing_node_is_not_a_problem_but_a_cut_engine_is() {
        let syncing = Status::parse(
            &SAMPLE
                .replace("\"is_syncing\":false", "\"is_syncing\":true")
                .replace("cl_head_block=26256638", "cl_head_block=26256900"),
        );
        assert!(!syncing.caught_up());
        assert!(syncing.problems(&node(), 1).is_empty());
        let cut = Status::parse(&SAMPLE.replace("\"el_offline\":false", "\"el_offline\":true"));
        assert_eq!(cut.problems(&node(), 1).len(), 1);
        let lagging =
            Status::parse(&SAMPLE.replace("cl_head_block=26256638", "cl_head_block=26256700"));
        assert!(lagging.problems(&node(), 1)[0].contains("behind"));
        // Reth catching up from its snapshot while Lighthouse is synced, as a
        // new node does (eth1 on 2026-10-24).
        let catching_up = Status::parse(
            &SAMPLE
                .replace("cl_head_block=26256638", "cl_head_block=26263157")
                .replace(
                    "\"result\":false}\npeers",
                    "\"result\":{\"currentBlock\":\"0x190a3fd\"}}\npeers",
                ),
        );
        assert_eq!(catching_up.syncing, "yes");
        assert!(
            catching_up.problems(&node(), 1).is_empty(),
            "{:?}",
            catching_up.problems(&node(), 1)
        );
    }

    #[test]
    fn a_node_on_another_release_or_chain_says_so() {
        let s = Status::parse(
            &SAMPLE
                .replace("reth/v2.8.1-", "reth/v2.8.0-")
                .replace("lighthouse-v8.3.2\n", "lighthouse-v8.3.1\n")
                .replace("\"0x1\"", "\"0xaa36a7\"")
                .replace("firewall_armed=no", "firewall_armed=yes"),
        );
        assert_eq!(
            s.problems(&node(), 1).len(),
            4,
            "{:?}",
            s.problems(&node(), 1)
        );
        let dead = Status::parse("unit_reth=inactive\n");
        assert!(
            dead.problems(&node(), 1)
                .iter()
                .any(|p| p.contains("does not answer"))
        );
    }

    #[test]
    fn a_start_answers_for_the_layers_it_started() {
        let problems = vec![
            "lighthouse is inactive".to_owned(),
            "Reth is 40 blocks behind Lighthouse's head".to_owned(),
            "the firewall table is not loaded".to_owned(),
        ];
        assert_eq!(
            after_start(problems.clone(), Layer::Execution),
            ["the firewall table is not loaded"]
        );
        assert_eq!(after_start(problems, Layer::Both).len(), 2);
    }

    #[test]
    fn the_list_shows_each_node_or_how_to_make_one() {
        assert!(
            render_list(&[("mainnet".to_owned(), Vec::new())]).contains("erpc r --chain eth init")
        );
        let shown = render_list(&[("mainnet".to_owned(), vec![node()])]);
        assert!(shown.starts_with("mainnet  eth1"), "{shown}");
        assert!(shown.ends_with("not deployed"), "{shown}");
    }
}
