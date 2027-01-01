// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc r --chain arc list`, `status`, `logs`, `start`, `stop` and
//! `restart`: reading and running an Arc RPC node.

use std::fmt::Write as _;

use erpc_chain::inventory::RpcNode;

use erpc_ssh::arc::{Action, Layer};

use erpc_ssh::{RemoteCommand, Session, Stream};

use serde_json::{Value, json};

use crate::account::commands::Outcome;

use crate::chains::arc::rpc::{find, open, target};

use crate::cli::error::CliError;

use crate::node::common::{Say, go_ahead};

use crate::node::host::Login;

/// The networks Arc has, in the order they are listed.
const NETWORKS: [&str; 2] = ["mainnet", "testnet"];

/// How far behind the public endpoint a node may be and still count as
/// caught up, in blocks.
pub(crate) const CAUGHT_UP_BLOCKS: u64 = 10;

/// What one of these verbs is asked about.
#[derive(Debug, Clone, Default)]
pub(crate) struct Args {
    pub network: String,
    pub name: String,
    pub login: Login,
}

/// Runs `erpc r --chain arc list`, for one network or every network with a vault.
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
                        "debug_api": n.debug_api,
                        "address": n.address,
                        "version": n.version,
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

fn render_list(all: &[(String, Vec<RpcNode>)]) -> String {
    if all.iter().all(|(_, nodes)| nodes.is_empty()) {
        return "no Arc RPC nodes yet: create one with `erpc r --chain arc init -n testnet --name <name> --host <address>`"
            .to_owned();
    }
    let mut out = String::new();
    for (network, nodes) in all {
        for n in nodes {
            let _ = writeln!(
                out,
                "{network}  {:<16} {:<8} {:<16} {:<8} {}",
                n.name,
                n.rpc_type,
                n.address,
                n.version,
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

/// Less free space than this for the chain data is a problem: an archive
/// node only grows, and a full one still needs room to compact.
const LOW_DISK_KB: u64 = 100_000_000;

/// An Arc node's state from its original authority controller.
// A report read from the node, one field per line it prints.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) execution: String,
    pub(crate) consensus: String,
    pub(crate) snapshots: String,
    pub(crate) firewall_unit: String,
    pub(crate) current: String,
    pub(crate) source_archive: String,
    pub(crate) source_platform: String,
    pub(crate) running: String,
    pub(crate) running_commit: Option<String>,
    pub(crate) chain_id: Option<u64>,
    pub(crate) head: Option<u64>,
    pub(crate) head_hash: Option<String>,
    pub(crate) head_timestamp: Option<u64>,
    pub(crate) observed_unix: Option<u64>,
    pub(crate) genesis_hash: Option<String>,
    pub(crate) syncing: String,
    pub(crate) public_head: Option<u64>,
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
    pub(crate) execution_authority: bool,
    pub(crate) consensus_authority: bool,
    pub(crate) original_authority: bool,
    pub(crate) credential: bool,
    pub(crate) snapshot_done: bool,
}

/// The `result` of a JSON-RPC answer.
fn rpc_result(text: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(text).ok()?;
    if value["jsonrpc"] != "2.0" || value["id"] != 1 || value.get("error").is_some() {
        return None;
    }
    value.get("result").cloned()
}

/// A quantity a JSON-RPC answer gives as hex.
fn rpc_quantity(text: &str) -> Option<u64> {
    rpc_result(text)
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|h| h.strip_prefix("0x"))
        .and_then(|h| u64::from_str_radix(h, 16).ok())
}

fn hex_quantity(value: &Value) -> Option<u64> {
    value
        .as_str()?
        .strip_prefix("0x")
        .and_then(|text| u64::from_str_radix(text, 16).ok())
}

fn block_hash(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    let raw = text.strip_prefix("0x")?;
    (raw.len() == 64 && raw.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

mod lifecycle;
mod operations;
mod setup;

pub(crate) use lifecycle::service;
use operations::started_result;
#[cfg(test)]
use operations::{journal_output, render_status, status_json};
pub(crate) use operations::{logs, status};
use setup::mb;
pub(crate) use setup::read_status;

#[cfg(test)]
mod tests {
    use erpc_chain::inventory::RpcNode;

    use erpc_ssh::arc::Layer;

    use super::{Status, render_list};

    const SAMPLE: &str = "unit_arc-execution=active\nunit_arc-consensus=active\nunit_arc-snapshots=inactive\n\
        unit_erpc-arc-firewall=active\ncurrent=/opt/arc/releases/da4633f5ab1551cdcc683816afd4815e4218588c1d37301dcb8db2403ad1f000\nsource_archive=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nsource_platform=x86_64-unknown-linux-gnu\nrunning=v0.8.1 (ab09dbfd)\nversion_info={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"cargo_version\":\"v0.8.1 (ab09dbfd)\",\"git_commit\":\"ab09dbfd9553a7ad48f9c134ec5e808c36512c74\"}}\n\
        chain_id={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x4cef52\"}\n\
        head={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x100\"}\n\
        genesis={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"hash\":\"0xe20e653af4441e8c6088e172b129d56420139824400477287b46e7101ae2bb1f\"}}\n\
        latest_block={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"number\":\"0x100\",\"timestamp\":\"0x7d0\",\"hash\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}\n\
        observed_unix=2000\n\
        syncing={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":false}\n\
        public_head={\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x104\"}\n\
        data_used_kb=120000000\ndata_free_kb=1700000000\nmem_execution=12000000000\nmem_consensus=\n\
        restarts_execution=0\nrestarts_consensus=1\nsince_execution=Fri 2026-10-23 10:00:00 UTC\n\
        firewall_table=yes\nfirewall_armed=no\noriginal_authority=yes\ncredential=yes\nsnapshot=done\n";

    fn node() -> RpcNode {
        RpcNode {
            name: "arc1".to_owned(),
            address: "192.0.2.10".to_owned(),
            version: "v0.8.1".to_owned(),
            commit: "ab09dbfd9553a7ad48f9c134ec5e808c36512c74".to_owned(),
            archive_sha256: "a".repeat(64),
            ..RpcNode::default()
        }
    }

    #[test]
    fn a_node_still_serving_the_old_release_says_so() {
        let s = Status::parse(&SAMPLE.replace("v0.8.1 (ab09dbfd)", "v0.8.0 (66ad2d5a)"));
        let problems = s.problems(&node(), 5_042_002);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("v0.8.0 (66ad2d5a)"));
    }

    #[test]
    fn the_status_reads_and_a_healthy_node_has_no_problems() {
        let s = Status::parse(SAMPLE);
        assert_eq!(s.chain_id, Some(5_042_002));
        assert_eq!(s.head, Some(256));
        assert_eq!(s.lag(), Some(4));
        assert_eq!(s.syncing, "no");
        assert_eq!(s.mem_consensus, None);
        assert!(s.snapshot_done && s.credential && s.firewall_table);
        assert!(
            s.problems(&node(), 5_042_002).is_empty(),
            "{:?}",
            s.problems(&node(), 5_042_002)
        );
    }

    #[test]
    fn a_stopped_lagging_or_wrong_node_says_why() {
        let s = Status::parse(
            &SAMPLE
                .replace("unit_arc-consensus=active", "unit_arc-consensus=failed")
                .replace("0x104", "0x200")
                .replace("source_archive=aaaaaaaa", "source_archive=bbbbbbbb")
                .replace("firewall_armed=no", "firewall_armed=yes"),
        );
        let problems = s.problems(&node(), 5_042_002);
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(
            s.problems(&node(), 5042)
                .iter()
                .any(|problem| problem.contains("genesis"))
        );
        let dead = Status::parse("unit_arc-execution=inactive\n");
        assert!(
            dead.problems(&node(), 5042)
                .iter()
                .any(|p| p.contains("does not answer"))
        );
    }

    #[test]
    fn applied_start_and_restart_preserve_full_observation_in_formatter_and_outcome() {
        use erpc_ssh::arc::Action;
        type Case = (&'static str, Layer, Option<bool>, fn(&mut Status));
        let cases: [Case; 4] = [
            ("lag", Layer::Both, Some(false), |state| {
                state.public_head = Some(267);
            }),
            ("partial", Layer::Execution, Some(false), |state| {
                state.consensus = "inactive".into();
            }),
            ("unknown", Layer::Both, None, |state| {
                state.public_head = None;
            }),
            ("healthy", Layer::Both, Some(true), |_| {}),
        ];
        let args = super::Args {
            network: "testnet".into(),
            name: "arc1".into(),
            ..Default::default()
        };
        for action in [Action::Start, Action::Restart] {
            for (name, layer, expected, change) in cases {
                for json_out in [false, true] {
                    let mut state = Status::parse(SAMPLE);
                    change(&mut state);
                    let full_problems = state.problems(&node(), 5_042_002);
                    let mut records = Vec::new();
                    let outcome = super::started_result(
                        &node(),
                        &args,
                        &state,
                        5_042_002,
                        (action, layer),
                        json_out,
                        |body| {
                            crate::emit_json_record(body, |line| records.push(line.to_owned()))
                                .unwrap();
                        },
                    );
                    assert_eq!(
                        matches!(outcome, crate::account::commands::Outcome::Done(_)),
                        expected == Some(true),
                        "{name}"
                    );
                    if expected != Some(true) {
                        assert!(matches!(
                            outcome,
                            crate::account::commands::Outcome::Problems(_)
                        ));
                    }
                    if json_out {
                        assert_eq!(records.len(), 1);
                        assert_eq!(records[0].lines().count(), 1);
                        let report: serde_json::Value = serde_json::from_str(&records[0]).unwrap();
                        assert_eq!(report["ready"], serde_json::json!(expected), "{name}");
                        assert_eq!(report["problems"], serde_json::json!(full_problems));
                        assert_eq!(report["operation"]["startup_requested"], true);
                        assert_eq!(
                            report["operation"]["action"],
                            if action == Action::Start {
                                "start"
                            } else {
                                "restart"
                            }
                        );
                        if name == "lag" {
                            assert_eq!(report["catchup"], "behind");
                        }
                        if name == "partial" {
                            assert_eq!(report["consensus"], "inactive");
                        }
                        if name == "unknown" {
                            assert_eq!(report["catchup"], "unknown");
                        }
                    } else {
                        assert!(records.is_empty());
                        let (crate::account::commands::Outcome::Done(message)
                        | crate::account::commands::Outcome::Problems(message)) = outcome
                        else {
                            unreachable!()
                        };
                        assert!(message.starts_with("Requested "));
                        for problem in full_problems {
                            assert!(message.contains(&problem));
                        }
                        if name == "unknown" {
                            assert!(message.contains("catch-up unknown"));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn required_local_observations_never_report_ready_when_missing_or_wrong() {
        type Change = fn(&mut Status);
        let changes: [Change; 10] = [
            |state| state.running_commit = None,
            |state| state.running_commit = Some("b".repeat(40)),
            |state| state.syncing = "yes".into(),
            |state| state.syncing = "unknown".into(),
            |state| state.head = None,
            |state| state.genesis_hash = Some("0x".to_owned() + &"b".repeat(64)),
            |state| state.head_timestamp = Some(1699),
            |state| state.head_timestamp = Some(2121),
            |state| state.credential = false,
            |state| state.snapshot_done = false,
        ];
        for change in changes {
            let mut state = Status::parse(SAMPLE);
            change(&mut state);
            let problems = state.problems(&node(), 5_042_002);
            assert!(!problems.is_empty());
            assert_eq!(state.readiness(&problems), Some(false));
        }
        let wrong_envelope = SAMPLE.replace("\"jsonrpc\":\"2.0\"", "\"jsonrpc\":\"1.0\"");
        let state = Status::parse(&wrong_envelope);
        assert!(
            state.head.is_none() && state.genesis_hash.is_none() && state.running_commit.is_none()
        );
        assert!(!state.problems(&node(), 5_042_002).is_empty());
    }

    #[test]
    fn public_reference_outage_is_explicit_unknown_without_inventing_local_failure() {
        let mut state = Status::parse(SAMPLE);
        state.public_head = None;
        let problems = state.problems(&node(), 5_042_002);
        assert!(problems.is_empty());
        assert_eq!(state.readiness(&problems), None);
        let report = super::status_json(&node(), "testnet", &state, &problems);
        assert!(report["ready"].is_null());
        assert_eq!(report["catchup"], "unknown");
        assert!(
            super::render_status(&node(), "testnet", &state, &problems)
                .contains("catch-up unknown")
        );
        let network = erpc_chain_arc::network::get("testnet").unwrap();
        assert!(state.release_matches(&node(), &network));
        let genesis = state.genesis_hash.take();
        assert!(!state.release_matches(&node(), &network));
        state.genesis_hash = genesis;
        state.current = "/unowned/v0.8.1".into();
        assert!(!state.release_matches(&node(), &network));
    }

    #[test]
    fn logs_keep_machine_ndjson_and_existing_human_streams_separate() {
        use erpc_ssh::Stream;
        let messages = [
            (Stream::Stdout, "native \"log\"\nsecond line"),
            (Stream::Stderr, "diagnostic\r\n\t"),
        ];
        for json in [false, true] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            super::journal_output(
                json,
                |sink| {
                    for (stream, line) in messages {
                        sink(stream, line);
                    }
                    Ok(())
                },
                |line| out.push(line.to_owned()),
                |line| err.push(line.to_owned()),
            )
            .unwrap();
            if json {
                assert!(err.is_empty());
                crate::emit_json_record(&serde_json::json!({"logs":"complete"}), |line| {
                    out.push(line.to_owned());
                })
                .unwrap();
                assert_eq!(out.len(), 3);
                for line in &out {
                    assert_eq!(line.lines().count(), 1);
                    assert!(serde_json::from_str::<serde_json::Value>(line).is_ok());
                }
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&out[0]).unwrap()["journal"],
                    messages[0].1
                );
            } else {
                assert_eq!(out, [messages[0].1]);
                assert_eq!(err, [messages[1].1]);
            }
        }
    }

    #[test]
    fn the_list_shows_each_node_or_how_to_make_one() {
        assert!(
            render_list(&[("testnet".to_owned(), Vec::new())]).contains("erpc r --chain arc init")
        );
        let shown = render_list(&[("testnet".to_owned(), vec![node()])]);
        assert!(shown.starts_with("testnet  arc1"), "{shown}");
        assert!(shown.ends_with("not deployed"), "{shown}");
    }
}
