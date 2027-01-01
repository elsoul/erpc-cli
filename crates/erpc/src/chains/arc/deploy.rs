// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc r --chain arc deploy`, `update-config`, `update`, `plan` and
//! `destroy`: the changes to an Arc RPC node that run a play on it.
//!
//! - **deploy** puts the consensus key in place when the node has none (from
//!   1Password, over SSH standard input, into `systemd-creds`), runs
//!   `deploy.yml`, confirms the firewall from a fresh connection and reads
//!   the node's state back.
//! - **update-config** stores new allow lists, `debug` and `trace` or a
//!   provider's peers, if given, and runs the same play for the units and
//!   the firewall alone.
//! - **update** pins another release, refuses a move that needs a migration,
//!   runs `update.yml`, and stores the new pin only once the node runs it.
//! - **plan** says what each of those would do, and changes nothing.
//! - **destroy** runs `destroy.yml`; the 1Password items stay.

use std::fmt::Write as _;

use erpc_chain::inventory::RpcNode;

use erpc_chain_arc::{key, plays, releases};

use erpc_ssh::Session;

use serde_json::{Map, Value, json};

use crate::account::commands::Outcome;

use crate::chains::arc::ops::{CAUGHT_UP_BLOCKS, Status, read_status};

use crate::chains::arc::rpc::{
    Facts, KindFlags, Opened, RunVars, facts, find, open, run_play, target, with_kind,
};

use crate::cli::error::CliError;

use crate::node::common::{Say, go_ahead};

use crate::node::host::{Login, allow_list};

/// What a change to a node was asked to do.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)] // Independent CLI switches, not persisted lifecycle state.
pub(crate) struct Args {
    /// The network.
    pub network: String,
    /// The node.
    pub name: String,
    /// How to log in.
    pub login: Login,
    /// Do not ask.
    pub yes: bool,
    /// `update` and `plan`: the release to move to.
    pub version: Option<String>,
    /// `update-config`: who may reach RPC; `None` keeps what is stored.
    pub rpc_allow: Option<Vec<String>>,
    /// `update-config`: who may reach SSH besides erpc.
    pub management_allow: Option<Vec<String>>,
    /// `update-config`: who may scrape metrics.
    pub monitoring_allow: Option<Vec<String>>,
    /// `update-config`: `debug` and `trace`, and a provider's peers; the
    /// type itself is fixed at init.
    pub kind: KindFlags,
    /// `destroy`: delete the chain data too.
    pub purge_data: bool,
    /// `destroy`: then remove the node's item from the inventory, so the
    /// name and the server can be set up again, as another type too. The
    /// consensus key's item stays.
    pub forget: bool,
    /// `plan`: `deploy`, `update` or `update-config`.
    pub change: String,
    /// Explicitly rewrap the same original key, then continue deployment.
    pub restore_custody: bool,
    /// Quarantine an incomplete initial bootstrap; active history is never reset.
    pub reset_bootstrap: bool,
}

/// A node opened for a change: its vault, the node, a session to it, its
/// facts and its state.
struct Reached {
    opened: Opened,
    node: RpcNode,
    target: erpc_ssh::Target,
    session: Session,
    facts: Facts,
    status: Status,
}

fn reach(args: &Args, say: &Say) -> Result<Reached, String> {
    let opened = open(&args.network, None, say)?;
    let node = find(&opened.nodes, &args.name, &args.network)?.clone();
    // Init records its result only once the host is prepared.
    if node.last_result.is_empty() {
        return Err(format!(
            "{} has not finished init; run `erpc r --chain arc init -n {} --name {}` again",
            node.name, args.network, node.name
        ));
    }
    let target = target(&node, &args.login)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = facts(&session)?;
    let refusals = facts.refusals();
    if !refusals.is_empty() {
        return Err(format!("{}: {}", node.name, refusals.join("; ")));
    }
    let status = read_status(&session, &node, &opened.network)?;
    Ok(Reached {
        opened,
        node,
        target,
        session,
        facts,
        status,
    })
}

/// Puts the consensus key in place when the node has none: read from
/// 1Password into memory, sent on standard input to `systemd-creds`.
fn put_key(r: &Reached, node: &RpcNode, say: &Say, restore: bool) -> Result<(), String> {
    if r.status.credential && !restore {
        return Ok(());
    }
    let stored = key::StoredKey {
        public_key: node.consensus_public_key.clone(),
        reference: r
            .opened
            .store
            .arc_key_reference(node)
            .map_err(|e| e.to_string())?
            .ok_or("original Arc key reservation is incomplete; resume init")?
            .to_string(),
    };
    let owner = key::Owner {
        vault: &r.opened.vault,
        network: r
            .opened
            .network
            .chain
            .strip_prefix("arc-")
            .ok_or("unknown Arc network")?,
        name: &node.name,
        item: node.id.as_deref().ok_or("original Arc item is missing")?,
    };
    let consensus = key::read(&r.opened.runner, &owner, &stored).map_err(|e| e.to_string())?;
    crate::chains::arc::authority::import_key(
        &r.session,
        node,
        &r.opened.network,
        &consensus,
        restore,
    )?;
    say.line("key        original encrypted identity verified");
    Ok(())
}

fn vars<'a>(
    r: &'a Reached,
    node: &'a RpcNode,
    phase: &str,
    extra: Map<String, Value>,
) -> RunVars<'a> {
    let mut extra = extra;
    extra.insert("arc_phase".to_owned(), json!(phase));
    RunVars {
        node,
        network: &r.opened.network,
        facts: &r.facts,
        extra,
    }
}

/// Records how a run ended in the node's item; a 1Password prompt that has
/// timed out after a long run is a warning, not a failure.
fn record(r: &Reached, node: RpcNode, run: &str, result: &str, say: &Say) -> RpcNode {
    match r.opened.store.update_rpc_node(&RpcNode {
        last_run: run.to_owned(),
        last_result: result.to_owned(),
        ..node.clone()
    }) {
        Ok(stored) => stored,
        Err(e) => {
            say.line(&format!(
                "warning    the run is not recorded in 1Password: {e}"
            ));
            node
        }
    }
}

fn done(text: String, json_out: bool, body: &Value) -> Outcome {
    if json_out {
        crate::print_json(body);
        Outcome::Done(String::new())
    } else {
        Outcome::Done(text)
    }
}

mod operations;
mod setup;

pub(crate) use operations::{destroy, plan, update};
pub(crate) use setup::{deploy, update_config};
use setup::{failed_update, list_or_nobody, observed_done, with_lists};

#[cfg(test)]
mod tests {
    #[test]
    fn completed_play_cannot_be_reported_as_healthy_without_native_evidence() {
        let node = erpc_chain::inventory::RpcNode {
            name: "fixture".into(),
            version: "v0.8.1".into(),
            commit: "ab09dbfd9553a7ad48f9c134ec5e808c36512c74".into(),
            ..Default::default()
        };
        let missing = crate::chains::arc::ops::Status::default();
        for operation in ["deploy", "update-config", "update"] {
            assert!(matches!(
                super::observed_done(
                    &node,
                    "testnet",
                    &missing,
                    operation,
                    false,
                    serde_json::json!({})
                ),
                crate::account::commands::Outcome::Problems(_)
            ));
        }
    }

    use erpc_chain::inventory::RpcNode;

    use super::{Args, KindFlags, failed_update, with_lists};
    use crate::chains::arc::ops::Status;

    #[test]
    fn a_failed_update_does_not_invent_an_automatic_database_rollback() {
        let old = RpcNode {
            name: "arc1".to_owned(),
            version: "v0.8.0".to_owned(),
            ..RpcNode::default()
        };
        let next = RpcNode {
            version: "v0.8.1".to_owned(),
            ..old.clone()
        };
        let back = Status::parse("running=v0.8.0 (66ad2d5a)\nhead=0x10\npublic_head=0x10\n");
        let said = failed_update(&old, &next, Some(&back), "play failed".to_owned());
        assert!(
            said.starts_with(
                "v0.8.1 did not complete: the previous release is still observed on arc1"
            ),
            "{said}"
        );
        let stuck = Status::parse("running=\n");
        assert_eq!(
            failed_update(&old, &next, Some(&stuck), "play failed".to_owned()),
            "play failed"
        );
        assert_eq!(
            failed_update(&old, &next, None, "play failed".to_owned()),
            "play failed"
        );
    }

    #[test]
    fn update_config_changes_only_the_lists_it_is_given() {
        let node = RpcNode {
            rpc_allow: vec!["198.51.100.0/24".to_owned()],
            monitoring_allow: vec!["192.0.2.50".to_owned()],
            rpc_type: "full".to_owned(),
            ..RpcNode::default()
        };
        let (same, unchanged) = with_lists(&node, &Args::default()).expect("same");
        assert_eq!(same, node);
        assert!(unchanged.is_empty());
        let args = Args {
            rpc_allow: Some(vec!["198.51.100.0/24".to_owned(), "203.0.113.9".to_owned()]),
            monitoring_allow: Some(vec!["192.0.2.50".to_owned()]),
            ..Args::default()
        };
        let (next, changes) = with_lists(&node, &args).expect("changed");
        assert_eq!(next.rpc_allow, ["198.51.100.0/24", "203.0.113.9"]);
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert!(changes[0].starts_with("rpc-allow:"));
        let bad = Args {
            management_allow: Some(vec!["0.0.0.0/0".to_owned()]),
            ..Args::default()
        };
        assert!(with_lists(&node, &bad).is_err());
        let debug = Args {
            kind: KindFlags {
                debug_api: Some(true),
                ..KindFlags::default()
            },
            ..Args::default()
        };
        let (next, changes) = with_lists(&node, &debug).expect("debug on");
        assert!(next.debug_api);
        assert_eq!(changes, ["debug and trace: on"]);
    }
}
