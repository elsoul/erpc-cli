// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CAUGHT_UP_BLOCKS, LOW_DISK_KB, NETWORKS, RpcNode, Session, Status, Value, block_hash,
    hex_quantity, json, rpc_quantity, rpc_result,
};

impl Status {
    pub(crate) fn parse(text: &str) -> Self {
        let mut s = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            let number = || value.parse::<u64>().ok();
            match key {
                "unit_arc-execution" => value.clone_into(&mut s.execution),
                "unit_arc-consensus" => value.clone_into(&mut s.consensus),
                "unit_arc-snapshots" => value.clone_into(&mut s.snapshots),
                "unit_erpc-arc-firewall" => value.clone_into(&mut s.firewall_unit),
                "source_archive" => value.clone_into(&mut s.source_archive),
                "source_platform" => value.clone_into(&mut s.source_platform),
                "current" => value.clone_into(&mut s.current),
                "running" => value.clone_into(&mut s.running),
                "version_info" => {
                    if let Some(info) = rpc_result(value) {
                        info["cargo_version"]
                            .as_str()
                            .unwrap_or_default()
                            .clone_into(&mut s.running);
                        s.running_commit = info["git_commit"].as_str().map(str::to_owned);
                    }
                }
                "chain_id" => s.chain_id = rpc_quantity(value),
                "head" => s.head = rpc_quantity(value),
                "genesis" => {
                    s.genesis_hash = rpc_result(value).and_then(|block| block_hash(&block["hash"]));
                }
                "latest_block" => {
                    if let Some(block) = rpc_result(value) {
                        s.head = hex_quantity(&block["number"]);
                        s.head_timestamp = hex_quantity(&block["timestamp"]);
                        s.head_hash = block_hash(&block["hash"]);
                    }
                }
                "observed_unix" => s.observed_unix = number(),
                "syncing" => {
                    s.syncing = match rpc_result(value) {
                        Some(Value::Bool(false)) => "no".to_owned(),
                        Some(Value::Null) | None => "unknown".to_owned(),
                        Some(_) => "yes".to_owned(),
                    };
                }
                "public_head" => s.public_head = rpc_quantity(value),
                "data_used_kb" => s.data_used_kb = number(),
                "data_free_kb" => s.data_free_kb = number(),
                "mem_execution" => s.mem_execution = number(),
                "mem_consensus" => s.mem_consensus = number(),
                "restarts_execution" => value.clone_into(&mut s.restarts_execution),
                "restarts_consensus" => value.clone_into(&mut s.restarts_consensus),
                "since_execution" => value.clone_into(&mut s.since_execution),
                "firewall_table" => s.firewall_table = value == "yes",
                "firewall_armed" => s.firewall_armed = value == "yes",
                "firewall_revoked" => s.firewall_revoked = value == "yes",
                "execution_authority" => s.execution_authority = value == "yes",
                "consensus_authority" => s.consensus_authority = value == "yes",
                "original_authority" => s.original_authority = value == "yes",
                "credential" => s.credential = value == "yes",
                "snapshot" => s.snapshot_done = value == "done",
                _ => {}
            }
        }
        s
    }

    /// Blocks behind the public endpoint, when both heads were read.
    pub(crate) fn lag(&self) -> Option<u64> {
        Some(self.public_head?.saturating_sub(self.head?))
    }

    /// A missing public comparison is unknown, not evidence of local failure.
    pub(crate) fn readiness(&self, problems: &[String]) -> Option<bool> {
        if problems.is_empty() {
            self.public_head.map(|_| true)
        } else {
            Some(false)
        }
    }

    pub(crate) fn release_matches(
        &self,
        node: &RpcNode,
        network: &erpc_chain_arc::network::Network,
    ) -> bool {
        crate::chains::arc::authority::directory(node, &self.source_platform).as_deref()
            == Some(self.current.as_str())
            && self.source_archive == node.archive_sha256
            && self.running
                == format!(
                    "{} ({})",
                    node.version,
                    &node.commit[..node.commit.len().min(8)]
                )
            && self.running_commit.as_deref() == Some(node.commit.as_str())
            && self.chain_id == Some(network.chain_id)
            && self.genesis_hash.as_deref() == Some(network.genesis_hash.as_str())
    }

    pub(super) fn chain_problems(&self, chain_id: u64) -> Vec<String> {
        let mut out = Vec::new();
        match self.chain_id {
            Some(id) if id != chain_id => {
                out.push(format!("the node answers chain id {id}, not {chain_id}"));
            }
            None => out.push("the node does not answer JSON-RPC".to_owned()),
            Some(_) => {}
        }
        let expected_genesis = NETWORKS
            .into_iter()
            .filter_map(erpc_chain_arc::network::get)
            .find(|network| network.chain_id == chain_id)
            .map(|network| network.genesis_hash);
        if expected_genesis.is_none() || self.genesis_hash != expected_genesis {
            out.push(
                "the local genesis hash is unavailable or differs from the network pin".to_owned(),
            );
        }
        if self.head_hash.is_none()
            || !matches!((self.observed_unix, self.head_timestamp),
            (Some(now), Some(timestamp)) if timestamp <= now.saturating_add(120) && now.saturating_sub(timestamp) <= 300)
        {
            out.push(
                "the local latest block is missing, stale or outside the clock tolerance"
                    .to_owned(),
            );
        }
        if self.head.is_none() {
            out.push("the local block height is unavailable".to_owned());
        }
        if self.syncing != "no" {
            out.push(if self.syncing == "yes" {
                "the execution layer is syncing".to_owned()
            } else {
                "the execution synchronization state is unavailable".to_owned()
            });
        }
        out
    }

    /// What is wrong with a deployed node, if anything.
    pub(crate) fn problems(&self, node: &RpcNode, chain_id: u64) -> Vec<String> {
        let mut out = Vec::new();
        for (unit, state) in [
            ("arc-execution", &self.execution),
            ("arc-consensus", &self.consensus),
        ] {
            if state != "active" {
                out.push(format!(
                    "{unit} is {}",
                    if state.is_empty() { "unknown" } else { state }
                ));
            }
        }
        if crate::chains::arc::authority::directory(node, &self.source_platform).as_deref()
            != Some(self.current.as_str())
            || self.source_archive != node.archive_sha256
        {
            out.push(format!(
                "the node runs {}, not the pinned {}",
                if self.current.is_empty() {
                    "nothing"
                } else {
                    &self.current
                },
                node.version
            ));
        }
        // What the running process serves, against the pin: an update
        // that installed a release but never restarted onto it shows here.
        let pinned = format!(
            "{} ({})",
            node.version,
            &node.commit[..node.commit.len().min(8)]
        );
        if self.running != pinned || self.running_commit.as_deref() != Some(&node.commit) {
            out.push(format!(
                "the running node version/source is {}, expected {pinned} at {}",
                if self.running.is_empty() {
                    "unavailable"
                } else {
                    &self.running
                },
                node.commit
            ));
        }
        out.extend(self.chain_problems(chain_id));
        if !self.original_authority {
            out.push("the original native process/listener authority was not verified".to_owned());
        }
        if !self.credential {
            out.push("the established consensus credential is missing".to_owned());
        }
        if !self.snapshot_done {
            out.push("snapshot completion has not been recorded".to_owned());
        }
        if self.firewall_unit != "active" {
            out.push("the firewall boot service is not active".to_owned());
        }
        if let Some(lag) = self.lag()
            && lag > CAUGHT_UP_BLOCKS
        {
            out.push(format!("{lag} blocks behind the public endpoint"));
        }
        if let Some(free) = self.data_free_kb
            && free < LOW_DISK_KB
        {
            out.push(format!(
                "only {} free for the chain data",
                crate::node::host::gb(free)
            ));
        }
        if self.firewall_revoked {
            out.push("firewall rollback revoked startup; retry deployment after correcting access ranges".to_owned());
        }
        if self.firewall_armed {
            out.push("a firewall change is waiting to be confirmed or rolled back".to_owned());
        }
        if !self.firewall_table {
            out.push("the firewall table is not loaded".to_owned());
        }
        out
    }
}

/// Reads the node's state.
pub(crate) fn read_status(
    session: &Session,
    node: &RpcNode,
    network: &erpc_chain_arc::network::Network,
) -> Result<Status, String> {
    let reply = crate::chains::arc::authority::invoke(session, node, network, "status", json!({}))?;
    let observation = reply
        .get("observation")
        .and_then(Value::as_str)
        .ok_or("invalid original Arc status")?;
    Ok(Status::parse(observation))
}

pub(super) fn mb(bytes: Option<u64>) -> String {
    bytes.map_or_else(|| "-".to_owned(), |b| format!("{} MB", b / 1_000_000))
}
