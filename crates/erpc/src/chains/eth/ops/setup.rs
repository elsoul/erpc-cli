// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
                "unit_reth" => value.clone_into(&mut s.execution),
                "unit_lighthouse" => value.clone_into(&mut s.consensus),
                "unit_reth-snapshot" => value.clone_into(&mut s.snapshot_unit),
                "current" => value.clone_into(&mut s.current),
                "client_version" => {
                    s.client_version = rpc_result(value)
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                }
                "chain_id" => s.chain_id = rpc_quantity(value),
                "head" => s.head = rpc_quantity(value),
                "syncing" => {
                    s.syncing = match rpc_result(value) {
                        Some(Value::Bool(false)) => "no".to_owned(),
                        Some(Value::Null) | None => "unknown".to_owned(),
                        Some(_) => "yes".to_owned(),
                    };
                }
                "peers" => s.peers = rpc_quantity(value),
                "cl_syncing" => {
                    let data = beacon_data(value);
                    let flag = |k: &str| data.as_ref().and_then(|d| d.get(k)?.as_bool());
                    s.cl_syncing = flag("is_syncing");
                    s.cl_optimistic = flag("is_optimistic").unwrap_or(false);
                    s.cl_el_offline = flag("el_offline").unwrap_or(false);
                    s.cl_head_slot = beacon_number(data.as_ref(), "head_slot");
                }
                "cl_peers" => s.cl_peers = beacon_number(beacon_data(value).as_ref(), "connected"),
                "cl_head_block" => s.cl_head_block = number(),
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
                "jwt" => s.jwt = value == "yes",
                "snapshot" => s.snapshot_done = value == "done",
                _ => {}
            }
        }
        s
    }

    /// Blocks Reth's head trails the block Lighthouse's head carries.
    pub(crate) fn lag(&self) -> Option<u64> {
        Some(self.cl_head_block?.saturating_sub(self.head?))
    }

    /// Both layers done syncing and Reth at Lighthouse's head.
    pub(crate) fn caught_up(&self) -> bool {
        self.syncing == "no"
            && self.cl_syncing == Some(false)
            && self.lag().is_some_and(|l| l <= CAUGHT_UP_BLOCKS)
    }

    /// What is wrong with a deployed node, if anything. Still syncing is not
    /// a problem; a layer that cannot reach the other is.
    pub(crate) fn problems(&self, node: &EthRpc, chain_id: u64) -> Vec<String> {
        let mut out = Vec::new();
        for (unit, state) in [("reth", &self.execution), ("lighthouse", &self.consensus)] {
            if state != "active" {
                out.push(format!(
                    "{unit} is {}",
                    if state.is_empty() { "unknown" } else { state }
                ));
            }
        }
        let pair = format!(
            "reth-{}--lighthouse-{}",
            node.reth_version, node.lighthouse_version
        );
        if !self.current.ends_with(&format!("/{pair}")) {
            out.push(format!(
                "the node runs {}, not the pinned {pair}",
                if self.current.is_empty() {
                    "nothing"
                } else {
                    &self.current
                }
            ));
        }
        // What the running process serves, against the pin: an update that
        // installed a pair but never restarted onto it shows here.
        if !self.client_version.is_empty()
            && !self
                .client_version
                .contains(&format!("/{}-", node.reth_version))
        {
            out.push(format!(
                "Reth serves {}, not the pinned {}",
                self.client_version, node.reth_version
            ));
        }
        match self.chain_id {
            Some(id) if id != chain_id => {
                out.push(format!("the node answers chain id {id}, not {chain_id}"));
            }
            None => out.push("Reth does not answer JSON-RPC".to_owned()),
            Some(_) => {}
        }
        if self.cl_syncing.is_none() {
            out.push("Lighthouse does not answer its beacon API".to_owned());
        }
        if self.cl_el_offline {
            out.push("Lighthouse cannot reach Reth over the engine API".to_owned());
        }
        // A layer still syncing is behind by design: after the snapshot,
        // Reth catches up from the snapshot's block.
        if self.cl_syncing == Some(false)
            && self.syncing == "no"
            && let Some(lag) = self.lag()
            && lag > CAUGHT_UP_BLOCKS
        {
            out.push(format!("Reth is {lag} blocks behind Lighthouse's head"));
        }
        if let Some(free) = self.data_free_kb
            && free < LOW_DISK_KB
        {
            out.push(format!("only {} free for the chain data", gb(free)));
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
    node: &EthRpc,
    network: &str,
) -> Result<Status, String> {
    let authority =
        crate::chains::eth::authority::invoke(session, node, network, "public-status", json!({}))?;
    let out = session
        .run(&RemoteCommand::EthStatus, None)
        .map_err(|e| e.to_string())?;
    let mut status = Status::parse(&String::from_utf8_lossy(&out.stdout));
    status.current = authority["current"]
        .as_str()
        .map(|pair| format!("/opt/ethereum/{pair}"))
        .unwrap_or_default();
    status.jwt = authority["jwt"] == true;
    status.snapshot_done = authority["bootstrapped"] == true;
    Ok(status)
}

pub(super) fn mb(bytes: Option<u64>) -> String {
    bytes.map_or_else(|| "-".to_owned(), |b| format!("{} MB", b / 1_000_000))
}

pub(super) fn number(n: Option<u64>) -> String {
    n.map_or_else(|| "-".to_owned(), |n| n.to_string())
}

/// The heads in a line: Reth's, the block Lighthouse's head carries, and
/// whether the node is caught up.
pub(crate) fn head_line(s: &Status) -> String {
    format!(
        "head {} (Lighthouse's {}{})",
        number(s.head),
        number(s.cl_head_block),
        if s.caught_up() {
            ", caught up".to_owned()
        } else if s.syncing == "yes" || s.cl_syncing == Some(true) {
            ", syncing".to_owned()
        } else {
            s.lag()
                .map_or_else(String::new, |l| format!(", {l} behind"))
        }
    )
}

pub(super) fn render_status(
    node: &EthRpc,
    network: &str,
    s: &Status,
    problems: &[String],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} ({network}, {}, {})",
        node.name, node.rpc_type, node.address
    );
    let _ = writeln!(
        out,
        "  reth        {:<10} restarts {}  since {}  memory {}  peers {}",
        s.execution,
        s.restarts_execution,
        s.since_execution,
        mb(s.mem_execution),
        number(s.peers)
    );
    let _ = writeln!(
        out,
        "  lighthouse  {:<10} restarts {}  memory {}  peers {}",
        s.consensus,
        s.restarts_consensus,
        mb(s.mem_consensus),
        number(s.cl_peers)
    );
    let _ = writeln!(
        out,
        "  release     {} (pinned reth {}, lighthouse {})",
        if s.client_version.is_empty() {
            "-"
        } else {
            &s.client_version
        },
        node.reth_version,
        node.lighthouse_version
    );
    let _ = writeln!(
        out,
        "  sync        {}  reth syncing {}  lighthouse syncing {}  slot {}",
        head_line(s),
        s.syncing,
        s.cl_syncing.map_or_else(
            || "-".to_owned(),
            |b| if b { "yes" } else { "no" }.to_owned()
        ),
        number(s.cl_head_slot)
    );
    let _ = writeln!(
        out,
        "  data        {} used, {} free",
        gb(s.data_used_kb.unwrap_or(0)),
        gb(s.data_free_kb.unwrap_or(0))
    );
    let _ = writeln!(
        out,
        "  firewall    {}{}  snapshot {}",
        if s.firewall_table {
            "loaded"
        } else {
            "not loaded"
        },
        if s.firewall_armed {
            " (unconfirmed)"
        } else {
            ""
        },
        if s.snapshot_done {
            "in place"
        } else if s.snapshot_unit == "activating" || s.snapshot_unit == "active" {
            "downloading"
        } else {
            "missing"
        }
    );
    if problems.is_empty() {
        let _ = write!(out, "ok");
    } else {
        let _ = write!(out, "problems: {}", problems.join("; "));
    }
    out
}

pub(super) fn status_json(node: &EthRpc, network: &str, s: &Status, problems: &[String]) -> Value {
    json!({
        "network": network,
        "name": node.name,
        "type": node.rpc_type,
        "reth": s.execution,
        "lighthouse": s.consensus,
        "client_version": s.client_version,
        "pinned": { "reth": node.reth_version, "lighthouse": node.lighthouse_version },
        "chain_id": s.chain_id,
        "head": s.head,
        "lighthouse_head_block": s.cl_head_block,
        "lighthouse_head_slot": s.cl_head_slot,
        "behind": s.lag(),
        "syncing": s.syncing,
        "lighthouse_syncing": s.cl_syncing,
        "caught_up": s.caught_up(),
        "peers": s.peers,
        "lighthouse_peers": s.cl_peers,
        "data_used_kb": s.data_used_kb,
        "data_free_kb": s.data_free_kb,
        "firewall_loaded": s.firewall_table,
        "firewall_unconfirmed": s.firewall_armed,
        "firewall_startup_revoked": s.firewall_revoked,
        "snapshot_in_place": s.snapshot_done,
        "problems": problems,
    })
}
