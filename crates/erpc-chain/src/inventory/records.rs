// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::Role;

/// A logical validator.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Validator {
    /// The 1Password item id, once stored.
    pub id: Option<String>,
    /// The item's version when it was read, to refuse an update over a
    /// newer one.
    pub item_version: u64,
    /// Unique within its network; the inventory hostname's prefix.
    pub name: String,
    /// The identity's public key.
    pub identity_account: String,
    /// The `op://` reference of the identity keypair.
    pub identity_ref: String,
    /// Empty while the validator only syncs.
    pub vote_account: String,
    /// The `op://` reference of the vote account's keypair, when erpc holds
    /// it; empty for a vote account made elsewhere.
    pub vote_ref: String,
    /// The vote account's withdraw authority.
    pub authority_account: String,
    /// The `op://` reference of its keypair; empty when it is kept elsewhere.
    pub authority_ref: String,
    /// `agave`, `jito` or `allnodes-jito`.
    pub client: String,
    /// The pinned release tag.
    pub version: String,
    /// The commit that tag pointed at when it was pinned.
    pub commit: String,
    /// The Jito region.
    pub region: String,
    /// The name of the host that runs the identity, if any.
    pub active_host: String,
}

/// A machine running a validator.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Host {
    /// The 1Password item id, once stored.
    pub id: Option<String>,
    /// The item's version when it was read, to refuse an update over a
    /// newer one.
    pub item_version: u64,
    /// The inventory hostname, unique within the network.
    pub name: String,
    /// The validator it runs.
    pub validator: String,
    /// `primary` or `spare`.
    pub role: Option<Role>,
    /// An IP address or DNS name.
    pub address: String,
    /// The SSH user: `ubuntu` until `solv` exists, `solv` after.
    pub ssh_user: String,
    /// The SSH port.
    pub ssh_port: u16,
    /// The pinned `ssh-ed25519` host key.
    pub host_key: String,
    /// The Jito endpoints measured from this host.
    pub jito: Jito,
    /// The last run's id and result.
    pub last_run: String,
    /// The last run's result.
    pub last_result: String,
}

/// The Jito endpoints a host uses, and when they were measured.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Jito {
    /// The region's key, `ny` or `dallas`.
    pub region: String,
    /// The block engine the client sends bundles through.
    pub block_engine_url: String,
    /// The relayer the client takes transactions from.
    pub relayer_url: String,
    /// Where the client forwards shreds, `ip:port`.
    pub shred_receiver_address: String,
    /// The round trip to the region, in milliseconds, when measured.
    pub latency_ms: String,
    /// When it was measured, RFC 3339.
    pub measured_at: String,
    /// The date of the region table the measurement used.
    pub table_date: String,
}

/// A machine serving RPC (Arc).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RpcNode {
    /// The 1Password item id, once stored.
    pub id: Option<String>,
    /// The item's version when it was read, to refuse an update over a
    /// newer one.
    pub item_version: u64,
    /// Unique within its network.
    pub name: String,
    /// An IP address or DNS name.
    pub address: String,
    /// The sudo user erpc logs in as.
    pub ssh_user: String,
    /// The SSH port.
    pub ssh_port: u16,
    /// The pinned `ssh-ed25519` host key.
    pub host_key: String,
    /// The pinned release tag.
    pub version: String,
    /// The commit that tag pointed at when it was pinned.
    pub commit: String,
    /// The SHA-256 of the release archive for the node's platform.
    pub archive_sha256: String,
    /// Legacy stored `op://` reference, left empty by public projection.
    /// Explicit custody operations use [`super::Store::arc_key_reference`].
    pub consensus_key_ref: String,
    /// The consensus key's public half, to check what the node runs with.
    pub consensus_public_key: String,
    /// What kind of RPC node: `full`, `archive` or `provider`. An item
    /// without one is `full`, the only kind there was before.
    pub rpc_type: String,
    /// Whether JSON-RPC also serves `debug` and `trace`.
    pub debug_api: bool,
    /// A provider node's execution-layer peers, enode URLs from onboarding.
    pub trusted_peers: Vec<String>,
    /// A provider node's consensus-layer peers, multiaddrs from onboarding.
    pub sentry_peers: Vec<String>,
    /// Who may reach JSON-RPC and WebSocket: IPv4 addresses or CIDRs.
    pub rpc_allow: Vec<String>,
    /// Who may reach SSH, besides the machine erpc runs on.
    pub management_allow: Vec<String>,
    /// Who may scrape the metrics ports.
    pub monitoring_allow: Vec<String>,
    /// The last run's id.
    pub last_run: String,
    /// The last run's result.
    pub last_result: String,
}

/// A machine serving Solana RPC: no validator behind it, so the client, the
/// pins and the host's own fields are one item.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SolanaRpc {
    /// The 1Password item id, once stored.
    pub id: Option<String>,
    /// The item's version when it was read, to refuse an update over a
    /// newer one.
    pub item_version: u64,
    /// Unique within its network; the inventory hostname.
    pub name: String,
    /// An IP address or DNS name.
    pub address: String,
    /// The SSH user: the first login user until `solv` exists, `solv` after.
    pub ssh_user: String,
    /// The SSH port.
    pub ssh_port: u16,
    /// The pinned `ssh-ed25519` host key.
    pub host_key: String,
    /// `agave` or `jito`.
    pub client: String,
    /// `send-tx`, `index`, `grpc` or `index-grpc`.
    pub rpc_type: String,
    /// The agave or jito release tag.
    pub version: String,
    /// The commit `version` pointed at when it was pinned.
    pub commit: String,
    /// The Yellowstone gRPC plugin's tag, for the gRPC types.
    pub geyser_version: String,
    /// The commit it pointed at when it was pinned.
    pub geyser_commit: String,
    /// The Old Faithful release tag, for the Index types.
    pub of1_version: String,
    /// The SHA-256 of its Linux binary.
    pub of1_sha256: String,
    /// The nearest Jito region, measured from the host.
    pub region: String,
    /// The node's identity, made on the node; empty until deploy reads it.
    pub identity_account: String,
    /// Who may reach RPC, WebSocket, gRPC and Old Faithful.
    pub rpc_allow: Vec<String>,
    /// Who may reach SSH, besides the machine erpc runs on.
    pub management_allow: Vec<String>,
    /// Who may scrape the metrics ports.
    pub monitoring_allow: Vec<String>,
    /// The last run's id.
    pub last_run: String,
    /// The last run's result.
    pub last_result: String,
}

/// A machine serving Ethereum RPC: Reth and Lighthouse on one host, each
/// pinned by tag, commit and the SHA-256 of its release archive.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EthRpc {
    /// The 1Password item id, once stored.
    pub id: Option<String>,
    /// The item's version when it was read, to refuse an update over a
    /// newer one.
    pub item_version: u64,
    /// Unique within its network.
    pub name: String,
    /// An IP address or DNS name.
    pub address: String,
    /// The sudo user erpc logs in as.
    pub ssh_user: String,
    /// The SSH port.
    pub ssh_port: u16,
    /// The pinned `ssh-ed25519` host key.
    pub host_key: String,
    /// `full` or `archive`.
    pub rpc_type: String,
    /// The Reth release tag.
    pub reth_version: String,
    /// The commit it pointed at when it was pinned.
    pub reth_commit: String,
    /// The SHA-256 of its release archive.
    pub reth_sha256: String,
    /// The Lighthouse release tag.
    pub lighthouse_version: String,
    /// The commit it pointed at when it was pinned.
    pub lighthouse_commit: String,
    /// The SHA-256 of its release archive.
    pub lighthouse_sha256: String,
    /// Who may reach JSON-RPC and WebSocket.
    pub rpc_allow: Vec<String>,
    /// Who may reach SSH, besides the machine erpc runs on.
    pub management_allow: Vec<String>,
    /// Who may scrape the metrics ports.
    pub monitoring_allow: Vec<String>,
    /// The last run's id.
    pub last_run: String,
    /// The last run's result.
    pub last_result: String,
}

/// Everything in one scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inventory {
    /// The validators.
    pub validators: Vec<Validator>,
    /// The hosts that run them.
    pub hosts: Vec<Host>,
}

impl Inventory {
    /// The hosts of `validator`, primary first.
    #[must_use]
    pub fn hosts_of(&self, validator: &str) -> Vec<&Host> {
        let mut hosts: Vec<&Host> = self
            .hosts
            .iter()
            .filter(|h| h.validator == validator)
            .collect();
        hosts.sort_by_key(|h| (h.role != Some(Role::Primary), h.name.clone()));
        hosts
    }
}

/// What went wrong with the inventory.
#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    /// `op` failed.
    #[error("1Password could not {operation}: {reason}")]
    Op {
        /// What was being done.
        operation: &'static str,
        /// `op`'s first line of complaint.
        reason: String,
    },
    /// `op` printed something that is not what this version reads.
    #[error("1Password's reply to {0} could not be read")]
    Unreadable(&'static str),
    /// An item is not in the format this version reads.
    #[error("the inventory item {title:?} is not one this version of erpc reads ({reason})")]
    Item {
        /// The item's title.
        title: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The name is taken, or the value cannot be stored.
    #[error("{0}")]
    Refused(String),
    /// The item changed between reading it and writing it.
    #[error(
        "the inventory item {0:?} changed while erpc was updating it; nothing was written. Run the command again"
    )]
    Changed(String),
    /// The local lock could not be taken.
    #[error("could not take the inventory lock: {0}")]
    Lock(String),
}

pub(super) fn op_error(operation: &'static str, stderr: &str) -> InventoryError {
    let line = stderr
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no reason given");
    InventoryError::Op {
        operation,
        reason: line.chars().filter(|c| !c.is_control()).take(300).collect(),
    }
}
