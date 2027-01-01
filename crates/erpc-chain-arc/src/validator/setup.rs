// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Immutable public original host/key/network identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    /// Inventory item identity from the public reservation.
    pub owner: String,
    /// Qualified Arc network.
    pub network: String,
    /// Exact source-qualified execution chain ID.
    pub chain_id: u64,
    /// Source-qualified genesis hash.
    pub genesis_hash: String,
    /// Canonical base64 Ed25519 public key; never the private seed.
    pub public_key: String,
    /// Distinct local P2P identity; this host does not hold the remote consensus seed.
    pub peer_public_key: String,
    /// External EVM controller assigned by permissioned governance.
    pub controller: String,
    /// Original pinned management connection digest.
    pub host_binding: String,
}

impl Contract {
    /// Validate immutable public fields against the carried network and key rules.
    /// # Errors
    /// Refuses another network/genesis, malformed identity or external address.
    pub fn validate(&self) -> Result<(), &'static str> {
        let network =
            crate::network::get(&self.network).ok_or("unsupported Arc validator network")?;
        if self.owner.len() != 26
            || !self
                .owner
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            || self.chain_id != network.chain_id
            || self.genesis_hash != network.genesis_hash
            || !crate::authority::public_identity(&self.public_key)
            || !crate::authority::public_identity(&self.peer_public_key)
            || self.public_key == self.peer_public_key
            || !address(&self.controller)
            || !lower_hex(&self.host_binding, 64)
        {
            return Err("invalid original Arc validator public authority");
        }
        Ok(())
    }
}

pub(super) fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical nonzero external governance or fee-recipient address.
#[must_use]
pub fn address(value: &str) -> bool {
    value
        .strip_prefix("0x")
        .is_some_and(|raw| lower_hex(raw, 40) && raw.bytes().any(|b| b != b'0'))
}

pub(super) fn peer_ip(value: &str) -> Option<IpAddr> {
    let ip: IpAddr = value.parse().ok()?;
    (!ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()).then_some(ip)
}

/// Validate an explicitly approved numeric execution peer, without DNS discovery.
#[must_use]
pub fn execution_peer(value: &str) -> bool {
    let Some((key, endpoint)) = value
        .strip_prefix("enode://")
        .and_then(|v| v.split_once('@'))
    else {
        return false;
    };
    let Ok(socket) = endpoint.parse::<SocketAddr>() else {
        return false;
    };
    lower_hex(key, 128)
        && key.bytes().any(|b| b != b'0')
        && socket.port() != 0
        && peer_ip(&socket.ip().to_string()).is_some()
}

/// Validate the bounded numeric TCP/libp2p sentry form accepted by this profile.
#[must_use]
pub fn sentry_peer(value: &str) -> bool {
    if value.len() > 512 {
        return false;
    }
    let parts: Vec<_> = value.split('/').collect();
    if parts.len() != 7 || !parts[0].is_empty() || parts[3] != "tcp" || parts[5] != "p2p" {
        return false;
    }
    let Some(ip) = peer_ip(parts[2]) else {
        return false;
    };
    let family = matches!(
        (parts[1], ip),
        ("ip4", IpAddr::V4(_)) | ("ip6", IpAddr::V6(_))
    );
    let port = parts[4]
        .parse::<u16>()
        .is_ok_and(|p| p != 0 && p.to_string() == parts[4]);
    let peer = parts[6];
    family
        && port
        && (16..=128).contains(&peer.len())
        && peer
            .bytes()
            .all(|b| b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(&b))
}

/// Public operator-approved runtime policy; no governance signing material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Explicit institutional/operator approval, separate from live registry membership.
    pub approved: bool,
    /// Approved external reward destination.
    pub fee_recipient: String,
    /// Explicit execution peers supplied by the admitted operator.
    pub execution_peers: Vec<String>,
    /// Explicit consensus sentries supplied by the admitted operator.
    pub sentry_peers: Vec<String>,
    /// Observer by default; first consensus activation must be requested explicitly.
    pub phase: Phase,
    /// Observed SSH server port, never inferred from the local forwarded port.
    pub ssh_port: u16,
    /// Explicit additional IPv4 management networks.
    pub management_allow: Vec<String>,
    /// Explicit IPv4 metric-scraping networks; private listeners when empty.
    pub monitoring_allow: Vec<String>,
}

impl Policy {
    /// Check public policy shape; membership and positive voting power are runtime checks.
    /// # Errors
    /// Refuses malformed peers/fees or activation without operator approval and peers.
    pub fn validate(&self) -> Result<(), &'static str> {
        fn unique(values: &[String]) -> bool {
            values.len() <= 128
                && values
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == values.len()
        }
        if !address(&self.fee_recipient)
            || self.ssh_port == 0
            || !unique(&self.management_allow)
            || !unique(&self.monitoring_allow)
            || !self.management_allow.iter().all(|v| network(v))
            || !self.monitoring_allow.iter().all(|v| network(v))
            || !unique(&self.execution_peers)
            || !unique(&self.sentry_peers)
            || !self.execution_peers.iter().all(|p| execution_peer(p))
            || !self.sentry_peers.iter().all(|p| sentry_peer(p))
        {
            return Err("invalid approved Arc validator policy");
        }
        if self.phase == Phase::Validator
            && (!self.approved || self.execution_peers.is_empty() || self.sentry_peers.is_empty())
        {
            return Err(
                "Arc consensus activation requires explicit operator approval and qualified sentries",
            );
        }
        Ok(())
    }
}

/// Build the dedicated ingress table from validated public policy and observed SSH peer.
/// RPC and private consensus REST ports remain loopback-only; incoming peer ports
/// admit only the explicit approved peer IPs. Outbound traffic remains unchanged.
/// # Errors
/// Refuses malformed policy or an unspecified/multicast management observation.
pub fn firewall(policy: &Policy, controller: IpAddr) -> Result<String, &'static str> {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    policy.validate()?;
    if controller.is_unspecified() || controller.is_multicast() {
        return Err("invalid observed Arc validator management address");
    }
    let mut management_v4: BTreeSet<String> = policy.management_allow.iter().cloned().collect();
    let mut management_v6 = BTreeSet::new();
    match controller {
        IpAddr::V4(value) => {
            management_v4.insert(format!("{value}/32"));
        }
        IpAddr::V6(value) => {
            management_v6.insert(format!("{value}/128"));
        }
    }
    let (mut execution_v4, mut execution_v6) = (BTreeSet::new(), BTreeSet::new());
    for peer in &policy.execution_peers {
        let endpoint = peer
            .split_once('@')
            .ok_or("invalid original execution peer")?
            .1;
        let ip = endpoint
            .parse::<SocketAddr>()
            .map_err(|_| "invalid execution endpoint")?
            .ip();
        if ip.is_ipv4() {
            execution_v4.insert(ip.to_string());
        } else {
            execution_v6.insert(ip.to_string());
        }
    }
    let (mut sentry_v4, mut sentry_v6) = (BTreeSet::new(), BTreeSet::new());
    for peer in &policy.sentry_peers {
        let address = peer
            .split('/')
            .nth(2)
            .ok_or("invalid original sentry")?
            .parse::<IpAddr>()
            .map_err(|_| "invalid sentry address")?;
        if address.is_ipv4() {
            sentry_v4.insert(address.to_string());
        } else {
            sentry_v6.insert(address.to_string());
        }
    }
    let mut text = String::from(
        "table inet erpc_arc_validator\ndelete table inet erpc_arc_validator\n\ntable inet erpc_arc_validator {\n",
    );
    for (name, kind, values) in [
        ("management_v4", "ipv4_addr", management_v4),
        ("management_v6", "ipv6_addr", management_v6),
        (
            "monitoring_v4",
            "ipv4_addr",
            policy.monitoring_allow.iter().cloned().collect(),
        ),
        ("execution_v4", "ipv4_addr", execution_v4),
        ("execution_v6", "ipv6_addr", execution_v6),
        ("sentry_v4", "ipv4_addr", sentry_v4),
        ("sentry_v6", "ipv6_addr", sentry_v6),
    ] {
        let _ = writeln!(
            text,
            "  set {name} {{\n    type {kind}\n    flags interval\n    auto-merge"
        );
        if !values.is_empty() {
            let _ = writeln!(
                text,
                "    elements = {{ {} }}",
                values.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
        text.push_str("  }\n");
    }
    text.push_str("  chain input {\n    type filter hook input priority 0\n    policy drop\n    ct state invalid drop\n    ct state established,related accept\n    iifname \"lo\" accept\n    ip protocol icmp accept\n    ip6 nexthdr ipv6-icmp accept\n");
    let _ = writeln!(
        text,
        "    tcp dport {} ip saddr @management_v4 accept\n    tcp dport {} ip6 saddr @management_v6 accept",
        policy.ssh_port, policy.ssh_port
    );
    text.push_str("    tcp dport { 9001, 29000 } ip saddr @monitoring_v4 accept\n    meta l4proto { tcp, udp } th dport 30303 ip saddr @execution_v4 accept\n    meta l4proto { tcp, udp } th dport 30303 ip6 saddr @execution_v6 accept\n    tcp dport 27000 ip saddr @sentry_v4 accept\n    tcp dport 27000 ip6 saddr @sentry_v6 accept\n    counter drop\n  }\n}\n");
    Ok(text)
}

pub(super) fn network(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    (1..=32).contains(&prefix)
        && (prefix == 32 || u32::from(address) & (u32::MAX >> prefix) == 0)
        && format!("{address}/{prefix}") == value
}

/// Official permissioned-management action, signed and submitted outside ERPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GovernanceStep {
    /// Register the original public Ed25519 key with initial zero voting power.
    Register,
    /// Bind the externally held controller to the externally observed registration ID.
    ConfigureController {
        /// Public registration identifier from the actual registration event.
        registration_id: u64,
        /// Governance-approved maximum voting power for that controller.
        voting_power_limit: u64,
    },
    /// Mark this controller's validator active; zero power still cannot vote.
    Activate,
    /// Set this controller's voting power within its separately assigned limit.
    VotingPower {
        /// Governance-approved positive voting power.
        voting_power: u64,
    },
    /// Request removal of this controller's validator, signed externally.
    Remove,
}
