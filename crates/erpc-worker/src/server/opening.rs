// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Worker nftables openings, flood rate-limit sets, and table rendering.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Where the worker firewall's files are on a server.
pub const FIREWALL_DIR: &str = "/etc/erpc/worker-firewall";
/// How long an applied firewall waits for erpc to get in again before it
/// is taken back.
pub const FIREWALL_ROLLBACK_SECONDS: u32 = 120;

/// The most new connections a second [`NewConnections::per_second`] allows.
pub const MAX_NEW_CONNECTIONS_PER_SECOND: u32 = 10_000;
/// The largest [`NewConnections::burst`].
pub const MAX_NEW_CONNECTIONS_BURST: u32 = 100_000;

/// A limit on the new TCP connections one client address may open to an
/// opening, kept by the firewall itself: a connection over it is dropped
/// before any program on the server sees it. An address is an IPv4
/// address, or an IPv6 `/64`. The firewall counts an address for a minute
/// from the new connection that put it in its set, and afresh after that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewConnections {
    /// New connections a second, sustained: 1 to
    /// [`MAX_NEW_CONNECTIONS_PER_SECOND`].
    pub per_second: u32,
    /// New connections at once before the rate applies: 1 to
    /// [`MAX_NEW_CONNECTIONS_BURST`].
    pub burst: u32,
}

impl NewConnections {
    /// The limit a WAF's opening has when `erpc.toml` says no other.
    pub const DEFAULT: Self = Self {
        per_second: 50,
        burst: 100,
    };

    /// What is wrong with its numbers, each named by its field; nothing
    /// when both are within their bounds. Checked by `erpc.toml`'s reader
    /// and again by the agent before either number reaches a table.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        [
            (
                "per_second",
                self.per_second,
                MAX_NEW_CONNECTIONS_PER_SECOND,
            ),
            ("burst", self.burst, MAX_NEW_CONNECTIONS_BURST),
        ]
        .into_iter()
        .filter(|(_, value, most)| !(1..=*most).contains(value))
        .map(|(field, value, most)| format!("{field} is {value}; it is 1 to {most}"))
        .collect()
    }
}

/// One worker's opening in its server's firewall: its port, to the
/// addresses and networks its `firewall.app_allow` lists, and the UDP port
/// its UDP Forwarding line sends to, when it has one. Kept on the server
/// per worker, as `FIREWALL_DIR/workers/<id>.json`, so the workers on one
/// server share one table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    /// The TCP port opened: the app's, or its WAF's when it has one. 0,
    /// with an empty `allow`, means no TCP port is open: a worker that
    /// opens its UDP port alone.
    pub port: u16,
    /// Who may reach it. `0.0.0.0/0` or `::/0` is everyone of that family.
    pub allow: Vec<crate::net::Cidr>,
    /// How many new connections one address may open to it; absent for no
    /// limit, which is also how an opening without one is written, so that
    /// it reads as it did before there was a limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<NewConnections>,
    /// The UDP port the worker receives on, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<UdpOpening>,
}

/// A UDP port the worker receives on (a UDP Forwarding line's), open to
/// the IPv4 addresses the line sends from. It is open to any IPv4 address
/// only when `any_source` says so, which erpc sets when the operator asked
/// for it (`deploy --udp-any-source`): an empty `allow` alone opens
/// nothing, so a list that came out empty by mistake cannot open the port
/// to everyone. UDP Forwarding sends over IPv4, so no IPv6 address is ever
/// let in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpOpening {
    /// The port the shreds are sent to.
    pub port: u16,
    /// Who may send to it.
    pub allow: Vec<std::net::Ipv4Addr>,
    /// Open to any IPv4 address, with `allow` empty.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub any_source: bool,
}

impl UdpOpening {
    /// Whether it says who may send: addresses, or any address, and not
    /// both. One that says neither opens nothing and is not an opening.
    #[must_use]
    pub const fn names_senders(&self) -> bool {
        self.any_source == self.allow.is_empty()
    }
}

impl Opening {
    /// `m`'s opening in `env`: the WAF's port when the app has a WAF, with
    /// the limit `[waf]` gives new connections, else the app's own port.
    /// To the addresses `firewall.app_allow` lists; none when it lists
    /// nobody, or the app has no port. It opens no UDP port: [`Self::with_udp`]
    /// adds one.
    #[must_use]
    pub fn for_app(m: &crate::manifest::Manifest, env: &crate::manifest::Env) -> Option<Self> {
        if env.firewall.app_allow.is_empty() {
            return None;
        }
        let (port, limit) = match &m.waf {
            Some(waf) => (waf.port, waf.new_connections()),
            None => (m.run.port?, None),
        };
        Some(Self {
            port,
            allow: env.firewall.app_allow.clone(),
            limit,
            udp: None,
        })
    }

    /// `app` (an opening from [`Self::for_app`], if any) with `udp` too:
    /// the app's opening and its UDP port, or the UDP port alone, with no
    /// TCP port open (port 0, nobody let in). `None` when there is neither.
    #[must_use]
    pub fn with_udp(app: Option<Self>, udp: Option<UdpOpening>) -> Option<Self> {
        match (app, udp) {
            (Some(app), udp) => Some(Self { udp, ..app }),
            (None, Some(udp)) => Some(Self {
                port: 0,
                allow: Vec::new(),
                limit: None,
                udp: Some(udp),
            }),
            (None, None) => None,
        }
    }
}

/// What `erpc-worker-agent ctl firewall-apply` is handed on stdin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRequest {
    /// The SSH port, which stays open (who may reach it is the SSH allow
    /// list's business).
    pub ssh_port: u16,
    /// This worker's opening, or none to close it.
    pub opening: Option<Opening>,
}

/// The longest set name every kernel that runs nftables takes: 31 bytes.
/// (Linux 4.14 and later take 255; the name is kept to what all take.)
const SET_NAME_MAX: usize = 31;

/// The names of the two sets worker `id`'s limit counts addresses in, IPv4
/// and IPv6: `flood4_<id>` and `flood6_<id>` with the id's hyphens as
/// underscores, which no two ids share. An id too long for
/// [`SET_NAME_MAX`] is named by its first 14 characters, `__`, and a hash
/// of all of it; no name made the first way has `__`, since an id has no
/// `--`.
pub(super) fn flood_sets(id: &str) -> (String, String) {
    let plain = id.replace('-', "_");
    let name = match plain.get(..14) {
        Some(start) if "flood4_".len() + plain.len() > SET_NAME_MAX => {
            // FNV-1a, 32 bits: eight hex digits that tell two long ids
            // with the same start apart.
            let hash = id.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
                (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
            });
            format!("{start}__{hash:08x}")
        }
        _ => plain,
    };
    (format!("flood4_{name}"), format!("flood6_{name}"))
}

/// The server's worker firewall: every inbound packet is dropped except
/// loopback, replies to what the server started, ICMP (path MTU and
/// neighbour discovery need it), DHCP replies, SSH, each worker's port from
/// the addresses it names, and each worker's UDP port from the IPv4
/// addresses its line sends from, or from any IPv4 address when its opening
/// says so; a UDP opening that names neither gets no rule. Loading it
/// replaces the table loaded before. Built from checked numbers and
/// addresses only.
///
/// An opening with a [`NewConnections`] limit has two sets, one per
/// address family, in which the firewall counts each address's new
/// connections to the port, and two rules before its accepts that drop a
/// new connection from an address over the limit. They come after the
/// rule that accepts what is established, so a connection already made is
/// never counted or dropped. An opening without a limit adds neither, and
/// the table is then the text it was before there were limits.
///
/// A set holds 65536 addresses. While it is full an address that is not
/// in it cannot be added: its rule then does not match, and its new
/// connection goes on to the accepts. So the limit stops applying to new
/// addresses for as long as the set is full, and holds again as addresses
/// leave it, each a minute after it was added.
///
/// Where an opening lets in everyone of a family (`0.0.0.0/0`, `::/0`),
/// its accept names the family and no addresses.
#[must_use]
pub fn firewall_table(ssh_port: u16, openings: &BTreeMap<String, Opening>) -> String {
    use std::fmt::Write as _;
    let mut sets = String::new();
    let mut rules = String::new();
    for (id, opening) in openings {
        let port = opening.port;
        let _ = writeln!(rules, "    # worker {id}");
        if let Some(NewConnections { per_second, burst }) = opening.limit {
            let (four, six) = flood_sets(id);
            for (set, kind) in [(&four, "ipv4_addr"), (&six, "ipv6_addr")] {
                let _ = writeln!(
                    sets,
                    "  set {set} {{ type {kind}; flags dynamic; timeout 1m; size 65536; }}"
                );
            }
            // An IPv6 client has a /64 to itself: counted as one address.
            for (set, address) in [
                (&four, "ip saddr"),
                (&six, "ip6 saddr & ffff:ffff:ffff:ffff::"),
            ] {
                let _ = writeln!(
                    rules,
                    "    tcp dport {port} ct state new add @{set} {{ {address} limit rate over \
                     {per_second}/second burst {burst} packets }} drop"
                );
            }
        }
        for (family, protocol, v4) in [("ip", "ipv4", true), ("ip6", "ipv6", false)] {
            let of_family = || opening.allow.iter().filter(|c| c.address().is_ipv4() == v4);
            if of_family().any(crate::net::Cidr::is_everyone) {
                let _ = writeln!(rules, "    tcp dport {port} meta nfproto {protocol} accept");
                continue;
            }
            let set: Vec<String> = of_family().map(ToString::to_string).collect();
            if !set.is_empty() {
                let _ = writeln!(
                    rules,
                    "    tcp dport {port} {family} saddr {{ {} }} accept",
                    set.join(", ")
                );
            }
        }
        if let Some(rule) = opening.udp.as_ref().and_then(udp_rule) {
            let _ = writeln!(rules, "    {rule}");
        }
    }
    format!(
        "table inet erpc_worker\n\
         delete table inet erpc_worker\n\
         table inet erpc_worker {{\n\
         {sets}  \
           chain input {{\n    \
             type filter hook input priority filter; policy drop;\n    \
             iif \"lo\" accept\n    \
             ct state established,related accept\n    \
             ct state invalid drop\n    \
             meta l4proto icmp accept\n    \
             meta l4proto ipv6-icmp accept\n    \
             udp sport 67 udp dport 68 accept\n    \
             udp sport 547 udp dport 546 accept\n    \
             tcp dport {ssh_port} accept\n\
         {rules}  \
           }}\n\
         }}\n"
    )
}

/// The rule that lets `udp`'s senders in, IPv4 only either way: an `ip
/// saddr` set matches no IPv6 packet, and the rule for any address says
/// `meta nfproto ipv4`. None when the opening names no sender.
fn udp_rule(udp: &UdpOpening) -> Option<String> {
    if !udp.names_senders() {
        return None;
    }
    if udp.any_source {
        return Some(format!("meta nfproto ipv4 udp dport {} accept", udp.port));
    }
    let set: Vec<String> = udp.allow.iter().map(ToString::to_string).collect();
    Some(format!(
        "udp dport {} ip saddr {{ {} }} accept",
        udp.port,
        set.join(", ")
    ))
}
