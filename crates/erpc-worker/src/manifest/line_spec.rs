// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! ERPC server resources, hourly data lines, and pending purchase records.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::net::is_host;

/// What kind of ERPC server an environment runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceKind {
    /// A VPS.
    Vps,
    /// A Super VPS.
    SuperVps,
    /// A Premium VPS.
    PremiumVps,
    /// A bare-metal server.
    BareMetal,
}

impl ResourceKind {
    /// What the operator reads: an ERPC server of any of the VPS kinds is
    /// an "ERPC Worker", never a VPS, and the same in every language.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vps | Self::SuperVps | Self::PremiumVps => "ERPC Worker",
            Self::BareMetal => "bare metal server",
        }
    }
}

/// `[env.<name>.resource]`: the ERPC server behind an environment, when it
/// is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    /// What kind of server.
    pub kind: ResourceKind,
    /// Its id in the ERPC account.
    pub id: String,
    /// Its region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Whether it is billed by the hour, and so ends when it is released.
    #[serde(default)]
    pub hourly: bool,
}

/// What kind of ERPC data line an environment's server reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LineKind {
    /// A Geyser gRPC line.
    Grpc,
    /// A Shreds Shared (Shredstream gRPC) line.
    Shreds,
    /// ERPC UDP Forwarding: the leader's raw shreds, forwarded over UDP to
    /// a port of the server's own, with no stream in between. The app
    /// binds that port, so the line's endpoint is the address it binds.
    Udp,
    /// An Unlimited RPC: a dedicated RPC endpoint in the server's region.
    /// It serves `sendTransaction` and a short list of reads, not
    /// `getProgramAccounts` and the like, so the app sends through it and
    /// reads elsewhere.
    Unlimited,
}

impl Line {
    /// Whether user-api has named no endpoint for it yet: a line on record
    /// from the moment it was bought, which the next deploy takes up.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.endpoint.is_empty()
    }
}

impl LineKind {
    /// Every kind, in order.
    pub const ALL: [Self; 4] = [Self::Grpc, Self::Shreds, Self::Udp, Self::Unlimited];

    /// The setting the line's endpoint is given to the app as.
    #[must_use]
    pub const fn setting(self) -> &'static str {
        match self {
            Self::Grpc => "GRPC_ENDPOINT",
            Self::Shreds => "SHREDS_ENDPOINT",
            Self::Udp => "SHREDS_UDP_BIND",
            Self::Unlimited => "SOLANA_SEND_RPC_ENDPOINT",
        }
    }

    /// What the operator reads.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Grpc => "gRPC",
            Self::Shreds => "Shreds",
            Self::Udp => "UDP Forwarding",
            Self::Unlimited => "Unlimited RPC",
        }
    }

    /// The flag that starts a line of this kind on `deploy` (and on `run`,
    /// where [`Self::on_run`] says so), without its dashes.
    #[must_use]
    pub const fn flag(self) -> &'static str {
        match self {
            Self::Grpc => "grpc",
            Self::Shreds => "shreds",
            Self::Udp => "udp",
            Self::Unlimited => "unlimited",
        }
    }

    /// Whether `erpc worker run` can start a line of this kind for the
    /// machine it runs on: gRPC and Shreds, which the app connects out to.
    /// Unlimited RPC is tied to a server's region, and UDP Forwarding is
    /// sent to a server's public IPv4, which a laptop behind NAT has not.
    #[must_use]
    pub const fn on_run(self) -> bool {
        matches!(self, Self::Grpc | Self::Shreds)
    }

    /// Whether `endpoint` is one a line of this kind has: `https://<host>`
    /// for gRPC and Shreds, `0.0.0.0:<port>` (the address the app binds)
    /// for UDP Forwarding, `http://<address>:<port>` for Unlimited, which
    /// is served without TLS.
    #[must_use]
    pub fn endpoint_ok(self, endpoint: &str) -> bool {
        match self {
            Self::Grpc | Self::Shreds => endpoint
                .strip_prefix("https://")
                .is_some_and(|host| is_host(host.trim_end_matches('/'))),
            Self::Udp => endpoint
                .parse::<std::net::SocketAddrV4>()
                .is_ok_and(|bind| bind.port() != 0),
            Self::Unlimited => endpoint
                .strip_prefix("http://")
                .and_then(|rest| rest.trim_end_matches('/').rsplit_once(':'))
                .is_some_and(|(host, port)| {
                    is_host(host) && port.parse::<u16>().is_ok_and(|p| p != 0)
                }),
        }
    }
}

/// A data line ERPC sells by the hour, opened for the environment's server
/// by its address. Its endpoint is no secret: the line lets in the
/// server's address and nothing else. A UDP Forwarding line is the other
/// way about: ERPC sends to a port of the server's own, and the server's
/// firewall lets in the addresses the line sends from (`sources`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    /// Which kind.
    pub kind: LineKind,
    /// Its id in the ERPC account.
    pub id: String,
    /// Where the app connects; for a UDP Forwarding line, the address the
    /// app binds (`0.0.0.0:<port>`), where the shreds are sent.
    pub endpoint: String,
    /// Whether it is billed by the hour, and so ends when it is released.
    #[serde(default)]
    pub hourly: bool,
    /// The addresses a UDP Forwarding line sends from, which the server's
    /// firewall lets in on the line's port. Empty for the other kinds, and
    /// for a UDP Forwarding line user-api names no address for: its port
    /// then stays closed, unless `--udp-any-source` opens it to any
    /// address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Ipv4Addr>,
}

/// What a start with no outcome on record yet was starting: the
/// environment's server, or one of its data lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StartOf {
    /// The server: a new hourly VPS.
    Server,
    /// A Geyser gRPC line.
    Grpc,
    /// A Shreds line.
    Shreds,
    /// A UDP Forwarding line.
    Udp,
    /// An Unlimited RPC.
    Unlimited,
}

impl StartOf {
    /// The start of a line of `kind`.
    #[must_use]
    pub const fn line(kind: LineKind) -> Self {
        match kind {
            LineKind::Grpc => Self::Grpc,
            LineKind::Shreds => Self::Shreds,
            LineKind::Udp => Self::Udp,
            LineKind::Unlimited => Self::Unlimited,
        }
    }

    /// The key it has under `[env.<name>.starting]`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Grpc => "grpc",
            Self::Shreds => "shreds",
            Self::Udp => "udp",
            Self::Unlimited => "unlimited",
        }
    }
}

/// One entry of `[env.<name>.starting]`: the start of an hourly product
/// whose request was sent, or was about to be, and whose outcome is not on
/// record yet.
///
/// The entry is written before the request leaves, so that a start that
/// got no answer is sent again with this key, and never with a new one,
/// which could buy a second. What the request was for is kept beside the
/// key, so that a command that asks for another plan, region or address
/// does not send this key for another purchase. The entry leaves the record
/// with the purchase it made, once nothing was made under it, or once
/// user-api refuses its key because what was bought under it has been
/// ended.
/// The key is no secret: it names a request, and buys nothing without the
/// account's session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    /// The request's `idempotency-key`.
    pub key: String,
    /// The hourly family that starts it, as user-api's catalogue names it.
    pub family: String,
    /// The plan, by product id.
    pub product: String,
    /// The region it is started in: a server's, or an Unlimited RPC's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The address it lets in: a gRPC or Shreds line's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

impl Start {
    /// Whether `other` is the same purchase: the same family, plan, region
    /// and address. The keys are not compared.
    #[must_use]
    pub fn same_purchase(&self, other: &Self) -> bool {
        self.family == other.family
            && self.product == other.product
            && self.region == other.region
            && self.ip == other.ip
    }
}
