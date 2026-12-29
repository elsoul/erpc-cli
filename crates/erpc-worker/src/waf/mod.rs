// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What `erpc worker` and `erpc-worker-agent waf` agree on about a worker's
//! web application firewall: the config file erpc writes for it, and the
//! stats file it writes back.
//!
//! The WAF is an HTTP reverse proxy in front of the app. It listens on a
//! public port, judges each request by the rules in [`WafConfig`], and
//! forwards what passes to the app on loopback. What it checks, and what it
//! does not, is in the agent's `waf` module; this module is only the
//! contract between the two programs. Neither file holds a secret.

use core::net::SocketAddr;

use serde::{Deserialize, Serialize};

mod stats;
#[cfg(test)]
mod tests;
mod validate;

pub use stats::{Blocked, WafStats, is_timestamp};
pub use validate::path_pattern;

/// The format of the config file and of the stats file.
pub const WAF_FORMAT: u32 = 1;

/// The largest `max_body_bytes`: 64 MiB.
pub const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
/// The smallest and the largest `max_header_bytes`: 1 KiB and 64 KiB.
pub const HEADER_BYTES: (u32, u32) = (1024, 64 * 1024);
/// The largest `rate.per_second`.
pub const MAX_RATE_PER_SECOND: u32 = 10_000;
/// The largest `rate.burst`.
pub const MAX_RATE_BURST: u32 = 100_000;
/// The largest `max_connections_per_address`, which is also how many
/// connections the proxy holds at once from every address together.
pub const MAX_CONNECTIONS: u32 = 1024;
/// The largest `ban.after`.
pub const MAX_BAN_AFTER: u32 = 1000;
/// The largest `ban.window_secs`: a day.
pub const MAX_BAN_WINDOW_SECS: u32 = 86_400;
/// The largest `ban.for_secs`: thirty days.
pub const MAX_BAN_FOR_SECS: u32 = 30 * 86_400;
/// The largest `header_timeout_secs`.
pub const MAX_HEADER_TIMEOUT_SECS: u32 = 120;
/// The largest `upstream_timeout_secs`.
pub const MAX_UPSTREAM_TIMEOUT_SECS: u32 = 600;
/// The largest `body_timeout_secs`.
pub const MAX_BODY_TIMEOUT_SECS: u32 = 600;
/// The `body_timeout_secs` of a config that does not say one.
pub const DEFAULT_BODY_TIMEOUT_SECS: u32 = 30;
/// The most methods in `methods`, and the longest a method is, in letters.
pub const MAX_METHODS: usize = 16;
/// The most patterns in `allow_paths`, and in `deny_paths`.
pub const MAX_PATHS: usize = 256;
/// The longest path pattern, in bytes.
pub const MAX_PATH_BYTES: usize = 1024;
/// The lowest port the proxy listens on: it runs without any capability,
/// so it cannot bind a port below this.
pub const MIN_LISTEN_PORT: u16 = 1024;
/// The most of a stats file that is read: 4 KiB. The largest the proxy can
/// write, every count at its largest, is under a fifth of that (a test
/// here holds it), so a newer proxy's further counts fit, and a file past
/// it is not one the proxy wrote.
pub const MAX_STATS_BYTES: u64 = 4096;

/// How many requests one client address may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    /// Requests a second, sustained: 1 to [`MAX_RATE_PER_SECOND`].
    pub per_second: u32,
    /// Requests at once before the rate applies: `per_second` to
    /// [`MAX_RATE_BURST`].
    pub burst: u32,
}

/// When a client address is refused altogether.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ban {
    /// How many blocked requests it takes: 1 to [`MAX_BAN_AFTER`].
    pub after: u32,
    /// Within how many seconds: 1 to [`MAX_BAN_WINDOW_SECS`].
    pub window_secs: u32,
    /// For how many seconds its connections are then refused: 1 to
    /// [`MAX_BAN_FOR_SECS`]. Held in memory: a restart of the proxy forgets
    /// it.
    pub for_secs: u32,
}

/// `/etc/erpc/worker-waf/<id>.json`: what one worker's WAF listens on,
/// forwards to and refuses. Written by `erpc worker deploy`, read by
/// `erpc-worker-agent waf --config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafConfig {
    /// [`WAF_FORMAT`].
    pub format: u32,
    /// The address and port the proxy listens on, as `IP:port`
    /// (`0.0.0.0:8080`, `[::]:8080`). The port is [`MIN_LISTEN_PORT`] or
    /// above. It speaks plain HTTP/1.1 there: no TLS.
    pub listen: SocketAddr,
    /// The app: a loopback address (`127.0.0.0/8` or `::1`) and its port.
    /// Nothing else is accepted, so a changed config cannot point the
    /// proxy at another machine.
    pub upstream: SocketAddr,
    /// The methods forwarded, as upper-case letters (`GET`, `POST`): 1 to
    /// [`MAX_METHODS`] of them. A request with another gets 405. `CONNECT`
    /// is refused here: the proxy makes no tunnels.
    pub methods: Vec<String>,
    /// The paths forwarded, at most [`MAX_PATHS`] patterns of at most
    /// [`MAX_PATH_BYTES`] each; empty for every path. A pattern starts with
    /// `/` and is compared with the request's path after percent-decoding,
    /// byte for byte, so it is case-sensitive. It names one path, or every
    /// path under a prefix when it ends in `*`, which is the only wildcard:
    /// `/api/*` is `/api` and everything below `/api/`, and `/api*` is
    /// every path starting with `/api`. A trailing slash makes no
    /// difference, on the pattern or on the request: `/healthz` is also
    /// `/healthz/`. A request to a path not listed gets 404.
    pub allow_paths: Vec<String>,
    /// The paths refused with 403, as in `allow_paths`. Checked first: a
    /// path in both lists is refused.
    pub deny_paths: Vec<String>,
    /// The largest request body forwarded, in bytes: 0 to
    /// [`MAX_BODY_BYTES`]. A larger one gets 413.
    pub max_body_bytes: u64,
    /// The largest request head (request line and headers), in bytes:
    /// [`HEADER_BYTES`]. A larger one gets 431.
    pub max_header_bytes: u32,
    /// The request rate allowed from one client address; absent for no
    /// limit. A request over it gets 429.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<Rate>,
    /// How many connections one client address may hold at once: 1 to
    /// [`MAX_CONNECTIONS`]; absent for no limit of its own. One over it is
    /// closed unanswered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections_per_address: Option<u32>,
    /// When an address that keeps being blocked is refused altogether;
    /// absent for never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ban: Option<Ban>,
    /// Whether requests that look like a scanner's are refused with 403
    /// before they reach the app. The list is short and built in; it is a
    /// noise filter, not a guarantee. An app that itself serves `.php`,
    /// `.asp` or `.jsp` paths turns this off.
    pub block_probes: bool,
    /// How many seconds a client has to send a request's head, 1 to
    /// [`MAX_HEADER_TIMEOUT_SECS`]. Also the longest the proxy waits on a
    /// client that has stopped sending a request's body, or stopped taking
    /// the answer.
    pub header_timeout_secs: u32,
    /// How many seconds a request's body may take in all, the time the
    /// proxy waits on the app for not counted: 1 to
    /// [`MAX_BODY_TIMEOUT_SECS`]. The time runs, from the end of the head,
    /// whenever the proxy could hand the app more of the body and has none
    /// to hand: the client has sent no more, or the proxy has not read yet
    /// what the client sent. It stands still while the proxy waits for the
    /// app to accept what it was handed: a slow app does not cost its
    /// client the request. A body still coming once the time is used up
    /// gets 408, whether it came a byte a second or a byte at a time as
    /// fast as the proxy read them, and the request to the app is
    /// abandoned unfinished: a client cannot hold a connection, and the
    /// app's, by sending a body a byte at a time.
    ///
    /// The one key with a default, [`DEFAULT_BODY_TIMEOUT_SECS`]: a config
    /// written before there was one still reads, so that a server deployed
    /// then keeps a WAF its agent can report and a port its firewall knows
    /// as the WAF's, and its next deploy does not fail on the file before
    /// it has written the config anew.
    ///
    /// The default says how this version reads such a file, not what the
    /// proxy that runs does: one started by an agent from before the key
    /// has no such limit, whatever the file reads as now. That is safe
    /// because a config read here is never by itself taken for the rules
    /// in force: the agent also reports whether the proxy runs the agent
    /// installed, erpc opens the WAF's port wider only when it does, and
    /// `waf-apply` restarts a proxy that does not. So a proxy from before
    /// the key is not taken for the one `erpc.toml` asks for until the
    /// agent installed has restarted it, with this limit.
    #[serde(default = "default_body_timeout_secs")]
    pub body_timeout_secs: u32,
    /// How many seconds the app has to accept a connection, and then to
    /// start answering once it has the request: 1 to
    /// [`MAX_UPSTREAM_TIMEOUT_SECS`]. Also the longest pause allowed inside
    /// its answer.
    pub upstream_timeout_secs: u32,
    /// Where the proxy writes its [`WafStats`]: an absolute path, in a
    /// directory it may write to.
    pub stats_path: String,
}

const fn default_body_timeout_secs() -> u32 {
    DEFAULT_BODY_TIMEOUT_SECS
}

impl WafConfig {
    /// The config erpc writes when `erpc.toml` says no more than that a
    /// worker has a WAF: every protection on, every path forwarded, for
    /// `GET`, `POST`, `PUT` and `DELETE`. `id` is the worker, whose stats
    /// file it names ([`crate::server::waf_stats_path`]).
    ///
    /// A request over the rate is a blocked request too, so the ban takes
    /// no fewer of them than the burst lets through: with fewer, a client
    /// was banned for one burst a little over its limit.
    #[must_use]
    pub fn default_for(id: &str, listen: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            format: WAF_FORMAT,
            listen,
            upstream,
            methods: ["GET", "POST", "PUT", "DELETE"].map(str::to_owned).to_vec(),
            allow_paths: Vec::new(),
            deny_paths: Vec::new(),
            max_body_bytes: 1024 * 1024,
            max_header_bytes: 16 * 1024,
            rate: Some(Rate {
                per_second: 50,
                burst: 100,
            }),
            max_connections_per_address: Some(32),
            ban: Some(Ban {
                after: 100,
                window_secs: 60,
                for_secs: 600,
            }),
            block_probes: true,
            header_timeout_secs: 10,
            body_timeout_secs: DEFAULT_BODY_TIMEOUT_SECS,
            upstream_timeout_secs: 30,
            stats_path: crate::server::waf_stats_path(id),
        }
    }
}
