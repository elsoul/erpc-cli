// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What `erpc worker` and `erpc-worker-agent` agree on about a server: where
//! a worker's files are, its systemd unit, the launch file each release
//! carries, and what the agent's socket speaks.
//!
//! A worker is `<app>-<env>` ([`is_unit_id`]). On its server:
//!
//! ```text
//! /opt/erpc/workers/<id>/              root, 0755
//!   releases/<release-id>/             one per deploy (release::is_id)
//!     <bin>  release.json  launch.json  <run.files…>
//!   current  -> releases/<release-id>  what runs
//!   previous -> releases/<release-id>  what `rollback` goes back to
//!   .lock                              held by every change
//! /run/erpc-worker-<id>/agent.sock     the agent's socket, root only
//! /var/lib/erpc-worker-<id>/           the agent's state, and the app's
//! /etc/erpc/worker-waf/<id>.json       the WAF's config, when it has one
//! /etc/erpc/worker-waf/<id>.applying   while a deploy changes the WAF's files
//! /run/erpc-waf-<id>/stats.json      what the WAF has done
//! ```
//!
//! Two programs share the work, so that the one holding the key cannot
//! change what it runs:
//!
//! - `erpc-worker-agent supervise`, the unit's process, an unprivileged
//!   dynamic user. It holds the trading key and the secrets in memory,
//!   starts the app from `current` with the key on its standard input,
//!   restarts it when it ends, and probes its health. A reboot or a restart
//!   of the agent loses the key: the worker is *locked* until erpc unlocks
//!   it again.
//! - `erpc-worker-agent ctl`, run by erpc as root over SSH. It checks a
//!   release against its digests, moves `current` and `previous`, waits for
//!   the agent to report the new release healthy, and moves them back when
//!   it does not. It forwards everything else to the agent.
//!
//! A worker whose app is reached from outside has a third, in a unit of
//! its own ([`waf_unit`]): `erpc-worker-agent waf`, the HTTP proxy that
//! faces the network ([`crate::waf`]). It shares nothing with the two
//! above.

mod backup;

mod opening;
mod protocol;
#[cfg(test)]
mod tests;

pub use backup::*;
pub use opening::{
    FIREWALL_DIR, FIREWALL_ROLLBACK_SECONDS, FirewallRequest, MAX_NEW_CONNECTIONS_BURST,
    MAX_NEW_CONNECTIONS_PER_SECOND, NewConnections, Opening, UdpOpening, firewall_table,
};
pub use protocol::*;

use std::path::{Path, PathBuf};

use crate::manifest::is_slug;

/// Where every worker's files are.
pub const BASE: &str = "/opt/erpc/workers";
/// Where the agent binary is installed.
const AGENT_PATH: &str = "/usr/local/lib/erpc/erpc-worker-agent";
/// The launch file's name in a release.
pub const LAUNCH_FILE: &str = "launch.json";
/// The launch file's format.
pub const LAUNCH_FORMAT: u32 = 1;

/// Whether `id` names a worker: `<app>-<env>`, an app name and an
/// environment name joined, safe in a unit name and a path.
#[must_use]
pub fn is_unit_id(id: &str) -> bool {
    is_slug(id, 49)
}

/// Where needrestart reads the configuration erpc gives it.
pub const NEEDRESTART_CONF: &str = "/etc/needrestart/conf.d/50-erpc-worker.conf";

/// What [`NEEDRESTART_CONF`] holds. Debian's and Ubuntu's needrestart
/// restarts services after a package run (a deploy that installs a local
/// service, an unattended security update) when the file a process runs
/// from was replaced or a library it loaded was upgraded. A worker's agent
/// holds the trading key and the secrets in memory only, so a restarted
/// agent comes back locked, and its app stays down until the key is handed
/// over again.
///
/// This tells needrestart not to restart a worker unit: in its automatic
/// mode it defers every unit the pattern matches, and where it asks at a
/// terminal its answer for them defaults to no. It is about needrestart
/// alone: systemd still restarts an agent that failed or was killed
/// ([`unit()`]), and that one comes back locked too.
#[must_use]
pub fn needrestart_conf() -> String {
    [
        "# Written by erpc worker. Its units hold a key in memory that a restart\n",
        "# forgets, so needrestart is told not to restart them after a package\n",
        "# run.\n",
        "$nrconf{override_rc}{qr(^erpc-worker-)} = 0;\n",
    ]
    .concat()
}

/// The worker's systemd unit name.
#[must_use]
pub fn unit_name(id: &str) -> String {
    format!("erpc-worker-{id}.service")
}

/// The worker's directory.
#[must_use]
pub fn worker_dir(id: &str) -> PathBuf {
    PathBuf::from(BASE).join(id)
}

/// The agent's socket.
#[must_use]
pub fn socket_path(id: &str) -> PathBuf {
    PathBuf::from(format!("/run/erpc-worker-{id}/agent.sock"))
}

/// The agent's state directory.
#[must_use]
pub fn state_dir(id: &str) -> PathBuf {
    PathBuf::from(format!("/var/lib/erpc-worker-{id}"))
}

/// The file in a worker's state directory (`state_dir`) where its agent
/// records whether it is asked to keep the app running: `1` or `0`, and a
/// newline. The agent writes it and reads it back when it starts; root's
/// `ctl` reads a neighbour's to know whether that worker holds its port.
/// Both name it through here, so that the two cannot come to name two
/// files.
#[must_use]
pub fn wanted_file(state_dir: &Path) -> PathBuf {
    state_dir.join("wanted")
}

/// The worker's systemd unit.
///
/// The agent runs as a dynamic user with the system read-only. It may not
/// gain privileges, dump core, swap, or write anywhere but its state
/// directory. `Restart=on-failure` brings back the agent, and only the
/// agent: the app is the agent's to restart, because only the agent has
/// the key. The agent comes back locked, as after a reboot.
/// `KillMode=control-group` takes the app down with the agent, so no app
/// outlives the process that was supervising it.
///
/// # Panics
///
/// Never for an id [`is_unit_id`] accepts; the caller checks it.
#[must_use]
pub fn unit(id: &str) -> String {
    assert!(is_unit_id(id), "not a worker id: {id:?}");
    format!(
        "\
# Written by erpc worker deploy. Changes here are replaced on the next deploy.
[Unit]
Description=erpc worker {id}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={AGENT_PATH} supervise --id {id}
DynamicUser=yes
RuntimeDirectory=erpc-worker-{id}
RuntimeDirectoryMode=0700
StateDirectory=erpc-worker-{id}
StateDirectoryMode=0700
WorkingDirectory=/var/lib/erpc-worker-{id}
Restart=on-failure
RestartSec=5
KillMode=control-group
TimeoutStopSec=30
UMask=0077
LimitCORE=0
LimitMEMLOCK=64M
MemorySwapMax=0
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes
SystemCallArchitectures=native
ReadOnlyPaths={BASE}/{id}

[Install]
WantedBy=multi-user.target
"
    )
}

/// Where each worker's WAF config is kept: `<id>.json`, a
/// [`crate::waf::WafConfig`]. Root's to write and anyone's to read, since
/// the proxy that reads it runs as a user of its own and it holds no
/// secret. Beside it, `<id>.applying` for as long as the agent's
/// `waf-apply` is changing the config or the unit and has not restarted
/// the proxy from them.
pub const WAF_DIR: &str = "/etc/erpc/worker-waf";

/// The systemd unit name of a worker's WAF. Not `erpc-worker-…`, as the
/// backup's is not: a worker called `waf-<x>` has `erpc-worker-waf-<x>` as
/// its own unit and runtime directory.
#[must_use]
pub fn waf_unit_name(id: &str) -> String {
    format!("erpc-waf-{id}.service")
}

/// A worker's WAF config.
#[must_use]
pub fn waf_config_path(id: &str) -> String {
    // A server's path, written whole: see `backup_env_path`.
    format!("{WAF_DIR}/{id}.json")
}

/// The note beside a worker's WAF config that `waf-apply` is changing it
/// or its unit ([`WAF_DIR`]). Only root can put anything there or take
/// it away.
#[must_use]
pub fn waf_note_path(id: &str) -> String {
    format!("{WAF_DIR}/{id}.applying")
}

/// Where a worker's WAF writes its [`crate::waf::WafStats`]: in its own
/// runtime directory, which is gone when it stops.
#[must_use]
pub fn waf_stats_path(id: &str) -> String {
    format!("/run/erpc-waf-{id}/stats.json")
}

/// The systemd unit of a worker's WAF: `erpc-worker-agent waf`, the HTTP
/// proxy in front of the app.
///
/// It is a unit, a process and a dynamic user of its own, so the program
/// that faces the network shares nothing with the one that holds the key:
/// not an address space, not a user, not a directory. It is as confined as
/// the worker's unit and has less: no capability (so it listens on port
/// 1024 or above), no state directory, and the system read-only but for
/// its runtime directory, which holds the stats file and is readable by
/// every user, the file being counts. It starts after the worker's unit
/// and asks for it, but does not stop with it: with the app down the proxy
/// answers 502. `Restart=on-failure` brings it back if it ends badly; what
/// it held in memory (the banned addresses, the counts) starts again from
/// nothing. A config it refuses (exit 2) is not tried again: the next
/// deploy writes another. The descriptor limit is twice the connections
/// it holds at once and to spare: each has a client's socket and the
/// app's.
///
/// Two limits are its own, since it is the one unit that faces the
/// network:
///
/// - `MemoryMax=1G`. At the largest config a connection holds at most
///   some 400 KiB: a head read ahead (`max_header_bytes`, 64 KiB), what
///   hyper has read and has queued to write towards the client (72 KiB
///   each, and one piece of the app's answer more, 64 KiB) and towards
///   the app (64 KiB each), and the piece of a body in hand. 1024
///   connections are 400 MiB of that. The addresses it remembers add at
///   most 66 MiB (8192 of them, each with the times it was blocked, at
///   most `ban.after`, 1000), and the log queue 1 MiB. That is under 470
///   MiB, so the limit is more than twice it; past the limit the kernel
///   ends the proxy and systemd starts it anew, instead of the proxy
///   taking the memory the app and the agent run in.
/// - `SystemCallFilter=@system-service`: the system calls a service
///   makes, and no others (none that load a kernel module, change the
///   clock, mount, reboot or trace another process). The proxy reads a
///   file, listens, connects to loopback and writes a file.
///
/// needrestart is told nothing about it ([`needrestart_conf`] names the
/// worker's units only, and this one's name is not one of them): what a
/// restart after a package run costs here is the bans and the counts, not
/// a key, and the proxy serves again by itself once it is back.
///
/// # Panics
///
/// Never for an id [`is_unit_id`] accepts; the caller checks it.
#[must_use]
pub fn waf_unit(id: &str) -> String {
    assert!(is_unit_id(id), "not a worker id: {id:?}");
    format!(
        "\
# Written by erpc worker deploy. Changes here are replaced on the next deploy.
[Unit]
Description=erpc worker {id}, WAF
After=network-online.target erpc-worker-{id}.service
Wants=network-online.target erpc-worker-{id}.service

[Service]
Type=simple
ExecStart={AGENT_PATH} waf --config {WAF_DIR}/{id}.json
DynamicUser=yes
RuntimeDirectory=erpc-waf-{id}
RuntimeDirectoryMode=0755
Restart=on-failure
RestartSec=2
RestartPreventExitStatus=2
KillMode=control-group
TimeoutStopSec=20
UMask=0022
LimitCORE=0
LimitNOFILE=4096
MemoryMax=1G
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
"
    )
}
