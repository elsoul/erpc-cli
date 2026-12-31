// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker deploy`: the app built for its server, shipped, and
//! running there, with the server's firewall up before the app starts.
//!
//! In order, so that what needs the person is asked first and not after a
//! long build, and nothing is paid for before erpc.toml has been checked.
//! A build that fails after a VPS was bought leaves that VPS charged and
//! on record, for the next deploy to take up:
//!
//! 1. erpc.toml is checked: every setting the app requires is set, and the
//!    secret gate lets this process read the trading key.
//! 2. The server: the one `[env.<name>]` names, an ERPC VPS of the account,
//!    a new hourly one ([`crate::worker::vps`]), or `--host`, chosen and
//!    agreed to now. (A new server for an environment `erpc.toml` has
//!    nothing for is started in the ERPC account instead, before this
//!    deploy, which then deploys there: [`crate::worker::first_deploy`].)
//!    Its host key is pinned here, or, for a VPS bought or taken up, once
//!    it is up and the build is done (step 3), before
//!    anything connects to it. A VPS bought here
//!    is on record the moment user-api names it, before it is ready, so a
//!    deploy that stops after that leaves it where the next deploy takes it
//!    up and `delete --release-server` ends it. Its start's request is on
//!    record from before it is sent (`[env.<name>.starting]`), so a start
//!    that gets no answer is sent again with the same key by the next
//!    deploy, and never with a new one ([`vps::StartRecord`]).
//! 3. The app is built for the server ([`crate::worker::build`]), while a
//!    VPS bought or taken up gets ready. A build that fails leaves such a
//!    VPS on record, charged, for the next deploy.
//! 4. The agent is installed when its digest differs, its unit written,
//!    and the agent started when it does not run (it starts locked: it has
//!    no key). One that runs is left running, whatever was replaced: it
//!    holds the key, and steps 5 to 7 can fail.
//! 5. The firewall ([`crate::worker::firewall`]): SSH only from
//!    `firewall.ssh_allow` and the address this deploy comes from, every
//!    other inbound connection dropped but for `run.port` from
//!    `firewall.app_allow`, and the port of a UDP Forwarding line on
//!    record from the addresses it sends from (when user-api names none,
//!    the port stays closed unless `--udp-any-source` opens it to any IPv4
//!    address). Each table goes under a rollback timer and is kept only
//!    once a fresh connection gets in. An app behind a WAF
//!    (`[waf]`) has the WAF's port opened in place of its own, and here
//!    only when the WAF an earlier deploy left runs the very config
//!    erpc.toml now makes, as a process of the agent step 4 installed.
//!    Where none runs the port stays closed until step 10. Where one runs
//!    other rules, or is a process of an agent from before the one
//!    installed, the opening in force stays as it is until step 10,
//!    unless erpc.toml only narrows it, which is applied here with the
//!    limit on new connections that is in force
//!    ([`crate::worker::firewall::decide`]). So a deploy that fails
//!    between here and step 10, and a `--prepare`, leave the old rules
//!    with the audience and the limit they had, never a wider one. The
//!    UDP port is not the WAF's to hold: it is opened as the line's
//!    record says, whatever step 5 does with the TCP port.
//! 6. The data lines asked for (`--grpc`, `--shreds`, `--udp`,
//!    `--unlimited`): the one erpc.toml names is taken up again, or a new
//!    hourly one is started for the server, at its price, and waited for,
//!    its request on record first as a VPS's is. Its endpoint reaches the
//!    app as `GRPC_ENDPOINT`, `SHREDS_ENDPOINT` or
//!    `SOLANA_SEND_RPC_ENDPOINT`; a UDP Forwarding line is pointed at the
//!    server's address and a UDP port of its own (`--udp-port`), which the
//!    app gets as `SHREDS_UDP_BIND`. A UDP Forwarding line on record that
//!    was not asked for again has the addresses it sends from read again.
//!    Then the firewall is applied again when what the lines let in
//!    changed.
//! 7. The release is uploaded and installed, its digests checked.
//! 8. The key and the secrets are read. An agent step 4 left running
//!    although it is not the one installed, or its unit changed, is
//!    restarted only now, and the key and the secrets go to the agent's
//!    memory at once. A `--prepare` ends before this, so it restarts
//!    nothing.
//! 9. The release is activated: the agent restarts the app from it and
//!    reports it healthy, or the server goes back to the release before.
//! 10. The WAF ([`crate::worker::waf`]), for an app with `[waf]`: its
//!     config goes to the agent, which writes it, starts the proxy (or
//!     restarts one whose files changed, or that is not a process of the
//!     agent installed) and answers once it listens, and only then is the
//!     WAF's port made what erpc.toml asks, its limit on new connections
//!     included, wherever step 5 left it otherwise
//!     ([`crate::worker::firewall::open_as_asked`]). A WAF that does not
//!     come up fails the deploy with why, the release still running, the
//!     firewall as step 5 left it and the WAF from before, if there was
//!     one, back with its own rules. An app without `[waf]` has a WAF an
//!     earlier deploy left removed. `--prepare` stops before this, as it
//!     stops before the app is started.
//! 11. `[env.<name>]` in erpc.toml gets the server, its pinned key, the
//!     allow list and the lines, or, for an inventory environment, its
//!     1Password item does and erpc.toml names the vault (decision 9). A
//!     new environment that comes this way is an inventory one when `erpc
//!     login` keeps the session in 1Password (`--vault` names another
//!     vault, `--inline` keeps it in erpc.toml); one whose new server the
//!     first deploy starts in the ERPC account is kept there instead
//!     ([`crate::worker::first_deploy`]). The app is entered in this machine's
//!     index. This is written right after step 5, and again after each
//!     line, so a failure later leaves the server and the lines on record.

use std::cell::RefCell;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use erpc_core::i18n::Lang;
use erpc_ssh::worker::{Command as Worker, Digest, ReleaseId, RunningAgent, UnitId, Verb};
use erpc_ssh::{RemoteCommand, RemotePath, Session, Target};
use erpc_worker::manifest::{
    Env, Firewall, Inventory, Line, LineKind, Manifest, Resource, ResourceKind, Start, StartOf,
};
use erpc_worker::net::Cidr;
use erpc_worker::server::Launch;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::node::common::{Say, go_ahead};
use crate::worker::account::{Account, Kept};
use crate::worker::remote::{ctl, ctl_ok, failed, open, unlock_request};
use crate::worker::vps::{self, Api, LineRecord, LineTarget, Server, StartRecord, Stays};
use crate::worker::{App, EnvRecord, load_env};

/// A `t!` message said in `lang` rather than the run's language: what a
/// command also puts in its `--json` output is English there, for the
/// scripts that read it. `said_in!(lang, t!("area.key", name))`.
macro_rules! said_in {
    ($lang:expr, t!($key:literal $(, $name:ident $(= $value:expr)?)* $(,)?)) => {
        $crate::cli::i18n::CATALOG.text(
            $lang,
            $key,
            &[$((stringify!($name), &$crate::cli::i18n::arg!($name $(= $value)?) as &dyn ::std::fmt::Display)),*],
        )
    };
}

pub(crate) use said_in;

/// Where uploads are staged on the server.
pub(crate) const UPLOADS: &str = "/opt/erpc/uploads";

/// Where the server is, when erpc.toml does not say yet.
#[derive(Debug, Clone, Default)]
pub(crate) struct Where {
    pub(crate) host: Option<String>,
    pub(crate) user: Option<String>,
    pub(crate) port: Option<u16>,
    pub(crate) fingerprint: Option<String>,
    pub(crate) vps: Option<i64>,
    pub(crate) new_vps: bool,
    pub(crate) region: Option<String>,
    pub(crate) plan: Option<String>,
    /// The data lines asked for, each at a plan (`None`: the cheapest).
    pub(crate) lines: Vec<(LineKind, Option<String>)>,
    /// The UDP port a UDP Forwarding line sends to (`None`: the port of
    /// the line on record, else [`vps::DEFAULT_UDP_PORT`]).
    pub(crate) udp_port: Option<u16>,
    /// The region a UDP Forwarding line sends from (`None`: the server's).
    pub(crate) udp_region: Option<String>,
    /// Open the UDP Forwarding line's port to any IPv4 address when
    /// user-api names none it sends from; without it the port stays closed.
    pub(crate) udp_any_source: bool,
    /// For a new environment: keep its server facts in this 1Password vault.
    pub(crate) vault: Option<String>,
    /// For a new environment: keep its server facts in erpc.toml.
    pub(crate) inline: bool,
    /// Lines on record the operator says are gone: they leave the record
    /// before the lines are looked at.
    pub(crate) forget_lines: Vec<String>,
    /// Who answers what a start asks.
    pub(crate) starts: Starts,
    /// How far the deploy goes.
    pub(crate) upto: Upto,
    /// For an environment kept in the ERPC account: `erpc.toml` with the
    /// environment as the account keeps it, its lines included. Read in
    /// place of `erpc.toml`'s environment, and never saved.
    pub(crate) kept: Option<Manifest>,
}

/// Who answers what a start asks (an hourly product's price) and the
/// first login to a server erpc has not made key-only yet, a new one or
/// one named with `--server`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Starts {
    /// The person at the terminal.
    #[default]
    Asked,
    /// `--yes`: the command line named what to start, and that is the yes.
    Accepted,
}

impl Starts {
    /// From `--yes`.
    pub(crate) const fn from_yes(yes: bool) -> Self {
        if yes { Self::Accepted } else { Self::Asked }
    }

    const fn accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// How far a deploy goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Upto {
    /// The key and the secrets handed over, and the release started.
    #[default]
    Started,
    /// `--prepare`: everything that needs neither the key nor a secret --
    /// the server, the firewall, the lines, a release on the server -- and
    /// nothing started, stopped or restarted. The next deploy hands them
    /// over and starts the app, from a release it builds and installs
    /// itself: a release is named after the time it was built, so the one
    /// installed here is not the one that is started.
    Prepared,
}

impl Upto {
    /// From `--prepare`.
    pub(crate) const fn from_prepare(prepare: bool) -> Self {
        if prepare {
            Self::Prepared
        } else {
            Self::Started
        }
    }

    const fn prepares(self) -> bool {
        matches!(self, Self::Prepared)
    }

    /// What becomes of an agent that step 4 left running although a newer
    /// one is installed (`waits`). A restarted agent has neither the key
    /// nor the secrets, and its app stays down until they are handed over.
    /// So a deploy restarts it only when it is about to hand them over,
    /// and a `--prepare`, which hands nothing over, leaves it running.
    const fn waiting_agent(self, waits: bool) -> WaitingAgent {
        match (waits, self) {
            (false, _) => WaitingAgent::None,
            (true, Self::Prepared) => WaitingAgent::Kept,
            (true, Self::Started) => WaitingAgent::Restart,
        }
    }
}

impl Where {
    /// The lines asked for, each with its plan.
    fn lines(&self) -> Vec<(LineKind, Option<&str>)> {
        self.lines
            .iter()
            .map(|(kind, plan)| (*kind, plan.as_deref()))
            .collect()
    }
}

mod agent;
mod lines_step;
mod lines_udp;
mod missing_vps;
mod pipeline;
mod pipeline_finish;
mod pipeline_provision;
mod preflight;
mod server_pick;
mod starts_record;
#[cfg(test)]
mod tests;
mod udp_preflight;

use agent::WaitingAgent;
#[cfg(test)]
use agent::{
    Agent, AgentSource, activation_failed, agent_restarted, agent_said, agent_waits, hand_over,
    keep_agent, needrestart_said,
};
pub(crate) use agent::{embedded_agent, upload};
#[cfg(test)]
use lines_step::{
    AfterWait, Came, Ended, after_first_sight, after_wait, end_said, lines_with, offered_to_end,
    settle,
};
#[cfg(test)]
use lines_udp::{LineNext, WaitWhy, refresh_udp_sources, udp_line_said};
pub(crate) use lines_udp::{say_forgotten, take_lines};
#[cfg(test)]
pub(crate) use missing_vps::kept_where;
#[cfg(test)]
use missing_vps::{
    Asking, EffectiveAccess, app_ready, app_ready_in, both_written, forget_missing, pending_vps,
    record_without_missing, udp_left_unpointed, without_missing_vps,
};
pub(crate) use missing_vps::{check_effective_access_conflicts, deploy};
#[cfg(test)]
use pipeline::{ended, rollback_to};
pub(crate) use preflight::ready_to_start;
#[cfg(test)]
use preflight::{Ready, app_ready_for, before_buying, index_root};
pub(crate) use server_pick::{Picked, pick};
#[cfg(test)]
use server_pick::{UdpState, buy_picked, on_record_said, on_record_then};
#[cfg(test)]
use starts_record::{
    LineStart, ServerStart, Waiting, go_ahead_line, line_name, line_name_in, starts_left,
    starts_left_said, stays_hint,
};
pub(crate) use udp_preflight::{Ports, udp_port_taken};
#[cfg(test)]
use udp_preflight::{
    Step, and_hint, end_started, line_target, others_udp_ports, udp_before_buying, udp_host_before,
    udp_port_free, udp_public, udp_region_before,
};
