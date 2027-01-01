// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Who may reach a worker's server, as `[env.<name>.firewall]` says, and
//! `erpc worker firewall list|allow|deny|sync`.
//!
//! Two tables, each applied under a rollback timer and kept only once a
//! fresh SSH connection gets through it:
//!
//! - The SSH allow list (`inet erpc_ssh`, as `erpc ai` applies it): SSH
//!   from `firewall.ssh_allow` and the address erpc connects from, which is
//!   always added so erpc cannot shut itself out.
//! - The worker firewall (`inet erpc_worker`, made by the agent from every
//!   worker's opening): every other inbound connection dropped, but for
//!   each worker's `run.port` from its `firewall.app_allow`, and the UDP
//!   port of its UDP Forwarding line from the IPv4 addresses the line
//!   sends from (`lines[].sources`). When user-api names none the port
//!   stays closed, unless the operator opens it to any IPv4 address for
//!   that deploy (`deploy --udp-any-source`): nothing on record says so,
//!   and a sync from the record closes it again, saying so.
//!
//! An app behind a WAF (`[waf]`) has the WAF's port opened in place of its
//! own, with the firewall's limit on new connections, and only once the
//! WAF listens there: until a deploy has put the WAF in place the port
//! stays closed, so that it is never open to whatever else might listen
//! on it. `firewall.app_allow` may then name everyone (`0.0.0.0/0`,
//! `::/0`), which no app's own port is opened to.
//!
//! And the port is opened as `erpc.toml` asks only under the rules
//! `erpc.toml` makes. The server's agent reports its WAF's config file,
//! whether the WAF was started after its files last changed (that file
//! and its unit), and whether the WAF is a process of the agent installed
//! there, whose code the WAF is. While the config is not the one `[waf]`
//! now makes, the WAF was started before one of its files last changed,
//! or the WAF is an earlier agent's
//! process, a change that lets nobody new in is applied at once (closing
//! the port always works), and any other is held: the opening in force
//! stays as it is until a deploy has put the new rules in place
//! ([`decide`]). So tightening `[waf]` and widening `app_allow` in one
//! edit never opens the port to the new audience under the old rules.
//!
//! A deploy ends with the firewall as `erpc.toml` asks: once its WAF
//! listens with `erpc.toml`'s rules, the opening `erpc.toml` asks for is
//! put in force wherever it is not the one in force already
//! ([`open_as_asked`]). That is an opening its firewall step held, and
//! also one that step narrowed, which kept the limit on new connections
//! then in force. Outside a deploy that limit stays, and `allow`, `deny`
//! and `sync` say so ([`Synced::limit_kept`]).
//!
//! The UDP port is no WAF's: what is said above of holding and narrowing
//! is of the TCP port alone. A sync opens the UDP port as the line's
//! record says, whatever it does with the TCP port, and a deploy whose
//! lines changed what the UDP port lets in applies it again, the TCP port
//! as the sync left it ([`reopen`]).
//!
//! What a sync and the last step of a deploy ask of the server is a
//! [`Server`], so that the tests run the same steps against one that
//! writes down what it was asked, in order. What the firewall step found
//! and did reaches the last step as one value, a [`Synced`], which only a
//! sync makes.

use std::net::{IpAddr, Ipv4Addr};

use erpc_ssh::worker::{UnitId, Verb};
use erpc_ssh::{RemoteCommand, Session, Target};
use erpc_worker::manifest::{Env, Line, LineKind, Manifest};
use erpc_worker::net::Cidr;
use erpc_worker::server::{FirewallRequest, NewConnections, Opening, UdpOpening};
use erpc_worker::waf::WafConfig;
use serde_json::{Value, json};

use crate::account::commands::{Outcome, Said};
use crate::cli::error::{CliError, Code};
use crate::node::common::{Say, go_ahead};
use crate::worker::account as kept;
use crate::worker::remote::{ctl, ctl_ok, failed, open, target};
use crate::worker::waf::{Rules, addresses};
use crate::worker::{App, Port, load_env};

/// `key=value` lines' value for `key`.
fn value(stdout: &[u8], key: &str) -> Option<String> {
    String::from_utf8_lossy(stdout).lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|v| v.trim().to_owned())
    })
}

/// The address the server sees this machine connect from.
pub(crate) fn controller(session: &Session) -> Option<IpAddr> {
    session
        .run(&RemoteCommand::VpsController, None)
        .ok()
        .and_then(|out| value(&out.stdout, "controller"))
        .and_then(|c| c.parse().ok())
}

/// The most addresses the ERPC account keeps that may reach SSH, for an
/// environment kept there.
pub(crate) const ACCOUNT_SSH_MAX: usize = 16;

/// The SSH addresses to allow: `ssh_allow` and `me`.
fn ssh_addresses(
    env: &Env,
    me: Option<IpAddr>,
    say: &Say,
    scope: &str,
) -> Result<Vec<IpAddr>, CliError> {
    // An environment kept in the ERPC account has its list there: said so,
    // not as erpc.toml's keys, with the command that takes a network off.
    let in_account = env.account;
    let mut out: Vec<IpAddr> = Vec::new();
    for cidr in &env.firewall.ssh_allow {
        let single = if cidr.address().is_ipv4() { 32 } else { 128 };
        if cidr.prefix() != single {
            return Err(if in_account {
                failed(t!("worker_firewall.ssh_network_account", cidr)).hint(t!(
                    "worker_firewall.ssh_network_account_hint",
                    cidr,
                    scope
                ))
            } else {
                failed(t!("worker_firewall.ssh_network", cidr))
            });
        }
        out.push(cidr.address());
    }
    let mut added = None;
    if let Some(me) = me
        && !out.contains(&me)
    {
        if !env.firewall.ssh_allow.is_empty() {
            added = Some(me);
        }
        out.push(me);
    }
    if out.is_empty() {
        return Err(if in_account {
            failed(t!("worker_firewall.no_address_account"))
                .hint(t!("worker_firewall.no_address_account_hint", scope))
        } else {
            failed(t!("worker_firewall.no_address")).hint(t!("worker_firewall.no_address_hint"))
        });
    }
    // The account keeps so many and no more: refused here, before the
    // server's firewall is changed, rather than after it.
    if in_account && out.len() > ACCOUNT_SSH_MAX {
        return Err(failed(t!(
            "worker_firewall.account_list_full",
            max = ACCOUNT_SSH_MAX,
            count = out.len()
        ))
        .hint(t!("worker_firewall.account_list_hint", scope)));
    }
    // Said once the list is taken, not before a refusal of it.
    if let Some(me) = added {
        say.line(&if in_account {
            t!("worker_firewall.me_added_account", me)
        } else {
            t!("worker_firewall.me_added", me)
        });
    }
    Ok(out)
}

/// Applies the SSH allow list, kept once a fresh connection gets in.
fn allow_ssh(target: &Target, addresses: Vec<IpAddr>) -> Result<(), CliError> {
    let list = erpc_ssh::vps::AllowList::new(addresses, target.port).map_err(failed)?;
    open(target)?
        .run(&RemoteCommand::VpsAllowSsh(list), None)
        .map_err(|e| {
            failed(t!(
                "worker_firewall.ssh_apply_unfinished",
                error = e,
                seconds = erpc_ssh::vps::ROLLBACK_SECONDS
            ))
        })?;
    let kept = open(target)?
        .run(&RemoteCommand::VpsConfirmAllow, None)
        .map_err(|e| {
            failed(t!(
                "worker_firewall.ssh_locked_out",
                error = e,
                seconds = erpc_ssh::vps::ROLLBACK_SECONDS
            ))
        })?;
    match value(&kept.stdout, "firewall").as_deref() {
        Some("confirmed") => Ok(()),
        other => Err(failed(t!(
            "worker_firewall.ssh_not_kept",
            state = format!("{other:?}")
        ))),
    }
}

/// Applies this worker's opening to the server's firewall, kept once a
/// fresh connection gets in.
fn apply_worker(target: &Target, id: &UnitId, opening: Option<Opening>) -> Result<(), CliError> {
    let request = serde_json::to_vec(&FirewallRequest {
        ssh_port: target.port,
        opening,
    })
    .map_err(|e| failed(e.to_string()))?;
    ctl_ok(&open(target)?, id, Verb::FirewallApply, Some(&request)).map_err(|e| {
        failed(t!(
            "worker_firewall.not_applied",
            error = e.message,
            seconds = erpc_worker::server::FIREWALL_ROLLBACK_SECONDS
        ))
    })?;
    let kept = ctl(&open(target)?, id, Verb::FirewallConfirm, None)?;
    if kept["firewall"] == json!("confirmed") {
        Ok(())
    } else {
        Err(failed(t!(
            "worker_firewall.not_kept",
            why = kept["error"]
                .as_str()
                .map_or_else(|| t!("worker_firewall.no_reason"), str::to_owned)
        )))
    }
}

/// A worker's server, as a sync and the last step of a deploy change it:
/// its two firewall tables and its WAF. [`Remote`] is the server over SSH;
/// the tests have one that writes down what it was asked, in order, and
/// answers as they say.
pub(crate) trait Server {
    /// Applies the SSH allow list, kept once a fresh connection gets in.
    fn allow_ssh(&self, addresses: Vec<IpAddr>) -> Result<(), CliError>;
    /// What the agent's `firewall-show` answers: the openings in force,
    /// by worker, and how this worker's WAF is, with its config file and
    /// whether that is what it runs.
    fn shown(&self) -> Result<Value, CliError>;
    /// Applies this worker's opening, none to close its port, kept once a
    /// fresh connection gets in.
    fn apply(&self, opening: Option<Opening>) -> Result<(), CliError>;
    /// Hands `config` to the agent's `waf-apply`: its answer, `ok` or not.
    fn waf_apply(&self, config: &WafConfig) -> Result<Value, CliError>;
    /// The agent's `waf-remove`: its answer, `ok` or not.
    fn waf_remove(&self) -> Result<Value, CliError>;
}

/// A worker's server, over SSH.
pub(crate) struct Remote<'a> {
    /// A connection already made, for what needs no fresh one.
    pub(crate) session: &'a Session,
    /// The server, for the fresh connections a firewall change takes.
    pub(crate) target: &'a Target,
    /// The worker.
    pub(crate) id: &'a UnitId,
}

impl Server for Remote<'_> {
    fn allow_ssh(&self, addresses: Vec<IpAddr>) -> Result<(), CliError> {
        allow_ssh(self.target, addresses)
    }

    fn shown(&self) -> Result<Value, CliError> {
        ctl_ok(&open(self.target)?, self.id, Verb::FirewallShow, None)
    }

    fn apply(&self, opening: Option<Opening>) -> Result<(), CliError> {
        apply_worker(self.target, self.id, opening)
    }

    fn waf_apply(&self, config: &WafConfig) -> Result<Value, CliError> {
        let request = serde_json::to_vec(config).map_err(|e| failed(e.to_string()))?;
        ctl(self.session, self.id, Verb::WafApply, Some(&request))
    }

    fn waf_remove(&self) -> Result<Value, CliError> {
        ctl(self.session, self.id, Verb::WafRemove, None)
    }
}

mod account_cmds;
mod account_lists;
mod account_put;
mod account_write;
mod decide;
#[cfg(test)]
pub(crate) mod recorded;
mod report;
mod sync_ops;
#[cfg(test)]
mod tests;
mod toml_cmds;
mod toml_view;

#[cfg(test)]
pub(crate) use account_cmds::account;
pub(crate) use account_cmds::{FirewallAsk, account_kept};
#[cfg(test)]
use account_cmds::{change_in, sync_in, unchanged_in_account, with_udp_line};
pub(crate) use account_lists::{Unread, account_lists_usable, account_text, written_text};
#[cfg(test)]
pub(crate) use account_put::Going;
#[cfg(test)]
use account_put::{account_lists_json, list_in, list_json};
#[cfg(test)]
pub(crate) use account_write::Change;
pub(crate) use account_write::app_changes_of;
#[cfg(test)]
use account_write::unwritten_said;
pub(crate) use decide::{Ask, say_udp, udp_opening};
#[cfg(test)]
use decide::{Decision, Held, Why, decide, tcp_part};
#[cfg(test)]
use report::{held_back, in_force_said, port_said, report, report_as, reported, reported_change};
#[cfg(test)]
pub(crate) use sync_ops::sync;
pub(crate) use sync_ops::{Synced, open_as_asked, reopen, sync_preserving_ssh};
#[cfg(test)]
use sync_ops::{asked_said, dropping};
#[cfg(test)]
use toml_cmds::unchanged;
pub(crate) use toml_cmds::{change, sync_verb};
pub(crate) use toml_view::list;
#[cfg(test)]
use toml_view::{describe, edited, listed, plan, refuse_everyone};
