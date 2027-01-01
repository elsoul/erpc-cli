// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker server end`: ends the server an environment kept in the
//! ERPC account uses, when it is the only server on the environment's
//! record and the environment has no line that is not ended, then clears
//! its address, host key, login name and SSH port from the record, so that
//! `erpc worker server start` can start another for it. A line bought as
//! part of a Bundle counts: `erpc worker delete --release-server` is the
//! command that ends the lines and the server together.
//!
//! The address cleared is only ever the server's own: the one the account
//! gives for it, or, for a server gone since (the account gives none
//! then), the one this machine recorded for that very server of that app
//! before it set out to end it. A record whose address is neither (one of
//! the person's own, or a gone server's this machine did not record) is
//! refused, with nothing sent.
//!
//! The account takes an ended server off the record and keeps the address
//! erpc wrote in its facts; erpc clears it. Before the end is sent, this
//! machine records which server of which app it sets out to end, at which
//! address. A record with no server and that address on it is cleared only
//! from that record: so the same command finishes a run that stopped after
//! the end. It is no record of trust: nothing reached over SSH reads it.
//!
//! The yes is given on the record read before the question; the record is
//! read and decided on again after it, and the end is sent only for the
//! same server at the same address. After any answer to the end but this
//! run's own 200, the record is read again, and what is said comes from
//! it: the server still on it, no longer on it (the clear goes on), or not
//! known (the read failed). The same holds for the clear.

use core::time::Duration;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use erpc_api::worker::money::Ended;
use erpc_api::worker::{self as account, Code as AccountCode, EnvDetail, PutEnv, WorkerError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::node::common::Say;
use crate::worker::App;
use crate::worker::account::{self as kept, Account};
use crate::worker::remote::PinLeft;

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// How many writes the clear sends at most.
const WRITE_TRIES: usize = 3;

/// The longest wait a busy answer is given.
const BUSY_WAIT_MAX: u64 = 30;

/// Whether something on the record is not ended.
fn live(state: &account::State) -> bool {
    *state != account::State::Gone && state.as_str() != "cancelled"
}

// ------------------------------------------------- what this machine ends

/// The server this machine ends for an environment, recorded before the
/// end is sent: so that the same command, run again after the account took
/// the server off the record, clears its address. Not a record of trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Ending {
    /// The app's id in the account: made again, the app has another.
    pub(crate) app_id: String,
    /// The account's id of the server.
    pub(crate) server: String,
    /// The address the record named for it, when it named one.
    pub(crate) host: Option<String>,
}

/// What is being ended, by environment.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Endings {
    #[serde(default)]
    ending: BTreeMap<String, Ending>,
}

fn load(path: &Path) -> Result<Endings, String> {
    let unreadable =
        |error: String| t!("worker_server_end.unreadable", path = path.display(), error);
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| unreadable(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Endings::default()),
        Err(e) => Err(unreadable(e.to_string())),
    }
}

/// What `path` records as being ended for `key`.
fn ending(path: &Path, key: &str) -> Result<Option<Ending>, String> {
    Ok(load(path)?.ending.remove(key))
}

/// Records `what` for `key` in `path`, or forgets it (`None`), under the
/// lock.
fn keep_ending(path: &Path, key: &str, what: Option<&Ending>) -> Result<(), String> {
    if what.is_none() && !path.exists() {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut all = load(path)?;
        match what {
            Some(what) => {
                all.ending.insert(key.to_owned(), what.clone());
            }
            None => {
                if all.ending.remove(key).is_none() {
                    return Ok(());
                }
            }
        }
        let text = serde_json::to_vec_pretty(&all).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

// ------------------------------------------------- what a run does

/// What a run does with the record it read.
#[derive(Debug, Clone, PartialEq)]
enum Plan {
    /// End the server in use. `host` is the record's address, the server's
    /// own (none when the record names none).
    End {
        server: account::Server,
        host: Option<String>,
    },
    /// Clear the address `host` of a server this machine set out to end
    /// earlier, no longer on the record.
    Clear { host: String },
    /// Put away what this machine kept of a server it set out to end,
    /// when the record holds neither it nor an address.
    Tidy,
}

/// The address the account gives for `server`, read as IPv4.
fn address_of(server: &account::Server) -> Option<Ipv4Addr> {
    server.address.as_deref()?.parse().ok()
}

/// What a run does with `record` of the app `app_id`, given what this
/// machine recorded as being ended (`earlier`). The refusals change
/// nothing.
fn decide(
    (record, open): (&EnvDetail, usize),
    earlier: Option<&Ending>,
    app_id: &str,
    app: &App,
) -> Result<Plan, CliError> {
    let env = app.env.as_str();
    let scope = app.scope();
    let in_use = record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active);
    let others = record
        .servers
        .iter()
        .filter(|s| s.slot != account::Slot::Active)
        .count();
    if others > 0 {
        return Err(failed(t!("worker_server_end.other_servers", env))
            .hint(t!("worker_server_end.status_hint", scope = &scope)));
    }
    let ours = |host: Option<&str>| {
        earlier.is_some_and(|e| e.app_id == app_id && e.host.as_deref() == host)
    };
    let Some(server) = in_use else {
        let Some(host) = record.facts.host.clone() else {
            return if earlier.is_some_and(|e| e.app_id == app_id) {
                Ok(Plan::Tidy)
            } else {
                Err(failed(t!("worker_server_end.no_server", env)))
            };
        };
        return if ours(Some(&host)) {
            Ok(Plan::Clear { host })
        } else {
            Err(failed(t!(
                "worker_server_end.address_only",
                env,
                host = crate::storage::clean(&host)
            )))
        };
    };
    let lines = record.lines.iter().filter(|l| live(&l.state)).count();
    if lines > 0 {
        return Err(failed(t!("worker_server_end.lines_live", env, lines))
            .hint(t!("worker_server_end.lines_live_hint", scope = &scope)));
    }
    if open > 0 {
        return Err(failed(t!("worker_server_end.open_starts", env, open))
            .hint(t!("worker_server_end.status_hint", scope = &scope)));
    }
    if live(&server.state) && !server.hourly {
        return Err(failed(t!("worker_server_end.not_hourly", env)));
    }
    // Only the server's own address is ever cleared: the one the account
    // gives for it, or, for a server gone since (the account gives none
    // then), the one this machine recorded for that very server of that
    // app before it set out to end it.
    let recorded = !live(&server.state)
        && earlier.is_some_and(|e| {
            e.app_id == app_id && e.server == server.id && e.host == record.facts.host
        });
    if let Some(host) = &record.facts.host
        && !recorded
        && host
            .parse::<Ipv4Addr>()
            .ok()
            .is_none_or(|h| Some(h) != address_of(server))
    {
        let given = address_of(server).map_or_else(
            || t!("worker_server_end.no_address_given"),
            |a| a.to_string(),
        );
        return Err(failed(t!(
            "worker_server_end.not_its_address",
            env,
            host = crate::storage::clean(host),
            given
        ))
        .hint(t!("worker_server_end.status_hint", scope = &scope)));
    }
    Ok(Plan::End {
        server: server.clone(),
        host: record.facts.host.clone(),
    })
}

/// Who says yes to the end, which cannot be undone.
#[derive(Clone, Copy)]
pub(crate) struct Asking {
    /// `--yes`.
    pub(crate) yes: bool,
    /// `--json`: nobody is asked.
    pub(crate) json: bool,
    /// A terminal to ask at.
    pub(crate) terminal: bool,
}

/// What the end keeps on this machine, and puts away after.
pub(crate) struct Local<'a> {
    /// This machine's record of what it trusts.
    pub(crate) pins: PathBuf,
    /// The key the environment is kept under in it, and in `endings`.
    pub(crate) pin_key: String,
    /// What is being ended ([`Ending`]).
    pub(crate) endings: PathBuf,
    /// The host keys pinned at a first login (`vps_hosts.json`), of which
    /// the ended server's goes.
    pub(crate) hosts: PathBuf,
    /// The other environments on this machine's list that are, or may be,
    /// on the server at an address, by name.
    pub(crate) sharing: &'a dyn Fn(&str) -> Result<crate::worker::remote::Sharing, CliError>,
}

/// The server, said for the question: its size and region, as far as the
/// record has them.
fn server_said(server: &account::Server) -> String {
    let size = crate::worker::vps::Spec::sized(server.cores, server.memory_gb).said();
    let region = server.region.as_deref().map(crate::storage::clean);
    match (size, region) {
        (Some(size), Some(region)) => t!("worker_server_end.said_sized_in", size, region),
        (Some(size), None) => size,
        (None, Some(region)) => t!("worker_server_end.said_in", region),
        (None, None) => t!("worker_server_end.said_plain"),
    }
}

mod end_clear;
mod run_flow;
#[cfg(test)]
mod tests;

pub(crate) use run_flow::end_server;
#[cfg(test)]
pub(crate) use run_flow::run_with;
