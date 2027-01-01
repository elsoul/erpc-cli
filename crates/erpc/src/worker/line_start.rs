// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! A data line asked on a first deploy, started in the ERPC account for the
//! environment once its server has an address (a gRPC or Shreds line lets
//! that address in; an Unlimited RPC is started in the server's region):
//! the account's line start, at the plan the hourly catalogue offers.
//!
//! The price said and asked is the hourly catalogue's for the plan: the
//! account's line start takes no price, and the line is charged its own. A
//! first deploy reads each line's plan before anything is made or bought
//! (a plan the catalogue does not offer is refused then), and asks each
//! line's price right after its server's, before the server is bought
//! ([`Owing`]; `--yes` says it on stderr): a no buys nothing. The lines
//! asked are kept on this machine (`worker_line_starts.json`, beside
//! erpc's config, 0600) until each is on the environment's record, so a
//! deploy that goes on from a stop starts them. A line is started only
//! after a yes in that run, or said under `--yes` (on a run again, only
//! with `--new-server`): one this run's own question agreed to at its
//! price is not asked again ([`Agreed`]); a run again that buys the server
//! asks every line to be started before it, those kept here too; one an
//! earlier run agreed to, started once the server is there, is asked once
//! more, at the catalogue's price now, and so is every other start of a
//! line. Every line is asked before any is sent. A no lets the line kept
//! here for it go; the deploy goes on without it, unless the app needs the
//! setting it gives, when the run stops, starting no line. A start kept
//! here under a key refuses a run that would buy the server
//! ([`Owing::refuse_kept_starts`]), and one the account said bought a line
//! it did not put on the record is never let go or replaced: it stops a run
//! whose app needs that line, and one that does not goes on without it.
//!
//! Each start is sent under a key kept here before it is sent, as not to be
//! sent again, and the account's answer decides what becomes of it, as
//! [`erpc_api::worker::money`] says ([`after`]): a line on record, or an
//! answer that bought nothing (another start open, the line ended
//! meanwhile, among them), lets the key go, and the line stays asked; an
//! answer that says to send it again, or none, keeps it to be sent again
//! under the same key; any other (the start unsettled, whatever its
//! reason, a key the account had with another request, an answer this
//! version does not know) keeps it, never to be sent again. Each run reads
//! the account first ([`decide`]): a line of the kind on the record is used
//! as it is; every open start is looked at, and one of a kind erpc cannot
//! tell, two of the kind, or one that is not the start kept here to send
//! again, refuses the run; a start kept here that is not to be sent again,
//! once nothing of the kind is open or on record, is let go only after a
//! yes at a terminal, and a line started after it is a new purchase.
//!
//! Then the deploy waits for the line to be active with its endpoint, as
//! the deploy to an environment kept in the account takes no other.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use erpc_api::worker::money::{StartKey, StartLine, StartOf};
use erpc_api::worker::{self as account, Code as AccountCode, EnvDetail, WorkerError, Written};
use erpc_worker::manifest::LineKind;
use serde::{Deserialize, Serialize};

use crate::cli::error::{CliError, Code};
use crate::node::common::Say;
use crate::storage::clean;
use crate::worker::App;
use crate::worker::account as kept;

/// Where the lines asked and their starts are kept, beside erpc's config.
const FILE: &str = "worker_line_starts.json";

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// The account's word for a line of `kind`.
pub(crate) const fn account_kind(kind: LineKind) -> account::LineKind {
    match kind {
        LineKind::Grpc => account::LineKind::Grpc,
        LineKind::Shreds => account::LineKind::Shreds,
        LineKind::Udp => account::LineKind::Udp,
        LineKind::Unlimited => account::LineKind::Unlimited,
    }
}

// ------------------------------------------------------ the lines kept here

/// A data line this machine keeps for an environment: asked for, and owed
/// (no key yet), then its start, under a key kept from before it is sent,
/// until the line is on the environment's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    /// The plan, by product id.
    product_id: String,
    /// The plan's name in the hourly catalogue.
    name: String,
    /// Its price by the hour as it was last asked or said, in euros.
    price: String,
    /// Whether a yes to that price stands: from the yes until a start of
    /// the line is answered without the line.
    #[serde(default)]
    agreed: bool,
    /// The key of its start, kept before the start is sent; none while
    /// the line is owed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    /// The address a gRPC or Shreds line's start lets in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    /// The region of an Unlimited RPC's start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    region: Option<String>,
    /// Whether the account's last answer to the start said to send it again
    /// under the same key, or gave no answer.
    #[serde(default)]
    resend: bool,
    /// The start's id, when an answer named it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start: Option<String>,
    /// The reason the account gave when it answered that the start is
    /// unsettled: `start_mismatch`, a line bought and not on the record,
    /// is never let go here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unsettled: Option<String>,
}

/// The reason of an unsettled start that bought a line the account did
/// not put on the environment's record.
const MISMATCH: &str = "start_mismatch";

impl Kept {
    /// A line owed at `plan`, a yes to its price standing or not.
    fn owed(plan: &Plan, agreed: bool) -> Self {
        Self {
            product_id: plan.id.clone(),
            name: plan.name.clone(),
            price: euros(plan),
            agreed,
            key: None,
            ip: None,
            region: None,
            resend: false,
            start: None,
            unsettled: None,
        }
    }

    /// Whether the account said this start bought a line it did not put
    /// on the record.
    fn mismatched(&self) -> bool {
        self.unsettled.as_deref() == Some(MISMATCH)
    }

    /// What its start sends: the same body every time.
    fn body(&self, kind: LineKind) -> StartLine {
        StartLine::new(
            account_kind(kind),
            self.product_id.clone(),
            self.ip.clone(),
            self.region.clone(),
        )
    }
}

/// A plan's price by the hour, in euros, as it is said: `0.1250`.
fn euros(plan: &Plan) -> String {
    format!("{:.4}", plan.cents / 100.0)
}

/// Where a line of `kind` is for, as said: the address a gRPC or Shreds
/// line lets in, the region of an Unlimited RPC.
fn place(kind: LineKind, (ip, region): (Option<&str>, Option<&str>)) -> String {
    match (kind, ip, region) {
        (LineKind::Grpc | LineKind::Shreds, Some(ip), _) => {
            t!("worker_first_deploy.line_for", ip = clean(ip))
        }
        (_, _, Some(region)) => t!("worker_first_deploy.line_in", region = clean(region)),
        _ => String::new(),
    }
}

/// The lines kept here, by the key of the account, app and environment
/// and the line's kind.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Starts {
    #[serde(default)]
    starts: BTreeMap<String, Kept>,
}

/// The lines kept in `path`; none when there is no file yet. A file that
/// cannot be read is an error, never an empty list: a start in it may have
/// bought a line.
fn load(path: &Path) -> Result<Starts, String> {
    let unreadable = |error: String| {
        t!(
            "worker_first_deploy.line_unreadable",
            path = path.display(),
            error
        )
    };
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| unreadable(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Starts::default()),
        Err(e) => Err(unreadable(e.to_string())),
    }
}

/// Writes `starts` to `path`.
fn write(path: &Path, starts: &Starts) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(starts).map_err(|e| e.to_string())?;
    erpc_core::private_file::write(path, &text)
}

/// Keeps `line` in `path` under `file_key` (none: lets the one there go),
/// read and written under the lock, when what is there is still `was`:
/// what another run kept since is not written over, and the write refused.
fn put(path: &Path, file_key: &str, line: Option<&Kept>, was: Option<&Kept>) -> Result<(), String> {
    if line.is_none() && was.is_none() {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut starts = load(path)?;
        if starts.starts.get(file_key) != was {
            return Err(t!("worker_first_deploy.line_kept_meanwhile"));
        }
        match line {
            Some(line) => {
                starts.starts.insert(file_key.to_owned(), line.clone());
            }
            None => {
                starts.starts.remove(file_key);
            }
        }
        write(path, &starts)
    })
}

/// Lets the line kept in `path` under `file_key` go when it is still
/// `was`, as once the line is on the environment's record; what another
/// run kept since stays.
fn forget(path: &Path, file_key: &str, was: &Kept) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut starts = load(path)?;
        if starts.starts.get(file_key) != Some(was) {
            return Ok(());
        }
        starts.starts.remove(file_key);
        write(path, &starts)
    })
}

/// Keeps each line of `lines` in `path` for the environment filed under
/// `pin`, owed, over what is kept for its kind unless that has a start's
/// key: that one stays, as it may have bought a line. An owed line kept
/// already stays as it is when `over` is false. With `fresh`, the lines
/// owed for the environment's other kinds go. Nothing is written when
/// nothing changes.
fn owe(
    path: &Path,
    pin: &str,
    lines: &[(LineKind, Kept)],
    (over, fresh): (bool, bool),
) -> Result<(), String> {
    if lines.is_empty() && !(fresh && path.exists()) {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut starts = load(path)?;
        let mut changed = false;
        for (kind, line) in lines {
            let file_key = file_key(pin, *kind);
            match starts.starts.get(&file_key) {
                Some(there) if there.key.is_some() => {}
                Some(_) if !over => {}
                Some(there) if there == line => {}
                _ => {
                    starts.starts.insert(file_key, line.clone());
                    changed = true;
                }
            }
        }
        if fresh {
            for kind in LineKind::ALL {
                let file_key = file_key(pin, kind);
                if !lines.iter().any(|(k, _)| *k == kind)
                    && starts
                        .starts
                        .get(&file_key)
                        .is_some_and(|s| s.key.is_none())
                {
                    starts.starts.remove(&file_key);
                    changed = true;
                }
            }
        }
        if changed {
            write(path, &starts)
        } else {
            Ok(())
        }
    })
}

/// Lets the line of `kind` kept in `path` for the environment filed under
/// `pin` go when it is owed (no start's key): whether one went.
fn drop_owed(path: &Path, pin: &str, kind: LineKind) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    erpc_core::private_file::locked(path, || {
        let mut starts = load(path)?;
        let file_key = file_key(pin, kind);
        if starts.starts.get(&file_key).is_none_or(|s| s.key.is_some()) {
            return Ok(false);
        }
        starts.starts.remove(&file_key);
        write(path, &starts).map(|()| true)
    })
}

/// The kinds of the lines `starts` keeps for the environment filed under
/// `pin`.
fn kinds_kept(starts: &Starts, pin: &str) -> Vec<LineKind> {
    LineKind::ALL
        .into_iter()
        .filter(|kind| starts.starts.contains_key(&file_key(pin, *kind)))
        .collect()
}

/// The key a line of `kind` is kept under, for the environment
/// [`kept::pin_key`] names.
fn file_key(pin: &str, kind: LineKind) -> String {
    format!("{pin} {}", account_kind(kind).as_str())
}

// ------------------------------------------------------------------ the reach

mod decide;
mod deploy_lines;
mod deploy_wait;
mod owing;
mod reach;
mod send_step;
#[cfg(test)]
mod tests;

#[cfg(test)]
use decide::{NOTHING_BOUGHT, Run, Target, WAIT, mismatch_kept};
#[cfg(test)]
use deploy_lines::not_started;
pub(crate) use deploy_lines::{Lines, for_deploy};
#[cfg(test)]
use deploy_wait::{for_deploy_with, target_of};
#[cfg(test)]
pub(crate) use owing::kinds_kept_in;
#[cfg(test)]
use owing::owing_with;
pub(crate) use owing::{kinds_kept_for, owing};
pub(crate) use reach::{Agreed, Owing, Plan, Priced};
#[cfg(test)]
use reach::{OpenLine, Reach};
#[cfg(test)]
use send_step::start_lines;
