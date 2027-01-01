// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker delete --release-server` of an environment kept in the
//! ERPC account: the account ends every server and line the environment
//! holds (a line bought as part of a Bundle is taken off instead, not
//! ended), at most a few in one request, then deletes its record; this
//! machine's record of what it trusts for the environment, and its table
//! in `erpc.toml`, go after. When it is the app's last environment in the
//! account, the question says so, and the app's record is deleted too,
//! with the settings and secrets the account keeps for the app, once the
//! environment's is gone: what the first deploy made goes as a whole.
//! While the app has another environment there, its record stays.
//!
//! The app's record is deleted with `delete_app`, which ends nothing and
//! is refused while an environment of the app still holds a server, a
//! line or an open start: everything ended was ended by the environment's
//! own delete, under the question. (Its sibling that ends what the app's
//! environments hold would end at the app's revision whatever another
//! sign-in put in an environment after the question.) It is sent only
//! when the account, read again, names the app the person was asked about
//! with no environment left, and a run that stopped before it, or at it,
//! is finished by the same command: `erpc.toml` and this machine's records
//! stay until then.
//!
//! The account decides what is ended, from its own record, and checks
//! first that it can end all of it, a Bundle's lines aside. It ends a few at a time, and one end
//! can fail part way: what is left stays on record, and the same command
//! finishes it. When it stops, "nothing was ended" is said only when every
//! answer in the run is one the account gives before it ends anything, and
//! the record still holds all that was asked about; anything else is said
//! as part may be ended. The first delete is sent at the revision the
//! person was asked about; a server or line that appears after that is not
//! ended unasked.
//!
//! The account takes a server it ended off the environment's record and
//! keeps its address, so a record that names an address and no server in
//! use may be an environment whose server was ended already, or one on a
//! server of the person's own; the record does not tell them apart. Such
//! a record is asked about at a terminal only, told both, unless this
//! machine recorded, before a delete of it was sent, that the person agreed
//! to end what it held at that address: then the same command finishes it.
//! That record of what was agreed to is no record of trust: nothing reached
//! over SSH reads it.

use core::time::Duration;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use erpc_api::worker::money::Deleting;
use erpc_api::worker::{self as account, Code as AccountCode, EnvDetail, WorkerError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::node::common::Say;
use crate::worker::App;
use crate::worker::account::{self as kept, Account};
use crate::worker::remote::{self, DeleteAsk, PinLeft};

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// How many times a delete is sent before erpc stops and says to run it
/// again: enough for an end under way to finish, and no more.
const TRIES: u32 = 24;

/// How long erpc waits after the account says an end is under way before
/// it asks again: an end is not hurried by being asked for again.
const PAUSE: Duration = Duration::from_secs(15);

/// The wait before a delete is sent again after a revision conflict.
const CONFLICT_PAUSE: Duration = Duration::from_secs(2);

/// The longest wait a busy answer is given.
const BUSY_WAIT_MAX: Duration = Duration::from_secs(120);

/// Refusals of the account's that mean "not now": sent again after a
/// wait. Whether anything was ended before one is not known: an end's own
/// failure may be passed on with one, after others in the request ended.
const BUSY: [&str; 6] = [
    "rate_limited",
    "RATE_LIMITED",
    "LOCK_HELD",
    "OPERATION_IN_PROGRESS",
    "operation_in_progress",
    "ROW_CHANGED_RETRY",
];

/// Whether something on the record is not ended: what the question names.
fn live(state: &account::State) -> bool {
    *state != account::State::Gone && state.as_str() != "cancelled"
}

/// What ending everything takes from the account's record, for the
/// question: its servers, by count, and each line by kind, but for a
/// Bundle's parts, which the delete takes off without ending them.
fn ends(record: &EnvDetail) -> Option<String> {
    let mut items: Vec<String> = Vec::new();
    let servers = record.servers.iter().filter(|s| live(&s.state)).count();
    if servers > 0 {
        items.push(tn!("worker_delete_account.servers", servers));
    }
    for line in record
        .lines
        .iter()
        .filter(|l| live(&l.state) && !l.bundle_part)
    {
        items.push(t!(
            "worker_account.charged_line",
            kind = kept::kind_label(&line.kind)
        ));
    }
    (!items.is_empty()).then(|| items.join(&t!("worker_account.list_sep")))
}

/// The lines on `record` bought as part of a Bundle: the delete takes them
/// off the environment without ending them.
fn parts(record: &EnvDetail) -> Vec<&account::Line> {
    record
        .lines
        .iter()
        .filter(|l| l.bundle_part && live(&l.state))
        .collect()
}

/// `parts`, each by kind, for a sentence.
fn parts_said(parts: &[&account::Line]) -> Option<String> {
    (!parts.is_empty()).then(|| {
        parts
            .iter()
            .map(|l| {
                t!(
                    "worker_account.charged_line",
                    kind = kept::kind_label(&l.kind)
                )
            })
            .collect::<Vec<_>>()
            .join(&t!("worker_account.list_sep"))
    })
}

/// The ids of the servers and lines `record` holds.
fn ids(record: &EnvDetail) -> Vec<&str> {
    record
        .servers
        .iter()
        .map(|s| s.id.as_str())
        .chain(record.lines.iter().map(|l| l.id.as_str()))
        .collect()
}

/// The ids of what `record` holds that is ended.
fn ended_ids(record: &EnvDetail) -> Vec<&str> {
    record
        .servers
        .iter()
        .filter(|s| !live(&s.state))
        .map(|s| s.id.as_str())
        .chain(
            record
                .lines
                .iter()
                .filter(|l| !live(&l.state))
                .map(|l| l.id.as_str()),
        )
        .collect()
}

/// Whether `e` says the account has no such app or environment.
fn not_found(e: &WorkerError) -> bool {
    matches!(e, WorkerError::Refused(r) if matches!(
        r.code,
        Some(AccountCode::EnvNotFound | AccountCode::WorkerNotFound)
    ))
}

/// The wait a busy answer `r` is given: what it asks for, else `pause`,
/// and never more than [`BUSY_WAIT_MAX`].
fn busy_wait(r: &account::Refusal, pause: Duration) -> Duration {
    r.retry_after()
        .map_or(pause, Duration::from_secs)
        .min(BUSY_WAIT_MAX)
}

/// `e`, the reason an end stopped, said with what became of the rest:
/// part may be ended (`part`), or nothing was.
fn said_as(e: CliError, part: bool, app: &App) -> CliError {
    let message = if part {
        t!("worker_delete_account.part_ended", why = e.message)
    } else {
        t!("worker_delete_account.nothing_ended", why = e.message)
    };
    let again = t!("worker_delete_account.again", scope = app.scope());
    let hint = match e.hint {
        Some(hint) => hint,
        None => again,
    };
    CliError::new(e.code, message).hint(hint)
}

/// What a delete refused by the account calls for next.
enum Next {
    /// The environment is gone already.
    Done,
    /// Sent again after this wait; `true` when it waits for an end under
    /// way rather than for a busy account.
    Again(Duration, bool),
    /// Stopped, with why, and whether the account gives this answer before
    /// it ends anything in the request.
    Stop(CliError, bool),
}

/// What a run has seen of the account's answers.
#[derive(Debug, Clone, Copy)]
struct Seen {
    /// An answer said an end is under way, or that a request ended as many
    /// as it may.
    ended_some: bool,
    /// Every answer so far is one the account gives before it ends
    /// anything.
    clean: bool,
}

/// How the account's refusal `r` of a delete is read, and what it tells of
/// the run.
fn after_refusal(
    r: account::Refusal,
    seen: &mut Seen,
    pause: Duration,
    name: &str,
    app: &App,
) -> Next {
    let env = app.env.as_str();
    let code = r
        .code
        .as_ref()
        .map(|c| c.as_str().to_owned())
        .unwrap_or_default();
    match code.as_str() {
        "env_not_found" | "worker_not_found" => Next::Done,
        // As many as one request may were ended: the rest at once, at the
        // revision read next.
        "end_in_progress" => {
            seen.ended_some = true;
            seen.clean = false;
            Next::Again(Duration::ZERO, true)
        }
        // Another operation holds the environment (a line being pointed
        // elsewhere, or an end): the account is busy, and says how long to
        // wait (`retryAfter`). The request may have ended some before it
        // (the run is no longer clean); whether it did is not said.
        "end_refused" if r.reason().as_deref() == Some("operation_in_progress") => {
            seen.clean = false;
            Next::Again(busy_wait(&r, pause), false)
        }
        // Given before the ends, and after them when the record moved
        // meanwhile.
        "revision_conflict" => {
            seen.clean = false;
            Next::Again(pause.min(CONFLICT_PAUSE), false)
        }
        c if BUSY.contains(&c) => {
            seen.clean = false;
            Next::Again(busy_wait(&r, pause), false)
        }
        "servers_not_endable" if r.reason().as_deref() == Some("not_hourly") => Next::Stop(
            failed(t!("worker_delete_account.not_hourly", env)).hint(t!(
                "worker_delete_account.not_hourly_hint",
                scope = app.scope()
            )),
            true,
        ),
        // Right after an end under way, the account may still be putting
        // away what it ended: waited for.
        "servers_not_endable" if seen.ended_some => Next::Again(pause, true),
        "servers_not_endable" => Next::Stop(
            failed(t!("worker_delete_account.not_endable", env)).hint(t!(
                "worker_delete_account.not_endable_hint",
                scope = app.scope()
            )),
            true,
        ),
        "start_pending" => Next::Stop(
            failed(t!("worker_delete_account.start_pending", env))
                .hint(t!("worker_delete_account.start_pending_hint")),
            true,
        ),
        _ => Next::Stop(failing(name, app, &WorkerError::Refused(r)), false),
    }
}

/// The account's failure `e`, with its exit status, and a hint that says
/// to run the command again after the one the failure has (signing in).
fn failing(name: &str, app: &App, e: &WorkerError) -> CliError {
    let e = kept::worker_error(name, app, e);
    let again = t!("worker_delete_account.again", scope = app.scope());
    let hint = match e.hint {
        Some(hint) => format!("{hint}{}{again}", t!("worker_account.hint_sep")),
        None => again,
    };
    CliError::new(e.code, e.message).hint(hint)
}

mod agreed;
mod end_kept;
mod run_flow;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use agreed::{Agreed, Local, end_and_delete};
#[cfg(test)]
use agreed::{agreed, record_agreed};
#[cfg(test)]
use end_kept::APP_TRIES;
pub(crate) use run_flow::delete;
#[cfg(test)]
use run_flow::refuse_flags;
#[cfg(test)]
pub(crate) use run_flow::run_with;
