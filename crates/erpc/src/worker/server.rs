// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker server start`: buys a server, paid for by the hour, for an
//! environment kept in the ERPC account whose record names none yet.
//!
//! The start is sent under a key kept on this machine first
//! (`worker_starts.json` beside erpc's config, 0600), with the size and the
//! region it asks for, so that a start whose answer was lost is not made
//! twice. Each run reads the account before anything else:
//! - the environment's record names a server: nothing is started, and a
//!   start kept here is let go, unless a start is still listed open;
//! - a start of the environment is still open: no new start is made; the
//!   one kept here is sent again under its own key only when the account's
//!   last answer to it said to send it again;
//! - neither: a start kept here bought nothing that the record names, and
//!   a new one is made under a new key, once its price is said and agreed
//!   to. It is refused before that when the ERPC Credit does not cover it.
//!
//! The account prices a start for a record it has, so the app's and the
//! environment's are made first when it has none. A run that then stops
//! before its price is agreed to (a no, an error, too little credit) takes
//! out what it made; one that is ended there by a signal does not.
//!
//! After an answer, the key is let go when the account settled the start
//! (the server is on record, the purchase was ended, or the start was
//! refused before anything was bought); otherwise it is kept, and is sent
//! again only when the account said to.
//!
//! The first `erpc worker deploy` that starts a new server
//! ([`crate::worker::first_deploy`]) starts it here too ([`for_deploy`]):
//! the cheapest size the account offers, near this machine unless
//! `--region` says otherwise, and `account = true` written to `erpc.toml`
//! after the yes and before the start is sent.

use std::collections::BTreeMap;
use std::path::Path;

use erpc_api::worker::money::{ServerPrice, ServerPrices, StartKey, StartOf, StartServer};
use erpc_api::worker::{
    self as account, Code as AccountCode, EnvDetail, Facts, PutApp, PutEnv, PutWallet, WorkerError,
    Written,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::node::common::Say;
use crate::worker::App;
use crate::worker::account as kept;
use crate::worker::charges::Credit;
use crate::worker::line_start::Priced;

/// The file the starts are kept in, beside erpc's config.
const FILE: &str = "worker_starts.json";

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// A start of the environment that is still open, as the account lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Open {
    /// Its id.
    pub(crate) id: String,
    /// Whether it is a server's start.
    pub(crate) server: bool,
    /// The cores of a server's start.
    pub(crate) cores: Option<u16>,
    /// The region it was started in.
    pub(crate) region: Option<String>,
}

/// What the start asks of the ERPC account. The signed-in session is the
/// one that reaches it; a test brings a stand-in.
pub(crate) trait Buying {
    /// The account's own id, which the starts kept here are filed under.
    async fn uid(&self) -> Result<String, CliError>;
    /// The app named `name`.
    async fn app(&self, name: &str) -> Result<account::App, WorkerError>;
    /// Environment `env` of the app named `name`.
    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError>;
    /// Makes the record of the app named `name`.
    async fn put_app(
        &self,
        name: &str,
        body: &PutApp,
    ) -> Result<Written<account::App>, WorkerError>;
    /// Makes the record of its environment `env`.
    async fn put_env(
        &self,
        name: &str,
        env: &str,
        body: &PutEnv,
    ) -> Result<Written<EnvDetail>, WorkerError>;
    /// The sizes a server start takes there, each with its price by the
    /// hour.
    async fn prices(&self, name: &str, env: &str) -> Result<ServerPrices, WorkerError>;
    /// The account's credit, when it can be read.
    async fn credit(&self) -> Option<Credit>;
    /// Deletes environment `env`'s record at `revision`; refused while it
    /// holds a server, a line or an open start.
    async fn delete_env(&self, name: &str, env: &str, revision: u64) -> Result<(), WorkerError>;
    /// Deletes the app's record at `revision`.
    async fn delete_app(&self, name: &str, revision: u64) -> Result<(), WorkerError>;
    /// The starts of the environment still open.
    async fn starts(&self, name: &str, env: &str) -> Result<Vec<Open>, WorkerError>;
    /// Starts a server there under `key`, kept before.
    async fn start(
        &self,
        name: &str,
        env: &str,
        key: &StartKey,
        body: &StartServer,
    ) -> Result<Written<EnvDetail>, WorkerError>;
}

impl Buying for kept::Signed {
    async fn uid(&self) -> Result<String, CliError> {
        kept::Account::uid(self).await
    }

    async fn app(&self, name: &str) -> Result<account::App, WorkerError> {
        kept::Account::app(self, name).await
    }

    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError> {
        kept::Account::env(self, name, env).await
    }

    async fn put_app(
        &self,
        name: &str,
        body: &PutApp,
    ) -> Result<Written<account::App>, WorkerError> {
        self.make_app(name, body).await
    }

    async fn put_env(
        &self,
        name: &str,
        env: &str,
        body: &PutEnv,
    ) -> Result<Written<EnvDetail>, WorkerError> {
        kept::Account::put_env(self, name, env, body).await
    }

    async fn prices(&self, name: &str, env: &str) -> Result<ServerPrices, WorkerError> {
        self.server_prices(name, env, None).await
    }

    async fn credit(&self) -> Option<Credit> {
        Self::credit(self).await
    }

    async fn delete_env(&self, name: &str, env: &str, revision: u64) -> Result<(), WorkerError> {
        Self::delete_env(self, name, env, revision).await.map(drop)
    }

    async fn delete_app(&self, name: &str, revision: u64) -> Result<(), WorkerError> {
        kept::Account::delete_app(self, name, revision)
            .await
            .map(drop)
    }

    async fn starts(&self, name: &str, env: &str) -> Result<Vec<Open>, WorkerError> {
        Ok(self
            .open_starts(name, env)
            .await?
            .into_iter()
            .map(|s| Open {
                server: s.of == StartOf::Server,
                id: s.id,
                cores: s.cores,
                region: s.region,
            })
            .collect())
    }

    async fn start(
        &self,
        name: &str,
        env: &str,
        key: &StartKey,
        body: &StartServer,
    ) -> Result<Written<EnvDetail>, WorkerError> {
        self.start_server(name, env, key, body).await
    }
}

// ------------------------------------------------------- the starts kept here

/// A start this machine made, kept from before it is sent until the
/// account settles it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    /// Its key.
    key: String,
    /// The cores it asks for.
    cores: u16,
    /// The region it asks for.
    region: String,
    /// Whether the account's last answer to it said to send it again under
    /// the same key.
    #[serde(default)]
    resend: bool,
    /// The price of one hour it was asked and sent at, in cents; none for
    /// one kept by an erpc that did not send it (sent again, it is sent
    /// and kept at the price shown then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hourly_cents: Option<u64>,
}

/// The starts kept here, by the key of the account, app and environment
/// ([`kept::pin_key`]).
#[derive(Debug, Default, Serialize, Deserialize)]
struct Starts {
    #[serde(default)]
    starts: BTreeMap<String, Kept>,
}

/// The starts kept in `path`; none when there is no file yet. A file that
/// cannot be read is an error, never an empty list: a start in it may have
/// bought a server.
fn load(path: &Path) -> Result<Starts, String> {
    let unreadable = |error: String| t!("worker_server.unreadable", path = path.display(), error);
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| unreadable(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Starts::default()),
        Err(e) => Err(unreadable(e.to_string())),
    }
}

/// The start kept in `path` under `key`.
fn kept_start(path: &Path, key: &str) -> Result<Option<Kept>, String> {
    Ok(load(path)?.starts.remove(key))
}

/// Keeps `start` in `path` under `key`, or lets the one there go when
/// `start` is none, read and written under the lock: what a test sets up.
#[cfg(test)]
fn keep(path: &Path, key: &str, start: Option<&Kept>) -> Result<(), String> {
    if start.is_none() && !path.exists() {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut starts = load(path)?;
        match start {
            Some(start) => {
                starts.starts.insert(key.to_owned(), start.clone());
            }
            None => {
                if starts.starts.remove(key).is_none() {
                    return Ok(());
                }
            }
        }
        let text = serde_json::to_vec_pretty(&starts).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// Keeps `start` in `path` under `file_key` in place of the start kept
/// there under `was` (none: no start): another run's start kept since is
/// not written over, and nothing is kept.
fn keep_over(path: &Path, file_key: &str, start: &Kept, was: Option<&str>) -> Result<(), String> {
    erpc_core::private_file::locked(path, || {
        let mut starts = load(path)?;
        if starts.starts.get(file_key).map(|s| s.key.as_str()) != was {
            return Err(t!("worker_server.kept_meanwhile"));
        }
        starts.starts.insert(file_key.to_owned(), start.clone());
        let text = serde_json::to_vec_pretty(&starts).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// Lets the start kept in `path` under `file_key` go, when it is still the
/// one under `key`: another run's start kept since stays.
fn let_go(path: &Path, file_key: &str, key: &str) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut starts = load(path)?;
        if starts.starts.get(file_key).is_none_or(|s| s.key != key) {
            return Ok(());
        }
        starts.starts.remove(file_key);
        let text = serde_json::to_vec_pretty(&starts).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// A new start's key: 16 random bytes, in lowercase hex.
pub(crate) fn new_key() -> Result<StartKey, CliError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| failed(t!("worker_server.no_key", error = e.to_string())))?;
    let hex = bytes.iter().fold(String::with_capacity(32), |mut hex, b| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
        hex
    });
    StartKey::new(hex).map_err(|e| failed(e.to_string()))
}

// ------------------------------------------------------------------ the run

mod credit_check;
mod pricing;
mod questions;
mod records;
mod start_flow;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use credit_check::Making;
pub(crate) use credit_check::{add_credit, covered_without_left, kinds_said, needed_credit};
#[cfg(test)]
use pricing::euros;
#[cfg(test)]
pub(crate) use pricing::{Asked, By};
pub(crate) use pricing::{Region, Size};
#[cfg(test)]
use questions::PRICE_TRIES;
pub(crate) use questions::out_of_stock;
#[cfg(test)]
pub(crate) use records::{deploy_with, run_with};
pub(crate) use records::{for_deploy, kept_to_send_again, start};
#[cfg(test)]
use records::{kept_in_erpc_toml, kept_resendable};

/// The account of this module's tests, for a test that goes through the
/// start from outside.
#[cfg(test)]
pub(crate) use tests::{Fake as TestAccount, credit as test_credit};
