// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker seal`: this machine's sealing key in the ERPC account.
//!
//! An app's secrets kept in the account are to be sealed on the machine
//! that sets them to the public keys of the machines that may open them,
//! and the account is to keep only what is sealed. Each machine has one
//! sealing key per ERPC account: its private half is kept here, in
//! 1Password, the keychain or erpc's keystore (marked as a sealing key in
//! each, which is read as nothing else), and its public half is registered
//! in the account, where it waits until the person approves it on the ERPC
//! dashboard by its fingerprint.
//!
//! This machine's record of its key (`worker_seal.json` beside the config,
//! private to the user, per account) holds where the private half is kept,
//! never the key itself, with its public half, fingerprint and the
//! account's id of it. It is written as soon as the key is kept, before the
//! key is registered, and the store is chosen and the key kept under the
//! record's lock, so a run that stops part way goes on with the same key,
//! and two runs at once make one.
//!
//! What the account answers of a key is checked against what this machine
//! computes from its own, and is checked to be in its form, before any of
//! it is recorded or printed: a key answered with other bytes, or another
//! fingerprint, is not taken.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use erpc_api::worker::seal::{RegisteredKey, SealKey, SealKeyStatus};
use erpc_api::worker::{Code as AccountCode, WorkerError, Written};
use erpc_worker::manifest::SecretRef;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::worker::account as kept;
use crate::worker::seal::{SecretKey, fingerprint, public_key_text};
use crate::worker::secrets::{self, Store, StoreFlag};

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// The record's file, beside the config.
const FILE: &str = "worker_seal.json";

/// The largest account number a seal's associated data takes.
const USER_ID_MAX: u64 = 2_147_483_647;

/// This machine's record of its sealing key in one ERPC account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Record {
    /// Where the private half is kept: a reference, never the key.
    pub(crate) kept: String,
    /// The public half, as the account takes it.
    pub(crate) public_key: String,
    /// Its fingerprint, as this machine computes it.
    pub(crate) fingerprint: String,
    /// The account's id of the key, once it is registered.
    #[serde(default)]
    pub(crate) seal_key_id: Option<String>,
    /// The account's own number, which a seal's associated data names.
    #[serde(default)]
    pub(crate) user_id: Option<u64>,
}

/// The records, by account.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Records {
    #[serde(default)]
    accounts: BTreeMap<String, Record>,
    /// The other machines' keys a person here trusted, by account.
    #[serde(default)]
    trusted: BTreeMap<String, Vec<Trusted>>,
}

/// Another machine's sealing key a person trusted here, by its fingerprint
/// ([`trust_with`]): its id and its bytes, as this machine read them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Trusted {
    /// The account's id of the key.
    pub(crate) id: String,
    /// Its public key, as the account gave it when it was trusted.
    pub(crate) public_key: String,
    /// Its fingerprint, computed here from those bytes.
    pub(crate) fingerprint: String,
    /// The label its machine gave it, as text.
    #[serde(default)]
    pub(crate) label: Option<String>,
}

/// The keys trusted here in the account `tag` stands for.
pub(crate) fn trusted(path: &Path, tag: &str) -> Result<Vec<Trusted>, String> {
    Ok(load(path)?.trusted.remove(tag).unwrap_or_default())
}

/// Changes the keys trusted here for `tag` with `change`, under the lock.
fn change_trusted<T>(
    path: &Path,
    tag: &str,
    change: impl FnOnce(&mut Vec<Trusted>) -> Result<T, String>,
) -> Result<T, String> {
    erpc_core::private_file::locked(path, || {
        let mut records = load(path)?;
        let list = records.trusted.entry(tag.to_owned()).or_default();
        let done = change(list)?;
        if list.is_empty() {
            records.trusted.remove(tag);
        }
        let text = serde_json::to_vec_pretty(&records).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)?;
        Ok(done)
    })
}

/// Where this machine keeps its records of its sealing keys.
pub(crate) fn records_path() -> Result<PathBuf, String> {
    crate::account::session::beside_config(FILE)
}

fn load(path: &Path) -> Result<Records, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            t!(
                "worker_seal_keys.unreadable",
                path = path.display(),
                error = e
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Records::default()),
        Err(e) => Err(t!(
            "worker_seal_keys.unreadable",
            path = path.display(),
            error = e
        )),
    }
}

/// This machine's record of its key in the account `tag` stands for.
pub(crate) fn recorded(path: &Path, tag: &str) -> Result<Option<Record>, String> {
    Ok(load(path)?.accounts.remove(tag))
}

/// Writes `record` for `tag`, with the lock held by the caller.
fn write_held(path: &Path, tag: &str, record: &Record) -> Result<(), String> {
    let mut records = load(path)?;
    records.accounts.insert(tag.to_owned(), record.clone());
    let text = serde_json::to_vec_pretty(&records).map_err(|e| e.to_string())?;
    erpc_core::private_file::write(path, &text)
}

/// Writes `record` for `tag`, read and written under the lock so that two
/// commands writing at once keep both.
fn write(path: &Path, tag: &str, record: &Record) -> Result<(), String> {
    erpc_core::private_file::locked(path, || write_held(path, tag, record))
}

/// Whether `path` records a sealing key kept in the 1Password item
/// `reference` names, whatever its field: 1Password reads a reference
/// without regard to case.
fn item_recorded_at(path: &Path, reference: &SecretRef) -> bool {
    let SecretRef::OnePassword(asked) = reference else {
        return false;
    };
    load(path).is_ok_and(|records| {
        records.accounts.values().any(|a| {
            matches!(SecretRef::parse(&a.kept), Ok(SecretRef::OnePassword(kept))
                if kept.vault().eq_ignore_ascii_case(asked.vault())
                    && kept.item().eq_ignore_ascii_case(asked.item()))
        })
    })
}

/// Whether `reference` names the 1Password item this machine recorded a
/// sealing key in, by any field: a second guard beside the field's own
/// name, which [`SecretRef::is_seal_entry`] refuses wherever it is.
#[cfg(not(test))]
pub(crate) fn holds_a_seal_key(reference: &SecretRef) -> bool {
    records_path().is_ok_and(|path| item_recorded_at(&path, reference))
}

/// In tests, never this machine's real records.
#[cfg(test)]
pub(crate) fn holds_a_seal_key(_: &SecretRef) -> bool {
    false
}

/// What `erpc worker seal` asks of the ERPC account.
#[allow(
    async_fn_in_trait,
    reason = "the CLI's own seam, used within this crate with no Send bound needed"
)]
pub(crate) trait SealAccount {
    /// The account's sealing keys, revoked ones included.
    async fn seal_keys(&self) -> Result<Vec<SealKey>, WorkerError>;
    /// Registers `public_key`, or finds it registered already.
    async fn register(&self, public_key: &str) -> Result<Written<RegisteredKey>, WorkerError>;
    /// Revokes the key `id`, for good.
    async fn revoke(&self, id: &str) -> Result<RegisteredKey, WorkerError>;
}

impl SealAccount for kept::Signed {
    async fn seal_keys(&self) -> Result<Vec<SealKey>, WorkerError> {
        Self::seal_keys(self).await
    }

    async fn register(&self, public_key: &str) -> Result<Written<RegisteredKey>, WorkerError> {
        self.register_seal_key(public_key).await
    }

    async fn revoke(&self, id: &str) -> Result<RegisteredKey, WorkerError> {
        self.revoke_seal_key(id).await
    }
}

/// The 1Password vault a reference names, when it names one: a key kept
/// there is held by every machine that reads the vault.
fn vault_of(reference: &str) -> Option<String> {
    match SecretRef::parse(reference) {
        Ok(SecretRef::OnePassword(r)) => Some(r.vault().to_owned()),
        _ => None,
    }
}

/// Where a sealing key is kept and read from.
pub(crate) trait Keeper {
    /// Readies the store a new key goes in: chosen, and a keystore's
    /// passphrase asked for.
    fn ready(&mut self) -> Result<(), String>;
    /// A key kept already for `tag` in that store, with its reference.
    fn there(&self, tag: &str) -> Result<Option<(String, Zeroizing<String>)>, String>;
    /// Keeps `key` for `tag`, and returns its reference.
    fn keep(&self, tag: &str, key: &str) -> Result<String, String>;
    /// The key kept at `reference`.
    fn read(&self, reference: &str) -> Result<Zeroizing<String>, String>;
    /// The 1Password vault the new key is kept in, which every machine that
    /// reads the vault can read too.
    fn shared(&self) -> Option<String>;
    /// Whether a store was asked for (`--store`, `--vault`).
    fn asked(&self) -> bool;
}

/// The stores `erpc worker secret` keeps values in, chosen as it chooses.
pub(crate) struct Stores {
    flag: Option<StoreFlag>,
    vault: Option<String>,
    store: Option<Store>,
}

impl Stores {
    pub(crate) const fn new(flag: Option<StoreFlag>, vault: Option<String>) -> Self {
        Self {
            flag,
            vault,
            store: None,
        }
    }

    fn store(&self) -> Result<&Store, String> {
        self.store
            .as_ref()
            .ok_or_else(|| "the store is chosen first".to_owned())
    }
}

impl Keeper for Stores {
    fn ready(&mut self) -> Result<(), String> {
        let store = secrets::choose(self.flag, self.vault.as_deref())?;
        secrets::ready(&store)?;
        self.store = Some(store);
        Ok(())
    }

    fn there(&self, tag: &str) -> Result<Option<(String, Zeroizing<String>)>, String> {
        Ok(secrets::seal_key_there(self.store()?, tag)?
            .map(|(reference, key)| (reference.to_string(), key)))
    }

    fn keep(&self, tag: &str, key: &str) -> Result<String, String> {
        secrets::put_seal_key(self.store()?, tag, key).map(|r| r.to_string())
    }

    fn read(&self, reference: &str) -> Result<Zeroizing<String>, String> {
        let reference = SecretRef::parse(reference)?;
        secrets::read_seal_key(&reference)
    }

    fn shared(&self) -> Option<String> {
        match &self.store {
            Some(Store::OnePassword { vault }) => Some(vault.clone()),
            _ => None,
        }
    }

    fn asked(&self) -> bool {
        self.flag.is_some() || self.vault.is_some()
    }
}

/// The account's failure `e`, with its exit status.
fn account_error(e: &WorkerError) -> CliError {
    match e {
        WorkerError::Api(erpc_api::ApiError::Unauthorized) | WorkerError::Session(_) => {
            CliError::new(Code::NotSignedIn, e.to_string()).hint(t!("worker_vps.login_hint"))
        }
        WorkerError::Api(_) => CliError::new(Code::Network, e.to_string()),
        _ => failed(e.to_string()),
    }
}

/// The public half and fingerprint of the key kept as `text`.
fn halves(text: &str) -> Result<(String, String), String> {
    let key = SecretKey::from_text(text).map_err(|e| e.to_string())?;
    let public = key.public().map_err(|e| e.to_string())?;
    Ok((public_key_text(&public), fingerprint(&public)))
}

mod commands;
mod list_ops;
mod show_ops;
#[cfg(test)]
mod tests;
mod trust_revoke;

pub(crate) use commands::{list, revoke, show, trust, untrust};
#[cfg(test)]
pub(crate) use list_ops::{Asking, list_with};
#[cfg(test)]
pub(crate) use show_ops::show_with;
#[cfg(test)]
use show_ops::{is_fingerprint, is_public_id};
#[cfg(test)]
pub(crate) use trust_revoke::{revoke_with, trust_with, untrust_with};
