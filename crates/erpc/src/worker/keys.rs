// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker key` and `erpc worker secret`: an app's trading key and
//! its secret settings, kept in 1Password, the keychain or erpc's
//! encrypted keystore (see [`crate::worker::secrets`]) and named in
//! `erpc.toml` by reference.
//!
//! A key is made in memory, or read from a key file the operator already
//! has, and goes straight to the store. A secret is read from standard
//! input when it is piped in, or asked for without echo; or, with a flag,
//! it is made here (`--generate`) or is the signed-in account's RPC API
//! key (`--from-account`), and then nothing is read or asked. Neither a
//! key nor a secret is ever printed or logged by erpc, and the only file
//! erpc writes one to is its keystore entry, sealed.

use std::io::{IsTerminal as _, Read as _};
use std::path::Path;

use erpc_chain_solana::identity::Keypair;
use erpc_worker::edit;
use erpc_worker::manifest::{self, Manifest, SecretRef};
use serde_json::json;
use zeroize::Zeroizing;

use crate::account::commands::{Outcome, Said};
use crate::cli::error::{CliError, Code};
use crate::cli::ui::Report;
use crate::worker::secrets::{self, Store, StoreFlag};
use crate::worker::vps::{AccountKey, Tried};
use crate::worker::{Dir, load};

/// The biggest secret or key file read.
const MAX_SECRET: u64 = 64 * 1024;

fn failed(message: impl Into<String>) -> CliError {
    CliError::new(Code::Failed, message)
}

/// Reads `path`'s manifest text again, applies `change`, and saves it.
fn rewrite(
    path: &Path,
    change: impl FnOnce(&str) -> Result<String, String>,
) -> Result<(), CliError> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        failed(t!(
            "worker_keys.read_failed",
            path = path.display(),
            error = e
        ))
    })?;
    let changed = change(&text).map_err(failed)?;
    edit::save(path, &changed).map_err(failed)
}

/// A warning when the app's servers are in 1Password and the store is the
/// keychain or the keystore, which only this machine has.
fn portability(m: &Manifest, store: &Store) -> Report {
    let report = Report::new();
    if !m.env.values().any(|e| e.inventory.is_some()) {
        return report;
    }
    match store {
        Store::Keychain => report.warning(t!("worker_keys.portability")),
        Store::Keystore { .. } => report.warning(t!("worker_keys.portability_keystore")),
        Store::OnePassword { .. } => report,
    }
}

/// What to heed about a trading key kept in `store`: in the keystore, its
/// file is the only copy there is.
fn key_cautions(m: &Manifest, store: &Store) -> Report {
    let report = match store {
        Store::Keystore { .. } => Report::new().warning(t!(
            "worker_keys.kept.keystore_backup",
            path = crate::worker::keystore::place_here()
        )),
        Store::OnePassword { .. } | Store::Keychain => Report::new(),
    };
    report.extend(portability(m, store))
}

/// `erpc worker key new`: a new key, made in memory and kept only in the store.
///
/// An app that has a wallet already keeps it: nothing is made, and that is
/// said as the state the command leaves, not as a failure (exit 0).
pub(crate) fn new(json: bool, dir: &Dir, store: Option<StoreFlag>, vault: Option<&str>) -> Outcome {
    let kept = Keypair::generate()
        .map_err(|e| failed(e.to_string()))
        .and_then(|keypair| keep(dir, store, vault, &keypair));
    match kept {
        Ok(Keeping::Kept(kept)) => kept.report(json, "made", None),
        Ok(Keeping::Already(already)) => already.report(json, dir),
        Err(e) => e.into(),
    }
}

/// `erpc worker key import`: a key file the operator has, moved into the store.
pub(crate) fn import(
    json: bool,
    dir: &Dir,
    file: &Path,
    store: Option<StoreFlag>,
    vault: Option<&str>,
    wipe: bool,
) -> Outcome {
    let kept = match read_key_file(file).and_then(|keypair| keep(dir, store, vault, &keypair)) {
        Ok(Keeping::Kept(kept)) => kept,
        // A key file brought to an app that has a wallet is not taken in:
        // what was asked is not done.
        Ok(Keeping::Already(already)) => return already.refusal(dir).into(),
        Err(e) => return e.into(),
    };
    let wipe = wipe
        || (!json
            && crate::account::session::has_terminal()
            && crate::node::common::confirm(&t!(
                "worker_keys.import.wipe_question",
                file = file.display()
            ))
            .unwrap_or(false));
    let wiped = wipe.then(|| wipe_file(file));
    let note = wipe_note(file, wiped.as_ref());
    kept.report(
        json,
        "imported",
        Some((
            note,
            json!({ "key_file": file, "wiped": matches!(wiped, Some(Ok(()))) }),
        )),
    )
}

/// What became of import's key file.
fn wipe_note(file: &Path, wiped: Option<&Result<(), String>>) -> Report {
    match wiped {
        Some(Ok(())) => {
            Report::new().marked("🧹", t!("worker_keys.import.wiped", file = file.display()))
        }
        Some(Err(e)) => Report::new().warning(t!(
            "worker_keys.import.wipe_failed",
            file = file.display(),
            error = e
        )),
        None => Report::new().info(t!("worker_keys.import.left_on_disk", file = file.display())),
    }
}

/// What keeping a key came to.
enum Keeping {
    Kept(Kept),
    /// The app has a wallet already; nothing was kept.
    Already(Already),
}

/// A key now kept, and named in erpc.toml.
struct Kept {
    app: String,
    pubkey: String,
    source: SecretRef,
    store: Store,
    warning: Report,
}

/// The wallet an app has already.
struct Already {
    app: String,
    pubkey: Option<String>,
    source: SecretRef,
}

impl Already {
    fn pubkey(&self) -> String {
        self.pubkey
            .clone()
            .unwrap_or_else(|| t!("worker_keys.already.no_pubkey"))
    }

    fn hints(dir: &Dir) -> [String; 2] {
        let scope = dir.scope();
        [
            t!("worker_keys.already.show_hint", dir_scope = scope),
            t!("worker_keys.already.replace_hint"),
        ]
    }

    /// `key new`: the wallet there is, as the state the command leaves.
    fn report(&self, json: bool, dir: &Dir) -> Outcome {
        if json {
            crate::print_json(&json!({
                "pubkey": self.pubkey,
                "source": self.source,
                "already": true,
            }));
            return Outcome::Done(String::new());
        }
        let [show, replace] = Self::hints(dir);
        Outcome::Done(
            Report::new()
                .marked("🔑", t!("worker_keys.already.title", app = self.app))
                .fields([
                    (t!("worker_keys.field.pubkey"), self.pubkey()),
                    (t!("worker_keys.field.kept_at"), self.source.to_string()),
                ])
                .hint(show)
                .hint(replace)
                .text(),
        )
    }

    /// `key import`: the key file was not taken in.
    fn refusal(&self, dir: &Dir) -> CliError {
        let scope = dir.scope();
        failed(t!(
            "worker_keys.already.refused",
            app = self.app,
            pubkey = self.pubkey(),
            source = self.source
        ))
        .hint(t!("worker_keys.already.refused_hint", dir_scope = scope))
        .mark("🔑")
    }
}

impl Kept {
    /// What to tell the operator, with `extra` for import's key file.
    fn report(self, json: bool, verb: &str, extra: Option<(Report, serde_json::Value)>) -> Outcome {
        if json {
            let mut body = json!({
                "pubkey": self.pubkey,
                "source": self.source,
                "store": self.store.describe(),
                "already": false,
            });
            if let (Some((_, more)), Some(obj)) = (&extra, body.as_object_mut())
                && let Some(more) = more.as_object()
            {
                obj.extend(more.clone());
            }
            crate::print_json(&body);
            return Outcome::Done(String::new());
        }
        let (app, pubkey) = (&self.app, &self.pubkey);
        let title = if verb == "imported" {
            t!("worker_keys.kept.imported", app, pubkey)
        } else {
            t!("worker_keys.kept.made", app, pubkey)
        };
        let mut report = Report::new()
            .done(title)
            .info(t!(
                "worker_keys.kept.where",
                store = self.store.describe(),
                source = self.source
            ))
            .marked("🔥", t!("worker_keys.kept.hot_wallet"))
            .extend(self.warning);
        if let Some((note, _)) = extra {
            report = report.extend(note);
        }
        Outcome::Done(report.text())
    }
}

fn read_key_file(file: &Path) -> Result<Keypair, CliError> {
    let size = std::fs::metadata(file)
        .map_err(|e| {
            failed(t!(
                "worker_keys.read_failed",
                path = file.display(),
                error = e
            ))
        })?
        .len();
    if size > MAX_SECRET {
        return Err(failed(t!(
            "worker_keys.key_file.not_one",
            path = file.display()
        )));
    }
    let mut text = Zeroizing::new(String::new());
    std::fs::File::open(file)
        .and_then(|mut f| f.read_to_string(&mut text))
        .map_err(|e| {
            failed(t!(
                "worker_keys.read_failed",
                path = file.display(),
                error = e
            ))
        })?;
    Keypair::parse_json(&text).map_err(|e| {
        failed(t!(
            "worker_keys.key_file.unreadable",
            path = file.display(),
            error = e
        ))
    })
}

/// Overwrites the file with zeros, syncs it, and removes it. On an SSD or a
/// copy-on-write file system the old blocks may survive; the store is the
/// key's home from now on.
fn wipe_file(file: &Path) -> Result<(), String> {
    use std::io::Write as _;
    let len = std::fs::metadata(file).map_err(|e| e.to_string())?.len();
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(file)
        .map_err(|e| e.to_string())?;
    let zeros = vec![0_u8; usize::try_from(len).unwrap_or(0)];
    f.write_all(&zeros)
        .and_then(|()| f.sync_all())
        .map_err(|e| e.to_string())?;
    drop(f);
    std::fs::remove_file(file).map_err(|e| e.to_string())
}

mod balance_rpc;
mod list_rm;
mod put_ops;
mod send_cmd;
#[cfg(test)]
mod send_tests;
#[cfg(test)]
mod tests;

use balance_rpc::keep;
#[cfg(test)]
use balance_rpc::{Delivery, Pace};
pub(crate) use balance_rpc::{balance, show};
pub(crate) use list_rm::{list, remove};
#[cfg(test)]
use put_ops::{Came, PutSecret, Sources, generate, put_from};
pub(crate) use put_ops::{Value, put, read_secret};
pub(crate) use send_cmd::send;
#[cfg(test)]
use send_cmd::{deliver, transfer_message};
