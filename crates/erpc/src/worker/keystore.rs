// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! erpc's keystore on this machine: where it is, how it is opened, and
//! `erpc worker secret unlock` and `lock`.
//!
//! The files and their cryptography are
//! [`erpc_auth::store::keystore`]; what is here is what a person meets.
//!
//! - **Where:** `keystore/` beside `config.toml`, so `~/.erpc/keystore`
//!   unless `ERPC_HOME` says otherwise.
//! - **Opening it:** an entry is read or written with the keystore's master
//!   key. That is taken from the unlock the Linux kernel keyring keeps,
//!   when there is one; else the passphrase is asked for at a terminal,
//!   checked by unwrapping `master.json`, and the unlock is kept. With
//!   nobody at a terminal and nothing kept, the command fails and names
//!   `erpc worker secret unlock`. On other systems nothing is kept, and
//!   each command asks once.
//! - **First use:** with no `master.json`, a person at a terminal is told
//!   what the keystore is and chooses its passphrase, typed twice.
//!
//! The passphrase comes from the hidden prompt and nowhere else: never an
//! argument, never an environment variable, never standard input that is
//! not a terminal. The terminal's echo stays off from the first prompt
//! until the last attempt has been checked, so an attempt typed ahead while
//! one is checked is not shown ([`crate::cli::echo`]).

use std::path::PathBuf;

#[cfg(not(test))]
use erpc_auth::store::keystore::unlock;
use erpc_auth::store::keystore::unlock::UnlockError;
use erpc_auth::store::keystore::{
    Keystore, KeystoreError, Kind, MAX_VALUE, MIN_PASSPHRASE_CHARS, Master,
};
use serde_json::json;
use zeroize::Zeroizing;

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::cli::ui::Report;

/// How many times a passphrase is asked for before the command gives up.
const TRIES: usize = 3;

/// Whether a keystore may be made here when there is none, and how it came
/// to be the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Make {
    /// Not at all: this is a read.
    No,
    /// Yes: `--store keystore` asked for it.
    Asked,
    /// Yes: nothing else on this machine could keep the value.
    ByDefault,
}

/// The terminal's echo held off, from a [`Desk`]: back on when this is
/// dropped.
pub(crate) struct Hush {
    _held: Box<dyn core::any::Any>,
}

impl Hush {
    /// A hush that lasts as long as `guard` does.
    pub(crate) fn holding(guard: impl core::any::Any) -> Self {
        Self {
            _held: Box::new(guard),
        }
    }
}

/// What opening the keystore needs from where erpc runs: a person to ask,
/// and a place to keep the unlock. The real one is [`Here`]; a test brings
/// its own.
pub(crate) trait Desk {
    /// Whether a person is at a terminal to be asked.
    fn terminal(&self) -> bool;
    /// Holds the terminal's echo off until what is returned is dropped:
    /// across every prompt of one question and the checking between them.
    fn hush(&self) -> Hush;
    /// Asks for a line that is not shown.
    fn ask(&self, prompt: &str) -> Result<Zeroizing<String>, String>;
    /// Says something to the person, on standard error: its first line,
    /// and the others under it.
    fn say(&self, text: &str);
    /// Whether an unlock can be kept on this system at all.
    fn keeps(&self) -> bool;
    /// The unlock kept for the keystore whose master key is `key_id`.
    fn kept(&self, key_id: &str) -> Option<Master>;
    /// Keeps the unlock.
    fn keep(&self, master: &Master) -> Result<(), UnlockError>;
    /// Drops every unlock erpc keeps for this user, of whichever keystore,
    /// and `here`'s, the keystore this command is at, even where the others
    /// cannot be listed. How many were dropped.
    fn forget_all(&self, here: Option<&str>) -> Result<usize, UnlockError>;
    /// How long the kernel keeps an unused keyring, in seconds.
    fn idle_secs(&self) -> Option<u64>;
}

/// The master key this process opened, for its later reads: a command
/// reads several entries, and where no unlock is kept it still asks once.
static HELD: std::sync::Mutex<Option<Master>> = std::sync::Mutex::new(None);

fn held(key_id: &str) -> Option<Master> {
    HELD.lock()
        .ok()?
        .as_ref()
        .filter(|master| master.id() == key_id)
        .cloned()
}

fn hold(master: &Master) {
    if let Ok(mut held) = HELD.lock() {
        *held = Some(master.clone());
    }
}

fn let_go() {
    if let Ok(mut held) = HELD.lock() {
        *held = None;
    }
}

/// This machine: its terminal, and the kernel keyring. A test brings its
/// own desk, and so never reaches the machine's.
#[cfg(not(test))]
struct Here;

#[cfg(not(test))]
impl Desk for Here {
    fn terminal(&self) -> bool {
        crate::account::session::has_terminal()
    }

    fn hush(&self) -> Hush {
        Hush::holding(crate::cli::echo::off())
    }

    fn ask(&self, prompt: &str) -> Result<Zeroizing<String>, String> {
        dialoguer::Password::new()
            .with_prompt(prompt)
            .interact_on(&dialoguer::console::Term::stderr())
            .map(Zeroizing::new)
            .map_err(|e| t!("worker_keys.secret.ask_failed", error = e))
    }

    fn say(&self, text: &str) {
        let mut lines = text.lines();
        let report = lines
            .next()
            .map_or_else(Report::new, |first| Report::new().info(first));
        let report = lines.fold(report, Report::detail);
        crate::cli::interrupt::say(&report.render(crate::cli::ui::stderr_drawn()));
    }

    fn keeps(&self) -> bool {
        unlock::SUPPORTED
    }

    fn kept(&self, key_id: &str) -> Option<Master> {
        held(key_id).or_else(|| {
            let master = unlock::kept(key_id)?;
            hold(&master);
            Some(master)
        })
    }

    fn keep(&self, master: &Master) -> Result<(), UnlockError> {
        hold(master);
        unlock::keep(master)
    }

    fn forget_all(&self, here: Option<&str>) -> Result<usize, UnlockError> {
        let_go();
        unlock::forget_all(here)
    }

    fn idle_secs(&self) -> Option<u64> {
        unlock::idle_expiry_secs()
    }
}

/// Where this machine's keystore is.
#[cfg(not(test))]
fn dir() -> Result<PathBuf, String> {
    crate::account::session::beside_config("keystore")
}

#[cfg(test)]
thread_local! {
    static TESTING: std::cell::RefCell<Option<(Keystore, std::rc::Rc<dyn Desk>)>> =
        const { std::cell::RefCell::new(None) };
}

/// In a test: the keystore and the desk this thread's commands use. Without
/// one a test reaches no keystore at all, least of all the machine's own.
#[cfg(test)]
pub(crate) fn testing(store: Keystore, desk: std::rc::Rc<dyn Desk>) {
    TESTING.with(|t| *t.borrow_mut() = Some((store, desk)));
}

/// Runs `f` with this machine's keystore and its desk.
fn with<T>(f: impl FnOnce(&Keystore, &dyn Desk) -> Result<T, String>) -> Result<T, String> {
    #[cfg(test)]
    let out = TESTING.with(|t| match &*t.borrow() {
        Some((store, desk)) => f(store, desk.as_ref()),
        None => Err("this test set up no keystore".to_owned()),
    });
    #[cfg(not(test))]
    let out = f(&Keystore::at(dir()?), &Here);
    out
}

/// The keystore's directory, as a person reads it.
fn place(store: &Keystore) -> String {
    crate::cli::ui::tidy(store.dir())
}

/// A keystore failure in the operator's language.
fn explain(store: &Keystore, error: &KeystoreError) -> String {
    match error {
        KeystoreError::Missing => t!("worker_keystore.none", path = place(store)),
        KeystoreError::Exists => t!("worker_keystore.exists"),
        KeystoreError::PassphraseTooShort => {
            t!("worker_keystore.too_short", min = MIN_PASSPHRASE_CHARS)
        }
        KeystoreError::WrongPassphrase => t!("worker_keystore.wrong"),
        KeystoreError::Unreadable { path, why } => t!("worker_keystore.unreadable", path, why),
        KeystoreError::Unsupported { path, what } => {
            t!("worker_keystore.unsupported", path, what)
        }
        KeystoreError::OtherMaster { name } => t!("worker_keystore.other_master", name),
        KeystoreError::Changed { name } => t!("worker_keystore.changed", name),
        KeystoreError::OtherKind {
            name,
            kept: Kind::Key,
        } => t!("worker_keystore.kept_as_key", name),
        KeystoreError::OtherKind {
            name,
            kept: Kind::Secret,
        } => t!("worker_keystore.kept_as_secret", name),
        KeystoreError::OtherKind {
            name,
            kept: Kind::Seal,
        } => t!("worker_keystore.kept_as_seal", name),
        KeystoreError::OtherSpelling { name, found } => {
            t!("worker_keystore.other_spelling", name, found)
        }
        KeystoreError::BadName => t!("worker_keystore.bad_name"),
        KeystoreError::TooLong => t!("worker_keystore.too_long", max = MAX_VALUE),
        // A file that could not be read or written, said with its path.
        other => other.to_string(),
    }
}

/// Why an unlock was not kept or dropped, in the operator's language.
fn why_not(error: &UnlockError) -> String {
    match error {
        UnlockError::NotHeld => t!("worker_keystore.why.not_held"),
        UnlockError::Kernel(reason) => t!("worker_keystore.why.kernel", reason),
        other => other.to_string(),
    }
}

/// `secs` as a person says it: whole days, else hours, else minutes.
fn span(secs: u64) -> String {
    const DAY: u64 = 24 * 60 * 60;
    if secs >= DAY && secs.is_multiple_of(DAY) {
        tn!("worker_keystore.days", secs / DAY)
    } else if secs >= 60 * 60 {
        tn!("worker_keystore.hours", secs / (60 * 60))
    } else {
        tn!("worker_keystore.minutes", (secs / 60).max(1))
    }
}

/// Until when an unlock kept now lasts.
fn until(desk: &dyn Desk) -> String {
    match desk.idle_secs() {
        Some(secs) => t!("worker_keystore.until_reboot_or_idle", idle = span(secs)),
        None => t!("worker_keystore.until_reboot"),
    }
}

/// Asks for the passphrase until it opens the keystore, [`TRIES`] times at
/// most.
fn ask_open(store: &Keystore, desk: &dyn Desk) -> Result<Master, String> {
    // One hold on the echo for all of it: checking a passphrase takes long
    // enough to type the next one in, and it is not shown. Every way out
    // of here drops it.
    let _hush = desk.hush();
    for attempt in 1..=TRIES {
        let passphrase = desk.ask(&t!("worker_keystore.prompt"))?;
        match store.open(&passphrase) {
            Ok(master) => return Ok(master),
            Err(KeystoreError::WrongPassphrase) if attempt < TRIES => {
                desk.say(&t!("worker_keystore.wrong_again"));
            }
            Err(e) => return Err(explain(store, &e)),
        }
    }
    Err(t!("worker_keystore.wrong"))
}

/// Keeps the unlock and says until when, or that it could not be kept: a
/// command that got its key goes on either way.
fn remember(desk: &dyn Desk, master: &Master) {
    match desk.keep(master) {
        Ok(()) => desk.say(&t!("worker_keystore.unlocked", until = until(desk))),
        // Nothing to keep it in here: each command asks, and that is all.
        Err(UnlockError::Unsupported) => {}
        Err(e) => desk.say(&t!("worker_keystore.not_kept", why = why_not(&e))),
    }
}

mod commands;
#[cfg(test)]
pub(crate) mod fake;
#[cfg(test)]
mod tests;

pub(crate) use commands::{
    file_of, has, kept_as, lock_command, open_now, place_here, read, remove, unlock_command, write,
};
#[cfg(test)]
use commands::{lock_at, master, unlock_at};
