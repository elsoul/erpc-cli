// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Code, Desk, Keystore, KeystoreError, Kind, MIN_PASSPHRASE_CHARS, Make, Master,
    Outcome, PathBuf, Report, Zeroizing, ask_open, explain, json, place, remember, until, why_not,
    with,
};

/// Makes the keystore: says what it is, and has its passphrase chosen.
pub(super) fn create(
    store: &Keystore,
    desk: &dyn Desk,
    by_default: bool,
) -> Result<Master, String> {
    let path = place(store);
    if !desk.terminal() {
        return Err(t!("worker_keystore.first_needs_terminal", path));
    }
    desk.say(&if by_default {
        t!("worker_keystore.intro_by_default", path)
    } else {
        t!("worker_keystore.intro", path)
    });
    // Held until the keystore is made, as in `ask_open`.
    let hush = desk.hush();
    let first = desk.ask(&t!(
        "worker_keystore.new_prompt",
        min = MIN_PASSPHRASE_CHARS
    ))?;
    if first.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(t!("worker_keystore.too_short", min = MIN_PASSPHRASE_CHARS));
    }
    let again = desk.ask(&t!("worker_keystore.again_prompt"))?;
    if first.as_str() != again.as_str() {
        return Err(t!("worker_keystore.mismatch"));
    }
    let master = store.create(&first).map_err(|e| explain(store, &e))?;
    drop(hush);
    remember(desk, &master);
    Ok(master)
}

/// The keystore's master key: the unlock that is kept, else the passphrase
/// asked for at a terminal. With no keystore yet, one is made when `make`
/// allows it.
pub(super) fn master(store: &Keystore, desk: &dyn Desk, make: Make) -> Result<Master, String> {
    let Some(key_id) = store.key_id().map_err(|e| explain(store, &e))? else {
        return match make {
            Make::No => Err(t!("worker_keystore.none", path = place(store))),
            Make::Asked => create(store, desk, false),
            Make::ByDefault => create(store, desk, true),
        };
    };
    if let Some(master) = desk.kept(&key_id) {
        return Ok(master);
    }
    if !desk.terminal() {
        return Err(if desk.keeps() {
            t!("worker_keystore.locked_no_terminal")
        } else {
            t!("worker_keystore.no_terminal_each_time")
        });
    }
    let master = ask_open(store, desk)?;
    remember(desk, &master);
    Ok(master)
}

/// This machine's keystore directory, as a person reads it.
pub(crate) fn place_here() -> String {
    with(|store, _| Ok(place(store))).unwrap_or_else(|_| "keystore".to_owned())
}

/// Whether the keystore has an entry under `service` and `account`. Asks
/// for nothing: the names are not hidden.
pub(crate) fn has(service: &str, account: &str) -> Result<bool, String> {
    with(|store, _| store.has(service, account).map_err(|e| explain(store, &e)))
}

/// Whether the keystore has an entry under `service` and `account` that
/// was kept as a `kind`; an entry kept as the other kind is an error, the
/// one a read of it would give. Asks for nothing: it is what the entry's
/// file says, which the seal holds it to when it is read. For finding the
/// wrong kind before anything slow.
pub(crate) fn kept_as(service: &str, account: &str, kind: Kind) -> Result<bool, String> {
    with(|store, _| {
        match store
            .kind(service, account)
            .map_err(|e| explain(store, &e))?
        {
            None => Ok(false),
            Some(kept) if kept == kind => Ok(true),
            Some(kept) => Err(explain(
                store,
                &KeystoreError::OtherKind {
                    name: format!("{service}/{account}"),
                    kept,
                },
            )),
        }
    })
}

/// The file the entry under `service` and `account` is, or would be, in.
pub(crate) fn file_of(service: &str, account: &str) -> Result<PathBuf, String> {
    with(|store, _| {
        store
            .entry_path(service, account)
            .map_err(|e| explain(store, &e))
    })
}

/// The value under `service` and `account`, read as a `kind`, or none
/// when this machine's keystore has no such entry (and then nothing is
/// asked). An entry kept as another kind is refused: a trading key, a
/// sealing key and a secret are each read as nothing else.
pub(crate) fn read(
    service: &str,
    account: &str,
    kind: Kind,
) -> Result<Option<Zeroizing<String>>, String> {
    with(|store, desk| {
        if !store
            .has(service, account)
            .map_err(|e| explain(store, &e))?
        {
            return Ok(None);
        }
        let master = master(store, desk, Make::No)?;
        store
            .read(&master, service, account, kind)
            .map_err(|e| explain(store, &e))
    })
}

/// Opens the keystore now, making it when `make` allows: before a value is
/// typed that a wrong passphrase would lose, and before anything slow.
pub(crate) fn open_now(make: Make) -> Result<(), String> {
    with(|store, desk| master(store, desk, make).map(|_| ()))
}

/// Seals `value` under `service` and `account` as a `kind`, replacing
/// what was there. The first write on a machine makes the keystore.
pub(crate) fn write(
    service: &str,
    account: &str,
    kind: Kind,
    value: &str,
    by_default: bool,
) -> Result<(), String> {
    with(|store, desk| {
        // A name that cannot be kept, or that the keystore holds in
        // another spelling, is said before a passphrase is asked.
        store
            .has(service, account)
            .map_err(|e| explain(store, &e))?;
        let make = if by_default {
            Make::ByDefault
        } else {
            Make::Asked
        };
        let master = master(store, desk, make)?;
        store
            .write(&master, service, account, kind, value)
            .map_err(|e| explain(store, &e))
    })
}

/// Removes the entry under `service` and `account`; whether there was one.
pub(crate) fn remove(service: &str, account: &str) -> Result<bool, String> {
    with(|store, _| {
        store
            .delete(service, account)
            .map_err(|e| explain(store, &e))
    })
}

pub(super) fn failed(message: impl Into<String>) -> CliError {
    CliError::new(Code::Failed, message)
}

/// `erpc worker secret unlock`: asks for the passphrase and keeps the
/// unlock, so the commands after it do not ask.
pub(crate) fn unlock_command(json: bool) -> Outcome {
    with(|store, desk| Ok(unlock_at(json, store, desk))).unwrap_or_else(|e| failed(e).into())
}

pub(super) fn unlock_at(json: bool, store: &Keystore, desk: &dyn Desk) -> Outcome {
    let key_id = match store.key_id() {
        Ok(Some(key_id)) => key_id,
        Ok(None) => {
            return failed(t!("worker_keystore.none", path = place(store)))
                .hint(t!("worker_keystore.none_hint"))
                .mark("🔐")
                .into();
        }
        Err(e) => return failed(explain(store, &e)).into(),
    };
    if !desk.keeps() {
        return failed(t!("worker_keystore.unlock.unsupported")).into();
    }
    let already = desk.kept(&key_id).is_some();
    if !already {
        if !desk.terminal() {
            return CliError::new(
                Code::NeedsTerminal,
                t!("worker_keystore.unlock.needs_terminal"),
            )
            .hint(t!("worker_keystore.unlock.needs_terminal_hint"))
            .into();
        }
        let master = match ask_open(store, desk) {
            Ok(master) => master,
            Err(e) => return failed(e).into(),
        };
        if let Err(e) = desk.keep(&master) {
            return failed(t!("worker_keystore.unlock.not_kept", why = why_not(&e))).into();
        }
    }
    if json {
        crate::print_json(&json!({
            "unlocked": true,
            "already": already,
            "keystore": store.dir(),
            "until": { "reboot": true, "idle_secs": desk.idle_secs() },
        }));
        return Outcome::Done(String::new());
    }
    let until = until(desk);
    let said = if already {
        t!("worker_keystore.unlock.already", until)
    } else {
        t!("worker_keystore.unlock.done", until)
    };
    Outcome::Done(
        Report::new()
            .marked("🔓", said)
            .hint(t!("worker_keystore.unlock.lock_hint"))
            .text(),
    )
}

/// `erpc worker secret lock`: drops the unlock, so the next command that
/// needs the keystore asks for the passphrase. Every unlock erpc keeps for
/// this user goes, not this keystore's alone: one kept for a keystore under
/// another `ERPC_HOME`, or for one whose `master.json` is gone or cannot be
/// read, has no other command to drop it.
pub(crate) fn lock_command(json: bool) -> Outcome {
    with(|store, desk| Ok(lock_at(json, store, desk))).unwrap_or_else(|e| failed(e).into())
}

pub(super) fn lock_at(json: bool, store: &Keystore, desk: &dyn Desk) -> Outcome {
    // Which keystore is here decides what is said, not what is dropped.
    let here = store.key_id();
    let mine = here.as_ref().ok().and_then(|id| id.as_deref());
    let was = mine.is_some_and(|id| desk.kept(id).is_some());
    let dropped = if desk.keeps() {
        match desk.forget_all(mine) {
            Ok(dropped) => dropped,
            Err(e) => return failed(t!("worker_keystore.lock.failed", why = why_not(&e))).into(),
        }
    } else {
        0
    };
    let others = dropped.saturating_sub(usize::from(was));
    let said = match &here {
        // Nothing was dropped, and the keystore here cannot be read: that
        // is what there is to say.
        Err(e) if others == 0 => return failed(explain(store, e)).into(),
        Err(e) => Report::new().warning(explain(store, e)),
        Ok(None) => {
            Report::new().marked("🔒", t!("worker_keystore.lock.none", path = place(store)))
        }
        Ok(Some(_)) if !desk.keeps() => {
            Report::new().marked("🔒", t!("worker_keystore.lock.unsupported"))
        }
        Ok(Some(_)) if was => Report::new().marked("🔒", t!("worker_keystore.lock.done")),
        Ok(Some(_)) => Report::new().marked("🔒", t!("worker_keystore.lock.was_not")),
    };
    if json {
        crate::print_json(&json!({
            "locked": true,
            "was_unlocked": was,
            "dropped": dropped,
            "keystore": store.dir(),
        }));
        return Outcome::Done(String::new());
    }
    Outcome::Done(if others == 0 {
        said.text()
    } else {
        said.info(t!("worker_keystore.lock.others", count = others))
            .text()
    })
}
