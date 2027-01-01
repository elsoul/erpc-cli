// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// The pins, by key, and beside them the list of who may reach the app as
/// this machine last saw it ([`app_seen`]).
#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Pins {
    #[serde(default)]
    pub(super) pins: BTreeMap<String, Anchor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) seen: BTreeMap<String, Vec<String>>,
}

/// The key a pin is kept under: the ERPC account (by a digest of its id,
/// which says nothing of whose it is), the app and the environment.
pub(crate) fn pin_key(uid: &str, app: &str, env: &str) -> String {
    format!("{}/{app}/{env}", uid_tag(uid))
}

/// What this machine files an ERPC account's records under: the first 8
/// bytes of the SHA-256 of its id, in hex, so the id itself is not kept.
pub(crate) fn uid_tag(uid: &str) -> String {
    let digest = Sha256::digest(uid.as_bytes());
    digest[..8]
        .iter()
        .fold(String::with_capacity(16), |mut tag, b| {
            use std::fmt::Write as _;
            let _ = write!(tag, "{b:02x}");
            tag
        })
}

/// The pins in `path`; none when there is no file yet. A file that cannot
/// be read is an error, never an empty list: writing a pin over it would
/// lose every other.
pub(super) fn load_pins(path: &Path) -> Result<Pins, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            t!(
                "worker_account.pins_unreadable",
                path = path.display(),
                error = e
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Pins::default()),
        Err(e) => Err(t!(
            "worker_account.pins_unreadable",
            path = path.display(),
            error = e
        )),
    }
}

/// What is pinned in `path` under `key`.
pub(crate) fn pinned(path: &Path, key: &str) -> Result<Option<Anchor>, String> {
    Ok(load_pins(path)?.pins.remove(key))
}

/// Forgets the host keys pinned at a first login (`vps_hosts.json` at
/// `hosts`) of the account's servers `ended`: by the account's id of each,
/// and, when the server this machine trusted for the environment (its pin
/// under `key` in `pins`, read before it is put away) is one of them, by
/// that server's host key at its address. A pin written before the server
/// was the account's (an ERPC VPS moved into the account, or made key-only
/// before) carries no account id; its host key is the machine's own.
/// Never by an address alone. Nothing is read when nothing was ended. The
/// addresses whose pins went.
///
/// # Errors
///
/// The pin that may stay, with `host`, the address of the ended server
/// the caller knows, when it is the entry's: when the pins cannot be read
/// or written; and when what this machine trusts cannot be read while a
/// pin with no account id is left, the only kind its host key alone could
/// have found (the pins of `ended` by their ids go all the same).
pub(crate) fn forget_ended_hosts(
    hosts: &Path,
    (pins, key): (&Path, &str),
    (ended, host): (&[String], Option<&str>),
) -> Result<Vec<String>, crate::worker::remote::PinLeft> {
    if ended.is_empty() {
        return Ok(Vec::new());
    }
    let left = |error, host: Option<&str>| crate::worker::remote::PinLeft {
        error,
        host: host.map(ToOwned::to_owned),
    };
    let (trusted, unread) = match pinned(pins, key) {
        Ok(trusted) => (trusted, None),
        Err(error) => (None, Some(error)),
    };
    let trusted = trusted.filter(|a| a.server.as_ref().is_some_and(|s| ended.contains(s)));
    let at = trusted
        .as_ref()
        .and_then(|a| a.host.as_deref().zip(a.host_key.as_deref()));
    let gone = crate::ai::vps_access::forget_ended_at(
        hosts,
        &crate::ai::vps_access::Ended {
            account_servers: ended,
            at,
            vps_id: None,
        },
    )
    .map_err(|error| left(error, host))?;
    let Some(error) = unread else {
        return Ok(gone);
    };
    match crate::ai::vps_access::unaccounted(hosts) {
        Ok(stayed) if stayed.is_empty() => Ok(gone),
        // Named only when such a pin is at its address.
        Ok(stayed) => Err(left(
            error,
            host.filter(|h| stayed.iter().any(|ip| ip == h)),
        )),
        Err(_) => Err(left(error, None)),
    }
}

/// Pins `anchor` in `path` under `key`, read and written under the lock so
/// that two commands pinning at once keep both.
pub(crate) fn pin(path: &Path, key: &str, anchor: &Anchor) -> Result<(), String> {
    erpc_core::private_file::locked(path, || {
        let mut pins = load_pins(path)?;
        pins.pins.insert(key.to_owned(), anchor.clone());
        let text = serde_json::to_vec_pretty(&pins).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// The account's list of who may reach the app for `key`, each entry as
/// the account keeps it, as this machine last put it on the server or saw
/// a deploy put it there: none when it never has.
pub(crate) fn app_seen(path: &Path, key: &str) -> Result<Option<Vec<String>>, String> {
    Ok(load_pins(path)?.seen.remove(key))
}

/// Records `list` as the account's list of who may reach the app for
/// `key`, as this machine last put it on the server.
pub(crate) fn see_app(path: &Path, key: &str, list: &[String]) -> Result<(), String> {
    erpc_core::private_file::locked(path, || {
        let mut pins = load_pins(path)?;
        pins.seen.insert(key.to_owned(), list.to_vec());
        let text = serde_json::to_vec_pretty(&pins).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// Takes the pin for `key` out of `path`, when there is one, and the list
/// last seen beside it.
pub(crate) fn unpin(path: &Path, key: &str) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    erpc_core::private_file::locked(path, || {
        let mut pins = load_pins(path)?;
        let seen = pins.seen.remove(key).is_some();
        if pins.pins.remove(key).is_none() && !seen {
            return Ok(());
        }
        let text = serde_json::to_vec_pretty(&pins).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// Trusts `now` for `key` in `path`: as pinned, or after a person says yes
/// at a terminal (`ask`) to a first sighting or a change, which is then
/// pinned. With no terminal (`terminal` false), a first sighting or a
/// change is refused, whatever else the command was given.
pub(crate) fn trust(
    path: &Path,
    key: &str,
    (name, app): (&str, &App),
    now: &Anchor,
    terminal: bool,
    ask: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(), CliError> {
    let failed = |e: String| CliError::new(Code::Failed, e);
    let pinned = pinned(path, key).map_err(failed)?;
    let sighting = sighting(pinned.as_ref(), now);
    if sighting == Sighting::Same {
        return Ok(());
    }
    let shown = shown_sighting(name, &app.env, &sighting, now);
    if !terminal {
        return Err(CliError::new(Code::NeedsTerminal, shown)
            .hint(t!("worker_account.trust.at_terminal", scope = app.scope())));
    }
    let question = format!("{shown}\n{}", t!("worker_account.trust.question"));
    if !ask(&question).map_err(failed)? {
        return Err(CliError::new(
            Code::Declined,
            t!("worker_account.trust.declined"),
        ));
    }
    pin(path, key, now).map_err(failed)
}

// --------------------------------------------------------------- reading
