// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Logging in to the user's ERPC VPS for `erpc ai` ([`erpc_ai::servers`]),
//! and to a server kept in the ERPC account for `erpc worker deploy`
//! ([`crate::worker::first_login`]). A machine's pin is known by its host
//! key, and carries the account's id of the server beside any VPS id.
//!
//! The first login uses the password ERPC set, once, to put the user's key
//! in place; then a key login must work before password logins are turned
//! off, and a password login must then be refused before it counts as done.
//! The host key seen at that first login is pinned in `vps_hosts.json`
//! beside the config, as `known_hosts` pins it for OpenSSH, and every later
//! connection checks it. The pin is written as soon as the key gets in,
//! so a step that fails after it is taken up again from the key: the
//! password may already be refused by then.
//!
//! The key that logs in is the user's own: `ssh_key` in the config (its
//! `.pub`), else `~/.ssh/id_ed25519.pub`. Its private half is used from
//! the agent that holds it (1Password's, then `SSH_AUTH_SOCK`'s), else
//! from the file beside it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::worker::first_login::{Fut as LoginFut, Logins, NotReady};
use erpc_ai::servers::{Prepared, Secured, Servers};
use erpc_ssh::first_login::{self, PasswordLogin};
use erpc_ssh::vps::AllowList;
use erpc_ssh::{HostKey, Identity, RemoteCommand, Session, Target};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The SSH port of an ERPC VPS.
const PORT: u16 = 22;

/// A VPS erpc logged in to with the user's key, by its address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pin {
    host_key: String,
    user: String,
    port: u16,
    /// The VPS it is: an ended VPS's address goes to the next one. 0 for
    /// a server kept in the ERPC account, which `account_server` names.
    #[serde(default)]
    vps_id: i64,
    /// The ERPC account's id of the server, for one kept in the account:
    /// the account names its servers by ids of its own, never by product
    /// number. One machine reached both ways keeps both ids on one pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_server: Option<String>,
    /// Whether password logins were turned off and checked refused. Until
    /// then the key gets in but the work is unfinished, and the next
    /// `secure` takes it up from the key.
    #[serde(default)]
    key_only: bool,
}

/// Where the pins are kept: `vps_hosts.json` beside the config.
pub(crate) fn pins_path() -> Result<PathBuf, String> {
    crate::account::session::beside_config("vps_hosts.json")
}

/// The pins; none when there is no file yet. A file that cannot be read
/// is an error, never an empty list: writing one pin over it would lose
/// every other.
fn load_pins(path: &Path) -> Result<BTreeMap<String, Pin>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            format!(
                "{} is unreadable ({e}); fix it or move it away, then ask again",
                path.display()
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(format!("could not read {}: {e}", path.display())),
    }
}

/// Adds `pin` for `ip`, written whole to a new file and moved over the old.
fn save_pin(path: &Path, ip: &str, pin: Pin) -> Result<(), String> {
    // Read and written under the lock: two consoles securing two servers
    // at once keep both pins.
    erpc_core::private_file::locked(path, || {
        let mut pins = load_pins(path)?;
        pins.insert(ip.to_owned(), pin);
        let text = serde_json::to_vec_pretty(&pins).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)
    })
}

/// A server that was ended, as its pins are known: by any of its ids, or
/// by its host key at its address. A machine may have been pinned one way
/// and ended another (an ERPC VPS kept in `erpc.toml`, moved into the ERPC
/// account, carries only its VPS id on its pin), so each id it is known by
/// is given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Ended<'a> {
    /// Its VPS id, for an ERPC VPS (none for a bare-metal server, whose id
    /// is another product's).
    pub(crate) vps_id: Option<i64>,
    /// The ERPC account's ids of it, for a server kept there.
    pub(crate) account_servers: &'a [String],
    /// Its address and host key, as on record for it.
    pub(crate) at: Option<(&'a str, &'a str)>,
}

impl Ended<'_> {
    /// Whether `pin`, at `ip`, is the ended server's: by one of its ids, or
    /// by its host key at its address. Never by the address alone: the
    /// next server there is another machine.
    fn holds(&self, ip: &str, pin: &Pin) -> bool {
        self.vps_id.is_some_and(|id| id != 0 && pin.vps_id == id)
            || pin
                .account_server
                .as_deref()
                .is_some_and(|server| self.account_servers.iter().any(|id| id == server))
            || self
                .at
                .is_some_and(|(host, key)| host == ip && same_key(&pin.host_key, key))
    }
}

/// Whether two host keys, each one OpenSSH public key line, are the same
/// key, whatever comment either carries.
fn same_key(a: &str, b: &str) -> bool {
    match (HostKey::parse(a), HostKey::parse(b)) {
        (Ok(a), Ok(b)) => a.to_openssh() == b.to_openssh(),
        _ => a.trim() == b.trim(),
    }
}

/// Forgets the pins at `path` of a server that was ended: its address
/// goes to the next server, which offers another host key, and a pin left
/// there would stop that server's first login. Only the ended server's
/// pins go ([`Ended::holds`]). The addresses whose pins went; none when
/// there is no pin file. A file that cannot be read is an error, and is
/// left as it is.
pub(crate) fn forget_ended_at(path: &Path, ended: &Ended<'_>) -> Result<Vec<String>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    erpc_core::private_file::locked(path, || {
        let mut pins = load_pins(path)?;
        let gone: Vec<String> = pins
            .iter()
            .filter(|(ip, pin)| ended.holds(ip, pin))
            .map(|(ip, _)| ip.clone())
            .collect();
        if gone.is_empty() {
            return Ok(gone);
        }
        for ip in &gone {
            pins.remove(ip);
        }
        let text = serde_json::to_vec_pretty(&pins).map_err(|e| e.to_string())?;
        erpc_core::private_file::write(path, &text)?;
        Ok(gone)
    })
}

/// The addresses at `path` whose pins carry no ERPC account id: the only
/// ones a server kept in the account can be known by through its host key
/// alone (an ERPC VPS moved into the account, pinned by its VPS id). None
/// when there is no pin file.
pub(crate) fn unaccounted(path: &Path) -> Result<Vec<String>, String> {
    Ok(load_pins(path)?
        .into_iter()
        .filter(|(_, pin)| pin.account_server.is_none())
        .map(|(ip, _)| ip)
        .collect())
}

/// The `.pub` of the key erpc logs in with: the `ssh_key` setting in the
/// config at `config`, else `~/.ssh/id_ed25519.pub` under `home`; none when
/// that file is not there. A key set but not there is never passed over for
/// the default. `erpc worker`, `erpc ai` and the Security Check all use it.
fn public_key(config: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    config
        .and_then(|path| crate::account::config::get(path, "ssh_key").ok().flatten())
        .map(PathBuf::from)
        .or_else(|| home.map(|h| h.join(".ssh/id_ed25519.pub")))
        .filter(|p| p.is_file())
}

/// This machine's config and home, for [`public_key`].
fn key_places() -> (Option<PathBuf>, Option<PathBuf>) {
    (
        crate::account::session::config_path().ok(),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

/// The `SSH_AUTH_SOCK` agent's socket, when one is set.
fn auth_sock() -> Option<PathBuf> {
    std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from)
}

/// The SSH agents the user's key may be held in, in the order they are
/// asked: 1Password's under `home` (its macOS socket, then its Linux one),
/// then `auth_sock` (`SSH_AUTH_SOCK`'s); only those whose socket is there.
/// `erpc worker`, `erpc ai` and the Security Check all ask these.
fn agent_sockets(home: Option<&Path>, auth_sock: Option<PathBuf>) -> Vec<PathBuf> {
    home.iter()
        .flat_map(|h| {
            [
                h.join("Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"),
                h.join(".1password/agent.sock"),
            ]
        })
        .chain(auth_sock)
        .filter(|p| p.exists())
        .collect()
}

/// The first of `sockets` whose agent holds the key `line`, one OpenSSH
/// public key line. An agent counts only when it holds this key:
/// 1Password's runs for many people whose key is a plain file.
fn agent_holding(sockets: Vec<PathBuf>, line: &str) -> Option<PathBuf> {
    first_holding(sockets, line, erpc_ssh::agent_holds)
}

/// [`agent_holding`], asking each agent with `holds`.
fn first_holding(
    sockets: Vec<PathBuf>,
    line: &str,
    holds: impl Fn(&Path, &str) -> bool,
) -> Option<PathBuf> {
    sockets.into_iter().find(|s| holds(s, line))
}

fn env_ssh_key_path() -> Result<Option<PathBuf>, String> {
    let Some(raw) = std::env::var_os("ERPC_WORKER_SSH_KEY") else {
        return Ok(None);
    };
    if raw.is_empty() || raw.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err("ERPC_WORKER_SSH_KEY is set to an empty path".to_owned());
    }
    Ok(Some(PathBuf::from(raw)))
}

/// The user's SSH login identity (private key file or SSH agent), without
/// requiring a `.pub` file when `ERPC_WORKER_SSH_KEY` points directly at a
/// private key file in CI.
pub(crate) fn login_identity() -> Result<Identity, String> {
    let env_key = env_ssh_key_path()?;
    login_identity_with_env(env_key.as_deref())
}

fn login_identity_with_env(env_key: Option<&Path>) -> Result<Identity, String> {
    if let Some(path) = env_key {
        if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
            return Err("ERPC_WORKER_SSH_KEY is set to an empty path".to_owned());
        }
        if !path.is_file() {
            return Err(format!(
                "ERPC_WORKER_SSH_KEY {} is not a file",
                path.display()
            ));
        }
        if path.extension().is_none_or(|e| e != "pub") {
            return Ok(Identity::File(path.to_path_buf()));
        }
    }
    login_key_with_env(env_key).map(|(_, identity)| identity)
}

/// The user's key: its `.pub` and how its private half is reached.
///
/// In CI, `ERPC_WORKER_SSH_KEY` may name either a `.pub` key file (with its
/// private half in an agent or beside it) or a private key file that has a
/// sibling `<path>.pub` beside it. Callers that connect over SSH without
/// reading `.pub` use [`login_identity`] instead.
pub(crate) fn login_key() -> Result<(PathBuf, Identity), String> {
    let env_key = env_ssh_key_path()?;
    login_key_with_env(env_key.as_deref())
}

fn login_key_with_env(env_key: Option<&Path>) -> Result<(PathBuf, Identity), String> {
    let (config, home) = key_places();
    let public = if let Some(path) = env_key {
        if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
            return Err("ERPC_WORKER_SSH_KEY is set to an empty path".to_owned());
        }
        if !path.is_file() {
            return Err(format!(
                "ERPC_WORKER_SSH_KEY {} is not a file",
                path.display()
            ));
        }
        if path.extension().is_none_or(|e| e != "pub") {
            let beside = PathBuf::from(format!("{}.pub", path.display()));
            if !beside.is_file() {
                return Err(format!(
                    "ERPC_WORKER_SSH_KEY {} has no public key file {} beside it",
                    path.display(),
                    beside.display()
                ));
            }
            let _ = crate::node::common::public_key_line(&beside)?;
            return Ok((beside, Identity::File(path.to_path_buf())));
        }
        path.to_path_buf()
    } else {
        public_key(config.as_deref(), home.as_deref()).ok_or(
            "no SSH key to log in with: make one (ssh-keygen -t ed25519) or point erpc at yours \
             with `erpc config set ssh_key /path/to/key.pub`",
        )?
    };
    let line = crate::node::common::public_key_line(&public)?;
    let private = public.with_extension("");
    let identity =
        if let Some(socket) = agent_holding(agent_sockets(home.as_deref(), auth_sock()), &line) {
            Identity::Agent {
                socket,
                public_key: public.clone(),
            }
        } else if public.extension().is_some_and(|e| e == "pub") && private.is_file() {
            Identity::File(private)
        } else {
            return Err(format!(
                "the private half of {} is in no agent and not beside it",
                public.display()
            ));
        };
    Ok((public, identity))
}

/// `key=value` lines' value for `key`.
fn value(stdout: &[u8], key: &str) -> Option<String> {
    String::from_utf8_lossy(stdout).lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|v| v.trim().to_owned())
    })
}

fn target(ip: &str, pin: &Pin, identity: &Identity) -> Result<Target, String> {
    Ok(Target {
        host: ip.to_owned(),
        port: pin.port,
        user: pin.user.clone(),
        host_key: HostKey::parse(&pin.host_key).map_err(|e| e.to_string())?,
        identity: identity.clone(),
    })
}

/// The pinned SSH target of a VPS erpc made key-only, for `erpc worker
/// deploy`: its login user, port and host key, with the user's key.
pub(crate) fn pinned_target(ip: &str) -> Result<Target, String> {
    let pin = load_pins(&pins_path()?)?
        .remove(ip)
        .filter(|p| p.key_only)
        .ok_or_else(|| format!("erpc has not made {ip} key-only yet"))?;
    let identity = login_identity()?;
    target(ip, &pin, &identity)
}

mod account_logins;
#[cfg(feature = "security-check-pilot")]
mod pilot_pin;
mod servers;

pub(crate) use account_logins::AccountLogins;
#[cfg(test)]
use account_logins::{
    account_decide, account_pin, account_prepared, done_at, key_only_at, merged, pinned_otherwise,
};
use account_logins::{pin_for, resumable, same_machine, vps_pin};
#[cfg(all(test, feature = "security-check-pilot"))]
use pilot_pin::security_identity_with;
#[cfg(feature = "security-check-pilot")]
pub(crate) use pilot_pin::{HostLogin, security_identity, security_pin};
#[cfg(all(test, feature = "security-check-pilot"))]
pub(crate) use pilot_pin::{security_identity_from, security_pin_at};
pub(crate) use servers::SshServers;
use servers::{blocking, secure};

#[cfg(test)]
mod tests;
