// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The unlock: a keystore's master key kept in the Linux kernel's
//! persistent keyring for the user, so the passphrase is asked once per
//! reboot or idle period and not by every command.
//!
//! It is the keyring `erpc login` falls back to on such a machine: in
//! memory, reached through the user keyring, gone at a reboot and after
//! [`idle_expiry_secs`] unused. Other systems have none; there
//! [`SUPPORTED`] is false, nothing is ever kept, and the passphrase is
//! asked for each time.

use super::Master;

/// Whether this system can keep an unlock at all.
pub const SUPPORTED: bool = cfg!(target_os = "linux");

/// Why an unlock could not be kept or dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnlockError {
    /// This system has no kernel keyring.
    Unsupported,
    /// This process holds none of the user's kernel keyrings, so the
    /// kernel lets it neither write nor search one: it was started
    /// without a login of its own (`su` without `-`, `sudo -E`).
    NotHeld,
    /// The kernel refused, for this reason.
    Kernel(String),
}

impl core::fmt::Display for UnlockError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("this system has no kernel keyring"),
            Self::NotHeld => f.write_str(
                "this process holds none of your kernel keyrings (it was started without \
                 a login of its own)",
            ),
            Self::Kernel(reason) => write!(f, "the kernel keyring refused: {reason}"),
        }
    }
}

impl core::error::Error for UnlockError {}

/// What the description of every unlock starts with.
const PREFIX: &str = "erpc-keystore:master:";

/// The description the master key `key_id` is kept under.
#[must_use]
pub fn description(key_id: &str) -> String {
    format!("{PREFIX}{key_id}")
}

/// The key ids of the unlocks in `proc_keys`, the text of `/proc/keys`:
/// a line for each key this user may see, which ends in the key's
/// description and, for a key that holds something, `: <length>`.
#[cfg(any(test, target_os = "linux"))]
pub(super) fn listed(proc_keys: &str) -> Vec<String> {
    let mut ids: Vec<String> = proc_keys
        .lines()
        .filter_map(|line| {
            let at = line.find(PREFIX)?;
            let rest = &line[at + PREFIX.len()..];
            let id = rest.get(..16)?;
            // The description starts at the prefix and ends with the id.
            let whole = line[..at].ends_with(char::is_whitespace)
                && rest[16..]
                    .chars()
                    .next()
                    .is_none_or(|c| c == ':' || c.is_whitespace());
            (whole && super::is_key_id(id)).then(|| id.to_owned())
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// How long the kernel keeps the keyring unused, in seconds: what
/// `/proc/sys/kernel/keys/persistent_keyring_expiry` says. None when
/// it cannot be read.
#[must_use]
pub fn idle_expiry_secs() -> Option<u64> {
    if !SUPPORTED {
        return None;
    }
    std::fs::read_to_string("/proc/sys/kernel/keys/persistent_keyring_expiry")
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(target_os = "linux")]
mod kernel {
    use linux_keyutils::KeyError;
    use zeroize::Zeroizing;

    use super::super::{KEY, Master};
    use super::{UnlockError, description, listed};
    use crate::store::keychain::kernel::{missing, ring};

    fn explain(e: KeyError) -> UnlockError {
        match e {
            KeyError::AccessDenied | KeyError::PermissionDenied => UnlockError::NotHeld,
            other => UnlockError::Kernel(other.to_string()),
        }
    }

    pub(super) fn kept(key_id: &str) -> Option<Master> {
        let key = ring().ok()?.search(&description(key_id)).ok()?;
        let mut bytes = Zeroizing::new([0_u8; KEY]);
        // The kernel says how long the payload is, whatever the room.
        let len = key.read(&mut *bytes).ok()?;
        let master = Master(bytes);
        // Only the key it is named for: anything else is not an unlock.
        (len == KEY && master.id() == key_id).then_some(master)
    }

    pub(super) fn keep(master: &Master) -> Result<(), UnlockError> {
        ring()
            .and_then(|ring| ring.add_key(&description(&master.id()), master.0.as_slice()))
            .map(|_| ())
            .map_err(explain)
    }

    pub(super) fn forget(key_id: &str) -> Result<bool, UnlockError> {
        match ring()
            .and_then(|ring| ring.search(&description(key_id)))
            .and_then(|key| key.invalidate())
        {
            Ok(()) => Ok(true),
            Err(e) if missing(e) => Ok(false),
            Err(e) => Err(explain(e)),
        }
    }

    /// The kernel has no call that lists a keyring by description, and
    /// the one that lists its key ids trusts the caller for the count.
    /// `/proc/keys` names every key this user may see; each unlock in
    /// it is then looked for in the keyring and dropped by its name,
    /// as [`forget`] does. Where the file cannot be read, `also` is
    /// still dropped.
    pub(super) fn forget_all(also: Option<&str>) -> Result<usize, UnlockError> {
        let mut ids = std::fs::read_to_string("/proc/keys")
            .map(|text| listed(&text))
            .unwrap_or_default();
        if let Some(also) = also
            && !ids.iter().any(|id| id == also)
        {
            ids.push(also.to_owned());
        }
        let mut dropped = 0;
        for id in ids {
            if forget(&id)? {
                dropped += 1;
            }
        }
        Ok(dropped)
    }
}

/// The master key kept for the keystore whose key is `key_id`, when
/// one is kept and this process can read it. Every failure is a no:
/// the passphrase opens the keystore all the same.
#[must_use]
pub fn kept(key_id: &str) -> Option<Master> {
    #[cfg(target_os = "linux")]
    return kernel::kept(key_id);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = key_id;
        None
    }
}

/// Keeps `master`, replacing an unlock of the same keystore.
///
/// # Errors
///
/// Why it was not kept.
pub fn keep(master: &Master) -> Result<(), UnlockError> {
    #[cfg(target_os = "linux")]
    return kernel::keep(master);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = master;
        Err(UnlockError::Unsupported)
    }
}

/// Drops the unlock of the keystore whose key is `key_id`; whether
/// there was one.
///
/// # Errors
///
/// Why the keyring could not be asked.
pub fn forget(key_id: &str) -> Result<bool, UnlockError> {
    #[cfg(target_os = "linux")]
    return kernel::forget(key_id);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = key_id;
        Ok(false)
    }
}

/// Drops every unlock kept for this user, whichever keystore it opens,
/// and says how many there were. An unlock of a keystore whose
/// `master.json` is gone or unreadable, or that is under another erpc
/// home, has no key id left to be dropped by.
///
/// `also` is the key id of an unlock to drop even where the kernel's
/// list of keys cannot be read: the keystore the caller is at.
///
/// # Errors
///
/// Why the keyring could not be asked.
pub fn forget_all(also: Option<&str>) -> Result<usize, UnlockError> {
    #[cfg(target_os = "linux")]
    return kernel::forget_all(also);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = also;
        Ok(0)
    }
}
