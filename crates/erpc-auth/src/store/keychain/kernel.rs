// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};

/// What a refusal means here, and what to do about it.
const NOT_HELD: &str = "this process holds none of your kernel keyrings, which happens \
    when it was started without a login of its own (`su` without `-`, `sudo -E`); \
    start it from a login as yourself, or choose another store with \
    `erpc login --store`";

/// The keyring, attached to the user keyring. The keystore's unlock
/// is kept in it too, and says a refusal in its own words.
pub(in crate::store) fn ring() -> Result<KeyRing, KeyError> {
    KeyRing::get_persistent(KeyRingIdentifier::User)
}

/// A kernel error as a sentence.
fn explain(e: KeyError) -> String {
    match e {
        KeyError::AccessDenied | KeyError::PermissionDenied => NOT_HELD.to_owned(),
        other => other.to_string(),
    }
}

/// The key's description: the service and the account.
fn description(service: &str, account: &str) -> String {
    format!("{service}:{account}")
}

/// A miss: no such key, or one the kernel has let go.
pub(in crate::store) const fn missing(e: KeyError) -> bool {
    matches!(
        e,
        KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked
    )
}

/// The entry's text, or none when there is no entry.
pub(super) fn read(service: &str, account: &str) -> Result<Option<String>, String> {
    let bytes = match ring()
        .and_then(|ring| ring.search(&description(service, account)))
        .and_then(|key| key.read_to_vec())
    {
        Ok(bytes) => bytes,
        Err(e) if missing(e) => return Ok(None),
        Err(e) => return Err(explain(e)),
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "the entry is not text".to_owned())
}

/// Writes the entry. A key with the same description is updated in
/// place, in one call: a reader sees the old text or the new.
pub(super) fn write(service: &str, account: &str, text: &str) -> Result<(), String> {
    ring()
        .and_then(|ring| ring.add_key(&description(service, account), text))
        .map(|_| ())
        .map_err(explain)
}

/// Removes the entry; one that is not there is removed already.
pub(super) fn delete(service: &str, account: &str) -> Result<(), String> {
    match ring()
        .and_then(|ring| ring.search(&description(service, account)))
        .and_then(|key| key.invalidate())
    {
        Ok(()) => Ok(()),
        Err(e) if missing(e) => Ok(()),
        Err(e) => Err(explain(e)),
    }
}
