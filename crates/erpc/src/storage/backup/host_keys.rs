// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use secrecy::SecretString;
use serde_json::Value;

use crate::account::commands::Outcome;
use crate::storage::restic::{self, Credentials};

/// Removes a restic key. Callers cleaning up after a failure ignore the
/// error: a key left over there is harmless, since its password is gone.
///
/// # Errors
///
/// When `id` is not a key id, or restic does not remove it.
pub(crate) fn remove_restic_key(
    program: &Path,
    admin: &Credentials,
    id: &str,
) -> Result<(), String> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{id:?} is not a restic key id"));
    }
    let mut command = restic::command(program, admin);
    command.args(["key", "remove", id]);
    let ran = restic::quiet(command)?;
    if ran.status.success() {
        Ok(())
    } else {
        Err(format!(
            "restic could not remove key {id}: {}",
            ran.reason()
        ))
    }
}

/// Adds a restic key for this machine and says its id.
pub(crate) fn add_restic_key(
    program: &Path,
    admin: &Credentials,
    name: &str,
    password: &str,
) -> Result<String, String> {
    // restic takes the new password from a file. It lives only while restic
    // reads it, 0600, beside the config.
    let dir = crate::account::session::beside_config("")?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("could not make {}: {e}", dir.display()))?;
    let file = tempfile::NamedTempFile::new_in(&dir)
        .map_err(|e| format!("could not write in {}: {e}", dir.display()))?;
    std::fs::write(file.path(), password).map_err(|e| format!("could not write: {e}"))?;
    let mut command = restic::command(program, admin);
    command
        .args(["key", "add", "--host", name, "--new-password-file"])
        .arg(file.path());
    let ran = restic::quiet(command)?;
    drop(file);
    if !ran.status.success() {
        return Err(format!(
            "restic could not add this machine's key: {}",
            ran.reason()
        ));
    }
    let as_host = Credentials {
        key_id: admin.key_id.clone(),
        key_secret: admin.key_secret.clone(),
        password: SecretString::from(password.to_owned()),
    };
    let mut command = restic::command(program, &as_host);
    command.args(["key", "list", "--json"]);
    let listed = restic::quiet(command)?;
    if !listed.status.success() {
        return Err(format!(
            "restic could not list the keys: {}",
            listed.reason()
        ));
    }
    current_key(&listed.stdout)
        .ok_or_else(|| "restic did not say which key is this machine's".to_owned())
}

/// The id of the key marked current in `restic key list --json`.
pub(super) fn current_key(listing: &str) -> Option<String> {
    let keys: Vec<Value> = serde_json::from_str(listing).ok()?;
    keys.iter()
        .find(|k| k["current"].as_bool() == Some(true))
        .and_then(|k| k["id"].as_str())
        .filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(ToOwned::to_owned)
}

pub(super) fn done(json: bool, value: &Value, text: String) -> Outcome {
    if json {
        crate::print_json(value);
        return Outcome::Done(String::new());
    }
    Outcome::Done(text)
}
