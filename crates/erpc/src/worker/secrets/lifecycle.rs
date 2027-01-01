// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Context, Keypair, Kind, SecretRef, gate, read_as};

/// [`read_key`], for a process in `context`. The gate is asked before the
/// store is: a keystore that is unlocked hands the key to nobody the gate
/// refuses. In the keystore the entry is read as a key, so one written as
/// a secret is not taken for one.
pub(super) fn read_key_in(
    context: Context,
    reference: &SecretRef,
    pubkey: Option<&str>,
) -> Result<Keypair, String> {
    gate(context)?;
    let keypair =
        Keypair::parse_json(&read_as(reference, Kind::Key)?).map_err(|e| e.to_string())?;
    if let Some(expected) = pubkey
        && keypair.pubkey() != expected
    {
        return Err(t!(
            "worker_secrets.key_mismatch",
            reference,
            pubkey = keypair.pubkey(),
            expected
        ));
    }
    Ok(keypair)
}
