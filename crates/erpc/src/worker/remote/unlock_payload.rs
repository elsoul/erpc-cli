// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::access_issue::json_string;
use super::{CliError, Manifest, Zeroizing, failed, secrets};

/// The five environment variable names managed by `[access]`.
pub(crate) const ACCESS_SECRET_KEYS: [&str; 5] = [
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ERPC_AI_TOKEN",
    "ERPC_API_KEY",
    "SOLANA_RPC_ENDPOINT",
];

/// Local `[secrets]` and `[wallet]` read on this machine before any remote
/// credential is minted or any running agent is restarted.
pub(crate) struct LocalSecrets {
    pub(super) quoted_secrets: Vec<(String, Zeroizing<String>)>,
    pub(super) keypair: Option<erpc_chain_solana::identity::Keypair>,
}

#[cfg(test)]
impl LocalSecrets {
    pub(crate) fn with_entries(
        entries: &[(&str, &str)],
        keypair: Option<erpc_chain_solana::identity::Keypair>,
    ) -> Self {
        let quoted_secrets = entries
            .iter()
            .map(|(k, v)| (serde_json::to_string(k).expect("key json"), json_string(v)))
            .collect();
        Self {
            quoted_secrets,
            keypair,
        }
    }
}

/// Reads all `[secrets]` and `[wallet]` referenced by `m` from their local
/// stores.
pub(crate) fn read_local_secrets(m: &Manifest) -> Result<LocalSecrets, CliError> {
    let mut quoted_secrets: Vec<(String, Zeroizing<String>)> = Vec::new();
    for (name, reference) in &m.secrets {
        let value = secrets::read(reference).map_err(failed)?;
        let quoted = json_string(&value);
        let name = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_secrets.push((name, quoted));
    }
    let keypair = match &m.wallet {
        Some(wallet) => {
            Some(secrets::read_key(&wallet.source, wallet.pubkey.as_deref()).map_err(failed)?)
        }
        None => None,
    };
    Ok(LocalSecrets {
        quoted_secrets,
        keypair,
    })
}

/// Encodes an `unlock` request from already-read `local` secrets and any
/// `extra` `[access]` secrets into one pre-sized wiped buffer that never
/// reallocates.
pub(crate) fn encode_unlock_request(
    local: &LocalSecrets,
    extra: &[(String, Zeroizing<String>)],
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    use core::fmt::Write as _;
    let mut quoted_extra: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(extra.len());
    for (name, value) in extra {
        let key = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_extra.push((key, json_string(value)));
    }
    let size = 64
        + local
            .quoted_secrets
            .iter()
            .chain(quoted_extra.iter())
            .map(|(n, v)| n.len() + v.len() + 2)
            .sum::<usize>()
        + local
            .keypair
            .as_ref()
            .map_or(4, |k| k.bytes().len() * 4 + 2);
    let mut line = Zeroizing::new(String::with_capacity(size));
    line.push_str("{\"op\":\"unlock\",\"secrets\":{");
    for (i, (name, quoted)) in local
        .quoted_secrets
        .iter()
        .chain(quoted_extra.iter())
        .enumerate()
    {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
        line.push(':');
        line.push_str(quoted);
    }
    line.push_str("},\"key\":");
    match &local.keypair {
        Some(keypair) => {
            line.push('[');
            for (i, b) in keypair.bytes().iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                let _ = write!(line, "{b}");
            }
            line.push(']');
        }
        None => line.push_str("null"),
    }
    line.push_str("}\n");
    debug_assert!(line.len() <= size, "the unlock buffer was sized too small");
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    out.extend_from_slice(line.as_bytes());
    Ok(out)
}

/// The unlock request: the secrets read from their stores and the key,
/// as one JSON line in a buffer that is wiped. Built around the values
/// rather than through a serializer, and in a buffer sized for all of it
/// before anything goes in: a buffer that grows leaves the copy it grew
/// from behind, unwiped.
pub(crate) fn unlock_request(m: &Manifest) -> Result<Zeroizing<Vec<u8>>, CliError> {
    unlock_request_with_extra(m, &[])
}

/// [`unlock_request`] merged with `extra` minted `[access]` secrets.
pub(crate) fn unlock_request_with_extra(
    m: &Manifest,
    extra: &[(String, Zeroizing<String>)],
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let local = read_local_secrets(m)?;
    encode_unlock_request(&local, extra)
}

/// Encodes a `patch-secrets` request in one pre-sized wiped buffer that never
/// reallocates.
pub(crate) fn patch_secrets_request(
    set: &[(String, Zeroizing<String>)],
    unset: &[&str],
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut quoted_set: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(set.len());
    for (name, value) in set {
        let key = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_set.push((key, json_string(value)));
    }
    let mut quoted_unset: Vec<String> = Vec::with_capacity(unset.len());
    for name in unset {
        quoted_unset.push(serde_json::to_string(name).map_err(|e| failed(e.to_string()))?);
    }
    let size = 64
        + quoted_set
            .iter()
            .map(|(n, v)| n.len() + v.len() + 2)
            .sum::<usize>()
        + quoted_unset.iter().map(|n| n.len() + 1).sum::<usize>();
    let mut line = Zeroizing::new(String::with_capacity(size));
    line.push_str("{\"op\":\"patch-secrets\",\"set\":{");
    for (i, (name, quoted)) in quoted_set.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
        line.push(':');
        line.push_str(quoted);
    }
    line.push_str("},\"unset\":[");
    for (i, name) in quoted_unset.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
    }
    line.push_str("]}\n");
    debug_assert!(
        line.len() <= size,
        "the patch-secrets buffer was sized too small"
    );
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    out.extend_from_slice(line.as_bytes());
    Ok(out)
}

/// Encodes a `patch-secrets` request combining already-read `local` `[secrets]`
/// (plus any local `[wallet]` keypair) and `extra` `[access]` secrets with
/// `unset: []` (preserving existing agent RAM secrets and keys during
/// pre-activation health checks), or `None` when all three are empty.
pub(crate) fn encode_patch_with_local(
    local: &LocalSecrets,
    extra: &[(String, Zeroizing<String>)],
) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    use core::fmt::Write as _;
    if local.quoted_secrets.is_empty() && extra.is_empty() && local.keypair.is_none() {
        return Ok(None);
    }
    let mut quoted_extra: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(extra.len());
    for (name, value) in extra {
        let key = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_extra.push((key, json_string(value)));
    }
    let size = 64
        + local
            .quoted_secrets
            .iter()
            .chain(quoted_extra.iter())
            .map(|(n, v)| n.len() + v.len() + 2)
            .sum::<usize>()
        + local
            .keypair
            .as_ref()
            .map_or(0, |k| k.bytes().len() * 4 + 16);
    let mut line = Zeroizing::new(String::with_capacity(size));
    line.push_str("{\"op\":\"patch-secrets\",\"set\":{");
    for (i, (name, quoted)) in local
        .quoted_secrets
        .iter()
        .chain(quoted_extra.iter())
        .enumerate()
    {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
        line.push(':');
        line.push_str(quoted);
    }
    match &local.keypair {
        Some(keypair) => {
            line.push_str("},\"unset\":[],\"key\":[");
            for (i, b) in keypair.bytes().iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                let _ = write!(line, "{b}");
            }
            line.push_str("]}\n");
        }
        None => line.push_str("},\"unset\":[]}\n"),
    }
    debug_assert!(
        line.len() <= size,
        "the patch-secrets buffer was sized too small"
    );
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    out.extend_from_slice(line.as_bytes());
    Ok(Some(out))
}
