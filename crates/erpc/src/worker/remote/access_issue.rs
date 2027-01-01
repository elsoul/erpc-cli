// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::unlock_payload::ACCESS_SECRET_KEYS;
use super::{
    AccessPolicy, AccessTarget, Account, App, CliError, EnvDetail, IssuedAccess, Manifest,
    ResolvedAccess, Value, WorkerError, Zeroizing, account,
};

/// Computes `(set, unset)` secret pairs for `issued` against `m.secrets`
/// (whose operator-managed keys are never removed or overwritten).
///
/// `ANTHROPIC_BASE_URL` and `SOLANA_RPC_ENDPOINT` are always emitted into `set`
/// when their capability is enabled (unless managed in `m.secrets`): per-release
/// `[vars]` overrides take precedence via `Launch.vars` / `Launch.secrets`,
/// keeping the minted default in agent RAM for rollback to an earlier release.
pub(crate) fn issued_access_secrets(
    m: &Manifest,
    issued: Option<&IssuedAccess>,
) -> (Vec<(String, Zeroizing<String>)>, Vec<&'static str>) {
    let retain_non_user = |keys: &[&'static str]| -> Vec<&'static str> {
        keys.iter()
            .copied()
            .filter(|k| !m.secrets.contains_key(*k))
            .collect()
    };
    let Some(issued) = issued else {
        return (Vec::new(), retain_non_user(&ACCESS_SECRET_KEYS));
    };
    let mut set = Vec::new();
    let mut unset = Vec::new();
    match &issued.ai {
        Some(ai) => {
            if !m.secrets.contains_key("ANTHROPIC_AUTH_TOKEN") {
                set.push(("ANTHROPIC_AUTH_TOKEN".to_owned(), ai.token.clone()));
            }
            if !m.secrets.contains_key("ERPC_AI_TOKEN") {
                set.push(("ERPC_AI_TOKEN".to_owned(), ai.token.clone()));
            }
            if !m.secrets.contains_key("ANTHROPIC_BASE_URL") {
                set.push((
                    "ANTHROPIC_BASE_URL".to_owned(),
                    Zeroizing::new(ai.base_url.clone()),
                ));
            }
        }
        None => {
            unset.extend([
                "ANTHROPIC_AUTH_TOKEN",
                "ERPC_AI_TOKEN",
                "ANTHROPIC_BASE_URL",
            ]);
        }
    }
    match &issued.rpc {
        Some(rpc) => {
            if !m.secrets.contains_key("ERPC_API_KEY") {
                set.push(("ERPC_API_KEY".to_owned(), rpc.api_key.clone()));
            }
            if !m.secrets.contains_key("SOLANA_RPC_ENDPOINT") {
                set.push((
                    "SOLANA_RPC_ENDPOINT".to_owned(),
                    rpc.solana_rpc_endpoint.clone(),
                ));
            }
        }
        None => {
            unset.extend(["ERPC_API_KEY", "SOLANA_RPC_ENDPOINT"]);
        }
    }
    unset.retain(|k| !m.secrets.contains_key(*k));
    (set, unset)
}

/// Resolves [`AccessTarget`] from `record`: `AccessTarget::Server` when an
/// active server is attached, else `AccessTarget::SelfHosted`.
pub(crate) fn access_target(record: &EnvDetail) -> AccessTarget {
    match record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active)
    {
        Some(server) => AccessTarget::Server {
            server_id: server.id.clone(),
        },
        None => AccessTarget::SelfHosted,
    }
}

/// Converts a stored [`AccessPolicy`] into an effective [`ResolvedAccess`].
pub(crate) fn resolved_of_policy(policy: &AccessPolicy) -> Option<ResolvedAccess> {
    if !policy.ai && !policy.rpc {
        return None;
    }
    Some(ResolvedAccess {
        ai: policy.ai,
        ai_monthly_cap_tokens: if policy.ai {
            policy.ai_monthly_cap_tokens
        } else {
            None
        },
        rpc: policy.rpc,
    })
}

/// Mints `[access]` credentials, retrying `WorkerDeployInProgress` and
/// `RateLimited` up to 3 attempts using `retry_after()`.
pub(crate) async fn issue_access_waiting(
    api: &impl Account,
    app: &App,
    name: &str,
    target: &AccessTarget,
) -> Result<IssuedAccess, CliError> {
    const TRIES: u32 = 3;
    let mut tries = 0;
    loop {
        tries += 1;
        match api.issue_access(name, &app.env, target).await {
            Ok(issued) => return Ok(issued),
            Err(WorkerError::Refused(r))
                if matches!(
                    r.code,
                    Some(account::Code::WorkerDeployInProgress | account::Code::RateLimited)
                ) && tries < TRIES =>
            {
                let wait = r.retry_after().unwrap_or(6).min(30);
                if wait > 0 {
                    tokio::time::sleep(core::time::Duration::from_secs(wait)).await;
                }
            }
            Err(e) => return Err(crate::worker::account::worker_error(name, app, &e)),
        }
    }
}

/// Whether the running `erpc-worker-agent` already holds the operator's
/// `[wallet]` key matching `wallet.pubkey` (if any) and every user-defined
/// `[secrets]` entry in `m`.
pub(crate) fn agent_holds_user_secrets(m: &Manifest, status: &Value) -> bool {
    if status.get("ok").and_then(Value::as_bool) == Some(false) || !status["agent"].is_object() {
        return false;
    }
    if let Some(wallet) = &m.wallet {
        let Some(expected_pk) = wallet.pubkey.as_deref() else {
            return false;
        };
        let holds_pk = status["agent"]["held_pubkeys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|pk| pk == expected_pk);
        if !holds_pk {
            return false;
        }
    }
    let held: std::collections::BTreeSet<&str> = status["agent"]["secrets_held"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    m.secrets.keys().all(|name| held.contains(name.as_str()))
}

/// Whether `status` indicates the worker is locked for `m` and `access`
/// (missing its trading key, any user `[secrets]` entry, or any required
/// `[access]` secret).
pub(crate) fn status_is_locked(
    m: &Manifest,
    access: Option<&ResolvedAccess>,
    status: &Value,
) -> bool {
    if status.get("ok").and_then(Value::as_bool) == Some(false) || !status["agent"].is_object() {
        return true;
    }
    if status["agent"]["state"].as_str() == Some("locked") {
        return true;
    }
    if !agent_holds_user_secrets(m, status) {
        return true;
    }
    let held: std::collections::BTreeSet<&str> = status["agent"]["secrets_held"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if let Some(access) = access {
        if access.ai && (!held.contains("ANTHROPIC_AUTH_TOKEN") || !held.contains("ERPC_AI_TOKEN"))
        {
            return true;
        }
        if access.rpc && !held.contains("ERPC_API_KEY") {
            return true;
        }
    }
    false
}

/// `value` as a JSON string, in a buffer sized for the longest it can be
/// (every character escaped as `\u00XX`), so that it never grows and
/// leaves an unwiped copy behind.
pub(super) fn json_string(value: &str) -> Zeroizing<String> {
    use core::fmt::Write as _;
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 6 + 2));
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
