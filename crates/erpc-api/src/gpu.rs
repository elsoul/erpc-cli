// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! ERPC GPU instances: the catalogue, the account's own instances, starting
//! one, adding to its time, and ending one.
//!
//! A GPU is also listed as the hourly family `gpu` in [`crate::hourly`]. It
//! runs for the time its start gave (`30` to `1440` minutes) and ends by
//! itself; [`extend`] adds to that time while it is being set up or running.

use erpc_auth::AuthClient;
use erpc_auth::credential::Audience;
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::ApiError;
use crate::hourly::Reply;

/// The ERPC GPU catalogue: tiers, regions, Spot and On-Demand prices, launch
/// availability, presets, and TTL bounds.
pub const CATALOG_URL: &str = "https://user-api.erpc.global/v3/gpu/catalog";

/// The account's GPU instances and their state, ended ones too.
pub const STATUS_URL: &str = "https://user-api.erpc.global/v3/gpu/status";

/// Where a GPU instance is started.
pub const START_URL: &str = "https://user-api.erpc.global/v3/gpu/start-hourly";

/// Where time is added to a GPU.
pub const TTL_URL: &str = "https://user-api.erpc.global/v3/gpu/ttl";

/// Where a GPU instance is ended before its timer runs out.
pub const END_URL: &str = "https://user-api.erpc.global/v3/gpu/end-hourly";

/// The SSH public keys registered on the account.
pub const USER_SSH_URL: &str = "https://user-api.erpc.global/v3/billing/user-ssh";

/// Shortest auto-end duration user-api accepts, in minutes.
pub const MIN_MINUTES: u32 = 30;

/// Longest auto-end duration user-api accepts, in minutes (24 hours).
pub const MAX_MINUTES: u32 = 1440;

/// Largest budget cap user-api accepts, in euro cents.
pub const MAX_BUDGET_EUR_CENTS: u64 = 2_147_483_647;

/// OpenSSH key types user-api accepts for ERPC GPU instances.
pub const ALLOWED_SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

const MAX_SSH_KEY_BYTES: usize = 8192;

/// Every URL this module contacts.
pub const URLS: &[&str] = &[
    CATALOG_URL,
    STATUS_URL,
    START_URL,
    TTL_URL,
    END_URL,
    USER_SSH_URL,
];

/// Parses a mutation or status-bearing response into a [`Reply`], turning HTTP
/// `401` into [`ApiError::Unauthorized`].
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] when `status == 401`.
pub fn reply(status: u16, text: &str) -> Result<Reply, ApiError> {
    if status == 401 {
        return Err(ApiError::Unauthorized);
    }
    Ok(Reply {
        status,
        body: serde_json::from_str(text).unwrap_or(Value::Null),
    })
}

/// Reads [`CATALOG_URL`] as the signed-in account.
///
/// # Errors
///
/// As [`crate::account::read`].
pub async fn catalog(client: &AuthClient, access_token: &SecretString) -> Result<Value, ApiError> {
    crate::account::read(client, access_token, CATALOG_URL).await
}

/// Reads [`STATUS_URL`] as the signed-in account.
///
/// # Errors
///
/// As [`crate::account::read`].
pub async fn status(client: &AuthClient, access_token: &SecretString) -> Result<Value, ApiError> {
    crate::account::read(client, access_token, STATUS_URL).await
}

/// Reads [`USER_SSH_URL`] as the signed-in account.
///
/// Returned as a [`Reply`] so callers can inspect `200` key lists without
/// failing when an account shape returns `400` here and lets [`start`] decide.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] on `401`, or the transport's error.
pub async fn ssh_keys(client: &AuthClient, access_token: &SecretString) -> Result<Reply, ApiError> {
    let (status, text) = client
        .get_with_token(Audience::AuthApi, USER_SSH_URL, access_token)
        .await?;
    reply(status, &text)
}

/// GPU `id`'s row in a [`STATUS_URL`] reply.
#[must_use]
pub fn instance(reply: &Value, id: i64) -> Option<&Value> {
    reply
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|row| row.get("userGpuInstanceId").and_then(Value::as_i64) == Some(id))
}

/// The JSON [`start`] sends.
#[must_use]
pub fn start_body(
    tier: &str,
    region: &str,
    provisioning_model: &str,
    max_run_duration_minutes: u32,
    max_budget_eur_cents: Option<u64>,
) -> Value {
    let mut body = json!({
        "tier": tier,
        "region": region,
        "provisioningModel": provisioning_model,
        "maxRunDurationMinutes": max_run_duration_minutes,
    });
    if let Some(cents) = max_budget_eur_cents {
        body["maxBudgetEurCents"] = json!(cents);
    }
    body
}

/// Starts a GPU instance with `body` (from [`start_body`]) under
/// `idempotency_key`.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] for a refused session, or the transport's error.
/// A refusal user-api answers (no SSH key, no credit, no payment auth, SKU not
/// on sale) is a [`Reply`] with its HTTP status and error code.
pub async fn start(
    client: &AuthClient,
    access_token: &SecretString,
    body: &Value,
    idempotency_key: &str,
) -> Result<Reply, ApiError> {
    let bytes = serde_json::to_vec(body).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .post_with_token(
            Audience::AuthApi,
            START_URL,
            access_token,
            bytes,
            Some(idempotency_key),
        )
        .await?;
    reply(status, &text)
}

/// The JSON [`extend`] sends.
#[must_use]
pub fn extension(id: i64, additional_minutes: u32, max_budget_eur_cents: Option<u64>) -> Value {
    let mut body = json!({
        "userGpuInstanceId": id,
        "additionalMinutes": additional_minutes,
    });
    if let Some(cents) = max_budget_eur_cents {
        body["maxBudgetEurCents"] = json!(cents);
    }
    body
}

/// Adds `additional_minutes` to the time GPU `id` runs, with
/// `max_budget_eur_cents` as the most it may cost from then on when given.
/// user-api may add less than asked (the reply's `clampedAdditionalMinutes`)
/// and never lowers the budget.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] for a refused session, or the transport's
/// error. A refusal user-api answers (not running, no more time to add, a
/// budget that does not cover it) is a [`Reply`] with its status.
pub async fn extend(
    client: &AuthClient,
    access_token: &SecretString,
    id: i64,
    additional_minutes: u32,
    max_budget_eur_cents: Option<u64>,
) -> Result<Reply, ApiError> {
    let body = extension(id, additional_minutes, max_budget_eur_cents);
    let (status, text) = client
        .patch_with_token(
            Audience::AuthApi,
            TTL_URL,
            access_token,
            body.to_string().into_bytes(),
        )
        .await?;
    reply(status, &text)
}

/// The JSON [`end`] sends.
#[must_use]
pub fn end_body(id: i64) -> Value {
    json!({
        "userGpuInstanceId": id,
    })
}

/// Ends GPU instance `id` and stops hourly billing.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] for a refused session, or the transport's error.
pub async fn end(
    client: &AuthClient,
    access_token: &SecretString,
    id: i64,
) -> Result<Reply, ApiError> {
    let body = end_body(id);
    let (status, text) = client
        .post_with_token(
            Audience::AuthApi,
            END_URL,
            access_token,
            body.to_string().into_bytes(),
            None,
        )
        .await?;
    reply(status, &text)
}

/// Whether `raw` is an OpenSSH public key accepted by ERPC GPU instances
/// (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, or `ssh-rsa` with canonical
/// base64 key material of at least 16 decoded bytes).
#[must_use]
pub fn is_compatible_ssh_key(raw: &str) -> bool {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SSH_KEY_BYTES {
        return false;
    }
    let Some((key_type, rest)) = trimmed.split_once(' ') else {
        return false;
    };
    if !ALLOWED_SSH_KEY_TYPES.contains(&key_type) {
        return false;
    }
    let rest = rest.trim_start();
    let material = rest.split_once(' ').map_or(rest, |(m, _)| m);
    if !is_canonical_base64_min16(material) {
        return false;
    }
    key_type.len() + 1 + material.len() <= MAX_SSH_KEY_BYTES
}

/// Counts `(registered, compatible)` SSH keys in a `200` [`USER_SSH_URL`]
/// reply, or `None` when the body does not carry a `message` array.
#[must_use]
pub fn count_compatible_ssh_keys(body: &Value) -> Option<(usize, usize)> {
    let entries = body.get("message")?.as_array()?;
    let mut registered = 0usize;
    let mut compatible = 0usize;
    for entry in entries {
        let key = entry
            .get("publicKey")
            .or_else(|| entry.get("sshPublicKey"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !key.trim().is_empty() {
            registered += 1;
            if is_compatible_ssh_key(key) {
                compatible += 1;
            }
        }
    }
    Some((registered, compatible))
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn is_canonical_base64_min16(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return false;
    }
    if bytes[..bytes.len() - pad]
        .iter()
        .any(|&b| b64_val(b).is_none())
    {
        return false;
    }
    let decoded_len = (bytes.len() / 4) * 3 - pad;
    if decoded_len < 16 {
        return false;
    }
    // Check unused trailing bits are zero so re-encoding matches canonically.
    let last_chunk = &bytes[bytes.len() - 4..];
    match pad {
        1 => b64_val(last_chunk[2]).is_some_and(|v| v.trailing_zeros() >= 2),
        2 => b64_val(last_chunk[1]).is_some_and(|v| v.trailing_zeros() >= 4),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        URLS, count_compatible_ssh_keys, end_body, extension, instance, is_compatible_ssh_key,
        reply, start_body,
    };
    use crate::ApiError;

    #[test]
    fn every_url_is_a_place_the_session_may_go() {
        for url in URLS {
            assert!(
                erpc_auth::allowlist::ensure_token_destination(
                    erpc_auth::credential::Audience::AuthApi,
                    url
                )
                .is_ok(),
                "{url}"
            );
            assert!(
                erpc_core::endpoints::ensure_service_url(url).is_ok(),
                "{url}"
            );
        }
    }

    #[test]
    fn a_start_body_includes_budget_only_when_given() {
        assert_eq!(
            start_body("l4_24gb", "europe", "spot", 120, None),
            json!({
                "tier": "l4_24gb",
                "region": "europe",
                "provisioningModel": "spot",
                "maxRunDurationMinutes": 120,
            })
        );
        assert_eq!(
            start_body("a100_40gb", "us", "on_demand", 60, Some(600)),
            json!({
                "tier": "a100_40gb",
                "region": "us",
                "provisioningModel": "on_demand",
                "maxRunDurationMinutes": 60,
                "maxBudgetEurCents": 600,
            })
        );
        assert_eq!(end_body(101), json!({ "userGpuInstanceId": 101 }));
    }

    #[test]
    fn an_extension_names_the_gpu_and_raises_the_budget_only_when_asked() {
        assert_eq!(
            extension(101, 60, None),
            json!({ "userGpuInstanceId": 101, "additionalMinutes": 60 })
        );
        assert_eq!(
            extension(101, 60, Some(400)),
            json!({ "userGpuInstanceId": 101, "additionalMinutes": 60, "maxBudgetEurCents": 400 })
        );
    }

    #[test]
    fn a_gpu_is_found_by_its_own_id() {
        let body = json!({ "data": [
            { "userGpuInstanceId": 100, "status": "terminated" },
            { "userGpuInstanceId": 101, "status": "active" },
        ] });
        assert_eq!(
            instance(&body, 101).and_then(|row| row.get("status")),
            Some(&json!("active"))
        );
        assert_eq!(instance(&body, 7), None);
    }

    #[test]
    fn reply_turns_401_into_unauthorized_and_keeps_structured_refusals() {
        assert!(matches!(reply(401, "{}"), Err(ApiError::Unauthorized)));
        let refused = reply(
            409,
            r#"{"success":false,"code":"GPU_BUDGET_CAP_EXCEEDED","message":"raise cap"}"#,
        )
        .expect("a structured refusal");
        assert_eq!(refused.status, 409);
        assert_eq!(refused.body["code"], json!("GPU_BUDGET_CAP_EXCEEDED"));
    }

    #[test]
    fn ssh_key_compatibility_matches_user_api_rules() {
        let ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev@mac";
        assert!(is_compatible_ssh_key(ed25519));
        // Unsupported type (FIDO security-key OpenSSH format).
        let sk = "sk-ssh-ed25519@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        assert!(!is_compatible_ssh_key(sk));
        // Short (<16 decoded bytes) base64 material is rejected.
        assert!(!is_compatible_ssh_key("ssh-ed25519 QUFBQQ=="));
        // Non-canonical trailing base64 bits are rejected.
        assert!(!is_compatible_ssh_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA===="
        ));
        // Control characters are rejected.
        assert!(!is_compatible_ssh_key(&format!("{ed25519}\ninjected")));

        let list = json!({
            "success": true,
            "message": [
                { "name": "fido", "publicKey": sk },
                { "name": "laptop", "publicKey": ed25519 },
            ]
        });
        assert_eq!(count_compatible_ssh_keys(&list), Some((2, 1)));
        assert_eq!(
            count_compatible_ssh_keys(&json!({ "success": true, "message": [] })),
            Some((0, 0))
        );
        assert_eq!(
            count_compatible_ssh_keys(&json!({ "success": false })),
            None
        );
    }
}
