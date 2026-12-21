// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! ERPC Runner: the account overview and per-minute rate catalogue, recent
//! ephemeral GitHub Actions runner executions, secretless GitHub Device Flow
//! installation verification, and linking or unlinking GitHub App
//! installations.
//!
//! Every route here lives under `https://user-api.erpc.global/v3/runner/` and
//! accepts the device-grant session `erpc login` stores (or a browser
//! session); an account access token (`erpcat_`) is refused with HTTP `403`
//! `access_token_not_allowed`.

use erpc_auth::AuthClient;
use erpc_auth::credential::Audience;
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::ApiError;
use crate::hourly::Reply;

/// Account ERPC Runner overview: trust tier, limits, credit balance, 24-hour
/// usage, linked GitHub App installations, and machine-size rate catalogue.
pub const OVERVIEW_URL: &str = "https://user-api.erpc.global/v3/runner/overview";

/// Recent ERPC Runner executions for the signed-in account, newest first.
pub const RUNS_URL: &str = "https://user-api.erpc.global/v3/runner/runs";

/// Starts a secretless GitHub Device Flow session for the ERPC Runner GitHub
/// App.
pub const DEVICE_START_URL: &str = "https://user-api.erpc.global/v3/runner/github-device/start";

/// Polls a sealed GitHub Device Flow session and returns a short-lived
/// verification ticket listing authorized GitHub App installations.
pub const DEVICE_POLL_URL: &str = "https://user-api.erpc.global/v3/runner/github-device/poll";

/// Links one verified GitHub App installation to the signed-in ERPC account.
pub const LINK_URL: &str = "https://user-api.erpc.global/v3/runner/installations/link";

/// Base URL under which a linked GitHub App installation is unlinked by ID
/// (`DELETE /v3/runner/installations/{installationId}`).
pub const INSTALLATIONS_URL: &str = "https://user-api.erpc.global/v3/runner/installations";

/// Default GitHub App installation page when an older overview reply omits
/// `githubAppInstallUrl`.
pub const DEFAULT_GITHUB_APP_INSTALL_URL: &str = "https://github.com/apps/erpc-runner";

/// Maximum rows one `GET /v3/runner/runs` page accepts (`1..=100`).
pub const MAX_RUNS_LIMIT: u32 = 100;

/// Largest run ID and keyset `cursor` value `user-api` accepts (`2^31 - 1`).
pub const MAX_RUN_ID: u32 = 2_147_483_647;

/// Largest GitHub App installation ID `user-api` accepts (`2^53 - 1`,
/// `Number.MAX_SAFE_INTEGER`).
pub const MAX_INSTALLATION_ID: u64 = 9_007_199_254_740_991;

/// Shortest and longest sealed token length `user-api` accepts for
/// `deviceSessionToken` and `verificationTicket`.
const MIN_TICKET_BYTES: usize = 16;
const MAX_TICKET_BYTES: usize = 4096;

/// Every static URL this module contacts.
pub const URLS: &[&str] = &[
    OVERVIEW_URL,
    RUNS_URL,
    DEVICE_START_URL,
    DEVICE_POLL_URL,
    LINK_URL,
    INSTALLATIONS_URL,
];

/// Parses an HTTP reply into [`Reply`], turning session-refusal statuses into
/// [`ApiError::Unauthorized`] while preserving business `403` refusals such as
/// `invalid_verification_ticket` and `installation_not_verified`.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] when `status == 401`, or when `status ==
/// 403` came from the auth middleware (`access_token_not_allowed` or an
/// unpermitted device client) rather than a route-level verification check.
pub fn reply(status: u16, text: &str) -> Result<Reply, ApiError> {
    if status == 401 {
        return Err(ApiError::Unauthorized);
    }
    let body = serde_json::from_str(text).unwrap_or(Value::Null);
    if status == 403 && is_auth_middleware_403(&body) {
        return Err(ApiError::Unauthorized);
    }
    Ok(Reply { status, body })
}

fn is_auth_middleware_403(body: &Value) -> bool {
    let code = body.get("code").and_then(Value::as_str).unwrap_or_default();
    if matches!(
        code,
        "invalid_verification_ticket" | "installation_not_verified"
    ) {
        return false;
    }
    if code == "access_token_not_allowed" {
        return true;
    }
    let msg = body
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    msg.contains("device sign-in") || msg.contains("access token")
}

/// Builds a checked `GET /v3/runner/runs` URL for `limit` and `cursor`.
///
/// # Errors
///
/// Returns [`ApiError::Malformed`] when `limit` is outside
/// `1..=MAX_RUNS_LIMIT`, `cursor` is outside `1..=MAX_RUN_ID`, or the constructed
/// URL fails [`erpc_core::endpoints::ensure_service_url`].
pub fn runs_url(limit: Option<u32>, cursor: Option<u32>) -> Result<String, ApiError> {
    let mut params = Vec::with_capacity(2);
    if let Some(limit) = limit {
        if !(1..=MAX_RUNS_LIMIT).contains(&limit) {
            return Err(ApiError::Malformed(format!(
                "runner runs limit {limit} is outside 1..={MAX_RUNS_LIMIT}"
            )));
        }
        params.push(format!("limit={limit}"));
    }
    if let Some(cursor) = cursor {
        if !(1..=MAX_RUN_ID).contains(&cursor) {
            return Err(ApiError::Malformed(format!(
                "runner runs cursor {cursor} is outside 1..={MAX_RUN_ID}"
            )));
        }
        params.push(format!("cursor={cursor}"));
    }
    let url = if params.is_empty() {
        RUNS_URL.to_owned()
    } else {
        format!("{RUNS_URL}?{}", params.join("&"))
    };
    erpc_core::endpoints::ensure_service_url(&url)
        .map_err(|e| ApiError::Malformed(e.to_string()))?;
    Ok(url)
}

/// Builds a checked `DELETE /v3/runner/installations/{installationId}` URL.
///
/// # Errors
///
/// Returns [`ApiError::Malformed`] when `installation_id` is outside
/// `1..=MAX_INSTALLATION_ID` or the constructed URL fails
/// [`erpc_core::endpoints::ensure_service_url`].
pub fn installation_url(installation_id: u64) -> Result<String, ApiError> {
    if !(1..=MAX_INSTALLATION_ID).contains(&installation_id) {
        return Err(ApiError::Malformed(format!(
            "installation id {installation_id} is outside 1..={MAX_INSTALLATION_ID}"
        )));
    }
    let url = format!("{INSTALLATIONS_URL}/{installation_id}");
    erpc_core::endpoints::ensure_service_url(&url)
        .map_err(|e| ApiError::Malformed(e.to_string()))?;
    Ok(url)
}

fn check_ticket<'a>(value: &'a str, name: &str) -> Result<&'a str, ApiError> {
    if value.chars().any(char::is_control) {
        return Err(ApiError::Malformed(format!(
            "{name} contains a control character"
        )));
    }
    let trimmed = value.trim();
    if !(MIN_TICKET_BYTES..=MAX_TICKET_BYTES).contains(&trimmed.len())
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(ApiError::Malformed(format!(
            "{name} length is outside {MIN_TICKET_BYTES}..={MAX_TICKET_BYTES}"
        )));
    }
    Ok(trimmed)
}

fn sanitize_one_line(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !crate::reorders(*c))
        .take(240)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn parse_get_reply(status: u16, text: &str) -> Result<Value, ApiError> {
    if status == 200 {
        return serde_json::from_str(text).map_err(|e| ApiError::Malformed(e.to_string()));
    }
    if status == 401 {
        return Err(ApiError::Unauthorized);
    }
    let body = serde_json::from_str(text).unwrap_or(Value::Null);
    if status == 403 && is_auth_middleware_403(&body) {
        return Err(ApiError::Unauthorized);
    }
    if status == 404 {
        return Err(ApiError::NoAccount);
    }
    let msg = body
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let code = body.get("code").and_then(Value::as_str).unwrap_or_default();
    let cleaned = match (sanitize_one_line(msg), sanitize_one_line(code)) {
        (m, c) if !m.is_empty() && !c.is_empty() => format!("{m} ({c})"),
        (m, _) if !m.is_empty() => m,
        (_, c) if !c.is_empty() => c,
        _ => String::new(),
    };
    if cleaned.is_empty() {
        Err(ApiError::Status(status))
    } else {
        Err(ApiError::Refused {
            status,
            message: cleaned,
        })
    }
}

async fn read_json(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
) -> Result<Value, ApiError> {
    let (status, text) = client
        .get_with_token(Audience::AuthApi, url, access_token)
        .await?;
    parse_get_reply(status, &text)
}

/// Reads [`OVERVIEW_URL`] as the signed-in account.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] for a refused session, [`ApiError::NoAccount`] on
/// `404`, [`ApiError::Refused`] (or [`ApiError::Status`]) on another non-200
/// status, or transport/parse errors.
pub async fn overview(client: &AuthClient, access_token: &SecretString) -> Result<Value, ApiError> {
    read_json(client, access_token, OVERVIEW_URL).await
}

/// Reads one page of [`RUNS_URL`] as the signed-in account.
///
/// # Errors
///
/// As [`overview`], or [`ApiError::Malformed`] when `limit` or `cursor` is out
/// of bounds.
pub async fn runs(
    client: &AuthClient,
    access_token: &SecretString,
    limit: Option<u32>,
    cursor: Option<u32>,
) -> Result<Value, ApiError> {
    let url = runs_url(limit, cursor)?;
    read_json(client, access_token, &url).await
}

/// Looks up one runner execution `id` (`1..=MAX_RUN_ID`) using the keyset
/// cursor (`id < cursor`, newest first) in a single single-row read.
///
/// # Errors
///
/// As [`runs`].
pub async fn run_by_id(
    client: &AuthClient,
    access_token: &SecretString,
    id: u32,
) -> Result<Option<Value>, ApiError> {
    if !(1..=MAX_RUN_ID).contains(&id) {
        return Err(ApiError::Malformed(format!(
            "runner run id {id} is outside 1..={MAX_RUN_ID}"
        )));
    }
    let cursor = id.checked_add(1).filter(|c| *c <= MAX_RUN_ID);
    let page = runs(client, access_token, Some(1), cursor).await?;
    Ok(extract_run(&page, id))
}

/// Extracts run `id` from a [`RUNS_URL`] reply payload.
#[must_use]
pub fn extract_run(page: &Value, id: u32) -> Option<Value> {
    page.get("data")
        .and_then(|d| d.get("items"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|row| row.get("id").and_then(Value::as_u64) == Some(u64::from(id)))
        .cloned()
}

/// Starts a secretless GitHub Device Flow verification session at
/// [`DEVICE_START_URL`].
///
/// # Errors
///
/// [`ApiError::Unauthorized`] when the session is refused, or the transport's
/// error. Structured `503` refusals (`device_flow_disabled`,
/// `github_unavailable`) return inside [`Reply`] so callers can render their
/// specific guidance.
pub async fn start_github_device(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<Reply, ApiError> {
    let bytes = serde_json::to_vec(&json!({})).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .post_with_token(
            Audience::AuthApi,
            DEVICE_START_URL,
            access_token,
            bytes,
            None,
        )
        .await?;
    reply(status, &text)
}

/// Polls [`DEVICE_POLL_URL`] with the sealed `device_session_token` from
/// [`start_github_device`].
///
/// # Errors
///
/// [`ApiError::Unauthorized`] when the session is refused,
/// [`ApiError::Malformed`] when `device_session_token` is malformed, or the
/// transport's error.
pub async fn poll_github_device(
    client: &AuthClient,
    access_token: &SecretString,
    device_session_token: &str,
) -> Result<Reply, ApiError> {
    let token = check_ticket(device_session_token, "deviceSessionToken")?;
    let body = json!({ "deviceSessionToken": token });
    let bytes = serde_json::to_vec(&body).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .post_with_token(
            Audience::AuthApi,
            DEVICE_POLL_URL,
            access_token,
            bytes,
            None,
        )
        .await?;
    reply(status, &text)
}

/// Links `installation_id` to the signed-in ERPC account using the 10-minute
/// `verification_ticket` from an `authorized` [`poll_github_device`] response.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] when the session is refused,
/// [`ApiError::Malformed`] when `installation_id` or `verification_ticket` is
/// out of range, or the transport's error.
pub async fn link_installation(
    client: &AuthClient,
    access_token: &SecretString,
    installation_id: u64,
    verification_ticket: &str,
) -> Result<Reply, ApiError> {
    if !(1..=MAX_INSTALLATION_ID).contains(&installation_id) {
        return Err(ApiError::Malformed(format!(
            "installation id {installation_id} is outside 1..={MAX_INSTALLATION_ID}"
        )));
    }
    let ticket = check_ticket(verification_ticket, "verificationTicket")?;
    let body = json!({
        "installationId": installation_id,
        "verificationTicket": ticket,
    });
    let bytes = serde_json::to_vec(&body).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .post_with_token(Audience::AuthApi, LINK_URL, access_token, bytes, None)
        .await?;
    reply(status, &text)
}

/// Unlinks `installation_id` from the signed-in ERPC account.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] when the session is refused,
/// [`ApiError::Malformed`] when `installation_id` is out of range, or the
/// transport's error.
pub async fn unlink_installation(
    client: &AuthClient,
    access_token: &SecretString,
    installation_id: u64,
) -> Result<Reply, ApiError> {
    let url = installation_url(installation_id)?;
    let (status, text) = client
        .delete_with_token(Audience::AuthApi, &url, access_token, None)
        .await?;
    reply(status, &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_runner_endpoint_is_declared_and_permitted_for_auth_api_tokens() {
        for url in URLS {
            assert!(
                erpc_core::endpoints::ensure_service_url(url).is_ok(),
                "{url} is not declared in erpc-core::endpoints"
            );
            assert!(
                erpc_auth::allowlist::ensure_token_destination(Audience::AuthApi, url).is_ok(),
                "{url} is not permitted for AuthApi tokens"
            );
        }
        assert!(
            erpc_core::endpoints::ensure_service_url(DEFAULT_GITHUB_APP_INSTALL_URL).is_ok(),
            "{DEFAULT_GITHUB_APP_INSTALL_URL} is not declared in erpc-core::endpoints"
        );
    }

    #[test]
    fn runs_url_validates_bounds_and_encodes_query_parameters() {
        assert_eq!(runs_url(None, None).expect("bare"), RUNS_URL);
        assert_eq!(
            runs_url(Some(20), None).expect("limit"),
            "https://user-api.erpc.global/v3/runner/runs?limit=20"
        );
        assert_eq!(
            runs_url(Some(1), Some(42)).expect("limit and cursor"),
            "https://user-api.erpc.global/v3/runner/runs?limit=1&cursor=42"
        );
        assert!(runs_url(Some(0), None).is_err());
        assert!(runs_url(Some(101), None).is_err());
        assert!(runs_url(None, Some(0)).is_err());
        assert!(runs_url(None, Some(MAX_RUN_ID + 1)).is_err());
    }

    #[test]
    fn installation_url_validates_positive_safe_integer_bounds() {
        let url = installation_url(123_996_215).expect("valid id");
        assert_eq!(
            url,
            "https://user-api.erpc.global/v3/runner/installations/123996215"
        );
        assert!(erpc_auth::allowlist::ensure_token_destination(Audience::AuthApi, &url).is_ok());
        assert!(installation_url(0).is_err());
        assert!(installation_url(MAX_INSTALLATION_ID + 1).is_err());
    }

    #[test]
    fn reply_distinguishes_auth_middleware_refusals_from_verification_ticket_403s() {
        assert!(matches!(reply(401, "{}"), Err(ApiError::Unauthorized)));
        assert!(matches!(
            reply(
                403,
                r#"{"success":false,"code":"access_token_not_allowed","message":"Account access tokens cannot call this route."}"#
            ),
            Err(ApiError::Unauthorized)
        ));
        assert!(matches!(
            reply(
                403,
                r#"{"success":false,"message":"This device sign-in cannot call this route."}"#
            ),
            Err(ApiError::Unauthorized)
        ));
        let ticket_refusal = reply(
            403,
            r#"{"success":false,"code":"installation_not_verified","message":"Not authorized."}"#,
        )
        .expect("route-level 403 stays a structured reply");
        assert_eq!(ticket_refusal.status, 403);
        assert_eq!(
            ticket_refusal.body["code"],
            json!("installation_not_verified")
        );
    }

    #[test]
    fn extract_run_matches_exact_run_id() {
        let page = json!({
            "success": true,
            "message": "ok",
            "data": {
                "items": [
                    { "id": 15, "status": "done", "priceId": "erpc-2cpu" },
                    { "id": 14, "status": "running", "priceId": "erpc-4cpu" }
                ],
                "nextCursor": 14
            }
        });
        assert_eq!(
            extract_run(&page, 15).and_then(|r| r.get("status").cloned()),
            Some(json!("done"))
        );
        assert_eq!(extract_run(&page, 99), None);
    }

    #[test]
    fn check_ticket_rejects_short_oversized_or_control_char_tokens() {
        assert_eq!(
            check_ticket("  abcdefghijklmnop  ", "ticket").expect("valid"),
            "abcdefghijklmnop"
        );
        assert!(check_ticket("short", "ticket").is_err());
        assert!(check_ticket(&"a".repeat(MAX_TICKET_BYTES + 1), "ticket").is_err());
        assert!(check_ticket("abcdefghijklmnop\n", "ticket").is_err());
    }

    #[test]
    fn parse_get_reply_maps_404_to_no_account_and_preserves_refusal_reasons() {
        let ok = parse_get_reply(200, r#"{"success":true,"data":{}}"#).expect("200");
        assert_eq!(ok["success"], json!(true));
        assert!(matches!(
            parse_get_reply(200, "<!DOCTYPE html>"),
            Err(ApiError::Malformed(_))
        ));
        assert!(matches!(
            parse_get_reply(401, "{}"),
            Err(ApiError::Unauthorized)
        ));
        assert!(matches!(
            parse_get_reply(
                403,
                r#"{"success":false,"code":"access_token_not_allowed","message":"no"}"#
            ),
            Err(ApiError::Unauthorized)
        ));
        assert!(matches!(
            parse_get_reply(
                404,
                r#"{"success":false,"code":"user_not_found","message":"Account not found"}"#
            ),
            Err(ApiError::NoAccount)
        ));
        match parse_get_reply(
            503,
            r#"{"success":false,"code":"runner_unavailable","message":"Service temporarily unavailable"}"#,
        ) {
            Err(ApiError::Refused { status, message }) => {
                assert_eq!(status, 503);
                assert_eq!(
                    message,
                    "Service temporarily unavailable (runner_unavailable)"
                );
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }
}
