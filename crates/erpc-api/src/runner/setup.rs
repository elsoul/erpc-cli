// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, Audience, AuthClient, DEVICE_POLL_URL, DEVICE_START_URL, LINK_URL,
    MAX_INSTALLATION_ID, MAX_RUN_ID, Reply, SecretString, Value, check_ticket, installation_url,
    json, read_json, reply, runs_url,
};

/// Reads one page of [`RUNS_URL`](super::RUNS_URL) as the signed-in account.
///
/// # Errors
///
/// As [`overview`](super::overview), or [`ApiError::Malformed`] when `limit` or `cursor` is out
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

/// Extracts run `id` from a [`RUNS_URL`](super::RUNS_URL) reply payload.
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
