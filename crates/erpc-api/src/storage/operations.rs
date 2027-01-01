// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ACCESS_KEYS_URL, AccessKey, ApiError, Audience, AuthClient, Cadence, END_PLAN_URL,
    NewAccessKey, Permission, START_PLAN_URL, SecretString, StorageError, UPGRADE_PLAN_URL, Value,
    json,
};

/// Makes a storage access key.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused, and
/// [`ApiError::Malformed`] when the reply has no secret.
pub async fn create_access_key(
    client: &AuthClient,
    access_token: &SecretString,
    label: Option<&str>,
    permission: Permission,
) -> Result<NewAccessKey, StorageError> {
    let mut body = json!({ "permission": permission.as_str() });
    if let Some(label) = label {
        body["label"] = json!(label);
    }
    let value = post(client, access_token, ACCESS_KEYS_URL, &body, None).await?;
    parse_new_key(value)
}

/// Revokes the storage access key `id`. Revoking one already revoked is
/// not an error.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn revoke_access_key(
    client: &AuthClient,
    access_token: &SecretString,
    id: u64,
) -> Result<(), StorageError> {
    let url = format!("{ACCESS_KEYS_URL}/{id}");
    let (status, text) = client
        .delete_with_token(Audience::AuthApi, &url, access_token, None)
        .await
        .map_err(ApiError::from)?;
    classify(status, &text).map(drop)
}

/// Starts a plan of `units` × 5 GB, paid from ERPC Credit: the first
/// period is debited at once, the next ones when they fall due.
///
/// user-api takes no idempotency key here. A second start while the first
/// is under way, or once a plan is held, is refused with 409, so sending
/// it again does not buy twice.
///
/// # Errors
///
/// [`StorageError::InsufficientCredit`], [`StorageError::PlanExists`], and
/// [`StorageError`] when the request fails or is refused otherwise.
pub async fn start_plan(
    client: &AuthClient,
    access_token: &SecretString,
    units: u32,
    cadence: Cadence,
    region: Option<&str>,
) -> Result<Value, StorageError> {
    let mut body = json!({ "units": units, "cadence": cadence.as_str() });
    if let Some(region) = region {
        body["region"] = json!(region);
    }
    post(client, access_token, START_PLAN_URL, &body, None).await
}

/// Ends the plan paid from ERPC Credit with `user_product_id`.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn end_plan(
    client: &AuthClient,
    access_token: &SecretString,
    user_product_id: u64,
) -> Result<Value, StorageError> {
    let body = json!({ "userProductId": user_product_id });
    post(client, access_token, END_PLAN_URL, &body, None).await
}

/// Changes the plan held to `units` × 5 GB. Only a plan paid by card can
/// be resized; one paid from ERPC Credit answers 409.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn upgrade_plan(
    client: &AuthClient,
    access_token: &SecretString,
    units: u32,
) -> Result<Value, StorageError> {
    let body = json!({ "quantity": units });
    post(client, access_token, UPGRADE_PLAN_URL, &body, None).await
}

pub(super) async fn get(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
) -> Result<Value, StorageError> {
    let (status, text) = client
        .get_with_token(Audience::AuthApi, url, access_token)
        .await
        .map_err(ApiError::from)?;
    classify(status, &text)
}

pub(super) async fn post(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    body: &Value,
    idempotency_key: Option<&str>,
) -> Result<Value, StorageError> {
    let (status, text) = client
        .post_with_token(
            Audience::AuthApi,
            url,
            access_token,
            encode(body)?,
            idempotency_key,
        )
        .await
        .map_err(ApiError::from)?;
    classify(status, &text)
}

pub(super) fn encode(body: &Value) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(body).map_err(|e| ApiError::Malformed(e.to_string()).into())
}

/// `url` with each present value of `query` after it, percent-encoded, so a
/// path with spaces, `&` or `#` stays one value.
pub(super) fn with_query(
    url: &str,
    query: &[(&str, Option<&str>)],
) -> Result<String, StorageError> {
    let mut parsed = reqwest::Url::parse(url).map_err(|e| ApiError::Malformed(e.to_string()))?;
    {
        let mut pairs = parsed.query_pairs_mut();
        for (name, value) in query {
            if let Some(value) = value {
                pairs.append_pair(name, value);
            }
        }
    }
    let mut out = String::from(parsed);
    if out.ends_with('?') {
        out.pop();
    }
    Ok(out)
}

/// Turns a reply into its body, or the error it stands for.
pub(super) fn classify(status: u16, text: &str) -> Result<Value, StorageError> {
    let body: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        return Ok(body);
    }
    let code = body.get("code").and_then(Value::as_str).unwrap_or_default();
    let message = message_of(&body);
    match (status, code) {
        (401, _) => Err(ApiError::Unauthorized.into()),
        (429, "storage_operation_budget_exhausted") => Err(StorageError::BudgetExhausted {
            budget: string_of(&body, "budget"),
            used: number_of(&body, "used"),
            limit: number_of(&body, "limit"),
            resets_at: string_of(&body, "resetsAt"),
        }),
        (429, "storage_sync_throttled") => Err(StorageError::SyncThrottled {
            retry_after_seconds: number_of(&body, "retryAfterSeconds"),
        }),
        (400, "PAYMENT_AUTH_REQUIRED") => Err(StorageError::PaymentAuthRequired(
            message.unwrap_or_else(|| "the one-time card authentication is not done".to_owned()),
        )),
        (400, _)
            if message
                .as_deref()
                .is_some_and(|m| m.contains("card authentication")) =>
        {
            Err(StorageError::PaymentAuthRequired(
                message.unwrap_or_default(),
            ))
        }
        (402, _) => Err(StorageError::InsufficientCredit(message.unwrap_or_else(
            || "there is not enough ERPC Credit for this plan".to_owned(),
        ))),
        (409, "STORAGE_SUBSCRIPTION_EXISTS") => {
            Err(StorageError::PlanExists(message.unwrap_or_else(|| {
                "this account already has a storage plan".to_owned()
            })))
        }
        (403, _)
            if message
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains("subscription")) =>
        {
            Err(StorageError::NoPlan(message.unwrap_or_default()))
        }
        (status, _) => Err(match message {
            Some(message) => ApiError::Refused { status, message },
            None => ApiError::Status(status),
        }
        .into()),
    }
}

/// The server's message, cut to one printable line.
pub(super) fn message_of(body: &Value) -> Option<String> {
    let text = body
        .get("message")
        .or_else(|| body.get("error"))
        .and_then(Value::as_str)?;
    let line: String = text
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect();
    (!line.is_empty()).then_some(line)
}

pub(super) fn string_of(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

pub(super) fn number_of(body: &Value, key: &str) -> u64 {
    body.get(key).and_then(Value::as_u64).unwrap_or_default()
}

pub(super) fn parse_new_key(value: Value) -> Result<NewAccessKey, StorageError> {
    let object = value.get("data").cloned().unwrap_or(value);
    let secret = object
        .get("secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| SecretString::from(s.to_owned()))
        .ok_or_else(|| ApiError::Malformed("the new key came back without its secret".into()))?;
    let mut shown = object;
    if let Some(map) = shown.as_object_mut() {
        map.remove("secret");
        map.remove("resticUrl");
    }
    let key: AccessKey =
        serde_json::from_value(shown).map_err(|e| ApiError::Malformed(e.to_string()))?;
    if key.access_key_id.is_empty() {
        return Err(ApiError::Malformed("the new key came back without its id".into()).into());
    }
    Ok(NewAccessKey { key, secret })
}
