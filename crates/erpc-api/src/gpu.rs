// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! ERPC GPU instances: the account's own, and making one run longer.
//!
//! A GPU is started and ended as the hourly family `gpu` (see
//! [`crate::hourly`]). It runs for the time its start gave and ends by
//! itself; [`extend`] adds to that time while it is being set up or running.

use erpc_auth::AuthClient;
use erpc_auth::credential::Audience;
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::ApiError;
use crate::hourly::Reply;

/// The account's GPU instances and their state, ended ones too.
pub const STATUS_URL: &str = "https://user-api.erpc.global/v3/gpu/status";

/// Where time is added to a GPU.
pub const TTL_URL: &str = "https://user-api.erpc.global/v3/gpu/ttl";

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
    if status == 401 {
        return Err(ApiError::Unauthorized);
    }
    Ok(Reply {
        status,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{STATUS_URL, TTL_URL, extension, instance};

    #[test]
    fn every_url_is_a_place_the_session_may_go() {
        for url in [STATUS_URL, TTL_URL] {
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
        let reply = json!({ "data": [
            { "userGpuInstanceId": 100, "status": "terminated" },
            { "userGpuInstanceId": 101, "status": "active" },
        ] });
        assert_eq!(
            instance(&reply, 101).and_then(|row| row.get("status")),
            Some(&json!("active"))
        );
        assert_eq!(instance(&reply, 7), None);
    }
}
