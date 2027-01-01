// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! ERPC Global Storage: usage and the plan, the files kept, the storage
//! access keys restic signs in with, and buying or changing the plan with
//! ERPC Credit.
//!
//! Every route is a constant under [`BASE`] and goes through
//! [`AuthClient`], so the destination allowlist covers it. The session is
//! the one `erpc login` holds; user-api treats it as a signed-in session,
//! which is what the access-key routes require.
//!
//! user-api meters every storage route against a monthly budget of write
//! and read operations per 5 GB unit. A spent budget, a sync asked for too
//! soon and a missing plan come back as their own [`StorageError`]
//! variants, so the command can say what to do rather than show a status.

use erpc_auth::AuthClient;

use erpc_auth::credential::Audience;

use secrecy::SecretString;

use serde::Deserialize;

use serde_json::{Value, json};

use crate::ApiError;

/// Where every storage route lives.
pub const BASE: &str = "https://user-api.erpc.global/v3/storage";

/// Capacity, files and this month's operation budgets.
pub const USAGE_URL: &str = "https://user-api.erpc.global/v3/storage/usage";

/// The storage plan held, if any.
const SUBSCRIPTION_URL: &str = "https://user-api.erpc.global/v3/storage/subscription";

/// The files, a page at a time.
const LIST_URL: &str = "https://user-api.erpc.global/v3/storage/list";

/// Deletes one file.
const DELETE_URL: &str = "https://user-api.erpc.global/v3/storage/delete";

/// Recounts the usage from what is actually stored.
const SYNC_URL: &str = "https://user-api.erpc.global/v3/storage/sync";

/// Storage access keys: list and create here, revoke under it by id.
const ACCESS_KEYS_URL: &str = "https://user-api.erpc.global/v3/storage/access-keys";

/// Starts a plan paid from ERPC Credit.
const START_PLAN_URL: &str = "https://user-api.erpc.global/v3/storage/start-credit-recurring";

/// Ends a plan paid from ERPC Credit.
const END_PLAN_URL: &str = "https://user-api.erpc.global/v3/storage/end-credit-recurring";

/// Changes the capacity of the plan held.
const UPGRADE_PLAN_URL: &str = "https://user-api.erpc.global/v3/storage/upgrade-plan";

/// Starts an upload that is sent a part at a time.
const MULTIPART_CREATE_URL: &str = "https://user-api.erpc.global/v3/storage/multipart/create";

/// Sends one part of an upload.
const MULTIPART_PART_URL: &str = "https://user-api.erpc.global/v3/storage/multipart/upload-part";

/// Puts the parts of an upload together into the file.
const MULTIPART_COMPLETE_URL: &str = "https://user-api.erpc.global/v3/storage/multipart/complete";

/// Streams a file back, honouring `Range`.
const DOWNLOAD_URL: &str = "https://user-api.erpc.global/v3/storage/download";

/// How long one part, or one download, may take: long, because a part is
/// tens of megabytes and a download can be gigabytes on a slow link.
const TRANSFER_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(3600);

/// The regions user-api keeps files in.
pub const REGIONS: [&str; 5] = ["eu", "asia", "us-east", "us-west", "oc"];

/// Gigabytes in one unit, the step a plan is bought in.
pub const GB_PER_UNIT: u64 = 5;

/// What a storage request can come back with, besides the reply.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// The request failed, or user-api refused it for a reason of its own.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// This month's write or read operations are used up.
    #[error(
        "this month's {budget} operations are used up ({used} of {limit}); they reset at {resets_at}"
    )]
    BudgetExhausted {
        /// `write` or `read`.
        budget: String,
        /// Operations used this month.
        used: u64,
        /// Operations the plan allows a month.
        limit: u64,
        /// When the budget starts again, as user-api wrote it.
        resets_at: String,
    },
    /// `sync` was run less than ten minutes ago.
    #[error(
        "usage was recounted a moment ago; it can be recounted again in {retry_after_seconds} s"
    )]
    SyncThrottled {
        /// Seconds until it may be asked again.
        retry_after_seconds: u64,
    },
    /// There is no storage plan, or its capacity is 0.
    #[error("{0}")]
    NoPlan(String),
    /// Starting or changing the plan needs more ERPC Credit than there is.
    #[error("{0}")]
    InsufficientCredit(String),
    /// A plan is already held; change it rather than buy another.
    #[error("{0}")]
    PlanExists(String),
    /// The account has not done the one-time card authentication that
    /// buying and using storage need.
    #[error("{0}")]
    PaymentAuthRequired(String),
}

/// Capacity, files and operation budgets, as `GET /usage` returns them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Usage {
    /// Bytes stored.
    #[serde(default)]
    pub used_bytes: u64,
    /// Files stored.
    #[serde(default)]
    pub file_count: u64,
    /// Bytes the plan allows; 0 without a plan.
    #[serde(default)]
    pub storage_limit_bytes: u64,
    /// The default region; empty without a plan.
    #[serde(default)]
    pub region: String,
    /// Bytes and files per region.
    #[serde(default)]
    pub region_usage: std::collections::BTreeMap<String, RegionUsage>,
    /// This month's operation budgets. Absent from a user-api that does
    /// not meter yet.
    #[serde(default)]
    pub operation_budget: Option<OperationBudget>,
}

/// One region's share.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RegionUsage {
    /// Bytes stored there.
    #[serde(default)]
    pub used_bytes: u64,
    /// Files stored there.
    #[serde(default)]
    pub file_count: u64,
}

/// The month's write and read budgets.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct OperationBudget {
    /// The month they count, as user-api names it.
    #[serde(default)]
    pub period: String,
    /// When they start again.
    #[serde(default)]
    pub resets_at: String,
    /// The 5 GB units they are for.
    #[serde(default)]
    pub units: u64,
    /// Writes: uploads, deletes, listings.
    #[serde(default)]
    pub write: Budget,
    /// Reads: downloads and checks.
    #[serde(default)]
    pub read: Budget,
}

/// Used and allowed, for one kind of operation.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[non_exhaustive]
pub struct Budget {
    /// Used this month.
    #[serde(default)]
    pub used: u64,
    /// Allowed a month.
    #[serde(default)]
    pub limit: u64,
}

/// One page of files.
#[derive(Debug, Clone, Default, Deserialize)]
#[non_exhaustive]
pub struct ListPage {
    /// The files on this page.
    #[serde(default)]
    pub files: Vec<StoredFile>,
    /// Where the next page starts, when there is one.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Whether there are more pages.
    #[serde(default)]
    pub truncated: bool,
}

/// A stored file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct StoredFile {
    /// Its path in the account's storage.
    #[serde(default)]
    pub path: String,
    /// Its size in bytes.
    #[serde(default)]
    pub size: u64,
    /// When it was last written.
    #[serde(default)]
    pub last_modified: String,
    /// The region it is kept in.
    #[serde(default)]
    pub region: Option<String>,
}

/// A storage access key as listed: never with its secret.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AccessKey {
    /// The number user-api revokes it by.
    #[serde(default)]
    pub id: u64,
    /// The id restic signs in with (`erpcsk_…`).
    #[serde(default)]
    pub access_key_id: String,
    /// `read_write`, `append_only` or `read_only`.
    #[serde(default)]
    pub permission: String,
    /// The label it was made with.
    #[serde(default)]
    pub label: Option<String>,
    /// When it was made.
    #[serde(default)]
    pub created_at: String,
    /// When it was last used, if user-api says.
    #[serde(default)]
    pub last_used_at: Option<String>,
}

mod operations;
mod setup;

use operations::{classify, encode, get, post, with_query};
pub use operations::{create_access_key, end_plan, revoke_access_key, start_plan, upgrade_plan};
#[cfg(test)]
use operations::{message_of, parse_new_key};
pub use setup::{
    Cadence, NewAccessKey, Part, Permission, Upload, access_keys, delete, download, list,
    subscription, sync, upload_finish, upload_part, upload_start, usage,
};

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret as _;

    use super::*;

    const URLS: [&str; 13] = [
        MULTIPART_CREATE_URL,
        MULTIPART_PART_URL,
        MULTIPART_COMPLETE_URL,
        DOWNLOAD_URL,
        USAGE_URL,
        SUBSCRIPTION_URL,
        LIST_URL,
        DELETE_URL,
        SYNC_URL,
        ACCESS_KEYS_URL,
        START_PLAN_URL,
        END_PLAN_URL,
        UPGRADE_PLAN_URL,
    ];

    #[test]
    fn every_route_is_a_declared_host_the_session_may_go_to() {
        for url in URLS {
            assert!(url.starts_with(BASE), "{url}");
            assert!(
                erpc_core::endpoints::ensure_service_url(url).is_ok(),
                "{url}"
            );
            assert!(
                erpc_auth::allowlist::ensure_token_destination(Audience::AuthApi, url).is_ok(),
                "{url}"
            );
        }
    }

    #[test]
    fn a_path_in_the_query_stays_one_value() {
        let url = with_query(
            LIST_URL,
            &[
                ("prefix", Some("a b/&c#d")),
                ("region", None),
                ("limit", Some("5")),
            ],
        )
        .expect("builds");
        assert_eq!(url, format!("{LIST_URL}?prefix=a+b%2F%26c%23d&limit=5"));
        assert_eq!(
            with_query(LIST_URL, &[("prefix", None)]).expect("builds"),
            LIST_URL
        );
    }

    #[test]
    fn a_spent_budget_says_which_and_when_it_resets() {
        let body = r#"{"success":false,"code":"storage_operation_budget_exhausted","budget":"write","used":20000,"limit":20000,"resetsAt":"2026-11-01T00:00:00.000Z","message":"x"}"#;
        match classify(429, body) {
            Err(StorageError::BudgetExhausted {
                budget,
                used,
                limit,
                resets_at,
            }) => {
                assert_eq!(budget, "write");
                assert_eq!((used, limit), (20_000, 20_000));
                assert_eq!(resets_at, "2026-11-01T00:00:00.000Z");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_sync_asked_too_soon_says_how_long_to_wait() {
        let body = r#"{"success":false,"code":"storage_sync_throttled","retryAfterSeconds":412}"#;
        assert!(matches!(
            classify(429, body),
            Err(StorageError::SyncThrottled {
                retry_after_seconds: 412
            })
        ));
    }

    #[test]
    fn refusals_keep_their_meaning() {
        assert!(matches!(
            classify(401, "{}"),
            Err(StorageError::Api(ApiError::Unauthorized))
        ));
        assert!(matches!(
            classify(402, r#"{"message":"Insufficient credit"}"#),
            Err(StorageError::InsufficientCredit(m)) if m == "Insufficient credit"
        ));
        assert!(matches!(
            classify(
                409,
                r#"{"code":"STORAGE_SUBSCRIPTION_EXISTS","message":"held"}"#
            ),
            Err(StorageError::PlanExists(_))
        ));
        assert!(matches!(
            classify(403, r#"{"message":"No active storage subscription"}"#),
            Err(StorageError::NoPlan(_))
        ));
        assert!(matches!(
            classify(
                400,
                r#"{"success":false,"code":"PAYMENT_AUTH_REQUIRED","message":"Complete the card authentication"}"#
            ),
            Err(StorageError::PaymentAuthRequired(_))
        ));
        assert!(matches!(
            classify(
                400,
                r#"{"success":false,"message":"Complete the €5 card authentication before using EURC payments."}"#
            ),
            Err(StorageError::PaymentAuthRequired(_))
        ));
        assert!(matches!(
            classify(500, "<html>"),
            Err(StorageError::Api(ApiError::Status(500)))
        ));
    }

    #[test]
    fn a_server_message_is_one_printable_line() {
        let body = json!({ "message": "bad\u{1b}[2J thing\nsecond line" });
        assert_eq!(message_of(&body).as_deref(), Some("bad[2J thing"));
    }

    #[test]
    fn usage_reads_with_and_without_budgets() {
        let usage: Usage = serde_json::from_str(
            r#"{"usedBytes":10,"fileCount":2,"egressBytes":0,"storageLimitBytes":5368709120,"region":"eu",
                "monthlyAccessCount":3,"monthlyAccessLimit":20000,"regionUsage":{"eu":{"usedBytes":10,"fileCount":2}},
                "operationBudget":{"period":"2026-10","resetsAt":"2026-11-01T00:00:00.000Z","units":1,
                  "write":{"used":3,"limit":20000},"read":{"used":0,"limit":200000}}}"#,
        )
        .expect("parses");
        let budget = usage.operation_budget.expect("present");
        assert_eq!(
            (budget.units, budget.write.limit, budget.read.limit),
            (1, 20_000, 200_000)
        );
        assert_eq!(usage.region_usage["eu"].file_count, 2);
        let empty: Usage = serde_json::from_str(r#"{"usedBytes":0,"region":""}"#).expect("parses");
        assert!(empty.operation_budget.is_none());
    }

    #[test]
    fn a_new_key_keeps_its_secret_apart() {
        let key = parse_new_key(json!({
            "id": 7, "accessKeyId": "erpcsk_TESTONLY", "secret": "s3cr3t",
            "permission": "append_only", "label": "host", "createdAt": "2026-10-29T00:00:00Z",
            "resticUrl": "rest:<the url with the secret in it>"
        }))
        .expect("parses");
        assert_eq!(key.key.id, 7);
        assert_eq!(key.key.permission, "append_only");
        assert_eq!(key.secret.expose_secret(), "s3cr3t");
        assert!(!format!("{:?}", key.key).contains("s3cr3t"));
        assert!(parse_new_key(json!({ "id": 1, "accessKeyId": "erpcsk_x" })).is_err());
    }
}
