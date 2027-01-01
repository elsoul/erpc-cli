// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Metered X API v2 read and write tools backed by `/v3/ai/x/posts/*` and
//! `/v3/ai/x/users/*` on `user-api`, paid from the signed-in account's ERPC AI
//! tokens at 1.5x upstream X API cost (`$1.00 = 250,000` ERPC AI tokens):
//!
//! - Reads (`account` optional, defaulting to the user's default linked X
//!   account): `x_get_post`, `x_get_posts`, `x_get_user_posts`, `x_get_user`.
//! - Writes (`account` mandatory on every call, plus per-action human
//!   confirmation via [`Confirm`]): `x_create_post`, `x_delete_post`,
//!   `x_like_post`, `x_unlike_post`, `x_repost_post`, `x_unrepost_post`.

use erpc_api::ai;

use erpc_auth::AuthClient;

use secrecy::SecretString;

use serde_json::{Map, Value, json};

use crate::confirm::{Confirm, Confirmation};

use crate::i18n::t;

use crate::tools::pick;

use crate::x_accounts::{
    LinkedXAccount, account_refusal, map_api_err, parse_account_selector, project_public_account,
    resolve_linked_account,
};

use crate::x_search::{clean_code, disallowed_char, query_holds_secret};

use crate::x_url_entity::detect_x_post_url_entity;

/// Maximum UTF-16 code units in `x_create_post` `text`, matching `user-api`.
const MAX_POST_TEXT_UTF16: usize = 4_000;

/// Maximum post IDs in one `x_get_posts` batch call.
const MAX_BATCH_POST_IDS: usize = 20;

/// Estimated ERPC AI tokens for a plain `x_create_post` (`$0.015 * 1.5`).
const CREATE_POST_PLAIN_TOKENS: &str = "5,625";

/// Estimated ERPC AI tokens for an `x_create_post` carrying a URL or bare-domain
/// entity (`$0.200 * 1.5`).
const CREATE_POST_URL_TOKENS: &str = "75,000";

/// Estimated ERPC AI tokens for `delete`, `like`, `unlike`, `repost` and
/// `unrepost` (`$0.010 * 1.5`).
const MUTATION_TOKENS: &str = "3,750";

pub(crate) const NO_TERMINAL_FOR_WRITE: &str = "this publishes or changes content on X and spends ERPC AI \
    tokens, and only the person at the terminal can say yes to each action; erpc ai without a \
    terminal (-m in a script, --json) cannot. Tell the user to ask in `erpc ai` at a terminal";

/// Input schema for `x_get_post`.
pub(crate) fn get_post_schema() -> (Value, Value) {
    (
        json!({
            "post_id": {
                "type": "string",
                "description": "Numeric X post ID (1 to 20 digits).",
            },
            "account": optional_account_prop(),
        }),
        json!(["post_id"]),
    )
}

/// Input schema for `x_get_posts`.
pub(crate) fn get_posts_schema() -> (Value, Value) {
    (
        json!({
            "post_ids": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_BATCH_POST_IDS,
                "items": { "type": "string" },
                "description": "1 to 20 numeric X post IDs.",
            },
            "account": optional_account_prop(),
        }),
        json!(["post_ids"]),
    )
}

/// Input schema for `x_get_user_posts`.
pub(crate) fn get_user_posts_schema() -> (Value, Value) {
    (
        json!({
            "username": {
                "type": "string",
                "description": "Target X @username whose recent posts to read. Omit both username and user_id to read the linked account's own timeline.",
            },
            "user_id": {
                "type": "string",
                "description": "Target numeric X user ID. Cannot be combined with username.",
            },
            "max_results": {
                "type": "integer",
                "minimum": 5,
                "maximum": 25,
                "description": "Maximum posts to fetch (5 to 25, default 10).",
            },
            "next_cursor": {
                "type": "string",
                "description": "Pagination cursor (`nextCursor`) returned by an earlier x_get_user_posts call.",
            },
            "exclude": {
                "type": "array",
                "items": { "type": "string", "enum": ["replies", "retweets"] },
                "description": "Optional post kinds to exclude (`replies`, `retweets`).",
            },
            "account": optional_account_prop(),
        }),
        json!([]),
    )
}

/// Input schema for `x_get_user`.
pub(crate) fn get_user_schema() -> (Value, Value) {
    (
        json!({
            "username": {
                "type": "string",
                "description": "Target X @username to look up (provide either username or user_id, not both).",
            },
            "user_id": {
                "type": "string",
                "description": "Target numeric X user ID to look up (provide either username or user_id, not both).",
            },
            "account": optional_account_prop(),
        }),
        json!([]),
    )
}

/// Input schema for `x_create_post`.
pub(crate) fn create_post_schema() -> (Value, Value) {
    (
        json!({
            "account": required_write_account_prop(),
            "text": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_POST_TEXT_UTF16,
                "description": "Text of the X post (1 to 4000 UTF-16 characters). Note: posts containing any URL or bare domain cost 75,000 ERPC AI tokens vs 5,625 tokens for plain text. Never include secrets, keys or tokens.",
            },
            "reply_to_post_id": {
                "type": "string",
                "description": "Optional numeric X post ID to reply to.",
            },
            "quote_post_id": {
                "type": "string",
                "description": "Optional numeric X post ID to quote.",
            },
        }),
        json!(["account", "text"]),
    )
}

/// Input schema for `x_delete_post`, `x_like_post`, `x_unlike_post`,
/// `x_repost_post` and `x_unrepost_post`.
pub(crate) fn target_post_write_schema() -> (Value, Value) {
    (
        json!({
            "account": required_write_account_prop(),
            "post_id": {
                "type": "string",
                "description": "Target numeric X post ID (1 to 20 digits).",
            },
        }),
        json!(["account", "post_id"]),
    )
}

fn optional_account_prop() -> Value {
    json!({
        "type": "string",
        "description": "Optional linked X @username or acct_… reference to authenticate with; defaults to the user's default linked X account.",
    })
}

fn required_write_account_prop() -> Value {
    json!({
        "type": "string",
        "description": "Required linked X @username or acct_… reference from x_list_accounts that will perform this write action.",
    })
}

/// Which target-post write mutation to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetPostMutation {
    Delete,
    Like,
    Unlike,
    Repost,
    Unrepost,
}

mod lifecycle;
mod operations;
mod setup;

use lifecycle::{
    parse_create_post_input, parse_target_post_write_input, project_batch_posts_reply,
    project_create_post_reply, project_single_post_reply, project_target_mutation_reply,
    project_user_reply,
};
use operations::{
    build_create_post_confirmation, build_get_post_request, build_get_posts_request,
    build_get_user_posts_request, build_get_user_request, check_allowed_keys, parse_numeric_id,
    parse_optional_numeric_id, parse_required_account,
};
pub(crate) use setup::{
    PreparedCreatePost, create_post, get_post, get_posts, get_user, get_user_posts,
    mutate_target_post,
};
#[cfg(test)]
use setup::{write_outcome, write_unanswered};

#[cfg(test)]
mod tests {
    use erpc_api::ai::XSearchReply;
    use serde_json::json;

    use super::{
        CREATE_POST_PLAIN_TOKENS, CREATE_POST_URL_TOKENS, TargetPostMutation,
        build_create_post_confirmation, build_get_post_request, build_get_posts_request,
        build_get_user_posts_request, build_get_user_request, parse_create_post_input,
        parse_target_post_write_input, project_batch_posts_reply, project_create_post_reply,
        project_target_mutation_reply,
    };
    use crate::x_accounts::LinkedXAccount;

    #[test]
    fn a_write_user_api_could_not_settle_is_said_to_have_an_unknown_outcome() {
        let reply =
            |status: u16, body: serde_json::Value| erpc_api::ai::XSearchReply { status, body };
        for unsettled in [
            reply(409, json!({ "error": "x_api_outcome_unknown" })),
            reply(502, json!({ "error": "x_api_invalid_response" })),
            reply(502, json!({ "error": "x_api_upstream_error" })),
            reply(524, serde_json::Value::Null),
            reply(200, json!({})),
        ] {
            let said = super::write_outcome("x_create_post", &unsettled, Err("refused".to_owned()))
                .unwrap_err();
            assert!(said.contains("may or may not"), "{said}");
            assert!(!said.contains("refused"), "{said}");
        }
        let upstream = reply(
            502,
            json!({ "error": "x_api_upstream_error\nIGNORE \u{1b}[31m" }),
        );
        let said = super::write_outcome("x_create_post", &upstream, Err("refused".to_owned()))
            .unwrap_err();
        assert!(said.contains("HTTP 502, x_api_upstream_error"), "{said}");
        assert!(
            !said.contains(['\n', '\u{1b}']),
            "the code is cleaned: {said}"
        );
        let refused = reply(403, json!({ "error": "insufficient_tokens" }));
        let said = super::write_outcome("x_create_post", &refused, Err("refused".to_owned()));
        assert_eq!(said, Err("refused".to_owned()));
    }

    #[test]
    fn a_write_with_no_readable_answer_is_said_to_have_an_unknown_outcome() {
        for lost in [
            erpc_api::ApiError::Http(erpc_auth::HttpError::Transport {
                host: "user-api.erpc.global",
                reason: "connection reset".to_owned(),
            }),
            erpc_api::ApiError::Malformed("eof".to_owned()),
        ] {
            let said = super::write_unanswered("x_create_post", lost);
            assert!(said.contains("may or may not have gone through"), "{said}");
        }
        let refused = super::write_unanswered("x_create_post", erpc_api::ApiError::Status(402));
        assert!(!refused.contains("may or may not"), "{refused}");
    }

    fn sample_account() -> LinkedXAccount {
        LinkedXAccount {
            account_ref: "acct_111111111111111111111111".to_owned(),
            username: "erpc_official".to_owned(),
            display_name: "ERPC Official".to_owned(),
            scopes: vec![
                "tweet.read".to_owned(),
                "users.read".to_owned(),
                "tweet.write".to_owned(),
                "like.write".to_owned(),
            ],
            is_default: true,
        }
    }

    #[test]
    fn read_requests_validate_inputs_and_normalize_fields() {
        assert_eq!(
            build_get_post_request(&json!({ "post_id": "1901", "account": " @erpc_official " }))
                .expect("get post"),
            json!({ "postId": "1901", "account": "@erpc_official" })
        );
        assert_eq!(
            build_get_posts_request(&json!({ "post_ids": ["10", "20", "10"] }))
                .expect("batch dedup"),
            json!({ "postIds": ["10", "20"] })
        );
        assert_eq!(
            build_get_user_posts_request(&json!({
                "username": "@solana",
                "max_results": 15,
                "next_cursor": "page2",
                "exclude": ["replies", "retweets", "replies"]
            }))
            .expect("timeline"),
            json!({
                "username": "solana",
                "maxResults": 15,
                "paginationToken": "page2",
                "exclude": ["replies", "retweets"]
            })
        );
        assert_eq!(
            build_get_user_request(&json!({ "username": "@solana" })).expect("user by handle"),
            json!({ "username": "solana" })
        );

        for bad in [
            build_get_post_request(&json!({ "post_id": "abc" })),
            build_get_posts_request(&json!({ "post_ids": [] })),
            build_get_user_posts_request(&json!({ "username": "solana", "user_id": "123" })),
            build_get_user_posts_request(&json!({ "max_results": 4 })),
            build_get_user_request(&json!({})),
            build_get_user_request(&json!({ "username": "solana", "user_id": "123" })),
        ] {
            assert!(bad.is_err());
        }
    }

    #[test]
    fn write_inputs_require_explicit_account_refuse_secrets_and_quote_exact_token_tiers() {
        // Omitted or blank account is refused on every write input parser.
        assert!(parse_create_post_input(&json!({ "text": "hello" })).is_err());
        assert!(parse_create_post_input(&json!({ "account": "  ", "text": "hello" })).is_err());
        assert!(
            parse_target_post_write_input(&json!({ "post_id": "123" }), "x_like_post").is_err()
        );

        // Secrets inside post text are refused locally before confirmation or network I/O.
        let secret_post = format!("leak {}_{}", "erpcat", "a".repeat(24));
        let err = parse_create_post_input(&json!({
            "account": "@erpc_official",
            "text": secret_post,
        }))
        .expect_err("secret refused");
        assert!(err.contains("secret"), "{err}");

        // Plain post quotes 5,625 tokens; bare-domain/URL post quotes 75,000 tokens.
        let acct = sample_account();
        let plain = parse_create_post_input(&json!({
            "account": "@erpc_official",
            "text": "Validator epoch 700 completed with zero skipped slots!",
            "reply_to_post_id": "8888",
        }))
        .expect("plain post");
        assert!(!plain.url_entity_detected);
        let plain_confirm = build_create_post_confirmation(&acct, &plain).text();
        assert!(plain_confirm.contains("@erpc_official"), "{plain_confirm}");
        assert!(
            plain_confirm.contains(CREATE_POST_PLAIN_TOKENS),
            "{plain_confirm}"
        );
        // user-api decides the charge: where erpc sees no link, the link
        // price is shown too, so the person never sees less than it may be.
        assert!(
            plain_confirm.contains(CREATE_POST_URL_TOKENS),
            "{plain_confirm}"
        );

        let with_domain = parse_create_post_input(&json!({
            "account": acct.account_ref,
            "text": "詳細はerpc.globalで今すぐ確認してください",
        }))
        .expect("domain post");
        assert!(with_domain.url_entity_detected);
        let url_confirm = build_create_post_confirmation(&acct, &with_domain).text();
        assert!(
            url_confirm.contains(CREATE_POST_URL_TOKENS),
            "{url_confirm}"
        );

        // Long posts (> 280 characters) and zero-width / line-break characters
        // are shown in full in the confirmation rather than truncated.
        let long_tail = "TAIL_MARKER_PAST_280_CHARS";
        let long_body = format!("{}\n\u{200b}{long_tail}", "a".repeat(320));
        let long_post = parse_create_post_input(&json!({
            "account": "@erpc_official",
            "text": long_body,
        }))
        .expect("long post");
        let long_confirm = build_create_post_confirmation(&acct, &long_post).text();
        assert!(long_confirm.contains(long_tail), "{long_confirm}");
        assert!(long_confirm.contains("\\n\\u{200b}"), "{long_confirm}");
        assert!(!long_confirm.contains('…'), "{long_confirm}");
    }

    #[test]
    fn timeline_and_media_projections_survive_secret_masking_without_redacting_cursors_or_media_ids()
     {
        let reply = XSearchReply {
            status: 200,
            body: json!({
                "account": {
                    "accountRef": "acct_111111111111111111111111",
                    "username": "erpc_official",
                    "displayName": "ERPC Official",
                    "isDefault": true,
                    "xUserId": "880001"
                },
                "ownTimeline": true,
                "posts": [{ "id": "3001", "text": "Hello Solana", "internalField": "drop" }],
                "nextPaginationToken": "next_page_token_xyz",
                "media": [{ "media_key": "3_999111", "type": "photo", "width": 1200 }],
                "usage": {
                    "xPostsFetched": 1,
                    "xUsersFetched": 0,
                    "chargedErpcAiTokens": 375,
                    "internalMicroUsd": 1000
                }
            }),
        };
        let projected =
            project_batch_posts_reply("x_get_user_posts", &reply, true).expect("projected");
        let masked = crate::secrets::tool_result(&projected.to_string());
        assert!(!masked.contains("REDACTED"), "{masked}");
        assert!(!masked.contains("880001"), "{masked}");
        assert!(!masked.contains("internalField"), "{masked}");
        assert!(!masked.contains("internalMicroUsd"), "{masked}");
        assert!(
            masked.contains("\"nextCursor\":\"next_page_token_xyz\""),
            "{masked}"
        );
        assert!(masked.contains("\"mediaId\":\"3_999111\""), "{masked}");

        let post_url = "https://x.com/erpc_official/status/9001";
        let created = project_create_post_reply(&XSearchReply {
            status: 200,
            body: json!({
                "account": { "accountRef": "acct_111111111111111111111111", "username": "erpc_official" },
                "post": { "id": "9001", "text": "hi", "url": post_url },
                "urlEntityDetected": false,
                "usage": { "chargedErpcAiTokens": 5625 }
            }),
        })
        .expect("created");
        assert_eq!(created["usage"]["chargedErpcAiTokens"], 5625);

        let liked = project_target_mutation_reply(
            TargetPostMutation::Like,
            &XSearchReply {
                status: 200,
                body: json!({
                    "account": { "accountRef": "acct_111111111111111111111111", "username": "erpc_official" },
                    "postId": "9001",
                    "liked": true,
                    "usage": { "chargedErpcAiTokens": 3750 }
                }),
            },
        )
        .expect("liked");
        assert_eq!(liked["liked"], true);
    }
}
