// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The ERPC AI endpoints: `POST /v3/ai/chat` (a messages request, read
//! as a server-sent event stream), `GET /v3/ai/usage`,
//! `POST /v3/ai/x/search`, and the linked-account X OAuth and X API v2
//! read and write routes under `/v3/ai/x/`.

use erpc_auth::AuthClient;

use erpc_auth::credential::Audience;

use erpc_core::i18n::Lang;

use secrecy::SecretString;

use serde_json::{Value, json};

use crate::ApiError;

/// The chat endpoint.
const CHAT_URL: &str = "https://user-api.erpc.global/v3/ai/chat";

/// The plan and what is left of it.
pub const USAGE_URL: &str = "https://user-api.erpc.global/v3/ai/usage";

/// The public X search endpoint.
pub const X_SEARCH_URL: &str = "https://user-api.erpc.global/v3/ai/x/search";

/// Starts an X OAuth 2.0 + PKCE linking flow (`POST`).
pub const X_OAUTH_START_URL: &str = "https://user-api.erpc.global/v3/ai/x/oauth/start";

/// Completes an X OAuth 2.0 + PKCE linking flow (`POST`).
pub const X_OAUTH_CALLBACK_URL: &str = "https://user-api.erpc.global/v3/ai/x/oauth/callback";

/// Lists or manages linked X accounts (`GET`, `POST …/:ref/default`, `DELETE …/:ref`).
pub const X_ACCOUNTS_URL: &str = "https://user-api.erpc.global/v3/ai/x/accounts";

/// Fetches one X post by ID (`POST`).
pub const X_POSTS_GET_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/get";

/// Fetches up to 20 X posts by ID (`POST`).
pub const X_POSTS_BATCH_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/batch";

/// Fetches a user's recent X posts (`POST`).
pub const X_USERS_POSTS_URL: &str = "https://user-api.erpc.global/v3/ai/x/users/posts";

/// Fetches one X user profile by `@username` or numeric ID (`POST`).
pub const X_USERS_GET_URL: &str = "https://user-api.erpc.global/v3/ai/x/users/get";

/// Publishes a new X post, reply or quote post (`POST`).
pub const X_POSTS_CREATE_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/create";

/// Deletes an X post owned by the selected linked account (`POST`).
pub const X_POSTS_DELETE_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/delete";

/// Likes an X post from the selected linked account (`POST`).
pub const X_POSTS_LIKE_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/like";

/// Removes a like on an X post from the selected linked account (`POST`).
pub const X_POSTS_UNLIKE_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/unlike";

/// Reposts an X post from the selected linked account (`POST`).
pub const X_POSTS_REPOST_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/repost";

/// Removes a repost on an X post from the selected linked account (`POST`).
pub const X_POSTS_UNREPOST_URL: &str = "https://user-api.erpc.global/v3/ai/x/posts/unrepost";

/// How long an X search waits for user-api: the upstream search can run
/// several tool turns before user-api settles the token hold and answers.
pub const X_SEARCH_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(75);

/// How long a linked-account X OAuth or X API v2 call waits for user-api.
pub const X_ACTION_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(30);

/// Every fixed `/v3/ai/x/…` URL constant in this module.
pub const X_ENDPOINT_URLS: [&str; 14] = [
    X_SEARCH_URL,
    X_OAUTH_START_URL,
    X_OAUTH_CALLBACK_URL,
    X_ACCOUNTS_URL,
    X_POSTS_GET_URL,
    X_POSTS_BATCH_URL,
    X_USERS_POSTS_URL,
    X_USERS_GET_URL,
    X_POSTS_CREATE_URL,
    X_POSTS_DELETE_URL,
    X_POSTS_LIKE_URL,
    X_POSTS_UNLIKE_URL,
    X_POSTS_REPOST_URL,
    X_POSTS_UNREPOST_URL,
];

/// What a `/v3/ai/x/…` endpoint answered: the HTTP status and parsed JSON
/// body (`Value::Null` when the reply was not JSON).
#[derive(Debug, Clone, PartialEq)]
pub struct XSearchReply {
    /// The HTTP status.
    pub status: u16,
    /// The JSON reply, or `Value::Null` when not JSON.
    pub body: Value,
}

/// Searches public X posts through `POST /v3/ai/x/search`.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] on `401`, [`ApiError::Malformed`] when
/// `request` cannot be serialized, or the transport's [`ApiError`]. Any other
/// HTTP status is returned in [`XSearchReply`] so the tool can report a
/// structured refusal (`403`, `429`, `502`, `503`) without ending the session.
pub async fn x_search(
    client: &AuthClient,
    access_token: &SecretString,
    request: &Value,
) -> Result<XSearchReply, ApiError> {
    x_post_json(
        client,
        access_token,
        X_SEARCH_URL,
        request,
        X_SEARCH_TIMEOUT,
    )
    .await
}

/// Sends a JSON `POST` to one of the fixed `/v3/ai/x/…` endpoints on user-api.
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] when user-api rejects the ERPC session
/// (`401` other than `x_account_reauth_required`), [`ApiError::Malformed`]
/// when `request` cannot be serialized or `url` is not one of
/// [`X_ENDPOINT_URLS`], or the transport's [`ApiError`].
pub async fn x_post_json(
    client: &AuthClient,
    access_token: &SecretString,
    url: &'static str,
    request: &Value,
    timeout: core::time::Duration,
) -> Result<XSearchReply, ApiError> {
    if !X_ENDPOINT_URLS.contains(&url) {
        return Err(ApiError::Malformed("undeclared X endpoint URL".to_owned()));
    }
    let bytes = serde_json::to_vec(request).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .post_with_token_waiting(Audience::AuthApi, url, access_token, bytes, None, timeout)
        .await?;
    parse_x_search_reply(status, &text)
}

/// Lists the signed-in user's linked X accounts (`GET /v3/ai/x/accounts`).
///
/// # Errors
///
/// Returns [`ApiError::Unauthorized`] when the ERPC session is refused, or
/// the transport's [`ApiError`].
pub async fn x_list_accounts(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<XSearchReply, ApiError> {
    let (status, text) = client
        .get_with_token(Audience::AuthApi, X_ACCOUNTS_URL, access_token)
        .await?;
    parse_x_search_reply(status, &text)
}

/// Sets the default linked X account (`POST /v3/ai/x/accounts/:ref/default`).
///
/// # Errors
///
/// Returns [`ApiError::Malformed`] when `selector` is not an `acct_…`
/// reference or X `@username`, [`ApiError::Unauthorized`] when the ERPC
/// session is refused, or the transport's [`ApiError`].
pub async fn x_set_default_account(
    client: &AuthClient,
    access_token: &SecretString,
    selector: &str,
) -> Result<XSearchReply, ApiError> {
    let seg = encode_x_account_path_segment(selector)?;
    let url = format!("{X_ACCOUNTS_URL}/{seg}/default");
    let (status, text) = client
        .post_with_token_waiting(
            Audience::AuthApi,
            &url,
            access_token,
            b"{}".to_vec(),
            None,
            X_ACTION_TIMEOUT,
        )
        .await?;
    parse_x_search_reply(status, &text)
}

/// Unlinks one X account (`DELETE /v3/ai/x/accounts/:ref`).
///
/// # Errors
///
/// Returns [`ApiError::Malformed`] when `selector` is not an `acct_…`
/// reference or X `@username`, [`ApiError::Unauthorized`] when the ERPC
/// session is refused, or the transport's [`ApiError`].
pub async fn x_delete_account(
    client: &AuthClient,
    access_token: &SecretString,
    selector: &str,
) -> Result<XSearchReply, ApiError> {
    let seg = encode_x_account_path_segment(selector)?;
    let url = format!("{X_ACCOUNTS_URL}/{seg}");
    let (status, text) = client
        .delete_with_token_waiting(Audience::AuthApi, &url, access_token, X_ACTION_TIMEOUT)
        .await?;
    parse_x_search_reply(status, &text)
}

fn encode_x_account_path_segment(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("acct_")
        && hex.len() == 24
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(format!("acct_{}", hex.to_ascii_lowercase()));
    }
    let handle = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if !handle.is_empty()
        && handle.len() <= 15
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Ok(handle.to_owned());
    }
    Err(ApiError::Malformed(
        "invalid X account selector; expected @username or acct_<24 hex>".to_owned(),
    ))
}

fn parse_x_search_reply(status: u16, text: &str) -> Result<XSearchReply, ApiError> {
    let body = serde_json::from_str::<Value>(text).unwrap_or(Value::Null);
    if status == 401
        && body.get("error").and_then(Value::as_str) != Some("x_account_reauth_required")
    {
        return Err(ApiError::Unauthorized);
    }
    Ok(XSearchReply { status, body })
}

mod lifecycle;
mod operations;
mod setup;

pub use lifecycle::chat;
#[cfg(test)]
use lifecycle::refusal;
use operations::printable;
pub use operations::{ChatTrouble, apply};
pub use setup::{
    Answer, ChatRequest, DEFAULT_MODEL, Effort, FALLBACK_MODEL, QUICK_MODEL, Refusal, Size,
    SseParser, Usage, usage,
};
#[cfg(test)]
use setup::{parse_usage, with_history_breakpoint};

#[cfg(test)]
mod tests {
    use super::{Answer, CHAT_URL, ChatRequest, ChatTrouble, Effort, SseParser, apply, refusal};
    use crate::ApiError;
    use erpc_core::i18n::Lang;

    /// The trouble, status and reference of a chat refusal; panics on any
    /// other error.
    fn chat(error: &ApiError) -> (ChatTrouble, u16, Option<&str>) {
        match error {
            ApiError::Chat {
                trouble,
                status,
                reference,
            } => (*trouble, *status, reference.as_deref()),
            other => panic!("not a chat refusal: {other:?}"),
        }
    }

    /// The head of the firewall's block page.
    const BLOCK_PAGE: &str = "<!DOCTYPE html>\n<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1>";

    /// A made-up Ray ID in Cloudflare's format.
    const RAY: &str = "0000000000000000-AMS";

    #[test]
    fn the_firewalls_block_page_is_a_block_with_its_reference() {
        let error = refusal(403, BLOCK_PAGE, Some(RAY.to_owned()), "m");
        assert_eq!(chat(&error), (ChatTrouble::Blocked, 403, Some(RAY)));
    }

    #[test]
    fn other_pages_in_front_of_user_api_are_not_called_a_block() {
        let gateway = "<!DOCTYPE html>\n<html><head><title>erpc.global | 502: Bad gateway</title>";
        let ray = || Some(RAY.to_owned());
        assert_eq!(
            chat(&refusal(502, gateway, ray(), "m")).0,
            ChatTrouble::Busy
        );
        assert_eq!(
            chat(&refusal(429, gateway, ray(), "m")).0,
            ChatTrouble::Busy
        );
        assert_eq!(
            chat(&refusal(403, gateway, ray(), "m")).0,
            ChatTrouble::NotAccepted
        );
        assert_eq!(
            chat(&refusal(503, BLOCK_PAGE, ray(), "m")).0,
            ChatTrouble::Busy
        );
        assert_eq!(
            chat(&refusal(403, BLOCK_PAGE, None, "m")).0,
            ChatTrouble::NotAccepted
        );
    }

    #[test]
    fn user_apis_own_codes_say_what_to_do() {
        let body = |code: &str| {
            format!(
                r#"{{"error":"{code}","plan":"developer","remaining_tokens":0,"message":"Token balance exhausted"}}"#
            )
        };
        let of = |status, code: &str| chat(&refusal(status, &body(code), None, "m")).0;
        assert_eq!(of(403, "ai_token_limit_reached"), ChatTrouble::NoTokens);
        assert_eq!(of(403, "ai_suspended"), ChatTrouble::Suspended);
        assert_eq!(of(413, "request_too_large"), ChatTrouble::TooLong);
        // The same code at a 503 means no allocation right now.
        assert_eq!(of(503, "ai_token_limit_reached"), ChatTrouble::Busy);
        assert_eq!(of(403, "something_new"), ChatTrouble::NotAccepted);
    }

    #[test]
    fn a_pause_the_user_can_lift_does_not_send_them_to_support() {
        let of = |reason: &str| {
            let body = format!(
                r#"{{"error":"ai_suspended","suspended_reason":"{reason}","plan":"free"}}"#
            );
            chat(&refusal(403, &body, None, "m")).0
        };
        for reason in ["canceled", "plan_ended"] {
            assert_eq!(of(reason), ChatTrouble::PlanOver, "{reason}");
        }
        assert_eq!(of("balance"), ChatTrouble::NoTokensFree);
        assert_eq!(of("payment_failed"), ChatTrouble::Unpaid);
        assert_eq!(of("support"), ChatTrouble::Suspended);
        assert_eq!(of("something_new"), ChatTrouble::Suspended);
        // Each says something of its own, in every language.
        for lang in Lang::ALL {
            let texts = [
                ChatTrouble::NoTokens,
                ChatTrouble::NoTokensFree,
                ChatTrouble::Suspended,
                ChatTrouble::PlanOver,
                ChatTrouble::Unpaid,
            ]
            .map(|trouble| trouble.text(lang));
            let distinct: std::collections::HashSet<_> = texts.iter().collect();
            assert_eq!(distinct.len(), texts.len(), "{texts:?}");
        }
    }

    #[test]
    fn free_tokens_used_up_do_not_wait_for_a_reset() {
        let of = |plan: &str| {
            let body = format!(
                r#"{{"error":"ai_token_limit_reached","plan":"{plan}","remaining_tokens":0}}"#
            );
            chat(&refusal(403, &body, None, "m")).0
        };
        // What an account answers after its plan ended with nothing left.
        assert_eq!(of("free"), ChatTrouble::NoTokensFree);
        assert_eq!(of("freeAuth"), ChatTrouble::NoTokensFree);
        assert_eq!(of("pro"), ChatTrouble::NoTokens);
        let text = ChatTrouble::NoTokensFree.text(Lang::En);
        assert!(
            text.contains("start a plan") && !text.contains("reset"),
            "{text}"
        );
    }

    #[test]
    fn a_refusal_passed_on_from_the_provider_is_classed_by_its_kind() {
        let body = |kind: &str| {
            format!(
                r#"{{"type":"error","error":{{"type":"{kind}","message":"Provider says no"}}}}"#
            )
        };
        let of = |status, kind: &str| chat(&refusal(status, &body(kind), None, "m")).0;
        assert_eq!(of(529, "overloaded_error"), ChatTrouble::Busy);
        assert_eq!(of(413, "request_too_large"), ChatTrouble::TooLong);
        assert_eq!(of(403, "permission_error"), ChatTrouble::NotAccepted);
        assert_eq!(of(400, "invalid_request_error"), ChatTrouble::NotAccepted);
    }

    #[test]
    fn no_refusal_repeats_what_the_server_said() {
        let bodies = [
            r#"{"type":"error","error":{"type":"permission_error","message":"Provider says no"}}"#,
            r#"{"error":"ai_suspended","message":"Provider says no"}"#,
            "Provider says no",
            BLOCK_PAGE,
        ];
        for body in bodies {
            for status in [400, 403, 429, 502] {
                let error = refusal(status, body, Some(RAY.to_owned()), "m");
                let (trouble, ..) = chat(&error);
                for lang in Lang::ALL {
                    let line = trouble.line(status, Some(RAY), lang);
                    for word in ["Provider", "Cloudflare", "Attention", "<"] {
                        assert!(!line.contains(word), "{line}");
                    }
                }
                assert!(!error.to_string().contains("Provider"), "{error}");
            }
        }
    }

    #[test]
    fn a_line_carries_the_status_and_the_reference() {
        let line = ChatTrouble::Busy.line(503, Some(RAY), Lang::Ja);
        assert!(line.starts_with("ERPC AI が混み合っています"), "{line}");
        assert!(line.contains("503") && line.contains(RAY), "{line}");
        let line = ChatTrouble::Busy.line(503, None, Lang::En);
        assert!(line.ends_with("(error 503)"), "{line}");
        for lang in [Lang::Zh, Lang::Ru] {
            let line = ChatTrouble::Busy.line(503, Some(RAY), lang);
            assert!(line.contains("503") && line.contains(RAY), "{line}");
            assert_ne!(line, ChatTrouble::Busy.line(503, Some(RAY), Lang::En));
        }
    }

    #[test]
    fn a_model_the_service_does_not_offer_is_named() {
        let error = refusal(
            400,
            r#"{"error":"model_not_allowed"}"#,
            None,
            "erpc-ai-xlarge",
        );
        assert!(
            matches!(&error, ApiError::ModelNotAllowed(m) if m == "erpc-ai-xlarge"),
            "{error:?}"
        );
    }

    #[test]
    fn an_empty_refusal_is_classed_by_its_status() {
        assert_eq!(
            chat(&refusal(403, "", None, "m")).0,
            ChatTrouble::NotAccepted
        );
        assert_eq!(chat(&refusal(500, "", None, "m")).0, ChatTrouble::Busy);
    }

    #[test]
    fn the_fallback_sends_no_model_at_all() {
        let request = super::ChatRequest {
            system: &["s".to_owned()],
            messages: &[serde_json::json!({"role": "user", "content": "hi"})],
            model: super::FALLBACK_MODEL,
            max_tokens: 16_000,
            effort: super::Effort::Medium,
            thinking: true,
            tools: &[],
        };
        assert!(request.body().get("model").is_none());
    }

    #[test]
    fn the_plan_is_read_from_the_usage_reply() {
        let body = r#"{"success":true,"message":{"ai_plan":"developer","bonus":0,"max_tokens":4200000,"remaining_tokens":3150000.5,"suspended":false,"next_reset_at":null}}"#;
        let usage = super::parse_usage(body).expect("parsed");
        assert_eq!(usage.ai_plan, "developer");
        assert!((usage.remaining_tokens - 3_150_000.5).abs() < f64::EPSILON);
        assert!(super::parse_usage("<html>").is_err());
    }

    #[test]
    fn the_usage_endpoint_is_a_destination_the_allowlist_permits() {
        assert!(
            erpc_auth::allowlist::ensure_token_destination(
                erpc_auth::credential::Audience::AuthApi,
                super::USAGE_URL
            )
            .is_ok()
        );
    }

    #[test]
    fn a_quick_turn_uses_the_quick_model_without_thinking_and_caches_the_prompt() {
        let system = ["base".to_owned(), "skills".to_owned()];
        let body = ChatRequest {
            system: &system,
            messages: &[],
            model: super::QUICK_MODEL,
            max_tokens: 512,
            effort: Effort::Low,
            thinking: false,
            tools: &[],
        }
        .body();
        assert_eq!(body["model"], "erpc-ai-small");
        assert!(body.get("thinking").is_none(), "no thinking for small talk");
        assert!(body.get("tools").is_none(), "no tools, no field");
        assert!(body["system"][0].get("cache_control").is_none());
        assert_eq!(body["system"][1]["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn the_chat_endpoint_is_a_declared_host() {
        assert!(erpc_core::endpoints::ensure_service_url(CHAT_URL).is_ok());
    }

    #[test]
    fn the_x_search_endpoint_is_a_declared_token_destination() {
        for url in super::X_ENDPOINT_URLS {
            assert!(
                erpc_core::endpoints::ensure_service_url(url).is_ok(),
                "{url}"
            );
            assert!(
                erpc_auth::allowlist::ensure_token_destination(
                    erpc_auth::credential::Audience::AuthApi,
                    url
                )
                .is_ok(),
                "{url}"
            );
        }
        assert_eq!(
            super::encode_x_account_path_segment(" @erpc_Global ").expect("handle"),
            "erpc_Global"
        );
        assert_eq!(
            super::encode_x_account_path_segment("acct_0123456789ABCDEF01234567")
                .expect("account ref"),
            "acct_0123456789abcdef01234567"
        );
        for bad in [
            "",
            "../admin",
            "acct_zzzzzzzzzzzzzzzzzzzzzzzz",
            "@bad-hyphen",
            "a/b",
        ] {
            assert!(
                super::encode_x_account_path_segment(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn an_x_search_reply_treats_401_as_unauthorized_and_keeps_refusals() {
        assert!(matches!(
            super::parse_x_search_reply(401, r#"{"error":"unauthorized"}"#),
            Err(ApiError::Unauthorized)
        ));
        let x_reauth = super::parse_x_search_reply(401, r#"{"error":"x_account_reauth_required"}"#)
            .expect("x oauth reauth is a tool refusal, not an ERPC session loss");
        assert_eq!(x_reauth.status, 401);
        assert_eq!(x_reauth.body["error"], "x_account_reauth_required");
        let forbidden =
            super::parse_x_search_reply(403, r#"{"error":"x_plan_ineligible"}"#).expect("403");
        assert_eq!(forbidden.status, 403);
        assert_eq!(forbidden.body["error"], "x_plan_ineligible");
        let bad_gateway =
            super::parse_x_search_reply(502, "<html>bad gateway</html>").expect("502");
        assert_eq!(bad_gateway.status, 502);
        assert_eq!(bad_gateway.body, serde_json::Value::Null);
    }

    #[test]
    fn events_are_found_across_chunk_boundaries() {
        let mut parser = SseParser::default();
        assert!(
            parser
                .push(b"event: content_block_delta\ndata: {\"a\":")
                .is_empty()
        );
        let events = parser.push(b"1}\n\nevent: ping\ndata: {}\n\n");
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0],
            ("content_block_delta".to_owned(), "{\"a\":1}".to_owned())
        );
    }

    #[test]
    fn a_character_split_between_chunks_arrives_whole() {
        let event = "data: {\"t\":\"在庫\"}\n\n".as_bytes();
        // Split inside the three bytes of 在.
        let cut = event.iter().position(|&b| b == 0xE5).expect("在") + 1;
        let mut parser = SseParser::default();
        assert!(parser.push(&event[..cut]).is_empty());
        let events = parser.push(&event[cut..]);
        assert_eq!(
            events,
            [("message".to_owned(), "{\"t\":\"在庫\"}".to_owned())]
        );
    }

    #[test]
    fn a_stream_becomes_an_answer() {
        let stream = concat!(
            "event: message_start\r\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":12}}}\r\n\r\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":3}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
        );
        let mut parser = SseParser::default();
        let mut answer = Answer::default();
        let mut shown = String::new();
        for (event, data) in parser.push(stream.as_bytes()) {
            apply(&mut answer, &event, &data, &mut |t| shown.push_str(t)).expect("no error");
        }
        assert_eq!(answer.text, "Hello");
        assert_eq!(shown, "Hello");
        assert_eq!(answer.stop_reason.as_deref(), Some("end_turn"));
        assert_eq!(
            (answer.input_tokens, answer.output_tokens),
            (Some(12), Some(3))
        );
    }

    #[test]
    fn thinking_and_text_blocks_are_rebuilt_for_replay() {
        let stream = concat!(
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig-1\"}}\n\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi\"}}\n\n",
        );
        let mut parser = SseParser::default();
        let mut answer = Answer::default();
        for (event, data) in parser.push(stream.as_bytes()) {
            apply(&mut answer, &event, &data, &mut |_| {}).expect("no error");
        }
        assert_eq!(answer.content.len(), 2);
        assert_eq!(answer.content[0]["type"], "thinking");
        assert_eq!(answer.content[0]["signature"], "sig-1");
        assert_eq!(answer.content[1]["text"], "Hi");
    }

    #[test]
    fn tools_are_sent_when_there_are_some() {
        let tools = [serde_json::json!({
            "name": "lookup",
            "description": "d",
            "input_schema": { "type": "object" },
        })];
        let body = ChatRequest {
            system: &["s".to_owned()],
            messages: &[],
            model: super::DEFAULT_MODEL,
            max_tokens: 512,
            effort: Effort::Low,
            thinking: false,
            tools: &tools,
        }
        .body();
        assert_eq!(body["tools"][0]["name"], "lookup");
    }

    #[test]
    fn a_tool_call_is_rebuilt_with_its_input() {
        let stream = concat!(
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"lookup\",\"input\":{}}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"query\\\": \\\"東\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"京\\\"}\"}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_2\",\"name\":\"ping\",\"input\":{}}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
        );
        let mut parser = SseParser::default();
        let mut answer = Answer::default();
        for (event, data) in parser.push(stream.as_bytes()) {
            apply(&mut answer, &event, &data, &mut |_| {}).expect("no error");
        }
        assert_eq!(answer.stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(
            answer.content[0],
            serde_json::json!({ "type": "tool_use", "id": "toolu_1", "name": "lookup", "input": { "query": "東京" } })
        );
        assert_eq!(answer.content[1]["input"], serde_json::json!({}));
    }

    #[test]
    fn a_tool_call_whose_input_is_not_json_is_an_error() {
        let mut answer = Answer::default();
        for data in [
            "{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"n\",\"input\":{}}}",
            "{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\"}}",
        ] {
            apply(&mut answer, "message", data, &mut |_| {}).expect("no error yet");
        }
        assert!(
            apply(
                &mut answer,
                "message",
                "{\"type\":\"content_block_stop\",\"index\":0}",
                &mut |_| {}
            )
            .is_err()
        );
    }

    #[test]
    fn a_refusal_carries_its_reason() {
        let mut answer = Answer::default();
        apply(
            &mut answer,
            "message_delta",
            "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"type\":\"refusal\",\"category\":\"cyber\",\"explanation\":\"not this\"}}}",
            &mut |_| {},
        )
        .expect("no error");
        let refusal = answer.refusal.expect("a refusal");
        assert_eq!(refusal.category.as_deref(), Some("cyber"));
        assert_eq!(refusal.explanation.as_deref(), Some("not this"));
    }

    #[test]
    fn only_the_last_message_carries_the_history_breakpoint() {
        let messages = [
            serde_json::json!({ "role": "user", "content": "a" }),
            serde_json::json!({ "role": "assistant", "content": [{ "type": "text", "text": "b" }] }),
            serde_json::json!({ "role": "user", "content": "c" }),
        ];
        let out = super::with_history_breakpoint(&messages);
        assert_eq!(out[0]["content"], "a");
        assert!(out[1]["content"][0].get("cache_control").is_none());
        assert_eq!(out[2]["content"][0]["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn an_error_event_is_an_error() {
        let mut answer = Answer::default();
        let err = apply(
            &mut answer,
            "error",
            "{\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}",
            &mut |_| {},
        );
        // Its kind, not the provider's words.
        assert_eq!(err, Err("overloaded_error".to_owned()));
    }
}
