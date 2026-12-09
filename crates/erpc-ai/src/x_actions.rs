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
pub(crate) const MAX_POST_TEXT_UTF16: usize = 4_000;

/// Maximum post IDs in one `x_get_posts` batch call.
pub(crate) const MAX_BATCH_POST_IDS: usize = 20;

/// Estimated ERPC AI tokens for a plain `x_create_post` (`$0.015 * 1.5`).
pub(crate) const CREATE_POST_PLAIN_TOKENS: &str = "5,625";

/// Estimated ERPC AI tokens for an `x_create_post` carrying a URL or bare-domain
/// entity (`$0.200 * 1.5`).
pub(crate) const CREATE_POST_URL_TOKENS: &str = "75,000";

/// Estimated ERPC AI tokens for `delete`, `like`, `unlike`, `repost` and
/// `unrepost` (`$0.010 * 1.5`).
pub(crate) const MUTATION_TOKENS: &str = "3,750";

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

impl TargetPostMutation {
    const fn tool_name(self) -> &'static str {
        match self {
            Self::Delete => "x_delete_post",
            Self::Like => "x_like_post",
            Self::Unlike => "x_unlike_post",
            Self::Repost => "x_repost_post",
            Self::Unrepost => "x_unrepost_post",
        }
    }

    const fn url(self) -> &'static str {
        match self {
            Self::Delete => ai::X_POSTS_DELETE_URL,
            Self::Like => ai::X_POSTS_LIKE_URL,
            Self::Unlike => ai::X_POSTS_UNLIKE_URL,
            Self::Repost => ai::X_POSTS_REPOST_URL,
            Self::Unrepost => ai::X_POSTS_UNREPOST_URL,
        }
    }

    const fn required_scope(self) -> &'static str {
        match self {
            Self::Delete | Self::Repost | Self::Unrepost => "tweet.write",
            Self::Like | Self::Unlike => "like.write",
        }
    }

    const fn result_flag_key(self) -> &'static str {
        match self {
            Self::Delete => "deleted",
            Self::Like | Self::Unlike => "liked",
            Self::Repost | Self::Unrepost => "reposted",
        }
    }

    fn confirmation_title(self, username: &str, post_id: &str) -> String {
        match self {
            Self::Delete => t!(
                "confirm.x.delete_post_title",
                post_id = post_id,
                username = username
            ),
            Self::Like => t!(
                "confirm.x.like_post_title",
                post_id = post_id,
                username = username
            ),
            Self::Unlike => t!(
                "confirm.x.unlike_post_title",
                post_id = post_id,
                username = username
            ),
            Self::Repost => t!(
                "confirm.x.repost_post_title",
                post_id = post_id,
                username = username
            ),
            Self::Unrepost => t!(
                "confirm.x.unrepost_post_title",
                post_id = post_id,
                username = username
            ),
        }
    }
}

/// Runs `x_get_post`.
pub(crate) async fn get_post(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let body = build_get_post_request(input)?;
    let reply = ai::x_post_json(
        client,
        token,
        ai::X_POSTS_GET_URL,
        &body,
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(map_api_err)?;
    project_single_post_reply(&reply)
}

/// Runs `x_get_posts`.
pub(crate) async fn get_posts(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let body = build_get_posts_request(input)?;
    let reply = ai::x_post_json(
        client,
        token,
        ai::X_POSTS_BATCH_URL,
        &body,
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(map_api_err)?;
    project_batch_posts_reply("x_get_posts", &reply, false)
}

/// Runs `x_get_user_posts`.
pub(crate) async fn get_user_posts(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let body = build_get_user_posts_request(input)?;
    let reply = ai::x_post_json(
        client,
        token,
        ai::X_USERS_POSTS_URL,
        &body,
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(map_api_err)?;
    project_batch_posts_reply("x_get_user_posts", &reply, true)
}

/// Runs `x_get_user`.
pub(crate) async fn get_user(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let body = build_get_user_request(input)?;
    let reply = ai::x_post_json(
        client,
        token,
        ai::X_USERS_GET_URL,
        &body,
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(map_api_err)?;
    project_user_reply(&reply)
}

/// Runs `x_create_post` after resolving `account` and obtaining human confirmation.
pub(crate) async fn create_post(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
) -> Result<Value, String> {
    let confirm = confirm.ok_or_else(|| NO_TERMINAL_FOR_WRITE.to_owned())?;
    let prepared = parse_create_post_input(input)?;
    let account = resolve_linked_account(client, token, &prepared.account_selector).await?;
    ensure_account_grants_scope(&account, "tweet.write")?;

    let ask = build_create_post_confirmation(&account, &prepared);
    if !confirm.confirm(&ask).await {
        return Err("the user declined publishing the X post".to_owned());
    }

    let mut body = Map::new();
    body.insert(
        "account".to_owned(),
        Value::String(account.account_ref.clone()),
    );
    body.insert("text".to_owned(), Value::String(prepared.text));
    if let Some(reply_id) = prepared.reply_to_post_id {
        body.insert("replyToPostId".to_owned(), Value::String(reply_id));
    }
    if let Some(quote_id) = prepared.quote_post_id {
        body.insert("quotePostId".to_owned(), Value::String(quote_id));
    }

    let reply = ai::x_post_json(
        client,
        token,
        ai::X_POSTS_CREATE_URL,
        &Value::Object(body),
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(|err| write_unanswered("x_create_post", err))?;
    write_outcome("x_create_post", &reply, project_create_post_reply(&reply))
}

/// Runs one of `x_delete_post`, `x_like_post`, `x_unlike_post`, `x_repost_post`,
/// or `x_unrepost_post` after resolving `account` and obtaining human confirmation.
pub(crate) async fn mutate_target_post(
    mutation: TargetPostMutation,
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
) -> Result<Value, String> {
    let tool = mutation.tool_name();
    let confirm = confirm.ok_or_else(|| NO_TERMINAL_FOR_WRITE.to_owned())?;
    let (account_selector, post_id) = parse_target_post_write_input(input, tool)?;
    let account = resolve_linked_account(client, token, &account_selector).await?;
    ensure_account_grants_scope(&account, mutation.required_scope())?;

    let ask = Confirmation {
        title: mutation.confirmation_title(&account.username, &post_id),
        lines: vec![
            (t!("confirm.label.account"), account.display_label()),
            (t!("confirm.label.post_id"), post_id.clone()),
            (
                t!("confirm.label.estimated_tokens"),
                t!("confirm.x.tokens_plain", tokens = MUTATION_TOKENS),
            ),
        ],
    };
    if !confirm.confirm(&ask).await {
        return Err(format!("the user declined {tool}"));
    }

    let reply = ai::x_post_json(
        client,
        token,
        mutation.url(),
        &json!({
            "account": account.account_ref,
            "postId": post_id,
        }),
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(|err| write_unanswered(tool, err))?;
    write_outcome(
        tool,
        &reply,
        project_target_mutation_reply(mutation, &reply),
    )
}

/// What the model is told when a write the person said yes to got no answer:
/// it may have gone through and been charged, so it is not to be sent again
/// before the person looks on X. A refused session is said as such.
fn write_unanswered(tool: &str, err: erpc_api::ApiError) -> String {
    match err {
        err @ (erpc_api::ApiError::Http(_) | erpc_api::ApiError::Malformed(_)) => format!(
            "{tool} may or may not have gone through, and may have been charged: user-api did \
             not answer in a way erpc can read ({err}). Ask the user to check the account on X \
             before trying it again."
        ),
        other => map_api_err(other),
    }
}

/// A write user-api answered: a definite refusal (4xx with its reason) is
/// said as one; a reply erpc cannot read, a 5xx, or user-api saying X's own
/// answer was unreadable or unknown means the write may have gone through
/// and been charged, so it is not to be sent again before the person looks.
fn write_outcome(
    tool: &str,
    reply: &ai::XSearchReply,
    projected: Result<Value, String>,
) -> Result<Value, String> {
    let why = match projected {
        Ok(value) => return Ok(value),
        Err(why) => why,
    };
    let code = reply
        .body
        .get("error")
        .and_then(Value::as_str)
        .map(clean_code)
        .unwrap_or_default();
    let unknown = reply.status == 200
        || reply.status >= 500
        || matches!(
            code.as_str(),
            "x_api_invalid_response" | "x_api_outcome_unknown"
        );
    if unknown {
        let answered = if code.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            format!("HTTP {}, {code}", reply.status)
        };
        Err(format!(
            "{tool} may or may not have gone through, and may have been charged: user-api \
             answered {answered}, and erpc cannot tell from it what X did. Ask the user to check \
             the account on X before trying it again."
        ))
    } else {
        Err(why)
    }
}

fn ensure_account_grants_scope(account: &LinkedXAccount, required: &str) -> Result<(), String> {
    if account.scopes.iter().any(|s| s == required) {
        Ok(())
    } else {
        Err(format!(
            "linked X account @{} does not grant {required}; re-link it with x_link_account",
            account.username
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedCreatePost {
    pub(crate) account_selector: String,
    pub(crate) text: String,
    pub(crate) reply_to_post_id: Option<String>,
    pub(crate) quote_post_id: Option<String>,
    pub(crate) url_entity_detected: bool,
}

pub(crate) fn build_create_post_confirmation(
    account: &LinkedXAccount,
    prepared: &PreparedCreatePost,
) -> Confirmation {
    let mut lines = vec![
        (t!("confirm.label.account"), account.display_label()),
        (t!("confirm.label.post"), shown_post_text(&prepared.text)),
    ];
    if let Some(reply_id) = &prepared.reply_to_post_id {
        lines.push((t!("confirm.label.reply_to"), reply_id.clone()));
    }
    if let Some(quote_id) = &prepared.quote_post_id {
        lines.push((t!("confirm.label.quote_post"), quote_id.clone()));
    }
    // user-api decides whether the post holds a link or a domain, and so
    // what it costs. Where erpc sees none, the higher amount is shown too,
    // so the person never sees less than may be charged.
    let cost_line = if prepared.url_entity_detected {
        t!("confirm.x.tokens_url", tokens = CREATE_POST_URL_TOKENS)
    } else {
        t!(
            "confirm.x.tokens_plain_or_url",
            tokens = CREATE_POST_PLAIN_TOKENS,
            url_tokens = CREATE_POST_URL_TOKENS
        )
    };
    lines.push((t!("confirm.label.estimated_tokens"), cost_line));

    Confirmation {
        title: t!("confirm.x.create_post_title", username = &account.username),
        lines,
    }
}

/// Shows the complete post body without truncation so nothing past a preview
/// cutoff can be hidden from the person approving at the terminal. Line breaks,
/// tabs, backslashes, control characters and zero-width/bidirectional characters
/// are escaped explicitly so the post cannot overwrite or spoof other
/// confirmation rows.
fn shown_post_text(text: &str) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || crate::commands::hidden(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

fn check_allowed_keys<'a>(
    input: &'a Value,
    tool: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, String> {
    let fields = input
        .as_object()
        .ok_or_else(|| format!("{tool} input must be a JSON object"))?;
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{tool} does not take a field named {key:?}"));
        }
    }
    Ok(fields)
}

fn parse_numeric_id(raw: Option<&Value>, field: &str) -> Result<String, String> {
    let text = raw
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field} is required and must be a numeric ID string"))?
        .trim();
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field} must be 1 to 20 ASCII digits"));
    }
    Ok(text.to_owned())
}

fn parse_optional_numeric_id(raw: Option<&Value>, field: &str) -> Result<Option<String>, String> {
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_numeric_id(Some(v), field).map(Some),
    }
}

fn parse_optional_account(raw: Option<&Value>) -> Result<Option<String>, String> {
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "account must be a string".to_owned())?;
            let (canonical, _) = parse_account_selector(s)?;
            Ok(Some(canonical))
        }
    }
}

fn parse_required_account(raw: Option<&Value>) -> Result<String, String> {
    let s = raw.and_then(Value::as_str).ok_or_else(|| {
        "account is required on every X write tool and must be a string".to_owned()
    })?;
    let (canonical, _) = parse_account_selector(s)?;
    Ok(canonical)
}

fn parse_optional_handle(raw: Option<&Value>, field: &str) -> Result<Option<String>, String> {
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| format!("{field} must be a string"))?
                .trim();
            let handle = s.strip_prefix('@').unwrap_or(s);
            if handle.is_empty()
                || handle.len() > 15
                || !handle
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(format!(
                    "{field} must be a valid X handle (1 to 15 ASCII letters, digits or _)"
                ));
            }
            Ok(Some(handle.to_owned()))
        }
    }
}

pub(crate) fn build_get_post_request(input: &Value) -> Result<Value, String> {
    let fields = check_allowed_keys(input, "x_get_post", &["post_id", "account"])?;
    let post_id = parse_numeric_id(fields.get("post_id"), "post_id")?;
    let account = parse_optional_account(fields.get("account"))?;
    let mut out = Map::new();
    out.insert("postId".to_owned(), Value::String(post_id));
    if let Some(acct) = account {
        out.insert("account".to_owned(), Value::String(acct));
    }
    Ok(Value::Object(out))
}

pub(crate) fn build_get_posts_request(input: &Value) -> Result<Value, String> {
    let fields = check_allowed_keys(input, "x_get_posts", &["post_ids", "account"])?;
    let arr = fields
        .get("post_ids")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "post_ids is required and must be an array of 1 to 20 post IDs".to_owned()
        })?;
    if arr.is_empty() || arr.len() > MAX_BATCH_POST_IDS {
        return Err(format!(
            "post_ids must contain 1 to {MAX_BATCH_POST_IDS} post IDs"
        ));
    }
    let mut ids = Vec::new();
    for item in arr {
        let id = parse_numeric_id(Some(item), "post_ids item")?;
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let account = parse_optional_account(fields.get("account"))?;
    let mut out = Map::new();
    out.insert(
        "postIds".to_owned(),
        Value::Array(ids.into_iter().map(Value::String).collect()),
    );
    if let Some(acct) = account {
        out.insert("account".to_owned(), Value::String(acct));
    }
    Ok(Value::Object(out))
}

pub(crate) fn build_get_user_posts_request(input: &Value) -> Result<Value, String> {
    let fields = check_allowed_keys(
        input,
        "x_get_user_posts",
        &[
            "username",
            "user_id",
            "max_results",
            "next_cursor",
            "exclude",
            "account",
        ],
    )?;
    let username = parse_optional_handle(fields.get("username"), "username")?;
    let user_id = parse_optional_numeric_id(fields.get("user_id"), "user_id")?;
    if username.is_some() && user_id.is_some() {
        return Err("pass either username or user_id, not both".to_owned());
    }
    let max_results = match fields.get("max_results") {
        None | Some(Value::Null) => 10_u64,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "max_results must be an integer between 5 and 25".to_owned())?;
            if !(5..=25).contains(&n) {
                return Err("max_results must be between 5 and 25".to_owned());
            }
            n
        }
    };
    let pagination_token = match fields.get("next_cursor") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| "next_cursor must be a string".to_owned())?
                .trim();
            if s.is_empty()
                || s.len() > 256
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err("next_cursor is invalid".to_owned());
            }
            Some(s.to_owned())
        }
    };
    let exclude = match fields.get("exclude") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "exclude must be an array of 'replies' or 'retweets'".to_owned())?;
            if arr.len() > 10 {
                return Err("exclude takes at most 10 items".to_owned());
            }
            let mut list = Vec::new();
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|&k| k == "replies" || k == "retweets")
                    .ok_or_else(|| "exclude items must be 'replies' or 'retweets'".to_owned())?;
                if !list.contains(&s) {
                    list.push(s);
                }
            }
            list
        }
    };
    let account = parse_optional_account(fields.get("account"))?;

    let mut out = Map::new();
    out.insert("maxResults".to_owned(), json!(max_results));
    if let Some(u) = username {
        out.insert("username".to_owned(), Value::String(u));
    }
    if let Some(uid) = user_id {
        out.insert("userId".to_owned(), Value::String(uid));
    }
    if let Some(tok) = pagination_token {
        out.insert("paginationToken".to_owned(), Value::String(tok));
    }
    if !exclude.is_empty() {
        out.insert(
            "exclude".to_owned(),
            Value::Array(
                exclude
                    .into_iter()
                    .map(|s| Value::String(s.to_owned()))
                    .collect(),
            ),
        );
    }
    if let Some(acct) = account {
        out.insert("account".to_owned(), Value::String(acct));
    }
    Ok(Value::Object(out))
}

pub(crate) fn build_get_user_request(input: &Value) -> Result<Value, String> {
    let fields = check_allowed_keys(input, "x_get_user", &["username", "user_id", "account"])?;
    let username = parse_optional_handle(fields.get("username"), "username")?;
    let user_id = parse_optional_numeric_id(fields.get("user_id"), "user_id")?;
    if username.is_some() == user_id.is_some() {
        return Err("provide exactly one of username or user_id".to_owned());
    }
    let account = parse_optional_account(fields.get("account"))?;
    let mut out = Map::new();
    if let Some(u) = username {
        out.insert("username".to_owned(), Value::String(u));
    }
    if let Some(uid) = user_id {
        out.insert("userId".to_owned(), Value::String(uid));
    }
    if let Some(acct) = account {
        out.insert("account".to_owned(), Value::String(acct));
    }
    Ok(Value::Object(out))
}

pub(crate) fn parse_create_post_input(input: &Value) -> Result<PreparedCreatePost, String> {
    let fields = check_allowed_keys(
        input,
        "x_create_post",
        &["account", "text", "reply_to_post_id", "quote_post_id"],
    )?;
    let account_selector = parse_required_account(fields.get("account"))?;
    let raw_text = fields
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "text is required and must be a string".to_owned())?;
    if raw_text.trim().is_empty() {
        return Err("text must not be empty".to_owned());
    }
    if raw_text.encode_utf16().count() > MAX_POST_TEXT_UTF16 {
        return Err(format!(
            "text is longer than {MAX_POST_TEXT_UTF16} UTF-16 characters; shorten it"
        ));
    }
    if raw_text.chars().any(disallowed_char) {
        return Err("text contains control or bidirectional override characters".to_owned());
    }
    if query_holds_secret(raw_text) {
        return Err(
            "refused to publish X post: text appears to contain a secret, key or token".to_owned(),
        );
    }
    let reply_to_post_id =
        parse_optional_numeric_id(fields.get("reply_to_post_id"), "reply_to_post_id")?;
    let quote_post_id = parse_optional_numeric_id(fields.get("quote_post_id"), "quote_post_id")?;
    let url_entity_detected = detect_x_post_url_entity(raw_text);

    Ok(PreparedCreatePost {
        account_selector,
        text: raw_text.to_owned(),
        reply_to_post_id,
        quote_post_id,
        url_entity_detected,
    })
}

pub(crate) fn parse_target_post_write_input(
    input: &Value,
    tool: &str,
) -> Result<(String, String), String> {
    let fields = check_allowed_keys(input, tool, &["account", "post_id"])?;
    let account = parse_required_account(fields.get("account"))?;
    let post_id = parse_numeric_id(fields.get("post_id"), "post_id")?;
    Ok((account, post_id))
}

fn project_post(raw: &Value) -> Option<Value> {
    let obj = raw.as_object()?;
    let id = obj.get("id")?.as_str()?;
    let text = obj.get("text")?.as_str()?;
    let mut out = pick(
        raw,
        &[
            "id",
            "text",
            "authorId",
            "createdAt",
            "conversationId",
            "inReplyToUserId",
            "lang",
            "publicMetrics",
            "referencedPosts",
            "entities",
        ],
    );
    out["id"] = Value::String(id.to_owned());
    out["text"] = Value::String(text.to_owned());
    Some(out)
}

fn project_media(raw: Option<&Value>) -> Option<Vec<Value>> {
    let items = raw?.as_array()?;
    let mut out = Vec::new();
    for item in items {
        let mut projected = pick(
            item,
            &[
                "type",
                "url",
                "preview_image_url",
                "alt_text",
                "width",
                "height",
                "duration_ms",
            ],
        );
        // Renamed from `media_key` to `mediaId` so `secrets::tool_result`
        // (which masks fields ending in `key`) preserves the public media ID.
        if let Some(mk) = item.get("media_key").and_then(Value::as_str) {
            projected["mediaId"] = Value::String(mk.to_owned());
        }
        out.push(projected);
    }
    if out.is_empty() { None } else { Some(out) }
}

pub(crate) fn project_single_post_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
    if reply.status != 200 {
        return Err(account_refusal("x_get_post", reply.status, &reply.body));
    }
    let account = project_public_account(reply.body.get("account").unwrap_or(&Value::Null))
        .ok_or_else(|| "user-api returned an x_get_post reply without account".to_owned())?;
    let post = project_post(reply.body.get("post").unwrap_or(&Value::Null))
        .ok_or_else(|| "user-api returned an x_get_post reply without post".to_owned())?;
    let usage = pick(
        reply.body.get("usage").unwrap_or(&Value::Null),
        &["xPostsFetched", "chargedErpcAiTokens"],
    );
    let mut out = Map::new();
    out.insert("account".to_owned(), account);
    out.insert("post".to_owned(), post);
    if let Some(media) = project_media(reply.body.get("media")) {
        out.insert("media".to_owned(), Value::Array(media));
    }
    out.insert("usage".to_owned(), usage);
    Ok(Value::Object(out))
}

pub(crate) fn project_batch_posts_reply(
    tool: &str,
    reply: &ai::XSearchReply,
    is_timeline: bool,
) -> Result<Value, String> {
    if reply.status != 200 {
        return Err(account_refusal(tool, reply.status, &reply.body));
    }
    let account = project_public_account(reply.body.get("account").unwrap_or(&Value::Null))
        .ok_or_else(|| format!("user-api returned an {tool} reply without account"))?;
    let posts: Vec<Value> = reply
        .body
        .get("posts")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("user-api returned an {tool} reply without posts"))?
        .iter()
        .filter_map(project_post)
        .collect();
    let usage = pick(
        reply.body.get("usage").unwrap_or(&Value::Null),
        &["xPostsFetched", "xUsersFetched", "chargedErpcAiTokens"],
    );
    let mut out = Map::new();
    out.insert("account".to_owned(), account);
    if is_timeline && let Some(own) = reply.body.get("ownTimeline").and_then(Value::as_bool) {
        out.insert("ownTimeline".to_owned(), Value::Bool(own));
    }
    out.insert("posts".to_owned(), Value::Array(posts));
    // Renamed from `nextPaginationToken` to `nextCursor` so `secrets::tool_result`
    // (which masks fields ending in `token`) leaves the pagination cursor intact.
    if is_timeline
        && let Some(cursor) = reply
            .body
            .get("nextPaginationToken")
            .and_then(Value::as_str)
    {
        out.insert("nextCursor".to_owned(), Value::String(cursor.to_owned()));
    }
    if let Some(media) = project_media(reply.body.get("media")) {
        out.insert("media".to_owned(), Value::Array(media));
    }
    out.insert("usage".to_owned(), usage);
    Ok(Value::Object(out))
}

pub(crate) fn project_user_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
    if reply.status != 200 {
        return Err(account_refusal("x_get_user", reply.status, &reply.body));
    }
    let account = project_public_account(reply.body.get("account").unwrap_or(&Value::Null))
        .ok_or_else(|| "user-api returned an x_get_user reply without account".to_owned())?;
    let raw_user = reply.body.get("user").unwrap_or(&Value::Null);
    if raw_user.get("id").and_then(Value::as_str).is_none()
        || raw_user.get("username").and_then(Value::as_str).is_none()
    {
        return Err("user-api returned an x_get_user reply without user".to_owned());
    }
    let user = pick(
        raw_user,
        &[
            "id",
            "username",
            "name",
            "description",
            "createdAt",
            "verified",
            "publicMetrics",
        ],
    );
    let usage = pick(
        reply.body.get("usage").unwrap_or(&Value::Null),
        &["xUsersFetched", "chargedErpcAiTokens"],
    );
    Ok(json!({
        "account": account,
        "user": user,
        "usage": usage,
    }))
}

pub(crate) fn project_create_post_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
    if reply.status != 200 {
        return Err(account_refusal("x_create_post", reply.status, &reply.body));
    }
    let account = project_public_account(reply.body.get("account").unwrap_or(&Value::Null))
        .ok_or_else(|| "user-api returned an x_create_post reply without account".to_owned())?;
    let raw_post = reply.body.get("post").unwrap_or(&Value::Null);
    if raw_post.get("id").and_then(Value::as_str).is_none() {
        return Err("user-api returned an x_create_post reply without post.id".to_owned());
    }
    let post = pick(raw_post, &["id", "text", "url"]);
    let url_detected = reply
        .body
        .get("urlEntityDetected")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let usage = pick(
        reply.body.get("usage").unwrap_or(&Value::Null),
        &["chargedErpcAiTokens"],
    );
    Ok(json!({
        "account": account,
        "post": post,
        "urlEntityDetected": url_detected,
        "usage": usage,
    }))
}

pub(crate) fn project_target_mutation_reply(
    mutation: TargetPostMutation,
    reply: &ai::XSearchReply,
) -> Result<Value, String> {
    let tool = mutation.tool_name();
    if reply.status != 200 {
        return Err(account_refusal(tool, reply.status, &reply.body));
    }
    let account = project_public_account(reply.body.get("account").unwrap_or(&Value::Null))
        .ok_or_else(|| format!("user-api returned an {tool} reply without account"))?;
    let post_id = reply
        .body
        .get("postId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("user-api returned an {tool} reply without postId"))?;
    let flag_key = mutation.result_flag_key();
    let flag = reply
        .body
        .get(flag_key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("user-api returned an {tool} reply without {flag_key}"))?;
    let usage = pick(
        reply.body.get("usage").unwrap_or(&Value::Null),
        &["chargedErpcAiTokens"],
    );
    let mut out = Map::new();
    out.insert("account".to_owned(), account);
    out.insert("postId".to_owned(), Value::String(post_id.to_owned()));
    out.insert(flag_key.to_owned(), Value::Bool(flag));
    out.insert("usage".to_owned(), usage);
    Ok(Value::Object(out))
}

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
