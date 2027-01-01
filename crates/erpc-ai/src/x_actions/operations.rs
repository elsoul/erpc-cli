// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CREATE_POST_PLAIN_TOKENS, CREATE_POST_URL_TOKENS, Confirmation, LinkedXAccount,
    MAX_BATCH_POST_IDS, Map, PreparedCreatePost, Value, json, parse_account_selector, t,
};

pub(super) fn build_create_post_confirmation(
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
pub(super) fn shown_post_text(text: &str) -> String {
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

pub(super) fn check_allowed_keys<'a>(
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

pub(super) fn parse_numeric_id(raw: Option<&Value>, field: &str) -> Result<String, String> {
    let text = raw
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{field} is required and must be a numeric ID string"))?
        .trim();
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field} must be 1 to 20 ASCII digits"));
    }
    Ok(text.to_owned())
}

pub(super) fn parse_optional_numeric_id(
    raw: Option<&Value>,
    field: &str,
) -> Result<Option<String>, String> {
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_numeric_id(Some(v), field).map(Some),
    }
}

pub(super) fn parse_optional_account(raw: Option<&Value>) -> Result<Option<String>, String> {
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

pub(super) fn parse_required_account(raw: Option<&Value>) -> Result<String, String> {
    let s = raw.and_then(Value::as_str).ok_or_else(|| {
        "account is required on every X write tool and must be a string".to_owned()
    })?;
    let (canonical, _) = parse_account_selector(s)?;
    Ok(canonical)
}

pub(super) fn parse_optional_handle(
    raw: Option<&Value>,
    field: &str,
) -> Result<Option<String>, String> {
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

pub(super) fn build_get_post_request(input: &Value) -> Result<Value, String> {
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

pub(super) fn build_get_posts_request(input: &Value) -> Result<Value, String> {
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

pub(super) fn build_get_user_posts_request(input: &Value) -> Result<Value, String> {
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

pub(super) fn build_get_user_request(input: &Value) -> Result<Value, String> {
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
