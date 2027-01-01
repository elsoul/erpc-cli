// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    MAX_POST_TEXT_UTF16, Map, PreparedCreatePost, TargetPostMutation, Value, account_refusal, ai,
    check_allowed_keys, detect_x_post_url_entity, disallowed_char, json, parse_numeric_id,
    parse_optional_numeric_id, parse_required_account, pick, project_public_account,
    query_holds_secret,
};

pub(super) fn parse_create_post_input(input: &Value) -> Result<PreparedCreatePost, String> {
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

pub(super) fn parse_target_post_write_input(
    input: &Value,
    tool: &str,
) -> Result<(String, String), String> {
    let fields = check_allowed_keys(input, tool, &["account", "post_id"])?;
    let account = parse_required_account(fields.get("account"))?;
    let post_id = parse_numeric_id(fields.get("post_id"), "post_id")?;
    Ok((account, post_id))
}

pub(super) fn project_post(raw: &Value) -> Option<Value> {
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

pub(super) fn project_media(raw: Option<&Value>) -> Option<Vec<Value>> {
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

pub(super) fn project_single_post_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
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

pub(super) fn project_batch_posts_reply(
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

pub(super) fn project_user_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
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

pub(super) fn project_create_post_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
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

pub(super) fn project_target_mutation_reply(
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
