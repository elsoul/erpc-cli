// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, Confirm, Confirmation, LinkedXAccount, MUTATION_TOKENS, Map, NO_TERMINAL_FOR_WRITE,
    SecretString, TargetPostMutation, Value, ai, build_create_post_confirmation,
    build_get_post_request, build_get_posts_request, build_get_user_posts_request,
    build_get_user_request, clean_code, json, map_api_err, parse_create_post_input,
    parse_target_post_write_input, project_batch_posts_reply, project_create_post_reply,
    project_single_post_reply, project_target_mutation_reply, project_user_reply,
    resolve_linked_account, t,
};

impl TargetPostMutation {
    pub(super) const fn tool_name(self) -> &'static str {
        match self {
            Self::Delete => "x_delete_post",
            Self::Like => "x_like_post",
            Self::Unlike => "x_unlike_post",
            Self::Repost => "x_repost_post",
            Self::Unrepost => "x_unrepost_post",
        }
    }

    pub(super) const fn url(self) -> &'static str {
        match self {
            Self::Delete => ai::X_POSTS_DELETE_URL,
            Self::Like => ai::X_POSTS_LIKE_URL,
            Self::Unlike => ai::X_POSTS_UNLIKE_URL,
            Self::Repost => ai::X_POSTS_REPOST_URL,
            Self::Unrepost => ai::X_POSTS_UNREPOST_URL,
        }
    }

    pub(super) const fn required_scope(self) -> &'static str {
        match self {
            Self::Delete | Self::Repost | Self::Unrepost => "tweet.write",
            Self::Like | Self::Unlike => "like.write",
        }
    }

    pub(super) const fn result_flag_key(self) -> &'static str {
        match self {
            Self::Delete => "deleted",
            Self::Like | Self::Unlike => "liked",
            Self::Repost | Self::Unrepost => "reposted",
        }
    }

    pub(super) fn confirmation_title(self, username: &str, post_id: &str) -> String {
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
pub(super) fn write_unanswered(tool: &str, err: erpc_api::ApiError) -> String {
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
pub(super) fn write_outcome(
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

pub(super) fn ensure_account_grants_scope(
    account: &LinkedXAccount,
    required: &str,
) -> Result<(), String> {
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
