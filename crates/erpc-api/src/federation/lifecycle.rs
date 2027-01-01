// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, Audience, AuthClient, DeserializeOwned, ExchangePage, FederationError,
    MAX_EXCHANGES_LIMIT, NewRule, RULES_URL, Rule, RuleChange, SecretString, Value, invalid,
    is_cursor, is_rule_id, revoke_url, rule_url,
};

/// The URL of a page of the exchanges of the rule `id`: `limit` of them
/// (1 to [`MAX_EXCHANGES_LIMIT`]), after `cursor`.
///
/// # Errors
///
/// As [`rule_url`], and for a limit or cursor the account does not take.
pub fn exchanges_url(
    id: &str,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<String, FederationError> {
    let mut url = format!("{}/exchanges", rule_url(id)?);
    let mut separator = '?';
    if let Some(limit) = limit {
        if !(1..=MAX_EXCHANGES_LIMIT).contains(&limit) {
            return Err(invalid(format!(
                "a page is 1 to {MAX_EXCHANGES_LIMIT} exchanges"
            )));
        }
        url.push(separator);
        url.push_str("limit=");
        url.push_str(&limit.to_string());
        separator = '&';
    }
    if let Some(cursor) = cursor {
        if !is_cursor(cursor) {
            return Err(invalid(
                "that is not a cursor the account gave: give the one the last page printed"
                    .to_owned(),
            ));
        }
        url.push(separator);
        url.push_str("cursor=");
        url.push_str(cursor);
    }
    Ok(url)
}

/// Reads a reply: `data` of a success, or the refusal. A code is read
/// before the status, so a closed account is not taken for an ended
/// session.
pub(super) fn reply<T: DeserializeOwned>(status: u16, text: &str) -> Result<T, FederationError> {
    let body: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        let data = body
            .get("data")
            .filter(|_| body.get("success").and_then(Value::as_bool) != Some(false))
            .cloned()
            .ok_or_else(|| ApiError::Malformed("a success without data".to_owned()))?;
        return serde_json::from_value(data).map_err(|e| ApiError::Malformed(e.to_string()).into());
    }
    let message = body
        .get("message")
        .and_then(Value::as_str)
        .and_then(|m| crate::worker::one_line(m, MESSAGE_MAX));
    let code = body.get("code").and_then(Value::as_str);
    Err(match (code, status) {
        (Some("ACCOUNT_CLOSED"), _) => FederationError::AccountClosed,
        (Some("access_token_not_allowed"), _) => FederationError::AccessTokenNotAllowed,
        (Some("rule_not_found"), _) => FederationError::RuleNotFound,
        (Some("user_not_found"), _) => FederationError::UserNotFound,
        (Some("rule_limit_reached"), _) => FederationError::RuleLimitReached,
        (Some("rule_revoked"), _) => FederationError::RuleRevoked,
        (_, 401) => ApiError::Unauthorized.into(),
        (None, 400) => FederationError::BadRequest(
            message.unwrap_or_else(|| "the request is invalid".to_owned()),
        ),
        (_, 503) => FederationError::Unavailable,
        (code, status) => FederationError::Refused {
            status,
            code: code.and_then(|c| crate::worker::one_line(c, CODE_MAX)),
            message,
        },
    })
}

/// Reads a reply that is one rule (to a create, a read or an update),
/// from its status and body: the rule, or the refusal. A rule whose id is
/// not of the rule id's shape is not one (an empty success would
/// otherwise read as a rule with every field empty).
///
/// # Errors
///
/// [`FederationError`] for a refusal, and
/// [`ApiError::Malformed`] for a success that is not a rule.
pub fn rule_reply(status: u16, text: &str) -> Result<Rule, FederationError> {
    let rule: Rule = reply(status, text)?;
    if !is_rule_id(&rule.id) {
        return Err(ApiError::Malformed("a rule without a rule id".to_owned()).into());
    }
    Ok(rule)
}

/// Reads the reply to a revoke: as [`rule_reply`], and a rule that is not
/// `revoked` is not the answer to one.
///
/// # Errors
///
/// As [`rule_reply`], and [`ApiError::Malformed`] for a rule whose status
/// is not `revoked`.
pub fn revoke_reply(status: u16, text: &str) -> Result<Rule, FederationError> {
    let rule = rule_reply(status, text)?;
    if rule.status != "revoked" {
        return Err(ApiError::Malformed(
            "the answer to a revoke is a rule that is not revoked".to_owned(),
        )
        .into());
    }
    Ok(rule)
}

/// The longest message a refusal keeps, in characters.
pub(super) const MESSAGE_MAX: usize = 300;

/// The longest code a refusal keeps, in characters.
pub(super) const CODE_MAX: usize = 64;

/// Creates a rule, after checking it.
///
/// # Errors
///
/// [`FederationError::Invalid`] before anything is sent, and
/// [`FederationError::RuleLimitReached`], [`FederationError::UserNotFound`],
/// [`FederationError::AccountClosed`] or another [`FederationError`] when
/// the account refuses or the request fails.
pub async fn create(
    client: &AuthClient,
    access_token: &SecretString,
    rule: &NewRule,
) -> Result<Rule, FederationError> {
    rule.check()?;
    let body = serde_json::to_vec(rule).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .post_with_token(Audience::AuthApi, RULES_URL, access_token, body, None)
        .await
        .map_err(ApiError::from)?;
    rule_reply(status, &text)
}

/// The account's rules, newest first, revoked ones included.
///
/// # Errors
///
/// [`FederationError`] when the request fails or is refused.
pub async fn list(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<Vec<Rule>, FederationError> {
    let (status, text) = client
        .get_with_token(Audience::AuthApi, RULES_URL, access_token)
        .await
        .map_err(ApiError::from)?;
    let rules: Vec<Rule> = reply(status, &text)?;
    if rules.iter().any(|r| !is_rule_id(&r.id)) {
        return Err(ApiError::Malformed("a rule without a rule id".to_owned()).into());
    }
    Ok(rules)
}

/// The rule `id`.
///
/// # Errors
///
/// [`FederationError::Invalid`] for an id that is not one, before anything
/// is sent; [`FederationError::RuleNotFound`] when the account has no such
/// rule; [`FederationError`] otherwise.
pub async fn get(
    client: &AuthClient,
    access_token: &SecretString,
    id: &str,
) -> Result<Rule, FederationError> {
    let url = rule_url(id)?;
    let (status, text) = client
        .get_with_token(Audience::AuthApi, &url, access_token)
        .await
        .map_err(ApiError::from)?;
    rule_reply(status, &text)
}

/// Changes the rule `id`, after checking the change.
///
/// # Errors
///
/// [`FederationError::Invalid`] before anything is sent (an empty change
/// included); [`FederationError::RuleRevoked`] for a revoked rule;
/// [`FederationError`] otherwise.
pub async fn update(
    client: &AuthClient,
    access_token: &SecretString,
    id: &str,
    change: &RuleChange,
) -> Result<Rule, FederationError> {
    change.check()?;
    let url = rule_url(id)?;
    let body =
        serde_json::to_vec(&change.body()).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .patch_with_token(Audience::AuthApi, &url, access_token, body)
        .await
        .map_err(ApiError::from)?;
    rule_reply(status, &text)
}

/// Revokes the rule `id`. A rule already revoked is answered with the rule
/// as it is.
///
/// # Errors
///
/// As [`get`].
pub async fn revoke(
    client: &AuthClient,
    access_token: &SecretString,
    id: &str,
) -> Result<Rule, FederationError> {
    let url = revoke_url(id)?;
    let (status, text) = client
        .post_with_token(Audience::AuthApi, &url, access_token, b"{}".to_vec(), None)
        .await
        .map_err(ApiError::from)?;
    revoke_reply(status, &text)
}

/// A page of the exchanges of the rule `id`, newest first.
///
/// # Errors
///
/// As [`get`], and [`FederationError::Invalid`] for a limit or cursor the
/// account does not take.
pub async fn exchanges(
    client: &AuthClient,
    access_token: &SecretString,
    id: &str,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<ExchangePage, FederationError> {
    let url = exchanges_url(id, limit, cursor)?;
    let (status, text) = client
        .get_with_token(Audience::AuthApi, &url, access_token)
        .await
        .map_err(ApiError::from)?;
    page_reply(status, &text)
}

/// Reads a reply that is a page of exchanges: as [`reply`], and a next
/// cursor that is not of the shape [`is_cursor`] takes is not one, since
/// it is printed into a command to run next.
pub(super) fn page_reply(status: u16, text: &str) -> Result<ExchangePage, FederationError> {
    let page: ExchangePage = reply(status, text)?;
    if page.next_cursor.as_deref().is_some_and(|c| !is_cursor(c)) {
        return Err(ApiError::Malformed("a next cursor of another shape".to_owned()).into());
    }
    Ok(page)
}
