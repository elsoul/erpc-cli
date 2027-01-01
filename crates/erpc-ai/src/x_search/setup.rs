// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{MAX_CITATIONS, Value, ai, json};

pub(super) fn parse_optional_date(
    raw: Option<&Value>,
    field: &str,
) -> Result<Option<String>, String> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let text = value
        .as_str()
        .ok_or_else(|| format!("{field} must be a YYYY-MM-DD string"))?
        .trim();
    if !valid_iso_date(text) {
        return Err(format!(
            "{field} must be a valid calendar date in YYYY-MM-DD (2006-01-01 to 2100-12-31)"
        ));
    }
    Ok(Some(text.to_owned()))
}

pub(super) fn valid_iso_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10
        || !b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 4 | 7) {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
    {
        return false;
    }
    let Ok(year) = text[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = text[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = text[8..10].parse::<u32>() else {
        return false;
    };
    if !(2006..=2100).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

/// Projects user-api's reply to the named fields only, or formats a clean
/// refusal from the HTTP status and error code without echoing provider words.
pub(super) fn project_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
    if reply.status != 200 {
        return Err(refusal_message(reply.status, &reply.body));
    }
    let text = reply
        .body
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "user-api returned an x_search reply without text".to_owned())?;

    let citations: Vec<Value> = reply
        .body
        .get("citations")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(project_citation)
                .take(MAX_CITATIONS)
                .collect()
        })
        .unwrap_or_default();

    let usage = super::super::tools::pick(
        reply.body.get("usage").unwrap_or(&Value::Null),
        &[
            "xSearchCalls",
            "xPostsFetched",
            "xUsersFetched",
            "chargedErpcAiTokens",
        ],
    );

    Ok(json!({
        "text": text,
        "citations": citations,
        "usage": usage,
    }))
}

pub(super) fn project_citation(item: &Value) -> Option<Value> {
    let url = item.get("url").and_then(Value::as_str)?;
    let post_id = match item.get("postId") {
        Some(Value::String(s)) => Value::String(s.clone()),
        _ => Value::Null,
    };
    let handle = match item.get("handle") {
        Some(Value::String(s)) => Value::String(s.clone()),
        _ => Value::Null,
    };
    Some(json!({
        "url": url,
        "postId": post_id,
        "handle": handle,
    }))
}

pub(super) fn refusal_message(status: u16, body: &Value) -> String {
    let code = body
        .get("error")
        .and_then(Value::as_str)
        .map(clean_code)
        .filter(|s| !s.is_empty());

    match code.as_deref() {
        Some(c @ "x_plan_ineligible") => format!(
            "x_search requires a paid ERPC AI plan or a purchased ERPC AI token pack (HTTP {status}, error {c})"
        ),
        Some(c @ ("ai_token_limit_reached" | "insufficient_tokens")) if status < 500 => {
            let remaining = body.get("remaining_tokens").and_then(Value::as_f64);
            let estimated = body.get("estimated_tokens").and_then(Value::as_u64);
            match (remaining, estimated) {
                (Some(rem), Some(est)) => format!(
                    "not enough ERPC AI tokens for x_search: {rem:.0} remaining, {est} required for the hold (HTTP {status}, error {c})"
                ),
                _ => format!(
                    "not enough ERPC AI tokens to cover x_search (HTTP {status}, error {c})"
                ),
            }
        }
        Some(c @ "payment_auth_required") => format!(
            "x_search requires card payment authorisation on the ERPC dashboard first (HTTP {status}, error {c})"
        ),
        Some(c @ "ai_suspended") => crate::x_accounts::suspended(status, c, body),
        Some(c @ "ai_usage_settlement_pending") => format!(
            "an earlier ERPC AI request is still settling; nothing was sent or charged (HTTP {status}, error {c})"
        ),
        Some(c @ ("x_search_unavailable" | "x_budget_exhausted")) => format!(
            "x_search is temporarily unavailable; nothing was charged (HTTP {status}, error {c})"
        ),
        Some(c @ "x_search_incomplete") => format!(
            "x_search did not return a complete answer from the upstream search (HTTP {status}, error {c})"
        ),
        Some(other) => format!("x_search was refused (HTTP {status}, error {other})"),
        None => format!("x_search was refused (HTTP {status})"),
    }
}

pub(crate) fn clean_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}
