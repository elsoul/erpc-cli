// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Value, clean_code};

/// An `ai_suspended` refusal, with what lifts it when the server says why.
pub(crate) fn suspended(status: u16, code: &str, body: &Value) -> String {
    let next = match body.get("suspended_reason") {
        None => "",
        Some(reason) => match reason.as_str() {
            Some("balance") => {
                ": its tokens are used up; buying tokens in the ERPC dashboard lifts it"
            }
            Some("canceled" | "plan_ended") => {
                ": the plan is over; buying tokens or starting a plan in the ERPC dashboard lifts it"
            }
            Some("payment_failed") => {
                ": a payment for the plan failed; paying it in the ERPC dashboard lifts it"
            }
            _ => ": only ERPC support can lift it",
        },
    };
    format!("ERPC AI is suspended for this account{next} (HTTP {status}, error {code})")
}

pub(crate) fn account_refusal(tool: &str, status: u16, body: &Value) -> String {
    let code = body
        .get("error")
        .and_then(Value::as_str)
        .map(clean_code)
        .filter(|s| !s.is_empty());

    match code.as_deref() {
        Some(c @ "x_plan_ineligible") => format!(
            "{tool} requires a paid ERPC AI plan or a purchased ERPC AI token pack (HTTP {status}, error {c})"
        ),
        Some(c @ ("ai_token_limit_reached" | "insufficient_tokens")) if status < 500 => {
            let remaining = body.get("remaining_tokens").and_then(Value::as_f64);
            let estimated = body.get("estimated_tokens").and_then(Value::as_u64);
            match (remaining, estimated) {
                (Some(rem), Some(est)) => format!(
                    "not enough ERPC AI tokens for {tool}: {rem:.0} remaining, {est} required for the hold (HTTP {status}, error {c})"
                ),
                _ => {
                    format!("not enough ERPC AI tokens to cover {tool} (HTTP {status}, error {c})")
                }
            }
        }
        Some(c @ "account_monthly_cap_reached") => format!(
            "the account's monthly ERPC AI spend cap does not cover {tool} (HTTP {status}, error {c})"
        ),
        Some(c @ "payment_auth_required") => format!(
            "{tool} requires card payment authorisation on the ERPC dashboard first (HTTP {status}, error {c})"
        ),
        Some(c @ "ai_suspended") => suspended(status, c, body),
        Some(c @ ("x_account_not_linked" | "x_account_not_found")) => format!(
            "no matching linked X account was found; link one with x_link_account or check x_list_accounts (HTTP {status}, error {c})"
        ),
        Some(c @ "x_account_handle_ambiguous") => format!(
            "multiple linked X accounts share that @username; pass the exact acct_… reference from x_list_accounts (HTTP {status}, error {c})"
        ),
        Some(c @ "x_account_scope_insufficient") => format!(
            "the selected linked X account does not grant the required X permission; re-link it with x_link_account (HTTP {status}, error {c})"
        ),
        Some(c @ "x_account_reauth_required") => format!(
            "X authorization for this linked account expired or was revoked; re-link it with x_link_account (HTTP {status}, error {c})"
        ),
        Some(c @ "x_account_limit_reached") => format!(
            "the maximum number of X accounts is already linked; unlink one first with x_unlink_account (HTTP {status}, error {c})"
        ),
        Some(c @ ("x_write_rate_limited" | "x_oauth_rate_limited" | "x_api_rate_limited")) => {
            format!("{tool} hit a rate limit; wait before trying again (HTTP {status}, error {c})")
        }
        Some(c @ ("x_api_unavailable" | "x_oauth_unavailable" | "x_token_refresh_uncertain")) => {
            format!("{tool} is temporarily unavailable (HTTP {status}, error {c})")
        }
        Some(c @ "x_api_outcome_unknown") => format!(
            "{tool} got no definitive answer from X, so the outcome is unknown; check on X before retrying to avoid a duplicate action (HTTP {status}, error {c})"
        ),
        Some(other) => format!("{tool} was refused (HTTP {status}, error {other})"),
        None => format!("{tool} was refused (HTTP {status})"),
    }
}
