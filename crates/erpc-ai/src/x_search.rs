// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `x_search`: searches public X posts through `POST /v3/ai/x/search` on
//! user-api, paid from the signed-in account's ERPC AI tokens.
//!
//! Because user-api forwards the query and optional public X handle and date
//! filters to an external X search provider, [`build_request`] checks every
//! field before anything leaves this machine and refuses any query that holds
//! a secret recognised by [`query_holds_secret`]. [`project_reply`] passes on
//! only the answer text, citations (`url`, `postId`, `handle`) and the four
//! usage figures (`xSearchCalls`, `xPostsFetched`, `xUsersFetched`,
//! `chargedErpcAiTokens`).

use erpc_api::{ApiError, ai};
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::{Map, Value, json};

/// Maximum query length in UTF-16 code units, matching user-api's limit.
pub(crate) const MAX_QUERY_UTF16: usize = 2_000;

/// Maximum X handles in `allowed_x_handles` or `excluded_x_handles`.
pub(crate) const MAX_HANDLES: usize = 20;

/// Maximum citations passed back to the model from one search.
const MAX_CITATIONS: usize = 50;

const ALLOWED_FIELDS: [&str; 5] = [
    "query",
    "allowed_x_handles",
    "excluded_x_handles",
    "from_date",
    "to_date",
];

/// What `x_search` takes: properties and required field names.
pub(crate) fn input_schema() -> (Value, Value) {
    (
        json!({
            "query": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_QUERY_UTF16,
                "description": "What to search for in public X posts (1 to 2000 characters). Never put secrets, API keys, tokens or private data in the query.",
            },
            "allowed_x_handles": {
                "type": "array",
                "maxItems": MAX_HANDLES,
                "items": { "type": "string" },
                "description": "Search only posts from these X handles (up to 20 handles, with or without @). Cannot be used with excluded_x_handles.",
            },
            "excluded_x_handles": {
                "type": "array",
                "maxItems": MAX_HANDLES,
                "items": { "type": "string" },
                "description": "Exclude posts from these X handles (up to 20 handles, with or without @). Cannot be used with allowed_x_handles.",
            },
            "from_date": {
                "type": "string",
                "description": "Earliest post date in YYYY-MM-DD (UTC, 2006-01-01 or later).",
            },
            "to_date": {
                "type": "string",
                "description": "Latest post date in YYYY-MM-DD (UTC, not earlier than from_date).",
            },
        }),
        json!(["query"]),
    )
}

/// Runs `x_search` against user-api and returns the projected JSON value.
pub(crate) async fn run(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let request = build_request(input)?;
    let reply = ai::x_search(client, token, &request)
        .await
        .map_err(|e| match e {
            ApiError::Unauthorized => {
                "the session was refused; the user should run `erpc login`".to_owned()
            }
            other => format!("user-api did not answer: {other}"),
        })?;
    project_reply(&reply)
}

/// Validates tool `input` and builds the JSON body for `POST /v3/ai/x/search`.
pub(crate) fn build_request(input: &Value) -> Result<Value, String> {
    let fields = input
        .as_object()
        .ok_or_else(|| "x_search input must be a JSON object".to_owned())?;
    for key in fields.keys() {
        if !ALLOWED_FIELDS.contains(&key.as_str()) {
            return Err(format!("x_search does not take a field named {key:?}"));
        }
    }

    let raw_query = fields
        .get("query")
        .and_then(Value::as_str)
        .ok_or_else(|| "query is required and must be a string".to_owned())?;
    let query = raw_query.trim();
    if query.is_empty() {
        return Err("query must not be empty".to_owned());
    }
    if query.encode_utf16().count() > MAX_QUERY_UTF16 {
        return Err(format!(
            "query is longer than {MAX_QUERY_UTF16} characters; shorten it"
        ));
    }
    if query.chars().any(disallowed_char) {
        return Err("query contains control characters that cannot be sent".to_owned());
    }
    if query_holds_secret(query) {
        return Err(
            "refused to send query: it appears to contain a secret, key or token".to_owned(),
        );
    }

    let allowed = parse_handles(fields.get("allowed_x_handles"), "allowed_x_handles")?;
    let excluded = parse_handles(fields.get("excluded_x_handles"), "excluded_x_handles")?;
    if !allowed.is_empty() && !excluded.is_empty() {
        return Err("allowed_x_handles and excluded_x_handles cannot be used together".to_owned());
    }

    let from_date = parse_optional_date(fields.get("from_date"), "from_date")?;
    let to_date = parse_optional_date(fields.get("to_date"), "to_date")?;
    if let (Some(from), Some(to)) = (&from_date, &to_date)
        && from > to
    {
        return Err("from_date must not be later than to_date".to_owned());
    }

    let mut body = Map::new();
    body.insert("query".to_owned(), Value::String(query.to_owned()));
    if !allowed.is_empty() {
        body.insert(
            "allowedHandles".to_owned(),
            Value::Array(allowed.into_iter().map(Value::String).collect()),
        );
    }
    if !excluded.is_empty() {
        body.insert(
            "excludedHandles".to_owned(),
            Value::Array(excluded.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(from) = from_date {
        body.insert("fromDate".to_owned(), Value::String(from));
    }
    if let Some(to) = to_date {
        body.insert("toDate".to_owned(), Value::String(to));
    }
    Ok(Value::Object(body))
}

/// Control characters (other than tab, LF and CR) and Unicode bidi embedding,
/// override and isolate characters.
pub(crate) const fn disallowed_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Whether `query` matches a secret form that must never leave the machine in
/// a public search:
/// - any pattern masked by the text rules of `crates/erpc-ai/src/secrets.rs`
///   (private key blocks, 32+ byte arrays, recovery-phrase lines, values under
///   a secret's name, `Bearer` credentials, URL passwords, known token
///   prefixes, UUIDs such as ERPC RPC API keys, the values after
///   `api-key=`, `api_key=`, `apikey=` and `token=`, and a password a line
///   says was made);
/// - an ERPC personal access token (`erpcat_`), federated credential
///   (`erpcwif_`) or xAI key (`xai-`) with 16 or more characters after the
///   prefix;
/// - twelve or more consecutive words of 3 to 8 lowercase ASCII letters
///   anywhere in the query (a recovery phrase inside a longer sentence).
pub(crate) fn query_holds_secret(query: &str) -> bool {
    if crate::secrets::masks_text(query) {
        return true;
    }
    let extra_token = query
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .any(|word| {
            ["erpcat_", "erpcwif_", "xai-"]
                .iter()
                .any(|prefix| word.starts_with(prefix) && word.len() >= prefix.len() + 16)
        });
    if extra_token {
        return true;
    }
    let mut seed_run = 0usize;
    for word in query.split_whitespace() {
        let seedy = (3..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase());
        seed_run = if seedy { seed_run + 1 } else { 0 };
        if seed_run >= 12 {
            return true;
        }
    }
    false
}

fn parse_handles(raw: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let Some(value) = raw else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_array()
        .ok_or_else(|| format!("{field} must be an array of X handles"))?;
    let mut seen = Vec::<String>::new();
    let mut out = Vec::new();
    for item in items {
        let handle = item
            .as_str()
            .ok_or_else(|| format!("each item in {field} must be a string"))?
            .trim();
        let handle = handle.strip_prefix('@').unwrap_or(handle);
        if handle.is_empty()
            || handle.len() > 15
            || !handle
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(format!(
                "{field} contains an invalid X handle; handles are 1 to 15 ASCII letters, digits or _"
            ));
        }
        let lower = handle.to_ascii_lowercase();
        if !seen.contains(&lower) {
            seen.push(lower);
            out.push(handle.to_owned());
        }
    }
    if out.len() > MAX_HANDLES {
        return Err(format!("{field} takes at most {MAX_HANDLES} handles"));
    }
    Ok(out)
}

fn parse_optional_date(raw: Option<&Value>, field: &str) -> Result<Option<String>, String> {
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

fn valid_iso_date(text: &str) -> bool {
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
pub(crate) fn project_reply(reply: &ai::XSearchReply) -> Result<Value, String> {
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

    let usage = super::tools::pick(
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

fn project_citation(item: &Value) -> Option<Value> {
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

fn refusal_message(status: u16, body: &Value) -> String {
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

#[cfg(test)]
mod tests {
    use erpc_api::ai::XSearchReply;
    use serde_json::json;

    use super::{MAX_HANDLES, MAX_QUERY_UTF16, build_request, project_reply};

    #[test]
    fn valid_queries_handles_and_dates_build_the_user_api_body() {
        let body = build_request(&json!({
            "query": "  Solana validator v2.2 shred latency  ",
            "allowed_x_handles": ["@erpc_global", "Solana", "@solana"],
            "from_date": "2026-02-28",
            "to_date": "2026-12-08",
        }))
        .expect("valid request");

        assert_eq!(
            body,
            json!({
                "query": "Solana validator v2.2 shred latency",
                "allowedHandles": ["erpc_global", "Solana"],
                "fromDate": "2026-02-28",
                "toDate": "2026-12-08",
            })
        );

        // Public Solana addresses, EVM addresses and X post IDs are allowed.
        for public_query in [
            "7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2 validator",
            "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42 base",
            "status 1901234567890123456",
            "ERPC Tokyo Shreds のレイテンシ",
        ] {
            assert!(
                build_request(&json!({ "query": public_query })).is_ok(),
                "{public_query}"
            );
        }
    }

    #[test]
    fn empty_handle_lists_and_null_optionals_are_omitted() {
        let body = build_request(&json!({
            "query": "Solana shreds",
            "allowed_x_handles": [],
            "excluded_x_handles": null,
            "from_date": null,
        }))
        .expect("valid");
        assert_eq!(body, json!({ "query": "Solana shreds" }));
    }

    #[test]
    fn invalid_inputs_and_unknown_fields_are_refused_locally() {
        for bad in [
            json!("not an object"),
            json!({}),
            json!({ "query": "   " }),
            json!({ "query": "a".repeat(MAX_QUERY_UTF16 + 1) }),
            // Supplemental emoji takes 2 UTF-16 code units each.
            json!({ "query": "🦀".repeat(MAX_QUERY_UTF16 / 2 + 1) }),
            json!({ "query": "bad\u{0000}nul" }),
            json!({ "query": "bad\u{202E}bidi" }),
            json!({ "query": "ok", "unknownField": 1 }),
            json!({
                "query": "ok",
                "allowed_x_handles": ["erpc_global"],
                "excluded_x_handles": ["spam_bot"],
            }),
            json!({ "query": "ok", "allowed_x_handles": ["too_long_x_handle_name"] }),
            json!({ "query": "ok", "allowed_x_handles": ["bad-hyphen"] }),
            json!({ "query": "ok", "from_date": "2026-02-29" }),
            json!({ "query": "ok", "from_date": "2026-+1-+5" }),
            json!({ "query": "ok", "from_date": "2026-+9-10", "to_date": "2026-01-10" }),
            json!({ "query": "ok", "from_date": "2005-12-31" }),
            json!({ "query": "ok", "from_date": "2026-05-10", "to_date": "2026-05-09" }),
        ] {
            assert!(build_request(&bad).is_err(), "should fail: {bad}");
        }

        let too_many: Vec<String> = (0..=MAX_HANDLES).map(|i| format!("user_{i}")).collect();
        assert!(build_request(&json!({ "query": "ok", "excluded_x_handles": too_many })).is_err());
        // Leap day on a real leap year passes.
        assert!(build_request(&json!({ "query": "ok", "from_date": "2028-02-29" })).is_ok());
    }

    #[test]
    fn secret_bearing_queries_are_refused_before_any_network_call() {
        // Assembled at runtime so repository secret scanners never match test literals.
        let github = format!("find {}_{}", "ghp", "x".repeat(36));
        let erpc_pat = format!("token {}_{}", "erpcat", "a".repeat(24));
        let erpc_wif = format!("cred {}_{}", "erpcwif", "c".repeat(24));
        let xai_key = format!("key {}-{}", "xai", "b".repeat(24));
        let bearer = format!("{} {}", "Bearer", "t".repeat(20));
        let pem = format!("-----BEGIN {}----- MIIEvgIBADANBg", "PRIVATE KEY");
        let keypair: String = (0..32).map(|i| i.to_string()).collect::<Vec<_>>().join(",");

        for (n, secret_query) in [
            "check 3f2a9c1e-7b4d-4e8a-9f10-2c3d4e5f6a7b",
            "api_key=supersecretvalue123",
            "\"password\": \"Tr0ub4dor&3\"",
            "[Note] A temporary password is generated for root@localhost: k;Lp3#xQ",
            &pem,
            &format!("[{keypair}]"),
            "posts about abandon ability able about above absent absorb abstract absurd abuse access accident today",
            &github,
            &erpc_pat,
            &erpc_wif,
            &xai_key,
            &bearer,
        ]
        .into_iter()
        .enumerate()
        {
            // The sample is not printed, nor the request built from it:
            // only which one failed.
            match build_request(&json!({ "query": secret_query })) {
                Ok(_) => panic!("secret sample {n} was not refused"),
                Err(err) => assert!(err.contains("secret"), "secret sample {n} gave another error"),
            }
        }
    }

    #[test]
    fn only_named_fields_of_an_x_search_reply_reach_the_model() {
        // Split the scheme so the static endpoint scanner does not treat test data as an egress host.
        let post_url = format!("{}x.com/erpc_global/status/1901", "https://");
        let reply = XSearchReply {
            status: 200,
            body: json!({
                "text": "ERPC announced Tokyo Shreds.",
                "citations": [
                    {
                        "url": post_url,
                        "postId": "1901",
                        "handle": "erpc_global",
                        "internalScore": 99
                    },
                    { "missingUrl": true }
                ],
                "usage": {
                    "xSearchCalls": 1,
                    "xPostsFetched": 4,
                    "xUsersFetched": 1,
                    "chargedErpcAiTokens": 2363,
                    "actualCostMicroUsd": 6300,
                    "billedCostMicroUsd": 9450
                },
                "holdId": "sol1:x1:secret_hold",
                "upstreamRequestId": "req_upstream_secret"
            }),
        };

        let projected = project_reply(&reply).expect("projected");
        let serialized = projected.to_string();
        assert_eq!(projected["text"], "ERPC announced Tokyo Shreds.");
        assert_eq!(projected["citations"].as_array().map(Vec::len), Some(1));
        assert_eq!(projected["citations"][0]["handle"], "erpc_global");
        assert_eq!(projected["usage"]["chargedErpcAiTokens"], 2363);
        for hidden in [
            "internalScore",
            "actualCostMicroUsd",
            "billedCostMicroUsd",
            "sol1:x1:secret_hold",
            "req_upstream_secret",
        ] {
            assert!(
                !serialized.contains(hidden),
                "{hidden} leaked in {serialized}"
            );
        }
    }

    #[test]
    fn refusals_are_built_from_status_and_code_never_provider_words() {
        let ineligible = XSearchReply {
            status: 403,
            body: json!({
                "error": "x_plan_ineligible",
                "message": "upstream internal provider detail that must not be echoed"
            }),
        };
        let err = project_reply(&ineligible).expect_err("403");
        assert!(err.contains("x_plan_ineligible"), "{err}");
        assert!(!err.contains("upstream internal provider"), "{err}");

        let no_tokens = XSearchReply {
            status: 402,
            body: json!({
                "error": "ai_token_limit_reached",
                "remaining_tokens": 1200,
                "estimated_tokens": 11520,
            }),
        };
        let err = project_reply(&no_tokens).expect_err("402");
        assert!(
            err.contains("1200")
                && err.contains("11520")
                && err.contains("HTTP 402, error ai_token_limit_reached"),
            "{err}"
        );

        // Who can lift a suspension depends on its reason.
        for (reason, next) in [
            ("plan_ended", "buying tokens or starting a plan"),
            ("payment_failed", "paying it"),
            ("support", "only ERPC support"),
        ] {
            let suspended = XSearchReply {
                status: 403,
                body: json!({ "error": "ai_suspended", "suspended_reason": reason }),
            };
            let err = project_reply(&suspended).expect_err("403");
            assert!(err.contains(next), "{err}");
        }
        let unexplained = XSearchReply {
            status: 403,
            body: json!({ "error": "ai_suspended" }),
        };
        let err = project_reply(&unexplained).expect_err("403");
        assert!(!err.contains("lift"), "{err}");

        let insufficient_no_counts = XSearchReply {
            status: 403,
            body: json!({ "error": "insufficient_tokens" }),
        };
        assert!(
            project_reply(&insufficient_no_counts)
                .expect_err("403")
                .contains("HTTP 403, error insufficient_tokens")
        );

        let settlement_503 = XSearchReply {
            status: 503,
            body: json!({ "error": "ai_usage_settlement_pending" }),
        };
        assert!(
            project_reply(&settlement_503)
                .expect_err("503")
                .contains("HTTP 503, error ai_usage_settlement_pending")
        );

        let payment_400 = XSearchReply {
            status: 400,
            body: json!({ "error": "payment_auth_required" }),
        };
        assert!(
            project_reply(&payment_400)
                .expect_err("400")
                .contains("HTTP 400, error payment_auth_required")
        );

        let html = XSearchReply {
            status: 503,
            body: serde_json::Value::Null,
        };
        assert_eq!(
            project_reply(&html).expect_err("503"),
            "x_search was refused (HTTP 503)"
        );
    }
}
