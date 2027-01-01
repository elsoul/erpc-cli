// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::oidc_exchange::{exchange_oidc_jwt_for_wif, fetch_github_oidc_jwt};
use super::*;

pub(super) const FEDERATION_AUDIENCE: &str = "https://user-api.erpc.global";
pub(super) const FEDERATION_TOKEN_URL: &str = "https://user-api.erpc.global/v1/oauth/token";
pub(super) const MAX_OIDC_REPLY_BYTES: usize = 64 * 1024;

/// Whether `token` has the shape of a short-lived workload identity
/// federation credential (`^erpcwif_[A-Za-z0-9_-]{43}$`).
pub(crate) fn is_wif_token(token: &str) -> bool {
    token.strip_prefix("erpcwif_").is_some_and(|rest| {
        rest.len() == 43
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

/// Whether `id` is a valid decimal ERPC account id (`1..=2_147_483_647`,
/// without leading zeros).
pub(crate) fn is_account_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 10
        && !id.starts_with('0')
        && id.bytes().all(|b| b.is_ascii_digit())
        && id
            .parse::<u32>()
            .is_ok_and(|n| (1..=2_147_483_647).contains(&n))
}

/// Environment variables whose presence (even empty or non-UTF-8) signals that
/// the caller requested an ephemeral CI `worker.deploy` federation session and
/// must never fall back to a stored human sign-in or an inline `erpc.toml` host.
pub(super) const FEDERATION_TRIGGER_VARS: &[&str] = &[
    "ERPC_WORKER_DEPLOY_TOKEN",
    "ERPC_FEDERATION_RULE_ID",
    "ERPC_ACCOUNT_ID",
];

/// Whether environment variables configure a federated CI `worker.deploy`
/// session (either a pre-exchanged `ERPC_WORKER_DEPLOY_TOKEN` or direct
/// GitHub Actions OIDC exchange variables).
pub(crate) fn federation_configured() -> bool {
    federation_configured_with(|k| std::env::var_os(k))
}

pub(super) fn federation_configured_with<F>(mut get_var: F) -> bool
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    FEDERATION_TRIGGER_VARS.iter().any(|k| get_var(k).is_some())
}

#[cfg(test)]
pub(super) fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    trimmed == "localhost"
        || trimmed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(not(test))]
pub(super) const fn is_loopback_host(_host: &str) -> bool {
    false
}

pub(super) fn is_jwt_shape(value: &str) -> bool {
    let mut parts = value.split('.');
    let ok_part = |p: Option<&str>| {
        p.is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
    };
    ok_part(parts.next())
        && ok_part(parts.next())
        && ok_part(parts.next())
        && parts.next().is_none()
}

/// Exchanges a GitHub Actions OIDC token for an in-memory `erpcwif_`
/// `worker.deploy` credential without writing anything to disk.
pub(crate) async fn exchange_github_oidc_with_urls(
    rule_id: &str,
    account_id: &str,
    oidc_request_url: &str,
    oidc_request_token: &str,
    audience: &str,
    token_url: &str,
) -> Result<SecretString, CliError> {
    exchange_github_oidc_inner(
        rule_id,
        account_id,
        oidc_request_url,
        oidc_request_token,
        audience,
        token_url,
        false,
    )
    .await
}

#[cfg(test)]
pub(super) async fn exchange_github_oidc_loopback_for_test(
    rule_id: &str,
    account_id: &str,
    oidc_request_url: &str,
    oidc_request_token: &str,
    audience: &str,
    token_url: &str,
) -> Result<SecretString, CliError> {
    exchange_github_oidc_inner(
        rule_id,
        account_id,
        oidc_request_url,
        oidc_request_token,
        audience,
        token_url,
        true,
    )
    .await
}

pub(super) async fn exchange_github_oidc_inner(
    rule_id: &str,
    account_id: &str,
    oidc_request_url: &str,
    oidc_request_token: &str,
    audience: &str,
    token_url: &str,
    allow_loopback_http: bool,
) -> Result<SecretString, CliError> {
    if !erpc_api::federation::is_rule_id(rule_id) {
        return Err(CliError::new(
            Code::Usage,
            format!(
                "ERPC_FEDERATION_RULE_ID {:?} is not a valid erpcfr_ rule id",
                shown(rule_id)
            ),
        ));
    }
    if !is_account_id(account_id) {
        return Err(CliError::new(
            Code::Usage,
            "ERPC_ACCOUNT_ID must be a positive decimal ERPC account id".to_owned(),
        ));
    }
    let oidc_url = parse_oidc_request_url(oidc_request_url, audience, allow_loopback_http)?;
    let exchange_parsed = parse_oidc_exchange_url(token_url, allow_loopback_http)?;
    if oidc_request_token.trim().is_empty() {
        return Err(CliError::new(
            Code::Usage,
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN is empty".to_owned(),
        ));
    }

    let https_only = !allow_loopback_http
        || (oidc_url.scheme() == "https" && exchange_parsed.scheme() == "https");
    let http = reqwest::Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(core::time::Duration::from_secs(15))
        .build()
        .map_err(|e| CliError::new(Code::Network, e.to_string()))?;

    let assertion = fetch_github_oidc_jwt(&http, oidc_url, oidc_request_token).await?;
    exchange_oidc_jwt_for_wif(
        &http,
        exchange_parsed,
        assertion.as_str(),
        rule_id,
        account_id,
    )
    .await
}

pub(super) fn parse_oidc_request_url(
    oidc_request_url: &str,
    audience: &str,
    allow_loopback_http: bool,
) -> Result<reqwest::Url, CliError> {
    let mut oidc_url = reqwest::Url::parse(oidc_request_url).map_err(|_| {
        CliError::new(
            Code::Usage,
            "ACTIONS_ID_TOKEN_REQUEST_URL is not a valid URL".to_owned(),
        )
    })?;
    let host_ok = match oidc_url.scheme() {
        "https" => oidc_url.host_str().is_some(),
        "http" if allow_loopback_http => oidc_url.host_str().is_some_and(is_loopback_host),
        _ => false,
    };
    if !host_ok || !oidc_url.username().is_empty() || oidc_url.password().is_some() {
        return Err(CliError::new(
            Code::Usage,
            "ACTIONS_ID_TOKEN_REQUEST_URL must use https:// without userinfo".to_owned(),
        ));
    }
    let kept_pairs: Vec<(String, String)> = oidc_url
        .query_pairs()
        .filter(|(k, _)| k != "audience")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut pairs = oidc_url.query_pairs_mut();
        pairs.clear();
        for (k, v) in &kept_pairs {
            pairs.append_pair(k, v);
        }
        pairs.append_pair("audience", audience);
    }
    Ok(oidc_url)
}

pub(super) fn parse_oidc_exchange_url(
    token_url: &str,
    allow_loopback_http: bool,
) -> Result<reqwest::Url, CliError> {
    let exchange_parsed = reqwest::Url::parse(token_url)
        .map_err(|_| CliError::new(Code::Usage, "invalid federation exchange URL".to_owned()))?;
    let exchange_ok = match exchange_parsed.scheme() {
        "https" => exchange_parsed.host_str().is_some(),
        "http" if allow_loopback_http => exchange_parsed.host_str().is_some_and(is_loopback_host),
        _ => false,
    };
    if !exchange_ok
        || !exchange_parsed.username().is_empty()
        || exchange_parsed.password().is_some()
    {
        return Err(CliError::new(
            Code::Usage,
            "federation exchange URL must use https:// without userinfo".to_owned(),
        ));
    }
    Ok(exchange_parsed)
}

pub(super) async fn read_oidc_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    read_err: &'static str,
    size_err: &'static str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| CliError::new(Code::Network, read_err.to_owned()))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CliError::new(Code::Failed, size_err.to_owned()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
