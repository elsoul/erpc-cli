// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::oidc_url::{
    FEDERATION_AUDIENCE, FEDERATION_TOKEN_URL, MAX_OIDC_REPLY_BYTES,
    exchange_github_oidc_with_urls, is_account_id, is_jwt_shape, is_wif_token,
    read_oidc_body_bounded,
};
use super::*;

pub(super) async fn fetch_github_oidc_jwt(
    http: &reqwest::Client,
    oidc_url: reqwest::Url,
    oidc_request_token: &str,
) -> Result<Zeroizing<String>, CliError> {
    let oidc_resp = http
        .get(oidc_url)
        .bearer_auth(oidc_request_token)
        .header("Accept", "application/json; api-version=2.0")
        .send()
        .await
        .map_err(|_| {
            CliError::new(
                Code::Network,
                "could not request GitHub Actions OIDC token".to_owned(),
            )
        })?;
    let oidc_status = oidc_resp.status();
    let oidc_bytes = read_oidc_body_bounded(
        oidc_resp,
        MAX_OIDC_REPLY_BYTES,
        "could not read GitHub Actions OIDC response",
        "GitHub Actions OIDC response exceeded maximum size",
    )
    .await?;
    if !oidc_status.is_success() {
        return Err(CliError::new(
            Code::NotSignedIn,
            format!(
                "GitHub Actions OIDC token request failed (HTTP {}); check `id-token: write` permission",
                oidc_status.as_u16()
            ),
        ));
    }
    let oidc_json: Value = serde_json::from_slice(&oidc_bytes).map_err(|_| {
        CliError::new(
            Code::Failed,
            "GitHub Actions OIDC response was not valid JSON".to_owned(),
        )
    })?;
    Ok(Zeroizing::new(
        oidc_json
            .get("value")
            .and_then(Value::as_str)
            .filter(|v| is_jwt_shape(v))
            .ok_or_else(|| {
                CliError::new(
                    Code::Failed,
                    "GitHub Actions OIDC response did not contain a valid JWT".to_owned(),
                )
            })?
            .to_owned(),
    ))
}

pub(super) async fn exchange_oidc_jwt_for_wif(
    http: &reqwest::Client,
    exchange_url: reqwest::Url,
    assertion: &str,
    rule_id: &str,
    account_id: &str,
) -> Result<SecretString, CliError> {
    let exchange_body = json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": assertion,
        "federation_rule_id": rule_id,
        "organization_id": account_id,
    });
    let token_resp = http
        .post(exchange_url)
        .header("Accept", "application/json")
        .json(&exchange_body)
        .send()
        .await
        .map_err(|_| {
            CliError::new(
                Code::Network,
                "could not reach user-api OIDC token exchange".to_owned(),
            )
        })?;
    let token_status = token_resp.status();
    let token_bytes = read_oidc_body_bounded(
        token_resp,
        MAX_OIDC_REPLY_BYTES,
        "could not read user-api OIDC token exchange response",
        "user-api OIDC token exchange response exceeded maximum size",
    )
    .await?;
    let body: Value = serde_json::from_slice(&token_bytes).unwrap_or(Value::Null);
    if !token_status.is_success() {
        let detail = body
            .get("error_description")
            .or_else(|| body.get("message"))
            .or_else(|| body.get("error"))
            .and_then(Value::as_str)
            .map(|s| shown(s.lines().next().unwrap_or_default()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("HTTP {}", token_status.as_u16()));
        return Err(CliError::new(
            Code::NotSignedIn,
            format!("workload identity federation exchange refused: {detail}"),
        ));
    }
    match body.get("scope").and_then(Value::as_str) {
        Some("worker.deploy") => {}
        Some(scope) => {
            return Err(CliError::new(
                Code::NotSignedIn,
                format!(
                    "federation credential has scope {:?}, expected \"worker.deploy\"",
                    shown(scope)
                ),
            ));
        }
        None => {
            return Err(CliError::new(
                Code::Failed,
                "user-api OIDC token exchange did not return scope \"worker.deploy\"".to_owned(),
            ));
        }
    }
    let raw_token = body
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|t| is_wif_token(t))
        .ok_or_else(|| {
            CliError::new(
                Code::Failed,
                "user-api OIDC token exchange did not return a valid erpcwif_ credential"
                    .to_owned(),
            )
        })?;
    Ok(SecretString::from(raw_token.to_owned()))
}

pub(super) enum ParsedFederationEnv {
    None,
    PreExchanged {
        token: SecretString,
        uid: String,
    },
    DirectOidc {
        rule_id: String,
        account_id: String,
        req_url: String,
        req_tok: Zeroizing<String>,
    },
}

pub(super) fn parse_federation_env_with<F>(mut get_var: F) -> Result<ParsedFederationEnv, CliError>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let raw_token = get_var("ERPC_WORKER_DEPLOY_TOKEN");
    let raw_rule = get_var("ERPC_FEDERATION_RULE_ID");
    let raw_account = get_var("ERPC_ACCOUNT_ID");
    if raw_token.is_none() && raw_rule.is_none() && raw_account.is_none() {
        return Ok(ParsedFederationEnv::None);
    }

    if let Some(os_tok) = raw_token {
        let s = os_tok.into_string().map_err(|_| {
            CliError::new(
                Code::Usage,
                "ERPC_WORKER_DEPLOY_TOKEN must be a valid erpcwif_ federation credential"
                    .to_owned(),
            )
        })?;
        let s = Zeroizing::new(s);
        if !is_wif_token(&s) {
            return Err(CliError::new(
                Code::Usage,
                "ERPC_WORKER_DEPLOY_TOKEN must be a valid erpcwif_ federation credential"
                    .to_owned(),
            ));
        }
        let uid = match raw_account {
            None => "federation".to_owned(),
            Some(os_id) => {
                let id = os_id.into_string().map_err(|_| {
                    CliError::new(
                        Code::Usage,
                        "ERPC_ACCOUNT_ID must be a positive decimal ERPC account id".to_owned(),
                    )
                })?;
                if id.is_empty() {
                    "federation".to_owned()
                } else if is_account_id(&id) {
                    id
                } else {
                    return Err(CliError::new(
                        Code::Usage,
                        "ERPC_ACCOUNT_ID must be a positive decimal ERPC account id".to_owned(),
                    ));
                }
            }
        };
        return Ok(ParsedFederationEnv::PreExchanged {
            token: SecretString::from(s.as_str().to_owned()),
            uid,
        });
    }

    let read_non_empty = |val: Option<std::ffi::OsString>, code: Code, msg: &str| match val
        .and_then(|v| v.into_string().ok())
    {
        Some(s) if !s.trim().is_empty() => Ok(s),
        _ => Err(CliError::new(code, msg.to_owned())),
    };
    let rule_id = read_non_empty(
        raw_rule,
        Code::Usage,
        "federated CI deploy requires ERPC_FEDERATION_RULE_ID (or ERPC_WORKER_DEPLOY_TOKEN from .github/actions/federation)",
    )?;
    let account_id = read_non_empty(
        raw_account,
        Code::Usage,
        "federated CI deploy requires ERPC_ACCOUNT_ID to be set to your positive decimal ERPC account id",
    )?;
    let req_url = read_non_empty(
        get_var("ACTIONS_ID_TOKEN_REQUEST_URL"),
        Code::NotSignedIn,
        "GitHub Actions OIDC identity token variables (ACTIONS_ID_TOKEN_REQUEST_URL / ACTIONS_ID_TOKEN_REQUEST_TOKEN) are missing; grant `permissions: id-token: write` to the workflow job",
    )?;
    let req_tok = Zeroizing::new(read_non_empty(
        get_var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
        Code::NotSignedIn,
        "GitHub Actions OIDC identity token variables (ACTIONS_ID_TOKEN_REQUEST_URL / ACTIONS_ID_TOKEN_REQUEST_TOKEN) are missing; grant `permissions: id-token: write` to the workflow job",
    )?);
    Ok(ParsedFederationEnv::DirectOidc {
        rule_id,
        account_id,
        req_url,
        req_tok,
    })
}

/// Resolves an in-memory CI WIF credential from environment variables when
/// configured, without touching disk, failing closed when federation variables
/// are partially set, empty, or malformed.
pub(crate) async fn federation_session_from_env() -> Result<Option<(SecretString, String)>, CliError>
{
    match parse_federation_env_with(|k| std::env::var_os(k))? {
        ParsedFederationEnv::None => Ok(None),
        ParsedFederationEnv::PreExchanged { token, uid } => Ok(Some((token, uid))),
        ParsedFederationEnv::DirectOidc {
            rule_id,
            account_id,
            req_url,
            req_tok,
        } => {
            let token = exchange_github_oidc_with_urls(
                &rule_id,
                &account_id,
                &req_url,
                &req_tok,
                FEDERATION_AUDIENCE,
                FEDERATION_TOKEN_URL,
            )
            .await?;
            Ok(Some((token, account_id)))
        }
    }
}

pub(super) enum SessionAccess {
    #[cfg_attr(test, allow(dead_code))]
    Stored(crate::ai::StoreAccess),
    Federation {
        token: SecretString,
        uid: String,
    },
}
