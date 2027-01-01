// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// `x_set_default_account`: sets the default linked X account after confirmation.
pub(crate) async fn set_default_account(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
) -> Result<Value, String> {
    ensure_only_fields(input, "x_set_default_account", &["account"])?;
    let confirm = confirm.ok_or_else(|| NO_TERMINAL_CONFIRM.to_owned())?;
    let raw_account = input
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| "account is required and must be a string".to_owned())?;
    let resolved = resolve_linked_account(client, token, raw_account).await?;

    let ask = Confirmation {
        title: t!("confirm.x.default_title", username = &resolved.username),
        lines: vec![(t!("confirm.label.account"), resolved.display_label())],
    };
    if !confirm.confirm(&ask).await {
        return Err("the user declined setting the default X account".to_owned());
    }

    let reply = ai::x_set_default_account(client, token, &resolved.account_ref)
        .await
        .map_err(map_api_err)?;
    if reply.status != 200 {
        return Err(account_refusal(
            "x_set_default_account",
            reply.status,
            &reply.body,
        ));
    }
    let account = project_public_account(reply.body.get("account").unwrap_or(&Value::Null))
        .ok_or_else(|| "user-api returned an invalid account summary".to_owned())?;
    Ok(json!({ "account": account }))
}

/// `x_unlink_account`: after confirmation, has user-api delete a linked X account's stored
/// authorization and ask X to revoke it.
pub(crate) async fn unlink_account(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
) -> Result<Value, String> {
    ensure_only_fields(input, "x_unlink_account", &["account"])?;
    let confirm = confirm.ok_or_else(|| NO_TERMINAL_CONFIRM.to_owned())?;
    let raw_account = input
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| "account is required and must be a string".to_owned())?;
    let resolved = resolve_linked_account(client, token, raw_account).await?;

    let ask = Confirmation {
        title: t!("confirm.x.unlink_title", username = &resolved.username),
        lines: vec![(t!("confirm.label.account"), resolved.display_label())],
    };
    if !confirm.confirm(&ask).await {
        return Err("the user declined unlinking the X account".to_owned());
    }

    let reply = ai::x_delete_account(client, token, &resolved.account_ref)
        .await
        .map_err(map_api_err)?;
    if reply.status != 200 {
        return Err(account_refusal(
            "x_unlink_account",
            reply.status,
            &reply.body,
        ));
    }
    Ok(pick(
        &reply.body,
        &["deleted", "accountRef", "username", "revokedUpstream"],
    ))
}

/// `x_link_account`: runs the OAuth 2.0 + PKCE browser loopback flow after confirmation.
pub(crate) async fn link_account(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
    browser: Option<&dyn Browser>,
) -> Result<Value, String> {
    ensure_only_fields(input, "x_link_account", &[])?;
    let confirm = confirm.ok_or_else(|| NO_TERMINAL_CONFIRM.to_owned())?;
    let browser = browser.ok_or_else(|| NO_BROWSER_FOR_LINK.to_owned())?;

    let ask = Confirmation {
        title: t!("confirm.x.link_title"),
        lines: vec![
            (
                t!("confirm.label.permissions"),
                t!("confirm.x.link_permissions"),
            ),
            (t!("confirm.label.actions"), t!("confirm.x.link_actions")),
            (t!("confirm.label.note"), t!("confirm.x.link_note")),
            (t!("confirm.label.data"), t!("confirm.x.link_data")),
            (t!("confirm.label.privacy"), t!("confirm.x.link_privacy")),
        ],
    };
    if !confirm.confirm(&ask).await {
        return Err("the user declined linking an X account".to_owned());
    }

    let start_reply = ai::x_post_json(
        client,
        token,
        ai::X_OAUTH_START_URL,
        &json!({ "redirectTarget": "cli" }),
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(map_api_err)?;
    if start_reply.status != 200 {
        return Err(account_refusal(
            "x_link_account",
            start_reply.status,
            &start_reply.body,
        ));
    }
    let start = parse_oauth_start_reply(&start_reply.body)?;

    let listener = TcpListener::bind(("127.0.0.1", start.port))
        .await
        .map_err(|e| {
            format!(
                "could not bind local OAuth callback port 127.0.0.1:{}: {e}",
                start.port
            )
        })?;
    let nonce = random_hex_nonce()?;
    let start_url = format!("http://127.0.0.1:{}/start?nonce={nonce}", start.port);
    if let Err(why) = browser.open(&start_url) {
        drop(listener);
        return Err(format!(
            "could not open a browser for X authorization ({why}); linking needs a desktop browser \
             on the computer `erpc ai` runs on, so tell the user to run `erpc ai` on such a \
             computer (not over SSH)"
        ));
    }

    let code = tokio::time::timeout(
        LOOPBACK_WAIT_TIMEOUT,
        serve_loopback_until_callback(
            &listener,
            &nonce,
            &start.authorize_url,
            &start.callback_path,
            &start.state,
        ),
    )
    .await
    .map_err(|_| "timed out waiting for X authorization in the browser".to_owned())??;

    let callback_reply = ai::x_post_json(
        client,
        token,
        ai::X_OAUTH_CALLBACK_URL,
        &json!({
            "state": start.state,
            "code": code.expose_secret(),
        }),
        ai::X_ACTION_TIMEOUT,
    )
    .await
    .map_err(map_api_err)?;
    if callback_reply.status != 200 {
        return Err(account_refusal(
            "x_link_account",
            callback_reply.status,
            &callback_reply.body,
        ));
    }
    let account =
        project_public_account(callback_reply.body.get("account").unwrap_or(&Value::Null))
            .ok_or_else(|| "user-api returned an invalid linked X account summary".to_owned())?;
    Ok(json!({ "linked": true, "account": account }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedOAuthStart {
    pub(super) authorize_url: String,
    pub(super) state: String,
    pub(super) port: u16,
    pub(super) callback_path: String,
}

pub(super) fn parse_oauth_start_reply(body: &Value) -> Result<ParsedOAuthStart, String> {
    let state = body
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| "user-api did not return OAuth state".to_owned())?;
    if !(16..=128).contains(&state.len())
        || !state
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("user-api returned a malformed OAuth state".to_owned());
    }

    let redirect_uri = body
        .get("redirectUri")
        .and_then(Value::as_str)
        .ok_or_else(|| "user-api did not return redirectUri".to_owned())?;
    let (port, callback_path) = parse_loopback_redirect_uri(redirect_uri)?;

    let authorize_url = body
        .get("authorizeUrl")
        .and_then(Value::as_str)
        .ok_or_else(|| "user-api did not return authorizeUrl".to_owned())?;
    validate_x_authorize_url(authorize_url, state, redirect_uri)?;

    Ok(ParsedOAuthStart {
        authorize_url: authorize_url.to_owned(),
        state: state.to_owned(),
        port,
        callback_path,
    })
}

pub(super) fn validate_x_authorize_url(
    url: &str,
    expected_state: &str,
    expected_redirect_uri: &str,
) -> Result<(), String> {
    if url.len() > 4_096
        || !url.starts_with(X_OAUTH_AUTHORIZE_PREFIX)
        || url.contains('#')
        || url.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err("user-api returned an unexpected X authorization URL".to_owned());
    }
    erpc_core::endpoints::ensure_service_url(url)
        .map_err(|e| format!("user-api returned an unpermitted X authorization URL: {e}"))?;

    let query = &url[X_OAUTH_AUTHORIZE_PREFIX.len()..];
    if query_param_unique(query, "response_type")?.as_deref() != Some("code") {
        return Err("X authorization URL is missing response_type=code".to_owned());
    }
    if query_param_unique(query, "state")?.as_deref() != Some(expected_state) {
        return Err("X authorization URL state did not match OAuth start reply".to_owned());
    }
    if query_param_unique(query, "redirect_uri")?.as_deref() != Some(expected_redirect_uri) {
        return Err("X authorization URL redirect_uri did not match OAuth start reply".to_owned());
    }
    let scope_raw = query_param_unique(query, "scope")?
        .ok_or_else(|| "X authorization URL is missing OAuth scope".to_owned())?;
    let mut scope_count = 0usize;
    for scope in scope_raw.split([' ', '+']).filter(|s| !s.is_empty()) {
        if !ALLOWED_PUBLIC_X_OAUTH_SCOPES.contains(&scope) {
            return Err(format!(
                "X authorization URL requested unpermitted OAuth scope {scope:?}"
            ));
        }
        scope_count += 1;
    }
    if scope_count == 0 {
        return Err("X authorization URL requested an empty OAuth scope list".to_owned());
    }
    Ok(())
}

pub(super) fn parse_loopback_redirect_uri(uri: &str) -> Result<(u16, String), String> {
    erpc_core::endpoints::ensure_service_url(uri)
        .map_err(|e| format!("CLI OAuth redirectUri is not an allowed loopback URL: {e}"))?;
    let rest = uri
        .strip_prefix("http://")
        .ok_or_else(|| "CLI OAuth redirectUri must use http:// on 127.0.0.1".to_owned())?;
    if rest.contains(['?', '#', '@']) {
        return Err("CLI OAuth redirectUri must not carry query, fragment or userinfo".to_owned());
    }
    let (host_port, path_tail) = rest
        .split_once('/')
        .ok_or_else(|| "CLI OAuth redirectUri must include a callback path".to_owned())?;
    let (host, port_str) = host_port
        .split_once(':')
        .ok_or_else(|| "CLI OAuth redirectUri must specify an explicit loopback port".to_owned())?;
    if host != "127.0.0.1" {
        return Err("CLI OAuth redirectUri must target 127.0.0.1".to_owned());
    }
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1024)
        .ok_or_else(|| "CLI OAuth redirectUri port must be between 1024 and 65535".to_owned())?;
    let callback_path = format!("/{path_tail}");
    if callback_path == "/" || callback_path == "/start" {
        return Err("CLI OAuth redirectUri callback path is invalid".to_owned());
    }
    Ok((port, callback_path))
}

pub(super) fn random_hex_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("no randomness for OAuth nonce: {e}"))?;
    Ok(bytes.iter().fold(String::with_capacity(32), |mut out, b| {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    }))
}
