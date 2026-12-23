// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Multi-account X OAuth 2.0 + PKCE linking and account management tools:
//! `x_list_accounts`, `x_link_account`, `x_set_default_account`, and
//! `x_unlink_account`.
//!
//! `x_link_account` never receives an authorization code or callback URL from
//! the model: after the person approves at the terminal, `erpc` checks that
//! `user-api` returned an `http://127.0.0.1:<port>` `redirectUri` and an
//! `https://x.com/i/oauth2/authorize` URL requesting only permitted public X
//! OAuth 2.0 scopes (never `dm.*`), binds that `127.0.0.1` listener, opens a
//! single-use `/start?nonce=…` URL in the person's browser that `302`-redirects
//! once to X's authorization page, receives `GET /callback?state=…&code=…`
//! locally, verifies `state` first, and exchanges `code` directly with
//! `POST /v3/ai/x/oauth/callback` on `user-api`.

use core::time::Duration;

use erpc_api::{ApiError, ai};
use erpc_auth::AuthClient;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::confirm::{Confirm, Confirmation};
use crate::dashboard::Browser;
use crate::i18n::t;
use crate::tools::pick;
use crate::x_search::clean_code;

pub(crate) const NO_TERMINAL_CONFIRM: &str = "this changes linked X accounts on the ERPC account, and only \
    the person at the terminal can approve it; erpc ai without a terminal (-m in a script, --json) \
    cannot. Tell the user to run `erpc ai` at a terminal";

const NO_BROWSER_FOR_LINK: &str = "linking an X account opens a browser and listens on local \
    loopback for the OAuth callback, which requires an interactive terminal with a browser on \
    the same computer. Tell the user to run `erpc ai` on a computer with a desktop browser (not \
    over SSH) to link it";

const LOOPBACK_WAIT_TIMEOUT: Duration = Duration::from_secs(180);
const LOOPBACK_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
const MAX_LOOPBACK_CONNECTIONS: usize = 16;
const X_OAUTH_AUTHORIZE_PREFIX: &str = "https://x.com/i/oauth2/authorize?";
const ALLOWED_PUBLIC_X_OAUTH_SCOPES: &[&str] = &[
    "tweet.read",
    "users.read",
    "tweet.write",
    "like.write",
    "follows.write",
    "offline.access",
];

/// Linked X account summary resolved from `GET /v3/ai/x/accounts` before asking
/// the person to confirm a change or write action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkedXAccount {
    pub(crate) account_ref: String,
    pub(crate) username: String,
    pub(crate) display_name: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) is_default: bool,
}

impl LinkedXAccount {
    /// Human-readable `@username (acct_…)` label for confirmation dialogs.
    pub(crate) fn display_label(&self) -> String {
        format!("@{} ({})", self.username, self.account_ref)
    }
}

/// Normalized account selector (`@username` or `acct_<24 hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccountSelector {
    AccountRef(String),
    UsernameLower(String),
}

/// Validates a non-empty `account` selector string (`@username` or `acct_<24 hex>`).
pub(crate) fn parse_account_selector(raw: &str) -> Result<(String, AccountSelector), String> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("acct_")
        && hex.len() == 24
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let canonical = format!("acct_{}", hex.to_ascii_lowercase());
        return Ok((canonical.clone(), AccountSelector::AccountRef(canonical)));
    }
    let handle = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if !handle.is_empty()
        && handle.len() <= 15
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Ok((
            format!("@{handle}"),
            AccountSelector::UsernameLower(handle.to_ascii_lowercase()),
        ));
    }
    Err(
        "account must be a linked X @username (1 to 15 ASCII letters, digits or _) or an acct_… reference"
            .to_owned(),
    )
}

pub(crate) fn account_selector_schema() -> (Value, Value) {
    (
        json!({
            "account": {
                "type": "string",
                "description": "Linked X account @username or acct_… reference from x_list_accounts.",
            },
        }),
        json!(["account"]),
    )
}

fn ensure_only_fields(input: &Value, tool: &str, allowed: &[&str]) -> Result<(), String> {
    let fields = input
        .as_object()
        .ok_or_else(|| format!("{tool} input must be a JSON object"))?;
    for key in fields.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{tool} does not take a field named {key:?}"));
        }
    }
    Ok(())
}

/// `x_list_accounts`: lists the signed-in user's linked X accounts.
pub(crate) async fn list_accounts(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    ensure_only_fields(input, "x_list_accounts", &[])?;
    let reply = ai::x_list_accounts(client, token)
        .await
        .map_err(map_api_err)?;
    project_accounts_list(&reply)
}

/// Fetches linked accounts and resolves `selector` locally so confirmations
/// always display the verified `@username (acct_…)` from `user-api`.
pub(crate) async fn resolve_linked_account(
    client: &AuthClient,
    token: &SecretString,
    raw_selector: &str,
) -> Result<LinkedXAccount, String> {
    let (_, parsed) = parse_account_selector(raw_selector)?;
    let reply = ai::x_list_accounts(client, token)
        .await
        .map_err(map_api_err)?;
    if reply.status != 200 {
        return Err(account_refusal(
            "x_list_accounts",
            reply.status,
            &reply.body,
        ));
    }
    resolve_from_list_body(&reply.body, &parsed)
}

fn resolve_from_list_body(
    body: &Value,
    selector: &AccountSelector,
) -> Result<LinkedXAccount, String> {
    let items = body
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or_else(|| "user-api returned an invalid linked X accounts payload".to_owned())?;
    let mut found = Vec::new();
    for item in items {
        let Some(acct) = parse_linked_account_item(item) else {
            continue;
        };
        let is_target = match selector {
            AccountSelector::AccountRef(r) => &acct.account_ref == r,
            AccountSelector::UsernameLower(u) => acct.username.to_ascii_lowercase() == *u,
        };
        if is_target {
            found.push(acct);
        }
    }
    match found.len() {
        0 => Err("no matching linked X account was found; call x_list_accounts or x_link_account first".to_owned()),
        1 => Ok(found.swap_remove(0)),
        _ => Err("multiple linked X accounts share that @username; pass the exact acct_… reference from x_list_accounts".to_owned()),
    }
}

fn parse_linked_account_item(item: &Value) -> Option<LinkedXAccount> {
    let account_ref = item.get("accountRef")?.as_str()?.to_owned();
    let username = item.get("username")?.as_str()?.to_owned();
    let display_name = item
        .get("displayName")
        .and_then(Value::as_str)
        .unwrap_or(&username)
        .to_owned();
    let scopes = item
        .get("scopes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let is_default = item
        .get("isDefault")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some(LinkedXAccount {
        account_ref,
        username,
        display_name,
        scopes,
        is_default,
    })
}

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
struct ParsedOAuthStart {
    authorize_url: String,
    state: String,
    port: u16,
    callback_path: String,
}

fn parse_oauth_start_reply(body: &Value) -> Result<ParsedOAuthStart, String> {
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

fn validate_x_authorize_url(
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

fn parse_loopback_redirect_uri(uri: &str) -> Result<(u16, String), String> {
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

fn random_hex_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("no randomness for OAuth nonce: {e}"))?;
    Ok(bytes.iter().fold(String::with_capacity(32), |mut out, b| {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    }))
}

async fn serve_loopback_until_callback(
    listener: &TcpListener,
    expected_nonce: &str,
    authorize_url: &str,
    callback_path: &str,
    expected_state: &str,
) -> Result<SecretString, String> {
    let mut start_nonce_consumed = false;
    for _ in 0..MAX_LOOPBACK_CONNECTIONS {
        let (mut stream, _) = listener
            .accept()
            .await
            .map_err(|e| format!("failed accepting local OAuth callback connection: {e}"))?;
        if let Some(outcome) = handle_loopback_conn(
            &mut stream,
            expected_nonce,
            &mut start_nonce_consumed,
            authorize_url,
            callback_path,
            expected_state,
        )
        .await
        {
            return outcome;
        }
    }
    Err("too many unrelated connections on the local OAuth callback port".to_owned())
}

async fn handle_loopback_conn(
    stream: &mut TcpStream,
    expected_nonce: &str,
    start_nonce_consumed: &mut bool,
    authorize_url: &str,
    callback_path: &str,
    expected_state: &str,
) -> Option<Result<SecretString, String>> {
    let Ok(Ok(target)) =
        tokio::time::timeout(LOOPBACK_CONN_TIMEOUT, read_http_get_target(stream)).await
    else {
        return None;
    };
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    if path == "/start" {
        let valid_nonce = !*start_nonce_consumed
            && query_param_unique(query, "nonce")
                .ok()
                .flatten()
                .is_some_and(|n| ct_eq(&n, expected_nonce));
        if valid_nonce {
            *start_nonce_consumed = true;
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: {authorize_url}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.shutdown().await;
        } else {
            write_plain_http(stream, "403 Forbidden", "Invalid local authorization link.").await;
        }
        return None;
    }
    if path != callback_path {
        write_plain_http(stream, "404 Not Found", "Not found.").await;
        return None;
    }
    let state_matches = query_param_unique(query, "state")
        .ok()
        .flatten()
        .is_some_and(|s| ct_eq(&s, expected_state));
    if !state_matches {
        write_plain_http(
            stream,
            "400 Bad Request",
            "OAuth state mismatch. Return to erpc ai and try again.",
        )
        .await;
        return Some(Err(
            "OAuth callback state did not match the pending authorization session".to_owned(),
        ));
    }
    if query_param_unique(query, "error").ok().flatten().is_some() {
        write_plain_http(
            stream,
            "200 OK",
            "X authorization was cancelled. You can close this window and return to erpc ai.",
        )
        .await;
        return Some(Err(
            "X authorization was cancelled or denied in the browser".to_owned(),
        ));
    }
    let Some(code) = query_param_unique(query, "code")
        .ok()
        .flatten()
        .filter(|c| valid_oauth_code(c))
    else {
        write_plain_http(
            stream,
            "400 Bad Request",
            "Missing authorization code. Return to erpc ai and try again.",
        )
        .await;
        return Some(Err(
            "X callback did not include a valid authorization code".to_owned()
        ));
    };
    write_plain_http(
        stream,
        "200 OK",
        "X account authorization received. You can close this window and return to erpc ai.",
    )
    .await;
    Some(Ok(SecretString::from(code)))
}

async fn read_http_get_target(stream: &mut TcpStream) -> Result<String, ()> {
    let mut buf = Vec::with_capacity(2_048);
    let mut chunk = [0u8; 1_024];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        if buf.len().saturating_add(n) > MAX_HTTP_HEAD_BYTES {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let line_end = buf.windows(2).position(|w| w == b"\r\n").ok_or(())?;
            let line = core::str::from_utf8(&buf[..line_end]).map_err(|_| ())?;
            let mut parts = line.split_whitespace();
            if parts.next() != Some("GET") {
                return Err(());
            }
            let target = parts.next().ok_or(())?;
            let version = parts.next().ok_or(())?;
            if !target.starts_with('/')
                || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
                || parts.next().is_some()
            {
                return Err(());
            }
            return Ok(target.to_owned());
        }
    }
}

async fn write_plain_http(stream: &mut TcpStream, status: &str, body: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes()
        .iter()
        .zip(b.as_bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn query_param_unique(query: &str, name: &str) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_k).ok_or_else(|| "malformed URL query key".to_owned())?;
        if key == name {
            if found.is_some() {
                return Err(format!("duplicate URL query parameter {name:?}"));
            }
            found =
                Some(percent_decode(raw_v).ok_or_else(|| "malformed URL query value".to_owned())?);
        }
    }
    Ok(found)
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = hex_val(*bytes.get(i + 1)?)?;
                let lo = hex_val(*bytes.get(i + 2)?)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn valid_oauth_code(code: &str) -> bool {
    (8..=1024).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&b))
}

pub(crate) fn project_public_account(raw: &Value) -> Option<Value> {
    let obj = raw.as_object()?;
    let account_ref = obj.get("accountRef")?.as_str()?;
    let username = obj.get("username")?.as_str()?;
    let mut out = Map::new();
    out.insert(
        "accountRef".to_owned(),
        Value::String(account_ref.to_owned()),
    );
    out.insert("username".to_owned(), Value::String(username.to_owned()));
    if let Some(name) = obj.get("displayName").and_then(Value::as_str) {
        out.insert("displayName".to_owned(), Value::String(name.to_owned()));
    }
    if let Some(scopes) = obj.get("scopes").and_then(Value::as_array) {
        let clean: Vec<Value> = scopes
            .iter()
            .filter_map(Value::as_str)
            .map(|s| Value::String(s.to_owned()))
            .collect();
        out.insert("scopes".to_owned(), Value::Array(clean));
    }
    if let Some(def) = obj.get("isDefault").and_then(Value::as_bool) {
        out.insert("isDefault".to_owned(), Value::Bool(def));
    }
    if let Some(linked) = obj.get("linkedAtMs").and_then(Value::as_u64) {
        out.insert("linkedAtMs".to_owned(), json!(linked));
    }
    if let Some(updated) = obj.get("updatedAtMs").and_then(Value::as_u64) {
        out.insert("updatedAtMs".to_owned(), json!(updated));
    }
    if let Some(status) = obj.get("tokenStatus").and_then(Value::as_str) {
        out.insert("tokenStatus".to_owned(), Value::String(status.to_owned()));
    }
    Some(Value::Object(out))
}

fn project_accounts_list(reply: &ai::XSearchReply) -> Result<Value, String> {
    if reply.status != 200 {
        return Err(account_refusal(
            "x_list_accounts",
            reply.status,
            &reply.body,
        ));
    }
    let accounts: Vec<Value> = reply
        .body
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or_else(|| "user-api returned an x_list_accounts reply without accounts".to_owned())?
        .iter()
        .filter_map(project_public_account)
        .collect();
    let mut out = Map::new();
    out.insert("accounts".to_owned(), Value::Array(accounts));
    if let Some(max) = reply.body.get("maxAccounts").and_then(Value::as_u64) {
        out.insert("maxAccounts".to_owned(), json!(max));
    }
    Ok(Value::Object(out))
}

pub(crate) fn map_api_err(err: ApiError) -> String {
    match err {
        ApiError::Unauthorized => {
            "the session was refused; the user should run `erpc login`".to_owned()
        }
        other => format!("user-api did not answer: {other}"),
    }
}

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

#[cfg(test)]
mod tests {
    use erpc_api::ai::XSearchReply;
    use secrecy::ExposeSecret as _;
    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::{
        AccountSelector, parse_account_selector, parse_loopback_redirect_uri,
        parse_oauth_start_reply, project_accounts_list, serve_loopback_until_callback,
    };

    #[test]
    fn selectors_accept_handles_and_account_refs_and_reject_traversal() {
        assert_eq!(
            parse_account_selector(" @Erpc_Official ").expect("handle"),
            (
                "@Erpc_Official".to_owned(),
                AccountSelector::UsernameLower("erpc_official".to_owned())
            )
        );
        assert_eq!(
            parse_account_selector("acct_0123456789ABCDEF01234567").expect("acct ref"),
            (
                "acct_0123456789abcdef01234567".to_owned(),
                AccountSelector::AccountRef("acct_0123456789abcdef01234567".to_owned())
            )
        );
        for bad in [
            "",
            "   ",
            "@",
            "@too_long_handle_16",
            "@bad-hyphen",
            "acct_zzzzzzzzzzzzzzzzzzzzzzzz",
            "../x",
        ] {
            assert!(parse_account_selector(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn oauth_start_validates_x_authorize_url_scopes_and_127_0_0_1_redirect_uri() {
        let auth_url = "https://x.com/i/oauth2/authorize?response_type=code&client_id=cid&redirect_uri=http%3A%2F%2F127.0.0.1%3A18971%2Fcallback&scope=tweet.read+users.read+tweet.write+like.write+offline.access&state=state_1234567890abcd&code_challenge=ch&code_challenge_method=S256";
        let parsed = parse_oauth_start_reply(&json!({
            "authorizeUrl": auth_url,
            "state": "state_1234567890abcd",
            "redirectUri": "http://127.0.0.1:18971/callback",
        }))
        .expect("valid start reply");
        assert_eq!(parsed.port, 18971);
        assert_eq!(parsed.callback_path, "/callback");

        let wrong_host = format!("{}evil.example/i/oauth2/authorize?x=1", "https://");
        for bad_auth in [
            wrong_host.as_str(),
            // dm.read / dm.write or unknown scopes are refused locally
            "https://x.com/i/oauth2/authorize?response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A18971%2Fcallback&scope=tweet.read+dm.read&state=state_1234567890abcd",
            "https://x.com/i/oauth2/authorize?response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A18971%2Fcallback&scope=tweet.read%20dm.write&state=state_1234567890abcd",
            // duplicate scope parameter
            "https://x.com/i/oauth2/authorize?response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A18971%2Fcallback&scope=tweet.read&scope=dm.read&state=state_1234567890abcd",
            // mismatched state or redirect_uri
            "https://x.com/i/oauth2/authorize?response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A18971%2Fcallback&scope=tweet.read&state=different_state_12345",
            "https://x.com/i/oauth2/authorize?response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A19999%2Fcallback&scope=tweet.read&state=state_1234567890abcd",
        ] {
            assert!(
                parse_oauth_start_reply(&json!({
                    "authorizeUrl": bad_auth,
                    "state": "state_1234567890abcd",
                    "redirectUri": "http://127.0.0.1:18971/callback",
                }))
                .is_err(),
                "expected authorizeUrl rejection for: {bad_auth}"
            );
        }
        for bad_redirect in [
            "http://127.0.0.1:80/callback",
            "http://127.0.0.1:18971/start",
            "http://127.0.0.1:18971/callback?extra=1",
            "http://localhost:18971/callback",
            "https://dashboard.erpc.global/callback",
        ] {
            assert!(
                parse_loopback_redirect_uri(bad_redirect).is_err(),
                "{bad_redirect}"
            );
        }
    }

    #[test]
    fn projected_account_list_strips_internal_fields_and_survives_secret_masking() {
        let reply = XSearchReply {
            status: 200,
            body: json!({
                "accounts": [{
                    "accountRef": "acct_111111111111111111111111",
                    "xUserId": "880001",
                    "username": "erpc_official",
                    "displayName": "ERPC Official",
                    "scopes": ["tweet.read", "users.read", "tweet.write"],
                    "isDefault": true,
                    "linkedAtMs": 1_800_000_000_000_u64,
                    "updatedAtMs": 1_800_000_000_000_u64,
                    "tokenStatus": "ok",
                    "accessToken": "must_never_appear"
                }],
                "maxAccounts": 5
            }),
        };
        let projected = project_accounts_list(&reply).expect("projected");
        let masked = crate::secrets::tool_result(&projected.to_string());
        assert!(!masked.contains("880001"), "{masked}");
        assert!(!masked.contains("must_never_appear"), "{masked}");
        assert!(!masked.contains("REDACTED"), "{masked}");
        assert!(masked.contains("acct_111111111111111111111111"), "{masked}");
        assert!(masked.contains("\"tokenStatus\":\"ok\""), "{masked}");
    }

    #[tokio::test]
    async fn loopback_listener_enforces_single_use_nonce_drains_large_headers_and_preserves_plus_in_code()
     {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let auth_url = "https://x.com/i/oauth2/authorize?state=expected_state_1234";
        let large_cookie = format!("Cookie: pad={}\r\n", "a".repeat(3_000));

        let server = tokio::spawn(async move {
            serve_loopback_until_callback(
                &listener,
                "goodnonce123",
                auth_url,
                "/callback",
                "expected_state_1234",
            )
            .await
        });

        // 1. Wrong nonce on /start -> 403 Forbidden
        let mut s1 = TcpStream::connect(("127.0.0.1", port)).await.expect("c1");
        s1.write_all(b"GET /start?nonce=wrong HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("w1");
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).await.expect("r1");
        assert!(r1.starts_with("HTTP/1.1 403"), "{r1}");

        // 2. First valid nonce on /start (with >3 KiB browser headers) -> 302 Found
        let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.expect("c2");
        s2.write_all(
            format!(
                "GET /start?nonce=goodnonce123 HTTP/1.1\r\nHost: 127.0.0.1\r\n{large_cookie}\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("w2");
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).await.expect("r2");
        assert!(r2.starts_with("HTTP/1.1 302 Found"), "{r2}");
        assert!(r2.contains(&format!("Location: {auth_url}\r\n")), "{r2}");

        // 3. Second /start replay with the same nonce -> 403 Forbidden (single-use)
        let mut s2_replay = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("c2_replay");
        s2_replay
            .write_all(b"GET /start?nonce=goodnonce123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("w2_replay");
        let mut r2_replay = String::new();
        s2_replay
            .read_to_string(&mut r2_replay)
            .await
            .expect("r2_replay");
        assert!(r2_replay.starts_with("HTTP/1.1 403"), "{r2_replay}");

        // 4. Valid /callback with >3 KiB headers and literal '+' in code -> 200 OK & '+' preserved
        let mut s3 = TcpStream::connect(("127.0.0.1", port)).await.expect("c3");
        s3.write_all(
            format!(
                "GET /callback?state=expected_state_1234&code=oauth_code+with+plus_1234 HTTP/1.1\r\nHost: 127.0.0.1\r\n{large_cookie}\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("w3");
        let mut r3 = String::new();
        s3.read_to_string(&mut r3).await.expect("r3");
        assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");

        let code = server.await.expect("join").expect("oauth code");
        assert_eq!(code.expose_secret(), "oauth_code+with+plus_1234");
    }

    #[tokio::test]
    async fn loopback_callback_verifies_state_before_error_and_rejects_state_mismatch() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let auth_url = "https://x.com/i/oauth2/authorize?state=expected_state_1234";

        let server = tokio::spawn(async move {
            serve_loopback_until_callback(
                &listener,
                "goodnonce123",
                auth_url,
                "/callback",
                "expected_state_1234",
            )
            .await
        });

        let mut s = TcpStream::connect(("127.0.0.1", port)).await.expect("c");
        s.write_all(
            b"GET /callback?error=access_denied&state=forged_state&code=oauth_code_12345678 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await
        .expect("w");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("r");
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");

        let err = server
            .await
            .expect("join")
            .expect_err("state mismatch error");
        assert!(err.contains("state"), "{err}");
    }

    #[tokio::test]
    async fn linking_asks_for_consent_naming_the_actions_the_unlinking_xai_and_the_privacy_policy()
    {
        use std::cell::RefCell;

        use crate::confirm::{Confirm, Confirmation};
        use crate::dashboard::Browser;

        struct Declines(RefCell<String>);
        impl Confirm for Declines {
            fn confirm<'a>(
                &'a self,
                ask: &'a Confirmation,
            ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
                let mut shown = ask.title.clone();
                for (label, line) in &ask.lines {
                    shown = format!("{shown}\n{label}: {line}");
                }
                *self.0.borrow_mut() = shown;
                Box::pin(std::future::ready(false))
            }
        }
        struct NeverOpened;
        impl Browser for NeverOpened {
            fn open(&self, _url: &str) -> Result<(), String> {
                panic!("a declined link opened a browser");
            }
        }

        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("t");
        let confirm = Declines(RefCell::new(String::new()));
        let err = super::link_account(
            &client,
            &token,
            &json!({}),
            Some(&confirm),
            Some(&NeverOpened),
        )
        .await
        .expect_err("a declined link stops");
        assert!(err.contains("declined"), "{err}");
        let shown = confirm.0.into_inner();
        for needed in [
            "your ERPC account",
            "without asking each time",
            "this account can see on X, its own protected posts included but not other people's",
            "ERPC sends to its AI model provider",
            "only after you confirm each one here",
            "encrypted, until you unlink it",
            "deletes ERPC's copy and stops every action at once",
            "asks X to revoke it",
            "go to xAI",
            "https://erpc.global/en/legal/privacy-policy/",
        ] {
            assert!(shown.contains(needed), "{needed} missing from: {shown}");
        }
    }
}
