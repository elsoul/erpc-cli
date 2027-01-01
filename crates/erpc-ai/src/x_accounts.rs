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

mod lifecycle;
mod operations;
mod setup;

pub(crate) use lifecycle::{account_refusal, suspended};
pub(crate) use operations::{map_api_err, project_public_account};
use operations::{project_accounts_list, query_param_unique, serve_loopback_until_callback};
pub(crate) use setup::{link_account, set_default_account, unlink_account};
#[cfg(test)]
use setup::{parse_loopback_redirect_uri, parse_oauth_start_reply};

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
