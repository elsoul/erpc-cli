// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) async fn serve_loopback_until_callback(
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

pub(super) async fn handle_loopback_conn(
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

pub(super) async fn read_http_get_target(stream: &mut TcpStream) -> Result<String, ()> {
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

pub(super) async fn write_plain_http(stream: &mut TcpStream, status: &str, body: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

pub(super) fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes()
        .iter()
        .zip(b.as_bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

pub(super) fn query_param_unique(query: &str, name: &str) -> Result<Option<String>, String> {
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

pub(super) fn percent_decode(raw: &str) -> Option<String> {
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

pub(super) const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn valid_oauth_code(code: &str) -> bool {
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

pub(super) fn project_accounts_list(reply: &ai::XSearchReply) -> Result<Value, String> {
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
