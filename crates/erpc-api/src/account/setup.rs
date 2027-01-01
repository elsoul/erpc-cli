// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, Audience, AuthClient, PRODUCT_URL, SecretString, UNLIMITED_WHITELIST_URL, Value, read,
};

/// What a reply of a UDP Forwarding route (a `my` list, a destination) is
/// taken for. A 403 here is not a refused session: user-api answers one for
/// a route it does not open to the client that signed in, and signing in
/// again changes nothing. It is passed on with user-api's own words, as
/// every other refusal is.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] for a 401, [`ApiError::Refused`] with
/// user-api's reason and code for any other refusal
/// (`UDP_FORWARDING_REGION_UNAVAILABLE`, `INVALID_DESTINATION`,
/// `UDP_FORWARDING_PREMIUM_APPLY_IN_PROGRESS`, ...), [`ApiError::Status`]
/// for one that gives no reason, and [`ApiError::Malformed`] when the reply
/// is not JSON or says it did not succeed.
pub fn udp_forwarding_reply(status: u16, body: &str) -> Result<Value, ApiError> {
    match status {
        200 => parse(body),
        401 => Err(ApiError::Unauthorized),
        status => Err(match refused(status, body) {
            ApiError::Refused { message, .. } if message.is_empty() => ApiError::Status(status),
            refusal => refusal,
        }),
    }
}

/// Makes `addresses` the whole list Unlimited RPC `id` lets in. Its
/// endpoint takes no key: nothing reaches it until this is set.
///
/// # Errors
///
/// As [`read`], and [`ApiError::Refused`] with user-api's reason.
pub async fn set_unlimited_whitelist(
    client: &AuthClient,
    access_token: &SecretString,
    id: i64,
    addresses: &[std::net::Ipv4Addr],
) -> Result<Value, ApiError> {
    let body = serde_json::json!({
        "userUnlimitedId": id,
        "whitelistIps": addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
    });
    let (status, text) = client
        .patch_with_token(
            Audience::AuthApi,
            UNLIMITED_WHITELIST_URL,
            access_token,
            body.to_string().into_bytes(),
        )
        .await?;
    match status {
        200 => parse(&text),
        401 | 403 => Err(ApiError::Unauthorized),
        status => Err(refused(status, &text)),
    }
}

/// Points UDP Forwarding line `subscription_id` at `destination` (the
/// server's `<public IPv4>:<port>`), sending from `region`. `url` is
/// [`UDP_FORWARDING_DESTINATION_URL`](super::UDP_FORWARDING_DESTINATION_URL) for a Standard line and
/// [`UDP_FORWARDING_PREMIUM_DESTINATION_URL`](super::UDP_FORWARDING_PREMIUM_DESTINATION_URL) for a Premium one. Another
/// region moves the line to a node there, which changes the address it
/// sends from.
///
/// # Errors
///
/// As [`udp_forwarding_reply`].
pub async fn set_udp_destination(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    subscription_id: i64,
    region: &str,
    destination: &str,
) -> Result<Value, ApiError> {
    let body = udp_destination(subscription_id, region, destination);
    let (status, text) = client
        .put_with_token(
            Audience::AuthApi,
            url,
            access_token,
            body.to_string().into_bytes(),
        )
        .await?;
    udp_forwarding_reply(status, &text)
}

/// The JSON [`set_udp_destination`] sends.
#[must_use]
pub fn udp_destination(subscription_id: i64, region: &str, destination: &str) -> Value {
    serde_json::json!({
        "subscriptionId": subscription_id,
        "region": region,
        "destination": destination,
    })
}

/// [`ApiError::Refused`] from the body of a refusal: user-api's `message`
/// (or `error`), with its `code` after it when there is one, cut to one
/// printable line.
pub(super) fn refused(status: u16, text: &str) -> ApiError {
    let body: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    let line = |key: &str, at_most: usize| -> Option<String> {
        let text = body.get(key).and_then(Value::as_str)?;
        let line: String = text
            .chars()
            .filter(|c| !c.is_control())
            .take(at_most)
            .collect();
        (!line.is_empty()).then_some(line)
    };
    let message = line("message", 300).or_else(|| line("error", 300));
    let message = match (message, line("code", 64)) {
        (Some(message), Some(code)) => format!("{message} ({code})"),
        (Some(message), None) | (None, Some(message)) => message,
        (None, None) => String::new(),
    };
    ApiError::Refused { status, message }
}

/// Reads `url` with a query. Each value is letters, digits, `-` and `_`
/// only, so nothing a value holds can change the path or add a parameter;
/// a value that is not is refused before anything is sent.
///
/// # Errors
///
/// As [`read`], and [`ApiError::Malformed`] for a value that is refused.
pub async fn read_query(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    query: &[(&str, &str)],
) -> Result<Value, ApiError> {
    read(client, access_token, &with_query(url, query)?).await
}

/// [`PRODUCT_URL`] for the product `id`, as [`read`] takes it.
///
/// # Errors
///
/// [`ApiError::Malformed`] for an id that is not a plain value.
pub fn product_url(id: &str) -> Result<String, ApiError> {
    with_query(PRODUCT_URL, &[("productId", id)])
}

/// `url` with `query` after it.
pub(super) fn with_query(url: &str, query: &[(&str, &str)]) -> Result<String, ApiError> {
    let mut out = url.to_owned();
    for (n, (name, value)) in query.iter().enumerate() {
        if value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ApiError::Malformed(format!("{name} is not a plain value")));
        }
        out.push(if n == 0 { '?' } else { '&' });
        out.push_str(name);
        out.push('=');
        out.push_str(value);
    }
    Ok(out)
}

/// The reply, when it is JSON and does not say it failed.
pub(super) fn parse(body: &str) -> Result<Value, ApiError> {
    let value: Value =
        serde_json::from_str(body).map_err(|e| ApiError::Malformed(e.to_string()))?;
    if value.get("success").and_then(Value::as_bool) == Some(false) {
        return Err(ApiError::Malformed(
            "user-api said the request did not succeed".to_owned(),
        ));
    }
    Ok(value)
}
