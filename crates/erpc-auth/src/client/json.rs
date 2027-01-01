// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl AuthClient {
    /// POSTs `body` as JSON with the access token and returns the status and
    /// body, with `idempotency_key` as the `idempotency-key` header when
    /// given: a route that spends money takes one, and the same key sent
    /// again is the same purchase, not a second one.
    ///
    /// The same allowlist check as [`Self::get_with_token`].
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Allowlist`] when `url` is not a destination
    /// this audience's token may go to, and [`HttpError::Transport`] when
    /// the request fails.
    pub async fn post_with_token(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        body: Vec<u8>,
        idempotency_key: Option<&str>,
    ) -> Result<(u16, String), HttpError> {
        self.send_with_token(
            reqwest::Method::POST,
            audience,
            url,
            access_token,
            body,
            JsonOptions {
                idempotency_key,
                ..JsonOptions::default()
            },
        )
        .await
    }

    /// POSTs authenticated JSON with an optional idempotency key, a per-request
    /// deadline and a byte cap checked as the body is received.
    ///
    /// # Errors
    ///
    /// As [`Self::post_with_token`]. A deadline, byte limit, or invalid UTF-8
    /// returns [`HttpError::Timeout`], [`HttpError::ResponseLimit`], or
    /// [`HttpError::Malformed`], respectively.
    pub async fn post_with_token_bounded(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        body: Vec<u8>,
        idempotency_key: Option<&str>,
        limits: JsonResponseLimits,
    ) -> Result<(u16, String), HttpError> {
        self.send_with_token(
            reqwest::Method::POST,
            audience,
            url,
            access_token,
            body,
            JsonOptions {
                idempotency_key,
                response_limits: Some(limits),
                ..JsonOptions::default()
            },
        )
        .await
    }

    /// POSTs authenticated JSON with route-specific headers, a deadline,
    /// and a response byte cap.
    ///
    /// # Errors
    ///
    /// As [`Self::post_with_token_bounded`]. Invalid headers are transport errors.
    pub async fn post_with_token_bounded_and_headers(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        body: Vec<u8>,
        headers: &[(&str, &str)],
        limits: JsonResponseLimits,
    ) -> Result<(u16, String), HttpError> {
        self.send_with_token(
            reqwest::Method::POST,
            audience,
            url,
            access_token,
            body,
            JsonOptions {
                response_limits: Some(limits),
                headers,
                ..JsonOptions::default()
            },
        )
        .await
    }

    /// Sends `body` as JSON in a PATCH with the access token and returns the status
    /// and body.
    ///
    /// The same allowlist check as [`Self::get_with_token`].
    ///
    /// # Errors
    ///
    /// As [`Self::post_with_token`].
    pub async fn patch_with_token(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        body: Vec<u8>,
    ) -> Result<(u16, String), HttpError> {
        self.send_with_token(
            reqwest::Method::PATCH,
            audience,
            url,
            access_token,
            body,
            JsonOptions::default(),
        )
        .await
    }

    /// Sends `body` as JSON in a PUT with the access token and returns the
    /// status and body.
    ///
    /// The same allowlist check as [`Self::get_with_token`].
    ///
    /// # Errors
    ///
    /// As [`Self::post_with_token`].
    pub async fn put_with_token(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        body: Vec<u8>,
    ) -> Result<(u16, String), HttpError> {
        self.send_with_token(
            reqwest::Method::PUT,
            audience,
            url,
            access_token,
            body,
            JsonOptions::default(),
        )
        .await
    }
}

pub(super) fn json_request(
    request: reqwest::RequestBuilder,
    access_token: &SecretString,
    body: Vec<u8>,
    idempotency_key: Option<&str>,
    headers: &[(&str, &str)],
) -> reqwest::RequestBuilder {
    let mut request = request
        .bearer_auth(access_token.expose_secret())
        .header("content-type", "application/json")
        .body(body);
    if let Some(key) = idempotency_key {
        request = request.header("idempotency-key", key);
    }
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    request
}

pub(super) async fn send_json(
    request: reqwest::RequestBuilder,
    host: &'static str,
    response_limits: Option<JsonResponseLimits>,
) -> Result<(u16, String), HttpError> {
    let transport = |error: reqwest::Error| {
        if response_limits.is_some() && error.is_timeout() {
            HttpError::Timeout { host }
        } else {
            HttpError::Transport {
                host,
                reason: error.to_string(),
            }
        }
    };
    let request = if let Some(limits) = response_limits {
        request.timeout(limits.timeout)
    } else {
        request
    };
    let mut response = request.send().await.map_err(transport)?;
    let status = response.status().as_u16();
    let Some(limits) = response_limits else {
        return Ok((status, response.text().await.unwrap_or_default()));
    };
    let maximum = if status == 200 {
        limits.ok_bytes
    } else {
        limits.other_bytes
    };
    let exceeded = || HttpError::ResponseLimit { host, status };
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(exceeded());
    }
    let mut bytes = Vec::with_capacity(maximum.min(16 * 1024));
    while let Some(chunk) = response.chunk().await.map_err(transport)? {
        if chunk.len() > maximum - bytes.len() {
            return Err(exceeded());
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(bytes).map_err(|_| HttpError::Malformed {
        host,
        reason: "response is not UTF-8".to_owned(),
    })?;
    Ok((status, text))
}
