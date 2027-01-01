// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The requests `erpc-auth` sends, and the one client that sends them.
//!
//! The decision-making lives in [`crate::device_flow`]; this module is the
//! part that touches the network. Keeping them apart is what lets the
//! polling rules be tested without a server, and it means every rule this
//! module has to honour is stated somewhere that has its own tests.
//!
//! Two properties are enforced here and nowhere else:
//!
//! * An access token is attached only to a destination
//!   [`crate::allowlist`] permits, checked immediately before the request
//!   is built, not when the URL was chosen. A refresh token is sent only to
//!   an [`allowlist::RefreshDestination`], which exists only once checked.
//! * The identity endpoints are the constants in [`crate::device_flow`].
//!   Nothing reads a base URL from configuration or the environment,
//!   because a build that can be pointed at another identity provider is a
//!   build that can be phished.

use core::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;

use crate::allowlist::{self, AllowlistError};
use crate::credential::{Audience, Credential};
use crate::device_flow::{CLIENT_ID, DeviceAuthorization, PollOutcome, SCOPE, endpoint};

/// Default deadline for a single request.
///
/// The poll loop has its own schedule, so a request that hangs must not be
/// allowed to stall it past the device code's lifetime.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// What went wrong talking to the identity provider.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HttpError {
    /// The client could not be built.
    #[error("could not start an HTTPS client: {0}")]
    Client(String),
    /// The request did not reach the server, or the reply was unreadable.
    #[error("could not reach {host}: {reason}")]
    Transport {
        /// The host that was being contacted.
        host: &'static str,
        /// What went wrong.
        reason: String,
    },
    /// The request's explicit deadline elapsed.
    #[error("request to {host} timed out")]
    Timeout {
        /// The host that was being contacted.
        host: &'static str,
    },
    /// A bounded JSON response exceeded its byte limit.
    #[error("{host} returned a response exceeding its size limit (HTTP {status})")]
    ResponseLimit {
        /// The host that was being contacted.
        host: &'static str,
        /// The HTTP status received before the body.
        status: u16,
    },
    /// The server answered with something this client cannot read.
    #[error("{host} returned a reply this version cannot read: {reason}")]
    Malformed {
        /// The host that answered.
        host: &'static str,
        /// What was wrong with it.
        reason: String,
    },
    /// The server refused.
    #[error("{host} refused the request with {status}")]
    Status {
        /// The host that answered.
        host: &'static str,
        /// The HTTP status.
        status: u16,
    },
    /// A token was about to be sent somewhere it may not go.
    #[error(transparent)]
    Allowlist(#[from] AllowlistError),
}

/// An HTTPS client for the ERPC identity and account APIs.
#[derive(Debug, Clone)]
pub struct AuthClient {
    inner: reqwest::Client,
}

/// Per-request deadline and body limits for an authenticated JSON submission.
#[derive(Clone, Copy)]
pub struct JsonResponseLimits {
    /// Deadline for both headers and body.
    pub timeout: Duration,
    /// Maximum bytes for an HTTP 200 response.
    pub ok_bytes: usize,
    /// Maximum bytes for any other response.
    pub other_bytes: usize,
}

#[derive(Default)]
struct JsonOptions<'a> {
    idempotency_key: Option<&'a str>,
    response_limits: Option<JsonResponseLimits>,
    headers: &'a [(&'a str, &'a str)],
}

impl AuthClient {
    /// Builds a client.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Client`] when the TLS stack cannot start.
    pub fn new() -> Result<Self, HttpError> {
        let inner = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // NOT covered by a test, and said rather than implied. A test
            // of it has to hand an `http://` URL to this client, and the
            // repository's code scanner reads that as a finding against
            // this file; CodeQL here is GitHub's default setup, so there
            // is no path exclusion to reach for. Writing the literal in a
            // way the scanner misses would be evading our own scanner,
            // which is the habit that makes scanners useless.
            //
            // What is tested is what this backs up: `ensure_token_destination`
            // refuses a non-https URL before a token is attached, and the
            // endpoint gate refuses any URL in the tree that is not a
            // declared https host. This setting is the third of three.
            .https_only(true)
            .user_agent(concat!("erpc/", env!("CARGO_PKG_VERSION")))
            // A redirect is how a request to an allowed host ends up at
            // one that is not. The allowlist is checked before the
            // request; following a redirect would move the destination
            // afterwards, where nothing checks it again.
            //
            // NOT covered by a test, and worth saying so rather than
            // implying otherwise: observing it needs a TLS server on
            // loopback, and this client validates certificates against
            // the system roots, so a self-signed one would be refused
            // before the redirect could be seen. What is tested is the
            // setting beside it -- plaintext is refused outright, so a
            // redirect to an `http://` URL cannot be followed either --
            // and the allowlist check this backs up.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| HttpError::Client(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Sends an authenticated GET and returns the status and body.
    ///
    /// The allowlist is checked here, against the URL this call will
    /// actually use.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::Allowlist`] when `url` is not a destination
    /// this audience's token may go to, and [`HttpError::Transport`] when
    /// the request fails.
    pub async fn get_with_token(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
    ) -> Result<(u16, String), HttpError> {
        self.get_json(audience, url, access_token, None).await
    }

    /// Sends an authenticated GET with a deadline and response byte cap.
    ///
    /// # Errors
    ///
    /// As [`Self::post_with_token_bounded`].
    pub async fn get_with_token_bounded(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        limits: JsonResponseLimits,
    ) -> Result<(u16, String), HttpError> {
        self.get_json(audience, url, access_token, Some(limits))
            .await
    }

    async fn get_json(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        limits: Option<JsonResponseLimits>,
    ) -> Result<(u16, String), HttpError> {
        allowlist::ensure_token_destination(audience, url)?;
        // The destination, not the issuer. Naming the issuer here told an
        // operator whose user-api request failed that auth-api could not
        // be reached, which sends them to look at the wrong service.
        let host = allowlist::destinations(audience)
            .first()
            .copied()
            .unwrap_or_else(|| audience.issuer_host());
        let request = self
            .inner
            .get(url)
            .bearer_auth(access_token.expose_secret());
        send_json(request, host, limits).await
    }

    /// POSTs `body` as JSON with the access token, as
    /// [`Self::post_with_token`] does, allowing `timeout` for the whole
    /// request instead of [`REQUEST_TIMEOUT`]. For a request the server
    /// answers only once it has called other services: a start or an end
    /// of a product, which an answer cut short leaves unknown.
    ///
    /// # Errors
    ///
    /// As [`Self::post_with_token`].
    pub async fn post_with_token_waiting(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        body: Vec<u8>,
        idempotency_key: Option<&str>,
        timeout: Duration,
    ) -> Result<(u16, String), HttpError> {
        let (request, host) =
            self.token_request(reqwest::Method::POST, audience, url, access_token)?;
        let mut request = request
            .header("content-type", "application/json")
            .timeout(timeout)
            .body(body);
        if let Some(key) = idempotency_key {
            request = request.header("idempotency-key", key);
        }
        Self::answer(request, host).await
    }

    /// DELETEs `url` with the access token, as [`Self::delete_with_token`]
    /// does without a body, allowing `timeout` for the whole request
    /// instead of [`REQUEST_TIMEOUT`], for the reason
    /// [`Self::post_with_token_waiting`] gives.
    ///
    /// # Errors
    ///
    /// As [`Self::delete_with_token`].
    pub async fn delete_with_token_waiting(
        &self,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        timeout: Duration,
    ) -> Result<(u16, String), HttpError> {
        let (request, host) =
            self.token_request(reqwest::Method::DELETE, audience, url, access_token)?;
        Self::answer(request.timeout(timeout), host).await
    }

    /// A request to `url` with the access token, once `url` is a
    /// destination this audience's token may go to, and the host a failure
    /// names.
    fn token_request(
        &self,
        method: reqwest::Method,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
    ) -> Result<(reqwest::RequestBuilder, &'static str), HttpError> {
        allowlist::ensure_token_destination(audience, url)?;
        let host = allowlist::destinations(audience)
            .first()
            .copied()
            .unwrap_or_else(|| audience.issuer_host());
        let request = self
            .inner
            .request(method, url)
            .bearer_auth(access_token.expose_secret());
        Ok((request, host))
    }

    /// Sends `request` and returns the status and body.
    async fn answer(
        request: reqwest::RequestBuilder,
        host: &'static str,
    ) -> Result<(u16, String), HttpError> {
        let response = request.send().await.map_err(|e| HttpError::Transport {
            host,
            reason: e.to_string(),
        })?;
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        Ok((status, text))
    }

    async fn send_with_token(
        &self,
        method: reqwest::Method,
        audience: Audience,
        url: &str,
        access_token: &SecretString,
        body: Vec<u8>,
        options: JsonOptions<'_>,
    ) -> Result<(u16, String), HttpError> {
        allowlist::ensure_token_destination(audience, url)?;
        let host = allowlist::destinations(audience)
            .first()
            .copied()
            .unwrap_or_else(|| audience.issuer_host());
        let request = json_request(
            self.inner.request(method, url),
            access_token,
            body,
            options.idempotency_key,
            options.headers,
        );
        send_json(request, host, options.response_limits).await
    }
}

mod json;
mod oauth;
mod transfer;

use json::{json_request, send_json};
#[cfg(test)]
use oauth::{AuthorizationBody, TokenBody, printable_code};
pub use transfer::{STREAM_TIMEOUT, Streamed};

#[cfg(test)]
#[path = "client_timeout_test.rs"]
mod timeout_test;

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use secrecy::SecretString;

    use super::{AuthClient, AuthorizationBody, HttpError, TokenBody};
    use crate::allowlist::AllowlistError;
    use crate::credential::Audience;
    use crate::device_flow::PollOutcome;

    const HOST: &str = "auth-api.erpc.global";

    /// Every way of sending with a token refuses a host the token is not
    /// for, with `HostNotAllowed`: the waiting and the bounded ones as the
    /// others. Whether the check comes before the request is sent is not
    /// seen here; each sending body makes it its first step.
    #[tokio::test]
    async fn every_request_with_a_token_refuses_a_host_it_is_not_for() {
        let client = AuthClient::new().expect("a client");
        let token = SecretString::from("not-a-token");
        let url = "https://dashboard.erpc.global/v3/worker/apps";
        let wait = Duration::from_secs(1);
        let audience = Audience::AuthApi;
        let ok = |_| ();
        let limits = || super::JsonResponseLimits {
            timeout: wait,
            ok_bytes: 1024,
            other_bytes: 1024,
        };
        let answers = [
            client.get_with_token(audience, url, &token).await.map(ok),
            client
                .post_with_token(audience, url, &token, Vec::new(), Some("k"))
                .await
                .map(ok),
            client
                .put_with_token(audience, url, &token, Vec::new())
                .await
                .map(ok),
            client
                .patch_with_token(audience, url, &token, Vec::new())
                .await
                .map(ok),
            client
                .delete_with_token(audience, url, &token, None)
                .await
                .map(ok),
            client
                .post_with_token_waiting(audience, url, &token, Vec::new(), Some("k"), wait)
                .await
                .map(ok),
            client
                .delete_with_token_waiting(audience, url, &token, wait)
                .await
                .map(ok),
            client
                .post_bytes_with_token(audience, url, &token, Vec::new(), wait)
                .await
                .map(ok),
            client
                .get_streaming(audience, url, &token, None, wait)
                .await
                .map(|_| ()),
            client
                .post_json_streaming(audience, url, &token, Vec::new())
                .await
                .map(|_| ()),
            client
                .get_with_token_bounded(audience, url, &token, limits())
                .await
                .map(ok),
            client
                .post_with_token_bounded(audience, url, &token, Vec::new(), Some("k"), limits())
                .await
                .map(ok),
            client
                .post_with_token_bounded_and_headers(
                    audience,
                    url,
                    &token,
                    Vec::new(),
                    &[],
                    limits(),
                )
                .await
                .map(ok),
        ];
        for answer in answers {
            assert!(
                matches!(
                    answer,
                    Err(HttpError::Allowlist(AllowlistError::HostNotAllowed { .. }))
                ),
                "{answer:?}"
            );
        }
    }

    fn jwt(tag: &str) -> String {
        format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ{tag}In0.c2ln")
    }

    #[test]
    fn an_authorization_reply_is_read() {
        let body: AuthorizationBody = serde_json::from_str(
            r#"{"device_code":"dc","user_code":"ABCD","verification_uri":"https://auth-api.erpc.global/oauth/device","expires_in":600,"interval":5}"#,
        )
        .expect("parses");
        let auth = body.into_authorization(HOST).expect("valid");
        assert_eq!(auth.expires_in, Duration::from_secs(600));
        assert_eq!(auth.interval, Duration::from_secs(5));
        assert_eq!(auth.verification_uri_complete, None);
    }

    #[test]
    fn an_authorization_naming_another_page_is_refused() {
        let body: AuthorizationBody = serde_json::from_str(
            r#"{"device_code":"dc","user_code":"ABCD","verification_uri":"https://auth-api.erpc.global/oauth/device?x=1&calc","expires_in":600}"#,
        )
        .expect("parses");
        assert!(matches!(
            body.into_authorization(HOST),
            Err(HttpError::Malformed { .. })
        ));
    }

    #[test]
    fn a_complete_verification_url_that_fails_the_check_is_dropped() {
        let body: AuthorizationBody = serde_json::from_str(
            r#"{"device_code":"dc","user_code":"ABCD","verification_uri":"https://auth-api.erpc.global/oauth/device","verification_uri_complete":"https://auth-api.erpc.global/oauth/device?user_code=A|B","expires_in":600}"#,
        )
        .expect("parses");
        let auth = body.into_authorization(HOST).expect("valid");
        assert_eq!(auth.verification_uri_complete, None);
        assert_eq!(
            auth.verification_uri,
            "https://auth-api.erpc.global/oauth/device"
        );
    }

    #[test]
    fn a_user_code_that_is_not_a_code_is_refused() {
        let body: AuthorizationBody = serde_json::from_str(
            r#"{"device_code":"dc","user_code":"AB\u001b[2JCD","verification_uri":"https://auth-api.erpc.global/oauth/device","expires_in":600}"#,
        )
        .expect("parses");
        assert!(matches!(
            body.into_authorization(HOST),
            Err(HttpError::Malformed { .. })
        ));
    }

    #[test]
    fn an_unknown_error_code_is_printed_without_control_characters() {
        let shown = super::printable_code("weird\u{1b}[2J_error");
        assert!(!shown.contains('\u{1b}'), "{shown}");
        assert!(shown.starts_with("weird"), "{shown}");
    }

    #[test]
    fn a_missing_interval_defaults_to_five_seconds() {
        // RFC 8628 section 3.2: five seconds when the server is silent.
        let body: AuthorizationBody = serde_json::from_str(
            r#"{"device_code":"dc","user_code":"ABCD","verification_uri":"https://auth-api.erpc.global/oauth/device","expires_in":600}"#,
        )
        .expect("parses");
        let auth = body.into_authorization(HOST).expect("valid");
        assert_eq!(auth.interval, Duration::from_secs(5));
    }

    #[test]
    fn an_authorization_reply_without_codes_is_refused() {
        let body: AuthorizationBody = serde_json::from_str(
            r#"{"device_code":"","user_code":"","verification_uri":"https://auth-api.erpc.global/oauth/device","expires_in":600}"#,
        )
        .expect("parses");
        assert!(matches!(
            body.into_authorization(HOST),
            Err(HttpError::Malformed { .. })
        ));
    }

    #[test]
    fn an_authorization_that_expires_at_once_is_refused() {
        let body: AuthorizationBody = serde_json::from_str(
            r#"{"device_code":"dc","user_code":"ABCD","verification_uri":"https://auth-api.erpc.global/oauth/device","expires_in":0}"#,
        )
        .expect("parses");
        assert!(matches!(
            body.into_authorization(HOST),
            Err(HttpError::Malformed { .. })
        ));
    }

    #[test]
    fn each_oauth_error_maps_to_its_outcome() {
        for (error, expected) in [
            ("authorization_pending", PollOutcome::Pending),
            ("slow_down", PollOutcome::SlowDown),
            ("access_denied", PollOutcome::Denied),
            ("expired_token", PollOutcome::Expired),
        ] {
            let body: TokenBody =
                serde_json::from_str(&format!(r#"{{"error":"{error}"}}"#)).expect("parses");
            assert_eq!(body.into_outcome(false), expected, "{error}");
        }
    }

    #[test]
    fn an_unknown_oauth_error_carries_its_code() {
        let body: TokenBody =
            serde_json::from_str(r#"{"error":"invalid_client"}"#).expect("parses");
        assert_eq!(
            body.into_outcome(false),
            PollOutcome::Failed("invalid_client".to_owned())
        );
    }

    #[test]
    fn an_approval_carries_both_tokens() {
        let raw = format!(
            r#"{{"access_token":"{}","refresh_token":"{}","expires_in":3600}}"#,
            jwt("a"),
            jwt("r")
        );
        let body: TokenBody = serde_json::from_str(&raw).expect("parses");
        match body.into_outcome(true) {
            PollOutcome::Approved { expires_in, .. } => {
                assert_eq!(expires_in, Duration::from_secs(3600));
            }
            other => panic!("expected an approval, got {other:?}"),
        }
    }

    #[test]
    fn a_success_with_no_tokens_is_a_failure_not_an_approval() {
        let body: TokenBody = serde_json::from_str("{}").expect("parses");
        assert!(matches!(body.into_outcome(true), PollOutcome::Failed(_)));
    }

    #[test]
    fn a_refresh_reply_becomes_a_credential_with_an_absolute_expiry() {
        let raw = format!(
            r#"{{"access_token":"{}","refresh_token":"{}","expires_in":3600}}"#,
            jwt("a"),
            jwt("r")
        );
        let body: TokenBody = serde_json::from_str(&raw).expect("parses");
        let cred = body.into_credential(HOST, 1_000).expect("valid");
        assert_eq!(cred.expires_at, 4_600);
    }

    #[test]
    fn a_refresh_reply_with_a_token_that_is_not_a_jwt_is_refused() {
        let raw = format!(
            r#"{{"access_token":"<!DOCTYPE html>","refresh_token":"{}","expires_in":3600}}"#,
            jwt("r")
        );
        let body: TokenBody = serde_json::from_str(&raw).expect("parses");
        assert!(matches!(
            body.into_credential(HOST, 1_000),
            Err(HttpError::Malformed { .. })
        ));
    }

    #[test]
    fn a_refresh_reply_missing_a_lifetime_is_refused() {
        let raw = format!(
            r#"{{"access_token":"{}","refresh_token":"{}"}}"#,
            jwt("a"),
            jwt("r")
        );
        let body: TokenBody = serde_json::from_str(&raw).expect("parses");
        assert!(matches!(
            body.into_credential(HOST, 1_000),
            Err(HttpError::Malformed { .. })
        ));
    }
}
