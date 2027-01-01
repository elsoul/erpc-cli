// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl AuthClient {
    /// Starts a device authorization.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError`] when the request fails or the reply is not a
    /// device authorization.
    pub async fn authorize(&self, audience: Audience) -> Result<DeviceAuthorization, HttpError> {
        let host = audience.issuer_host();
        let response = self
            .inner
            .post(endpoint::authorization(audience))
            .form(&[("client_id", CLIENT_ID), ("scope", SCOPE)])
            .send()
            .await
            .map_err(|e| HttpError::Transport {
                host,
                reason: e.to_string(),
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(HttpError::Status {
                host,
                status: status.as_u16(),
            });
        }
        let body: AuthorizationBody = response.json().await.map_err(|e| HttpError::Malformed {
            host,
            reason: e.to_string(),
        })?;
        body.into_authorization(host)
    }

    /// Polls the token endpoint once.
    ///
    /// Network failures are returned as [`PollOutcome::NetworkError`]
    /// rather than as an error, because the poll loop treats them as a
    /// reason to wait longer rather than to give up.
    pub async fn poll_token(&self, audience: Audience, device_code: &str) -> PollOutcome {
        let request = self.inner.post(endpoint::token(audience)).form(&[
            ("client_id", CLIENT_ID),
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
        ]);
        let Ok(response) = request.send().await else {
            return PollOutcome::NetworkError;
        };
        let status = response.status();
        // 429 is the other way a server says slow down.
        if status.as_u16() == 429 {
            return PollOutcome::SlowDown;
        }
        let Ok(body) = response.json::<TokenBody>().await else {
            return PollOutcome::NetworkError;
        };
        body.into_outcome(status.is_success())
    }

    /// Asks the issuer to invalidate a refresh token.
    ///
    /// Failure is reported, not raised: revocation is cleanup, and a
    /// caller in the middle of recovering from an earlier failure should
    /// not be derailed by it.
    pub async fn revoke(&self, audience: Audience, refresh_token: &SecretString) -> bool {
        let Ok(to) = allowlist::RefreshDestination::checked(audience, endpoint::revoke(audience))
        else {
            return false;
        };
        self.inner
            .post(to.url())
            .form(&[
                ("client_id", CLIENT_ID),
                ("token", refresh_token.expose_secret()),
                ("token_type_hint", "refresh_token"),
            ])
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    /// Exchanges a refresh token for a new session.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError`] when the exchange fails. A `400` from the
    /// issuer means the refresh token is spent or the family was revoked,
    /// and the caller must sign in again.
    pub async fn refresh(
        &self,
        audience: Audience,
        refresh_token: &SecretString,
        now: i64,
    ) -> Result<Credential, HttpError> {
        let host = audience.issuer_host();
        let to = allowlist::RefreshDestination::checked(audience, endpoint::token(audience))?;
        let response = self
            .inner
            .post(to.url())
            .form(&[
                ("client_id", CLIENT_ID),
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token.expose_secret()),
            ])
            .send()
            .await
            .map_err(|e| HttpError::Transport {
                host,
                reason: e.to_string(),
            })?;

        let status = response.status();
        if !status.is_success() {
            return Err(HttpError::Status {
                host,
                status: status.as_u16(),
            });
        }
        let body: TokenBody = response.json().await.map_err(|e| HttpError::Malformed {
            host,
            reason: e.to_string(),
        })?;
        body.into_credential(host, now)
    }
}

/// The device authorization reply, as RFC 8628 defines it.
#[derive(Debug, Deserialize)]
pub(super) struct AuthorizationBody {
    pub(super) device_code: String,
    pub(super) user_code: String,
    pub(super) verification_uri: String,
    #[serde(default)]
    pub(super) verification_uri_complete: Option<String>,
    pub(super) expires_in: u64,
    #[serde(default)]
    pub(super) interval: Option<u64>,
}

impl AuthorizationBody {
    pub(super) fn into_authorization(
        self,
        host: &'static str,
    ) -> Result<DeviceAuthorization, HttpError> {
        // The user code is printed for the operator to type. Anything but
        // letters, digits and hyphens is not a code anyone types, and on a
        // terminal it can be an escape sequence.
        if !self
            .user_code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(HttpError::Malformed {
                host,
                reason: "the authorization reply has a user code that is not letters and digits"
                    .to_owned(),
            });
        }
        if self.device_code.is_empty() || self.user_code.is_empty() {
            return Err(HttpError::Malformed {
                host,
                reason: "the authorization reply has no device or user code".to_owned(),
            });
        }
        if self.expires_in == 0 {
            return Err(HttpError::Malformed {
                host,
                reason: "the authorization reply expires immediately".to_owned(),
            });
        }
        // Checked here, where it arrives, so that nothing downstream --
        // the terminal, the JSON output, the browser -- ever holds one
        // that was not.
        if !crate::device_flow::is_verification_url(&self.verification_uri, host) {
            return Err(HttpError::Malformed {
                host,
                reason: "the authorization reply names a verification page that is not an \
                         https page on the issuer's own host"
                    .to_owned(),
            });
        }
        // The complete form is a convenience; one that fails the check is
        // dropped and the operator types the code instead.
        let verification_uri_complete = self
            .verification_uri_complete
            .filter(|url| crate::device_flow::is_verification_url(url, host));
        Ok(DeviceAuthorization {
            device_code: self.device_code,
            user_code: self.user_code,
            verification_uri: self.verification_uri,
            verification_uri_complete,
            expires_in: Duration::from_secs(self.expires_in),
            // RFC 8628 says five seconds when the server does not say.
            interval: Duration::from_secs(self.interval.unwrap_or(5)),
        })
    }
}

/// An error code from the server, cut down to what one may contain.
pub(super) fn printable_code(code: &str) -> String {
    code.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// The token endpoint's reply, success or error.
#[derive(Debug, Deserialize)]
pub(super) struct TokenBody {
    #[serde(default)]
    pub(super) access_token: Option<String>,
    #[serde(default)]
    pub(super) refresh_token: Option<String>,
    #[serde(default)]
    pub(super) expires_in: Option<u64>,
    #[serde(default)]
    pub(super) error: Option<String>,
}

impl TokenBody {
    /// Reads one poll reply.
    pub(super) fn into_outcome(self, success: bool) -> PollOutcome {
        if let Some(error) = self.error {
            return match error.as_str() {
                "authorization_pending" => PollOutcome::Pending,
                "slow_down" => PollOutcome::SlowDown,
                "access_denied" => PollOutcome::Denied,
                "expired_token" => PollOutcome::Expired,
                // Printed to the operator's terminal, so only the characters
                // an OAuth error code is made of (RFC 6749, 5.2) get there.
                other => PollOutcome::Failed(printable_code(other)),
            };
        }
        if !success {
            return PollOutcome::Failed("the server refused without saying why".to_owned());
        }
        let (Some(access_token), Some(refresh_token)) = (self.access_token, self.refresh_token)
        else {
            return PollOutcome::Failed("the reply has no tokens in it".to_owned());
        };
        PollOutcome::Approved {
            access_token,
            refresh_token,
            expires_in: Duration::from_secs(self.expires_in.unwrap_or(0)),
        }
    }

    /// Reads a refresh reply.
    pub(super) fn into_credential(
        self,
        host: &'static str,
        now: i64,
    ) -> Result<Credential, HttpError> {
        let (Some(access_token), Some(refresh_token), Some(expires_in)) =
            (self.access_token, self.refresh_token, self.expires_in)
        else {
            return Err(HttpError::Malformed {
                host,
                reason: "the refresh reply is missing a token or its lifetime".to_owned(),
            });
        };
        for token in [&access_token, &refresh_token] {
            crate::credential::check_token_shape(token).map_err(|e| HttpError::Malformed {
                host,
                reason: e.to_string(),
            })?;
        }
        let lifetime = i64::try_from(expires_in).unwrap_or(i64::MAX);
        Ok(Credential {
            access_token: SecretString::from(access_token),
            refresh_token: SecretString::from(refresh_token),
            expires_at: now.saturating_add(lifetime),
        })
    }
}
