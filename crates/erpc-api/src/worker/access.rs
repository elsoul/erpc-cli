// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Short-lived ERPC AI and RPC credentials minted per deploy for an
//! environment kept in the ERPC account:
//! `/v3/worker/apps/<app>/envs/<env>/access` and `/commit`, `/abandon`,
//! `/retire` under it.
//!
//! Minted secret tokens and API keys are held in [`Zeroizing`] buffers and
//! redacted in [`fmt::Debug`].

use core::fmt;

use erpc_auth::AuthClient;
use secrecy::SecretString;
use secrecy::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::money::path_id;
use super::{WorkerError, env_url, post, reply};

/// Which host a minted `[access]` credential generation is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessTarget {
    /// An active ERPC server attached to the environment, by its lowercase
    /// UUID in the environment record.
    Server {
        /// The server's UUID in the environment record.
        server_id: String,
    },
    /// A self-hosted server whose address is stored in the environment's
    /// `facts.host`.
    SelfHosted,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TargetWire<'a> {
    #[serde(rename_all = "camelCase")]
    Server {
        server_id: &'a str,
    },
    SelfHosted,
}

impl AccessTarget {
    fn wire(&self) -> Result<TargetWire<'_>, WorkerError> {
        match self {
            Self::Server { server_id } => Ok(TargetWire::Server {
                server_id: path_id(server_id)?,
            }),
            Self::SelfHosted => Ok(TargetWire::SelfHosted),
        }
    }
}

/// A newly minted `[access]` credential generation under an active deploy
/// lease, awaiting [`commit_access`] or [`abandon_access`].
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedAccess {
    /// Monotonically increasing generation number.
    pub generation: u64,
    /// Opaque deploy lease identifier paired with `generation`.
    pub lease_id: String,
    /// CIDRs the minted credentials allow.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Minted ERPC AI credential, when `access.ai` is enabled.
    #[serde(default)]
    pub ai: Option<IssuedAiAccess>,
    /// Minted ERPC RPC credential, when `access.rpc` is enabled.
    #[serde(default)]
    pub rpc: Option<IssuedRpcAccess>,
}

impl fmt::Debug for IssuedAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAccess")
            .field("generation", &self.generation)
            .field("lease_id", &self.lease_id)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("ai", &self.ai)
            .field("rpc", &self.rpc)
            .finish()
    }
}

/// Minted ERPC AI credential and gateway URL.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedAiAccess {
    /// Short-lived ERPC AI bearer token (`ANTHROPIC_AUTH_TOKEN` and
    /// `ERPC_AI_TOKEN`).
    pub token: Zeroizing<String>,
    /// Default `ANTHROPIC_BASE_URL` when `[vars]` does not override it.
    pub base_url: String,
    /// Monthly weighted token cap enforced on the minted credential.
    pub monthly_cap_tokens: u64,
}

impl fmt::Debug for IssuedAiAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAiAccess")
            .field("token", &"[redacted]")
            .field("base_url", &self.base_url)
            .field("monthly_cap_tokens", &self.monthly_cap_tokens)
            .finish()
    }
}

/// Minted ERPC RPC API key and default endpoint URL.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedRpcAccess {
    /// IP-restricted ERPC RPC API key (`ERPC_API_KEY`).
    pub api_key: Zeroizing<String>,
    /// Default `SOLANA_RPC_ENDPOINT` when `[vars]` does not override it.
    /// Held in `Zeroizing` because shared RPC endpoints carry `?api-key=…`.
    pub solana_rpc_endpoint: Zeroizing<String>,
}

impl fmt::Debug for IssuedRpcAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedRpcAccess")
            .field("api_key", &"[redacted]")
            .field("solana_rpc_endpoint", &"[redacted]")
            .finish()
    }
}

#[derive(Serialize)]
struct TargetOnlyBody<'a> {
    target: TargetWire<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CommitBody<'a> {
    target: TargetWire<'a>,
    generation: u64,
    lease_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AbandonBody<'a> {
    target: TargetWire<'a>,
    generation: u64,
    lease_id: &'a str,
    revoke_issued: bool,
}

fn access_url(app: &str, env: &str, suffix: &str) -> Result<String, WorkerError> {
    Ok(format!("{}/access{suffix}", env_url(app, env)?))
}

/// Mints a new `[access]` credential generation for `target` of environment
/// `env` of `app`.
///
/// # Errors
///
/// [`WorkerError::Id`] if `target` names a server id that is not a lowercase
/// UUID, before anything is sent; [`super::Code::WorkerDeployInProgress`]
/// while another deploy holds the lease ([`super::Refusal::retry_after`]);
/// and [`WorkerError`] otherwise.
pub async fn issue_access(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    target: &AccessTarget,
) -> Result<IssuedAccess, WorkerError> {
    let url = access_url(app, env, "")?;
    let body = TargetOnlyBody {
        target: target.wire()?,
    };
    let (status, text) = post(client, access_token, &url, &body).await?;
    reply::<IssuedAccess>(status, &text).map(|w| w.record)
}

/// Commits `generation` under `lease_id` once the release (or rolled-back
/// previous release) is running with the newly injected credentials, retiring
/// superseded generations.
///
/// # Errors
///
/// [`WorkerError::Id`] if `target` names an invalid server id, before
/// anything is sent, and [`WorkerError`] otherwise.
pub async fn commit_access(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    target: &AccessTarget,
    generation: u64,
    lease_id: &str,
) -> Result<Value, WorkerError> {
    let url = access_url(app, env, "/commit")?;
    let body = CommitBody {
        target: target.wire()?,
        generation,
        lease_id,
    };
    let (status, text) = post(client, access_token, &url, &body).await?;
    reply::<Value>(status, &text).map(|w| w.record)
}

/// Releases the deploy lease for `generation` without promoting it to the
/// active generation. When `revoke_issued` is `true` (the new credential
/// definitely never entered `erpc-worker-agent` RAM), the newly issued
/// generation is revoked immediately; when `false` (agent RAM holds or may
/// hold the new credential), it stays valid until a future commit retires it.
///
/// # Errors
///
/// [`WorkerError::Id`] if `target` names an invalid server id, before
/// anything is sent, and [`WorkerError`] otherwise.
#[allow(
    clippy::too_many_arguments,
    reason = "matches the exact access/abandon route contract"
)]
pub async fn abandon_access(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    target: &AccessTarget,
    generation: u64,
    lease_id: &str,
    revoke_issued: bool,
) -> Result<Value, WorkerError> {
    let url = access_url(app, env, "/abandon")?;
    let body = AbandonBody {
        target: target.wire()?,
        generation,
        lease_id,
        revoke_issued,
    };
    let (status, text) = post(client, access_token, &url, &body).await?;
    reply::<Value>(status, &text).map(|w| w.record)
}

/// Retires active `[access]` credentials for `target` after `[access]` has
/// been disabled and the updated release has activated cleanly.
///
/// # Errors
///
/// [`WorkerError::Id`] if `target` names an invalid server id, before
/// anything is sent, and [`WorkerError`] otherwise.
pub async fn retire_access(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    target: &AccessTarget,
) -> Result<Value, WorkerError> {
    let url = access_url(app, env, "/retire")?;
    let body = TargetOnlyBody {
        target: target.wire()?,
    };
    let (status, text) = post(client, access_token, &url, &body).await?;
    reply::<Value>(status, &text).map(|w| w.record)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::worker::{AccessPolicy, Code, Facts, PutEnv};

    const SERVER_ID: &str = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60";

    #[test]
    fn access_urls_are_declared_auth_api_destinations() {
        for suffix in ["", "/commit", "/abandon", "/retire"] {
            let url = access_url("bot", "prod", suffix).expect("url");
            assert_eq!(
                url,
                format!("https://user-api.erpc.global/v3/worker/apps/bot/envs/prod/access{suffix}")
            );
            assert!(erpc_core::endpoints::ensure_service_url(&url).is_ok());
            assert!(
                erpc_auth::allowlist::ensure_token_destination(
                    erpc_auth::credential::Audience::AuthApi,
                    &url,
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn target_wire_validates_lowercase_server_uuid_and_serializes_shapes() {
        let server = AccessTarget::Server {
            server_id: SERVER_ID.to_owned(),
        };
        assert_eq!(
            serde_json::to_value(TargetOnlyBody {
                target: server.wire().expect("valid uuid")
            })
            .expect("json"),
            json!({
                "target": {
                    "kind": "server",
                    "serverId": SERVER_ID,
                }
            })
        );
        assert_eq!(
            serde_json::to_value(TargetOnlyBody {
                target: AccessTarget::SelfHosted.wire().expect("self hosted")
            })
            .expect("json"),
            json!({
                "target": {
                    "kind": "self_hosted",
                }
            })
        );
        assert_eq!(
            serde_json::to_value(CommitBody {
                target: server.wire().expect("uuid"),
                generation: 4,
                lease_id: "lease-1",
            })
            .expect("json"),
            json!({
                "target": { "kind": "server", "serverId": SERVER_ID },
                "generation": 4,
                "leaseId": "lease-1",
            })
        );
        assert_eq!(
            serde_json::to_value(AbandonBody {
                target: AccessTarget::SelfHosted.wire().expect("self"),
                generation: 4,
                lease_id: "lease-1",
                revoke_issued: true,
            })
            .expect("json"),
            json!({
                "target": { "kind": "self_hosted" },
                "generation": 4,
                "leaseId": "lease-1",
                "revokeIssued": true,
            })
        );
        for bad in ["", "100001", "0B8E7C52-91D4-4F6A-8E23-7D1A5C9B3E60", "../x"] {
            let target = AccessTarget::Server {
                server_id: bad.to_owned(),
            };
            assert!(matches!(target.wire(), Err(WorkerError::Id)), "{bad:?}");
        }
    }

    #[test]
    fn issued_access_parses_and_redacts_secrets_in_debug() {
        let ai_url = ["https", "ai-gateway.example.net"].join("://");
        let rpc_url = [
            "https",
            "edge.erpc.global/?api-key=secret-rpc-api-key-value",
        ]
        .join("://");
        let body = json!({
            "success": true,
            "message": "ok",
            "data": {
                "generation": 12,
                "leaseId": "lease_abc123",
                "allowedCidrs": ["203.0.113.10/32"],
                "ai": {
                    "token": "secret-ai-token-value",
                    "baseUrl": ai_url,
                    "monthlyCapTokens": 5_000_000_u64
                },
                "rpc": {
                    "apiKey": "secret-rpc-api-key-value",
                    "solanaRpcEndpoint": rpc_url
                }
            }
        });
        let issued = reply::<IssuedAccess>(200, &body.to_string())
            .expect("parses")
            .record;
        assert_eq!(issued.generation, 12);
        assert_eq!(issued.lease_id, "lease_abc123");
        assert_eq!(issued.allowed_cidrs, ["203.0.113.10/32"]);
        assert_eq!(
            issued.ai.as_ref().map(|a| a.token.as_str()),
            Some("secret-ai-token-value")
        );
        assert_eq!(
            issued.rpc.as_ref().map(|r| r.api_key.as_str()),
            Some("secret-rpc-api-key-value")
        );
        let debug = format!("{issued:?}");
        assert!(!debug.contains("secret-ai-token-value"), "{debug}");
        assert!(!debug.contains("secret-rpc-api-key-value"), "{debug}");
        assert!(!debug.contains("api-key="), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn facts_access_policy_and_new_refusal_codes_round_trip() {
        let facts = Facts {
            access: Some(AccessPolicy {
                ai: true,
                ai_monthly_cap_tokens: Some(2_500_000),
                rpc: true,
            }),
            ..Facts::default()
        };
        let encoded = serde_json::to_value(PutEnv::new(1, facts.clone())).expect("json");
        assert_eq!(
            encoded["facts"]["access"],
            json!({
                "ai": true,
                "aiMonthlyCapTokens": 2_500_000,
                "rpc": true
            })
        );
        let decoded: Facts = serde_json::from_value(encoded["facts"].clone()).expect("facts");
        assert_eq!(decoded.access, facts.access);

        for (raw, expected) in [
            ("worker_deploy_in_progress", Code::WorkerDeployInProgress),
            ("stale_generation", Code::StaleGeneration),
            (
                "worker_credential_limit_reached",
                Code::WorkerCredentialLimitReached,
            ),
            (
                "self_hosted_access_requires_cli",
                Code::SelfHostedAccessRequiresCli,
            ),
            ("worker_server_not_owned", Code::WorkerServerNotOwned),
            ("worker_host_ip_required", Code::WorkerHostIpRequired),
            (
                "federation_cannot_create_env",
                Code::FederationCannotCreateEnv,
            ),
            ("federation_facts_immutable", Code::FederationFactsImmutable),
        ] {
            let err = reply::<Value>(
                409,
                &json!({
                    "success": false,
                    "code": raw,
                    "message": "busy",
                    "data": { "retryAfter": 7 }
                })
                .to_string(),
            )
            .expect_err(raw);
            match err {
                WorkerError::Refused(r) => {
                    assert_eq!(r.code, Some(expected));
                    assert_eq!(r.retry_after(), Some(7));
                }
                other => panic!("expected refusal, got {other:?}"),
            }
        }
    }
}
