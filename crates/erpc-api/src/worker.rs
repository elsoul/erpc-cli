// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! erpc worker apps kept in the ERPC account: an app's record, its
//! environments, and the servers and data lines taken into them.
//!
//! An app and an environment are named, not numbered: every route here is
//! `/v3/worker/apps/<app>` or `/v3/worker/apps/<app>/envs/<env>`, and a name
//! is checked against the rules erpc.toml already holds it to before it is
//! put in a path. Ids that do come back (the app's, a server's, a line's) are
//! opaque strings. The types here have no place for what a server or a line
//! is in the account -- its product and its number: an environment is read
//! with its servers by slot, size and region and its lines by kind, and
//! anything else a reply says about them is not read.
//!
//! Every put and delete is a compare-and-swap on the record's revision:
//! `expected_revision` `n` changes or deletes the record only if it is still
//! at `n`, and on a put, 0 makes the record and fails if it is there (no
//! record is at revision 0, so a delete expecting 0 is refused). Taking a
//! server or a line in carries no revision: the same request sent again is
//! a success, and one that would move it is refused. A write sent again
//! with the same content after its reply was lost is answered as a success.
//! No route in this module starts or ends anything that is paid for:
//! starting, switching, ending and repointing are [`money`]'s, and an app's
//! sealed secrets and the keys they are sealed to are [`seal`]'s.
//!
//! A closed account is refused on every route with [`Code::AccountClosed`],
//! not taken for a session that has ended.
//!
//! Replies are read leniently: a field this version does not know is
//! ignored, and a slot, state or kind it does not know is kept as
//! [`Other`](Slot::Other) rather than refused, so an account that has moved
//! on still reads in an older erpc. An environment whose facts are in a
//! newer format than [`FACTS_FORMAT`] is the exception: it is refused with
//! [`WorkerError::NewerFormat`], so that it is never edited and written back
//! by a version that would drop what it does not know.
//!
//! Cleaned of control and reordering characters, and so safe to print: an
//! unknown value an open enum keeps as `Other`, and of a [`Refusal`] its
//! Display (and so [`WorkerError`]'s), its `code`, its `message`, and
//! [`Refusal::field`], [`Refusal::limit`] and [`Refusal::envs`]. A
//! refusal's `data`, and the fields of a record (a host, a host key, a
//! template, a region, …), are the account's text as sent: a caller escapes
//! them before printing.

use std::collections::BTreeMap;

use std::fmt;

use erpc_auth::AuthClient;

use erpc_auth::credential::Audience;

use secrecy::SecretString;

use serde::de::DeserializeOwned;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use serde_json::Value;

use crate::ApiError;

/// Defines an enum read from a string the account sends, with the strings
/// this version knows and [`Other`](Slot::Other) for the rest.
macro_rules! open_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
            /// A value this version does not know, cleaned to letters,
            /// digits, `_`, `-` and `.` (anything else as `?`), at most 64
            /// characters.
            Other(String),
        }

        impl $name {
            /// The string the account uses.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $text,)+
                    Self::Other(text) => text,
                }
            }
        }

        impl From<&str> for $name {
            fn from(text: &str) -> Self {
                match text {
                    $($text => Self::$variant,)+
                    other => Self::Other(token(other)),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Ok(Self::from(text.as_str()))
            }
        }
    };
}

/// The fields of a [`DeployedApp`] on the wire: the derived reading and
/// writing, kept private so that the only public way in and out is the one
/// that keeps the record as read.
mod deployed_app_wire {
    use serde::{Deserialize, Serialize};
    use serde_json::Value;

    use super::{DeployedApp, DeployedSecret, DeployedWaf, Service};

    #[derive(Serialize, Deserialize)]
    #[serde(remote = "DeployedApp", rename_all = "camelCase")]
    pub(super) struct Fields {
        chain: String,
        #[serde(default)]
        template: Option<String>,
        #[serde(default)]
        run_port: Option<u16>,
        #[serde(default)]
        waf: Option<DeployedWaf>,
        #[serde(default)]
        services: Vec<Service>,
        #[serde(default)]
        var_names: Vec<String>,
        #[serde(default)]
        secrets: Vec<DeployedSecret>,
        #[serde(skip)]
        as_read: Option<Value>,
    }
}

pub mod access;

pub mod login;

pub mod money;

pub mod seal;

/// The apps: `GET` lists them; one app is under it by name.
const APPS_URL: &str = "https://user-api.erpc.global/v3/worker/apps";

/// The format of [`Facts`] this version reads and writes. A record in a
/// newer format is not read: its fields could mean something this version
/// would get wrong.
pub const FACTS_FORMAT: u32 = 2;

/// Why a call about a worker app did not do what it was asked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WorkerError {
    /// The request failed, the session was refused, or the reply could not
    /// be read.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The account refused the request and said why.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// No access token could be had for the request: the sign-in could not
    /// be renewed, for the reason given.
    #[error("no access token for the request: {0}")]
    Session(String),
    /// An app or environment name that cannot be one, caught before it
    /// was put in a path.
    #[error("{what} name {name:?} is not one erpc can send: {rule}")]
    Name {
        /// `app` or `environment`.
        what: &'static str,
        /// The name, as given.
        name: String,
        /// The rule it breaks.
        rule: &'static str,
    },
    /// The environment's facts are in a format newer than this version
    /// reads ([`FACTS_FORMAT`]). Reading them anyway and writing them back
    /// would drop what this version does not know. When the reply answered
    /// a write, the account had already taken the write.
    #[error("{}", newer_format_line(*found, *after_write))]
    NewerFormat {
        /// The format the record is in.
        found: u64,
        /// Whether the reply answered a write (`put_env`, `adopt_server`,
        /// `adopt_line`), which the account may already have applied.
        after_write: bool,
    },
    /// A wallet key the account does not take, caught before it was sent:
    /// it takes a public key of 32 bytes, in base58. Only the length of
    /// what was given is kept, never the text: it may be a secret key
    /// pasted in the wrong place.
    #[error(
        "the wallet's public key is not one: 32 bytes in base58 (what was given is {chars} \
         characters long)"
    )]
    WalletKey {
        /// How many characters were given.
        chars: usize,
    },
    /// A start key that is not 32 lowercase hexadecimal digits, caught
    /// before it was sent. The key is not kept.
    #[error("a start key is 32 lowercase hexadecimal digits")]
    StartKey,
    /// An id that is not one the account gives (a lowercase UUID), or a
    /// slot this version does not know, caught before it was put in a
    /// path. The id is not kept.
    #[error("not an id or slot the account gives")]
    Id,
}

fn newer_format_line(found: u64, after_write: bool) -> String {
    let newer = format!(
        "the environment's record is in format {found}, newer than this erpc reads \
         ({FACTS_FORMAT})"
    );
    if after_write {
        format!(
            "{newer}; the write may already have been applied: update erpc before touching this \
             environment again"
        )
    } else {
        format!("{newer}; update erpc")
    }
}

/// A refusal from the account: the HTTP status, the code when there is one,
/// the message cut to one printable line, and the details the code carries
/// (`data`), as sent.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{}", self.line())]
pub struct Refusal {
    /// The HTTP status.
    pub status: u16,
    /// What was refused, when the reply named it. Some refusals come from
    /// in front of the worker routes and carry no code: a body that is not
    /// JSON, a session of a kind the route does not take.
    pub code: Option<Code>,
    /// The message, cut to one printable line.
    pub message: Option<String>,
    /// The details, or `null`.
    pub data: Value,
}

mod execution;
mod handlers;
mod lifecycle;
mod operations;
mod runtime;
mod setup;
mod support;

pub use execution::{
    AccessPolicy, AdoptLine, AdoptServer, Backup, Firewall, PutApp, PutEnv, Start, Written,
};
pub use handlers::{adopt_line, adopt_server, delete_env, put_env};
#[cfg(test)]
use lifecycle::base58_len;
pub use lifecycle::{AdoptSlot, App, EnvDetail, EnvSummary, PutWallet, SecretSummary, Wallet};
pub use operations::{
    Billing, Code, LineKind, SecretSource, ServerKind, Service, Slot, State, WalletSource,
};
pub use runtime::{
    Deployed, DeployedApp, DeployedSecret, DeployedWaf, Facts, Line, RefStates, Server,
};
pub(crate) use setup::one_line;
use setup::{DETAIL_MAX, MESSAGE_MAX, token};
pub use support::{
    Deleted, delete_app, get_app, get_env, is_app_name, is_env_name, list_apps, put_app,
};
use support::{app_url, delete, encode, env_in, env_url, get, post, put, reply, written_env};
#[cfg(test)]
use support::{delete_url, env_reply, read_env};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const APP_ID: &str = "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13";
    const SERVER_ID: &str = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60";
    const LINE_ID: &str = "c47a1e09-3b6d-4c28-a5f1-98e2d0b7a314";
    const KEY_ID: &str = "e2d95b18-7a4c-4f03-b6e9-51c8a2d7f0b4";

    fn env_detail_json() -> Value {
        json!({
            "name": "prod",
            "revision": 7,
            "factsFormat": 2,
            "facts": {
                "host": "203.0.113.10",
                "sshUser": "ubuntu",
                "sshPort": null,
                "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotARealKey000000000000000",
                "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": [] },
                "starting": {},
                "backup": null,
                "desiredCores": 4
            },
            "servers": [{
                "id": SERVER_ID, "slot": "active", "cores": 2, "memoryGb": 8,
                "region": "amsterdam", "hourly": true, "appRunning": true, "state": "active"
            }],
            "desiredCores": 4,
            "activeCores": 2,
            "coreOptions": [1, 2, 4, 8],
            "lines": [{
                "id": LINE_ID, "kind": "grpc", "hourly": true, "pending": false,
                "state": "active", "endpoint": "grpc.example.net:443"
            }],
            "refStates": { "backup": null },
            "deployed": {
                "release": "20261029T154037Z-6914df5f",
                "at": "2026-10-29T15:40:37.000Z",
                "from": "deploy-laptop"
            },
            "deployedApp": {
                "chain": "solana", "template": "solana/pumpfun@1", "runPort": 3000, "waf": null,
                "services": ["redis"], "varNames": ["API_PORT", "RUST_LOG"],
                "secrets": [
                    { "name": "ERPC_API_KEY", "kind": "keychain" },
                    { "name": "API_TOKEN", "kind": "erpc" }
                ]
            },
            "updatedAt": "2026-10-29T15:40:37.000Z"
        })
    }

    fn ok(status: u16, data: &Value) -> (u16, String) {
        (
            status,
            json!({ "success": true, "message": "ok", "data": data }).to_string(),
        )
    }

    #[test]
    fn the_apps_endpoint_is_a_declared_host_the_allowlist_permits() {
        assert!(erpc_core::endpoints::ensure_service_url(APPS_URL).is_ok());
        for url in [
            APPS_URL.to_owned(),
            app_url("pump-sniper").expect("app"),
            env_url("pump-sniper", "prod").expect("env"),
        ] {
            assert!(
                erpc_auth::allowlist::ensure_token_destination(Audience::AuthApi, &url).is_ok(),
                "{url}"
            );
        }
    }

    #[test]
    fn paths_are_built_from_checked_names_only() {
        assert_eq!(
            env_url("pump-sniper", "prod").expect("env"),
            "https://user-api.erpc.global/v3/worker/apps/pump-sniper/envs/prod"
        );
        for bad in [
            "",
            "Pump",
            "1app",
            "a--b",
            "a-",
            "a/b",
            "a?x=1",
            "..",
            "a b",
            "a%2f",
            "abcdefghijklmnopqrstuvwxyzabcdefg",
        ] {
            assert!(app_url(bad).is_err(), "{bad:?}");
        }
        assert!(is_app_name(&"a".repeat(32)));
        assert!(is_env_name(&"a".repeat(16)));
        assert!(!is_env_name(&"a".repeat(17)));
        assert!(matches!(
            env_url("pump-sniper", "../x"),
            Err(WorkerError::Name {
                what: "environment",
                ..
            })
        ));
    }

    #[test]
    fn a_delete_names_the_revision_it_expects() {
        assert_eq!(
            delete_url(&app_url("pump-sniper").expect("app"), 3),
            "https://user-api.erpc.global/v3/worker/apps/pump-sniper?expectedRevision=3"
        );
        assert_eq!(
            delete_url(&env_url("pump-sniper", "prod").expect("env"), 0),
            "https://user-api.erpc.global/v3/worker/apps/pump-sniper/envs/prod?expectedRevision=0"
        );
    }

    #[test]
    fn an_environment_is_read_whole() {
        let (status, text) = ok(200, &env_detail_json());
        let w: Written<EnvDetail> = reply(status, &text).expect("reads");
        assert!(!w.created);
        let env = w.record;
        assert_eq!(env.facts_format, FACTS_FORMAT);
        assert_eq!(env.facts.host.as_deref(), Some("203.0.113.10"));
        assert_eq!(env.facts.firewall.ssh_allow, ["198.51.100.7/32"]);
        assert_eq!(env.facts.desired_cores, Some(4));
        assert_eq!(env.servers.len(), 1);
        let server = &env.servers[0];
        assert_eq!(server.id, SERVER_ID);
        assert_eq!(server.slot, Slot::Active);
        assert_eq!((server.cores, server.memory_gb), (Some(2), Some(8)));
        assert!(server.app_running);
        assert_eq!(server.state, State::Active);
        assert_eq!((env.desired_cores, env.active_cores), (Some(4), Some(2)));
        assert_eq!(env.core_options, [1, 2, 4, 8]);
        assert_eq!(env.lines[0].kind, LineKind::Grpc);
        assert_eq!(
            env.lines[0].endpoint.as_deref(),
            Some("grpc.example.net:443")
        );
        // Not said: not a Bundle's part.
        assert!(!env.lines[0].bundle_part);
        assert_eq!(env.ref_states.backup, None);
        // A record written before the deploying machine stopped being kept
        // still names it; the name is not read, so it is never sent back.
        assert_eq!(
            env.deployed,
            Some(Deployed::new(
                "20261029T154037Z-6914df5f",
                "2026-10-29T15:40:37.000Z"
            ))
        );
        let resent = PutEnv::new(env.revision, Facts::default()).keeping_deploy(&env);
        let resent = serde_json::to_value(&resent).expect("encodes");
        assert_eq!(
            resent["deployed"],
            json!({ "release": "20261029T154037Z-6914df5f", "at": "2026-10-29T15:40:37.000Z" })
        );
        assert_eq!(resent["deployedApp"], env_detail_json()["deployedApp"]);
        assert!(!resent.to_string().contains("deploy-laptop"));
        let app = env.deployed_app.expect("deployed app");
        assert_eq!(app.services, [Service::Redis]);
        assert_eq!(app.secrets[1].kind, SecretSource::Erpc);
    }

    #[test]
    fn the_last_deploy_sent_again_keeps_what_this_version_does_not_read() {
        // A newer erpc recorded a field this version does not read and
        // values it keeps only as `Other`, one of them cleaned for printing.
        let mut detail = env_detail_json();
        detail["deployedApp"]["somethingNew"] = json!({ "x": 1 });
        detail["deployedApp"]["services"] = json!(["redis", "kafka streams"]);
        detail["deployedApp"]["secrets"][1]["kind"] = json!("vault");
        let as_sent = detail["deployedApp"].clone();
        let env: EnvDetail = serde_json::from_value(detail).expect("reads");
        let app = env.deployed_app.clone().expect("app");
        assert_eq!(app.services[1], Service::Other("kafka?streams".to_owned()));
        let sent =
            |body: &PutEnv| serde_json::to_value(body).expect("encodes")["deployedApp"].clone();
        // Kept: sent back as it was read, the field kept, the values as
        // they were.
        let kept = PutEnv::new(env.revision, Facts::default()).keeping_deploy(&env);
        assert_eq!(sent(&kept), as_sent);
        // Kept, then changed: sent as its fields say.
        let mut changed = kept.clone();
        if let Some(app) = changed.deployed_app.as_mut() {
            app.var_names.push("NEW_VAR".to_owned());
        }
        let changed = sent(&changed);
        assert_eq!(
            changed["varNames"],
            json!(["API_PORT", "RUST_LOG", "NEW_VAR"])
        );
        assert!(changed.get("somethingNew").is_none());
        // A new deploy is sent as its fields say, even with the very
        // fields that were read: nothing of the old record goes with it.
        let new = PutEnv::new(env.revision, Facts::default())
            .with_deploy(env.deployed.clone().expect("deployed"), app.clone());
        assert!(sent(&new).get("somethingNew").is_none());
        assert_eq!(sent(&new)["services"], json!(["redis", "kafka?streams"]));
        // With no deploy on record, keeping it sends none.
        let mut none = env.clone();
        none.deployed = None;
        none.deployed_app = None;
        let body = serde_json::to_value(PutEnv::new(1, Facts::default()).keeping_deploy(&none))
            .expect("encodes");
        assert!(body.get("deployed").is_none() && body.get("deployedApp").is_none());
        // What was read is not printed twice: Debug names the fields.
        assert!(!format!("{app:?}").contains("somethingNew"));
        // Equal is the fields alone, read or built.
        let mut built = DeployedApp::default();
        built.chain.clone_from(&app.chain);
        built.template.clone_from(&app.template);
        built.run_port = app.run_port;
        built.services.clone_from(&app.services);
        built.var_names.clone_from(&app.var_names);
        built.secrets.clone_from(&app.secrets);
        assert_eq!(built, app);
        assert_ne!(serde_json::to_value(&built).expect("encodes"), as_sent);
    }

    #[test]
    fn a_reply_names_no_server_product_or_number() {
        // What a server is in the account is not in the types: a reply that
        // carries it anyway is read without it.
        let mut detail = env_detail_json();
        detail["servers"][0]["kind"] = json!("vps");
        detail["servers"][0]["refId"] = json!(200_002);
        detail["lines"][0]["refId"] = json!(300_003);
        let env: EnvDetail = serde_json::from_value(detail).expect("reads");
        let shown = format!("{env:?}");
        assert!(
            !shown.contains("200002") && !shown.contains("300003"),
            "{shown}"
        );
        assert!(
            !shown.contains("\"vps\"") && !shown.contains("Vps"),
            "{shown}"
        );
    }

    #[test]
    fn unknown_fields_and_values_from_a_newer_account_are_kept_not_refused() {
        let mut detail = env_detail_json();
        detail["somethingNew"] = json!({ "x": 1 });
        detail["servers"][0]["slot"] = json!("standby");
        detail["servers"][0]["state"] = json!("suspended");
        detail["lines"][0]["kind"] = json!("laser");
        detail["deployedApp"]["services"] = json!(["redis", "kafka"]);
        let env: EnvDetail = serde_json::from_value(detail).expect("reads");
        assert_eq!(env.servers[0].slot, Slot::Other("standby".to_owned()));
        assert_eq!(env.servers[0].state.as_str(), "suspended");
        assert_eq!(env.lines[0].kind.to_string(), "laser");
        assert_eq!(
            env.deployed_app.expect("app").services[1],
            Service::Other("kafka".to_owned())
        );
    }

    #[test]
    fn a_server_with_nothing_known_about_it_still_reads() {
        let server: Server = serde_json::from_value(json!({
            "id": SERVER_ID, "slot": "outgoing", "cores": null, "memoryGb": null,
            "region": null, "hourly": false, "appRunning": false, "state": "gone"
        }))
        .expect("reads");
        assert_eq!(server.slot, Slot::Outgoing);
        assert_eq!(server.state, State::Gone);
        assert_eq!(server.cores, None);
    }

    #[test]
    fn apps_are_listed_with_their_environments() {
        let list = json!([{
            "id": APP_ID,
            "name": "pump-sniper",
            "chain": "solana",
            "template": "solana/pumpfun@1",
            "wallet": { "pubkey": "11111111111111111111111111111111" },
            "revision": 3,
            "createdAt": "2026-10-29T15:40:37.000Z",
            "updatedAt": "2026-10-29T15:40:37.000Z",
            "envs": [{
                "name": "prod",
                "revision": 7,
                "servers": [],
                "desiredCores": null,
                "activeCores": null,
                "coreOptions": [],
                "host": "203.0.113.10",
                "lines": [{ "id": LINE_ID, "kind": "shreds", "hourly": false, "bundlePart": true, "pending": true, "state": "active" }],
                "startPending": false,
                "deployed": { "release": "20261029T154037Z-6914df5f", "at": "2026-10-29T15:40:37.000Z" }
            }]
        }]);
        let (status, text) = ok(200, &list);
        let apps: Written<Vec<App>> = reply(status, &text).expect("reads");
        let app = &apps.record[0];
        assert_eq!(app.id, APP_ID);
        assert_eq!(
            app.wallet.as_ref().map(|w| w.source_kind.is_none()),
            Some(true)
        );
        assert!(app.secrets.is_empty());
        let env = &app.envs[0];
        assert_eq!(env.host.as_deref(), Some("203.0.113.10"));
        assert!(env.lines[0].pending);
        assert!(env.lines[0].bundle_part && !env.lines[0].hourly);
        assert_eq!(env.lines[0].endpoint, None);
        assert_eq!(
            env.deployed,
            Some(Deployed::new(
                "20261029T154037Z-6914df5f",
                "2026-10-29T15:40:37.000Z"
            ))
        );
    }

    #[test]
    fn one_app_reads_with_its_secrets_records() {
        let app = json!({
            "id": APP_ID, "name": "pump-sniper", "chain": "solana", "template": null,
            "wallet": { "pubkey": "11111111111111111111111111111111", "sourceKind": "keystore" },
            "revision": 1, "createdAt": "2026-10-29T15:40:37.000Z", "updatedAt": "2026-10-29T15:40:37.000Z",
            "envs": [],
            "secrets": [{
                "name": "API_TOKEN", "version": 2, "setVia": "browser", "sealMode": "base",
                "senderSealKeyId": null, "sealedKeyIds": [KEY_ID], "missingKeyIds": [],
                "updatedAt": "2026-10-29T15:40:37.000Z"
            }]
        });
        let (status, text) = ok(201, &app);
        let w: Written<App> = reply(status, &text).expect("reads");
        assert!(w.created);
        assert_eq!(
            w.record.wallet.and_then(|w| w.source_kind),
            Some(WalletSource::Keystore)
        );
        assert_eq!(w.record.secrets[0].sealed_key_ids, [KEY_ID]);
    }

    #[test]
    fn the_app_write_sends_the_wallets_public_side_only() {
        let body = PutApp::new(
            0,
            "solana",
            Some("solana/pumpfun@1".to_owned()),
            Some(
                PutWallet::new("11111111111111111111111111111111", WalletSource::Keystore)
                    .expect("a 32-byte key"),
            ),
        );
        assert_eq!(
            serde_json::to_value(&body).expect("encodes"),
            json!({
                "expectedRevision": 0,
                "chain": "solana",
                "template": "solana/pumpfun@1",
                "wallet": { "pubkey": "11111111111111111111111111111111", "sourceKind": "keystore" }
            })
        );
        let bare = PutApp::new(3, "solana", None, None);
        assert_eq!(
            serde_json::to_value(&bare).expect("encodes"),
            json!({ "expectedRevision": 3, "chain": "solana", "template": null, "wallet": null })
        );
    }

    #[test]
    fn a_wallet_key_is_sent_only_when_it_is_32_bytes_in_base58() {
        for key in [
            "11111111111111111111111111111111",
            "So11111111111111111111111111111111111111112",
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        ] {
            let wallet = PutWallet::new(key, WalletSource::OnePassword).expect(key);
            assert_eq!(
                (wallet.pubkey(), wallet.source_kind()),
                (key, &WalletSource::OnePassword)
            );
            assert_eq!(
                serde_json::to_value(&wallet).expect("encodes"),
                json!({ "pubkey": key, "sourceKind": "1password" })
            );
        }
        let long = "z".repeat(44);
        let longer = "1".repeat(45);
        for key in [
            "",
            "1111",
            "1111111111111111111111111111111",
            "111111111111111111111111111111111",
            "0OIl111111111111111111111111111111111111111",
            "So1111111111111111111111111111111111111111+",
            long.as_str(),
            longer.as_str(),
        ] {
            match PutWallet::new(key, WalletSource::Keystore) {
                Err(e @ WorkerError::WalletKey { .. }) => assert_eq!(
                    e.to_string(),
                    format!(
                        "the wallet's public key is not one: 32 bytes in base58 (what was given \
                         is {} characters long)",
                        key.chars().count()
                    )
                ),
                other => panic!("{key:?}: expected WalletKey, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_secret_key_given_as_the_wallet_key_is_never_printed() {
        // A 64-byte key as a wallet exports it is 88 base58 characters.
        let alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let exported: String = (0..88)
            .map(|i| char::from(alphabet[(i * 37 + 11) % 58]))
            .collect();
        // A 32-byte key in hexadecimal, as other chains write one.
        let hex: String = (0..64)
            .map(|i| char::from(b"0123456789abcdef"[(i * 5 + 3) % 16]))
            .collect();
        // Neither key is ever put in a failure message, here or below.
        for given in [exported.as_str(), hex.as_str()] {
            let Err(e) = PutWallet::new(given, WalletSource::Keystore) else {
                panic!("a key of {} characters was taken", given.len());
            };
            assert!(matches!(e, WorkerError::WalletKey { chars } if chars == given.len()));
            for shown in [e.to_string(), format!("{e:?}")] {
                let leaked = given
                    .as_bytes()
                    .windows(8)
                    .any(|part| shown.as_bytes().windows(8).any(|seen| seen == part));
                assert!(!leaked, "the refusal shows part of the key");
            }
        }
    }

    #[test]
    fn base58_is_measured_in_bytes_with_leading_zeros() {
        // A leading `1` is a zero byte; 255 is "5Q" and 256, two bytes, "5R".
        assert_eq!(base58_len("1"), Some(1));
        assert_eq!(base58_len("2"), Some(1));
        assert_eq!(base58_len("5Q"), Some(1));
        assert_eq!(base58_len("5R"), Some(2));
        assert_eq!(base58_len("15R"), Some(3));
    }

    #[test]
    fn the_environment_write_says_every_fact_and_no_server_or_line() {
        let mut facts = Facts {
            host: Some("203.0.113.10".to_owned()),
            ssh_user: Some("ubuntu".to_owned()),
            host_key: Some("ssh-ed25519 AAAAexample".to_owned()),
            firewall: Firewall::new(vec!["198.51.100.7/32".to_owned()], vec![]),
            desired_cores: Some(2),
            ..Facts::default()
        };
        facts.backup = Some(Backup::new(400_004, "a".repeat(64), "storage.example.net"));
        let body = PutEnv::new(6, facts).with_deploy(
            Deployed::new("20261029T154037Z-6914df5f", "2026-10-29T15:40:37Z"),
            DeployedApp {
                chain: "solana".to_owned(),
                template: Some("solana/pumpfun@1".to_owned()),
                run_port: Some(3000),
                waf: None,
                services: vec![Service::Redis],
                var_names: vec!["API_PORT".to_owned(), "RUST_LOG".to_owned()],
                secrets: vec![
                    DeployedSecret::new("ERPC_API_KEY", SecretSource::Keychain),
                    DeployedSecret::new("API_TOKEN", SecretSource::Erpc),
                ],
                ..DeployedApp::default()
            },
        );
        assert_eq!(
            serde_json::to_value(&body).expect("encodes"),
            json!({
                "expectedRevision": 6,
                "factsFormat": 2,
                "facts": {
                    "host": "203.0.113.10",
                    "sshUser": "ubuntu",
                    "sshPort": null,
                    "hostKey": "ssh-ed25519 AAAAexample",
                    "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": [] },
                    "starting": {},
                    "backup": { "accessKey": 400_004, "resticKey": "a".repeat(64), "host": "storage.example.net" },
                    "desiredCores": 2
                },
                "deployed": {
                    "release": "20261029T154037Z-6914df5f",
                    "at": "2026-10-29T15:40:37Z"
                },
                "deployedApp": {
                    "chain": "solana", "template": "solana/pumpfun@1", "runPort": 3000, "waf": null,
                    "services": ["redis"], "varNames": ["API_PORT", "RUST_LOG"],
                    "secrets": [
                        { "name": "ERPC_API_KEY", "kind": "keychain" },
                        { "name": "API_TOKEN", "kind": "erpc" }
                    ]
                }
            })
        );
        // With nothing known, every fact is still there: `null`, two empty
        // lists, an empty map. No server, no line, no deploy.
        assert_eq!(
            serde_json::to_value(PutEnv::new(0, Facts::default())).expect("encodes"),
            json!({
                "expectedRevision": 0,
                "factsFormat": 2,
                "facts": {
                    "host": null,
                    "sshUser": null,
                    "sshPort": null,
                    "hostKey": null,
                    "firewall": { "sshAllow": [], "appAllow": [] },
                    "starting": {},
                    "backup": null,
                    "desiredCores": null
                }
            })
        );
    }

    #[test]
    fn a_start_key_is_never_in_debug_output() {
        let mut facts = Facts::default();
        facts.starting.insert(
            "server".to_owned(),
            Start::new(
                "0123456789abcdef0123456789abcdef",
                "vps",
                "standard-2",
                Some("amsterdam".to_owned()),
                None,
            ),
        );
        let shown = format!("{facts:?}");
        assert!(!shown.contains("0123456789abcdef"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
        // It is still sent: the account needs it to recognise the start.
        let sent = serde_json::to_value(&facts).expect("encodes");
        assert_eq!(
            sent["starting"]["server"]["key"],
            "0123456789abcdef0123456789abcdef"
        );
    }

    #[test]
    fn adopting_sends_kind_number_and_slot() {
        assert_eq!(
            serde_json::to_value(AdoptServer::new(
                ServerKind::Vps,
                200_002,
                AdoptSlot::Active,
                Some(true)
            ))
            .expect("encodes"),
            json!({ "kind": "vps", "id": 200_002, "slot": "active", "appRunning": true })
        );
        assert_eq!(
            serde_json::to_value(AdoptServer::new(
                ServerKind::SuperVps,
                200_002,
                AdoptSlot::Incoming,
                None
            ))
            .expect("encodes"),
            json!({ "kind": "super-vps", "id": 200_002, "slot": "incoming" })
        );
        assert_eq!(
            serde_json::to_value(ServerKind::PremiumVps).expect("encodes"),
            json!("premium-vps")
        );
        assert_eq!(
            serde_json::to_value(ServerKind::BareMetal).expect("encodes"),
            json!("bare-metal")
        );
        assert_eq!(
            serde_json::to_value(AdoptLine::new(LineKind::Grpc, 300_003)).expect("encodes"),
            json!({ "kind": "grpc", "id": 300_003 })
        );
        for kind in ["shreds", "udp", "unlimited"] {
            assert_eq!(LineKind::from(kind).as_str(), kind);
        }
    }

    #[test]
    fn an_adopt_sent_again_is_a_success_not_a_creation() {
        let (_, text) = ok(200, &env_detail_json());
        let again: Written<EnvDetail> = reply(200, &text).expect("reads");
        assert!(!again.created);
        let first: Written<EnvDetail> = reply(201, &text).expect("reads");
        assert!(first.created);
    }

    fn refusal(status: u16, body: &Value) -> Refusal {
        match reply::<Value>(status, &body.to_string()) {
            Err(WorkerError::Refused(r)) => r,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn every_code_is_read_with_its_details() {
        let cases = [
            (400, "invalid_request", Code::InvalidRequest),
            (
                400,
                "unsupported_facts_format",
                Code::UnsupportedFactsFormat,
            ),
            (403, "device_session_required", Code::DeviceSessionRequired),
            (403, "access_token_not_allowed", Code::AccessTokenNotAllowed),
            (404, "worker_not_found", Code::WorkerNotFound),
            (404, "env_not_found", Code::EnvNotFound),
            (404, "secret_not_found", Code::SecretNotFound),
            (404, "seal_key_not_found", Code::SealKeyNotFound),
            (404, "resource_not_found", Code::ResourceNotFound),
            (404, "user_not_found", Code::UserNotFound),
            (409, "already_exists", Code::AlreadyExists),
            (409, "revision_conflict", Code::RevisionConflict),
            (409, "start_pending", Code::StartPending),
            (409, "seal_key_unusable", Code::SealKeyUnusable),
            (409, "seal_key_revoked", Code::SealKeyRevoked),
            (409, "fingerprint_mismatch", Code::FingerprintMismatch),
            (401, "ACCOUNT_CLOSED", Code::AccountClosed),
            (409, "already_attached", Code::AlreadyAttached),
            (409, "not_adoptable", Code::NotAdoptable),
            (409, "slot_occupied", Code::SlotOccupied),
            (409, "app_running_elsewhere", Code::AppRunningElsewhere),
            (409, "servers_attached", Code::ServersAttached),
            (422, "limit_exceeded", Code::LimitExceeded),
        ];
        for (status, text, code) in cases {
            let r = refusal(
                status,
                &json!({ "success": false, "code": text, "message": "no" }),
            );
            assert_eq!(r.status, status);
            assert_eq!(r.code.as_ref(), Some(&code), "{text}");
            assert_eq!(code.as_str(), text);
        }
        let conflict = refusal(
            409,
            &json!({ "success": false, "code": "revision_conflict", "message": "moved",
                     "data": { "currentRevision": 8 } }),
        );
        assert_eq!(conflict.current_revision(), Some(8));
        let field = refusal(
            404,
            &json!({ "success": false, "code": "resource_not_found", "message": "no",
                     "data": { "field": "id" } }),
        );
        assert_eq!(field.field().as_deref(), Some("id"));
        let limit = refusal(
            422,
            &json!({ "success": false, "code": "limit_exceeded", "message": "no",
                     "data": { "limit": "line" } }),
        );
        assert_eq!(limit.limit().as_deref(), Some("line"));
        let pending = refusal(
            409,
            &json!({ "success": false, "code": "start_pending", "message": "no",
                     "data": { "envs": ["prod", "staging"] } }),
        );
        assert_eq!(pending.envs(), ["prod", "staging"]);
        // An app's delete with lines still on record: the environments by
        // name, the servers and lines as counts.
        let attached = refusal(
            409,
            &json!({ "success": false, "code": "servers_attached", "message": "no",
                     "data": { "envs": ["prod"], "servers": 1, "lines": 2 } }),
        );
        assert_eq!(attached.envs(), ["prod"]);
        assert_eq!((attached.servers(), attached.lines()), (Some(1), Some(2)));
        assert_eq!((pending.servers(), pending.lines()), (None, None));
        let new = refusal(409, &json!({ "success": false, "code": "something_new" }));
        assert_eq!(new.code, Some(Code::Other("something_new".to_owned())));
    }

    #[test]
    fn refusals_without_a_code_are_still_refusals() {
        // A 400 without a code, a 403 with a message and no code, and a
        // 403 with neither code nor message.
        for (status, body) in [
            (
                400,
                json!({ "success": false, "message": "Content-Type must be application/json" }),
            ),
            (
                403,
                json!({ "success": false, "message": "this sign-in cannot use that" }),
            ),
            (403, json!({ "error": "Forbidden" })),
        ] {
            let r = refusal(status, &body);
            assert_eq!((r.status, r.code), (status, None));
        }
        let r = refusal(502, &Value::Null);
        assert_eq!(r.to_string(), "user-api refused the request (502)");
        for body in [
            "{}",
            "",
            r#"{"success":false,"code":"invalid_token","message":"expired"}"#,
        ] {
            assert!(
                matches!(
                    reply::<Value>(401, body),
                    Err(WorkerError::Api(ApiError::Unauthorized))
                ),
                "{body:?}"
            );
        }
    }

    #[test]
    fn a_closed_account_is_a_refusal_not_an_ended_session() {
        let closed = json!({ "success": false, "code": "ACCOUNT_CLOSED", "message": "closed" });
        let r = refusal(401, &closed);
        assert_eq!((r.status, r.code.clone()), (401, Some(Code::AccountClosed)));
        assert_eq!(
            r.to_string(),
            "user-api refused the request (401, ACCOUNT_CLOSED): closed"
        );
        // An environment's reply too, on a read and after a write.
        for after_write in [false, true] {
            assert!(matches!(
                env_reply(401, &closed.to_string(), after_write),
                Err(WorkerError::Refused(Refusal {
                    status: 401,
                    code: Some(Code::AccountClosed),
                    ..
                }))
            ));
        }
    }

    #[test]
    fn a_refusal_message_is_one_printable_line() {
        let r = refusal(
            400,
            &json!({ "success": false, "code": "invalid_request",
                     "message": "bad\u{1b}[2J name\u{202e}x\nsecond line" }),
        );
        let message = r.message.clone().expect("message");
        assert!(!message.contains('\u{1b}') && !message.contains('\u{202e}'));
        assert!(!message.contains("second line"));
        assert_eq!(
            r.to_string(),
            format!("user-api refused the request (400, invalid_request): {message}")
        );
    }

    #[test]
    fn a_success_that_is_not_one_is_not_read_as_one() {
        assert!(matches!(
            reply::<Value>(200, "<!DOCTYPE html>"),
            Err(WorkerError::Api(ApiError::Malformed(_)))
        ));
        assert!(matches!(
            reply::<Value>(200, r#"{"success":false,"data":{}}"#),
            Err(WorkerError::Api(ApiError::Malformed(_)))
        ));
        assert!(matches!(
            reply::<EnvDetail>(200, r#"{"success":true,"data":{"name":"prod"}}"#),
            Err(WorkerError::Api(ApiError::Malformed(_)))
        ));
    }

    #[test]
    fn deleting_an_app_or_an_environment_reads_what_was_deleted() {
        for name in ["pump-sniper", "prod"] {
            let (status, text) = ok(200, &json!({ "name": name, "deleted": true }));
            let w: Written<Deleted> = reply(status, &text).expect("reads");
            assert_eq!(
                w.record,
                Deleted {
                    name: name.to_owned(),
                    deleted: true
                }
            );
        }
        let (status, text) = ok(200, &json!({ "deleted": true }));
        assert!(matches!(
            reply::<Deleted>(status, &text),
            Err(WorkerError::Api(ApiError::Malformed(_)))
        ));
    }

    #[test]
    fn an_environment_in_the_older_format_reads_without_its_server_or_lines() {
        // Format 1 kept the server and the lines in the facts; format 2
        // takes them in by adopting. A format-1 record reads, and what it
        // says about them is not read.
        let older = json!({
            "name": "prod",
            "revision": 4,
            "factsFormat": 1,
            "facts": {
                "resource": { "kind": "vps", "id": 200_002, "region": "amsterdam", "hourly": true },
                "host": "203.0.113.10",
                "sshUser": "ubuntu",
                "sshPort": null,
                "hostKey": "ssh-ed25519 AAAAexample",
                "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": [] },
                "lines": [{ "kind": "grpc", "id": 300_003, "endpoint": "grpc.example.net:443",
                            "hourly": true, "sources": [] }],
                "starting": {},
                "backup": null
            },
            "refStates": { "resource": "active", "lines": ["active"], "backup": null },
            "deployed": null,
            "deployedApp": null,
            "updatedAt": "2026-10-29T15:40:37.000Z"
        });
        let (status, text) = ok(200, &older);
        let read = read_env(status, &text).expect("format 1 reads");
        let mut envs = vec![read];
        for status in [200, 201] {
            let (status, text) = ok(status, &older);
            envs.push(written_env(status, &text).expect("format 1 reads").record);
        }
        for env in envs {
            // The format it was read in is there to see: it is not to be
            // written back from what was read.
            assert_eq!(env.facts_format, 1);
            assert_eq!(env.facts.host.as_deref(), Some("203.0.113.10"));
            assert_eq!(env.facts.desired_cores, None);
            assert!(env.servers.is_empty() && env.lines.is_empty());
            assert_eq!(env.ref_states.backup, None);
            let shown = format!("{env:?}");
            assert!(
                !shown.contains("200002") && !shown.contains("300003"),
                "{shown}"
            );
            assert!(!shown.contains("grpc.example.net"), "{shown}");
        }
    }

    #[test]
    fn an_environment_in_a_newer_format_is_refused_on_read_and_on_write() {
        let mut newer = env_detail_json();
        newer["factsFormat"] = json!(3);
        // A field of the newer format this version could not even parse.
        newer["facts"]["host"] = json!({ "v4": "203.0.113.10" });

        // get_env: the record is refused, and erpc is to be updated.
        let (status, text) = ok(200, &newer);
        match read_env(status, &text) {
            Err(
                e @ WorkerError::NewerFormat {
                    found: 3,
                    after_write: false,
                },
            ) => {
                let shown = e.to_string();
                assert_eq!(
                    shown,
                    "the environment's record is in format 3, newer than this erpc reads (2); \
                     update erpc"
                );
            }
            other => panic!("expected NewerFormat after a read, got {other:?}"),
        }

        // put_env (200, 201) and adopt_server / adopt_line (201, and 200 for
        // one sent again): the account took the write before it answered.
        for status in [200, 201] {
            let (status, text) = ok(status, &newer);
            match written_env(status, &text) {
                Err(
                    e @ WorkerError::NewerFormat {
                        found: 3,
                        after_write: true,
                    },
                ) => {
                    assert!(
                        e.to_string().ends_with(
                            "; the write may already have been applied: update erpc before \
                             touching this environment again"
                        ),
                        "{e}"
                    );
                }
                other => panic!("{status}: expected NewerFormat after a write, got {other:?}"),
            }
        }

        // The format this version writes, and an older one, are read.
        for format in [1, 2] {
            let mut detail = env_detail_json();
            detail["factsFormat"] = json!(format);
            let (status, text) = ok(200, &detail);
            assert!(read_env(status, &text).is_ok(), "{format}");
            assert!(written_env(status, &text).is_ok(), "{format}");
        }

        // Only an environment's record is checked: delete_env, and every
        // other call, read their reply with `reply`, which does not look.
        let (status, text) = ok(
            200,
            &json!({ "name": "prod", "deleted": true, "factsFormat": 3 }),
        );
        assert!(reply::<Deleted>(status, &text).is_ok());
        // A refusal is a refusal, whatever its data says.
        let r = refusal(
            409,
            &json!({ "code": "revision_conflict", "data": { "factsFormat": 3 } }),
        );
        assert_eq!(r.code, Some(Code::RevisionConflict));
        assert!(matches!(
            env_reply(
                409,
                &json!({ "code": "revision_conflict", "data": { "factsFormat": 3 } }).to_string(),
                true
            ),
            Err(WorkerError::Refused(_))
        ));
    }

    #[test]
    fn an_unknown_value_from_the_account_is_printed_clean() {
        let r = refusal(
            409,
            &json!({ "success": false, "code": "evil\u{1b}[2J\u{202e}code", "message": "no" }),
        );
        let code = r.code.clone().expect("code");
        assert_eq!(code, Code::Other("evil??2J?code".to_owned()));
        let shown = r.to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{202e}'),
            "{shown}"
        );
        assert_eq!(
            shown,
            "user-api refused the request (409, evil??2J?code): no"
        );
        let long = Code::from("x".repeat(500).as_str());
        assert_eq!(long.as_str().len(), 64);
        for shown in [
            Slot::from("stand\u{1b}by").to_string(),
            State::from("\u{202e}gone").to_string(),
            LineKind::from("la\nser").to_string(),
            WalletSource::from("key\u{7}chain").to_string(),
            SecretSource::from("e\u{2066}rpc").to_string(),
            Service::from("ka\u{9b}fka").to_string(),
        ] {
            assert!(shown.chars().all(|c| c.is_ascii_graphic()), "{shown:?}");
            assert!(shown.contains('?'), "{shown:?}");
        }
        // Known values are matched before cleaning, and stay what they are.
        assert_eq!(Slot::from("active"), Slot::Active);
        assert_eq!(Code::from("ACCOUNT_CLOSED"), Code::AccountClosed);
        assert_eq!(WalletSource::from("1password"), WalletSource::OnePassword);
    }

    #[test]
    fn the_details_a_refusal_hands_out_are_clean() {
        let r = refusal(
            400,
            &json!({ "success": false, "code": "invalid_request", "message": "no",
                     "data": { "field": "facts.lines[1].id\u{1b}[31m", "limit": "li\u{202e}ne",
                               "envs": ["prod\u{7}", "\u{2067}staging"] } }),
        );
        assert_eq!(r.field().as_deref(), Some("facts.lines[1].id[31m"));
        assert_eq!(r.limit().as_deref(), Some("line"));
        assert_eq!(r.envs(), ["prod", "staging"]);
    }
}
