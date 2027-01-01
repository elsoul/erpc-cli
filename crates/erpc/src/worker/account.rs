// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! An environment kept in the ERPC account (`account = true` under
//! `[env.<name>]`): its server facts are the account's record, not
//! erpc.toml's or a 1Password item's, and the account holds its servers and
//! lines by ids of its own, never by product number.
//!
//! What this machine trusts about such an environment is pinned here
//! (`worker_account.json` beside the config, 0600), per ERPC account, app
//! and environment: the app's id in the account, the server's address, SSH
//! user and port, its host key, and who may reach its SSH. The account is
//! not taken at its word on these: a first sighting and every change are
//! shown, the host key by its fingerprint, and go on only after a yes at a
//! terminal. Nothing accepts one for the person, `--yes` included.
//!
//! Only some commands work on such an environment yet. The rest refuse it
//! by name ([`not_yet`]) rather than read it as one with no server, which a
//! deploy would answer by buying one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use erpc_ai::session::Access as _;
use erpc_api::worker::access::{AccessTarget, IssuedAccess};
use erpc_api::worker::{self as account, EnvDetail, Line, Server, WorkerError};
use erpc_auth::AuthClient;
use erpc_ssh::HostKey;
use erpc_ssh::worker::{UnitId, Verb};
use erpc_worker::manifest::{Env, Firewall, LineKind, Manifest};
use erpc_worker::net::Cidr;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::cli::error::{CliError, Code};
use crate::worker::App;

/// Whether environment `env` of `m` is kept in the ERPC account.
pub(crate) fn kept_there(m: &Manifest, env: &str) -> bool {
    m.env.get(env).is_some_and(|e| e.account)
}

/// The refusal of a command that does not work on an environment kept in
/// the account yet.
pub(crate) fn not_yet(app: &App) -> CliError {
    CliError::new(
        Code::Failed,
        t!("worker_account.not_yet", env = app.env.as_str()),
    )
    .hint(t!("worker_account.not_yet_hint", scope = app.scope()))
}

/// Text the account sent, as a terminal may be given it: a control
/// character, and a character that reorders the text around it, become
/// `?`. The account refuses them in what it keeps, and this side does not
/// rely on that.
pub(crate) fn shown(text: &str) -> String {
    crate::storage::clean(text)
}

// ------------------------------------------------------------------ pins

/// What this machine pins of an environment kept in the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Anchor {
    /// The app's id in the account: made again, the app has another.
    pub(crate) app_id: String,
    /// The server's address.
    pub(crate) host: Option<String>,
    /// Its host key, one OpenSSH public key line.
    pub(crate) host_key: Option<String>,
    /// The account erpc signs in to.
    pub(crate) ssh_user: Option<String>,
    /// The SSH port.
    pub(crate) ssh_port: Option<u16>,
    /// Who may reach SSH.
    #[serde(default)]
    pub(crate) ssh_allow: Vec<String>,
    /// The account's id of the server in use, or none for a server it
    /// knows only by its address (the person's own). A server in use that
    /// leaves the record, as when the account ends it, is a change.
    #[serde(default)]
    pub(crate) server: Option<String>,
    /// Whether `server` was recorded: a pin written before it was is not
    /// read as one that names no server in use.
    #[serde(default)]
    pub(crate) server_recorded: bool,
}

impl Anchor {
    /// What `env` of the app `app_id` says, as erpc uses it: the SSH user
    /// and port it defaults to when none is given, and the host key in its
    /// own form, without its comment. Two records that reach the same
    /// server the same way are the same anchor.
    pub(crate) fn of(app_id: &str, env: &EnvDetail) -> Self {
        let server = env
            .servers
            .iter()
            .find(|s| s.slot == account::Slot::Active)
            .map(|s| s.id.clone());
        Self::of_facts(app_id, &env.facts, server)
    }

    /// The same, of server facts as written (this machine's own record,
    /// before the account has them), with the account's id of the server
    /// in use.
    pub(crate) fn of_facts(app_id: &str, facts: &account::Facts, server: Option<String>) -> Self {
        let host_key = facts
            .host_key
            .as_deref()
            .map(|k| HostKey::parse(k).map_or_else(|_| k.to_owned(), |key| key.to_openssh()));
        Self {
            app_id: app_id.to_owned(),
            host: facts.host.clone(),
            host_key,
            ssh_user: Some(facts.ssh_user.clone().unwrap_or_else(|| "root".to_owned())),
            ssh_port: Some(facts.ssh_port.unwrap_or(22)),
            ssh_allow: facts.firewall.ssh_allow.clone(),
            server,
            server_recorded: true,
        }
    }

    /// Each field, labelled, as a person checks it: the host key by its
    /// fingerprint, every value cleaned for the terminal.
    fn rows(&self) -> Vec<(String, String)> {
        let none = || t!("worker_account.trust.none");
        let key = self.host_key.as_deref().map_or_else(none, |k| {
            HostKey::parse(k).map_or_else(
                |_| t!("worker_account.trust.unreadable_key"),
                |key| key.fingerprint(),
            )
        });
        vec![
            (
                t!("worker_account.trust.row_host"),
                self.host.as_deref().map_or_else(none, shown),
            ),
            (t!("worker_account.trust.row_host_key"), key),
            (
                t!("worker_account.trust.row_user"),
                self.ssh_user
                    .as_deref()
                    .map_or_else(|| "root".to_owned(), shown),
            ),
            (
                t!("worker_account.trust.row_port"),
                self.ssh_port.unwrap_or(22).to_string(),
            ),
            (
                t!("worker_account.trust.row_ssh_allow"),
                if self.ssh_allow.is_empty() {
                    none()
                } else {
                    shown(&self.ssh_allow.join(", "))
                },
            ),
            (t!("worker_account.trust.row_app"), shown(&self.app_id)),
            (
                t!("worker_account.trust.row_server"),
                match (&self.server, self.server_recorded) {
                    (_, false) => t!("worker_account.trust.not_recorded"),
                    (Some(id), true) => shown(id),
                    (None, true) => t!("worker_account.trust.own_server"),
                },
            ),
        ]
    }
}

/// How what the account says now stands against what is pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sighting {
    /// As pinned.
    Same,
    /// Nothing pinned yet.
    First,
    /// Pinned, and the account now says otherwise.
    Changed(Anchor),
}

/// How `now` stands against `pinned`.
pub(crate) fn sighting(pinned: Option<&Anchor>, now: &Anchor) -> Sighting {
    match pinned {
        None => Sighting::First,
        Some(before) if before == now => Sighting::Same,
        Some(before) => Sighting::Changed(before.clone()),
    }
}

/// What a person is shown before trusting `now`: what it says, and for a
/// change, each field that changed, before and now.
pub(crate) fn shown_sighting(app: &str, env: &str, sighting: &Sighting, now: &Anchor) -> String {
    let mut lines = Vec::new();
    match sighting {
        Sighting::Same => {}
        Sighting::First => {
            lines.push(t!("worker_account.trust.first", app, env));
            for (label, value) in now.rows() {
                lines.push(format!("  {label:<16} {value}"));
            }
        }
        Sighting::Changed(before) => {
            lines.push(t!("worker_account.trust.changed", app, env));
            if before.app_id != now.app_id {
                lines.push(format!("  {}", t!("worker_account.trust.app_remade")));
            }
            for ((label, was), (_, is)) in before.rows().into_iter().zip(now.rows()) {
                if was != is {
                    lines.push(format!("  {label:<16} {was}  →  {is}"));
                }
            }
        }
    }
    lines.join("\n")
}

/// The file the pins are kept in.
pub(crate) fn pins_path() -> Result<PathBuf, String> {
    crate::account::session::beside_config("worker_account.json")
}

mod env_view;
mod held_ssh;
mod oidc_exchange;
mod oidc_url;
mod pins;
mod signed_account;
mod signed_client;
#[cfg(test)]
pub(crate) mod stand_in;
mod status_ops;
#[cfg(test)]
mod tests;
mod trait_def;

#[cfg(test)]
pub(crate) use env_view::for_ssh;
#[cfg(test)]
use env_view::for_ssh_with_fingerprint;
pub(crate) use env_view::{Kept, account_json, account_said, kind_label, reachable};
#[cfg(test)]
use held_ssh::BUSY_TRIES;
pub(crate) use held_ssh::{held, held_for_deploy, record_running};
#[cfg(test)]
use oidc_exchange::{ParsedFederationEnv, parse_federation_env_with};
pub(crate) use oidc_url::federation_configured;
#[cfg(test)]
use oidc_url::{
    FEDERATION_AUDIENCE, FEDERATION_TOKEN_URL, exchange_github_oidc_loopback_for_test,
    exchange_github_oidc_with_urls, federation_configured_with, is_account_id, is_wif_token,
    parse_oidc_exchange_url, parse_oidc_request_url,
};
#[cfg(test)]
use pins::trust;
pub(crate) use pins::{
    app_seen, forget_ended_hosts, pin, pin_key, pinned, see_app, uid_tag, unpin,
};
#[cfg(test)]
pub(crate) use signed_account::facts_env;
pub(crate) use signed_account::{current_format, worker_error};
pub(crate) use signed_client::Signed;
#[cfg(test)]
use signed_client::uid_failed;
#[cfg(test)]
use status_ops::StatusPlan;
#[cfg(test)]
pub(crate) use status_ops::status_plan;
pub(crate) use status_ops::{has_server_in_use, says_running, status, still_charged};
pub(crate) use trait_def::Account;
