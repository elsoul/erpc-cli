// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `[env.<name>]`, firewall rules, 1Password inventory, `[access]`, and backups.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Line, Resource, Start, StartOf};
use crate::net::Cidr;

/// `[env.<name>.firewall]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    /// Who may reach SSH.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_allow: Vec<Cidr>,
    /// Who may reach the app's own port, or its WAF's when it has one.
    /// Empty: nobody from outside. `0.0.0.0/0` and `::/0`, everyone, only
    /// to a WAF's port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_allow: Vec<Cidr>,
}

/// `[env.<name>.inventory]`: the environment's server facts are kept in a
/// 1Password item instead of in this file.
///
/// Then the item is the one place they are written. Any machine signed in
/// to 1Password reads the same server, host key and firewall from it, and
/// reaches the server with the SSH key in 1Password's agent, so a fresh
/// machine needs only `erpc login` and the app's repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    /// The vault the item is in, by its 26-character id: a name can be
    /// reassigned, an id cannot.
    pub vault: String,
}

/// The largest monthly token cap `[access]` takes: `2^53 - 1`, matching
/// `Number.MAX_SAFE_INTEGER`.
pub const MAX_ACCESS_CAP_TOKENS: u64 = (1 << 53) - 1;

/// `[access]`: short-lived ERPC AI and RPC credentials minted on deploy for
/// an environment kept in the ERPC account (`account = true`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    /// Mint a scoped ERPC AI credential (`ANTHROPIC_AUTH_TOKEN`,
    /// `ERPC_AI_TOKEN`, and `ANTHROPIC_BASE_URL` unless `[vars]` sets it).
    #[serde(default)]
    pub ai: bool,
    /// Monthly weighted token cap for the minted ERPC AI credential (`1` to
    /// [`MAX_ACCESS_CAP_TOKENS`]); required when `ai = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_monthly_cap_tokens: Option<u64>,
    /// Mint an IP-restricted ERPC RPC API key (`ERPC_API_KEY`, and
    /// `SOLANA_RPC_ENDPOINT` unless `[vars]` sets it).
    #[serde(default)]
    pub rpc: bool,
}

/// `[env.<name>.access]`: per-environment override of `[access]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvAccess {
    /// Override `access.ai` for this environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<bool>,
    /// Override `access.ai_monthly_cap_tokens` for this environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_monthly_cap_tokens: Option<u64>,
    /// Override `access.rpc` for this environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc: Option<bool>,
}

/// The effective `[access]` policy for one environment after merging
/// top-level `[access]` with `[env.<name>.access]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAccess {
    /// Whether ERPC AI credential rotation is enabled.
    pub ai: bool,
    /// Monthly weighted token cap when `ai` is `true`; `None` when `ai` is
    /// `false`.
    pub ai_monthly_cap_tokens: Option<u64>,
    /// Whether ERPC RPC API key rotation is enabled.
    pub rpc: bool,
}

/// `[env.<name>]`: one place the app is deployed.
///
/// Its server facts -- `resource`, `host`, `ssh_user`, `ssh_port`,
/// `host_key`, `firewall`, `lines`, `starting`, `backup` -- are written
/// here, kept in 1Password when `inventory` is set, or kept in the ERPC
/// account when `account` is set: one of the three, never two. Two copies
/// drift, and nobody can tell which is right.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Env {
    /// Whether the server facts are kept in the ERPC account (`account =
    /// true`) rather than here or in 1Password. The account then also holds the environment's server
    /// and lines, which it names by its own ids and not by product number.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub account: bool,
    /// Where the server facts are kept, when not in this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<Inventory>,
    /// The ERPC server, when it is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<Resource>,
    /// The server's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The account erpc signs in to over SSH.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_user: Option<String>,
    /// The SSH port, when it is not 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    /// The server's pinned SSH host key, as one OpenSSH public key line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// Who may reach the server.
    #[serde(default, skip_serializing_if = "Firewall::is_empty")]
    pub firewall: Firewall,
    /// The ERPC data lines opened for the server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<Line>,
    /// The starts whose outcome is not on record yet, by what was being
    /// started. An entry goes when user-api answers: with the product put
    /// on record, or with nothing started.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub starting: BTreeMap<StartOf, Start>,
    /// The keys `erpc worker backup on` gave the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<Backup>,
    /// Per-environment override of top-level `[access]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<EnvAccess>,
}

/// `[env.<name>.backup]`: the keys `erpc worker backup on` gave the
/// server, so `off` and `delete` revoke these by id, listed or not, besides
/// any labelled for the worker on its server. Ids, not secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    /// The access key's number, as `erpc storage keys list` shows it.
    pub access_key: u64,
    /// The restic key's id.
    pub restic_key: String,
    /// The name the snapshots carry.
    pub host: String,
}

impl Firewall {
    /// Whether neither list has an entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ssh_allow.is_empty() && self.app_allow.is_empty()
    }
}

impl Env {
    /// The settings this environment's data lines set on the server, each
    /// to its line's endpoint, over `[vars]`.
    pub fn line_vars(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.lines
            .iter()
            .filter(|line| !line.is_pending())
            .map(|line| (line.kind.setting(), line.endpoint.as_str()))
    }

    /// The SSH port.
    #[must_use]
    pub fn ssh_port(&self) -> u16 {
        self.ssh_port.unwrap_or(22)
    }

    /// The server facts written in this file, by key, for the message that
    /// says they belong in 1Password.
    pub(super) fn written_facts(&self) -> Vec<&'static str> {
        [
            ("resource", self.resource.is_some()),
            ("host", self.host.is_some()),
            ("ssh_user", self.ssh_user.is_some()),
            ("ssh_port", self.ssh_port.is_some()),
            ("host_key", self.host_key.is_some()),
            ("firewall", !self.firewall.is_empty()),
            ("lines", !self.lines.is_empty()),
            ("starting", !self.starting.is_empty()),
            ("backup", self.backup.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect()
    }
}
