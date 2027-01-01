// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AdoptSlot, Deployed, DeployedApp, Deserialize, EnvDetail, FACTS_FORMAT, Facts, LineKind,
    PutWallet, Serialize, ServerKind, fmt,
};

/// The `[access]` credential rotation policy stored in an environment's
/// [`Facts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessPolicy {
    /// Whether ERPC AI credential rotation is enabled.
    pub ai: bool,
    /// Monthly weighted token cap when `ai` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_monthly_cap_tokens: Option<u64>,
    /// Whether ERPC RPC API key rotation is enabled.
    pub rpc: bool,
}

/// Who may reach a server: addresses in CIDR form.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Firewall {
    /// Who may reach SSH.
    #[serde(default)]
    pub ssh_allow: Vec<String>,
    /// Who may reach the app.
    #[serde(default)]
    pub app_allow: Vec<String>,
}

impl Firewall {
    /// A firewall letting `ssh_allow` reach SSH and `app_allow` the app.
    #[must_use]
    pub const fn new(ssh_allow: Vec<String>, app_allow: Vec<String>) -> Self {
        Self {
            ssh_allow,
            app_allow,
        }
    }
}

/// A start whose outcome is not on record yet. Its key is what makes the
/// start the same one when it is sent again, and is never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Start {
    /// The idempotency key: 32 lowercase hex digits.
    pub key: String,
    /// The product family.
    pub family: String,
    /// The product.
    pub product: String,
    /// The region.
    #[serde(default)]
    pub region: Option<String>,
    /// The address a line is opened for.
    #[serde(default)]
    pub ip: Option<String>,
}

impl Start {
    /// A start of `product` of `family` under `key`.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        family: impl Into<String>,
        product: impl Into<String>,
        region: Option<String>,
        ip: Option<String>,
    ) -> Self {
        Self {
            key: key.into(),
            family: family.into(),
            product: product.into(),
            region,
            ip,
        }
    }
}

impl fmt::Debug for Start {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Start")
            .field("key", &"<redacted>")
            .field("family", &self.family)
            .field("product", &self.product)
            .field("region", &self.region)
            .field("ip", &self.ip)
            .finish()
    }
}

/// The storage key a backup uses: ids, not secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Backup {
    /// The storage access key's id.
    pub access_key: u64,
    /// The id of the backup repository's key: 64 hex digits.
    pub restic_key: String,
    /// The storage host.
    pub host: String,
}

impl Backup {
    /// A backup through access key `access_key` to `host`.
    #[must_use]
    pub fn new(access_key: u64, restic_key: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            access_key,
            restic_key: restic_key.into(),
            host: host.into(),
        }
    }
}

/// The body that makes or changes an app's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PutApp {
    /// 0 to make it, else the revision it was read at.
    pub expected_revision: u64,
    /// The chain it is for.
    pub chain: String,
    /// The template it was made from.
    pub template: Option<String>,
    /// Its wallet's public side, or `None` for an app without a wallet.
    pub wallet: Option<PutWallet>,
}

impl PutApp {
    /// A write of an app for `chain`, expecting it at `expected_revision`.
    #[must_use]
    pub fn new(
        expected_revision: u64,
        chain: impl Into<String>,
        template: Option<String>,
        wallet: Option<PutWallet>,
    ) -> Self {
        Self {
            expected_revision,
            chain: chain.into(),
            template,
            wallet,
        }
    }
}

/// The body that makes or changes an environment's record, always in
/// [`FACTS_FORMAT`].
///
/// An environment read in an older format ([`EnvDetail::facts_format`]) is
/// not to be written back from what was read: its server and lines were
/// only in the old facts, which this version does not read, so the write
/// would describe an environment without them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PutEnv {
    /// 0 to make it, else the revision it was read at.
    pub expected_revision: u64,
    /// Always [`FACTS_FORMAT`].
    pub facts_format: u32,
    /// The facts.
    pub facts: Facts,
    /// The last deploy. Left out when `None`, which the account takes as
    /// `null`: no deploy on record. A put replaces the whole environment,
    /// so a write that is not a deploy sends the last one again to keep it
    /// ([`PutEnv::keeping_deploy`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployed: Option<Deployed>,
    /// What the last deploy shipped, the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployed_app: Option<DeployedApp>,
}

impl PutEnv {
    /// A write of `facts`, expecting the record at `expected_revision`,
    /// with no deploy on record: one already there is cleared.
    #[must_use]
    pub const fn new(expected_revision: u64, facts: Facts) -> Self {
        Self {
            expected_revision,
            facts_format: FACTS_FORMAT,
            facts,
            deployed: None,
            deployed_app: None,
        }
    }

    /// The same write, with a new deploy on record: `deployed_app` is what
    /// this deploy shipped, sent as its fields say, even when it was read
    /// from the account.
    #[must_use]
    pub fn with_deploy(mut self, deployed: Deployed, deployed_app: DeployedApp) -> Self {
        self.deployed = Some(deployed);
        self.deployed_app = Some(deployed_app.fresh());
        self
    }

    /// The same write, keeping the last deploy `env` has on record, as a
    /// write that is not a deploy does: what it shipped is sent back as it
    /// was read, with what this version does not read
    /// ([`DeployedApp`]). With no deploy on record, none is sent.
    #[must_use]
    pub fn keeping_deploy(mut self, env: &EnvDetail) -> Self {
        self.deployed.clone_from(&env.deployed);
        self.deployed_app.clone_from(&env.deployed_app);
        self
    }
}

/// The body that takes a server the account already has into an
/// environment. Nothing is started or paid for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdoptServer {
    /// What kind of server.
    pub kind: ServerKind,
    /// Its number in the account.
    pub id: u64,
    /// The slot to put it in.
    pub slot: AdoptSlot,
    /// Whether the app runs on it now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_running: Option<bool>,
    /// The price of one hour the person was shown for it once taken in, in
    /// cents, or `Some(None)` (sent as `null`) for one that keeps the price
    /// of its contract: the account refuses a take-in at any other price
    /// ([`Code::PriceChanged`](super::Code::PriceChanged)). Left out (`None`) when the account said
    /// nothing of the price ([`money::ServerPrices::adopt`](super::money::ServerPrices::adopt)).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[allow(
        clippy::option_option,
        reason = "left out, null and a number are three answers the account tells apart"
    )]
    pub expected_hourly_cents: Option<Option<u64>>,
}

impl AdoptServer {
    /// Server `id` of `kind` into `slot`.
    #[must_use]
    pub const fn new(
        kind: ServerKind,
        id: u64,
        slot: AdoptSlot,
        app_running: Option<bool>,
    ) -> Self {
        Self {
            kind,
            id,
            slot,
            app_running,
            expected_hourly_cents: None,
        }
    }

    /// The same take-in, made only at `cents` by the hour once taken in, or
    /// for one that keeps its contract's price (`None`): what the account
    /// said and the person was shown ([`money::AdoptPrice::hourly_cents`](super::money::AdoptPrice::hourly_cents)).
    #[must_use]
    pub const fn expecting(mut self, cents: Option<u64>) -> Self {
        self.expected_hourly_cents = Some(cents);
        self
    }
}

/// The body that takes a data line the account already has into an
/// environment. Nothing is started or paid for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct AdoptLine {
    /// What kind of line.
    pub kind: LineKind,
    /// Its number in the account.
    pub id: u64,
}

impl AdoptLine {
    /// Line `id` of `kind`.
    #[must_use]
    pub const fn new(kind: LineKind, id: u64) -> Self {
        Self { kind, id }
    }
}

/// A record written: whether it was made by this write, and the record as
/// it now is.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Written<T> {
    /// `true` when this write made the record, `false` when it changed one
    /// or was the same write sent again.
    pub created: bool,
    /// The record after the write.
    pub record: T,
}

impl<T> Written<T> {
    /// A write's outcome: `created` when it made the record, and the record
    /// after it. For a stand-in for the account in a test.
    #[must_use]
    pub const fn new(created: bool, record: T) -> Self {
        Self { created, record }
    }
}
