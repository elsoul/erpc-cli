// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AccessPolicy, BTreeMap, Backup, Deserialize, Deserializer, Firewall, LineKind, SecretSource,
    Serialize, Serializer, Service, Slot, Start, State, Value, deployed_app_wire, fmt,
};

/// A server in an environment, without what it is in the account.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Server {
    /// Its id in the environment: opaque.
    pub id: String,
    /// Where it sits.
    pub slot: Slot,
    /// Its cores, when known.
    #[serde(default)]
    pub cores: Option<u16>,
    /// Its memory in GB, when known.
    #[serde(default)]
    pub memory_gb: Option<u32>,
    /// Its region.
    #[serde(default)]
    pub region: Option<String>,
    /// Whether it is paid by the hour: the account reads it from the
    /// product's billing now, and keeps the value recorded when it was
    /// attached or started when it cannot read the product (gone, or not
    /// the person's).
    #[serde(default)]
    pub hourly: bool,
    /// What it costs by the hour now, in cents, as the account applies it;
    /// `None` for one paid by contract, or when the account does not say.
    #[serde(default)]
    pub hourly_cents: Option<u64>,
    /// Whether the app runs on it, as erpc last wrote.
    #[serde(default)]
    pub app_running: bool,
    /// Its state in the account.
    pub state: State,
    /// Its public address: the account's text as sent, not checked here. A
    /// caller parses it as an IPv4 address before it uses or prints it.
    /// Only when one environment is read whole, and once the account gives
    /// it; `None` otherwise.
    #[serde(default)]
    pub address: Option<String>,
    /// Whether the account reads it as ready (in use, running, set up, and
    /// with an address). Not that SSH answers yet: a connection is still
    /// tried again, within a limit. Once the account gives it; `None`
    /// otherwise, which is not a yes.
    #[serde(default)]
    pub ready: Option<bool>,
}

/// A data line in an environment, by kind, without its number.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Line {
    /// Its id in the environment: opaque.
    pub id: String,
    /// What kind of line.
    pub kind: LineKind,
    /// Whether it is paid by the hour: the account reads it from the
    /// product's billing now, and keeps the value recorded when it was
    /// attached or started when it cannot read the product (gone, or not
    /// the person's).
    #[serde(default)]
    pub hourly: bool,
    /// Whether it was bought as part of a Bundle (`bundlePart`): its
    /// billing follows the Bundle's. Deleting the environment with its
    /// servers ended takes it off the environment without ending it,
    /// whatever its state. `false` when the account does not say, and for
    /// a line the person no longer has.
    #[serde(default)]
    pub bundle_part: bool,
    /// Whether its endpoint is not ready yet.
    #[serde(default)]
    pub pending: bool,
    /// Its state in the account.
    pub state: State,
    /// Where the app reaches it, when one environment is read whole.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// The addresses a UDP Forwarding line sends from (an empty list for
    /// the other kinds): the account's text as sent, not checked here. A
    /// caller parses each as an IPv4 address before it lets one in or
    /// prints it, and reads them again whenever it reads the environment
    /// (on a deploy, a status, a repoint), since they change. Once the
    /// account gives them; `None` otherwise.
    #[serde(default)]
    pub sources: Option<Vec<String>>,
}

/// The state of what the facts refer to.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RefStates {
    /// The backup's storage key, when there is a backup.
    #[serde(default)]
    pub backup: Option<State>,
}

/// A deploy, as recorded: the release and when. Which machine deployed it
/// is not recorded and never sent; a reply that still names one has that
/// name ignored, so sending the last deploy again does not carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Deployed {
    /// The release.
    pub release: String,
    /// When.
    pub at: String,
}

impl Deployed {
    /// A deploy of `release` at `at` (RFC 3339).
    #[must_use]
    pub fn new(release: impl Into<String>, at: impl Into<String>) -> Self {
        Self {
            release: release.into(),
            at: at.into(),
        }
    }
}

/// What a deploy shipped: the app's definition at that moment, without a
/// value or a reference to one.
///
/// One read from the account also keeps the record as it was sent, which
/// [`PutEnv::keeping_deploy`](super::PutEnv::keeping_deploy) sends back unchanged as long as none of the
/// fields here was changed: a newer erpc may have recorded a field this
/// version does not read, or a value it keeps only as
/// [`Other`](Service::Other), cleaned, and keeping the last deploy keeps
/// both as they were rather than dropping or rewriting them. A new deploy
/// ([`PutEnv::with_deploy`](super::PutEnv::with_deploy)) is sent as its fields say. Equality is the
/// fields alone.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct DeployedApp {
    /// The chain.
    pub chain: String,
    /// The template.
    pub template: Option<String>,
    /// The port the app listens on.
    pub run_port: Option<u16>,
    /// The web application firewall in front of it.
    pub waf: Option<DeployedWaf>,
    /// The services beside it.
    pub services: Vec<Service>,
    /// The names of its plain settings.
    pub var_names: Vec<String>,
    /// Its secrets, by name and where each came from.
    pub secrets: Vec<DeployedSecret>,
    /// The record as the account sent it, when it was read from there.
    pub(super) as_read: Option<Value>,
}

impl DeployedApp {
    /// Whether the fields alone are the same. Every field is named, so one
    /// added later is not left out without the compiler saying so.
    pub(super) fn same_fields(&self, other: &Self) -> bool {
        let Self {
            chain,
            template,
            run_port,
            waf,
            services,
            var_names,
            secrets,
            as_read: _,
        } = self;
        *chain == other.chain
            && *template == other.template
            && *run_port == other.run_port
            && *waf == other.waf
            && *services == other.services
            && *var_names == other.var_names
            && *secrets == other.secrets
    }

    /// The same fields, without the record as read: what a new deploy
    /// sends.
    pub(super) fn fresh(mut self) -> Self {
        self.as_read = None;
        self
    }
}

impl fmt::Debug for DeployedApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeployedApp")
            .field("chain", &self.chain)
            .field("template", &self.template)
            .field("run_port", &self.run_port)
            .field("waf", &self.waf)
            .field("services", &self.services)
            .field("var_names", &self.var_names)
            .field("secrets", &self.secrets)
            .finish_non_exhaustive()
    }
}

impl PartialEq for DeployedApp {
    fn eq(&self, other: &Self) -> bool {
        self.same_fields(other)
    }
}

impl Eq for DeployedApp {}

impl<'de> Deserialize<'de> for DeployedApp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let as_read = Value::deserialize(deserializer)?;
        let mut app =
            deployed_app_wire::Fields::deserialize(&as_read).map_err(serde::de::Error::custom)?;
        app.as_read = Some(as_read);
        Ok(app)
    }
}

impl Serialize for DeployedApp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The record as read, when its fields read back as they are now.
        let unchanged = self.as_read.as_ref().filter(|read| {
            deployed_app_wire::Fields::deserialize(*read).is_ok_and(|was| was.same_fields(self))
        });
        match unchanged {
            Some(read) => read.serialize(serializer),
            None => deployed_app_wire::Fields::serialize(self, serializer),
        }
    }
}

/// The web application firewall of a deploy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DeployedWaf {
    /// The port it listens on.
    pub port: u16,
}

impl DeployedWaf {
    /// A firewall on `port`.
    #[must_use]
    pub const fn new(port: u16) -> Self {
        Self { port }
    }
}

/// A secret of a deploy: its name and where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DeployedSecret {
    /// The setting's name.
    pub name: String,
    /// Where its value came from.
    pub kind: SecretSource,
}

impl DeployedSecret {
    /// The secret `name`, from `kind`.
    #[must_use]
    pub fn new(name: impl Into<String>, kind: SecretSource) -> Self {
        Self {
            name: name.into(),
            kind,
        }
    }
}

/// What erpc keeps about an environment's server in the account, in format
/// [`FACTS_FORMAT`](super::FACTS_FORMAT). Which server and which lines the environment has are
/// not here: they are taken in with [`adopt_server`](super::adopt_server) and [`adopt_line`](super::adopt_line).
///
/// Every field is sent, `null` included: the account requires each one,
/// and refuses a write that leaves one out with [`Code::InvalidRequest`](super::Code::InvalidRequest)
/// naming it ([`Refusal::field`](super::Refusal::field)). An empty firewall is two empty lists,
/// and no start is an empty map.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Facts {
    /// The server's address.
    #[serde(default)]
    pub host: Option<String>,
    /// The account erpc signs in to over SSH.
    #[serde(default)]
    pub ssh_user: Option<String>,
    /// The SSH port, when it is not 22.
    #[serde(default)]
    pub ssh_port: Option<u16>,
    /// The server's pinned SSH host key, one OpenSSH public key line.
    #[serde(default)]
    pub host_key: Option<String>,
    /// Who may reach the server.
    #[serde(default)]
    pub firewall: Firewall,
    /// The starts not yet on record, by what was being started.
    #[serde(default)]
    pub starting: BTreeMap<String, Start>,
    /// The storage key a backup uses.
    #[serde(default)]
    pub backup: Option<Backup>,
    /// The cores asked for: 1, 2, 4, 8 or 16.
    #[serde(default)]
    pub desired_cores: Option<u16>,
    /// Short-lived ERPC AI and RPC credential rotation policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessPolicy>,
}
