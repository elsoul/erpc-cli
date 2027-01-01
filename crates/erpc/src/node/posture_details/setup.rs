// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Ssh {
    pub(in crate::node::server_security) fn describe(&self, text: &mut String) {
        let _ = writeln!(text, "{}", t!("node_check.ssh_config_scope"));
        let _ = writeln!(
            text,
            "{} · {}",
            t!("node_check.ssh_password"),
            self.password.label()
        );
        let _ = writeln!(
            text,
            "{} · {}",
            t!("node_check.ssh_keyboard_interactive"),
            self.keyboard_interactive.label()
        );
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum FirewallEvidence {
    NoInputFilterHook,
    InputFilterHook,
    ConfiguredDropOrRejectRule,
    InputDefaultDrop,
    Unknown,
}

impl FirewallEvidence {
    pub(in crate::node::server_security) fn label(self) -> String {
        match self {
            Self::NoInputFilterHook => t!("node_check.firewall_no_hook"),
            Self::InputFilterHook => t!("node_check.firewall_hook"),
            Self::ConfiguredDropOrRejectRule => t!("node_check.firewall_rule"),
            Self::InputDefaultDrop => t!("node_check.firewall_default_drop"),
            Self::Unknown => t!("node_check.unknown"),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct Firewall {
    pub(in crate::node::server_security) ipv4: FirewallEvidence,
    pub(in crate::node::server_security) ipv6: FirewallEvidence,
    pub(in crate::node::server_security) truncated: bool,
}

impl Firewall {
    pub(in crate::node::server_security) fn describe(&self, text: &mut String) {
        let _ = writeln!(text, "nftables IPv4 · {}", self.ipv4.label());
        let _ = writeln!(text, "nftables IPv6 · {}", self.ipv6.label());
        if self.truncated {
            let _ = writeln!(text, "{}", t!("node_check.remote_truncated"));
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum Jail {
    SshdJailObserved,
    SshdJailNotListed,
    Unknown,
}

impl Jail {
    pub(in crate::node::server_security) fn describe(self, text: &mut String) {
        let label = match self {
            Self::SshdJailObserved => t!("node_check.jail_observed"),
            Self::SshdJailNotListed => t!("node_check.jail_missing"),
            Self::Unknown => t!("node_check.unknown"),
        };
        let _ = writeln!(text, "fail2ban sshd · {label}");
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum MetadataCoverage {
    Observed,
    Partial,
    Unknown,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct ModeCounts {
    pub(in crate::node::server_security) owner_only: u16,
    pub(in crate::node::server_security) group_or_other_access: u16,
    pub(in crate::node::server_security) unknown: u16,
}

impl ModeCounts {
    pub(in crate::node::server_security) fn total(&self) -> u32 {
        u32::from(self.owner_only) + u32::from(self.group_or_other_access) + u32::from(self.unknown)
    }

    pub(in crate::node::server_security) fn fact(&self, complete: bool) -> &'static str {
        if self.group_or_other_access > 0 {
            "broad_mode_observed"
        } else if !complete || self.unknown > 0 {
            "unknown"
        } else if self.owner_only > 0 {
            "owner_only_modes_observed"
        } else {
            "none_observed"
        }
    }

    pub(in crate::node::server_security) fn describe(&self, text: &mut String, label: &str) {
        let values = t!(
            "node_check.mode_counts",
            owner = self.owner_only,
            broad = self.group_or_other_access,
            unknown = self.unknown
        );
        let _ = writeln!(text, "{label} · {values}");
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct DistinctCredentialSources {
    pub(in crate::node::server_security) as_is: Option<u16>,
    pub(in crate::node::server_security) encrypted: Option<u16>,
}

impl DistinctCredentialSources {
    pub(in crate::node::server_security) fn valid(&self, observed: bool) -> bool {
        match (self.as_is, self.encrypted) {
            (Some(as_is), Some(encrypted)) => observed && as_is <= 64 && encrypted <= 64,
            (None, None) => !observed,
            _ => false,
        }
    }

    pub(in crate::node::server_security) fn describe(&self, text: &mut String) {
        let label = |count: Option<u16>| {
            count.map_or_else(|| t!("node_check.unknown"), |count| count.to_string())
        };
        let _ = writeln!(
            text,
            "{}",
            t!(
                "node_check.credential_declarations",
                as_is = label(self.as_is),
                encrypted = label(self.encrypted)
            )
        );
        if self.as_is.is_some_and(|count| count > 0) {
            let _ = writeln!(text, "{}", t!("node_check.credential_as_is_scope"));
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct Metadata {
    pub(in crate::node::server_security) coverage: MetadataCoverage,
    pub(in crate::node::server_security) units_with_evidence: u16,
    pub(in crate::node::server_security) truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::node::server_security) environment_files: Option<ModeCounts>,
    pub(in crate::node::server_security) service_env: ModeCounts,
    pub(in crate::node::server_security) credential_sources: ModeCounts,
    #[serde(
        default,
        alias = "credential_declarations",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::node::server_security) distinct_credential_sources:
        Option<DistinctCredentialSources>,
    /// Which service refers to which of the files counted above: for the
    /// operator's screen only, never serialized again, so neither `--json`
    /// nor the report request carries it.
    #[serde(default, skip_serializing)]
    pub(in crate::node::server_security) files: Vec<ServiceFile>,
    /// How many such references of each source `files` leaves out.
    #[serde(default, skip_serializing)]
    pub(in crate::node::server_security) files_more: FilesMore,
}

/// How many references of each source the collector did not list.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct FilesMore {
    pub(in crate::node::server_security) environment_file: u16,
    pub(in crate::node::server_security) credential: u16,
}

/// How many service files the collector lists.
pub(in crate::node::server_security) const FILES_SHOWN: usize = 8;

/// The longest path of one, in characters of its encoding.
pub(in crate::node::server_security) const FILE_PATH_LIMIT: usize = 1024;

/// All their paths together, each counted with 3 more for its quotes and
/// comma.
pub(in crate::node::server_security) const FILES_BUDGET: usize = 1536;

/// What refers to a file: a service's `EnvironmentFile`, or its
/// `LoadCredential` or `LoadCredentialEncrypted` source.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum FileSource {
    EnvironmentFile,
    Credential,
}

/// What the collector found at the path without following it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(in crate::node::server_security) enum FileType {
    File,
    Directory,
    /// A symbolic link, socket or the like: no mode is judged.
    Other,
}

/// One service's reference to a file, as the collector found it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::node::server_security) struct ServiceFile {
    pub(in crate::node::server_security) source: FileSource,
    /// The systemd unit, one the collector reads: of its fixed list or an
    /// ERPC unit.
    pub(in crate::node::server_security) unit: String,
    /// Encoded as the key search encodes its places.
    pub(in crate::node::server_security) path: String,
    /// `None` when the collector judged no mode: a path it does not look
    /// at (a pattern) or one it could not read.
    #[serde(rename = "type")]
    pub(in crate::node::server_security) kind: Option<FileType>,
    /// The permission bits of a file or directory.
    pub(in crate::node::server_security) mode: Option<u16>,
}

/// The collector's fixed list of units (`FIXED_UNITS`).
pub(in crate::node::server_security) const COLLECTOR_UNITS: [&str; 11] = [
    "ssh.service",
    "sshd.service",
    "redis-server.service",
    "valkey-server.service",
    "postgresql.service",
    "mariadb.service",
    "nginx.service",
    "apache2.service",
    "caddy.service",
    "docker.service",
    "fail2ban.service",
];

/// The units the collector reads: its fixed list, or
/// `erpc-(worker|waf|backup)-<1 to 64 of a-z, 0-9 and ->.service`.
pub(in crate::node::server_security) fn collector_unit(unit: &str) -> bool {
    if COLLECTOR_UNITS.contains(&unit) {
        return true;
    }
    ["erpc-worker-", "erpc-waf-", "erpc-backup-"]
        .into_iter()
        .filter_map(|prefix| unit.strip_prefix(prefix))
        .filter_map(|rest| rest.strip_suffix(".service"))
        .any(|name| {
            (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

impl ServiceFile {
    /// Who can read it, as the collector's counts judge a path: `None` when
    /// they count it unknown.
    pub(in crate::node::server_security) fn broad(&self) -> Option<bool> {
        match (self.kind, self.mode) {
            (Some(FileType::File | FileType::Directory), Some(mode)) => Some(mode & 0o077 != 0),
            _ => None,
        }
    }

    pub(in crate::node::server_security) fn valid(&self) -> bool {
        let typed = match (self.kind, self.mode) {
            (Some(FileType::File | FileType::Directory), Some(mode)) => mode <= 0o7777,
            (Some(FileType::Other) | None, None) => true,
            _ => false,
        };
        typed
            && collector_unit(&self.unit)
            && self.path.len() <= FILE_PATH_LIMIT
            && super::super::posture_keys::decode(&self.path).is_some()
    }
}
