// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Closed, bounded reports from the fixed node-local collector.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

const MAX_ROWS: usize = 128;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Coverage {
    Complete,
    Partial,
    Unknown,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(super) enum Service {
    Container,
    Dns,
    ErpcWorker,
    Mysql,
    Postgresql,
    Redis,
    Solana,
    Ssh,
    TimeSync,
    Unclassified,
    Unknown,
    Valkey,
    Web,
}

impl Service {
    pub(super) fn label(self) -> String {
        match self {
            Self::Container => t!("node_check.category_container"),
            Self::Dns => "DNS".into(),
            Self::ErpcWorker => "ERPC Worker".into(),
            Self::Mysql => "MySQL / MariaDB".into(),
            Self::Postgresql => "PostgreSQL".into(),
            Self::Redis => "Redis".into(),
            Self::Solana => "Solana".into(),
            Self::Ssh => "SSH".into(),
            Self::TimeSync => t!("node_check.category_time"),
            Self::Unclassified => t!("node_check.category_unclassified"),
            Self::Unknown => t!("node_check.unknown"),
            Self::Valkey => "Valkey".into(),
            Self::Web => t!("node_check.category_web"),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Port {
    pub(super) port: u16,
    pub(super) services: Vec<Service>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PortGroups {
    pub(super) coverage: Coverage,
    pub(super) wildcard: Vec<Port>,
    pub(super) interface: Vec<Port>,
    pub(super) loopback: Vec<Port>,
}

impl PortGroups {
    fn groups(&self) -> [&[Port]; 3] {
        [&self.wildcard, &self.interface, &self.loopback]
    }

    fn count(&self) -> usize {
        self.groups().into_iter().map(<[Port]>::len).sum()
    }

    fn valid(&self) -> bool {
        (self.coverage != Coverage::Unknown || self.count() == 0)
            && self.groups().iter().all(|group| {
                group.windows(2).all(|pair| pair[0].port < pair[1].port)
                    && group.iter().all(|port| {
                        port.port != 0
                            && !port.services.is_empty()
                            && port.services.len() <= 13
                            && port.services.windows(2).all(|pair| pair[0] < pair[1])
                    })
            })
    }

    fn fact(&self, truncated: bool) -> &'static str {
        if !self.wildcard.is_empty() || !self.interface.is_empty() {
            "non_loopback_observed"
        } else if truncated || self.coverage != Coverage::Complete {
            "unknown"
        } else if self.loopback.is_empty() {
            "none_observed"
        } else {
            "loopback_only"
        }
    }

    fn describe(&self, text: &mut String, protocol: &str) {
        let coverage = match self.coverage {
            Coverage::Complete => t!("node_check.coverage_complete"),
            Coverage::Partial => t!("node_check.coverage_partial"),
            Coverage::Unknown => t!("node_check.unknown"),
        };
        let _ = writeln!(text, "{protocol} ({coverage})");
        for (scope, ports) in [
            (t!("node_check.bind_wildcard"), &self.wildcard),
            (t!("node_check.bind_interface"), &self.interface),
            (t!("node_check.bind_loopback"), &self.loopback),
        ] {
            if ports.is_empty() {
                continue;
            }
            let labels = ports
                .iter()
                .map(|entry| {
                    let services = entry
                        .services
                        .iter()
                        .map(|service| service.label())
                        .collect::<Vec<_>>();
                    format!("{} ({})", entry.port, services.join(" / "))
                })
                .collect::<Vec<_>>();
            let _ = writeln!(text, "  {scope} · {}", labels.join(", "));
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ports {
    pub(super) tcp: PortGroups,
    pub(super) udp: PortGroups,
    pub(super) truncated: bool,
}

impl Ports {
    pub(super) fn valid(&self) -> bool {
        self.tcp.count() + self.udp.count() <= MAX_ROWS && self.tcp.valid() && self.udp.valid()
    }

    pub(super) fn facts(&self) -> (&'static str, &'static str) {
        (self.tcp.fact(self.truncated), self.udp.fact(self.truncated))
    }

    pub(super) fn category_facts(&self) -> (&'static str, &'static str) {
        let protocols = [&self.tcp, &self.udp];
        let services = protocols
            .iter()
            .flat_map(|protocol| protocol.groups())
            .flatten()
            .flat_map(|port| &port.services);
        let incomplete = self.truncated
            || protocols
                .iter()
                .any(|protocol| protocol.coverage != Coverage::Complete)
            || services.clone().any(|service| *service == Service::Unknown);
        let contains_redis_family = |ports: &[Port]| {
            ports.iter().any(|port| {
                port.services
                    .iter()
                    .any(|service| matches!(service, Service::Redis | Service::Valkey))
            })
        };
        let redis = if protocols.iter().any(|protocol| {
            contains_redis_family(&protocol.interface) || contains_redis_family(&protocol.wildcard)
        }) {
            "non_loopback_observed"
        } else if incomplete {
            "unknown"
        } else if protocols
            .iter()
            .any(|protocol| contains_redis_family(&protocol.loopback))
        {
            "loopback_only"
        } else {
            "none_observed"
        };
        let daemon = if services
            .clone()
            .any(|service| *service == Service::Unclassified)
        {
            "unclassified_observed"
        } else if incomplete {
            "unknown"
        } else {
            "none_in_observed"
        };
        (redis, daemon)
    }

    pub(super) fn describe(&self, text: &mut String) {
        self.tcp.describe(text, "TCP");
        self.udp.describe(text, "UDP");
        if self.truncated {
            let _ = writeln!(text, "{}", t!("node_check.remote_truncated"));
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Switch {
    Enabled,
    Disabled,
    Unknown,
}

impl Switch {
    pub(super) fn billing_fact(self) -> Self {
        // The on-disk default evaluation can surface a concern, but it
        // cannot establish that the running daemon disabled a method.
        match self {
            Self::Enabled => Self::Enabled,
            Self::Disabled | Self::Unknown => Self::Unknown,
        }
    }

    fn label(self) -> String {
        match self {
            Self::Enabled => t!("node_check.setting_enabled"),
            Self::Disabled => t!("node_check.setting_disabled"),
            Self::Unknown => t!("node_check.unknown"),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ssh {
    source: SshSource,
    pub(super) password: Switch,
    pub(super) keyboard_interactive: Switch,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SshSource {
    DefaultConfigForConnection,
}

#[path = "posture_details/operations.rs"]
mod operations;
#[path = "posture_details/setup.rs"]
mod setup;

pub(super) use operations::{UpdateStatus, Updates};
#[cfg(test)]
pub(super) use setup::{COLLECTOR_UNITS, FILE_PATH_LIMIT, FILES_BUDGET, FILES_SHOWN};
pub(super) use setup::{
    FileSource, FileType, Firewall, FirewallEvidence, Jail, Metadata, MetadataCoverage, ServiceFile,
};
