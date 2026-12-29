// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `[build]`, `[run]`, `[run.health]`, and `[services]` manifest sections.

use core::fmt;

use serde::{Deserialize, Serialize};

/// The platform a deploy builds for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Target {
    /// 64-bit x86 Linux with glibc: every ERPC VPS and most bare metal.
    #[default]
    #[serde(rename = "x86_64-unknown-linux-gnu")]
    X86_64Gnu,
    /// 64-bit x86 Linux, statically linked.
    #[serde(rename = "x86_64-unknown-linux-musl")]
    X86_64Musl,
    /// 64-bit Arm Linux with glibc.
    #[serde(rename = "aarch64-unknown-linux-gnu")]
    Aarch64Gnu,
    /// 64-bit Arm Linux, statically linked.
    #[serde(rename = "aarch64-unknown-linux-musl")]
    Aarch64Musl,
}

impl Target {
    /// The Rust target triple.
    #[must_use]
    pub const fn triple(self) -> &'static str {
        match self {
            Self::X86_64Gnu => "x86_64-unknown-linux-gnu",
            Self::X86_64Musl => "x86_64-unknown-linux-musl",
            Self::Aarch64Gnu => "aarch64-unknown-linux-gnu",
            Self::Aarch64Musl => "aarch64-unknown-linux-musl",
        }
    }
}

/// `[build]`: how the app is built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    /// The build command, as words, run in the app's directory.
    #[serde(default = "default_command")]
    pub command: Vec<String>,
    /// The binary's name, as Cargo builds it. Default: the app's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<String>,
    /// The platform `deploy` builds for. `run` builds for this machine.
    #[serde(default)]
    pub target: Target,
    /// A binary already built for `target`, by any toolchain: its path
    /// inside the app. `build` and `deploy` ship it as it is instead of
    /// running `command`, so an app need not be written in Rust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prebuilt: Option<String>,
}

impl Default for Build {
    fn default() -> Self {
        Self {
            command: default_command(),
            bin: None,
            target: Target::default(),
            prebuilt: None,
        }
    }
}

pub(super) fn default_command() -> Vec<String> {
    ["cargo", "build", "--release"]
        .map(ToOwned::to_owned)
        .to_vec()
}

/// One entry of `run.requires`: a setting, or a set of settings of which
/// one is enough. The first of a set is the one erpc suggests setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Requirement {
    /// A setting that has to be set.
    One(String),
    /// Settings of which one has to be set; the first is the one to suggest.
    AnyOf(Vec<String>),
}

impl Requirement {
    /// The names, one or more.
    #[must_use]
    pub fn names(&self) -> &[String] {
        match self {
            Self::One(name) => core::slice::from_ref(name),
            Self::AnyOf(names) => names,
        }
    }

    /// The name to suggest: the only one, or the first of the set.
    #[must_use]
    pub fn first(&self) -> &str {
        self.names().first().map_or("", String::as_str)
    }

    /// Whether `is_set` holds for any of the names.
    pub fn met(&self, mut is_set: impl FnMut(&str) -> bool) -> bool {
        self.names().iter().any(|n| is_set(n))
    }
}

impl fmt::Display for Requirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.names().join(" or "))
    }
}

/// `[run]`: how the app is started, wherever it runs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    /// Arguments after the binary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Files, relative to the app's root, shipped with every release and
    /// found beside the binary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Settings the app cannot start without: a name, or a set of names of
    /// which one is enough (`["ERPC_API_KEY", "SOLANA_RPC_ENDPOINT"]`).
    /// `check` says which are not set; `run` and `deploy` refuse until they
    /// are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<Requirement>,
    /// The TCP port the app listens on, which `firewall.app_allow` opens on
    /// its server. Without it the app is reached from nowhere outside. With
    /// `[waf]` it is where the WAF forwards to, on loopback, and it is the
    /// WAF's port that is opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// How a fresh start is judged healthy. Without it: still running
    /// after the default number of seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Health>,
}

/// `[run.health]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    /// A loopback URL that answers 2xx once the app is ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<String>,
    /// How long a start has to become healthy, in seconds.
    #[serde(default = "default_health_timeout")]
    pub timeout_secs: u32,
}

const fn default_health_timeout() -> u32 {
    30
}

/// `[services]`: what the app needs running beside it on its server. A
/// deploy installs and starts each one, and gives the app its address
/// unless `[vars]` sets it: Redis for what is kept a while (a cache, a
/// ban list, recent trades), PostgreSQL for what must last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Services {
    /// Redis on 127.0.0.1:6379, as `REDIS_URL`.
    #[serde(default)]
    pub redis: bool,
    /// PostgreSQL over its local socket, with a role and database for the
    /// worker and no password, as `DATABASE_URL`.
    #[serde(default)]
    pub postgres: bool,
}

/// The `REDIS_URL` a deploy gives an app with `services.redis`.
pub const REDIS_URL: &str = "redis://127.0.0.1:6379/";
/// The `DATABASE_URL` a deploy gives an app with `services.postgres`: the
/// local socket, and the role and database named after the user the app
/// runs as.
pub const DATABASE_URL: &str = "postgresql:///?host=/var/run/postgresql";

impl Services {
    /// Whether nothing is asked for.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.redis && !self.postgres
    }

    /// Each service asked for, by the name it has here, with the setting
    /// it gives the app.
    #[must_use]
    pub fn provided(&self) -> Vec<(&'static str, &'static str)> {
        let mut out = Vec::new();
        if self.redis {
            out.push(("redis", "REDIS_URL"));
        }
        if self.postgres {
            out.push(("postgres", "DATABASE_URL"));
        }
        out
    }

    /// The settings these give the app.
    #[must_use]
    pub fn vars(&self) -> Vec<(&'static str, &'static str)> {
        let mut out = Vec::new();
        if self.redis {
            out.push(("REDIS_URL", REDIS_URL));
        }
        if self.postgres {
            out.push(("DATABASE_URL", DATABASE_URL));
        }
        out
    }
}
