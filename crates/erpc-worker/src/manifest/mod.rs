// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc.toml`: one app, how it is built and run, and where each of its
//! environments is deployed.
//!
//! The file is meant to be committed, so it never holds a secret value.
//! A secret is a reference to 1Password (`op://<vault-id>/<item-id>/<field>`),
//! to the OS keychain (`keychain:<service>/<account>`) or to erpc's
//! encrypted keystore on the operator's machine
//! (`keystore:<service>/<account>`); `erpc worker` reads the value when it
//! needs it and sends it to the server without writing it down there. The
//! trading key is the same, under `[wallet]`, and is the one secret that
//! never reaches a disk on the server either.
//!
//! The key is named by `[wallet]` and by nothing else. A setting reaches
//! the app in its environment and is read with nobody at a terminal; the
//! key is handed over on a pipe, and only for a person at one. So a
//! `[secrets]` line that names the entry `[wallet]` names, or an entry
//! filed as a key (a keychain or keystore account ending in `.wallet`), is
//! a problem with the file ([`Manifest::key_as_setting`]).
//!
//! What the file gets wrong is reported all at once, with where each
//! problem is, so a hand-edited file is fixed in one pass. Unknown keys are
//! refused: a misspelt `[firewal]` must not quietly mean "no firewall".

mod build_run;
mod env_spec;
mod line_spec;
mod param_scan;
mod policy;
mod refs;
#[cfg(test)]
mod tests;
mod token_scan;
mod validate;
mod validate_env;
mod value_scan;
mod waf_spec;

pub use build_run::{Build, DATABASE_URL, Health, REDIS_URL, Requirement, Run, Services, Target};
pub use env_spec::{
    Access, Backup, Env, EnvAccess, Firewall, Inventory, MAX_ACCESS_CAP_TOKENS, ResolvedAccess,
};
pub use line_spec::{Line, LineKind, Resource, ResourceKind, Start, StartOf};
pub use refs::{Chain, Deploy, SEAL_SERVICE, SecretRef, Wallet, is_key_account};
pub use value_scan::{Credential, carries_credential, credential_in};
pub use waf_spec::{OffOr, Waf};

use core::fmt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::waf::WafConfig;

/// The manifest's file name, at the app's root.
pub const FILE_NAME: &str = "erpc.toml";

/// The environment used when `--env` is not given.
pub const DEFAULT_ENV: &str = "default";

/// The largest manifest read. A real one is a few hundred bytes.
const MAX_BYTES: u64 = 256 * 1024;

/// The most addresses one firewall list holds, as the SSH allow list on an
/// ERPC VPS does.
pub(super) const MAX_ALLOW: usize = 16;

/// The whole of `erpc.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// The app's name. It names its service on every server.
    pub name: String,
    /// The chain it is written for.
    pub chain: Chain,
    /// The template it was made from: `<chain>/<template>@<version>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// How it is built.
    #[serde(default)]
    pub build: Build,
    /// How it is run.
    #[serde(default)]
    pub run: Run,
    /// The web application firewall in front of it, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<Waf>,
    /// Plain settings, given to the app as environment variables. They
    /// reach the server as they are written here.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    /// Secret settings, given to the app as environment variables, by
    /// reference.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, SecretRef>,
    /// The trading key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<Wallet>,
    /// What deploys share.
    #[serde(default)]
    pub deploy: Deploy,
    /// Local services the app needs on its server, which deploy installs.
    #[serde(default, skip_serializing_if = "Services::is_empty")]
    pub services: Services,
    /// Short-lived ERPC AI and RPC credentials minted on deploy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Access>,
    /// Where it is deployed, by environment name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, Env>,
}

/// Why a manifest could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The file could not be read.
    Read(String),
    /// The file is not TOML of the expected shape.
    Syntax(String),
    /// It parsed, and these are what is wrong with what it says.
    Invalid(Vec<String>),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(message) => f.write_str(message),
            Self::Syntax(message) => write!(f, "{FILE_NAME} is not valid: {message}"),
            Self::Invalid(problems) => {
                write!(f, "{FILE_NAME} has {} problem(s):", problems.len())?;
                for problem in problems {
                    write!(f, "\n  - {problem}")?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for ManifestError {}

impl Manifest {
    /// Parses and checks the text of an `erpc.toml`.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Syntax`] for TOML that does not have the expected
    /// shape, [`ManifestError::Invalid`] with every problem otherwise.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        let manifest: Self =
            toml::from_str(text).map_err(|e| ManifestError::Syntax(e.message().to_owned()))?;
        let problems = manifest.problems();
        if problems.is_empty() {
            Ok(manifest)
        } else {
            Err(ManifestError::Invalid(problems))
        }
    }

    /// Reads, parses and checks the `erpc.toml` at `path`.
    ///
    /// # Errors
    ///
    /// As [`Self::parse`], and [`ManifestError::Read`] when the file cannot
    /// be read or is far larger than a manifest is.
    pub fn load(path: &Path) -> Result<Self, ManifestError> {
        let read = |e: std::io::Error| {
            ManifestError::Read(format!("could not read {}: {e}", path.display()))
        };
        let size = std::fs::metadata(path).map_err(read)?.len();
        if size > MAX_BYTES {
            return Err(ManifestError::Read(format!(
                "{} is {size} bytes; a manifest is at most {MAX_BYTES}",
                path.display()
            )));
        }
        Self::parse(&std::fs::read_to_string(path).map_err(read)?)
    }

    /// The binary's name.
    #[must_use]
    pub fn bin(&self) -> &str {
        self.build.bin.as_deref().unwrap_or(&self.name)
    }

    /// The environment called `name`.
    ///
    /// # Errors
    ///
    /// A message naming the environments there are.
    pub fn env(&self, name: &str) -> Result<&Env, String> {
        self.env.get(name).ok_or_else(|| {
            if self.env.is_empty() {
                format!("{FILE_NAME} has no environments yet")
            } else {
                let known: Vec<&str> = self.env.keys().map(String::as_str).collect();
                format!(
                    "{FILE_NAME} has no [env.{name}]; it has {}",
                    known.join(", ")
                )
            }
        })
    }

    /// What names this app's service in environment `env` on a server:
    /// `<name>-<env>`. Two workers on one server differ in it.
    #[must_use]
    pub fn unit_id(&self, env: &str) -> String {
        format!("{}-{env}", self.name)
    }

    /// The config of this app's WAF in environment `env`, as `deploy`
    /// hands it to the server; none without `[waf]`.
    #[must_use]
    pub fn waf_config(&self, env: &str) -> Option<WafConfig> {
        let waf = self.waf.as_ref()?;
        // A checked manifest with `[waf]` has `run.port`.
        Some(waf.config(&self.unit_id(env), self.run.port?))
    }
}

/// Finds the `erpc.toml` that governs `start`: in it or the nearest
/// directory above it that has one, as Cargo finds `Cargo.toml`.
#[must_use]
pub fn locate(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .map(|dir| dir.join(FILE_NAME))
        .find(|candidate| candidate.is_file())
}

/// Lowercase letters, digits and single hyphens, starting with a letter,
/// not ending with a hyphen, at most `max` long: safe in a unit name, a
/// directory name and a Linux user name alike.
#[must_use]
pub fn is_slug(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Variable names the server sets itself, or that change how a program is
/// loaded, which an app's settings must not replace.
const RESERVED_NAMES: [&str; 8] = [
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "CREDENTIALS_DIRECTORY",
    "NOTIFY_SOCKET",
    "LISTEN_FDS",
    "LISTEN_PID",
];

/// Whether `name` may name a setting in `[vars]` or `[secrets]`.
///
/// # Errors
///
/// Why it may not.
pub fn check_setting_name(name: &str) -> Result<(), String> {
    check_env_name(name)
}

/// The most bytes a setting's value under `[vars]` has.
pub const MAX_VAR_VALUE: usize = 4096;

/// Whether `value` may be a setting's value under `[vars]`: one line, as
/// an environment file on the server holds it.
///
/// # Errors
///
/// Why it may not.
pub fn check_var_value(value: &str) -> Result<(), String> {
    if value.len() > MAX_VAR_VALUE || value.contains(['\n', '\r', '\0']) {
        return Err("a value is one line of at most 4096 bytes".to_owned());
    }
    Ok(())
}

pub(super) fn check_env_name(name: &str) -> Result<(), String> {
    let shaped = name
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && name.len() <= 128;
    if !shaped {
        return Err("a variable name is uppercase letters, digits and `_`".to_owned());
    }
    if name.starts_with("ERPC_WORKER_") {
        return Err("names starting with ERPC_WORKER_ are set by erpc itself".to_owned());
    }
    if name.starts_with("LD_") || RESERVED_NAMES.contains(&name) {
        return Err("this name is set by the server and cannot be replaced".to_owned());
    }
    Ok(())
}

/// Whether a setting's name says its value is a secret: what `check` warns
/// of in `[vars]`.
#[must_use]
pub fn looks_secret(name: &str) -> bool {
    [
        "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PRIVATE", "API_KEY", "APIKEY", "MNEMONIC", "SEED",
    ]
    .iter()
    .any(|word| name.contains(word))
}
