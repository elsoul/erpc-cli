// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Release `launch.json`, agent Unix-socket protocol messages, and loopback health probes.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{LAUNCH_FILE, LAUNCH_FORMAT};

/// `[run.health]`, as a release carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    /// A loopback URL that answers 2xx once the app is ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<String>,
    /// How long a start has to become healthy, in seconds.
    pub timeout_secs: u32,
}

/// `launch.json`: how the agent starts this release. Written by `deploy`
/// from `erpc.toml`; holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    /// [`LAUNCH_FORMAT`].
    pub format: u32,
    /// The binary's name in the release directory.
    pub bin: String,
    /// Arguments after it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Plain settings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    /// The secret settings the app needs, by name; their values come with
    /// [`Request::Unlock`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// The public key of the trading key the app needs, when it needs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey: Option<String>,
    /// How a start is judged healthy.
    pub health: Health,
    /// How many releases the server keeps, the live one included.
    pub keep_releases: u8,
}

impl Launch {
    /// The launch file for `m`'s releases in `env`: its settings without
    /// their secret values, with the endpoints of `env`'s data lines over
    /// them, the names of its secrets, and its wallet's public key.
    ///
    /// # Errors
    ///
    /// A message when the app has a wallet without a public key: the app
    /// checks the key it is handed against it (`ERPC_WORKER_PUBKEY`), as
    /// erpc does when it reads the key.
    pub fn for_app(
        m: &crate::manifest::Manifest,
        env: &crate::manifest::Env,
    ) -> Result<Self, String> {
        let access = m.resolve_access_for(env.access.as_ref());
        Self::for_app_with_access(m, env, access.as_ref())
    }

    /// [`Self::for_app`] with an explicit effective `[access]` policy (such
    /// as the stored account policy on a federated CI deploy).
    ///
    /// # Errors
    ///
    /// As [`Self::for_app`].
    pub fn for_app_with_access(
        m: &crate::manifest::Manifest,
        env: &crate::manifest::Env,
        access: Option<&crate::manifest::ResolvedAccess>,
    ) -> Result<Self, String> {
        let pubkey = match &m.wallet {
            Some(wallet) => Some(wallet.pubkey.clone().ok_or(
                "wallet.pubkey is not set in erpc.toml; the app checks the key it is handed \
                 against it, so a deploy needs it",
            )?),
            None => None,
        };
        let health = m.run.health.as_ref();
        let mut vars = m.vars.clone();
        for (name, url) in m.services.vars() {
            vars.entry(name.to_owned())
                .or_insert_with(|| url.to_owned());
        }
        for (name, endpoint) in env.line_vars() {
            vars.insert(name.to_owned(), endpoint.to_owned());
        }
        let mut secrets: std::collections::BTreeSet<String> = m.secrets.keys().cloned().collect();
        if let Some(access) = access {
            if access.ai {
                secrets.insert("ANTHROPIC_AUTH_TOKEN".to_owned());
                secrets.insert("ERPC_AI_TOKEN".to_owned());
                if !vars.contains_key("ANTHROPIC_BASE_URL") {
                    secrets.insert("ANTHROPIC_BASE_URL".to_owned());
                }
            }
            if access.rpc {
                secrets.insert("ERPC_API_KEY".to_owned());
                if !vars.contains_key("SOLANA_RPC_ENDPOINT") {
                    secrets.insert("SOLANA_RPC_ENDPOINT".to_owned());
                }
            }
        }
        Ok(Self {
            format: LAUNCH_FORMAT,
            bin: m.bin().to_owned(),
            args: m.run.args.clone(),
            vars,
            secrets: secrets.into_iter().collect(),
            pubkey,
            health: Health {
                http: health.and_then(|h| h.http.clone()),
                timeout_secs: health.map_or(30, |h| h.timeout_secs),
            },
            keep_releases: m.deploy.keep_releases,
        })
    }

    /// Parses `launch.json`, refusing another format.
    ///
    /// # Errors
    ///
    /// A message when the text is not a launch file this agent reads.
    pub fn parse(text: &str) -> Result<Self, String> {
        let launch: Self =
            serde_json::from_str(text).map_err(|e| format!("{LAUNCH_FILE} is not valid: {e}"))?;
        if launch.format != LAUNCH_FORMAT {
            return Err(format!(
                "{LAUNCH_FILE} is format {}, and this agent reads {LAUNCH_FORMAT}",
                launch.format
            ));
        }
        if !crate::release::is_inside(&launch.bin) || launch.bin.contains('/') {
            return Err(format!(
                "{LAUNCH_FILE}'s binary `{}` is not a file name",
                launch.bin
            ));
        }
        Ok(launch)
    }
}

/// What erpc asks the agent, one JSON object per line on its socket.
///
/// Never answered with a secret: no request returns the key or a secret
/// value, so a process that reaches the socket can stop the app at worst.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// How the worker is.
    Status {},
    /// The key and the secrets, held in memory from now on. Replaces any
    /// held already.
    Unlock {
        /// Secret settings by name.
        #[serde(default)]
        secrets: BTreeMap<String, zeroize::Zeroizing<String>>,
        /// The trading key, as the 64 numbers `solana-keygen` writes.
        #[serde(default)]
        key: Option<zeroize::Zeroizing<Vec<u8>>>,
    },
    /// Updates named secrets in memory (and optionally stages a trading key by
    /// public key) without discarding secrets or keys already held.
    PatchSecrets {
        /// Secret settings to set or replace.
        #[serde(default)]
        set: BTreeMap<String, zeroize::Zeroizing<String>>,
        /// Secret settings to remove.
        #[serde(default)]
        unset: Vec<String>,
        /// Optional trading key, as the 64 numbers `solana-keygen` writes,
        /// staged alongside any key already held until an `unlock` or `lock`
        /// replaces the held set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<zeroize::Zeroizing<Vec<u8>>>,
    },
    /// Forgets the key and the secrets, and stops the app.
    Lock {},
    /// Runs the app from `current`, and keeps it running.
    Start {},
    /// Stops the app, and keeps it stopped.
    Stop {},
    /// Stops the app and starts it again from `current`.
    Restart {},
}

/// The agent's answer about the worker.
///
/// The agent that runs is asked for this by the `ctl` of the agent that is
/// installed, and after an upgrade those are two versions until a deploy
/// restarts the agent: its setup waits for this answer first. So an older
/// agent's answer must stay readable: a field added here is optional
/// (`#[serde(default)]`), and none is renamed or removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// `locked`, `stopped`, `starting`, `running` or `waiting` (to restart
    /// after the app ended).
    pub state: String,
    /// Whether the app is up and answering its health check.
    pub healthy: bool,
    /// Whether it should be running.
    pub wanted: bool,
    /// Whether a key is held.
    pub key_held: bool,
    /// Base58 public keys of the trading keys held in memory (derived from the
    /// public half of each 64-byte Ed25519 keypair).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_pubkeys: Vec<String>,
    /// The secrets held, by name.
    pub secrets_held: Vec<String>,
    /// The release the app was started from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    /// The app's process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Seconds since the app started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_secs: Option<u64>,
    /// How many times the app was started again after ending.
    pub restarts: u32,
    /// How the app last ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<String>,
    /// Why it cannot run, when it cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Encodes `bytes` (such as the trailing 32-byte Ed25519 public half of a
/// 64-byte Solana keypair) in Bitcoin/Solana base58.
#[must_use]
pub fn base58_pubkey(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 2);
    for &byte in &bytes[zeros..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = u8::try_from(carry % 58).unwrap_or(0);
            carry /= 58;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 58).unwrap_or(0));
            carry /= 58;
        }
    }
    let mut out = "1".repeat(zeros);
    out.extend(
        digits
            .iter()
            .rev()
            .map(|&d| char::from(BASE58_ALPHABET[usize::from(d)])),
    );
    out
}

/// The agent's answer to a request. As with [`Status`], an older agent's
/// answer must stay readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    /// Whether the request was done.
    pub ok: bool,
    /// Why not, when not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The worker after the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
}

/// The parts of a health URL: the loopback address it names, its
/// authority as written and its path. `erpc.toml` allows only
/// `http://127.0.0.1:<port>/…`, `http://localhost:<port>/…` and
/// `http://[::1]:<port>/…` for a health check.
fn loopback(url: &str) -> Option<(std::net::SocketAddr, &str, &str)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
    let (host, port) = authority.rsplit_once(':')?;
    let host = match host {
        "localhost" => "127.0.0.1",
        other => other.trim_start_matches('[').trim_end_matches(']'),
    };
    let ip = host.parse::<std::net::IpAddr>().ok()?;
    if !ip.is_loopback() {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    Some((std::net::SocketAddr::new(ip, port), authority, path))
}

/// The loopback address a health URL is probed at, when it names one.
#[must_use]
pub fn health_address(url: &str) -> Option<std::net::SocketAddr> {
    loopback(url).map(|(address, _, _)| address)
}

/// Whether something already listens where `url` is probed. Asked before
/// an app is started: an answer then comes from another program, and the
/// health check would take that program's answer for the app's.
#[must_use]
pub fn listened_on(url: &str) -> Option<u16> {
    let address = health_address(url)?;
    TcpStream::connect_timeout(&address, Duration::from_millis(300))
        .ok()
        .map(|_| address.port())
}

/// What a start that was refused says when the app's port is not free:
/// `by` is the other worker on the server that listens there, when it is
/// one. [`taken_port`] reads the port back, for a hint in the reader's
/// language.
#[must_use]
pub fn port_taken(port: u16, by: Option<&str>) -> String {
    match by {
        Some(worker) => {
            format!("port {port} is taken: {worker} on this server listens there")
        }
        None => format!("port {port} is taken: another program on this server listens there"),
    }
}

/// The port a refusal worded by [`port_taken`] names.
#[must_use]
pub fn taken_port(refusal: &str) -> Option<u16> {
    let (port, _) = refusal.strip_prefix("port ")?.split_once(" is taken: ")?;
    port.parse().ok()
}

/// Whether a loopback URL answers 2xx. This speaks just enough HTTP for
/// the health checks `erpc.toml` allows.
#[must_use]
pub fn probe(url: &str) -> bool {
    let Some((address, authority, path)) = loopback(url) else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let request = format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut head = [0_u8; 32];
    let Ok(n) = stream.read(&mut head) else {
        return false;
    };
    let line = String::from_utf8_lossy(&head[..n]);
    line.split_whitespace()
        .nth(1)
        .is_some_and(|code| code.starts_with('2') && code.len() == 3)
}
