// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The verbs that act on a deployed worker: `status`, `logs`, `start`,
//! `stop`, `restart`, `rollback`, `releases` and `delete`, each one SSH
//! connection to the server `[env.<name>]` names, pinned to its host key,
//! running the agent's `ctl` ([`erpc_worker::server`]).
//!
//! `start` and `restart` hand the key and the secrets over first when the
//! worker is locked: after a reboot, or a restart of its agent, the server
//! holds neither.

use std::path::{Path, PathBuf};

use erpc_api::worker::access::{AccessTarget, IssuedAccess};
use erpc_api::worker::{self as account, AccessPolicy, EnvDetail, WorkerError};
use erpc_ssh::worker::{Command as Worker, ReleaseId, UnitId, Verb};
use erpc_ssh::{HostKey, RemoteCommand, Session, Stream, Target};
use erpc_worker::manifest::{Env, Line, Manifest, ResolvedAccess, Resource, ResourceKind};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::node::common::{Say, go_ahead};
use crate::worker::account::{Account, Kept};
use crate::worker::secrets;
use crate::worker::vps::OnAccount;
use crate::worker::{App, load_env};

pub(crate) fn failed(message: impl Into<String>) -> CliError {
    CliError::new(Code::Failed, message)
}

/// The SSH target `env` names, with the user's key.
pub(crate) fn target(app: &App, env: &Env) -> Result<Target, CliError> {
    let env_name = &app.env;
    let scope = app.scope();
    let host = env.host.clone().ok_or_else(|| {
        failed(match &env.inventory {
            Some(i) => t!(
                "worker_remote.target.none_in_vault",
                env = env_name,
                vault = i.vault,
                command = format!("erpc worker deploy{scope}")
            ),
            None => t!(
                "worker_remote.target.no_host",
                env = env_name,
                command = format!("erpc worker deploy{scope}")
            ),
        })
    })?;
    let host_key = env
        .host_key
        .as_deref()
        .ok_or_else(|| failed(t!("worker_remote.target.no_host_key", env = env_name)))
        .and_then(|k| HostKey::parse(k).map_err(|e| failed(e.to_string())))?;
    let identity = crate::ai::vps_access::login_identity().map_err(failed)?;
    Ok(Target {
        host,
        port: env.ssh_port(),
        user: env.ssh_user.clone().unwrap_or_else(|| "root".to_owned()),
        host_key,
        identity,
    })
}

pub(crate) fn open(target: &Target) -> Result<Session, CliError> {
    Session::open(target).map_err(|e| CliError::new(Code::Network, e.to_string()))
}

/// Text a server sent, as a terminal may be given it: a control character
/// other than a line break or a tab, and a character that reorders the
/// text around it, become `?` ([`crate::storage::clean`]). A server is not
/// this machine: what runs there, an app or a proxy that faces the
/// network, may have put an escape sequence in what it says.
pub(crate) fn shown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for piece in text.split_inclusive(['\n', '\t']) {
        let (body, end) = match piece.char_indices().next_back() {
            Some((at, '\n' | '\t')) => piece.split_at(at),
            _ => (piece, ""),
        };
        out.push_str(&crate::storage::clean(body));
        out.push_str(end);
    }
    out
}

/// Every string in an agent's answer, the names of its fields among them,
/// as [`shown`] has it: what is printed from the answer, as text or as
/// `--json`, is then nothing a terminal acts on, whatever the server sent.
fn plain(value: &mut Value) {
    match value {
        Value::String(text) => *text = shown(text),
        Value::Array(items) => items.iter_mut().for_each(plain),
        Value::Object(fields) => {
            for (name, mut value) in core::mem::take(fields) {
                plain(&mut value);
                fields.insert(shown(&name), value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The answer in what `ctl` printed: its last line that is a JSON object,
/// with every string made safe to show ([`plain`]).
pub(crate) fn answer(stdout: &[u8]) -> Result<Value, CliError> {
    let text = String::from_utf8_lossy(stdout);
    let line = text
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .unwrap_or_default();
    let mut answer: Value = serde_json::from_str(line).map_err(|_| {
        failed(t!(
            "worker_remote.agent.unreadable",
            answer = shown(text.trim())
        ))
    })?;
    plain(&mut answer);
    Ok(answer)
}

/// Runs `ctl <verb>` and returns its answer. An answer with `ok: false`
/// is returned too, for the caller to read; only a broken one is an error.
pub(crate) fn ctl(
    session: &Session,
    id: &UnitId,
    verb: Verb,
    stdin: Option<&[u8]>,
) -> Result<Value, CliError> {
    let out = session
        .run(
            &RemoteCommand::Worker(Worker::Ctl {
                id: id.clone(),
                verb,
            }),
            stdin,
        )
        .map_err(|e| failed(t!("worker_remote.agent.unreachable", error = e)))?;
    answer(&out.stdout)
}

/// [`ctl`], with an answer that says it failed made an error.
pub(crate) fn ctl_ok(
    session: &Session,
    id: &UnitId,
    verb: Verb,
    stdin: Option<&[u8]>,
) -> Result<Value, CliError> {
    let answer = ctl(session, id, verb, stdin)?;
    if answer["ok"].as_bool() == Some(false) {
        return Err(refusal(&answer));
    }
    Ok(answer)
}

/// An answer that says it failed, as an error: the agent's own words for
/// why and, when the app's port is not free, what to change
/// ([`port_hint`]).
pub(crate) fn refusal(answer: &Value) -> CliError {
    let why = answer["error"]
        .as_str()
        .map_or_else(|| t!("worker_remote.agent.refused"), str::to_owned);
    match port_hint(&why) {
        Some(hint) => failed(why).hint(hint),
        None => failed(why),
    }
}

/// Outcome of one `ctl` command over SSH, distinguishing a parsed JSON
/// response (`ok: true` or `ok: false`) from an uncertain SSH transport or
/// unreadable-output failure.
pub(crate) enum CtlCallResult {
    /// `ctl` ran and returned a parsed JSON answer.
    Answered(Value),
    /// SSH dropped or `ctl` output was unreadable (delivery uncertain).
    Transport(CliError),
}

/// Runs `ctl <verb>` and classifies whether a parsed JSON reply was received
/// or the transport failed cleanly/uncertainly.
pub(crate) fn ctl_call(
    session: &Session,
    id: &UnitId,
    verb: Verb,
    stdin: Option<&[u8]>,
) -> CtlCallResult {
    match ctl(session, id, verb, stdin) {
        Ok(answer) => CtlCallResult::Answered(answer),
        Err(e) => CtlCallResult::Transport(e),
    }
}

/// What to change, when the agent refused a start because the app's port
/// is not free on the server: the agent names the port and who has it,
/// and this says where the app's own port is set.
pub(crate) fn port_hint(refusal: &str) -> Option<String> {
    erpc_worker::server::taken_port(refusal).map(|port| t!("worker_remote.agent.port_taken", port))
}

/// The five environment variable names managed by `[access]`.
pub(crate) const ACCESS_SECRET_KEYS: [&str; 5] = [
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ERPC_AI_TOKEN",
    "ERPC_API_KEY",
    "SOLANA_RPC_ENDPOINT",
];

/// Local `[secrets]` and `[wallet]` read on this machine before any remote
/// credential is minted or any running agent is restarted.
pub(crate) struct LocalSecrets {
    quoted_secrets: Vec<(String, Zeroizing<String>)>,
    keypair: Option<erpc_chain_solana::identity::Keypair>,
}

#[cfg(test)]
impl LocalSecrets {
    pub(crate) fn with_entries(
        entries: &[(&str, &str)],
        keypair: Option<erpc_chain_solana::identity::Keypair>,
    ) -> Self {
        let quoted_secrets = entries
            .iter()
            .map(|(k, v)| (serde_json::to_string(k).expect("key json"), json_string(v)))
            .collect();
        Self {
            quoted_secrets,
            keypair,
        }
    }
}

/// Reads all `[secrets]` and `[wallet]` referenced by `m` from their local
/// stores.
pub(crate) fn read_local_secrets(m: &Manifest) -> Result<LocalSecrets, CliError> {
    let mut quoted_secrets: Vec<(String, Zeroizing<String>)> = Vec::new();
    for (name, reference) in &m.secrets {
        let value = secrets::read(reference).map_err(failed)?;
        let quoted = json_string(&value);
        let name = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_secrets.push((name, quoted));
    }
    let keypair = match &m.wallet {
        Some(wallet) => {
            Some(secrets::read_key(&wallet.source, wallet.pubkey.as_deref()).map_err(failed)?)
        }
        None => None,
    };
    Ok(LocalSecrets {
        quoted_secrets,
        keypair,
    })
}

/// Encodes an `unlock` request from already-read `local` secrets and any
/// `extra` `[access]` secrets into one pre-sized wiped buffer that never
/// reallocates.
pub(crate) fn encode_unlock_request(
    local: &LocalSecrets,
    extra: &[(String, Zeroizing<String>)],
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    use core::fmt::Write as _;
    let mut quoted_extra: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(extra.len());
    for (name, value) in extra {
        let key = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_extra.push((key, json_string(value)));
    }
    let size = 64
        + local
            .quoted_secrets
            .iter()
            .chain(quoted_extra.iter())
            .map(|(n, v)| n.len() + v.len() + 2)
            .sum::<usize>()
        + local
            .keypair
            .as_ref()
            .map_or(4, |k| k.bytes().len() * 4 + 2);
    let mut line = Zeroizing::new(String::with_capacity(size));
    line.push_str("{\"op\":\"unlock\",\"secrets\":{");
    for (i, (name, quoted)) in local
        .quoted_secrets
        .iter()
        .chain(quoted_extra.iter())
        .enumerate()
    {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
        line.push(':');
        line.push_str(quoted);
    }
    line.push_str("},\"key\":");
    match &local.keypair {
        Some(keypair) => {
            line.push('[');
            for (i, b) in keypair.bytes().iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                let _ = write!(line, "{b}");
            }
            line.push(']');
        }
        None => line.push_str("null"),
    }
    line.push_str("}\n");
    debug_assert!(line.len() <= size, "the unlock buffer was sized too small");
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    out.extend_from_slice(line.as_bytes());
    Ok(out)
}

/// The unlock request: the secrets read from their stores and the key,
/// as one JSON line in a buffer that is wiped. Built around the values
/// rather than through a serializer, and in a buffer sized for all of it
/// before anything goes in: a buffer that grows leaves the copy it grew
/// from behind, unwiped.
pub(crate) fn unlock_request(m: &Manifest) -> Result<Zeroizing<Vec<u8>>, CliError> {
    unlock_request_with_extra(m, &[])
}

/// [`unlock_request`] merged with `extra` minted `[access]` secrets.
pub(crate) fn unlock_request_with_extra(
    m: &Manifest,
    extra: &[(String, Zeroizing<String>)],
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let local = read_local_secrets(m)?;
    encode_unlock_request(&local, extra)
}

/// Encodes a `patch-secrets` request in one pre-sized wiped buffer that never
/// reallocates.
pub(crate) fn patch_secrets_request(
    set: &[(String, Zeroizing<String>)],
    unset: &[&str],
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut quoted_set: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(set.len());
    for (name, value) in set {
        let key = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_set.push((key, json_string(value)));
    }
    let mut quoted_unset: Vec<String> = Vec::with_capacity(unset.len());
    for name in unset {
        quoted_unset.push(serde_json::to_string(name).map_err(|e| failed(e.to_string()))?);
    }
    let size = 64
        + quoted_set
            .iter()
            .map(|(n, v)| n.len() + v.len() + 2)
            .sum::<usize>()
        + quoted_unset.iter().map(|n| n.len() + 1).sum::<usize>();
    let mut line = Zeroizing::new(String::with_capacity(size));
    line.push_str("{\"op\":\"patch-secrets\",\"set\":{");
    for (i, (name, quoted)) in quoted_set.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
        line.push(':');
        line.push_str(quoted);
    }
    line.push_str("},\"unset\":[");
    for (i, name) in quoted_unset.iter().enumerate() {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
    }
    line.push_str("]}\n");
    debug_assert!(
        line.len() <= size,
        "the patch-secrets buffer was sized too small"
    );
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    out.extend_from_slice(line.as_bytes());
    Ok(out)
}

/// Encodes a `patch-secrets` request combining already-read `local` `[secrets]`
/// (plus any local `[wallet]` keypair) and `extra` `[access]` secrets with
/// `unset: []` (preserving existing agent RAM secrets and keys during
/// pre-activation health checks), or `None` when all three are empty.
pub(crate) fn encode_patch_with_local(
    local: &LocalSecrets,
    extra: &[(String, Zeroizing<String>)],
) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    use core::fmt::Write as _;
    if local.quoted_secrets.is_empty() && extra.is_empty() && local.keypair.is_none() {
        return Ok(None);
    }
    let mut quoted_extra: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(extra.len());
    for (name, value) in extra {
        let key = serde_json::to_string(name).map_err(|e| failed(e.to_string()))?;
        quoted_extra.push((key, json_string(value)));
    }
    let size = 64
        + local
            .quoted_secrets
            .iter()
            .chain(quoted_extra.iter())
            .map(|(n, v)| n.len() + v.len() + 2)
            .sum::<usize>()
        + local
            .keypair
            .as_ref()
            .map_or(0, |k| k.bytes().len() * 4 + 16);
    let mut line = Zeroizing::new(String::with_capacity(size));
    line.push_str("{\"op\":\"patch-secrets\",\"set\":{");
    for (i, (name, quoted)) in local
        .quoted_secrets
        .iter()
        .chain(quoted_extra.iter())
        .enumerate()
    {
        if i > 0 {
            line.push(',');
        }
        line.push_str(name);
        line.push(':');
        line.push_str(quoted);
    }
    match &local.keypair {
        Some(keypair) => {
            line.push_str("},\"unset\":[],\"key\":[");
            for (i, b) in keypair.bytes().iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                let _ = write!(line, "{b}");
            }
            line.push_str("]}\n");
        }
        None => line.push_str("},\"unset\":[]}\n"),
    }
    debug_assert!(
        line.len() <= size,
        "the patch-secrets buffer was sized too small"
    );
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    out.extend_from_slice(line.as_bytes());
    Ok(Some(out))
}

/// Computes `(set, unset)` secret pairs for `issued` against `m.secrets`
/// (whose operator-managed keys are never removed or overwritten).
///
/// `ANTHROPIC_BASE_URL` and `SOLANA_RPC_ENDPOINT` are always emitted into `set`
/// when their capability is enabled (unless managed in `m.secrets`): per-release
/// `[vars]` overrides take precedence via `Launch.vars` / `Launch.secrets`,
/// keeping the minted default in agent RAM for rollback to an earlier release.
pub(crate) fn issued_access_secrets(
    m: &Manifest,
    issued: Option<&IssuedAccess>,
) -> (Vec<(String, Zeroizing<String>)>, Vec<&'static str>) {
    let retain_non_user = |keys: &[&'static str]| -> Vec<&'static str> {
        keys.iter()
            .copied()
            .filter(|k| !m.secrets.contains_key(*k))
            .collect()
    };
    let Some(issued) = issued else {
        return (Vec::new(), retain_non_user(&ACCESS_SECRET_KEYS));
    };
    let mut set = Vec::new();
    let mut unset = Vec::new();
    match &issued.ai {
        Some(ai) => {
            if !m.secrets.contains_key("ANTHROPIC_AUTH_TOKEN") {
                set.push(("ANTHROPIC_AUTH_TOKEN".to_owned(), ai.token.clone()));
            }
            if !m.secrets.contains_key("ERPC_AI_TOKEN") {
                set.push(("ERPC_AI_TOKEN".to_owned(), ai.token.clone()));
            }
            if !m.secrets.contains_key("ANTHROPIC_BASE_URL") {
                set.push((
                    "ANTHROPIC_BASE_URL".to_owned(),
                    Zeroizing::new(ai.base_url.clone()),
                ));
            }
        }
        None => {
            unset.extend([
                "ANTHROPIC_AUTH_TOKEN",
                "ERPC_AI_TOKEN",
                "ANTHROPIC_BASE_URL",
            ]);
        }
    }
    match &issued.rpc {
        Some(rpc) => {
            if !m.secrets.contains_key("ERPC_API_KEY") {
                set.push(("ERPC_API_KEY".to_owned(), rpc.api_key.clone()));
            }
            if !m.secrets.contains_key("SOLANA_RPC_ENDPOINT") {
                set.push((
                    "SOLANA_RPC_ENDPOINT".to_owned(),
                    rpc.solana_rpc_endpoint.clone(),
                ));
            }
        }
        None => {
            unset.extend(["ERPC_API_KEY", "SOLANA_RPC_ENDPOINT"]);
        }
    }
    unset.retain(|k| !m.secrets.contains_key(*k));
    (set, unset)
}

/// Resolves [`AccessTarget`] from `record`: `AccessTarget::Server` when an
/// active server is attached, else `AccessTarget::SelfHosted`.
pub(crate) fn access_target(record: &EnvDetail) -> AccessTarget {
    match record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active)
    {
        Some(server) => AccessTarget::Server {
            server_id: server.id.clone(),
        },
        None => AccessTarget::SelfHosted,
    }
}

/// Converts a stored [`AccessPolicy`] into an effective [`ResolvedAccess`].
pub(crate) fn resolved_of_policy(policy: &AccessPolicy) -> Option<ResolvedAccess> {
    if !policy.ai && !policy.rpc {
        return None;
    }
    Some(ResolvedAccess {
        ai: policy.ai,
        ai_monthly_cap_tokens: if policy.ai {
            policy.ai_monthly_cap_tokens
        } else {
            None
        },
        rpc: policy.rpc,
    })
}

/// Mints `[access]` credentials, retrying `WorkerDeployInProgress` and
/// `RateLimited` up to 3 attempts using `retry_after()`.
pub(crate) async fn issue_access_waiting(
    api: &impl Account,
    app: &App,
    name: &str,
    target: &AccessTarget,
) -> Result<IssuedAccess, CliError> {
    const TRIES: u32 = 3;
    let mut tries = 0;
    loop {
        tries += 1;
        match api.issue_access(name, &app.env, target).await {
            Ok(issued) => return Ok(issued),
            Err(WorkerError::Refused(r))
                if matches!(
                    r.code,
                    Some(account::Code::WorkerDeployInProgress | account::Code::RateLimited)
                ) && tries < TRIES =>
            {
                let wait = r.retry_after().unwrap_or(6).min(30);
                if wait > 0 {
                    tokio::time::sleep(core::time::Duration::from_secs(wait)).await;
                }
            }
            Err(e) => return Err(crate::worker::account::worker_error(name, app, &e)),
        }
    }
}

/// Whether the running `erpc-worker-agent` already holds the operator's
/// `[wallet]` key matching `wallet.pubkey` (if any) and every user-defined
/// `[secrets]` entry in `m`.
pub(crate) fn agent_holds_user_secrets(m: &Manifest, status: &Value) -> bool {
    if status.get("ok").and_then(Value::as_bool) == Some(false) || !status["agent"].is_object() {
        return false;
    }
    if let Some(wallet) = &m.wallet {
        let Some(expected_pk) = wallet.pubkey.as_deref() else {
            return false;
        };
        let holds_pk = status["agent"]["held_pubkeys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|pk| pk == expected_pk);
        if !holds_pk {
            return false;
        }
    }
    let held: std::collections::BTreeSet<&str> = status["agent"]["secrets_held"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    m.secrets.keys().all(|name| held.contains(name.as_str()))
}

/// Whether `status` indicates the worker is locked for `m` and `access`
/// (missing its trading key, any user `[secrets]` entry, or any required
/// `[access]` secret).
pub(crate) fn status_is_locked(
    m: &Manifest,
    access: Option<&ResolvedAccess>,
    status: &Value,
) -> bool {
    if status.get("ok").and_then(Value::as_bool) == Some(false) || !status["agent"].is_object() {
        return true;
    }
    if status["agent"]["state"].as_str() == Some("locked") {
        return true;
    }
    if !agent_holds_user_secrets(m, status) {
        return true;
    }
    let held: std::collections::BTreeSet<&str> = status["agent"]["secrets_held"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if let Some(access) = access {
        if access.ai && (!held.contains("ANTHROPIC_AUTH_TOKEN") || !held.contains("ERPC_AI_TOKEN"))
        {
            return true;
        }
        if access.rpc && !held.contains("ERPC_API_KEY") {
            return true;
        }
    }
    false
}

/// `value` as a JSON string, in a buffer sized for the longest it can be
/// (every character escaped as `\u00XX`), so that it never grows and
/// leaves an unwiped copy behind.
fn json_string(value: &str) -> Zeroizing<String> {
    use core::fmt::Write as _;
    let mut out = Zeroizing::new(String::with_capacity(value.len() * 6 + 2));
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The app and environment, the worker's id, and a session to its server.
pub(crate) fn reach(
    app: &App,
    kept: Option<&Kept>,
) -> Result<(Manifest, UnitId, Session), CliError> {
    reach_with(app, kept, |app, env| open(&target(app, env)?))
}

/// [`reach`], with `connect` opening the session to the server of the
/// environment it is given. An environment kept in the account (`kept`)
/// is the account's, and `erpc.toml` is not read for it.
fn reach_with<S>(
    app: &App,
    kept: Option<&Kept>,
    connect: impl FnOnce(&App, &Env) -> Result<S, CliError>,
) -> Result<(Manifest, UnitId, S), CliError> {
    let m = match kept {
        Some(kept) => kept.manifest.clone(),
        None => load_env(app)?.1,
    };
    let env = crate::worker::env_of(&m, app)?;
    let id = UnitId::new(&m.unit_id(&app.env)).map_err(failed)?;
    let session = connect(app, env)?;
    Ok((m, id, session))
}

/// One command run on a server, given what it reads on its standard
/// input, and what it printed: through an SSH session there, or a test's
/// stand-in.
trait Runs {
    fn run_given(&self, command: &RemoteCommand, input: &[u8]) -> Result<Vec<u8>, CliError>;
}

impl Runs for Session {
    fn run_given(&self, command: &RemoteCommand, input: &[u8]) -> Result<Vec<u8>, CliError> {
        self.run(command, Some(input))
            .map(|out| out.stdout)
            .map_err(|e| failed(e.to_string()))
    }
}

pub(crate) fn done(json: bool, answer: &Value, text: String) -> Outcome {
    if json {
        crate::print_json(answer);
        Outcome::Done(String::new())
    } else {
        // At a terminal: the worker's state as a mark when the answer
        // carries one, else ✅.
        let state = answer["status"]["state"]
            .as_str()
            .or_else(|| answer["agent"]["state"].as_str());
        let mark = state.map_or("✅", crate::cli::ui::state_mark);
        Outcome::Done(if crate::cli::ui::stdout_drawn() {
            crate::cli::ui::decorate(&text, mark)
        } else {
            text
        })
    }
}

/// Seconds as a person reads a duration: `3d 4h`, `2h 05m`, `12m 05s`, `45s`.
fn humane(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86_400,
        secs % 86_400 / 3_600,
        secs % 3_600 / 60,
        secs % 60,
    );
    match (d, h, m) {
        (d, h, _) if d > 0 => format!("{d}d {h}h"),
        (_, h, m) if h > 0 => format!("{h}h {m:02}m"),
        (_, _, m) if m > 0 => format!("{m}m {s:02}s"),
        _ => format!("{s}s"),
    }
}

/// A one-line summary of the agent's status.
fn describe(agent: &Value) -> String {
    let state = agent["state"]
        .as_str()
        .map_or_else(|| t!("worker_remote.describe.unknown"), str::to_owned);
    let mut parts = vec![state];
    if let Some(r) = agent["release"].as_str() {
        parts.push(t!("worker_remote.describe.release", release = r));
    }
    if let Some(pid) = agent["pid"].as_u64() {
        parts.push(t!("worker_remote.describe.pid", pid));
    }
    if let Some(up) = agent["up_secs"].as_u64() {
        parts.push(t!("worker_remote.describe.up", time = humane(up)));
    }
    if let Some(n) = agent["restarts"].as_u64().filter(|n| *n > 0) {
        parts.push(tn!("worker_remote.describe.restarts", n));
    }
    if let Some(e) = agent["last_exit"].as_str() {
        parts.push(t!("worker_remote.describe.last_exit", exit = e));
    }
    if let Some(r) = agent["reason"].as_str() {
        parts.push(format!("({r})"));
    }
    parts.join(", ")
}

/// What the environment pays for by the hour, each in words: its server,
/// then its lines. Empty when nothing on record is hourly.
fn hourly_items(env: &Env) -> Vec<String> {
    let mut items = Vec::new();
    if let Some(r) = env
        .resource
        .as_ref()
        .filter(|r| r.hourly && !r.id.is_empty())
    {
        items.push(t!(
            "worker_remote.hourly.server",
            kind = r.kind.as_str(),
            id = r.id
        ));
    }
    for line in env.lines.iter().filter(|l| l.hourly) {
        items.push(t!(
            "worker_remote.hourly.line",
            kind = line.kind.label(),
            id = line.id
        ));
    }
    items
}

/// What keeps being charged after a command that does not end it, and how
/// to end it; none when nothing on record is hourly.
fn still_charged_line(env: &Env, scope: &str) -> Option<String> {
    let items = hourly_items(env);
    (!items.is_empty()).then(|| {
        t!(
            "worker_remote.hourly.still_charged",
            items = items.join(", "),
            scope
        )
    })
}

/// What the status says of what the environment pays for by the hour: the
/// account's own list when it could be read, with a price for each item,
/// else what is on record, which is all erpc knows then.
fn hourly_said(
    env: Option<&Env>,
    priced: Option<&crate::worker::charges::Charges>,
    scope: &str,
) -> Option<String> {
    match priced {
        Some(priced) => Some(priced.lines(scope).join("\n  ")),
        None => env.and_then(|e| still_charged_line(e, scope)),
    }
}

/// Before the app is stopped, restarted, rolled back, redeployed or
/// removed: an app that trades with a key may hold positions, which wait
/// while it is down.
pub(crate) fn positions_warning(m: &Manifest, app: &App, say: &Say) {
    if m.wallet.is_some() {
        say.line(&t!("worker_remote.positions.warning", scope = app.scope()));
    }
}

/// `erpc worker status`.
pub(crate) async fn status(json: bool, app: &App) -> Outcome {
    let run = async || -> Result<Outcome, CliError> {
        let (_, m) = crate::worker::load(&app.dir)?;
        if crate::worker::account::kept_there(&m, &app.env) {
            let (answer, text) = crate::worker::account::status(json, app, &m).await?;
            return Ok(done(json, &answer, text));
        }
        let (m, id, session) = reach(app, None)?;
        let (answer, text) = status_from(&m, app, |verb| ctl(&session, &id, verb, None)).await?;
        Ok(done(json, &answer, text))
    };
    run()
        .await
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// What `status` does once the worker's server is reached: `ask` runs the
/// agent's `ctl` there and gives its answer. The agent is asked its
/// status; the answer gets what the environment pays for by the hour, and
/// is said ([`status_said`]). Returns the answer, as `--json` prints it,
/// and the text.
async fn status_from(
    m: &Manifest,
    app: &App,
    ask: impl FnOnce(Verb) -> Result<Value, CliError>,
) -> Result<(Value, String), CliError> {
    let mut answer = ask(Verb::Status)?;
    let env = m.env.get(&app.env);
    let host = env.and_then(|e| e.host.clone()).unwrap_or_default();
    // What the environment pays for by the hour, beside what the agent
    // says: the server and the lines on record.
    if let Some(env) = env {
        answer["hourly"] = json!({
            "server": env.resource.as_ref().filter(|r| r.hourly),
            "lines": env.lines.iter().filter(|l| l.hourly).collect::<Vec<_>>(),
        });
    }
    // What each of them costs now is the account's to say; without
    // it (not signed in, user-api away), what is on record.
    let priced = match env {
        Some(env) => crate::worker::charges::read(env).await,
        None => None,
    };
    if let Some(priced) = &priced {
        answer["hourly"]["charged"] = priced.json();
    }
    let charged = hourly_said(env, priced.as_ref(), &app.scope());
    let text = status_said(m, &app.env, &host, &mut answer, charged, &app.scope());
    Ok((answer, text))
}

/// What `erpc worker status` says of `m`'s environment `env_name` on
/// `host`, from the agent's `answer`: how the worker is and which
/// releases it has; then its WAF, as the agent reports it (`waf` in the
/// answer, which `--json` carries as it is), where it listens, since when
/// and what it has counted, and whether the rules it runs are erpc.toml's
/// ([`crate::worker::waf::status_lines`]); then `charged`, what it is
/// charged for by the hour. The answer gets `waf_rules` for `--json`
/// ([`crate::worker::waf::rules_named`]).
pub(crate) fn status_said(
    m: &Manifest,
    env_name: &str,
    host: &str,
    answer: &mut Value,
    charged: Option<String>,
    scope: &str,
) -> String {
    let none = || t!("worker_remote.status.none");
    let mut text = format!(
        "{}\n  {}",
        t!(
            "worker_remote.status.title",
            worker = m.unit_id(env_name),
            host,
            agent = answer["agent"].as_object().map_or_else(
                || t!(
                    "worker_remote.status.no_answer",
                    error = answer["error"].as_str().unwrap_or("")
                ),
                |_| describe(&answer["agent"])
            )
        ),
        tn!(
            "worker_remote.status.releases",
            answer["releases"].as_u64().unwrap_or(0),
            current = answer["current"].as_str().map_or_else(none, str::to_owned),
            previous = answer["previous"].as_str().map_or_else(none, str::to_owned)
        ),
    );
    for line in crate::worker::waf::status_lines(m, env_name, &answer["waf"], scope) {
        text.push_str("\n  ");
        text.push_str(&line);
    }
    answer["waf_rules"] = crate::worker::waf::rules_named(m, env_name, &answer["waf"]);
    if let Some(charged) = charged {
        text.push_str("\n  ");
        text.push_str(&charged);
    }
    text
}

/// A string as curl's configuration file quotes it: between double quotes,
/// with the quote, the backslash and line breaks escaped.
fn curl_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// What the app answered, from curl's output: the body, then the HTTP
/// status on a last line of its own. A status that is not a success is a
/// failure that keeps the body, which is where an API says why.
fn api_answer(out: &str) -> Result<String, (String, String)> {
    let (body, status) = out.rsplit_once('\n').unwrap_or(("", out));
    let body = body.trim_end().to_owned();
    match status.trim().parse::<u16>() {
        Ok(status) if (200..300).contains(&status) => Ok(body),
        Ok(status) => Err((format!("HTTP {status}"), body)),
        Err(_) => Err(("no HTTP status".to_owned(), out.trim_end().to_owned())),
    }
}

/// curl's configuration for one request to the app, read on its standard
/// input: the method, the URL, the bearer token when the app has one, and
/// the JSON body when there is one.
fn api_request(
    method: &str,
    url: &str,
    token: Option<&str>,
    data: Option<&str>,
) -> Zeroizing<String> {
    use core::fmt::Write as _;
    let mut config = Zeroizing::new(format!("request = \"{method}\"\nurl = \"{url}\"\n"));
    if let Some(token) = token {
        let _ = writeln!(
            config,
            "header = \"Authorization: Bearer {}\"",
            curl_quoted(token)
        );
    }
    if let Some(data) = data {
        config.push_str("header = \"Content-Type: application/json\"\n");
        let _ = writeln!(config, "data = \"{}\"", curl_quoted(data));
    }
    config
}

/// A request the app did not answer with a 2xx: its answer, and, when it
/// refused a request that carried no token (an app whose `API_TOKEN`
/// erpc.toml does not name), where one goes.
fn api_refused(why: &str, body: &str, sent_token: bool, dir_scope: &str) -> CliError {
    let refused = failed(t!("worker_remote.api.failed", why, body));
    if !sent_token && why == "HTTP 401" {
        refused.hint(t!("worker_remote.api.no_token", dir_scope))
    } else {
        refused
    }
}

/// `erpc worker trades`: the trades API of an app made from the pumpfun
/// template, its history or its profit per trade. An app with no such API
/// (one made from the `helloworld` template) answers 404, which is said as
/// that.
pub(crate) fn trades(app: &App, kept: Option<&Kept>, profit: bool) -> Outcome {
    let path = if profit {
        "/api/trades/profit"
    } else {
        "/api/trades/history"
    };
    let scope = app.scope();
    request(
        app,
        kept,
        ("GET", path, None),
        |why: &str, body: &str, sent_token, dir_scope: &str| {
            trades_refused(path, (why, body), sent_token, (dir_scope, &scope))
        },
    )
}

/// A trades request the app did not answer with a 2xx (`why`, and the
/// `body` it answered with): a 404 is an app with no trades API, said with
/// which apps have one; anything else is said as `erpc worker api` says it.
fn trades_refused(
    path: &str,
    (why, body): (&str, &str),
    sent_token: bool,
    (dir_scope, scope): (&str, &str),
) -> CliError {
    if why != "HTTP 404" {
        return api_refused(why, body, sent_token, dir_scope);
    }
    let mut message = t!("worker_remote.api.no_trades", path);
    if !body.is_empty() {
        message.push('\n');
        message.push_str(body);
    }
    failed(message).hint(t!("worker_remote.api.no_trades_hint", scope))
}

/// `erpc worker api`: one request to the app's API on its server, over the
/// SSH session. The API token, when the app has one (`API_TOKEN` in
/// `[secrets]`), is read on this machine and reaches curl on its standard
/// input, as part of its configuration, so it is on no command line, in no
/// shell history and in no journal. An app without one is asked without.
/// For an environment kept in the ERPC account (`kept`), the server is
/// reached with what the account says of it, as `logs` reaches it.
pub(crate) fn api(
    app: &App,
    kept: Option<&Kept>,
    method: &str,
    path: &str,
    data: Option<&str>,
) -> Outcome {
    request(app, kept, (method, path, data), api_refused)
}

/// [`api`], with `refused` saying an answer that is not a 2xx.
fn request(
    app: &App,
    kept: Option<&Kept>,
    asked: (&str, &str, Option<&str>),
    refused: impl Fn(&str, &str, bool, &str) -> CliError,
) -> Outcome {
    request_with(app, kept, asked, refused, |app, env| {
        open(&target(app, env)?)
    })
}

/// [`request`], with `connect` opening the session to the server
/// ([`reach_with`]).
fn request_with<S: Runs>(
    app: &App,
    kept: Option<&Kept>,
    (method, path, data): (&str, &str, Option<&str>),
    refused: impl Fn(&str, &str, bool, &str) -> CliError,
    connect: impl FnOnce(&App, &Env) -> Result<S, CliError>,
) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let method = method.to_ascii_uppercase();
        if !["GET", "POST", "PUT", "DELETE"].contains(&method.as_str()) {
            return Err(CliError::new(
                Code::Usage,
                t!("worker_remote.api.bad_method", method),
            ));
        }
        // A path as a URL has it: no spaces, quotes or control characters,
        // which would also break curl's configuration lines.
        if !path.starts_with('/')
            || !path
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        {
            return Err(CliError::new(
                Code::Usage,
                t!("worker_remote.api.bad_path", path),
            ));
        }
        let (m, _, session) = reach_with(app, kept, connect)?;
        let port = m
            .run
            .port
            .ok_or_else(|| failed(t!("worker_remote.api.no_port")))?;
        let token = m
            .secrets
            .get("API_TOKEN")
            .map(|token| secrets::read(token).map_err(failed))
            .transpose()?;
        // The URL is put together on its own, the host and port first: the
        // endpoint gate reads a host only where a port or a path ends it.
        let mut url = format!("http://127.0.0.1:{port}");
        url.push_str(path);
        let config = api_request(&method, &url, token.as_deref().map(String::as_str), data);
        let out = session.run_given(
            &RemoteCommand::Worker(Worker::Api { port }),
            config.as_bytes(),
        )?;
        // No answer at all is curl's failure, and the session's error above.
        // An answer is judged by its status, not by whether anything was
        // written to standard error, where ssh speaks too.
        match api_answer(&String::from_utf8_lossy(&out)) {
            Ok(body) => Ok(Outcome::Done(body)),
            Err((why, body)) => Err(refused(&why, &body, token.is_some(), &app.dir.scope())),
        }
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// A journal from a server, line by line: `stream` runs the command that
/// reads it and hands over each line as it arrives
/// ([`Session::stream`]), and `print` is given each as [`shown`] has it.
/// What an app or a proxy wrote to its journal is text here, never an
/// escape sequence the terminal acts on.
fn journal<E: core::fmt::Display>(
    stream: impl FnOnce(&mut dyn FnMut(Stream, &str)) -> Result<(), E>,
    print: &mut dyn FnMut(&str),
) -> Result<(), CliError> {
    stream(&mut |_, line| print(&shown(line))).map_err(|e| failed(e.to_string()))
}

/// `erpc worker logs`: the journal of the worker's unit, the app's and the
/// agent's; with `waf`, that of its WAF's unit instead, where each request
/// it refused is a line ([`logs_from`]).
pub(crate) fn logs(
    app: &App,
    (lines, follow): (u32, bool),
    waf: bool,
    kept: Option<&Kept>,
) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let (_, id, session) = reach(app, kept)?;
        logs_from(
            id,
            (lines, follow),
            waf,
            |command, on_line| session.stream(command, on_line),
            &mut |line| crate::print_line(line),
        )?;
        Ok(Outcome::Done(String::new()))
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// What `logs` does once the worker's server is reached: `stream` runs a
/// command there and hands over each line it prints
/// ([`Session::stream`]). The journal of worker `id`'s unit is read, or
/// with `waf` that of its WAF's unit, its last `lines` and then, with
/// `follow`, what is added to it; and each line is given to `print` by
/// [`journal`], which is what makes it text a terminal only shows.
fn logs_from<E: core::fmt::Display>(
    id: UnitId,
    (lines, follow): (u32, bool),
    waf: bool,
    stream: impl FnOnce(&RemoteCommand, &mut dyn FnMut(Stream, &str)) -> Result<(), E>,
    print: &mut dyn FnMut(&str),
) -> Result<(), CliError> {
    let unit = if waf {
        Worker::WafLogs { id, lines, follow }
    } else {
        Worker::Logs { id, lines, follow }
    };
    let command = RemoteCommand::Worker(unit);
    journal(|on_line| stream(&command, on_line), print)
}

/// Hands the key and the secrets over when the worker is locked.
fn unlock_if_locked(
    m: &Manifest,
    id: &UnitId,
    session: &Session,
    say: &Say,
) -> Result<(), CliError> {
    let answer = ctl(session, id, Verb::Status, None)?;
    unlock_if_said_locked(m, &answer, id, session, say)
}

/// [`unlock_if_locked`], once the agent's status `answer` is read.
fn unlock_if_said_locked(
    m: &Manifest,
    answer: &Value,
    id: &UnitId,
    session: &Session,
    say: &Say,
) -> Result<(), CliError> {
    if !status_is_locked(m, None, answer) {
        return Ok(());
    }
    say.line(&t!("worker_remote.unlocking"));
    let request = unlock_request(m)?;
    ctl_ok(session, id, Verb::Unlock, Some(&request))?;
    Ok(())
}

/// `erpc worker start` and `erpc worker restart`. For an environment kept
/// in the account (`held`), the account records that the app runs before
/// it is started, so that it never says the app is stopped while it runs.
pub(crate) async fn start(
    json: bool,
    app: &App,
    (yes, again): (bool, bool),
    held: Option<(&impl Account, &Kept)>,
) -> Outcome {
    let say = Say { quiet: json };
    let run = async || -> Result<Outcome, CliError> {
        let (m, id, session) = reach(app, held.map(|(_, kept)| kept))?;
        say.line(&if again {
            t!("worker_remote.start.restart_prompt", id = id.as_str())
        } else {
            t!("worker_remote.start.start_prompt", id = id.as_str())
        });
        if again {
            positions_warning(&m, app, &say);
        }
        go_ahead(yes, &start_refused(again))?;
        let verb = if again { Verb::Restart } else { Verb::Start };
        let stored_access = held
            .and_then(|(_, kept)| kept.record.facts.access.as_ref())
            .and_then(resolved_of_policy);
        let (answer, warning) = if let (Some((api, kept)), Some(access)) = (held, stored_access) {
            start_steps_with_access(
                (api, m.name.as_str(), kept),
                &m,
                &access,
                app,
                again,
                &say,
                || ctl(&session, &id, Verb::Status, None),
                || read_local_secrets(&m),
                |payload| ctl_call(&session, &id, Verb::Unlock, Some(payload)),
                || ctl_call(&session, &id, verb, None),
            )
            .await?
        } else {
            let answer = start_steps(
                held.map(|(api, kept)| (api, m.name.as_str(), kept)),
                app,
                again,
                Steps {
                    status: || ctl(&session, &id, Verb::Status, None),
                    unlock: |status: &Value| unlock_if_said_locked(&m, status, &id, &session, &say),
                    start: || ctl_ok(&session, &id, verb, None),
                },
            )
            .await?;
            (answer, None)
        };
        let mut text = format!("{}: {}", id.as_str(), describe(&answer["status"]));
        if let Some(warning) = warning {
            use std::fmt::Write as _;
            let _ = write!(text, "\nwarning: {warning}");
        }
        Ok(done(json, &answer, text))
    };
    run()
        .await
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// What a start, or a restart (`again`), says it did not do when nobody
/// said yes.
fn start_refused(again: bool) -> String {
    if again {
        t!("worker_remote.start.restart_refused")
    } else {
        t!("worker_remote.start.refused")
    }
}

/// `start` / `restart` for an environment kept in the ERPC account with
/// `[access]` enabled:
/// - When the worker is already unlocked, starts/restarts without calling
///   `issue_access`.
/// - When the worker is locked (e.g. after a VPS reboot), reads local
///   `[wallet]`/`[secrets]` first, records running, mints fresh `[access]`
///   credentials, sends `Verb::Unlock`, runs `Start`/`Restart`, and settles
///   the lease (`commit_access` on success, `abandon_access(true)` if `Unlock`
///   answered `ok: false`, or `abandon_access(false)` on uncertain transport
///   failure or `Start`/`Restart` failure after `Unlock`).
#[allow(
    clippy::too_many_arguments,
    reason = "injectable step closures for deterministic unit testing"
)]
pub(crate) async fn start_steps_with_access<A, S, R, U, G>(
    (api, name, kept): Held<'_, A>,
    m: &Manifest,
    access: &ResolvedAccess,
    app: &App,
    again: bool,
    say: &Say,
    status_fn: S,
    read_secrets_fn: R,
    unlock_fn: U,
    start_fn: G,
) -> Result<(Value, Option<String>), CliError>
where
    A: Account,
    S: FnOnce() -> Result<Value, CliError>,
    R: FnOnce() -> Result<LocalSecrets, CliError>,
    U: FnOnce(&[u8]) -> CtlCallResult,
    G: FnOnce() -> CtlCallResult,
{
    crate::worker::deploy::check_effective_access_conflicts(m, app, access)?;
    let status = status_fn()?;
    let locked = status_is_locked(m, Some(access), &status);
    let local = if locked {
        Some(read_secrets_fn()?)
    } else {
        None
    };
    let has_server = crate::worker::account::has_server_in_use(&kept.record);
    if has_server {
        record_start_running(api, app, name, again).await?;
    }
    let add_running_note = |e: CliError| {
        if !has_server {
            return e;
        }
        let note = t!("worker_account.says_running", scope = app.scope());
        match e.hint.clone() {
            Some(hint) => e.hint(format!("{hint}{}{note}", t!("worker_account.hint_sep"))),
            None => e.hint(note),
        }
    };
    let target = access_target(&kept.record);
    let issued = match &local {
        Some(local) => Some(
            unlock_locked_with_access(api, m, app, name, &target, local, say, unlock_fn)
                .await
                .map_err(&add_running_note)?,
        ),
        None => None,
    };

    match start_fn() {
        CtlCallResult::Answered(ans) if ans["ok"].as_bool() != Some(false) => {
            let mut warning = None;
            if let Some(issued) = &issued
                && let Err(e) = api
                    .commit_access(name, &app.env, &target, issued.generation, &issued.lease_id)
                    .await
            {
                warning = Some(format!(
                    "minted [access] credentials are live, but committing generation {} failed ({e})",
                    issued.generation
                ));
            }
            Ok((ans, warning))
        }
        CtlCallResult::Answered(ans) => {
            if let Some(issued) = &issued {
                let _ = api
                    .abandon_access(
                        name,
                        &app.env,
                        &target,
                        issued.generation,
                        &issued.lease_id,
                        false,
                    )
                    .await;
            }
            Err(add_running_note(refusal(&ans)))
        }
        CtlCallResult::Transport(e) => {
            if let Some(issued) = &issued {
                let _ = api
                    .abandon_access(
                        name,
                        &app.env,
                        &target,
                        issued.generation,
                        &issued.lease_id,
                        false,
                    )
                    .await;
            }
            Err(add_running_note(e))
        }
    }
}

async fn record_start_running<A: Account>(
    api: &A,
    app: &App,
    name: &str,
    again: bool,
) -> Result<(), CliError> {
    crate::worker::account::record_running(api, app, name, true)
        .await
        .map(drop)
        .map_err(|u| {
            let (env, error) = (app.env.as_str(), u.error.message.as_str());
            let said = CliError::new(
                u.error.code,
                if again {
                    t!("worker_account.not_recorded_restart", env, error)
                } else {
                    t!("worker_account.not_recorded_start", env, error)
                },
            );
            let maybe = u
                .unknown
                .then(|| t!("worker_account.may_say_running", scope = app.scope()));
            match (u.error.hint, maybe) {
                (Some(hint), Some(maybe)) => {
                    said.hint(format!("{hint}{}{maybe}", t!("worker_account.hint_sep")))
                }
                (Some(hint), None) | (None, Some(hint)) => said.hint(hint),
                (None, None) => said,
            }
        })
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal helper sharing start_steps_with_access parameters"
)]
async fn unlock_locked_with_access<A, U>(
    api: &A,
    m: &Manifest,
    app: &App,
    name: &str,
    target: &AccessTarget,
    local: &LocalSecrets,
    say: &Say,
    unlock_fn: U,
) -> Result<IssuedAccess, CliError>
where
    A: Account,
    U: FnOnce(&[u8]) -> CtlCallResult,
{
    say.line(&t!("worker_remote.unlocking"));
    let issued = issue_access_waiting(api, app, name, target).await?;
    let (extra, _) = issued_access_secrets(m, Some(&issued));
    let payload = match encode_unlock_request(local, &extra) {
        Ok(p) => p,
        Err(e) => {
            let _ = api
                .abandon_access(
                    name,
                    &app.env,
                    target,
                    issued.generation,
                    &issued.lease_id,
                    true,
                )
                .await;
            return Err(e);
        }
    };
    match unlock_fn(&payload) {
        CtlCallResult::Answered(ans) if ans["ok"].as_bool() == Some(false) => {
            let _ = api
                .abandon_access(
                    name,
                    &app.env,
                    target,
                    issued.generation,
                    &issued.lease_id,
                    true,
                )
                .await;
            Err(refusal(&ans))
        }
        CtlCallResult::Transport(e) => {
            let _ = api
                .abandon_access(
                    name,
                    &app.env,
                    target,
                    issued.generation,
                    &issued.lease_id,
                    false,
                )
                .await;
            Err(e)
        }
        CtlCallResult::Answered(_) => Ok(issued),
    }
}

/// An environment kept in the account, for a start or a stop: how to reach
/// the account, the app's name, and the account's record as read.
type Held<'a, A> = (&'a A, &'a str, &'a Kept);

/// The steps of a start on the server, each run once, in order.
pub(crate) struct Steps<S, U, G> {
    /// Reads the agent's status: the first contact with the server.
    pub(crate) status: S,
    /// Hands the key and the secrets over when the status says the worker
    /// is locked, which starts an app that is wanted running.
    pub(crate) unlock: U,
    /// Starts (or restarts) the app.
    pub(crate) start: G,
}

/// What `start` and `restart` do once the person said yes, in this order:
/// 1. The agent's status is read: the server is reached before anything
///    is recorded.
/// 2. For an environment kept in the account (`held`) whose account names
///    a server in use, the account records that the app runs, so that it
///    never says the app is stopped while it runs. A record it does not
///    take hands nothing over and starts nothing.
/// 3. The key and the secrets are handed over when the worker is locked.
/// 4. The app is started (or restarted).
///
/// When 3 or 4 fails after 2, the account says the app runs, and that is
/// said too.
pub(crate) async fn start_steps<A: Account, S, U, G>(
    held: Option<Held<'_, A>>,
    app: &App,
    again: bool,
    steps: Steps<S, U, G>,
) -> Result<Value, CliError>
where
    S: FnOnce() -> Result<Value, CliError>,
    U: FnOnce(&Value) -> Result<(), CliError>,
    G: FnOnce() -> Result<Value, CliError>,
{
    let status = (steps.status)()?;
    let recorded =
        held.filter(|(_, _, kept)| crate::worker::account::has_server_in_use(&kept.record));
    if let Some((api, name, _)) = recorded {
        crate::worker::account::record_running(api, app, name, true)
            .await
            .map_err(|u| {
                let (env, error) = (app.env.as_str(), u.error.message.as_str());
                let said = CliError::new(
                    u.error.code,
                    if again {
                        t!("worker_account.not_recorded_restart", env, error)
                    } else {
                        t!("worker_account.not_recorded_start", env, error)
                    },
                );
                // A write whose outcome is not known may have been taken.
                let maybe = u
                    .unknown
                    .then(|| t!("worker_account.may_say_running", scope = app.scope()));
                match (u.error.hint, maybe) {
                    (Some(hint), Some(maybe)) => {
                        said.hint(format!("{hint}{}{maybe}", t!("worker_account.hint_sep")))
                    }
                    (Some(hint), None) | (None, Some(hint)) => said.hint(hint),
                    (None, None) => said,
                }
            })?;
    }
    let said = |e: CliError| {
        if recorded.is_none() {
            return e;
        }
        let note = t!("worker_account.says_running", scope = app.scope());
        match e.hint.clone() {
            Some(hint) => e.hint(format!("{hint}{}{note}", t!("worker_account.hint_sep"))),
            None => e.hint(note),
        }
    };
    (steps.unlock)(&status).map_err(said)?;
    (steps.start)().map_err(said)
}

/// What `stop` does once the server is reached and the person said yes:
/// `stop` stops (or locks) the app, then, for an environment kept in the
/// account (`held`), the account records that it no longer runs. Stopped
/// either way: a record that could not be written comes back as what to
/// say, and the answer carries `accountRecorded`.
pub(crate) async fn stop_steps<A: Account>(
    held: Option<Held<'_, A>>,
    app: &App,
    stop: impl FnOnce() -> Result<Value, CliError>,
) -> Result<(Value, Option<String>), CliError> {
    let mut answer = stop()?;
    // A server of the person's own has no state in the account to record.
    let Some((api, name, kept)) =
        held.filter(|(_, _, kept)| crate::worker::account::has_server_in_use(&kept.record))
    else {
        return Ok((answer, None));
    };
    let recorded = crate::worker::account::record_running(api, app, name, false).await;
    let said = recorded.as_ref().err().map(|u| {
        let error = u.error.message.as_str();
        // "Run it again" only where that can record it, and only when the
        // account did say the app runs.
        if u.sign_in {
            t!(
                "worker_account.stop_not_recorded_sign_in",
                error,
                scope = app.scope()
            )
        } else if u.unknown {
            t!(
                "worker_account.stop_may_be_recorded",
                error,
                scope = app.scope()
            )
        } else if u.again && crate::worker::account::says_running(&kept.record) {
            t!(
                "worker_account.not_recorded_stop",
                error,
                scope = app.scope()
            )
        } else {
            t!("worker_account.stop_not_recorded", error)
        }
    });
    if let Some(object) = answer.as_object_mut() {
        object.insert("accountRecorded".to_owned(), json!(recorded.is_ok()));
        if let Err(u) = &recorded {
            object.insert(
                "accountError".to_owned(),
                json!({
                    "code": u.error.code.as_str(),
                    "message": u.error.message,
                    "again": u.again,
                    "unknown": u.unknown,
                    "signIn": u.sign_in,
                }),
            );
        }
    }
    Ok((answer, said))
}

/// `erpc worker stop`. For an environment kept in the account (`held`),
/// the account records that the app no longer runs once it is stopped.
pub(crate) async fn stop(
    json: bool,
    app: &App,
    (lock, yes): (bool, bool),
    held: Option<(&impl Account, &Kept)>,
) -> Outcome {
    let run = async || -> Result<Outcome, CliError> {
        let (m, id, session) = reach(app, held.map(|(_, kept)| kept))?;
        positions_warning(&m, app, &Say { quiet: json });
        go_ahead(yes, &t!("worker_remote.stop.refused"))?;
        let verb = if lock { Verb::Lock } else { Verb::Stop };
        let (answer, unrecorded) = stop_steps(
            held.map(|(api, kept)| (api, m.name.as_str(), kept)),
            app,
            || ctl_ok(&session, &id, verb, None),
        )
        .await?;
        let mut text = if lock {
            t!("worker_remote.stop.locked", id = id.as_str())
        } else {
            t!("worker_remote.stop.stopped", id = id.as_str())
        };
        // Stopping the app ends none of what is charged by the hour.
        let charged = match held {
            Some((_, kept)) => crate::worker::account::still_charged(&kept.record, &app.scope()),
            None => m
                .env
                .get(&app.env)
                .and_then(|e| still_charged_line(e, &app.scope())),
        };
        if let Some(charged) = charged {
            text.push('\n');
            text.push_str(&charged);
        }
        if let Some(unrecorded) = unrecorded {
            text.push('\n');
            text.push_str(&unrecorded);
        }
        Ok(done(json, &answer, text))
    };
    run()
        .await
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// `erpc worker rollback`.
pub(crate) fn rollback(json: bool, app: &App, to: Option<&str>, yes: bool) -> Outcome {
    let say = Say { quiet: json };
    let run = || -> Result<Outcome, CliError> {
        let to = to
            .map(ReleaseId::new)
            .transpose()
            .map_err(|e| CliError::new(Code::Usage, e))?;
        let (m, id, session) = reach(app, None)?;
        positions_warning(&m, app, &say);
        go_ahead(yes, &t!("worker_remote.rollback.refused"))?;
        unlock_if_locked(&m, &id, &session, &say)?;
        let answer = ctl_ok(&session, &id, Verb::Rollback(to), None)?;
        let release = answer["release"].as_str().unwrap_or("?");
        let text = match answer["previous"].as_str() {
            Some(previous) => t!(
                "worker_remote.rollback.done_was",
                id = id.as_str(),
                release,
                previous
            ),
            None => t!("worker_remote.rollback.done", id = id.as_str(), release),
        };
        Ok(done(json, &answer, text))
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// `erpc worker releases`.
pub(crate) fn releases(json: bool, app: &App, kept: Option<&Kept>) -> Outcome {
    let run = || -> Result<Outcome, CliError> {
        let (_, id, session) = reach(app, kept)?;
        let answer = ctl_ok(&session, &id, Verb::Releases, None)?;
        let (current, previous) = (
            t!("worker_remote.releases.current"),
            t!("worker_remote.releases.previous"),
        );
        let width = [&current, &previous]
            .iter()
            .map(|l| unicode_width::UnicodeWidthStr::width(l.as_str()))
            .max()
            .unwrap_or(0);
        let pad = |label: &str| {
            let have = unicode_width::UnicodeWidthStr::width(label);
            format!("{label}{}", " ".repeat(width.saturating_sub(have)))
        };
        let lines: Vec<String> = answer["releases"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                let mark = if r["current"] == json!(true) {
                    pad(&current)
                } else if r["previous"] == json!(true) {
                    pad(&previous)
                } else {
                    pad("")
                };
                format!(
                    "{mark} {}  {}{}",
                    r["id"].as_str().unwrap_or("?"),
                    r["commit"].as_str().map_or("-", |c| &c[..c.len().min(12)]),
                    if r["dirty"] == json!(true) {
                        t!("worker_remote.releases.dirty")
                    } else {
                        String::new()
                    }
                )
            })
            .collect();
        let text = if lines.is_empty() {
            t!("worker_remote.releases.none")
        } else {
            lines.join("\n")
        };
        Ok(done(json, &answer, text))
    };
    run()
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// What `erpc worker delete` is asked to do.
pub(crate) struct DeleteAsk {
    /// Also end the hourly server and the lines.
    pub(crate) release_server: bool,
    /// Do not reach the server: the operator says the worker no longer
    /// runs there.
    pub(crate) forget: bool,
    /// Lines to take off the record without ending them.
    pub(crate) forget_lines: Vec<String>,
    /// Go ahead without asking.
    pub(crate) yes: bool,
}

/// `erpc worker delete`: the worker off its server, and its environment
/// out of erpc.toml; with `--release-server`, the hourly VPS ended too.
#[allow(
    clippy::too_many_lines,
    reason = "the steps are one sequence, read top to bottom"
)]
pub(crate) async fn delete(json: bool, app: &App, ask: &DeleteAsk) -> Outcome {
    let release_server = ask.release_server;
    let say = Say { quiet: json };
    let (path, m) = match load_env(app) {
        Ok(found) => found,
        Err(e) => return e.into(),
    };
    let mut env = match m.env(&app.env) {
        Ok(env) => env.clone(),
        Err(e) => return failed(e).into(),
    };
    let id = match UnitId::new(&m.unit_id(&app.env)) {
        Ok(id) => id,
        Err(e) => return failed(e).into(),
    };
    let forgotten = match crate::worker::deploy::take_lines(&mut env, &ask.forget_lines) {
        Ok(lines) => lines,
        Err(e) => return e.into(),
    };
    let scope = app.scope();
    if let Some(e) = refuse_delete(&env, (release_server, ask.forget), &scope) {
        return e.into();
    }
    if let Some(e) = shared_server_stop(
        (release_server, ask.yes),
        &env,
        || listed_on_this_machine(&app_dir(&path), &m, &app.env),
        &scope,
    ) {
        return e.into();
    }
    let seen = account_view(&env, release_server, ask.forget, &say).await;
    if let Some(e) = refuse_unconfirmed(&env, (release_server, ask.forget), &seen, &scope) {
        return e.into();
    }
    let missing = seen.missing_from();
    // Only a worker that ran on a server can hold positions.
    if env.host.is_some() {
        positions_warning(&m, app, &say);
    }
    say.line(&delete_prompt(
        &env,
        &id,
        &app.env,
        release_server,
        (ask.forget, missing),
    ));
    if let Some(asked) = forget_prompt(&forgotten) {
        say.line(&asked);
    }
    // A start that got no answer is named by this record alone, and goes
    // with it: said before the yes, since it may have gone through.
    for start in env.starting.values() {
        let what = crate::worker::vps::purchase_name(start);
        say.line(&t!("worker_remote.delete.start_unanswered", what));
    }
    let asking = crate::worker::vps::can_ask(json, crate::account::session::has_terminal());
    // The server leaves the record unended only as the person agreed.
    let agreed_missing = match agreed(
        missing.zip(env.resource.as_ref()),
        asking,
        |question| crate::node::common::confirm(question).map_err(failed),
        || go_ahead(ask.yes, &t!("worker_remote.delete.refused")),
    ) {
        Ok(account) => account,
        Err(e) => return e.into(),
    };
    let removal = match &env.host {
        None => Removal::NoHost,
        Some(_) if ask.forget => Removal::Skipped,
        Some(_) => match target(app, &env)
            .and_then(|t| open(&t))
            .and_then(|s| ctl_ok(&s, &id, Verb::Remove, None))
        {
            Ok(answer) => {
                // The worker is gone and its port closed; a WAF the agent
                // could not take with it is said, not passed over.
                if let Some(error) = answer["waf_error"].as_str() {
                    let unit = erpc_worker::server::waf_unit_name(id.as_str());
                    say.line(&t!("worker_remote.delete.waf_left", error, unit));
                }
                Removal::Done
            }
            Err(e) if release_server => {
                say.line(&if ends_server(&env) {
                    t!("worker_remote.delete.not_removed_ending", error = e.message)
                } else {
                    t!("worker_remote.delete.not_removed", error = e.message)
                });
                Removal::Failed(e.message)
            }
            Err(e) => {
                let more = t!(
                    "worker_remote.delete.nothing_removed",
                    hint = unreached_hint(&env, &forgotten, &scope)
                );
                let hint = match e.hint.clone() {
                    Some(h) => format!("{h}; {more}"),
                    None => more,
                };
                return e.hint(hint).into();
            }
        },
    };
    // Its backup keys, revoked whether or not the server was reached: the
    // worker leaves the record, and they would let its server in. What
    // could not be revoked stays on record, for the next delete.
    let host_key = env.host_key.as_deref().and_then(|k| HostKey::parse(k).ok());
    let (backup, backup_problem) = if env.backup.is_some() || host_key.is_some() {
        let keys = env.backup.clone();
        let forgotten = crate::worker::backup::forget(&id, host_key.as_ref(), keys.as_ref()).await;
        backup_forgotten(&mut env, forgotten)
    } else {
        (Vec::new(), None)
    };
    for line in &backup {
        say.line(line);
    }
    let released = if release_server {
        release(&env, &say, server_end(agreed_missing, &removal), ask.yes).await
    } else {
        // `--forget` of a server never reached that the person agreed is
        // missing from the account: it leaves the record unended.
        Released {
            server_gone: gone_server(&env, &server_end(agreed_missing, &removal)),
            ..Released::default()
        }
    };
    let settling = Settling {
        app,
        path: &path,
        name: &m.name,
        id: &id,
        env,
        forgotten,
        removal,
        backup: (backup, backup_problem),
        release_server,
        hosts: crate::ai::vps_access::pins_path(),
    };
    match settle(settling, &released, &say).await {
        Ok((answer, text)) => done(json, &answer, text),
        Err(e) => e.into(),
    }
}

/// What a delete has done by the time its release is over, for the rest
/// of it ([`settle`]).
struct Settling<'a> {
    app: &'a App,
    /// `erpc.toml`.
    path: &'a Path,
    /// The app's name.
    name: &'a str,
    id: &'a UnitId,
    /// The environment as the delete found it, less the lines it forgets.
    env: Env,
    /// The lines taken off the record without being ended.
    forgotten: Vec<Line>,
    removal: Removal,
    /// What became of its backup keys, said, and what could not be revoked.
    backup: (Vec<String>, Option<String>),
    release_server: bool,
    /// The host keys pinned at a first login (`vps_hosts.json`), or why
    /// there is no place for them.
    hosts: Result<PathBuf, String>,
}

/// The rest of a delete once its release is over (`released`): the host
/// key of a server it ended forgotten, whatever else failed; then what
/// could not be ended or removed kept on record, or the environment put
/// away; and what it says, the answer for `--json` and the text, or the
/// error with its details.
#[allow(
    clippy::too_many_lines,
    reason = "the second half of `delete`'s one sequence, read top to bottom"
)]
async fn settle(
    s: Settling<'_>,
    released: &Released,
    say: &Say,
) -> Result<(Value, String), CliError> {
    let Settling {
        app,
        path,
        name,
        id,
        env,
        forgotten,
        removal,
        backup: (backup, backup_problem),
        release_server,
        hosts,
    } = s;
    let scope = app.scope();
    // The host key of a server it ended is not left pinned, whatever else
    // failed: its address goes to the next server, whose first login a pin
    // left there would stop.
    let stayed = ended_pins(&env, released)
        .and_then(|e| {
            hosts
                .and_then(|hosts| crate::ai::vps_access::forget_ended_at(&hosts, &e))
                .err()
        })
        .map(|error| PinLeft {
            error,
            host: env.host.clone(),
        });
    let record = crate::worker::EnvRecord {
        path,
        app: name,
        env: &app.env,
    };
    // What could not be ended or removed stays on record, for the next
    // delete or the dashboard; the rest goes.
    let mut problems = released.failed.clone();
    if let Some(why) = must_keep(&removal, released, env.host.as_deref()) {
        problems.insert(0, why);
    }
    problems.extend(backup_problem);
    if !problems.is_empty() {
        let again = Again {
            release_server,
            scope: &scope,
            env: &app.env,
        };
        let (e, kept) = partly_released(&record, &env, released, &removal, &problems, &again);
        if kept && let Some(said) = crate::worker::deploy::say_forgotten(&forgotten) {
            say.line(&said);
        }
        let left = kept.then(|| left_over(&env, released, &removal));
        let mut details = failure_details(&removal, released, &forgotten, left.as_ref());
        details["hosts_error"] = json!(PinLeft::error(stayed.as_ref()));
        return Err(with_pin_left(e.details(details), stayed.as_ref(), say));
    }
    let rewritten = record.forget(&env);
    // What still runs and is no longer on record: every line on a plain
    // delete, the ones erpc does not end on a release.
    let left_running: Vec<&Line> = env
        .lines
        .iter()
        .filter(|l| !release_server || released.kept_ids.contains(&l.id))
        .collect();
    let mut answer = what_was_released(released);
    answer.extend(json_fields(json!({
        "removed": matches!(removal, Removal::Done).then_some(id.as_str()),
        "removal": removal.as_str(),
        "lines_kept": released.kept,
        "lines_forgotten": ids(&forgotten),
        "lines_left_running": left_running,
        "server_left_running": server_left_running(&env, release_server)
            .filter(|_| released.server_gone.is_none()),
        "starts_forgotten": env.starting,
        "backup": backup,
        "erpc_toml": rewritten.is_ok(),
        "hosts_error": PinLeft::error(stayed.as_ref()),
    })));
    let answer = Value::Object(answer);
    let mut text = match (&removal, &env.host) {
        (Removal::Done, _) => t!("worker_remote.delete.removed", id = id.as_str()),
        (Removal::Skipped, Some(host)) => {
            t!("worker_remote.delete.skipped", env = app.env, host)
        }
        _ => t!("worker_remote.delete.forgotten", env = app.env),
    };
    if release_server {
        say_released(&mut text, released, ends_server(&env));
    } else {
        // A server the person agreed is missing from the account is said
        // to leave the record unended, and not to be charged.
        let env = match &released.server_gone {
            Some(gone) => {
                text.push_str(&gone_sentence(gone));
                Env {
                    resource: None,
                    ..env.clone()
                }
            }
            None => env.clone(),
        };
        // What the account is charged for now, when it can be read: an
        // ended server or line is not said to be charged.
        let hourly =
            server_left_running(&env, false).is_some() || env.lines.iter().any(|l| l.hourly);
        let charged = if hourly {
            match crate::worker::vps::Api::open().await {
                Ok(api) => crate::worker::vps::charged(&api).await.ok(),
                Err(_) => None,
            }
        } else {
            None
        };
        say_still_charged(&mut text, &env, charged.as_deref());
    }
    match rewritten {
        Ok(()) => {
            if let Some(said) = crate::worker::deploy::say_forgotten(&forgotten) {
                text.push('\n');
                text.push_str(&said);
            }
        }
        Err(e) => {
            use core::fmt::Write as _;
            let _ = write!(
                text,
                "\nwarning: {}",
                t!(
                    "worker_remote.delete.still_in_toml",
                    env = app.env,
                    error = e
                )
            );
        }
    }
    if let Some(stayed) = &stayed {
        text.push('\n');
        text.push_str(&stayed.said());
    }
    Ok((answer, text))
}

/// The warning that the host key of a server ended may still be pinned at
/// a first login (`vps_hosts.json`), and why (`error`): with the address
/// whose entry to remove, when it is known.
pub(crate) fn pin_left(error: &str, host: Option<&str>) -> String {
    let said = match host {
        Some(host) => t!(
            "worker_remote.delete.pin_left_at",
            error,
            host = crate::storage::clean(host)
        ),
        None => t!("worker_remote.delete.pin_left", error),
    };
    format!("warning: {said}")
}

/// The host key of a server ended that could not be forgotten: why
/// (`hosts_error` under `--json`), and the address whose entry it would
/// be, when that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinLeft {
    pub(crate) error: String,
    pub(crate) host: Option<String>,
}

impl PinLeft {
    /// The warning that says it ([`pin_left`]).
    pub(crate) fn said(&self) -> String {
        pin_left(&self.error, self.host.as_deref())
    }

    /// Why, for `hosts_error`.
    pub(crate) fn error(left: Option<&Self>) -> Option<&str> {
        left.map(|l| l.error.as_str())
    }
}

/// `e`, a failure after the host key of a server ended was to be
/// forgotten, with the pin it left (`left`), when it left one: said on
/// standard error (`say`), and `hosts_error` in its details for `--json`,
/// beside what they hold.
pub(crate) fn with_pin_left(mut e: CliError, left: Option<&PinLeft>, say: &Say) -> CliError {
    let Some(left) = left else {
        return e;
    };
    say.line(&left.said());
    match &mut e.details {
        Some(Value::Object(fields)) => {
            fields.insert("hosts_error".to_owned(), json!(left.error));
        }
        Some(_) => {}
        None => e.details = Some(json!({ "hosts_error": left.error })),
    }
    e
}

/// The server `released` ended, as its pins are known ([`ended_server`]):
/// none when it ended none (a plain delete, a server missing from the
/// account and only taken off the record, an end that failed), whatever
/// else failed.
fn ended_pins<'a>(env: &'a Env, released: &Released) -> Option<crate::ai::vps_access::Ended<'a>> {
    released.server.as_ref()?;
    ended_server(env)
}

/// The server on record for `env`, as its pins are known once it is
/// ended: its VPS id, and its address and host key.
fn ended_server(env: &Env) -> Option<crate::ai::vps_access::Ended<'_>> {
    let resource = env.resource.as_ref()?;
    let vps_id = if resource.kind == ResourceKind::BareMetal {
        None
    } else {
        resource.id.parse().ok()
    };
    Some(crate::ai::vps_access::Ended {
        vps_id,
        at: env.host.as_deref().zip(env.host_key.as_deref()),
        ..crate::ai::vps_access::Ended::default()
    })
}

/// What a failed delete tells a script: what it ended and dropped, and,
/// when what is left was written (`on_record`), the lines it forgot and
/// what stays on record. Null where the write failed: nothing changed.
fn failure_details(
    removal: &Removal,
    released: &Released,
    forgotten: &[Line],
    on_record: Option<&Env>,
) -> Value {
    let mut details = what_was_released(released);
    details.extend(json_fields(json!({
        "removal": removal.as_str(),
        "lines_forgotten": on_record.map(|_| ids(forgotten)),
        "on_record": on_record,
    })));
    Value::Object(details)
}

/// What a release ended, dropped and took off the record, as a delete's
/// JSON says it, done or not.
fn what_was_released(released: &Released) -> serde_json::Map<String, Value> {
    json_fields(json!({
        "server_ended": released.server.clone().unwrap_or(Value::Null),
        "lines_ended": released.lines,
        "lines_dropped": released.dropped,
    }))
}

/// The fields of a JSON object written with `json!`.
fn json_fields(object: Value) -> serde_json::Map<String, Value> {
    match object {
        Value::Object(fields) => fields,
        _ => serde_json::Map::new(),
    }
}

/// The yes a delete goes on with, and the account the person agreed the
/// server is missing from: the only way a server leaves the record unended
/// ([`server_end`]). A server missing from the account signed in to
/// (`missing`: that account and the server) is taken off the record
/// unended only on the yes of a person who can be asked (`can_ask`: at a
/// terminal, not under `--json`) to a question that names the account,
/// since only they can tell whether it has ended or is another account's:
/// `--yes` does not answer it, and with nobody to ask nothing is done. Any
/// other delete asks as it always did (`go_ahead`), and its server is
/// ended as before.
fn agreed<'a>(
    missing: Option<(&'a str, &Resource)>,
    can_ask: bool,
    ask: impl FnOnce(&str) -> Result<bool, CliError>,
    go_ahead: impl FnOnce() -> Result<(), CliError>,
) -> Result<Option<&'a str>, CliError> {
    let Some((account, server)) = missing else {
        return go_ahead().map(|()| None);
    };
    let (kind, id) = (server.kind.as_str(), server.id.as_str());
    if !can_ask {
        return Err(CliError::new(
            Code::NeedsTerminal,
            t!(
                "worker_remote.delete.missing_needs_person",
                kind,
                id,
                account
            ),
        )
        .hint(t!("worker_remote.delete.missing_needs_person_hint")));
    }
    if ask(&t!("worker_remote.delete.missing_ask", kind, id, account))? {
        Ok(Some(account))
    } else {
        Err(CliError::new(
            Code::Declined,
            t!(
                "tui.picker.said_no_to",
                refused = t!("worker_remote.delete.refused")
            ),
        ))
    }
}

/// The hourly ERPC server a plain delete forgets while it still runs and
/// is charged; none on a release, which ends it or fails.
fn server_left_running(env: &Env, release_server: bool) -> Option<&Resource> {
    env.resource
        .as_ref()
        .filter(|r| !release_server && r.hourly && !r.id.is_empty())
}

/// The ids of `lines`.
fn ids(lines: &[Line]) -> Vec<&str> {
    lines.iter().map(|l| l.id.as_str()).collect()
}

/// What `delete` asks before it takes lines off the record.
fn forget_prompt(lines: &[Line]) -> Option<String> {
    (!lines.is_empty()).then(|| {
        let names: Vec<String> = lines
            .iter()
            .map(|l| t!("worker_remote.line_label", kind = l.kind.label(), id = l.id))
            .collect();
        tn!(
            "worker_remote.forget_prompt",
            lines.len(),
            lines = names.join(", ")
        )
    })
}

/// What ssh says when it could not connect at all, rather than a command
/// failing on the server.
const NOT_CONNECTED: [&str; 6] = [
    "ssh: connect to host",
    "Could not resolve hostname",
    "Network is unreachable",
    "No route to host",
    "Connection timed out",
    "Connection refused",
];

/// `e`, or, when ssh could not reach the server at all, an error that says
/// so in erpc's words and how to take a server that is gone (an ended VPS)
/// off the record, instead of ssh's own line.
fn unreached(app: &App, e: CliError) -> CliError {
    if !NOT_CONNECTED.iter().any(|m| e.message.contains(m)) {
        return e;
    }
    let Ok((_, m)) = load_env(app) else {
        return e;
    };
    let Some(env) = m.env.get(&app.env) else {
        return e;
    };
    let host = env.host.as_deref().unwrap_or_default();
    let vps = env
        .resource
        .as_ref()
        .filter(|r| !r.id.is_empty())
        .map_or_else(String::new, |r| {
            t!("worker_remote.unreached.which", id = r.id)
        });
    CliError::new(
        Code::Network,
        t!("worker_remote.unreached.message", host, vps),
    )
    .hint(unreached_hint(env, &[], &app.scope()))
}

/// The way out when the server cannot be reached: `--forget`, with
/// `--release-server` whenever anything charged by the hour is on record,
/// so that following it never forgets what is still charged beyond the
/// lines the operator asked to forget (`forgotten`), which it repeats.
fn unreached_hint(env: &Env, forgotten: &[Line], scope: &str) -> String {
    let charged = ends_server(env) || env.lines.iter().any(|l| l.hourly);
    let mut command = if charged {
        "--release-server --forget".to_owned()
    } else {
        "--forget".to_owned()
    };
    for line in forgotten {
        command.push_str(" --forget-line ");
        command.push_str(&line.id);
    }
    let command = format!("erpc worker delete {command}{scope}");
    let mut hint = if charged {
        t!("worker_remote.unreached.charged", command)
    } else {
        t!("worker_remote.unreached.plain", command)
    };
    if env.backup.is_some() {
        hint.push_str(&t!(
            "worker_remote.unreached.backup",
            command = format!("erpc worker backup off{scope}")
        ));
    }
    hint
}

/// What `delete` says it is about to do: with `--forget`, and with the
/// hourly server on record missing from the account signed in to
/// (`missing`, that account, asked only as [`asks_account`] says), which
/// is not ended but leaves the record: the person's yes is given knowing
/// which account was looked at.
fn delete_prompt(
    env: &Env,
    id: &UnitId,
    env_name: &str,
    release_server: bool,
    (forget, missing): (bool, Option<&str>),
) -> String {
    let server = env.resource.as_ref();
    let (kind, server_id) = server.map_or(("", ""), |r| (r.kind.as_str(), r.id.as_str()));
    format!(
        "{}{}",
        match (&env.host, &env.resource) {
            (Some(host), _) if forget => t!(
                "worker_remote.delete_prompt.forget_unreached",
                env = env_name,
                host,
                id = id.as_str()
            ),
            (Some(host), _) => t!("worker_remote.delete_prompt.remove", id = id.as_str(), host),
            (None, Some(_)) => t!("worker_remote.delete_prompt.never_reached", env = env_name),
            (None, None) => t!("worker_remote.delete_prompt.no_server", env = env_name),
        },
        match (
            release_server,
            env.lines.is_empty(),
            ends_server(env),
            missing
        ) {
            (true, true, true, Some(account)) => t!(
                "worker_remote.delete_prompt.then_missing",
                kind,
                id = server_id,
                account
            ),
            (true, false, true, Some(account)) => t!(
                "worker_remote.delete_prompt.then_lines_missing",
                kind,
                id = server_id,
                account
            ),
            (true, true, true, None) => t!("worker_remote.delete_prompt.then_server"),
            (true, false, true, None) => t!("worker_remote.delete_prompt.then_lines_and_server"),
            (true, false, false, _) => t!("worker_remote.delete_prompt.then_lines"),
            (true, true, false, _) => t!("worker_remote.delete_prompt.no_server_to_end"),
            // `--forget` of a server never reached and missing from the
            // account: it leaves the record unended; the lines run on.
            (false, _, true, Some(account)) => {
                let mut said = t!(
                    "worker_remote.delete_prompt.forget_missing",
                    kind,
                    id = server_id,
                    account
                );
                let lines = hourly_items(&Env {
                    resource: None,
                    ..env.clone()
                });
                if !lines.is_empty() {
                    said.push_str(&t!(
                        "worker_remote.delete_prompt.keeps_charging",
                        items = lines.join(", ")
                    ));
                }
                said
            }
            // A plain delete leaves the hourly server and lines running:
            // said before the yes, not only after.
            (false, ..) => {
                let items = hourly_items(env);
                if items.is_empty() {
                    String::new()
                } else {
                    t!(
                        "worker_remote.delete_prompt.keeps_charging",
                        items = items.join(", ")
                    )
                }
            }
        }
    )
}

/// How taking the worker off its server went.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Removal {
    /// Removed.
    Done,
    /// No server is on record: nothing is on one.
    NoHost,
    /// Not reached, as the operator asked (`--forget`): they say the
    /// worker no longer runs there.
    Skipped,
    /// It could not be removed, and why.
    Failed(String),
}

impl Removal {
    /// The name a script reads.
    const fn as_str(&self) -> &'static str {
        match self {
            Self::Done => "removed",
            Self::NoHost => "no_server_on_record",
            Self::Skipped => "not_reached_as_asked",
            Self::Failed(_) => "failed",
        }
    }
}

/// A delete refused before anything is done: a plain delete of an
/// environment whose server was bought and never reached would forget the
/// only record of it, still charged. With `--forget` (`forget`), an hourly
/// server is not refused here from the record alone, which may be stale
/// (the server ended in the dashboard, say): the account is asked first,
/// and [`refuse_unconfirmed`] refuses it unless the account has no such
/// server.
fn refuse_delete(
    env: &Env,
    (release_server, forget): (bool, bool),
    scope: &str,
) -> Option<CliError> {
    let resource = env.resource.as_ref()?;
    if release_server || env.host.is_some() || forgets_on_account(env, release_server, forget) {
        return None;
    }
    Some(
        failed(if resource.hourly {
            t!(
                "worker_remote.refuse.hourly",
                kind = resource.kind.as_str(),
                id = resource.id
            )
        } else {
            t!(
                "worker_remote.refuse.plain",
                kind = resource.kind.as_str(),
                id = resource.id
            )
        })
        .hint({
            let mut hint = t!(
                "worker_remote.refuse.hint",
                deploy = format!("erpc worker deploy{scope}"),
                delete = format!("erpc worker delete --release-server{scope}")
            );
            // `--forget` is named only where it would ask the account.
            if !forget && forgets_on_account(env, false, true) {
                hint.push_str(&t!(
                    "worker_remote.refuse.forget_hint",
                    forget = format!("erpc worker delete --forget{scope}")
                ));
            }
            hint
        }),
    )
}

/// Whether a plain `delete --forget` (`forget`, not `release_server`)
/// takes the hourly server on record, never reached, off the record only
/// as the account signed in to says: when the account no longer has it.
/// Only an hourly VPS can be looked up there ([`crate::worker::vps::on_account`]);
/// any other server is refused from the record, as it always was.
fn forgets_on_account(env: &Env, release_server: bool, forget: bool) -> bool {
    !release_server
        && forget
        && env.host.is_none()
        && ends_server(env)
        && env
            .resource
            .as_ref()
            .is_some_and(|r| r.kind == ResourceKind::Vps)
}

/// The refusal of a plain `delete --forget` of an hourly server never
/// reached ([`forgets_on_account`]) once the account has been asked
/// (`seen`): it goes on only when the account signed in to does not have
/// the server, which the person is then asked about ([`agreed`]). One the
/// account still has is charged, and one it could not be asked about may
/// be: either is refused, as it always was, with how to go on.
fn refuse_unconfirmed(
    env: &Env,
    (release_server, forget): (bool, bool),
    seen: &OnAccount,
    scope: &str,
) -> Option<CliError> {
    if !forgets_on_account(env, release_server, forget) {
        return None;
    }
    let resource = env.resource.as_ref()?;
    let (kind, id) = (resource.kind.as_str(), resource.id.as_str());
    let delete = format!("erpc worker delete --release-server{scope}");
    match seen {
        OnAccount::Missing { .. } => None,
        OnAccount::There => Some(
            failed(t!("worker_remote.refuse.forget_there", kind, id))
                .hint(t!("worker_remote.refuse.forget_there_hint", delete)),
        ),
        OnAccount::Unknown => Some(
            failed(t!("worker_remote.refuse.forget_unknown", kind, id))
                .hint(t!("worker_remote.refuse.forget_unknown_hint", delete)),
        ),
    }
}

/// The stop `delete --release-server --yes` makes before anything is
/// removed when the server it would end is, or may be, another app's or
/// environment's too: named by `listed`, which gives what else this
/// machine's list has and is read only when `--yes` (`yes`) would end the
/// server on record. Without `--yes` each end is asked, and nothing stops
/// here.
fn shared_server_stop(
    (release_server, yes): (bool, bool),
    env: &Env,
    listed: impl FnOnce() -> Result<Vec<Listed>, CliError>,
    scope: &str,
) -> Option<CliError> {
    if !(release_server && yes && ends_server(env)) {
        return None;
    }
    let (sharing, unread) = match listed() {
        Ok(listed) => (
            sharing_server(env, &listed),
            listed.iter().any(|l| l.record.is_none() && !l.in_account),
        ),
        Err(e) => return Some(e),
    };
    (!sharing.is_empty()).then(|| {
        let delete = format!("erpc worker delete --release-server{scope}");
        CliError::new(
            Code::Usage,
            t!(
                "worker_remote.delete.server_shared",
                others = sharing.join(", ")
            ),
        )
        .hint(if unread {
            t!("worker_remote.delete.server_shared_unread_hint", delete)
        } else {
            t!("worker_remote.delete.server_shared_hint", delete)
        })
    })
}

/// The other environments on this machine's list that are, or may be, on
/// the server at `host`, by name: for the delete of environment `env_name`
/// of `m` kept in the ERPC account, whose server the account knows by that
/// address. One whose facts cannot be read here (one kept in the account,
/// an erpc.toml or an item that cannot be read) may be.
///
/// # Errors
///
/// When the list itself cannot be read.
pub(crate) fn sharing_host(
    path: &std::path::Path,
    m: &Manifest,
    env_name: &str,
    host: &str,
) -> Result<Sharing, CliError> {
    sharing_host_in(m, env_name, host, || {
        listed_on_this_machine(&app_dir(path), m, env_name)
    })
}

/// What of this machine's list is, or may be, on a server, as each is
/// named, and whether one of them could not be read (its erpc.toml or
/// 1Password item), which fixing it would settle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Sharing {
    pub(crate) named: Vec<String>,
    pub(crate) unread: bool,
}

impl Sharing {
    /// `named`, none of them unread.
    #[cfg(test)]
    pub(crate) fn named(named: Vec<String>) -> Self {
        Self {
            named,
            unread: false,
        }
    }
}

/// [`sharing_host`], with what else this machine's list has from `listed`.
/// An environment `m` does not have is refused: nothing would be compared,
/// and the check would pass for no reason.
fn sharing_host_in(
    m: &Manifest,
    env_name: &str,
    host: &str,
    listed: impl FnOnce() -> Result<Vec<Listed>, CliError>,
) -> Result<Sharing, CliError> {
    let Some(mut env) = m.env.get(env_name).cloned() else {
        return Err(CliError::new(
            Code::Failed,
            t!("worker_remote.delete.no_env_to_compare", env = env_name),
        ));
    };
    env.host = Some(host.to_owned());
    env.account = false;
    let listed = listed()?;
    Ok(Sharing {
        named: sharing_server(&env, &listed),
        unread: listed.iter().any(|l| l.record.is_none() && !l.in_account),
    })
}

/// The directory of the app whose erpc.toml is at `path`, made absolute:
/// a bare `erpc.toml` has an empty parent, which names no directory.
fn app_dir(path: &std::path::Path) -> std::path::PathBuf {
    std::path::absolute(path)
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_default()
}

/// An environment on this machine's list besides the one being deleted:
/// what to call it, and its record with the server facts, or `None` when
/// they could not be read (its 1Password item, or its app's erpc.toml that
/// is there).
struct Listed {
    name: String,
    record: Option<Env>,
    /// Whether it is kept in the ERPC account: this list does not say which
    /// server it is on, so its server is not known here, as one that could
    /// not be read is not.
    in_account: bool,
}

/// [`listed_besides`] on this machine's list, with the facts of an
/// environment kept in 1Password read from its item.
///
/// # Errors
///
/// When the list itself cannot be read.
fn listed_on_this_machine(
    dir: &std::path::Path,
    m: &Manifest,
    env_name: &str,
) -> Result<Vec<Listed>, CliError> {
    let index = crate::worker::index_path().and_then(|p| {
        erpc_worker::index::Index::load(&p).map_err(|e| CliError::new(Code::Failed, e))
    })?;
    Ok(listed_besides(
        dir,
        (m, env_name),
        &index.workers,
        &crate::worker::inventory::read,
    ))
}

/// What reads environment `env` of app `app` from its item in `vault`, as
/// [`crate::worker::inventory::read`] does.
type ItemReader<'a> = &'a dyn Fn(&str, &str, &str) -> Result<Option<Env>, String>;

/// The other environments of `m` and of the apps in `entries` besides the
/// one in `dir`, each with its server facts: from erpc.toml, or for one
/// kept in 1Password, from its item through `read`. The environment being
/// deleted (`env_name`) is left out under any checkout of the app: the
/// same app and environment is the same worker. An app whose erpc.toml is
/// gone is passed over; one whose erpc.toml is there and cannot be read or
/// parsed, and one whose item cannot be read, are listed with no facts.
fn listed_besides(
    dir: &std::path::Path,
    (m, env_name): (&Manifest, &str),
    entries: &[erpc_worker::index::Entry],
    read: ItemReader<'_>,
) -> Vec<Listed> {
    let canonical =
        |d: &std::path::Path| std::fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf());
    let this = canonical(dir);
    let others = |app: &Manifest| {
        app.env
            .iter()
            .filter(|(name, _)| !(app.name == m.name && name.as_str() == env_name))
            .map(|(name, e)| with_facts(&app.name, name, e, read))
            .collect::<Vec<_>>()
    };
    let mut listed = others(m);
    for entry in entries.iter().filter(|e| canonical(&e.dir) != this) {
        let file = entry.dir.join(erpc_worker::manifest::FILE_NAME);
        match Manifest::load(&file) {
            Ok(other) => listed.extend(others(&other)),
            Err(_) if matches!(file.try_exists(), Ok(false)) => {}
            Err(_) => listed.push(Listed {
                name: entry.name.clone(),
                record: None,
                in_account: false,
            }),
        }
    }
    listed
}

/// Environment `name` of app `app` as `<app> --env <name>`, with its
/// server facts: those in `env`, or for one kept in 1Password, its item's
/// through `read`. One kept in the ERPC account has none here, and is
/// listed with none: not as one with no server.
fn with_facts(app: &str, name: &str, env: &Env, read: ItemReader<'_>) -> Listed {
    let record = match &env.inventory {
        _ if env.account => None,
        None => Some(env.clone()),
        Some(inventory) => match read(&inventory.vault, app, name) {
            Ok(Some(facts)) => Some(erpc_worker::inventory::merged(env, facts)),
            // No item yet: nothing was deployed, so there is no server.
            Ok(None) => Some(env.clone()),
            Err(_) => None,
        },
    };
    Listed {
        name: format!("{app} --env {name}"),
        record,
        in_account: env.account,
    }
}

/// What of `listed` is, or may be, on the server `env` is on, as each is
/// named: one on the same server, and one whose server could not be read.
fn sharing_server(env: &Env, listed: &[Listed]) -> Vec<String> {
    let mut named: Vec<String> = Vec::new();
    for l in listed {
        let name = match &l.record {
            Some(record) if same_server(env, record) => l.name.clone(),
            Some(_) => continue,
            None if l.in_account => {
                t!("worker_remote.delete.server_in_account", name = l.name)
            }
            None => t!("worker_remote.delete.server_unknown", name = l.name),
        };
        if !named.contains(&name) {
            named.push(name);
        }
    }
    named
}

/// Whether records `a` and `b` are on one server: the same ERPC server, by
/// kind and id, or the same address as written.
fn same_server(a: &Env, b: &Env) -> bool {
    let id = |e: &Env| {
        e.resource
            .as_ref()
            .filter(|r| !r.id.is_empty())
            .map(|r| (r.kind, r.id.clone()))
    };
    let same_id = id(a).is_some() && id(a) == id(b);
    let same_host = a.host.is_some() && a.host == b.host;
    same_id || same_host
}

/// Why the record must stay after the removal and the release: a worker
/// that could not be removed may still run (with its key), unless its
/// server was ended.
fn must_keep(removal: &Removal, released: &Released, host: Option<&str>) -> Option<String> {
    match removal {
        Removal::Failed(e) if released.server.is_none() => Some(t!(
            "worker_remote.must_keep",
            host = host.map_or_else(|| t!("worker_remote.its_server"), str::to_owned),
            error = e
        )),
        _ => None,
    }
}

/// After a plain delete: what still runs, perhaps charged, and is no
/// longer on record. With what the account is charged for (`charged`), an
/// hourly server or line not among it is not mentioned: it is gone.
fn say_still_charged(text: &mut String, env: &Env, charged: Option<&[(String, i64)]>) {
    use core::fmt::Write as _;
    let server_charged = |r: &erpc_worker::manifest::Resource| {
        let kind = match r.kind {
            erpc_worker::manifest::ResourceKind::BareMetal => "bare_metal",
            _ => "vps",
        };
        charged.is_none_or(|c| {
            r.id.parse::<i64>()
                .is_ok_and(|id| c.iter().any(|(t, n)| t == kind && *n == id))
        })
    };
    if let Some(r) = server_left_running(env, false).filter(|r| server_charged(r)) {
        let _ = write!(
            text,
            "\nwarning: {}",
            t!(
                "worker_remote.still_charged.server",
                kind = r.kind.as_str(),
                id = r.id
            )
        );
    }
    for hourly in [true, false] {
        let ids: Vec<&str> = env
            .lines
            .iter()
            .filter(|l| l.hourly == hourly)
            .filter(|l| !hourly || charged.is_none_or(|c| crate::worker::vps::is_charged(c, l)))
            .map(|l| l.id.as_str())
            .collect();
        if !ids.is_empty() {
            let ids = ids.join(", ");
            let _ = write!(
                text,
                "\nwarning: {}",
                if hourly {
                    t!("worker_remote.still_charged.line_hourly", ids)
                } else {
                    t!("worker_remote.still_charged.line_not_hourly", ids)
                }
            );
        }
    }
}

/// What `delete --release-server` ended, and what it could not.
#[derive(Default)]
struct Released {
    /// The lines ended, as user-api answered.
    lines: Vec<Value>,
    /// The lines on record the account is no longer charged for.
    dropped: Vec<String>,
    /// The server ended, as user-api answered.
    server: Option<Value>,
    /// The server on record, missing from the account signed in to: not
    /// ended, and off the record.
    server_gone: Option<GoneServer>,
    /// What could not be ended, and why.
    failed: Vec<String>,
    /// The ids of the lines that could not be ended.
    lines_failed: Vec<String>,
    /// The lines not billed by the hour, which erpc does not end.
    kept: Vec<String>,
    /// Their ids, which stay on record if anything else does.
    kept_ids: Vec<String>,
}

/// A server that leaves the record without being ended: which, and the
/// account it is missing from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GoneServer {
    server: Resource,
    account: String,
}

/// What a release does with the hourly server on record.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ServerEnd<'a> {
    /// End it.
    End,
    /// Missing from `account`: not ended; it leaves the record.
    Gone(&'a str),
}

/// What a release (or a plain `--forget`) does with the server, from the account the person
/// agreed it is missing from (`missing`, from [`agreed`]; asked only as
/// [`asks_account`] says) and from how the removal went: a missing server
/// leaves the record only when no worker could be on it as far as erpc
/// knows, never reached (`NoHost`), or not reached because the person said
/// so (`--forget`, `Skipped`). Whatever an attempt to reach a server
/// answered, erpc never judges from it that the server has ended.
fn server_end<'a>(missing: Option<&'a str>, removal: &Removal) -> ServerEnd<'a> {
    match (missing, removal) {
        (Some(account), Removal::NoHost | Removal::Skipped) => ServerEnd::Gone(account),
        _ => ServerEnd::End,
    }
}

impl Released {
    /// Whether the server is off the account: ended now, or before.
    const fn server_off(&self) -> bool {
        self.server.is_some() || self.server_gone.is_some()
    }
}

/// That `gone` was not ended and leaves the record, as it is missing
/// from the account signed in to.
fn gone_sentence(gone: &GoneServer) -> String {
    t!(
        "worker_remote.released.server_gone",
        kind = gone.server.kind.as_str(),
        id = gone.server.id,
        account = gone.account
    )
}

/// The hourly server on record that leaves it unended, as `server` says
/// ([`server_end`]): none unless it is missing from the account.
fn gone_server(env: &Env, server: &ServerEnd<'_>) -> Option<GoneServer> {
    match server {
        ServerEnd::Gone(account) => {
            env.resource
                .as_ref()
                .filter(|_| ends_server(env))
                .map(|r| GoneServer {
                    server: r.clone(),
                    account: (*account).to_owned(),
                })
        }
        ServerEnd::End => None,
    }
}

/// What a release ended, dropped and kept, in words.
fn say_released(text: &mut String, released: &Released, had_server: bool) {
    use core::fmt::Write as _;
    if !released.lines.is_empty() {
        text.push_str(&t!("worker_remote.released.lines"));
    }
    for gone in &released.dropped {
        text.push_str(&t!("worker_remote.released.dropped", line = gone));
    }
    if released.server.is_some() {
        text.push_str(&t!("worker_remote.released.server"));
    } else if let Some(gone) = &released.server_gone {
        text.push_str(&gone_sentence(gone));
    } else if !had_server {
        text.push_str(&t!("worker_remote.released.no_server"));
    }
    for kept in &released.kept {
        let _ = write!(
            text,
            "\nwarning: {}",
            t!("worker_remote.released.kept", line = kept)
        );
    }
}

/// What a release does with one recorded line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEnd {
    /// End it.
    End,
    /// Nothing to end: the account is not charged for it.
    Drop,
    /// Not billed by the hour: erpc does not end it, and says so.
    Keep,
}

/// What a release does with `line`, given whether user-api lists it and
/// what the account is charged for (`None` where that could not be read:
/// then it tries to end it). It is dropped only when it is gone by the rule
/// deploy goes by too ([`crate::worker::vps::is_gone`]): a line just started
/// is ended, and stays on record if that fails.
fn line_end(line: &Line, listed: Option<bool>, charged: Option<&[(String, i64)]>) -> LineEnd {
    if !line.hourly {
        return LineEnd::Keep;
    }
    match (listed, charged) {
        (Some(listed), Some(charged))
            if crate::worker::vps::is_gone(
                (true, line.is_pending()),
                listed,
                crate::worker::vps::is_charged(charged, line),
            ) =>
        {
            LineEnd::Drop
        }
        _ => LineEnd::End,
    }
}

/// The hourly server whose place on the account `delete` asks about: on
/// `--release-server`, one never reached, or one the person said is not to
/// be reached (`forget`); on a plain `--forget`, one never reached, which
/// the record alone would keep charged ([`forgets_on_account`]). A server
/// that was reached is removed from and ended as before, whatever the
/// account says: only the person can say it no longer answers.
fn asks_account(env: &Env, release_server: bool, forget: bool) -> Option<&Resource> {
    let asks = if release_server {
        env.host.is_none() || forget
    } else {
        forgets_on_account(env, release_server, forget)
    };
    env.resource.as_ref().filter(|_| asks && ends_server(env))
}

/// What the account signed in to says of the server [`asks_account`]
/// names ([`crate::worker::vps::on_account`]). Without a session it is not
/// known: the end is tried as before, and says why it failed.
async fn account_view(env: &Env, release_server: bool, forget: bool, say: &Say) -> OnAccount {
    let Some(resource) = asks_account(env, release_server, forget) else {
        return OnAccount::Unknown;
    };
    match crate::worker::vps::Api::open().await {
        Ok(api) => crate::worker::vps::on_account(&api, resource, say).await,
        Err(_) => OnAccount::Unknown,
    }
}

/// Whether `env` has an hourly ERPC server on record to end. One that has
/// none (a server of one's own, or what a partial release left) has
/// nothing to end, which is not a failure.
fn ends_server(env: &Env) -> bool {
    env.resource
        .as_ref()
        .is_some_and(|r| r.hourly && !r.id.is_empty())
}

/// Ends `env`'s lines, then its hourly server as `server` says, whatever
/// happens to each line: a line that cannot be ended never keeps the
/// server charged. With `--yes` (`yes`) each end is said and done; without
/// it, each is asked at a terminal.
async fn release(env: &Env, say: &Say, server: ServerEnd<'_>, yes: bool) -> Released {
    release_through(env, say, server, yes, crate::worker::vps::Api::open).await
}

/// [`release`], with the lines ended through the session `open` gives,
/// in which `--yes` (`yes`) answers each end as it does the server's. The
/// lines are ended whatever becomes of the server: one missing from the
/// account (`ServerEnd::Gone`) leaves its lines, a UDP Forwarding line
/// sending to it among them, to be ended like any other.
async fn release_through<O, F>(
    env: &Env,
    say: &Say,
    server: ServerEnd<'_>,
    yes: bool,
    open: O,
) -> Released
where
    O: FnOnce() -> F,
    F: core::future::Future<Output = Result<crate::worker::vps::Api, CliError>>,
{
    let mut out = Released::default();
    if !env.lines.is_empty() {
        match open().await.map(|api| api.releasing(yes)) {
            Ok(api) => {
                // What the account is charged for: a line on record that is
                // not among it has nothing to end.
                let charged = crate::worker::vps::charged(&api).await.ok();
                for line in &env.lines {
                    let label = format!("{} line {}", line.kind.label(), line.id);
                    // Whether it is listed matters only for one not charged.
                    let listed = match &charged {
                        Some(c) if !crate::worker::vps::is_charged(c, line) => {
                            crate::worker::vps::line_row(&api, line.kind, &line.id)
                                .await
                                .ok()
                                .map(|row| row.is_some())
                        }
                        _ => None,
                    };
                    match line_end(line, listed, charged.as_deref()) {
                        LineEnd::Drop => {
                            out.dropped.push(label);
                            continue;
                        }
                        LineEnd::Keep => {
                            out.kept.push(label);
                            out.kept_ids.push(line.id.clone());
                            continue;
                        }
                        LineEnd::End => {}
                    }
                    match crate::worker::vps::end_line(&api, line, say).await {
                        Ok(answer) => out.lines.push(answer),
                        Err(e) => {
                            out.failed.push(format!(
                                "{}: {}",
                                t!(
                                    "worker_remote.line_label",
                                    kind = line.kind.label(),
                                    id = line.id
                                ),
                                e.message
                            ));
                            out.lines_failed.push(line.id.clone());
                        }
                    }
                }
            }
            Err(e) => {
                for line in &env.lines {
                    out.lines_failed.push(line.id.clone());
                }
                out.failed
                    .push(t!("worker_remote.release.lines_failed", error = e.message));
            }
        }
    }
    if let Some(resource) = env.resource.as_ref().filter(|_| ends_server(env)) {
        match server {
            ServerEnd::Gone(account) => {
                out.server_gone = Some(GoneServer {
                    server: resource.clone(),
                    account: account.to_owned(),
                });
            }
            ServerEnd::End => match crate::worker::vps::end(env, say, yes).await {
                Ok(answer) => out.server = Some(answer),
                Err(e) => out
                    .failed
                    .push(t!("worker_remote.release.server_failed", error = e.message)),
            },
        }
    }
    out
}

/// What became of the backup keys on record, from `forget`: the lines that
/// say it, and the problem that keeps the record when its access key is
/// not revoked. The record loses the keys only once they are revoked.
fn backup_forgotten(
    env: &mut Env,
    forgotten: Result<Vec<String>, Vec<String>>,
) -> (Vec<String>, Option<String>) {
    match forgotten {
        Ok(said) => {
            env.backup = None;
            (said, None)
        }
        Err(left) => (
            left.iter().map(|l| format!("left: {l}")).collect(),
            Some(t!(
                "worker_remote.backup_not_revoked",
                why = left.join("; ")
            )),
        ),
    }
}

/// How a delete was asked, for the hint that runs it again.
struct Again<'a> {
    release_server: bool,
    scope: &'a str,
    env: &'a str,
}

/// The failure of a delete that did not end or remove everything, with
/// what was not kept on record, and whether what is left was written.
fn partly_released(
    record: &crate::worker::EnvRecord<'_>,
    env: &Env,
    released: &Released,
    removal: &Removal,
    problems: &[String],
    again: &Again<'_>,
) -> (CliError, bool) {
    let kept = record.save(&left_over(env, released, removal), None);
    let written = kept.is_ok();
    let problems = problems.join("; ");
    let e = failed(match removal {
        Removal::Done => t!("worker_remote.partly.removed", problems),
        Removal::NoHost => t!("worker_remote.partly.no_host", problems),
        Removal::Skipped => t!("worker_remote.partly.skipped", problems),
        Removal::Failed(_) => t!("worker_remote.partly.not_removed", problems),
    })
    .hint(match kept {
        Ok(()) => retry_hint(env, released, removal, again),
        Err(err) => t!("worker_remote.partly.not_kept", error = err),
    });
    (e, written)
}

/// How to carry on after a delete that left something on record.
fn retry_hint(env: &Env, released: &Released, removal: &Removal, again: &Again<'_>) -> String {
    let flags = match (again.release_server, matches!(removal, Removal::Skipped)) {
        (true, true) => " --release-server --forget",
        (true, false) => " --release-server",
        (false, true) => " --forget",
        (false, false) => "",
    };
    let mut hint = t!(
        "worker_remote.retry.again",
        command = format!("erpc worker delete{flags}{scope}", scope = again.scope)
    );
    if env.backup.is_some() {
        hint.push_str(&t!("worker_remote.retry.backup"));
        hint.push_str(&crate::worker::backup::stuck(again.env));
    }
    if ends_server(env) && !released.server_off() {
        hint.push_str(&t!("worker_remote.retry.server"));
    }
    if !released.lines_failed.is_empty() {
        hint.push_str(&t!("worker_remote.retry.lines"));
    }
    if matches!(removal, Removal::Failed(_)) {
        hint.push_str(&t!("worker_remote.retry.forget"));
    }
    hint
}

/// What stays on record after a delete that did not do everything: the
/// lines not ended, and the server, whole, when the worker may still run
/// on it or it was not ended.
fn left_over(env: &Env, released: &Released, removal: &Removal) -> Env {
    // The lines not ended, and the ones erpc does not end (not hourly).
    let lines = env
        .lines
        .iter()
        .filter(|l| released.lines_failed.contains(&l.id) || released.kept_ids.contains(&l.id))
        .cloned()
        .collect();
    // The server is gone from the record once it is ended, or when there
    // was none to end and the worker is off it.
    let worker_off = !matches!(removal, Removal::Failed(_));
    if released.server_off() || (worker_off && !ends_server(env)) {
        // The backup keys stay while they are not revoked.
        Env {
            inventory: env.inventory.clone(),
            lines,
            backup: env.backup.clone(),
            ..Env::default()
        }
    } else {
        Env {
            lines,
            ..env.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use erpc_worker::manifest::{Env, Line, LineKind, Resource, ResourceKind};
    use serde_json::json;

    use erpc_ssh::worker::UnitId;

    #[test]
    fn logs_prints_each_line_of_a_journal_without_what_a_terminal_acts_on() {
        use erpc_ssh::Stream;
        // What a server's journal holds is the app's, or the proxy's, to
        // write: a title change, a screen clear, a carriage return.
        let lines = [
            (
                Stream::Stdout,
                "blocked reason=probe path=\"/x\"\tstatus=403",
            ),
            (Stream::Stdout, "a\u{1b}]0;owned\u{7}\u{1b}[2Jb\rc"),
            (Stream::Stderr, "warn\u{9b}2J \u{202e}txt"),
        ];
        let mut printed = Vec::new();
        super::journal(
            |on_line| {
                for (stream, line) in lines {
                    on_line(stream, line);
                }
                Ok::<(), String>(())
            },
            &mut |line| printed.push(line.to_owned()),
        )
        .expect("read");
        assert_eq!(
            printed,
            [
                "blocked reason=probe path=\"/x\"\tstatus=403",
                "a?]0;owned??[2Jb?c",
                "warn?2J ?txt"
            ]
        );
        // A journal that could not be read is the command's failure.
        let failed =
            super::journal(|_| Err("the connection was closed"), &mut |_| {}).expect_err("failed");
        assert_eq!(failed.message, "the connection was closed");
    }

    #[test]
    fn logs_reads_the_journal_asked_for_and_prints_each_line_as_text() {
        use erpc_ssh::worker::Command as Worker;
        use erpc_ssh::{RemoteCommand, Stream};
        let id = || UnitId::new("bot-prod").expect("id");
        // What the server streams back, whichever journal it is asked
        // for: a line as it should be, and one a terminal would act on.
        let read = |lines: u32, follow: bool, waf: bool| {
            let (mut asked, mut printed) = (Vec::new(), Vec::new());
            super::logs_from(
                id(),
                (lines, follow),
                waf,
                |command: &RemoteCommand, on_line: &mut dyn FnMut(Stream, &str)| {
                    asked.push(command.clone());
                    on_line(Stream::Stdout, "blocked reason=probe status=403");
                    on_line(Stream::Stderr, "a\u{1b}]0;owned\u{7}\u{1b}[2Jb");
                    Ok::<(), String>(())
                },
                &mut |line| printed.push(line.to_owned()),
            )
            .expect("read");
            (asked, printed)
        };
        // The worker's journal, and with `--waf` its WAF's: the server is
        // sent the command for that unit, with the lines and the
        // following asked for.
        let worker = Worker::Logs {
            id: id(),
            lines: 50,
            follow: false,
        };
        let waf = Worker::WafLogs {
            id: id(),
            lines: 7,
            follow: true,
        };
        for (unit, got) in [(worker, read(50, false, false)), (waf, read(7, true, true))] {
            let (asked, printed) = got;
            assert_eq!(asked, [RemoteCommand::Worker(unit)]);
            // Each line is printed, and as text: what the server sent
            // reaches the terminal as `?` where it would act on it.
            assert_eq!(
                printed,
                ["blocked reason=probe status=403", "a?]0;owned??[2Jb"]
            );
        }
        // A journal that could not be read fails the command.
        let failed = super::logs_from(
            id(),
            (7, false),
            true,
            |_: &RemoteCommand, _: &mut dyn FnMut(Stream, &str)| Err("the connection was closed"),
            &mut |_| {},
        )
        .expect_err("failed");
        assert_eq!(failed.message, "the connection was closed");
    }

    #[tokio::test]
    async fn status_asks_the_agent_for_its_status_and_says_the_waf_under_the_worker() {
        use crate::worker::{App, AppFlag, DirFlag};
        use erpc_ssh::worker::Verb;
        let m = erpc_worker::manifest::Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[waf]\nport = 8080\n\
             [env.prod]\nhost = \"203.0.113.10\"\n",
        )
        .expect("valid");
        let app = App::from(AppFlag {
            dir: DirFlag::default(),
            env: "prod".to_owned(),
        });
        // What the agent answers: the worker, and a WAF that was started
        // before its config or its unit on the server last changed.
        let answer = json!({
            "ok": true,
            "agent": { "state": "running", "release": "20261111T090000Z-1a2b3c4d" },
            "current": "20261111T090000Z-1a2b3c4d",
            "previous": null,
            "releases": 1,
            "waf": {
                "unit": "erpc-waf-bot-prod.service",
                "state": "active",
                "active": true,
                "listen": "0.0.0.0:8080",
                "port": 8080,
                "upstream": "127.0.0.1:3000",
                "config": m.waf_config("prod"),
                "started": "before_config",
                "binary": "installed",
                "config_error": null,
                "stats": null,
                "stats_error": null,
            },
        });
        let mut asked = Vec::new();
        let (reported, text) = super::status_from(&m, &app, |verb| {
            asked.push(verb);
            Ok(answer.clone())
        })
        .await
        .expect("a status");
        assert_eq!(asked, [Verb::Status]);
        // The worker, its releases, and the WAF: how it is, and that the
        // rules it runs are not taken for erpc.toml's, with the deploy
        // for this environment.
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!(
            lines[0],
            "bot-prod on 203.0.113.10: running, release 20261111T090000Z-1a2b3c4d"
        );
        assert!(lines[1].starts_with("  current 20261111T090000Z-1a2b3c4d, "));
        assert!(lines[2].starts_with("  WAF: listening on port 8080, "));
        assert!(
            lines[3].starts_with("  WAF: it was started before its config or its unit on ")
                && lines[3].contains("`erpc worker deploy --env prod` restarts it"),
            "{text}"
        );
        // What `--json` prints: the agent's answer, with whose rules the
        // WAF runs and what is paid for by the hour, here nothing.
        assert_eq!(reported["waf"], answer["waf"]);
        assert_eq!(reported["waf_rules"], "before_config");
        assert_eq!(reported["hourly"], json!({ "server": null, "lines": [] }));
        // An agent that could not be asked fails the command.
        let failed = super::status_from(&m, &app, |_| Err(super::failed("no answer")))
            .await
            .expect_err("failed");
        assert_eq!(failed.message, "no answer");
    }

    #[test]
    fn status_says_how_the_waf_is_under_the_worker_and_json_says_whose_rules_it_runs() {
        let app = |waf: &str| {
            erpc_worker::manifest::Manifest::parse(&format!(
                "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n{waf}"
            ))
            .expect("valid")
        };
        let m = app("[waf]\nport = 8080\n");
        // The agent's answer: the worker, and a WAF that runs the config
        // erpc.toml makes and has written no counts yet.
        let answer = || {
            json!({
                "ok": true,
                "agent": { "state": "running", "release": "20261111T090000Z-1a2b3c4d" },
                "current": "20261111T090000Z-1a2b3c4d",
                "previous": null,
                "releases": 1,
                "waf": {
                    "unit": "erpc-waf-bot-prod.service",
                    "state": "active",
                    "active": true,
                    "listen": "0.0.0.0:8080",
                    "port": 8080,
                    "upstream": "127.0.0.1:3000",
                    "config": m.waf_config("prod"),
                    "started": "after_config",
                    "binary": "installed",
                    "config_error": null,
                    "stats": null,
                    "stats_error": null,
                },
            })
        };
        let said = |m: &erpc_worker::manifest::Manifest, answer: &mut serde_json::Value| {
            super::status_said(m, "prod", "203.0.113.10", answer, None, " --env prod")
        };
        let mut reported = answer();
        assert_eq!(
            said(&m, &mut reported),
            "bot-prod on 203.0.113.10: running, release 20261111T090000Z-1a2b3c4d\n\
             \x20 current 20261111T090000Z-1a2b3c4d, previous none, 1 release kept\n\
             \x20 WAF: listening on port 8080, forwarding to 127.0.0.1:3000; it has written no \
             counts yet"
        );
        assert_eq!(reported["waf_rules"], "erpc_toml");
        // `[waf]` was tightened since the deploy: a line more, and --json
        // says so.
        let tightened = app("[waf]\nport = 8080\ndeny_paths = [\"/admin/*\"]\n");
        let mut reported = answer();
        let text = said(&tightened, &mut reported);
        assert!(
            text.ends_with(
                "counts yet\n  WAF: the rules it runs are not erpc.toml's; `erpc worker deploy \
                 --env prod` puts erpc.toml's in place, and until then its port is not opened \
                 wider"
            ),
            "{text}"
        );
        assert_eq!(reported["waf_rules"], "other");
        // What it is charged for comes after the WAF.
        let mut reported = answer();
        let charged = Some("Charged by the hour".to_owned());
        let text = super::status_said(&m, "prod", "203.0.113.10", &mut reported, charged, "");
        assert!(
            text.ends_with("counts yet\n  Charged by the hour"),
            "{text}"
        );
        // An app without a WAF on a server without one: no line, and null.
        let mut plain = answer();
        plain["waf"] = serde_json::Value::Null;
        let text = said(&app(""), &mut plain);
        assert!(!text.contains("WAF"), "{text}");
        assert!(plain["waf_rules"].is_null());
    }

    #[test]
    fn what_a_server_sent_is_shown_without_what_a_terminal_acts_on() {
        use super::shown;
        // A journal line, as `logs` and `logs --waf` print one: an escape
        // sequence, a carriage return and a character that reorders text
        // are not passed to the terminal; a tab and other scripts are.
        assert_eq!(
            shown("2026-11-11T09:00:00+00:00 host erpc-worker-agent[1]: blocked\tpath=\"/x\""),
            "2026-11-11T09:00:00+00:00 host erpc-worker-agent[1]: blocked\tpath=\"/x\""
        );
        assert_eq!(
            shown("a\u{1b}]0;owned\u{7}\u{1b}[2Jb\rc\u{9b}2Jd\u{7f}e\u{202e}f"),
            "a?]0;owned??[2Jb?c?2Jd?e?f"
        );
        assert_eq!(shown("日本語 ✓ ünï\n\tnext\n"), "日本語 ✓ ünï\n\tnext\n");
        assert_eq!(shown(""), "");

        // An agent's answer: every string in it, and every name, whether
        // it is then printed as text or as --json. The table keeps its
        // line breaks and its tabs.
        let sent = "noise\n{\"ok\":true,\"table\":\"table inet erpc_worker {\\n\\tchain input\\n}\",\
                    \"waf\":{\"state\":\"active\\u001b[2J\",\"stats\":{\"since\":\"\\u001b]0;x\\u0007\",\
                    \"requests\":3},\"list\":[\"a\\u009bb\"]},\"na\\u001bme\":1}\n";
        let answer = super::answer(sent.as_bytes()).expect("an answer");
        assert_eq!(
            answer,
            json!({
                "ok": true,
                "table": "table inet erpc_worker {\n\tchain input\n}",
                "waf": {
                    "state": "active?[2J",
                    "stats": { "since": "?]0;x?", "requests": 3 },
                    "list": ["a?b"]
                },
                "na?me": 1
            })
        );
        // One that does not read is quoted in the error, and is shown the
        // same way.
        let refused =
            super::answer(b"sudo: \x1b[2Ja password is required\n").expect_err("no answer");
        assert!(
            refused.message.contains("sudo: ?[2Ja password is required"),
            "{}",
            refused.message
        );
    }

    use super::{
        Again, LineEnd, Released, Removal, delete_prompt, ends_server, failure_details,
        forget_prompt, hourly_items, left_over, line_end, must_keep, refuse_delete, retry_hint,
        say_still_charged, server_left_running, still_charged_line, unreached_hint,
    };

    #[test]
    fn servers_are_the_same_by_their_kind_and_id_not_by_how_they_are_named() {
        // Every kind of VPS is named an ERPC Worker; one id of two kinds is
        // two servers all the same.
        let of = |kind: ResourceKind, host: Option<&str>| Env {
            resource: Some(Resource {
                kind,
                id: "100001".to_owned(),
                region: None,
                hourly: true,
            }),
            host: host.map(str::to_owned),
            ..Env::default()
        };
        assert_eq!(ResourceKind::Vps.as_str(), ResourceKind::SuperVps.as_str());
        assert!(super::same_server(
            &of(ResourceKind::Vps, None),
            &of(ResourceKind::Vps, None)
        ));
        assert!(!super::same_server(
            &of(ResourceKind::Vps, None),
            &of(ResourceKind::SuperVps, None)
        ));
        // The same address is the same server, whatever its kind.
        assert!(super::same_server(
            &of(ResourceKind::Vps, Some("203.0.113.10")),
            &of(ResourceKind::PremiumVps, Some("203.0.113.10"))
        ));
    }

    fn again(scope: &str) -> Again<'_> {
        Again {
            release_server: true,
            scope,
            env: "default",
        }
    }

    fn env() -> Env {
        Env {
            resource: Some(Resource {
                kind: ResourceKind::Vps,
                id: "100001".to_owned(),
                region: None,
                hourly: true,
            }),
            host: Some("203.0.113.10".to_owned()),
            lines: ["100002", "100003"]
                .into_iter()
                .map(|id| Line {
                    kind: if id == "100002" {
                        LineKind::Grpc
                    } else {
                        LineKind::Shreds
                    },
                    id: id.to_owned(),
                    endpoint: String::new(),
                    hourly: true,
                    sources: Vec::new(),
                })
                .collect(),
            ..Env::default()
        }
    }

    #[test]
    fn only_a_refusal_for_a_taken_port_says_where_the_port_is_set() {
        use erpc_worker::server::port_taken;
        // As `ctl install`, `activate` and `rollback` word it, by the
        // neighbour's name, and as the agent does before a start.
        for refusal in [
            port_taken(3000, Some("api-default")),
            port_taken(3000, None),
        ] {
            let hint = super::port_hint(&refusal).expect("a hint");
            assert!(
                hint.contains("port 3000") && hint.contains("erpc.toml"),
                "{hint}"
            );
            // What `install` and `rollback` fail with carries it.
            let failed = super::refusal(&json!({ "ok": false, "error": refusal }));
            assert_eq!(failed.message, refusal);
            assert_eq!(failed.hint, Some(hint));
        }
        // Anything else the agent refuses with gets no such hint.
        for other in [
            "locked: the trading key has not been handed over",
            "release r2 was not healthy within 35s (state starting, last exit none)",
            "another erpc is changing this worker; try again when it is done",
            "port is taken",
        ] {
            assert_eq!(super::port_hint(other), None, "{other}");
            let failed = super::refusal(&json!({ "ok": false, "error": other }));
            assert_eq!((failed.message.as_str(), failed.hint), (other, None));
        }
        // An answer without words of its own.
        let failed = super::refusal(&json!({ "ok": false }));
        assert_eq!(failed.message, "the server's agent refused");
    }

    #[test]
    fn only_a_connection_that_never_happened_is_called_unreached() {
        let says = |text: &str| super::NOT_CONNECTED.iter().any(|m| text.contains(m));
        assert!(says(
            "the command failed on the node (exit 255): ssh: connect to host 192.0.2.48 port 22: Network is unreachable"
        ));
        assert!(says("ssh: connect to host h port 22: Connection timed out"));
        assert!(!says(
            "the command failed on the node (exit 1): no such unit"
        ));
    }

    #[test]
    fn a_second_release_of_what_a_partial_one_left_has_no_server_to_end() {
        let released = Released {
            server: Some(json!({ "done": true })),
            lines_failed: vec!["100003".to_owned()],
            failed: vec!["Shreds line 100003: refused".to_owned()],
            ..Released::default()
        };
        let left = left_over(&env(), &released, &Removal::Done);
        // No server is left to end: a second release does not fail on it.
        assert!(!ends_server(&left));
        // The line left, seen before, is ended if charged or listed, and
        // dropped if neither: either way nothing remains.
        let mut line = left.lines[0].clone();
        line.endpoint = "203.0.113.20:20000".to_owned();
        let charged = vec![("shreds".to_owned(), 100_003)];
        assert_eq!(line_end(&line, Some(false), Some(&charged)), LineEnd::End);
        assert_eq!(line_end(&line, Some(true), Some(&[])), LineEnd::End);
        assert_eq!(line_end(&line, Some(false), Some(&[])), LineEnd::Drop);
        assert_eq!(line_end(&line, None, Some(&[])), LineEnd::End);
        assert_eq!(line_end(&line, Some(false), None), LineEnd::End);
        assert!(ends_server(&env()));
    }

    #[test]
    fn a_line_just_started_is_ended_and_never_dropped() {
        // Never seen with its endpoint, and shown by neither: right after
        // a start both can be behind. It is ended, and stays on record if
        // that fails.
        let line = &env().lines[0];
        assert!(line.is_pending());
        assert_eq!(line_end(line, Some(false), Some(&[])), LineEnd::End);
        assert_eq!(line_end(line, None, None), LineEnd::End);
    }

    /// A UDP Forwarding line is released by the same rule, charged as
    /// either of its products. One never pointed at the server is ended,
    /// never dropped: the account bills a UDP Forwarding line from its
    /// purchase, pointed or not.
    #[test]
    fn a_udp_forwarding_line_is_released_as_the_other_lines_are() {
        let line = |endpoint: &str| Line {
            kind: LineKind::Udp,
            id: "100004".to_owned(),
            endpoint: endpoint.to_owned(),
            hourly: true,
            sources: Vec::new(),
        };
        let pointed = line("0.0.0.0:10001");
        for product in ["one_hop_direct", "udp_forwarding_premium"] {
            let charged = vec![(product.to_owned(), 100_004)];
            assert_eq!(
                line_end(&pointed, Some(false), Some(&charged)),
                LineEnd::End,
                "{product}"
            );
        }
        // Charged as another product only: not this line's charge.
        let other = vec![("grpc".to_owned(), 100_004)];
        assert_eq!(line_end(&pointed, Some(false), Some(&other)), LineEnd::Drop);
        assert_eq!(line_end(&pointed, Some(true), Some(&other)), LineEnd::End);
        let pending = line("");
        assert_eq!(line_end(&pending, Some(true), Some(&[])), LineEnd::End);
        assert_eq!(line_end(&pending, Some(false), Some(&[])), LineEnd::End);
    }

    #[test]
    fn a_plain_delete_never_forgets_a_server_bought_and_not_reached() {
        use super::asks_account;
        let bought = Env {
            host: None,
            lines: Vec::new(),
            ..env()
        };
        assert!(refuse_delete(&bought, (false, false), "").is_some());
        // --release-server ends it, and a reached server is removed.
        assert!(refuse_delete(&bought, (true, false), "").is_none());
        assert!(refuse_delete(&env(), (false, false), "").is_none());
        assert!(refuse_delete(&Env::default(), (false, false), "").is_none());
        // --forget of an hourly server is not refused from the record
        // alone: the account is asked first.
        assert!(refuse_delete(&bought, (false, true), "").is_none());
        // One not paid by the hour, which the account is not asked about,
        // is refused as before.
        let not_hourly = Env {
            resource: Some(Resource {
                hourly: false,
                ..env().resource.expect("a server")
            }),
            ..bought.clone()
        };
        let refused = refuse_delete(&not_hourly, (false, true), "").expect("refused");
        assert!(!refused.hint.unwrap_or_default().contains("--forget"));
        // Nor is a bare-metal server, which the account cannot be asked
        // about: refused at once, and --forget is not offered.
        let bare_metal = Env {
            resource: Some(Resource {
                kind: ResourceKind::BareMetal,
                ..env().resource.expect("a server")
            }),
            ..bought.clone()
        };
        for forget in [false, true] {
            let refused = refuse_delete(&bare_metal, (false, forget), "").expect("refused");
            assert!(!refused.hint.unwrap_or_default().contains("--forget"));
        }
        assert_eq!(asks_account(&bare_metal, false, true), None);
        // A plain delete of an hourly VPS names --forget for one ended
        // outside erpc.
        let refused = refuse_delete(&bought, (false, false), "").expect("refused");
        assert!(refused.hint.unwrap_or_default().contains("--forget"));
    }

    /// `delete --forget` of an hourly server never reached: the record
    /// alone may be stale (the server ended in the dashboard, or from
    /// another account), so it goes on only when the account signed in to
    /// does not have it, and is refused while the account still has it or
    /// cannot be asked.
    #[test]
    fn a_forget_of_a_server_never_reached_goes_by_what_the_account_says() {
        use super::{OnAccount, refuse_unconfirmed};
        let bought = Env {
            host: None,
            ..env()
        };
        let scope = " --env staging";
        let missing = OnAccount::Missing {
            account: "someone".to_owned(),
        };
        assert!(refuse_unconfirmed(&bought, (false, true), &missing, scope).is_none());
        let there = refuse_unconfirmed(&bought, (false, true), &OnAccount::There, scope)
            .expect("still on the account");
        assert!(there.message.contains("100001"), "{}", there.message);
        assert!(
            there
                .hint
                .unwrap_or_default()
                .contains("`erpc worker delete --release-server --env staging`")
        );
        let unknown = refuse_unconfirmed(&bought, (false, true), &OnAccount::Unknown, scope)
            .expect("not known");
        let hint = unknown.hint.unwrap_or_default();
        assert!(hint.contains("`erpc login`"), "{hint}");
        assert!(
            hint.contains("`erpc worker delete --release-server --env staging`"),
            "{hint}"
        );
        // Nothing else is judged here: a release, a reached server, and a
        // delete without --forget (refused before the account is asked).
        for (env, flags) in [
            (&bought, (true, true)),
            (&bought, (false, false)),
            (&env(), (false, true)),
        ] {
            assert!(refuse_unconfirmed(env, flags, &OnAccount::Unknown, scope).is_none());
        }
    }

    /// What `delete --forget` says before the yes of a server never
    /// reached and missing from the account: it leaves the record unended,
    /// and the hourly lines, not ended by a plain delete, are named.
    #[test]
    fn a_forget_of_a_missing_server_says_it_leaves_the_record_unended() {
        let bought = Env {
            host: None,
            ..env()
        };
        let id = UnitId::new("app-prod").expect("id");
        let said = delete_prompt(&bought, &id, "prod", false, (true, Some("someone")));
        assert!(said.contains("without ending it"), "{said}");
        assert!(said.contains("someone"), "{said}");
        assert!(said.contains("100002"), "{said}");
        // The server is named once: not among what keeps being charged.
        assert_eq!(said.matches("100001").count(), 1, "{said}");
        // Without --forget's answer from the account, the server is said
        // to keep charging.
        let said = delete_prompt(&bought, &id, "prod", false, (false, None));
        assert!(!said.contains("without ending it"), "{said}");
    }

    /// A server `--forget` agreed missing leaves the record unended: it is
    /// gone from what is said to be left running.
    #[test]
    fn a_forgotten_missing_server_is_gone_and_not_left_running() {
        use super::{ServerEnd, gone_server};
        let bought = Env {
            host: None,
            ..env()
        };
        let gone = gone_server(&bought, &ServerEnd::Gone("someone")).expect("gone");
        assert_eq!(Some(&gone.server), bought.resource.as_ref());
        assert_eq!(gone.account, "someone");
        assert!(gone_server(&bought, &ServerEnd::End).is_none());
        assert!(gone_server(&Env::default(), &ServerEnd::Gone("someone")).is_none());
    }

    #[test]
    fn a_worker_that_may_still_run_keeps_its_whole_server_on_record() {
        let own = Env {
            resource: None,
            ..env()
        };
        let released = Released {
            failed: Vec::new(),
            ..Released::default()
        };
        let left = left_over(&own, &released, &Removal::Failed("refused".to_owned()));
        assert_eq!(left.host, own.host);
        // Removed, with no server to end: nothing of the server stays.
        let left = left_over(&own, &released, &Removal::Done);
        assert!(left.host.is_none());
        let left = left_over(&own, &released, &Removal::Skipped);
        assert!(left.host.is_none());
    }

    #[test]
    fn the_backup_keys_leave_the_record_only_once_revoked() {
        let keys = erpc_worker::manifest::Backup {
            access_key: 42,
            restic_key: "0a".repeat(32),
            host: "erpc-worker-bot-default-0a1b2c3d".to_owned(),
        };
        let mut own = Env {
            backup: Some(keys.clone()),
            ..env()
        };
        let (said, problem) =
            super::backup_forgotten(&mut own, Err(vec!["access key 42: refused".to_owned()]));
        assert_eq!(own.backup, Some(keys));
        assert!(
            problem
                .expect("a problem")
                .contains("access key 42: refused")
        );
        assert_eq!(said, ["left: access key 42: refused"]);
        let (said, problem) = super::backup_forgotten(&mut own, Ok(vec!["revoked".to_owned()]));
        assert_eq!(own.backup, None);
        assert!(problem.is_none());
        assert_eq!(said, ["revoked"]);
    }

    #[test]
    fn backup_keys_not_revoked_stay_on_record_and_the_hint_runs_delete_again() {
        let keys = erpc_worker::manifest::Backup {
            access_key: 42,
            restic_key: "0a".repeat(32),
            host: "erpc-worker-bot-default-0a1b2c3d".to_owned(),
        };
        let own = Env {
            resource: None,
            backup: Some(keys.clone()),
            ..env()
        };
        let left = left_over(&own, &Released::default(), &Removal::Done);
        assert!(left.host.is_none());
        assert_eq!(left.backup, Some(keys));
        // A server that cannot be reached: `off` revokes the keys first.
        let hint = super::unreached_hint(&own, &[], " --env prod");
        assert!(
            hint.contains("`erpc worker backup off --env prod` revokes"),
            "{hint}"
        );
        assert!(!super::unreached_hint(&env(), &[], "").contains("backup off"));
        let plain = Again {
            release_server: false,
            scope: " --env prod",
            env: "prod",
        };
        let hint = retry_hint(&own, &Released::default(), &Removal::Done, &plain);
        assert!(hint.contains("remove [env.prod.backup]"), "{hint}");
        assert!(
            hint.contains("`erpc worker delete --env prod` again"),
            "{hint}"
        );
        assert!(hint.contains("erpc storage keys revoke"), "{hint}");
    }

    #[test]
    fn a_server_that_cannot_be_reached_has_a_way_out() {
        let own = Env {
            resource: None,
            lines: Vec::new(),
            ..env()
        };
        let failed = Removal::Failed("connection refused".to_owned());
        let hint = retry_hint(&own, &Released::default(), &failed, &again(""));
        assert!(hint.contains("--forget"), "{hint}");
        // No ERPC server and no line on record: no dashboard to point at.
        assert!(!hint.contains("dashboard"), "{hint}");
        // A line that could not be ended: its way out is named.
        let released = Released {
            lines_failed: vec!["100002".to_owned()],
            ..Released::default()
        };
        assert!(
            retry_hint(&env(), &released, &Removal::Done, &again("")).contains("--forget-line")
        );
        // The lines and the server both failed: both ways out are named.
        let both = retry_hint(&env(), &released, &Removal::Done, &again(""));
        assert!(
            both.contains("server can also be ended in the dashboard"),
            "{both}"
        );
        // Not reached, as asked: the re-run is asked the same way.
        let skipped = retry_hint(&env(), &released, &Removal::Skipped, &again(""));
        assert!(skipped.contains("`erpc worker delete --release-server --forget` again"));
    }

    #[test]
    fn an_uptime_reads_as_a_person_says_it() {
        assert_eq!(super::humane(45), "45s");
        assert_eq!(super::humane(725), "12m 05s");
        assert_eq!(super::humane(7_500), "2h 05m");
        assert_eq!(super::humane(273_600), "3d 4h");
    }

    #[test]
    fn a_token_and_a_body_are_quoted_for_curls_configuration() {
        assert_eq!(super::curl_quoted("plain-token"), "plain-token");
        assert_eq!(
            super::curl_quoted("say \"hi\"\\\n"),
            "say \\\"hi\\\"\\\\\\n"
        );
    }

    #[test]
    fn a_request_carries_a_token_only_when_the_app_has_one() {
        let url = concat!("http://127.0.0.1", ":3000/");
        let with = super::api_request("GET", url, Some("tok\"en"), None);
        assert_eq!(
            with.as_str(),
            format!(
                "request = \"GET\"\nurl = \"{url}\"\nheader = \"Authorization: Bearer tok\\\"en\"\n"
            )
        );
        // An app with no API_TOKEN in [secrets], such as the hello app, is
        // asked without one, and a body goes as JSON either way.
        let without = super::api_request("POST", url, None, Some("{\"a\":1}"));
        assert!(!without.contains("Authorization"), "{}", without.as_str());
        assert!(
            without.ends_with(
                "header = \"Content-Type: application/json\"\ndata = \"{\\\"a\\\":1}\"\n"
            ),
            "{}",
            without.as_str()
        );
    }

    #[test]
    fn an_app_that_refuses_a_request_without_a_token_is_told_where_one_goes() {
        let refused = super::api_refused("HTTP 401", "unauthorized", false, " --dir bot");
        let hint = refused.hint.expect("a hint");
        assert!(
            hint.contains("erpc worker secret put API_TOKEN --dir bot"),
            "{hint}"
        );
        assert!(refused.message.contains("HTTP 401"), "{}", refused.message);
        // A token was sent and refused, or the app said something else:
        // the app's answer is all there is to say.
        assert!(super::api_refused("HTTP 401", "", true, "").hint.is_none());
        assert!(super::api_refused("HTTP 404", "", false, "").hint.is_none());
    }

    #[test]
    fn trades_on_an_app_with_no_trades_api_says_so_and_which_apps_have_one() {
        let path = "/api/trades/history";
        let scopes = (" --dir hello-world", " --env default --dir hello-world");
        // HelloWorld has no such route: a 404, said as that.
        let refused = super::trades_refused(path, ("HTTP 404", ""), false, scopes);
        assert_eq!(refused.code, crate::cli::error::Code::Failed);
        assert!(
            refused.message.contains("no trades API") && refused.message.contains(path),
            "{}",
            refused.message
        );
        assert!(
            !refused.message.contains("did not go through"),
            "{}",
            refused.message
        );
        let hint = refused.hint.expect("a hint");
        assert!(
            hint.contains("--template pumpfun-bot") && hint.contains("hft"),
            "{hint}"
        );
        assert!(
            hint.contains("erpc worker api --env default --dir hello-world"),
            "{hint}"
        );
        // What the app answered with stays.
        let refused = super::trades_refused(path, ("HTTP 404", "no route"), false, scopes);
        assert!(
            refused.message.ends_with("\nno route"),
            "{}",
            refused.message
        );
        // Any other refusal is said as `erpc worker api` says it.
        let refused = super::trades_refused(path, ("HTTP 401", ""), false, scopes);
        assert!(
            refused.message.contains("HTTP 401")
                && refused
                    .hint
                    .is_some_and(|h| h.contains("API_TOKEN --dir hello-world")),
            "{}",
            refused.message
        );
        let refused = super::trades_refused(path, ("HTTP 500", "boom"), true, scopes);
        assert!(
            refused.message.contains("did not go through: HTTP 500"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn an_ended_server_is_known_by_its_vps_id_and_by_its_host_key_at_its_address() {
        use crate::ai::vps_access::Ended;
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let mut on_record = env();
        on_record.host_key = Some(KEY.to_owned());
        assert_eq!(
            super::ended_server(&on_record),
            Some(Ended {
                vps_id: Some(100_001),
                at: Some(("203.0.113.10", KEY)),
                ..Ended::default()
            })
        );
        // A bare-metal server's id is another product's: its host key only.
        if let Some(r) = on_record.resource.as_mut() {
            r.kind = ResourceKind::BareMetal;
        }
        assert_eq!(
            super::ended_server(&on_record),
            Some(Ended {
                vps_id: None,
                at: Some(("203.0.113.10", KEY)),
                ..Ended::default()
            })
        );
        // Never reached: no address or host key, its VPS id alone.
        on_record.resource = env().resource;
        on_record.host = None;
        on_record.host_key = None;
        assert_eq!(
            super::ended_server(&on_record),
            Some(Ended {
                vps_id: Some(100_001),
                at: None,
                ..Ended::default()
            })
        );
        // No ERPC server on record: nothing was ended.
        on_record.resource = None;
        assert_eq!(super::ended_server(&on_record), None);
    }

    /// A server's stand-in: what it was asked, and the answer it gives.
    struct Asked {
        heard: std::cell::RefCell<Vec<(Option<u16>, String)>>,
        answer: &'static str,
    }

    impl super::Runs for Asked {
        fn run_given(
            &self,
            command: &erpc_ssh::RemoteCommand,
            input: &[u8],
        ) -> Result<Vec<u8>, crate::cli::error::CliError> {
            let port = match command {
                erpc_ssh::RemoteCommand::Worker(super::Worker::Api { port }) => Some(*port),
                _ => None,
            };
            self.heard
                .borrow_mut()
                .push((port, String::from_utf8_lossy(input).into_owned()));
            Ok(self.answer.as_bytes().to_vec())
        }
    }

    impl super::Runs for &Asked {
        fn run_given(
            &self,
            command: &erpc_ssh::RemoteCommand,
            input: &[u8],
        ) -> Result<Vec<u8>, crate::cli::error::CliError> {
            (**self).run_given(command, input)
        }
    }

    /// `erpc worker api` and `trades` on an environment kept in the ERPC
    /// account: the server is the one the account names, reached with what
    /// it says of it, and erpc.toml, which names no server, is not read for
    /// it; the app's port and secrets are erpc.toml's.
    #[test]
    fn api_on_an_environment_kept_in_the_account_asks_the_server_the_account_names() {
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let dir = tempfile::tempdir().expect("dir");
        let toml = dir.path().join("erpc.toml");
        std::fs::write(
            &toml,
            "name = \"hello-world\"\nchain = \"solana\"\n[run]\nport = 3000\n\
             [env.default]\naccount = true\n",
        )
        .expect("erpc.toml");
        let app = crate::worker::App::at(dir.path(), "default");
        let mut manifest = erpc_worker::manifest::Manifest::load(&toml).expect("read");
        manifest.env.insert(
            "default".to_owned(),
            Env {
                host: Some("203.0.113.10".to_owned()),
                host_key: Some(KEY.to_owned()),
                ..Env::default()
            },
        );
        let record = serde_json::from_value(json!({
            "name": "default", "revision": 7, "factsFormat": 2,
            "facts": { "desiredCores": null, "host": "203.0.113.10", "sshUser": null,
                "sshPort": null, "hostKey": KEY,
                "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {}, "backup": null },
            "servers": [], "desiredCores": null, "activeCores": 2, "coreOptions": [],
            "lines": [], "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
            "updatedAt": "2026-10-29T15:40:37.000Z"
        }))
        .expect("an environment");
        let kept = crate::worker::account::Kept {
            manifest,
            record,
            app_id: "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13".to_owned(),
            uid: "user".to_owned(),
        };
        let server = Asked {
            heard: std::cell::RefCell::new(Vec::new()),
            answer: "{\"message\":\"Hello, World!\"}\n200",
        };
        let outcome = super::request_with(
            &app,
            Some(&kept),
            ("GET", "/", None),
            super::api_refused,
            |_, env: &Env| {
                assert_eq!(env.host.as_deref(), Some("203.0.113.10"));
                Ok(&server)
            },
        );
        match outcome {
            crate::account::commands::Outcome::Done(body) => {
                assert_eq!(body, "{\"message\":\"Hello, World!\"}");
            }
            _ => panic!("not answered"),
        }
        let heard = server.heard.borrow();
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0].0, Some(3000));
        assert!(
            heard[0].1.contains("url = \"http://127.0.0.1:3000/\"")
                && !heard[0].1.contains("Authorization"),
            "{}",
            heard[0].1
        );
        drop(heard);
        // Without what the account says, erpc.toml names no server: refused
        // by name, and nothing is reached.
        let outcome = super::request_with(
            &app,
            None,
            ("GET", "/", None),
            super::api_refused,
            |_, _: &Env| -> Result<&Asked, crate::cli::error::CliError> { panic!("not reached") },
        );
        match outcome {
            crate::account::commands::Outcome::Error(e) => assert!(
                e.message.contains("does not work on such an environment"),
                "{}",
                e.message
            ),
            _ => panic!("not refused"),
        }
    }

    #[test]
    fn a_release_forgets_the_pins_only_of_a_server_it_ended_whatever_else_failed() {
        let env = env();
        // Nothing ended: a plain delete, or an end that failed.
        assert_eq!(super::ended_pins(&env, &super::Released::default()), None);
        let failed = super::Released {
            failed: vec!["ERPC Worker 100001: refused".to_owned()],
            ..super::Released::default()
        };
        assert_eq!(super::ended_pins(&env, &failed), None);
        // Missing from the account and only taken off the record: not ended
        // by this delete.
        let gone = super::Released {
            server_gone: Some(super::GoneServer {
                server: env.resource.clone().expect("a server"),
                account: "another".to_owned(),
            }),
            ..super::Released::default()
        };
        assert_eq!(super::ended_pins(&env, &gone), None);
        // Ended, with a line that could not be: its pins go all the same.
        let ended = super::Released {
            server: Some(json!({ "done": true })),
            failed: vec!["gRPC line 100002: refused".to_owned()],
            ..super::Released::default()
        };
        assert_eq!(
            super::ended_pins(&env, &ended),
            Some(crate::ai::vps_access::Ended {
                vps_id: Some(100_001),
                at: None,
                ..crate::ai::vps_access::Ended::default()
            })
        );
    }

    const PIN_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    /// An app whose environment prod runs on hourly ERPC VPS 100001 at
    /// 203.0.113.10, and the host keys pinned at a first login: that VPS's,
    /// and another's. Its gRPC line is added as the delete reads it.
    struct Deleting {
        dir: tempfile::TempDir,
        toml: std::path::PathBuf,
        hosts: std::path::PathBuf,
    }

    impl Deleting {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("dir");
            let toml = dir.path().join("erpc.toml");
            std::fs::write(
                &toml,
                format!(
                    "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n\
                     [env.prod]\nhost = \"203.0.113.10\"\nhost_key = \"{PIN_KEY}\"\n\
                     resource = {{ kind = \"vps\", id = \"100001\", hourly = true }}\n"
                ),
            )
            .expect("erpc.toml");
            let hosts = dir.path().join("vps_hosts.json");
            let pin = |vps_id: i64| {
                json!({ "hostKey": PIN_KEY, "user": "root", "port": 22, "vpsId": vps_id,
                    "keyOnly": true })
            };
            let pins = json!({ "203.0.113.10": pin(100_001), "203.0.113.20": pin(100_009) });
            std::fs::write(&hosts, pins.to_string()).expect("pinned");
            Self { dir, toml, hosts }
        }

        fn pinned(&self) -> Vec<String> {
            let text = std::fs::read_to_string(&self.hosts).expect("read");
            let pins: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&text).expect("pins");
            pins.keys().cloned().collect()
        }

        /// The rest of a delete of prod with `--release-server`, the worker
        /// removed from its server and `released` as the release left it.
        async fn settle(
            &self,
            released: &super::Released,
        ) -> Result<(serde_json::Value, String), crate::cli::error::CliError> {
            let app = crate::worker::App::at(self.dir.path(), "prod");
            let m = erpc_worker::manifest::Manifest::load(&self.toml).expect("read");
            let id = UnitId::new(&m.unit_id("prod")).expect("an id");
            let settling = super::Settling {
                app: &app,
                path: &self.toml,
                name: "bot",
                id: &id,
                env: Env {
                    lines: vec![Line {
                        kind: LineKind::Grpc,
                        id: "100002".to_owned(),
                        endpoint: String::new(),
                        hourly: true,
                        sources: Vec::new(),
                    }],
                    ..m.env("prod").expect("prod").clone()
                },
                forgotten: Vec::new(),
                removal: super::Removal::Done,
                backup: (Vec::new(), None),
                release_server: true,
                hosts: Ok(self.hosts.clone()),
            };
            super::settle(
                settling,
                released,
                &crate::node::common::Say { quiet: true },
            )
            .await
        }

        /// The rest of a plain `delete --forget` of prod as if its server
        /// had never been reached, with `released` as the delete left it.
        async fn settle_forget(
            &self,
            released: &super::Released,
        ) -> Result<(serde_json::Value, String), crate::cli::error::CliError> {
            let app = crate::worker::App::at(self.dir.path(), "prod");
            let m = erpc_worker::manifest::Manifest::load(&self.toml).expect("read");
            let id = UnitId::new(&m.unit_id("prod")).expect("an id");
            let settling = super::Settling {
                app: &app,
                path: &self.toml,
                name: "bot",
                id: &id,
                env: Env {
                    host: None,
                    host_key: None,
                    ..m.env("prod").expect("prod").clone()
                },
                forgotten: Vec::new(),
                removal: super::Removal::NoHost,
                backup: (Vec::new(), None),
                release_server: false,
                hosts: Ok(self.hosts.clone()),
            };
            super::settle(
                settling,
                released,
                &crate::node::common::Say { quiet: true },
            )
            .await
        }
    }

    /// A plain `delete --forget` of a server never reached that the person
    /// agreed is missing from the account: the environment leaves the
    /// record, the server is said to leave it unended, and it is not said
    /// to be left running or charged; no host-key pin is touched.
    #[tokio::test]
    async fn a_forget_of_a_server_missing_from_the_account_leaves_the_record_unended() {
        let d = Deleting::new();
        let m = erpc_worker::manifest::Manifest::load(&d.toml).expect("read");
        let released = super::Released {
            server_gone: Some(super::GoneServer {
                server: m
                    .env("prod")
                    .expect("prod")
                    .resource
                    .clone()
                    .expect("a server"),
                account: "someone".to_owned(),
            }),
            ..super::Released::default()
        };
        let (answer, text) = d.settle_forget(&released).await.expect("forgotten");
        assert!(text.contains("someone"), "{text}");
        assert!(text.contains("it was not ended"), "{text}");
        assert!(!text.contains("still runs"), "{text}");
        assert_eq!(answer["server_left_running"], serde_json::Value::Null);
        assert_eq!(answer["removal"], "no_server_on_record");
        assert_eq!(answer["erpc_toml"], true);
        let m = erpc_worker::manifest::Manifest::load(&d.toml).expect("read");
        assert!(m.env("prod").is_err(), "prod is off the record");
        let mut pinned = d.pinned();
        pinned.sort();
        assert_eq!(pinned, ["203.0.113.10", "203.0.113.20"]);
    }

    /// What a release that ended the server and the line answers with.
    fn all_ended() -> super::Released {
        super::Released {
            server: Some(json!({ "done": true })),
            lines: vec![json!({ "done": true })],
            ..super::Released::default()
        }
    }

    /// The same, with the line not ended.
    fn line_left() -> super::Released {
        super::Released {
            server: Some(json!({ "done": true })),
            failed: vec!["gRPC line 100002: refused".to_owned()],
            lines_failed: vec!["100002".to_owned()],
            ..super::Released::default()
        }
    }

    #[tokio::test]
    async fn a_delete_that_ended_the_server_forgets_its_pin_and_no_other() {
        let d = Deleting::new();
        let (answer, text) = d.settle(&all_ended()).await.expect("deleted");
        assert_eq!(d.pinned(), ["203.0.113.20"]);
        assert_eq!(answer["hosts_error"], serde_json::Value::Null);
        assert!(!text.contains("vps_hosts.json"), "{text}");
        // The environment is put away.
        let after = erpc_worker::manifest::Manifest::load(&d.toml).expect("read");
        assert!(!after.env.contains_key("prod"));
        // Nothing ended: no pin goes.
        let d = Deleting::new();
        let nothing = super::Released {
            lines: vec![json!({ "done": true })],
            ..super::Released::default()
        };
        d.settle(&nothing).await.expect("deleted");
        assert_eq!(d.pinned(), ["203.0.113.10", "203.0.113.20"]);
    }

    #[tokio::test]
    async fn a_pin_file_that_cannot_be_read_is_said_in_the_text_and_the_json() {
        let d = Deleting::new();
        std::fs::write(&d.hosts, "{ not json").expect("written");
        let (answer, text) = d.settle(&all_ended()).await.expect("deleted");
        assert!(
            answer["hosts_error"]
                .as_str()
                .is_some_and(|error| error.contains("vps_hosts.json")),
            "{answer}"
        );
        assert!(
            text.contains("warning:")
                && text.contains("vps_hosts.json")
                && text.contains("203.0.113.10"),
            "{text}"
        );
        assert_eq!(
            std::fs::read_to_string(&d.hosts).expect("read"),
            "{ not json"
        );
    }

    #[tokio::test]
    async fn a_delete_that_stops_on_a_line_forgets_the_ended_servers_pin_and_says_so() {
        // The server ended and the line did not: what is left stays on
        // record, and the server's pin has gone all the same.
        let d = Deleting::new();
        let e = d.settle(&line_left()).await.expect_err("left");
        assert_eq!(d.pinned(), ["203.0.113.20"]);
        let details = e.details.expect("details");
        assert_eq!(details["hosts_error"], serde_json::Value::Null);
        let after = std::fs::read_to_string(&d.toml).expect("read");
        assert!(after.contains("[env.prod]"), "{after}");
        // A pin file that cannot be read: in the error's details.
        let d = Deleting::new();
        std::fs::write(&d.hosts, "{ not json").expect("written");
        let e = d.settle(&line_left()).await.expect_err("left");
        let details = e.details.expect("details");
        assert!(
            details["hosts_error"]
                .as_str()
                .is_some_and(|error| error.contains("vps_hosts.json")),
            "{details}"
        );
    }

    #[test]
    fn a_restart_nobody_said_yes_to_says_nothing_was_restarted() {
        assert_eq!(super::start_refused(false), "nothing was started");
        assert_eq!(super::start_refused(true), "nothing was restarted");
    }

    #[test]
    fn the_status_says_the_accounts_list_when_it_has_it_and_the_record_when_not() {
        use serde_json::json;
        let env = env();
        // With the account's list: a price for what is on it.
        let priced = crate::worker::charges::from_snapshot(
            &env,
            &json!({ "message": {
                "balance": { "balanceCents": 900 },
                "hourlyResources": [
                    { "productType": "vps", "userProductId": 100_001, "hourlyCents": 7 },
                ],
                "burnRateCentsPerHour": 7,
                "timeToZeroHours": 128,
            } }),
        )
        .expect("something hourly, and the list");
        let said = super::hourly_said(Some(&env), Some(&priced), " --env prod").expect("said");
        assert!(said.contains("€0.07 per hour"), "{said}");
        assert!(
            said.contains("not among the account's charges now"),
            "{said}"
        );
        // Without it (no session, user-api away): what is on record, as
        // before, and no price.
        let said = super::hourly_said(Some(&env), None, " --env prod").expect("said");
        assert_eq!(
            Some(said.clone()),
            still_charged_line(&env, " --env prod"),
            "the record's own sentence"
        );
        assert!(!said.contains('€'), "{said}");
        // Nothing on record: nothing said either way.
        assert_eq!(super::hourly_said(None, None, ""), None);
        assert_eq!(super::hourly_said(Some(&Env::default()), None, ""), None);
    }

    #[test]
    fn what_keeps_being_charged_is_said_with_the_way_to_end_it() {
        use erpc_core::i18n::Lang;
        // An hourly server and hourly lines: named, with --release-server.
        let said = still_charged_line(&env(), " bot --env prod").expect("hourly things");
        assert!(said.contains("--release-server bot --env prod"), "{said}");
        for item in hourly_items(&env()) {
            assert!(said.contains(&item), "{said} lacks {item}");
        }
        // The prompt of a plain delete says so before the yes: that this
        // does not end them, and that what still runs stays charged. Not
        // that they keep running: one may have been ended elsewhere, and
        // erpc has not looked.
        let id = UnitId::new("bot-prod").expect("unit id");
        let prompt = delete_prompt(&env(), &id, "prod", false, (false, None));
        let items = hourly_items(&env()).join(", ");
        assert!(
            prompt.ends_with(&format!(
                "; its hourly {items} are not ended by this: any that still runs stays charged \
                 (add `--release-server` to end them)"
            )),
            "{prompt}"
        );
        assert!(!prompt.contains("keep running"), "{prompt}");
        // In every language: its own sentence, with the flag as it is
        // typed and the things it is about, saying that they are not
        // ended and not that they keep running.
        for (lang, not_ended, keep_running) in [
            (Lang::Ja, "この操作では終了しません", "動き続け"),
            (Lang::Zh, "这不会终止", "继续运行"),
            (Lang::Ru, "при этом не завершаются", "продолжают работать"),
        ] {
            let (said, items) = crate::cli::i18n::speaking(lang, || {
                (
                    delete_prompt(&env(), &id, "prod", false, (false, None)),
                    hourly_items(&env()),
                )
            });
            assert!(!said.contains("are not ended by this"), "{said}");
            assert!(
                said.contains("`--release-server`") && !said.contains('{'),
                "{said}"
            );
            assert!(said.contains(not_ended), "{said}");
            assert!(!said.contains(keep_running), "{said}");
            for item in items {
                assert!(said.contains(&item), "{said} lacks {item}");
            }
        }
        // Nothing hourly on record: nothing to say.
        let own = Env {
            resource: None,
            lines: env()
                .lines
                .into_iter()
                .map(|l| Line { hourly: false, ..l })
                .collect(),
            ..env()
        };
        assert!(still_charged_line(&own, "").is_none());
        assert!(
            !delete_prompt(&own, &id, "prod", false, (false, None)).contains("--release-server")
        );
    }

    #[test]
    fn the_way_out_of_an_unreachable_server_never_forgets_what_is_charged() {
        // An hourly server, or an hourly line: --release-server with it.
        assert!(unreached_hint(&env(), &[], "").contains("--release-server --forget"));
        let lines_only = Env {
            resource: None,
            ..env()
        };
        assert!(unreached_hint(&lines_only, &[], "").contains("--release-server --forget"));
        // Nothing charged by the hour on record: --forget alone.
        let own = Env {
            resource: None,
            lines: Vec::new(),
            ..env()
        };
        let hint = unreached_hint(&own, &[], "");
        assert!(hint.contains("`erpc worker delete --forget`"), "{hint}");
        // The lines asked to be forgotten are asked again, and nothing else.
        let hint = unreached_hint(&own, &env().lines[..1], "");
        assert!(
            hint.contains("`erpc worker delete --forget --forget-line 100002`"),
            "{hint}"
        );
    }

    #[test]
    fn every_way_out_names_the_environment_it_is_for() {
        // Following a hint printed for another environment must never act
        // on [env.default]: each command names its own.
        let scope = " --env staging --dir app";
        let failed = Removal::Failed("connection refused".to_owned());
        let hint = retry_hint(&env(), &Released::default(), &failed, &again(scope));
        assert!(
            hint.contains("`erpc worker delete --release-server --env staging --dir app` again"),
            "{hint}"
        );
        let hint = unreached_hint(&env(), &env().lines[..1], scope);
        assert!(
            hint.contains(
                "`erpc worker delete --release-server --forget --forget-line 100002 --env \
                 staging --dir app`"
            ),
            "{hint}"
        );
        let bought = Env {
            host: None,
            ..env()
        };
        let refused = refuse_delete(&bought, (false, false), scope).expect("refused");
        let hint = refused.hint.unwrap_or_default();
        assert!(
            hint.contains("`erpc worker delete --forget --env staging --dir app`"),
            "{hint}"
        );
        assert!(
            hint.contains("`erpc worker deploy --env staging --dir app`"),
            "{hint}"
        );
        assert!(
            hint.contains("`erpc worker delete --release-server --env staging --dir app`"),
            "{hint}"
        );
    }

    /// An answer is a success by its HTTP status alone; a refusal keeps
    /// the body, where the app says why.
    #[test]
    fn an_api_answer_is_judged_by_its_status_and_keeps_its_body() {
        assert_eq!(
            super::api_answer("{\"running\":true}\n200"),
            Ok("{\"running\":true}".to_owned())
        );
        assert_eq!(super::api_answer("\n204"), Ok(String::new()));
        assert_eq!(
            super::api_answer("line one\nline two\n201"),
            Ok("line one\nline two".to_owned())
        );
        assert_eq!(
            super::api_answer("{\"error\":\"unauthorized\"}\n401"),
            Err((
                "HTTP 401".to_owned(),
                "{\"error\":\"unauthorized\"}".to_owned()
            ))
        );
        assert_eq!(
            super::api_answer("\n000"),
            Err(("HTTP 0".to_owned(), String::new()))
        );
        assert_eq!(
            super::api_answer("not what curl prints"),
            Err((
                "no HTTP status".to_owned(),
                "not what curl prints".to_owned()
            ))
        );
    }

    #[test]
    fn a_failed_delete_tells_a_script_what_it_did() {
        let released = Released {
            server: Some(json!({ "done": true })),
            dropped: vec!["Shreds line 100003".to_owned()],
            ..Released::default()
        };
        let forgotten = &env().lines[..1];
        let left = Env::default();
        let written = failure_details(&Removal::Done, &released, forgotten, Some(&left));
        assert_eq!(written["removal"], "removed");
        assert_eq!(written["server_ended"]["done"], true);
        assert_eq!(written["lines_dropped"][0], "Shreds line 100003");
        assert_eq!(written["lines_forgotten"], json!(["100002"]));
        assert!(written["on_record"].is_object());
        // The record could not be written: nothing was forgotten.
        let failed = Removal::Failed("refused".to_owned());
        let unwritten = failure_details(&failed, &released, forgotten, None);
        assert_eq!(unwritten["removal"], "failed");
        assert!(unwritten["lines_forgotten"].is_null());
        assert!(unwritten["on_record"].is_null());
    }

    #[test]
    fn a_plain_delete_names_the_charged_server_it_forgets() {
        assert_eq!(server_left_running(&env(), false), env().resource.as_ref());
        // A release ends it, or fails and keeps it on record.
        assert!(server_left_running(&env(), true).is_none());
        let mut not_hourly = env();
        if let Some(r) = not_hourly.resource.as_mut() {
            r.hourly = false;
        }
        assert!(server_left_running(&not_hourly, false).is_none());
    }

    #[test]
    fn the_prompt_says_what_would_leave_the_record() {
        assert!(forget_prompt(&[]).is_none());
        let asked = forget_prompt(&env().lines[..1]).expect("one line");
        assert!(
            asked.contains("take gRPC line 100002 off the record"),
            "{asked}"
        );
        assert!(!asked.contains("leaves"), "{asked}");
    }

    #[test]
    fn the_prompt_says_what_is_on_record() {
        let id = UnitId::new("app-prod").expect("id");
        let bought = Env {
            host: None,
            ..env()
        };
        assert!(delete_prompt(&bought, &id, "prod", true, (false, None)).contains("never reached"));
        assert!(
            delete_prompt(&Env::default(), &id, "prod", false, (false, None))
                .contains("no server is on record")
        );
        let skipped = delete_prompt(&env(), &id, "prod", false, (true, None));
        assert!(
            skipped.contains("without reaching 203.0.113.10"),
            "{skipped}"
        );
    }

    #[test]
    fn a_plain_delete_says_how_each_line_left_is_billed() {
        let mut lines = env();
        lines.lines[1].hourly = false;
        let mut text = String::new();
        say_still_charged(&mut text, &lines, None);
        assert!(
            text.contains("100002 still runs and is charged by the hour"),
            "{text}"
        );
        // The account read, and charged for nothing: nothing hourly is said
        // to be charged.
        let mut text = String::new();
        say_still_charged(&mut text, &lines, Some(&[]));
        assert!(!text.contains("charged by the hour"), "{text}");
        assert!(
            text.contains("100003 still runs and is not billed by the hour"),
            "{text}"
        );
    }

    #[test]
    fn a_worker_not_removed_keeps_its_record_unless_its_server_ended() {
        let failed = Removal::Failed("connection refused".to_owned());
        let nothing_ended = Released::default();
        assert!(must_keep(&failed, &nothing_ended, Some("203.0.113.10")).is_some());
        let server_ended = Released {
            server: Some(json!({ "done": true })),
            ..Released::default()
        };
        assert!(must_keep(&failed, &server_ended, Some("203.0.113.10")).is_none());
        assert!(must_keep(&Removal::Done, &nothing_ended, None).is_none());
        // The operator says it no longer runs there: the record goes.
        assert!(must_keep(&Removal::Skipped, &nothing_ended, Some("203.0.113.10")).is_none());
        assert!(must_keep(&Removal::NoHost, &nothing_ended, None).is_none());
    }

    #[test]
    fn lines_erpc_does_not_end_stay_on_record_with_what_was_not_ended() {
        let released = Released {
            server: Some(json!({ "done": true })),
            lines_failed: vec!["100002".to_owned()],
            kept_ids: vec!["100003".to_owned()],
            failed: vec!["gRPC line 100002: refused".to_owned()],
            ..Released::default()
        };
        let left = left_over(&env(), &released, &Removal::Done);
        let ids: Vec<&str> = left.lines.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(ids, ["100002", "100003"]);
    }

    #[test]
    fn a_line_not_billed_by_the_hour_is_never_ended_or_dropped() {
        let mut line = env().lines[0].clone();
        line.hourly = false;
        assert_eq!(line_end(&line, Some(false), Some(&[])), LineEnd::Keep);
        assert_eq!(line_end(&line, None, None), LineEnd::Keep);
    }

    #[test]
    fn what_was_not_ended_stays_on_record() {
        // The server ended, one line did not: only that line is left.
        let released = Released {
            server: Some(json!({ "done": true })),
            lines_failed: vec!["100003".to_owned()],
            failed: vec!["Shreds line 100003: refused".to_owned()],
            ..Released::default()
        };
        let left = left_over(&env(), &released, &Removal::Done);
        assert!(left.resource.is_none() && left.host.is_none());
        assert_eq!(left.lines.len(), 1);
        assert_eq!(left.lines[0].id, "100003");
        // The server did not end: it stays, with the line that did not.
        let released = Released {
            lines_failed: vec!["100002".to_owned()],
            failed: vec!["the server: refused".to_owned()],
            ..Released::default()
        };
        let left = left_over(&env(), &released, &Removal::Done);
        assert_eq!(left.resource, env().resource);
        assert_eq!(left.lines.len(), 1);
        assert_eq!(left.lines[0].id, "100002");
    }

    #[test]
    fn the_delete_prompt_is_told_in_the_operators_language() {
        use erpc_core::i18n::Lang;
        let id = UnitId::new("app-prod").expect("id");
        let said = || delete_prompt(&env(), &id, "prod", true, (false, None));
        let english = said();
        for lang in [Lang::Ja, Lang::Ru] {
            let text = crate::cli::i18n::speaking(lang, said);
            assert_ne!(text, english);
            assert!(!text.contains('{'), "{text}");
        }
        // Russian counts in three forms.
        let restarts = |n: u64| {
            crate::cli::i18n::speaking(Lang::Ru, || tn!("worker_remote.describe.restarts", n))
        };
        assert_eq!(restarts(1), "1 перезапуск");
        assert_eq!(restarts(3), "3 перезапуска");
        assert_eq!(restarts(5), "5 перезапусков");
    }

    #[test]
    fn a_secret_is_quoted_as_json_reads_it() {
        for value in [
            "plain",
            "a\"b\\c",
            "line\nbreak\ttab\r",
            "\u{1}\u{1f}",
            "ünï 秘密",
        ] {
            let quoted = super::json_string(value);
            let back: String = serde_json::from_str(&quoted).expect("json");
            assert_eq!(back, value);
            // Sized once, for the worst case, and never grown.
            assert_eq!(quoted.capacity(), value.len() * 6 + 2, "{value:?}");
        }
    }

    /// `--yes` does not end a server another app or environment on this
    /// machine's list is on, or may be on: the delete names them before
    /// anything is removed.
    #[test]
    fn yes_does_not_end_a_server_another_app_on_this_machine_is_on() {
        use super::{Listed, app_dir, sharing_server};
        let on = |name: &str, host: Option<&str>, id: Option<&str>| Listed {
            name: name.to_owned(),
            in_account: false,
            record: Some(Env {
                host: host.map(str::to_owned),
                resource: id.map(|id| Resource {
                    kind: ResourceKind::Vps,
                    id: id.to_owned(),
                    region: None,
                    hourly: true,
                }),
                ..Env::default()
            }),
        };
        // `env()` is VPS 100001 at 203.0.113.10.
        let listed = [
            // Another environment of the app, at the same address.
            on("bot --env staging", Some("203.0.113.10"), None),
            // Another app on the same ERPC server, by id, with no address.
            on("sniper --env prod", None, Some("100001")),
            // Another app on another server.
            on("relay --env prod", Some("203.0.113.30"), Some("100009")),
            // One whose server could not be read: a 1Password item that
            // did not open, or an erpc.toml that does not parse.
            Listed {
                name: "vault-bot --env prod".to_owned(),
                record: None,
                in_account: false,
            },
        ];
        let sharing = sharing_server(&env(), &listed);
        assert_eq!(sharing.len(), 3, "{sharing:?}");
        assert_eq!(sharing[0], "bot --env staging");
        assert_eq!(sharing[1], "sniper --env prod");
        assert!(
            sharing[2].starts_with("vault-bot --env prod"),
            "{sharing:?}"
        );
        // Alone on its server, nothing stops the delete.
        assert!(sharing_server(&env(), &listed[2..3]).is_empty());
        // A bare erpc.toml's app is the current directory, not "".
        assert_eq!(
            app_dir(std::path::Path::new("erpc.toml")),
            std::env::current_dir().expect("cwd")
        );
    }

    /// The decision `delete` makes before anything is removed: it stops only
    /// on `--release-server --yes`, with a server to end that another app or
    /// environment is, or may be, on; and it reads the list only then.
    #[test]
    fn a_delete_halts_on_yes_only_when_it_would_end_a_shared_server() {
        use super::{Listed, shared_server_stop};
        use crate::cli::error::{CliError, Code};
        let shared = || {
            Ok(vec![Listed {
                name: "sniper --env prod".to_owned(),
                record: Some(env()),
                in_account: false,
            }])
        };
        let e = shared_server_stop((true, true), &env(), shared, " --env prod").expect("stopped");
        assert_eq!(e.code, Code::Usage);
        assert!(e.message.contains("sniper --env prod"), "{}", e.message);
        let hint = e.hint.expect("a hint");
        assert!(
            hint.contains("erpc worker delete --release-server --env prod"),
            "{hint}"
        );
        // Fixing a file is offered only when one could not be read, and the
        // others are never to be deleted first.
        assert!(
            !hint.contains("could not be read") && !hint.contains("delete those"),
            "{hint}"
        );
        let unread = || {
            Ok(vec![Listed {
                name: "sniper --env prod".to_owned(),
                record: None,
                in_account: false,
            }])
        };
        let e = shared_server_stop((true, true), &env(), unread, "").expect("stopped");
        assert!(e.hint.unwrap_or_default().contains("could not be read"));
        // One kept in the account is not unread: nothing to fix.
        let in_account = || {
            Ok(vec![Listed {
                name: "sniper --env staging".to_owned(),
                record: None,
                in_account: true,
            }])
        };
        let e = shared_server_stop((true, true), &env(), in_account, "").expect("stopped");
        assert!(!e.hint.unwrap_or_default().contains("could not be read"));
        // In every language, fixing a file is offered only when one could
        // not be read.
        for (lang, fix) in [
            (erpc_core::i18n::Lang::Ja, "読めなかった"),
            (erpc_core::i18n::Lang::Zh, "无法读取"),
            (erpc_core::i18n::Lang::Ru, "не удалось прочитать"),
        ] {
            let read = crate::cli::i18n::speaking(lang, || {
                shared_server_stop((true, true), &env(), shared, "")
                    .expect("stopped")
                    .hint
                    .unwrap_or_default()
            });
            assert!(!read.contains(fix), "{lang:?}: {read}");
            let not_read = crate::cli::i18n::speaking(lang, || {
                shared_server_stop((true, true), &env(), unread, "")
                    .expect("stopped")
                    .hint
                    .unwrap_or_default()
            });
            assert!(not_read.contains(fix), "{lang:?}: {not_read}");
        }
        // Alone on its server: it goes ahead.
        assert!(shared_server_stop((true, true), &env(), || Ok(Vec::new()), "").is_none());
        // A list that cannot be read stops it too.
        assert!(
            shared_server_stop(
                (true, true),
                &env(),
                || Err(CliError::new(Code::Failed, "unreadable")),
                ""
            )
            .is_some()
        );
        // Without --yes, without --release-server, or with no hourly server
        // on record, nothing is ended on --yes: the list is not read.
        let unread = || -> Result<Vec<Listed>, CliError> { panic!("the list was read") };
        assert!(shared_server_stop((true, false), &env(), unread, "").is_none());
        assert!(shared_server_stop((false, true), &env(), unread, "").is_none());
        let no_server = Env {
            resource: None,
            ..env()
        };
        assert!(shared_server_stop((true, true), &no_server, unread, "").is_none());
    }

    /// What this machine's list gives the stop: what is on the same server
    /// is named, what cannot be read is named, what is gone or is the
    /// environment being deleted is not.
    #[test]
    fn the_list_names_what_shares_the_server_and_what_cannot_be_read() {
        use super::{listed_besides, sharing_server};
        use erpc_worker::index::Entry;
        use erpc_worker::manifest::Manifest;
        const VAULT_OK: &str = "abcdefghijklmnopqrstuvwxyz";
        const VAULT_SHUT: &str = "zyxwvutsrqponmlkjihgfedcba";
        let root = std::env::temp_dir().join(format!("erpc-w-shared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let toml = |name: &str, envs: &str| {
            format!("name = \"{name}\"\nchain = \"solana\"\n[run]\nport = 3000\n{envs}")
        };
        // `env()` is VPS 100001 at 203.0.113.10.
        let here = "[env.prod]\nhost = \"203.0.113.10\"\n\
                    resource = { kind = \"vps\", id = \"100001\", hourly = true }\n\
                    [env.live]\naccount = true\n";
        let apps: [(&str, Option<String>); 10] = [
            // The app itself, and another checkout of it: left out.
            ("bot", Some(toml("bot", here))),
            ("bot-copy", Some(toml("bot", here))),
            // Kept in 1Password, its item on the same server: named.
            (
                "sniper",
                Some(toml(
                    "sniper",
                    &format!("[env.prod]\ninventory = {{ vault = \"{VAULT_OK}\" }}\n"),
                )),
            ),
            // Kept in 1Password, its item does not open: named.
            (
                "vaulted",
                Some(toml(
                    "vaulted",
                    &format!("[env.prod]\ninventory = {{ vault = \"{VAULT_SHUT}\" }}\n"),
                )),
            ),
            // On another server: not named.
            (
                "relay",
                Some(toml("relay", "[env.prod]\nhost = \"203.0.113.30\"\n")),
            ),
            // An erpc.toml that does not parse: named.
            ("broken", Some("name = \n".to_owned())),
            // An erpc.toml that is there and cannot be read: named.
            ("locked", None),
            // Gone: passed over.
            ("gone", Some(String::new())),
            // Never deployed: nothing on record.
            ("fresh", Some(toml("fresh", ""))),
            // Kept in the ERPC account, which this list does not say the
            // server of: named, as one whose server is not known here.
            (
                "accounted",
                Some(toml("accounted", "[env.prod]\naccount = true\n")),
            ),
        ];
        let mut entries = Vec::new();
        for (name, text) in &apps {
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).expect("app dir");
            let file = dir.join("erpc.toml");
            match (name, text) {
                (&"gone", _) => {}
                // A directory where erpc.toml should be: it cannot be read.
                (_, None) => std::fs::create_dir(&file).expect("erpc.toml dir"),
                (_, Some(text)) => std::fs::write(&file, text).expect("erpc.toml"),
            }
            entries.push(Entry {
                name: (*name).to_owned(),
                dir,
            });
        }
        let m = Manifest::parse(&toml("bot", here)).expect("valid");
        let read = |vault: &str, _app: &str, _env: &str| match vault {
            VAULT_OK => Ok(Some(env())),
            _ => Err("the item did not open".to_owned()),
        };
        let listed = listed_besides(&root.join("bot"), (&m, "prod"), &entries, &read);
        let named = sharing_server(&env(), &listed);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(named.len(), 6, "{named:?}");
        // The app's own other environment, kept in the account, first.
        assert!(
            named[0].starts_with("bot --env live ") && named[0].contains("ERPC account"),
            "{named:?}"
        );
        assert_eq!(named[1], "sniper --env prod");
        assert!(named[2].starts_with("vaulted --env prod "), "{named:?}");
        assert!(named[3].starts_with("broken "), "{named:?}");
        assert!(named[4].starts_with("locked "), "{named:?}");
        assert!(
            named[5].starts_with("accounted --env prod ") && named[5].contains("ERPC account"),
            "{named:?}"
        );
        assert!(
            !named
                .iter()
                .any(|n| n.starts_with("bot --env prod") || n.starts_with("gone")),
            "{named:?}"
        );
    }

    /// A server missing from the account signed in to has nothing to end:
    /// a release asks user-api nothing about it, takes it off the record
    /// naming that account, and leaves nothing to do again.
    #[tokio::test]
    async fn a_server_missing_from_the_account_leaves_the_record_unended() {
        use super::{GoneServer, Say, ServerEnd, release, say_released};
        let never_reached = Env {
            host: None,
            lines: Vec::new(),
            ..env()
        };
        let quiet = Say { quiet: true };
        // Even under --yes, which ends what is on the account.
        let released = release(
            &never_reached,
            &quiet,
            ServerEnd::Gone("Example Account"),
            true,
        )
        .await;
        assert!(released.failed.is_empty(), "{:?}", released.failed);
        assert!(released.server.is_none(), "nothing was ended");
        assert_eq!(
            released.server_gone,
            Some(GoneServer {
                server: never_reached.resource.clone().expect("a server"),
                account: "Example Account".to_owned(),
            })
        );
        assert_eq!(
            left_over(&never_reached, &released, &Removal::NoHost),
            Env::default()
        );
        let hint = retry_hint(&never_reached, &released, &Removal::NoHost, &again(""));
        assert!(!hint.contains("dashboard"), "{hint}");
        let mut text = String::new();
        say_released(&mut text, &released, true);
        assert_eq!(
            text,
            " ERPC Worker 100001 is not on the account you are signed in to (Example Account): it was not \
             ended, and it leaves the record."
        );
        let details = failure_details(&Removal::NoHost, &released, &[], None);
        assert_eq!(details["removal"], "no_server_on_record");
        assert_eq!(details["server_ended"], serde_json::Value::Null);
        // Not ended and not missing: a worker not removed keeps it all.
        let not_ended = Released::default();
        assert!(!not_ended.server_off());
        let unreachable = Removal::Failed("connection refused".to_owned());
        assert!(ends_server(&left_over(&env(), &not_ended, &unreachable)));
    }

    /// A server missing from the account does not keep its lines: a UDP
    /// Forwarding line still charged for, which sends to that server, is
    /// ended as UDP Forwarding (its product read from the account's
    /// charges) before the server leaves the record. Here the end has no
    /// one to agree to it, so the line stays on record, failed, and the
    /// delete says so and how to run it again: it is never dropped quietly
    /// while charged.
    #[tokio::test]
    async fn a_udp_line_of_a_missing_server_is_ended_not_left_charged() {
        use super::{Say, ServerEnd, release_through};
        use crate::worker::vps::stub::{Request, Stub};
        let stub = Stub::serve(|request: &Request| match request.path.as_str() {
            "/v3/user/credit-snapshot" => (
                200,
                json!({ "message": { "hourlyResources": [
                    { "productType": "vps", "userProductId": 100_001 },
                    { "productType": "one_hop_direct", "userProductId": 200_002 },
                ] } }),
            ),
            _ => (200, json!({ "success": true, "data": [] })),
        })
        .await;
        let gone = Env {
            host: None,
            lines: vec![Line {
                kind: LineKind::Udp,
                id: "200002".to_owned(),
                endpoint: "0.0.0.0:10001".to_owned(),
                hourly: true,
                sources: Vec::new(),
            }],
            ..env()
        };
        let quiet = Say { quiet: true };
        let api = stub.api();
        let released = release_through(
            &gone,
            &quiet,
            ServerEnd::Gone("Example Account"),
            false,
            || async { Ok(api) },
        )
        .await;
        // Asked as a line still charged for, and ended as UDP Forwarding:
        // the end itself needs a yes no one here can give.
        assert_eq!(released.lines_failed, vec!["200002".to_owned()]);
        assert!(released.dropped.is_empty() && released.kept.is_empty());
        assert!(
            released.failed.iter().any(|f| f.contains("200002")),
            "{:?}",
            released.failed
        );
        assert!(
            released.server_gone.is_some(),
            "the server leaves the record"
        );
        assert!(
            stub.asked()
                .iter()
                .any(|asked| asked == "GET /v3/user/credit-snapshot"),
            "{:?}",
            stub.asked()
        );
        // What is left on record is the line, still to be ended, and the
        // command to run again names it.
        let left = left_over(&gone, &released, &Removal::NoHost);
        assert_eq!(left.resource, None);
        assert_eq!(left.lines, gone.lines);
        let hint = retry_hint(&gone, &released, &Removal::NoHost, &again(""));
        assert!(hint.contains("--release-server"), "{hint}");
    }

    /// The account is asked about the server only on `--release-server`,
    /// for an hourly server never reached or one the person said is not
    /// to be reached (`--forget`); a server that was reached is removed
    /// from and ended as before, whatever the account says.
    #[test]
    fn the_account_is_asked_only_of_a_server_no_worker_is_known_to_run_on() {
        use super::asks_account;
        let never_reached = Env {
            host: None,
            ..env()
        };
        let reached = env();
        let not_hourly = Env {
            resource: Some(Resource {
                hourly: false,
                ..env().resource.expect("a server")
            }),
            host: None,
            ..env()
        };
        assert_eq!(
            asks_account(&never_reached, true, false),
            never_reached.resource.as_ref()
        );
        assert_eq!(
            asks_account(&reached, true, true),
            reached.resource.as_ref()
        );
        assert_eq!(asks_account(&reached, true, false), None);
        assert_eq!(
            asks_account(&never_reached, false, false),
            None,
            "a plain delete"
        );
        assert_eq!(asks_account(&reached, false, true), None, "a plain delete");
        // A plain --forget asks of a server never reached: the record
        // alone would keep it, charged, though it may have ended.
        assert_eq!(
            asks_account(&never_reached, false, true),
            never_reached.resource.as_ref()
        );
        assert_eq!(asks_account(&not_hourly, false, true), None);
        assert_eq!(asks_account(&not_hourly, true, false), None);
        assert_eq!(asks_account(&Env::default(), true, true), None);
    }

    /// A missing server leaves the record only when no worker is known to
    /// be on it: never reached, or not reached as the person asked. After
    /// any attempt to reach it, removed or not, it is ended as before.
    #[test]
    fn a_missing_server_leaves_the_record_only_when_no_worker_is_known_on_it() {
        use super::{ServerEnd, server_end};
        let account = Some("Example Account");
        let failed =
            Removal::Failed("ssh: connect to host 203.0.113.10: Connection timed out".to_owned());
        for removal in [Removal::NoHost, Removal::Skipped] {
            assert_eq!(
                server_end(account, &removal),
                ServerEnd::Gone("Example Account")
            );
            assert_eq!(server_end(None, &removal), ServerEnd::End);
        }
        for removal in [Removal::Done, failed] {
            assert_eq!(server_end(account, &removal), ServerEnd::End, "{removal:?}");
            assert_eq!(server_end(None, &removal), ServerEnd::End);
        }
    }

    /// The prompt names the account a server is missing from, so that the
    /// yes is given knowing it, and still promises the end of one that is
    /// not missing.
    #[test]
    fn the_prompt_names_the_account_a_server_is_missing_from() {
        let id = UnitId::new("app-prod").expect("id");
        let bought = Env {
            host: None,
            lines: Vec::new(),
            ..env()
        };
        let missing = Some("Example Account");
        assert_eq!(
            delete_prompt(&bought, &id, "prod", true, (false, missing)),
            "Forget [env.prod] (its server was never reached), then take ERPC Worker 100001 off the \
             record without ending it: it is not on the account you are signed in to (Example \
             Account), so it has ended, or it is another account's"
        );
        let forgotten = delete_prompt(&env(), &id, "prod", true, (true, missing));
        assert!(
            forgotten.starts_with("Forget [env.prod] without reaching 203.0.113.10, as asked")
                && forgotten.contains(
                    ", then end its data lines and take ERPC Worker 100001 off the record without ending it"
                )
                && forgotten.contains("(Example Account)"),
            "{forgotten}"
        );
        assert!(
            delete_prompt(&bought, &id, "prod", true, (false, None))
                .ends_with(", then end the hourly server")
        );
    }

    /// A server missing from the account leaves the record unended only on
    /// the yes of a person asked with the account named: `--yes` does not
    /// give it, and with nobody to ask nothing is done. Any other delete
    /// asks as it always did.
    #[test]
    fn a_missing_server_leaves_the_record_only_on_a_persons_yes() {
        use super::agreed;
        use crate::cli::error::Code;
        use std::cell::{Cell, RefCell};

        let server = env().resource.expect("a server");
        let missing = Some(("Example Account", &server));
        let went_ahead = Cell::new(0);
        let go_ahead = || {
            went_ahead.set(went_ahead.get() + 1);
            Ok(())
        };
        let asked = RefCell::new(Vec::new());
        let answer = |yes: bool| {
            let asked = &asked;
            move |q: &str| {
                asked.borrow_mut().push(q.to_owned());
                Ok(yes)
            }
        };

        // Not missing: the delete's own yes, as before; nothing agreed
        // missing, so the server is ended as before.
        assert_eq!(
            agreed(None, false, answer(true), go_ahead).expect("as before"),
            None
        );
        assert_eq!(went_ahead.get(), 1);
        assert!(asked.borrow().is_empty());

        // Missing, nobody to ask (no terminal, --json; --yes or not).
        let nobody = agreed(missing, false, answer(true), go_ahead).expect_err("nobody");
        assert_eq!(nobody.code, Code::NeedsTerminal);
        assert!(
            nobody.message.contains("ERPC Worker 100001"),
            "{}",
            nobody.message
        );
        assert!(
            nobody.message.contains("(Example Account)"),
            "{}",
            nobody.message
        );
        assert!(
            nobody
                .hint
                .unwrap_or_default()
                .contains("`--yes` does not answer")
        );
        assert!(asked.borrow().is_empty());
        assert_eq!(went_ahead.get(), 1, "the plain yes is never asked instead");

        // Missing, a person: asked with the account named; their yes is
        // what lets the server leave the record unended.
        assert_eq!(
            agreed(missing, true, answer(true), go_ahead).expect("yes"),
            Some("Example Account")
        );
        assert!(
            asked.borrow()[0].starts_with(
                "Go ahead, taking ERPC Worker 100001 off the record without ending it?"
            ) && asked.borrow()[0].contains("(Example Account)"),
            "{:?}",
            asked.borrow()
        );
        let no = agreed(missing, true, answer(false), go_ahead).expect_err("no");
        assert_eq!(no.code, Code::Declined);
        assert_eq!(went_ahead.get(), 1);
    }

    /// What a release did is in a delete's JSON, done or not. A server
    /// that left the record unended is not among it: only a person at a
    /// terminal, never a `--json` run, can let one leave.
    #[test]
    fn what_a_release_did_is_in_the_json_done_or_not() {
        use super::what_was_released;
        let released = Released {
            dropped: vec!["Shreds line 100003".to_owned()],
            ..Released::default()
        };
        let fields = what_was_released(&released);
        assert!(!fields.contains_key("server_gone"));
        assert_eq!(fields["server_ended"], serde_json::Value::Null);
        assert_eq!(fields["lines_dropped"][0], "Shreds line 100003");
        assert_eq!(fields["lines_ended"], json!([]));
    }
}

#[cfg(test)]
mod held_tests {
    use erpc_api::worker::EnvDetail;
    use serde_json::{Value, json};

    use super::*;
    use crate::worker::account::stand_in::{Fake, refused};

    fn record(running: bool) -> EnvDetail {
        serde_json::from_value(json!({
            "name": "prod", "revision": 3, "factsFormat": 2,
            "facts": { "host": "203.0.113.10", "sshUser": null, "sshPort": null,
                "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
                "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {}, "backup": null,
                "desiredCores": null },
            "servers": [{ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60", "slot": "active",
                "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
                "appRunning": running, "state": "active" }],
            "desiredCores": null, "activeCores": 2, "coreOptions": [], "lines": [],
            "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
            "updatedAt": "2026-10-29T15:40:37.000Z"
        }))
        .expect("an environment")
    }

    fn kept(running: bool) -> Kept {
        Kept {
            manifest: Manifest::parse(
                "name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n",
            )
            .expect("a manifest"),
            record: record(running),
            app_id: "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13".to_owned(),
            uid: "user-100001".to_owned(),
        }
    }

    fn app() -> App {
        App::at("apps/bot", "prod")
    }

    /// The steps of a start, each written to the stand-in's log as it runs,
    /// failing where asked.
    async fn started_on(
        fake: &Fake,
        kept: Option<&Kept>,
        again: bool,
        fail: Option<&str>,
    ) -> Result<Value, CliError> {
        let step = |name: &str| -> Result<(), CliError> {
            fake.log.borrow_mut().push(name.to_owned());
            if fail == Some(name) {
                Err(failed(format!("{name} failed")))
            } else {
                Ok(())
            }
        };
        start_steps(
            kept.map(|kept| (fake, "bot", kept)),
            &app(),
            again,
            Steps {
                status: || step("status").map(|()| json!({ "agent": { "state": "locked" } })),
                unlock: |_: &Value| step("unlock"),
                start: || step("start").map(|()| json!({ "ok": true })),
            },
        )
        .await
    }

    async fn started(
        fake: &Fake,
        held: bool,
        again: bool,
        fail: Option<&str>,
    ) -> Result<Value, CliError> {
        let kept = kept(false);
        started_on(fake, held.then_some(&kept), again, fail).await
    }

    #[tokio::test]
    async fn the_account_records_that_the_app_runs_before_the_key_is_handed_over() {
        let fake = Fake::new(record(false));
        started(&fake, true, false, None).await.expect("started");
        assert_eq!(
            *fake.log.borrow(),
            ["status", "record true", "unlock", "start"]
        );
        // Kept in erpc.toml: nothing is recorded.
        let fake = Fake::new(record(false));
        started(&fake, false, false, None).await.expect("started");
        assert_eq!(*fake.log.borrow(), ["status", "unlock", "start"]);
    }

    #[tokio::test]
    async fn a_record_the_account_does_not_take_hands_nothing_over_and_starts_nothing() {
        let fake = Fake::new(record(false));
        fake.answers
            .borrow_mut()
            .push(refused(409, "app_running_elsewhere", Value::Null));
        let e = started(&fake, true, false, None)
            .await
            .expect_err("refused");
        assert!(e.message.contains("it was not started"), "{}", e.message);
        assert_eq!(*fake.log.borrow(), ["status", "record true"]);
        // A restart says so in its own words.
        let fake = Fake::new(record(false));
        fake.answers
            .borrow_mut()
            .push(refused(409, "app_running_elsewhere", Value::Null));
        let e = started(&fake, true, true, None).await.expect_err("refused");
        assert!(e.message.contains("nothing was restarted"), "{}", e.message);
    }

    #[tokio::test]
    async fn a_failure_after_the_record_says_the_account_now_says_the_app_runs() {
        let fake = Fake::new(record(false));
        let e = started(&fake, true, false, Some("unlock"))
            .await
            .expect_err("failed");
        assert_eq!(*fake.log.borrow(), ["status", "record true", "unlock"]);
        let hint = e.hint.unwrap_or_default();
        assert!(hint.contains("now says the app runs"), "{hint}");
    }

    #[tokio::test]
    async fn a_server_not_reached_has_nothing_recorded_and_an_own_server_nothing_to_record() {
        // The server does not answer: nothing is recorded, nothing handed over.
        let fake = Fake::new(record(false));
        assert!(started(&fake, true, false, Some("status")).await.is_err());
        assert_eq!(*fake.log.borrow(), ["status"]);
        // A server of the person's own: the account has no state for it.
        let mut own = kept(false);
        own.record.servers.clear();
        let fake = Fake::new(own.record.clone());
        started_on(&fake, Some(&own), false, None)
            .await
            .expect("started");
        assert_eq!(*fake.log.borrow(), ["status", "unlock", "start"]);
        let (answer, said) = stop_steps(Some((&fake, "bot", &own)), &app(), || {
            Ok(json!({ "ok": true }))
        })
        .await
        .expect("stopped");
        assert_eq!(said, None);
        assert!(answer.get("accountRecorded").is_none());
        assert_eq!(*fake.written.borrow(), Vec::<bool>::new());
    }

    async fn stopped(fake: &Fake, running: bool) -> (Value, Option<String>) {
        let kept = kept(running);
        stop_steps(Some((fake, "bot", &kept)), &app(), || {
            fake.log.borrow_mut().push("stop".to_owned());
            Ok(json!({ "ok": true }))
        })
        .await
        .expect("stopped")
    }

    #[tokio::test]
    async fn a_stop_is_recorded_after_it_is_made_and_a_record_not_written_is_said_truly() {
        let fake = Fake::new(record(true));
        let (answer, said) = stopped(&fake, true).await;
        assert_eq!(*fake.log.borrow(), ["stop", "record false"]);
        assert_eq!(answer["accountRecorded"], true);
        assert_eq!(said, None);
        // Busy every time while the account said it runs: run it again.
        let fake = Fake::new(record(true));
        for _ in 0..3 {
            fake.answers.borrow_mut().push(refused(
                429,
                "rate_limited",
                json!({ "retryAfter": 0 }),
            ));
        }
        let (answer, said) = stopped(&fake, true).await;
        assert_eq!(answer["accountRecorded"], false);
        assert!(said.expect("said").contains("again records it"));
        assert_eq!(answer["accountError"]["again"], true);
        // No server in use: what the account answered, and no "again".
        let fake = Fake::new(record(true));
        fake.answers
            .borrow_mut()
            .push(refused(404, "server_not_found", Value::Null));
        let said = stopped(&fake, true).await.1.expect("said");
        assert!(
            said.contains("did not record it") && !said.contains("again"),
            "{said}"
        );
        // A sign-in to renew: said, with the way to record it after.
        let fake = Fake::new(record(true));
        fake.answers
            .borrow_mut()
            .push(erpc_api::worker::WorkerError::Session("refused".to_owned()));
        let (answer, said) = stopped(&fake, true).await;
        assert!(said.expect("said").contains("erpc login"));
        assert_eq!(answer["accountError"]["signIn"], true);
        // Failing on the account's side: whether it took the write is not
        // known, and that is said.
        let fake = Fake::new(record(true));
        fake.answers
            .borrow_mut()
            .push(refused(500, "internal_error", Value::Null));
        let (answer, said) = stopped(&fake, true).await;
        assert!(said.expect("said").contains("did not say whether"));
        assert_eq!(answer["accountError"]["unknown"], true);
    }

    #[tokio::test]
    async fn a_start_whose_record_may_have_been_taken_says_the_account_may_say_it_runs() {
        let fake = Fake::new(record(false));
        for _ in 0..3 {
            fake.answers.borrow_mut().push(refused(
                429,
                "rate_limited",
                json!({ "retryAfter": 0 }),
            ));
        }
        // Busy every time: answered before the write, so not taken.
        let e = started(&fake, true, false, None)
            .await
            .expect_err("not recorded");
        assert!(!e.hint.unwrap_or_default().contains("may have taken it"));
        assert!(!fake.log.borrow().contains(&"unlock".to_owned()));
        // Out of reach, failing, or taken and answered in a newer form:
        // the account may have taken it.
        for unknown in [
            refused(500, "internal_error", Value::Null),
            erpc_api::worker::WorkerError::Api(erpc_api::ApiError::Status(502)),
            erpc_api::worker::WorkerError::NewerFormat {
                found: 3,
                after_write: true,
            },
        ] {
            let fake = Fake::new(record(false));
            fake.answers.borrow_mut().push(unknown);
            let e = started(&fake, true, false, None)
                .await
                .expect_err("not recorded");
            assert!(e.hint.unwrap_or_default().contains("may have taken it"));
            assert!(!fake.log.borrow().contains(&"unlock".to_owned()));
        }
    }

    #[test]
    fn an_environment_kept_in_the_account_is_compared_with_this_machines_list_by_its_address() {
        let dir = tempfile::tempdir().expect("a directory");
        let this = dir.path().join("bot");
        let other = dir.path().join("relay");
        std::fs::create_dir_all(&this).expect("made");
        std::fs::create_dir_all(&other).expect("made");
        std::fs::write(
            this.join("erpc.toml"),
            "name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n[env.staging]\naccount = true\n",
        )
        .expect("written");
        std::fs::write(
            other.join("erpc.toml"),
            "name = \"relay\"\nchain = \"solana\"\n[env.prod]\nhost = \"203.0.113.10\"\n[env.dev]\nhost = \"198.51.100.7\"\n",
        )
        .expect("written");
        let m = Manifest::load(&this.join("erpc.toml")).expect("read");
        let entries = vec![erpc_worker::index::Entry {
            name: "relay".to_owned(),
            dir: other.clone(),
        }];
        let no_item = |_: &str, _: &str, _: &str| -> Result<Option<Env>, String> { Ok(None) };
        let listed = || Ok(listed_besides(&this, (&m, "prod"), &entries, &no_item));
        let sharing = sharing_host_in(&m, "prod", "203.0.113.10", listed).expect("compared");
        // Everything there was read: no fixing settles it.
        assert!(!sharing.unread, "{sharing:?}");
        let shared = sharing.named;
        // The other app's environment at the address, and this app's other
        // environment kept in the account, which may be on it.
        assert!(
            shared
                .iter()
                .any(|n| n.contains("relay") && n.contains("prod")),
            "{shared:?}"
        );
        assert!(shared.iter().any(|n| n.contains("staging")), "{shared:?}");
        assert!(!shared.iter().any(|n| n.contains("dev")), "{shared:?}");
        // An environment whose server could not be read is said so.
        let unread = || {
            Ok(vec![Listed {
                name: "relay --env prod".to_owned(),
                record: None,
                in_account: false,
            }])
        };
        let sharing = sharing_host_in(&m, "prod", "203.0.113.10", unread).expect("compared");
        assert!(sharing.unread && sharing.named.len() == 1, "{sharing:?}");
        // An environment the manifest does not have is refused.
        let listed = || Ok(Vec::new());
        assert!(sharing_host_in(&m, "gone", "203.0.113.10", listed).is_err());
    }
}

/// What keeping an environment in the ERPC account does to this machine's
/// other environments' deletes: the note `erpc worker move` shows before
/// its yes says it (`worker_move.loses`).
#[cfg(test)]
mod an_environment_kept_in_the_account {
    use super::*;

    #[test]
    fn refuses_another_environments_delete_with_yes_and_asks_without_it() {
        let text = "name = \"bot\"\nchain = \"solana\"\n\
            [env.prod]\naccount = true\n\
            [env.dev]\naccount = true\n\
            [env.staging]\nhost = \"203.0.113.11\"\n\
            resource = { kind = \"vps\", id = \"200002\", region = \"amsterdam\", hourly = true }\n";
        let m = Manifest::parse(text).expect("a manifest");
        let dir = tempfile::tempdir().expect("a directory");
        let read: ItemReader<'_> = &|_, _, _| Ok(None);
        // An environment kept in erpc.toml, on an hourly ERPC server: its
        // delete with --yes is refused (run without it, it is asked).
        let listed = listed_besides(dir.path(), (&m, "staging"), &[], read);
        let stopped = shared_server_stop((true, true), &m.env["staging"], || Ok(listed), "")
            .expect("stopped");
        assert_eq!(stopped.code, Code::Usage);
        // Without --yes, each end is asked anyway: nothing stops here.
        let listed = listed_besides(dir.path(), (&m, "staging"), &[], read);
        assert!(shared_server_stop((true, false), &m.env["staging"], || Ok(listed), "").is_none());
        // A moved environment's own delete, with another kept in the
        // account too: that one is named as one that may share its server.
        let listed = listed_besides(dir.path(), (&m, "prod"), &[], read);
        let sharing = sharing_host_in(&m, "prod", "203.0.113.10", || Ok(listed)).expect("compared");
        assert!(!sharing.named.is_empty());
        // The only one kept in the account: nothing is named.
        let one =
            Manifest::parse(&text.replace("[env.dev]\naccount = true\n", "")).expect("a manifest");
        let listed = listed_besides(dir.path(), (&one, "prod"), &[], read);
        let sharing =
            sharing_host_in(&one, "prod", "203.0.113.10", || Ok(listed)).expect("compared");
        assert!(sharing.named.is_empty());
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "covers unlocked no-mint, locked mint+commit, and unlock-refusal abandon paths"
    )]
    async fn start_steps_with_access_mints_only_when_locked_and_settles_lease() {
        use crate::worker::account::stand_in::Fake;
        use erpc_api::worker::AccessPolicy;

        let m = Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 1000000\nrpc = true\n\
             [env.prod]\naccount = true\n",
        )
        .expect("manifest");
        let access = m.effective_access("prod").expect("access");
        let mut rec: EnvDetail = serde_json::from_value(json!({
            "name": "prod",
            "revision": 3,
            "factsFormat": 2,
            "facts": {
                "host": "203.0.113.10",
                "sshUser": "ubuntu",
                "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
                "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": [] },
                "starting": {}
            },
            "servers": [{
                "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60",
                "slot": "active",
                "cores": 2,
                "memoryGb": 4,
                "region": "amsterdam",
                "hourly": true,
                "appRunning": false,
                "state": "active"
            }],
            "lines": []
        }))
        .expect("env");
        rec.facts.access = Some(AccessPolicy {
            ai: true,
            ai_monthly_cap_tokens: Some(1_000_000),
            rpc: true,
        });
        let held = Kept {
            manifest: m.clone(),
            record: rec.clone(),
            app_id: "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13".to_owned(),
            uid: "42".to_owned(),
        };
        let app = App::at("apps/bot", "prod");
        let say = Say { quiet: true };

        // 1. Locked after reboot -> mints fresh access, unlocks, starts, commits.
        let fake = Fake::new(rec.clone());
        let mut unlocked_payload = String::new();
        let (ans, warn) = start_steps_with_access(
            (&fake, "bot", &held),
            &m,
            &access,
            &app,
            false,
            &say,
            || {
                Ok(json!({
                    "agent": { "state": "locked", "key_held": false, "secrets_held": [] }
                }))
            },
            || read_local_secrets(&m),
            |payload| {
                unlocked_payload = String::from_utf8(payload.to_vec()).expect("utf8");
                CtlCallResult::Answered(json!({ "ok": true }))
            },
            || CtlCallResult::Answered(json!({ "ok": true, "status": { "state": "running" } })),
        )
        .await
        .expect("started from locked");
        assert_eq!(ans["ok"], true);
        assert!(warn.is_none());
        assert!(unlocked_payload.contains("ANTHROPIC_AUTH_TOKEN"));
        assert!(unlocked_payload.contains("ERPC_API_KEY"));
        assert_eq!(
            *fake.log.borrow(),
            [
                "record true",
                "issue_lease server(0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60)",
                "commit_access gen=1 lease=lease-default",
            ]
        );

        // 2. Already unlocked -> restarts WITHOUT calling `issue_access`.
        let fake_unlocked = Fake::new(rec);
        let (ans2, _) = start_steps_with_access(
            (&fake_unlocked, "bot", &held),
            &m,
            &access,
            &app,
            true,
            &say,
            || {
                Ok(json!({
                    "agent": {
                        "state": "running",
                        "key_held": false,
                        "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_AI_TOKEN", "ERPC_API_KEY"]
                    }
                }))
            },
            || panic!("local secrets not read when unlocked"),
            |_| panic!("unlock not sent when already unlocked"),
            || CtlCallResult::Answered(json!({ "ok": true, "status": { "state": "running" } })),
        )
        .await
        .expect("restarted without re-minting");
        assert_eq!(ans2["ok"], true);
        assert_eq!(*fake_unlocked.log.borrow(), ["record true"]);

        // 3. Unreachable `erpc-worker-agent` socket (`ok: false, agent: null`) is
        //    never treated as holding user secrets even when `m` has no `[wallet]` or `[secrets]`.
        let dead_status = json!({
            "ok": false,
            "agent": null,
            "error": "socket unreachable"
        });
        assert!(!agent_holds_user_secrets(&m, &dead_status));
        assert!(status_is_locked(&m, Some(&access), &dead_status));

        // 4. `issued_access_secrets` never unsets or overwrites operator-managed
        //    `[secrets]` entries even when `[access]` is disabled or partial.
        let m_static = Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n\
             [secrets]\nERPC_API_KEY = \"keystore:erpc-worker/bot.ERPC_API_KEY\"\n\
             SOLANA_RPC_ENDPOINT = \"keystore:erpc-worker/bot.SOLANA_RPC_ENDPOINT\"\n\
             [env.prod]\naccount = true\n",
        )
        .expect("static secrets manifest");
        let (set_none, unset_none) = issued_access_secrets(&m_static, None);
        assert!(set_none.is_empty());
        assert!(!unset_none.contains(&"ERPC_API_KEY"));
        assert!(!unset_none.contains(&"SOLANA_RPC_ENDPOINT"));
        assert!(unset_none.contains(&"ANTHROPIC_AUTH_TOKEN"));

        // 5. Undeployed local `erpc.toml` conflicting with stored `facts.access`
        //    (such as adding `[secrets] ANTHROPIC_API_KEY` after removing `[access]`)
        //    is refused fail-closed BEFORE touching SSH, local stores, or `user-api`.
        let m_conflicting_local = Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n\
             [secrets]\nANTHROPIC_API_KEY = \"keystore:erpc-worker/bot.ANTHROPIC_API_KEY\"\n\
             [env.prod]\naccount = true\n",
        )
        .expect("conflicting local manifest");
        let fake_conflict = Fake::new(held.record.clone());
        let conflict_err = start_steps_with_access(
            (&fake_conflict, "bot", &held),
            &m_conflicting_local,
            &access,
            &app,
            false,
            &say,
            || panic!("status must not be called when local manifest conflicts with stored access"),
            || panic!("local secrets must not be read on conflict"),
            |_| panic!("unlock must not be called on conflict"),
            || panic!("start must not be called on conflict"),
        )
        .await
        .expect_err("refused on conflict");
        assert_eq!(conflict_err.code, Code::Usage);
        assert!(conflict_err.message.contains("ANTHROPIC_API_KEY"));
        assert!(fake_conflict.log.borrow().is_empty());

        // 6. Undeployed local `[vars] SOLANA_RPC_ENDPOINT` override still streams
        //    minted `SOLANA_RPC_ENDPOINT` into `Unlock` so deployed release R1
        //    (which lacks that `[vars]` override on disk) keeps its endpoint!
        let rpc_override = ["https", "custom-rpc.example.net"].join("://");
        let m_local_vars_override = Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n\
             [vars]\nSOLANA_RPC_ENDPOINT = \"{rpc_override}\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 1000000\nrpc = true\n\
             [env.prod]\naccount = true\n"
        ))
        .expect("local vars override manifest");
        let fake_vars = Fake::new(held.record.clone());
        let mut vars_unlock_payload = String::new();
        start_steps_with_access(
            (&fake_vars, "bot", &held),
            &m_local_vars_override,
            &access,
            &app,
            false,
            &say,
            || {
                Ok(json!({
                    "agent": { "state": "locked", "key_held": false, "secrets_held": [] }
                }))
            },
            || read_local_secrets(&m_local_vars_override),
            |payload| {
                vars_unlock_payload = String::from_utf8(payload.to_vec()).expect("utf8");
                CtlCallResult::Answered(json!({ "ok": true }))
            },
            || CtlCallResult::Answered(json!({ "ok": true, "status": { "state": "running" } })),
        )
        .await
        .expect("started with local vars override");
        assert!(vars_unlock_payload.contains("SOLANA_RPC_ENDPOINT"));

        // 7. `agent_holds_user_secrets` verifies `wallet.pubkey` in `held_pubkeys`,
        //    and `encode_patch_with_local` stages `keypair` even when `set` is empty.
        let kp_a = erpc_chain_solana::identity::Keypair::generate().expect("keypair A");
        let kp_b = erpc_chain_solana::identity::Keypair::generate().expect("keypair B");
        let pk_a = kp_a.pubkey();
        let pk_b = kp_b.pubkey();
        assert_eq!(
            erpc_worker::server::base58_pubkey(&kp_b.bytes()[32..]),
            pk_b
        );
        let m_wallet = Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n\
             [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n\
             pubkey = \"{pk_b}\"\n\
             [env.prod]\naccount = true\n"
        ))
        .expect("wallet manifest");
        let stale_key_status = json!({
            "agent": {
                "state": "running",
                "key_held": true,
                "held_pubkeys": [pk_a],
                "secrets_held": []
            }
        });
        assert!(!agent_holds_user_secrets(&m_wallet, &stale_key_status));
        assert!(status_is_locked(&m_wallet, None, &stale_key_status));
        let matching_key_status = json!({
            "agent": {
                "state": "running",
                "key_held": true,
                "held_pubkeys": [pk_b],
                "secrets_held": []
            }
        });
        assert!(agent_holds_user_secrets(&m_wallet, &matching_key_status));
        assert!(!status_is_locked(&m_wallet, None, &matching_key_status));

        let local_key_only = LocalSecrets::with_entries(&[], Some(kp_b));
        let encoded = encode_patch_with_local(&local_key_only, &[])
            .expect("encode")
            .expect("some patch when keypair present");
        let decoded: erpc_worker::server::Request =
            serde_json::from_slice(&encoded).expect("valid patch-secrets request");
        assert!(matches!(
            decoded,
            erpc_worker::server::Request::PatchSecrets {
                ref set,
                ref unset,
                key: Some(ref k),
            } if set.is_empty() && unset.is_empty() && k.len() == 64
        ));
    }
}
