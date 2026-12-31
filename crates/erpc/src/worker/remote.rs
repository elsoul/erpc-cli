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

mod access_issue;
#[cfg(test)]
mod an_environment_kept_in_the_account;
mod delete_cmd;
mod delete_guards;
mod delete_prompts;
#[cfg(test)]
mod held_tests;
mod host_sharing;
mod http_logs;
mod lifecycle_cmd;
mod release_exec;
mod release_types;
mod start_cmd;
mod status_cmd;
#[cfg(test)]
mod tests;
mod unlock_payload;

pub(crate) use access_issue::{
    access_target, agent_holds_user_secrets, issue_access_waiting, issued_access_secrets,
    resolved_of_policy,
};
#[cfg(test)]
use access_issue::{json_string, status_is_locked};
pub(crate) use delete_cmd::{DeleteAsk, delete};
#[cfg(test)]
use delete_cmd::{Settling, remove_worker_on_host_with, settle};
#[cfg(test)]
use delete_guards::{
    Removal, delete_prompt, refuse_delete, refuse_unconfirmed, shared_server_stop,
};
#[cfg(test)]
pub(crate) use delete_prompts::pin_left;
#[cfg(test)]
use delete_prompts::{
    NOT_CONNECTED, agreed, ended_pins, ended_server, failure_details, forget_prompt,
    server_left_running, unreached_hint, what_was_released,
};
pub(crate) use delete_prompts::{PinLeft, with_pin_left};
#[cfg(test)]
use host_sharing::{
    ItemReader, Listed, app_dir, listed_besides, must_keep, same_server, say_still_charged,
    sharing_host_in, sharing_server,
};
pub(crate) use host_sharing::{Sharing, sharing_host};
pub(crate) use http_logs::{api, logs, trades};
#[cfg(test)]
use http_logs::{
    api_answer, api_refused, api_request, curl_quoted, journal, logs_from, request_with,
    trades_refused,
};
#[cfg(test)]
use lifecycle_cmd::{Steps, start_steps, stop_steps};
pub(crate) use lifecycle_cmd::{releases, rollback, stop};
#[cfg(test)]
use release_exec::{Again, backup_forgotten, left_over, release, release_through, retry_hint};
#[cfg(test)]
use release_types::{
    GoneServer, LineEnd, Released, ServerEnd, asks_account, ends_server, gone_server, line_end,
    say_released, server_end,
};
pub(crate) use start_cmd::start;
#[cfg(test)]
use start_cmd::{start_refused, start_steps_with_access};
#[cfg(test)]
use status_cmd::{Runs, hourly_items, hourly_said, humane, status_from, still_charged_line};
pub(crate) use status_cmd::{done, positions_warning, reach, status, status_said};
pub(crate) use unlock_payload::{
    LocalSecrets, encode_patch_with_local, encode_unlock_request, patch_secrets_request,
    read_local_secrets, unlock_request,
};
