// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// What becomes of an agent step 4 left running although a newer one is
/// installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaitingAgent {
    /// None waits: the agent that runs is the one installed, or it did not
    /// run and was started.
    None,
    /// `--prepare`: it runs on, and the new one takes over at the next
    /// deploy.
    Kept,
    /// It is restarted right before the key is handed over.
    Restart,
}

/// Whether the setup of step 4 left an agent running that is older than
/// what is now on the server: its answer says the agent was kept and that
/// its unit or its binary waits for the next restart, or this deploy
/// replaced the binary.
pub(super) fn agent_waits(set_up: &Value, agent_changed: bool) -> bool {
    set_up["agent"] == json!("kept") && (agent_changed || set_up["newer_waits"] == json!(true))
}

/// Step 4's setup, sent through `ctl`: always [`RunningAgent::Keep`]. An
/// agent that runs holds the key, and the firewall, a line or the upload
/// can still fail, so whatever was replaced it is left running; one that
/// does not run is started, locked. Returns setup's answer, and what
/// becomes of an agent it kept although a newer one is installed.
pub(super) fn keep_agent(
    upto: Upto,
    agent_changed: bool,
    ctl: impl FnOnce(Verb) -> Result<Value, CliError>,
) -> Result<(Value, WaitingAgent), CliError> {
    let set_up = ctl(Verb::Setup(RunningAgent::Keep))?;
    let waiting = upto.waiting_agent(agent_waits(&set_up, agent_changed));
    Ok((set_up, waiting))
}

/// Step 8, in the one order that leaves a running app running for as long
/// as it can:
///
/// 1. `read` the key and the secrets. A key nobody allowed ends the deploy
///    here, with the agent untouched.
/// 2. When an agent `waiting` to be replaced was left running at step 4,
///    restart it (`restarting` says so first). It comes back locked, which
///    stops the app.
/// 3. Unlock: the key and the secrets go to the agent at once.
///
/// A `--prepare` (`upto`) does none of it: nothing is read, and nothing
/// is asked of the agent. That is decided here and nowhere else, so that
/// the one function that reads the key is also the one that knows when
/// not to.
///
/// Returns whether the agent was restarted, or `None` when nothing was
/// handed over. A failure after the restart says that it was
/// ([`after_restart`]).
pub(super) fn hand_over(
    upto: Upto,
    waiting: WaitingAgent,
    scope: &str,
    read: impl FnOnce() -> Result<zeroize::Zeroizing<Vec<u8>>, CliError>,
    restarting: impl FnOnce(),
    mut ctl: impl FnMut(Verb, Option<&[u8]>) -> Result<Value, CliError>,
) -> Result<Option<bool>, CliError> {
    if upto.prepares() {
        return Ok(None);
    }
    let request = read()?;
    let restart = waiting == WaitingAgent::Restart;
    if restart {
        restarting();
        ctl(Verb::Setup(RunningAgent::Restart), None).map_err(|e| after_restart(e, scope))?;
    }
    match ctl(Verb::Unlock, Some(&request)) {
        Ok(_) => Ok(Some(restart)),
        Err(e) if restart => Err(after_restart(e, scope)),
        Err(e) => Err(e),
    }
}

/// A failure of step 8 once the agent was restarted for a newer one: the
/// restart happened, and the key did not reach the agent, so the app that
/// ran is stopped. Said in the hint, and for `--json` in the details.
pub(super) fn after_restart(e: CliError, scope: &str) -> CliError {
    let next = t!("worker_deploy.agent.restarted_hint", scope);
    let hint = match e.hint.clone() {
        Some(hint) => t!("worker_deploy.and_then", hint, next),
        None => next,
    };
    agent_restarted(e.hint(hint))
}

/// `e`, with `agent.restarted` in its details for `--json`: what a failure
/// after the restart of step 8 carries, since no answer follows it.
pub(super) fn agent_restarted(e: CliError) -> CliError {
    let mut details = match e.details.clone() {
        Some(Value::Object(details)) => details,
        _ => serde_json::Map::new(),
    };
    details.insert("agent".to_owned(), json!({ "restarted": true }));
    e.details(Value::Object(details))
}

/// Why step 4's setup could not write the rule that keeps needrestart
/// from the workers, when it could not: the agent's own words.
pub(super) fn needrestart_error(set_up: &Value) -> Option<&str> {
    set_up["needrestart_error"].as_str()
}

/// What a deploy says when that rule could not be written. Said, not
/// fatal: the worker runs, but a package run on the server can restart
/// it, and a restarted worker waits for its key.
pub(super) fn needrestart_said(set_up: &Value, scope: &str) -> Option<String> {
    needrestart_error(set_up).map(|error| t!("worker_deploy.agent.needrestart", error, scope))
}

/// What the answer says of the agent, for `--json`: the one installed,
/// what became of the one that ran, and why the needrestart rule could not
/// be written, when it could not, since the line that says so is not
/// printed then.
pub(super) fn agent_said(
    agent: &Agent,
    set_up: &Value,
    changed: bool,
    kept: bool,
    restarted: bool,
) -> Value {
    json!({
        "sha256": agent.sha256,
        "source": agent.source.as_str(),
        "changed": changed,
        "kept": kept,
        "restarted": restarted,
        "needrestart_error": needrestart_error(set_up),
    })
}

/// The failure of step 9, from an activation's answer that is not `ok`:
/// the agent's own words for why, what became of the release that ran,
/// and where to look. A start refused because the app's health port is
/// taken says what to change instead of pointing at the log.
pub(super) fn activation_failed(answer: &Value, release: &str, scope: &str) -> CliError {
    let why = answer["error"]
        .as_str()
        .map_or_else(|| t!("worker_deploy.failed.unhealthy"), str::to_owned);
    let back = if answer["unchanged"] == json!(true) {
        // The agent refused before it switched anything: the release in
        // use, when there is one, was never stopped.
        t!("worker_deploy.failed.unchanged")
    } else if answer["rolled_back"] == json!(true) {
        let to = answer["running"]
            .as_str()
            .map_or_else(|| t!("worker_deploy.failed.previous"), str::to_owned);
        if answer["running_healthy"] == json!(true) {
            t!("worker_deploy.failed.back_healthy", to)
        } else {
            t!("worker_deploy.failed.back_unhealthy", to)
        }
    } else {
        t!("worker_deploy.failed.no_earlier")
    };
    let hint = crate::worker::remote::port_hint(&why)
        .unwrap_or_else(|| t!("worker_deploy.failed.logs", scope));
    failed(t!("worker_deploy.failed.release", release, why, back)).hint(hint)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The agents this erpc carries, by machine (see `build.rs`); empty in a
/// build made without them.
pub(super) const EMBEDDED_AGENTS: [(&str, &[u8]); 2] = [
    (
        "x86_64",
        include_bytes!(concat!(env!("OUT_DIR"), "/erpc-worker-agent-x86_64-linux")),
    ),
    (
        "aarch64",
        include_bytes!(concat!(env!("OUT_DIR"), "/erpc-worker-agent-aarch64-linux")),
    ),
];

/// The agent this erpc carries for `machine`, if it carries one.
pub(crate) fn embedded_agent(machine: &str) -> Option<&'static [u8]> {
    EMBEDDED_AGENTS
        .iter()
        .find(|(m, bytes)| *m == machine && !bytes.is_empty())
        .map(|(_, bytes)| *bytes)
}

/// Where the agent a deploy installs comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AgentSource {
    /// The one this erpc carries, which the release's signature covers.
    Embedded,
    /// `ERPC_WORKER_AGENT`: a build of one's own.
    Named,
    /// The file beside this erpc, in a build that carries none.
    Beside,
}

impl AgentSource {
    /// `ERPC_WORKER_AGENT` first, when set; else what this erpc carries;
    /// else the file beside it.
    pub(super) const fn choose(named: bool, carried: bool) -> Self {
        match (named, carried) {
            (true, _) => Self::Named,
            (false, true) => Self::Embedded,
            (false, false) => Self::Beside,
        }
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::Named => "ERPC_WORKER_AGENT",
            Self::Beside => "beside erpc",
        }
    }
}

/// The agent a deploy installs, where it came from, and its digest.
pub(super) struct Agent {
    pub(super) bytes: Vec<u8>,
    pub(super) source: AgentSource,
    pub(super) sha256: String,
}

/// The agent for `target`'s machine ([`AgentSource::choose`]). One named by
/// `ERPC_WORKER_AGENT` that differs from the agent this erpc carries is said
/// on standard error whether or not output is quiet. The deploy's report
/// names the agent's source and digest in every case, since an agent from
/// `ERPC_WORKER_AGENT` or found beside erpc is not the one the release's
/// signature covers.
pub(super) fn agent_binary(triple: &str) -> Result<Agent, CliError> {
    let machine = triple.split('-').next().unwrap_or(triple);
    let carried = embedded_agent(machine);
    let source = AgentSource::choose(
        std::env::var_os("ERPC_WORKER_AGENT").is_some(),
        carried.is_some(),
    );
    let bytes = match (source, carried) {
        (AgentSource::Embedded, Some(bytes)) => bytes.to_vec(),
        _ => other_agent(machine)?,
    };
    let sha256 = hex(&Sha256::digest(&bytes));
    if source == AgentSource::Named && carried.is_some_and(|c| c != bytes.as_slice()) {
        crate::cli::interrupt::say(&format!(
            "warning: {}",
            t!("worker_deploy.agent.named", sha256)
        ));
    }
    Ok(Agent {
        bytes,
        source,
        sha256,
    })
}

/// An agent from `ERPC_WORKER_AGENT`, or beside this erpc.
pub(super) fn other_agent(machine: &str) -> Result<Vec<u8>, CliError> {
    let path = match std::env::var_os("ERPC_WORKER_AGENT") {
        Some(path) => PathBuf::from(path),
        None => std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_owned))
            .map(|dir| dir.join(format!("erpc-worker-agent-{machine}-linux")))
            .ok_or_else(|| failed(t!("worker_deploy.agent.no_exe")))?,
    };
    std::fs::read(&path).map_err(|e| {
        let path = path.display();
        failed(t!("worker_deploy.agent.none", machine, path, error = e))
            .hint(t!("worker_deploy.agent.none_hint"))
    })
}

pub(super) fn remote_path(path: &str) -> Result<RemotePath, CliError> {
    RemotePath::new(path).map_err(|e| failed(e.to_string()))
}

/// Writes `bytes` to `path` on the server and checks they arrived whole.
pub(crate) fn upload(session: &Session, path: &str, bytes: &[u8]) -> Result<(), CliError> {
    let remote = remote_path(path)?;
    session
        .run(&RemoteCommand::WriteFile(remote.clone()), Some(bytes))
        .map_err(|e| failed(t!("worker_deploy.upload.failed", path, error = e)))?;
    let out = session
        .run(&RemoteCommand::Sha256(remote), None)
        .map_err(|e| failed(t!("worker_deploy.upload.not_checked", path, error = e)))?;
    let got = String::from_utf8_lossy(&out.stdout);
    if got.split_whitespace().next() == Some(hex(&Sha256::digest(bytes)).as_str()) {
        Ok(())
    } else {
        Err(failed(t!("worker_deploy.upload.not_whole", path)))
    }
}

/// `key=value` lines' value for `key`.
pub(super) fn value(stdout: &[u8], key: &str) -> Option<String> {
    String::from_utf8_lossy(stdout).lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|v| v.trim().to_owned())
    })
}
