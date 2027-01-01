// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::held_ssh::{gone, unreachable};
use super::pins::{pin_key, pinned, trust};
use super::signed_account::{facts_env, line_json, read, server_json};
use super::trait_def::Account;
use super::*;

/// What the account keeps of the environment, as `status --json` gives it.
pub(crate) fn account_json(env: &EnvDetail) -> Value {
    json!({
        "revision": env.revision,
        "servers": env.servers.iter().map(server_json).collect::<Vec<_>>(),
        "lines": env.lines.iter().map(line_json).collect::<Vec<_>>(),
        "desiredCores": env.desired_cores,
        "activeCores": env.active_cores,
        "deployed": env.deployed.as_ref().map(|d| json!({
            "release": shown(&d.release),
            "at": shown(&d.at),
        })),
    })
}

/// A server's slot as the operator reads it.
pub(super) fn slot_said(slot: &account::Slot) -> String {
    match slot {
        account::Slot::Active => t!("worker_account.status.slot_active"),
        account::Slot::Incoming => t!("worker_account.status.slot_incoming"),
        account::Slot::Outgoing => t!("worker_account.status.slot_outgoing"),
        other => shown(other.as_str()),
    }
}

/// A server's or a line's state as the operator reads it: in use, or no
/// longer the account's, in words; any other, the account's word (the
/// product's own status, which grows with the products).
pub(super) fn state_said(state: &account::State) -> String {
    match state {
        account::State::Active => t!("worker_account.status.state_active"),
        account::State::Gone => t!("worker_account.status.state_gone"),
        other => shown(other.as_str()),
    }
}

/// A line's state, as [`state_said`] says a server's: a word of its own
/// where a language makes it agree with the line.
pub(super) fn line_state_said(state: &account::State) -> String {
    match state {
        account::State::Active => t!("worker_account.status.line_state_active"),
        account::State::Gone => t!("worker_account.status.line_state_gone"),
        other => shown(other.as_str()),
    }
}

/// A line's kind as the operator reads it: the product's name for the
/// kinds erpc knows, else the account's word.
pub(crate) fn kind_label(kind: &account::LineKind) -> String {
    let known = match kind {
        account::LineKind::Grpc => Some(LineKind::Grpc),
        account::LineKind::Shreds => Some(LineKind::Shreds),
        account::LineKind::Udp => Some(LineKind::Udp),
        account::LineKind::Unlimited => Some(LineKind::Unlimited),
        _ => None,
    };
    known.map_or_else(|| shown(kind.as_str()), |k| k.label().to_owned())
}

/// What `status` says the account keeps of the environment: each server by
/// its slot, size, region and state, each line by its kind, and the size
/// asked for when it is not the size in use. Never a product or a number.
pub(crate) fn account_said(env: &EnvDetail) -> Vec<String> {
    let yes_no = |hourly: bool| {
        if hourly {
            t!("worker_account.status.hourly")
        } else {
            String::new()
        }
    };
    let mut lines = vec![t!("worker_account.status.kept")];
    if env.servers.is_empty() {
        lines.push(format!("  {}", t!("worker_account.status.no_server")));
    }
    for s in &env.servers {
        // An ERPC Worker, with its spec as far as the account gives it.
        let size = crate::worker::vps::Spec::sized(s.cores, s.memory_gb)
            .said()
            .unwrap_or_default();
        let running = if s.app_running {
            t!("worker_account.status.app_running")
        } else {
            t!("worker_account.status.app_stopped")
        };
        lines.push(format!(
            "  {}",
            t!(
                "worker_account.status.server",
                slot = slot_said(&s.slot),
                size,
                region = s.region.as_deref().map_or_else(String::new, shown),
                state = state_said(&s.state),
                hourly = yes_no(s.hourly),
                // What the account charges for it by the hour, when it says.
                price =
                    s.hourly_cents
                        .filter(|cents| *cents > 0)
                        .map_or_else(String::new, |cents| t!(
                            "worker_account.status.price",
                            price = format!("{}.{:02}", cents / 100, cents % 100)
                        )),
                running
            )
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
        ));
    }
    if let (Some(want), Some(now)) = (env.desired_cores, env.active_cores)
        && want != now
    {
        lines.push(format!(
            "  {}",
            t!("worker_account.status.size_asked", want, now)
        ));
    }
    for l in &env.lines {
        let endpoint = l
            .endpoint
            .as_deref()
            .filter(|e| !e.is_empty())
            .map_or_else(|| t!("worker_account.status.pending"), shown);
        lines.push(format!(
            "  {}",
            t!(
                "worker_account.status.line",
                kind = kind_label(&l.kind),
                state = line_state_said(&l.state),
                hourly = if l.bundle_part {
                    t!("worker_account.status.bundle_part")
                } else {
                    yes_no(l.hourly)
                },
                endpoint
            )
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
        ));
    }
    lines
}

/// An environment kept in the account, as a command that reaches its
/// server over SSH and writes nothing to `erpc.toml` is given it.
#[derive(Debug, Clone)]
pub(crate) struct Kept {
    /// `erpc.toml` as read, with the environment's server facts from the
    /// account in place of its `account = true`: given to SSH only, and
    /// never saved.
    pub(crate) manifest: Manifest,
    /// The account's record.
    pub(crate) record: EnvDetail,
    /// The app's id in the account.
    pub(crate) app_id: String,
    /// The account's own id, which this machine's pins are kept under.
    pub(crate) uid: String,
}

/// Environment `app.env` of the app named `name` as the account keeps it,
/// as SSH is given it: read in the form this erpc reads, refused when it
/// is not to be reached ([`reachable`], before anyone is asked), and
/// trusted as this machine pinned it.
pub(crate) async fn for_ssh(
    api: &impl Account,
    app: &App,
    m: &Manifest,
    pins: &Path,
    terminal: bool,
    ask: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<Kept, CliError> {
    for_ssh_with_fingerprint(api, app, m, pins, None, terminal, ask).await
}

/// [`for_ssh`], allowing non-interactive SSH host key trust when `api` is a
/// federated CI session and the operator explicitly pinned the expected
/// `SHA256:…` host key fingerprint via `expected_fingerprint` or
/// `ERPC_WORKER_HOST_FINGERPRINT`, without reading or writing disk pins.
pub(crate) async fn for_ssh_with_fingerprint(
    api: &impl Account,
    app: &App,
    m: &Manifest,
    pins: &Path,
    expected_fingerprint: Option<&str>,
    terminal: bool,
    ask: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<Kept, CliError> {
    let uid = api.uid().await?;
    let (app_id, record) = read(api, app, &m.name).await?;
    // What is not reached is refused before anyone is asked to trust it:
    // a server that is not in use as it should be, and a server in use
    // this machine pinned that the record no longer names (ended, or no
    // longer the person's; its address may be someone else's now).
    let key = pin_key(&uid, &m.name, &app.env);
    let now = Anchor::of(&app_id, &record);
    if api.is_federation() {
        reachable(app, &record, None)?;
        trust_federation(&m.name, app, &now, &record, expected_fingerprint)?;
    } else {
        let before = pinned(pins, &key).map_err(|e| CliError::new(Code::Failed, e))?;
        reachable(app, &record, before.as_ref())?;
        trust(pins, &key, (&m.name, app), &now, terminal, ask)?;
    }
    let mut manifest = m.clone();
    let mut env = facts_env(&record);
    env.access = m.env.get(&app.env).and_then(|e| e.access.clone());
    manifest.env.insert(app.env.clone(), env);
    Ok(Kept {
        manifest,
        record,
        app_id,
        uid,
    })
}

pub(super) fn trust_federation(
    name: &str,
    app: &App,
    now: &Anchor,
    record: &EnvDetail,
    expected_fingerprint: Option<&str>,
) -> Result<(), CliError> {
    let raw_key = record.facts.host_key.as_deref().ok_or_else(|| {
        CliError::new(
            Code::Failed,
            t!("worker_account.unreachable", env = app.env.as_str()),
        )
    })?;
    let parsed_key =
        HostKey::parse(raw_key).map_err(|e| CliError::new(Code::Failed, e.to_string()))?;
    let actual_fp = parsed_key.fingerprint();
    let env_fp = std::env::var("ERPC_WORKER_HOST_FINGERPRINT")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let pinned_fp = expected_fingerprint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(env_fp.as_deref());
    let Some(pinned_fp) = pinned_fp else {
        let shown_text = shown_sighting(name, &app.env, &Sighting::First, now);
        return Err(CliError::new(
            Code::NeedsTerminal,
            format!(
                "{shown_text}\nfederated CI deploy requires an explicit SSH host key fingerprint pin"
            ),
        )
        .hint(format!(
            "set ERPC_WORKER_HOST_FINGERPRINT={actual_fp} (or pass `--fingerprint {actual_fp}`) after verifying the server's SSH host key"
        )));
    };
    if !pinned_fp.starts_with("SHA256:") {
        return Err(CliError::new(
            Code::Usage,
            format!(
                "SSH host key fingerprint {:?} must start with `SHA256:`",
                shown(pinned_fp)
            ),
        ));
    }
    if pinned_fp != actual_fp {
        return Err(CliError::new(
            Code::Failed,
            format!(
                "SSH host key fingerprint mismatch for environment {}: expected {}, account record has {}",
                app.env,
                shown(pinned_fp),
                actual_fp
            ),
        ));
    }
    Ok(())
}

/// Whether the server of `record` is to be reached, given what this
/// machine pinned (`before`): the one decision `status` and every command
/// that reaches the server make, before anyone is asked to trust it.
/// Refused: a server in use that is not active (gone, given back, held);
/// a server in use this machine pinned that the record no longer names
/// (ended, or no longer the person's); no address or host key yet. Such an
/// address may be someone else's now.
pub(crate) fn reachable(
    app: &App,
    record: &EnvDetail,
    before: Option<&Anchor>,
) -> Result<(), CliError> {
    unreachable(app, record)?;
    let in_use = record
        .servers
        .iter()
        .any(|s| s.slot == account::Slot::Active);
    if !in_use && before.is_some_and(|b| b.server_recorded && b.server.is_some()) {
        return Err(gone(app));
    }
    Ok(())
}
