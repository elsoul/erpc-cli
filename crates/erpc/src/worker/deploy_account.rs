// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker deploy` to an environment kept in the ERPC account: what a
//! deploy refuses there before anything is reached, the server facts the
//! deploy changes written to the account instead of `erpc.toml`, the record
//! that the app runs before the key is handed over, and the deploy put on
//! record once the app runs.
//!
//! So far a deploy there ships a release to the server the account names,
//! and changes no line: it hands the app the lines the account's record
//! holds in use, a UDP Forwarding line among them once it is pointed at the
//! server, whose port the server's firewall opens to the addresses the
//! record says it sends from. It buys nothing here: a server the account
//! names none for is started before, by the first deploy
//! ([`crate::worker::first_deploy`]) or `erpc worker server start`, and it
//! starts or points no UDP Forwarding line. Every
//! write replaces the whole
//! environment, so each is built from the record the account last answered
//! with, changing only what this deploy changed, and expects that record's
//! revision: a write another sign-in made in between is refused, not
//! written over. What the account then says of the server is pinned again
//! only when it reaches the server the way this machine wrote it.

use erpc_api::worker::{
    self as account, AccessPolicy, Deployed, DeployedApp, DeployedSecret, DeployedWaf, EnvDetail,
    PutEnv, SecretSource, Service, WorkerError,
};
use erpc_ssh::worker::{ReleaseId, RunningAgent, Verb};
use erpc_worker::manifest::{Line, LineKind, Manifest, ResolvedAccess, SecretRef};
use serde_json::{Value, json};

use crate::cli::error::{CliError, Code};
use crate::worker::App;
use crate::worker::account::{self as kept, Account, Anchor, Kept};
use crate::worker::deploy::Where;
use crate::worker::remote::{
    CtlCallResult, LocalSecrets, access_target, agent_holds_user_secrets, encode_patch_with_local,
    encode_unlock_request, issue_access_waiting, issued_access_secrets, patch_secrets_request,
    resolved_of_policy,
};

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// The most settings and secrets the account keeps the names of, each.
pub(crate) const NAMES_MAX: usize = 128;

/// The most addresses the account keeps in each firewall list.
const ALLOW_MAX: usize = crate::worker::firewall::ACCOUNT_SSH_MAX;

/// Refuses the options a deploy to an environment kept in the account
/// does not take yet: choose a server, start or point a UDP Forwarding
/// line (`--udp`, `--udp-port`, `--udp-region`), forget a line, or keep the
/// environment elsewhere, each before the account or the server is
/// reached; and `--new-server`, `--region`, `--plan` and a gRPC, Shreds or
/// Unlimited line's flag, which the first deploy takes while the account's
/// record names nothing for the environment (a line's flag too while it
/// names a server and no deploy) ([`crate::worker::first_deploy`], which
/// clears them once it started the server or owes the lines), only once
/// that record was read and names what they are not taken with.
/// `--udp-any-source` is taken, and refused only once the record is read
/// and holds no UDP Forwarding line in use ([`ready`]).
pub(crate) fn refuse_options(at: &Where, app: &App) -> Result<(), CliError> {
    refuse_options_for(at, app, false)
}

/// [`refuse_options`], allowing `--fingerprint` when `federation` is `true`
/// so an ephemeral CI runner can pin the expected SSH host key fingerprint.
pub(crate) fn refuse_options_for(at: &Where, app: &App, federation: bool) -> Result<(), CliError> {
    let refused_fingerprint = at.fingerprint.is_some() && !federation;
    let asked = at.host.is_some()
        || at.user.is_some()
        || at.port.is_some()
        || refused_fingerprint
        || at.vps.is_some()
        || at.new_vps
        || at.region.is_some()
        || at.plan.is_some()
        || !at.lines.is_empty()
        || at.udp_port.is_some()
        || at.udp_region.is_some()
        || at.vault.is_some()
        || at.inline
        || !at.forget_lines.is_empty();
    if asked {
        return Err(
            failed(t!("worker_deploy_account.not_yet", env = app.env.as_str())).hint(t!(
                "worker_deploy_account.not_yet_hint",
                scope = app.scope()
            )),
        );
    }
    Ok(())
}

/// Maps a manifest's [`ResolvedAccess`] to the account's [`AccessPolicy`].
pub(crate) fn policy_of(resolved: &ResolvedAccess) -> AccessPolicy {
    AccessPolicy {
        ai: resolved.ai,
        ai_monthly_cap_tokens: resolved.ai_monthly_cap_tokens,
        rpc: resolved.rpc,
    }
}

fn describe_policy(policy: Option<&AccessPolicy>) -> String {
    match policy {
        None => "none".to_owned(),
        Some(p) => match p.ai_monthly_cap_tokens {
            Some(cap) => format!("ai={}, ai_monthly_cap_tokens={cap}, rpc={}", p.ai, p.rpc),
            None => format!("ai={}, rpc={}", p.ai, p.rpc),
        },
    }
}

/// Resolves the effective `[access]` policy for a deploy of `env_name`:
/// - On a human deploy (`!api.is_federation()`): `m.effective_access(env_name)`.
/// - On a federated CI deploy (`api.is_federation()`): `record.facts.access`,
///   returning a warning if `m.effective_access(env_name)` differs from it.
pub(crate) fn resolve_deploy_access<A: Account>(
    api: &A,
    m: &Manifest,
    env_name: &str,
    record: &EnvDetail,
) -> (Option<ResolvedAccess>, Option<String>) {
    let desired = m.effective_access(env_name);
    let desired_policy = desired.as_ref().map(policy_of);
    if api.is_federation() {
        let stored = record.facts.access.as_ref().and_then(resolved_of_policy);
        let warning = (desired_policy != record.facts.access).then(|| {
            format!(
                "erpc.toml [access] differs from the stored environment policy; using the stored policy ({})",
                describe_policy(record.facts.access.as_ref())
            )
        });
        (stored, warning)
    } else {
        (desired, None)
    }
}

/// How `record_runs_for` reconciles `facts.access` before minting credentials.
#[derive(Debug, Clone)]
pub(crate) enum PolicySync {
    /// Leave `facts.access` untouched (used by callers without `[access]` context).
    Unchanged,
    /// Human deploy: write updated `Some(policy)` before `issue_access`, or
    /// defer `None` + `retire_access` until `write_deploy` after activation.
    Human(Option<ResolvedAccess>),
    /// Federated CI deploy: never mutate `facts`.
    Federation,
}

/// Refuses a record a deploy cannot carry yet: a server coming in or going
/// out. Said as nothing deployed: this is asked before anything is.
pub(crate) fn refuse_record(app: &App, record: &EnvDetail) -> Result<(), CliError> {
    record_carried(app, record).map_err(nothing_deployed)
}

/// [`ready`], and what changed in the account's list of who may reach the
/// app since this machine last put it on the server, said on stderr before
/// the deploy acts, and agreed to (`--yes`, or a yes at a terminal) when
/// anything did: the deploy puts that list on the server.
pub(crate) fn ready_shown(
    app: &App,
    kept: &Kept,
    pins: &std::path::Path,
    (yes, any_source): (bool, bool),
) -> Result<Manifest, CliError> {
    let m = ready(app, kept, any_source)?;
    if let Some(line) = crate::worker::firewall::app_changes_of(kept, pins, app) {
        crate::node::common::Say { quiet: false }.line(&line);
        crate::node::common::go_ahead(yes, &t!("worker_deploy_account.nothing_deployed_yet"))?;
    }
    Ok(m)
}

/// What a deploy of the environment `kept` keeps in the account goes on
/// with, or why it does not, before anything is built, bought or changed:
/// a record it can carry ([`refuse_record`]), lists of who may reach SSH
/// and the app that erpc puts on the server as they are (the account
/// holds them to none of erpc.toml's checks where they are written), the
/// lines in use ([`with_lines`]), and, when `--udp-any-source` is asked
/// (`any_source`), a UDP Forwarding line among them, whose port it opens.
pub(crate) fn ready(app: &App, kept: &Kept, any_source: bool) -> Result<Manifest, CliError> {
    refuse_record(app, &kept.record)?;
    let env = crate::worker::env_of(&kept.manifest, app)?;
    crate::worker::firewall::account_lists_usable(
        &kept.manifest,
        env,
        &crate::worker::firewall::Unread::of(&kept.record),
        &app.scope(),
    )
    .map_err(nothing_deployed)?;
    let m = with_lines(app, kept)?;
    let has_udp = m
        .env
        .get(&app.env)
        .is_some_and(|env| env.lines.iter().any(|l| l.kind == LineKind::Udp));
    if any_source && !has_udp {
        return Err(nothing_deployed(
            CliError::new(
                Code::Usage,
                t!(
                    "worker_deploy_account.any_source_alone",
                    env = app.env.as_str()
                ),
            )
            .hint(t!(
                "worker_deploy_account.any_source_alone_hint",
                scope = app.scope()
            )),
        ));
    }
    Ok(m)
}

/// `e`, said as refused before anything was deployed.
fn nothing_deployed(e: CliError) -> CliError {
    let message = t!("worker_deploy_account.nothing_deployed", why = e.message);
    CliError { message, ..e }
}

/// Why a deploy cannot carry `record`, said without what became of the
/// deploy: before anything, or at the hand-over.
fn record_carried(app: &App, record: &EnvDetail) -> Result<(), CliError> {
    if record
        .servers
        .iter()
        .any(|s| s.slot != account::Slot::Active)
    {
        return Err(
            failed(t!("worker_deploy_account.moving", env = app.env.as_str()))
                .hint(t!("worker_deploy_account.moving_hint", scope = app.scope())),
        );
    }
    Ok(())
}

/// Whether a line the account names is ended: gone from it, or cancelled.
pub(crate) fn ended(state: &account::State) -> bool {
    *state == account::State::Gone || state.as_str() == "cancelled"
}

/// `kept`'s manifest, with the lines the account names that are in use, so
/// that the app is handed their endpoints as it is for an environment kept
/// in `erpc.toml`, and the server's firewall opens a UDP Forwarding line's
/// port to the addresses it sends from. A line is named by the account's
/// own id: this environment is never saved to `erpc.toml`. An ended line is
/// left out. Refused as [`handed_lines`] refuses the record's lines.
pub(crate) fn with_lines(app: &App, kept: &Kept) -> Result<Manifest, CliError> {
    let mut m = kept.manifest.clone();
    let lines = handed_lines(app, &kept.record, m.run.port).map_err(nothing_deployed)?;
    if let Some(env) = m.env.get_mut(&app.env) {
        env.lines = lines;
    }
    Ok(m)
}

/// The lines `record` names that a deploy hands the app, `run_port` being
/// `run.port` of erpc.toml, or why it does not: refused as [`lines_in_use`]
/// refuses a line, and a UDP Forwarding line whose port is SSH's or the
/// app's own, as a deploy that points one refuses its port
/// ([`deploy::udp_port_taken`]). What a deploy reads of the record's lines
/// before anything is built, what the lines a first deploy owes are
/// checked against before any is started ([`refuse_lines`]), and what a
/// move reads of the record the account answers with.
///
/// [`deploy::udp_port_taken`]: crate::worker::deploy::udp_port_taken
pub(crate) fn handed_lines(
    app: &App,
    record: &EnvDetail,
    run_port: Option<u16>,
) -> Result<Vec<Line>, CliError> {
    let lines = lines_in_use(app, record)?;
    udp_port_clear(app, record, run_port, &lines)?;
    Ok(lines)
}

mod deploying;
mod deploying_writes;
mod lines;
mod rotate_prep;
mod rotate_settle;
#[cfg(test)]
mod tests;

pub(crate) use deploying::{Deploying, Unwritten};
pub(crate) use deploying_writes::record_then_hand_over;
use lines::udp_port_clear;
pub(crate) use lines::{allow_list, deployed_app, lines_in_use, refuse_lines, udp_for_firewall};
pub(crate) use rotate_settle::rotate_and_activate;
