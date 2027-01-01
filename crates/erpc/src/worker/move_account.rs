// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker move --to account`: an environment kept in `erpc.toml`
//! moves into the ERPC account. The account takes in its server and its
//! lines by their product ids (which it never gives back), keeps its server
//! facts, and `erpc.toml` keeps only `account = true`.
//!
//! The move is one way, so it is made in the order that can be resumed:
//! what the account has is read and decided on first, then everything is
//! written to the account, each step one the account answers the same way
//! when it is sent again, and `erpc.toml` is changed after the account (then
//! this machine's records of what it trusts), and only when it is still as
//! the move read it. A move stopped half way is run again and
//! goes on where it stopped; the server already in the slot in use is sent
//! again, so that the account says whether it is this one.
//!
//! What this machine then trusts of the environment is its own record: the
//! account's answer must reach the server the same way, or nothing is
//! trusted and `erpc.toml` is left as it was.
//!
//! It refuses what it cannot carry over whole: a start with no outcome yet
//! (whose purchase the account would lose track of), a UDP Forwarding line
//! pointed at no server yet (which erpc cannot point once it is kept there,
//! and the move takes in one pointed at the server, checked as the deploy
//! after reads it), an environment a 1Password item keeps (which
//! every checkout reads, and which would have to tell all of them), and an
//! account that does not yet let this sign-in end the servers and lines of
//! an environment kept there (a moved environment could then not be ended).

use erpc_api::worker::money::AdoptPrice;
use erpc_api::worker::{
    self as account, AdoptLine, AdoptServer, AdoptSlot, Billing, Code as AccountCode, EnvDetail,
    Facts, PutApp, PutEnv, PutWallet, ServerKind, WalletSource, WorkerError, Written,
};
use erpc_ssh::worker::Verb;
use erpc_worker::manifest::{Env, LineKind, Manifest, ResourceKind, SecretRef};
use serde_json::{Value, json};

use crate::cli::error::{CliError, Code};
use crate::worker::App;
use crate::worker::account::{self as kept, Account, Anchor};

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// What a move carries to the account: the app's record and the
/// environment's, and what is to be taken in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The app's name.
    pub(crate) name: String,
    /// The environment's name.
    pub(crate) env: String,
    /// The app's record.
    pub(crate) app: PutApp,
    /// The environment's facts.
    pub(crate) facts: Facts,
    /// The server, by kind and product number.
    pub(crate) server: Option<(ServerKind, u64)>,
    /// The lines, by kind and product number.
    pub(crate) lines: Vec<(account::LineKind, u64)>,
    /// How the app and environment are named on a command line, for hints.
    pub(crate) scope: String,
}

/// The wallet's public side as the account takes it, when the app has a
/// wallet with its public key on record.
pub(crate) fn wallet_of(m: &Manifest) -> Result<Option<PutWallet>, CliError> {
    let Some(wallet) = &m.wallet else {
        return Ok(None);
    };
    let Some(pubkey) = &wallet.pubkey else {
        return Ok(None);
    };
    let source = match &wallet.source {
        SecretRef::OnePassword(_) => WalletSource::OnePassword,
        SecretRef::Keychain { .. } => WalletSource::Keychain,
        SecretRef::Keystore { .. } => WalletSource::Keystore,
    };
    PutWallet::new(pubkey.clone(), source)
        .map(Some)
        .map_err(|e| failed(e.to_string()))
}

const fn server_kind(kind: ResourceKind) -> ServerKind {
    match kind {
        ResourceKind::Vps => ServerKind::Vps,
        ResourceKind::SuperVps => ServerKind::SuperVps,
        ResourceKind::PremiumVps => ServerKind::PremiumVps,
        ResourceKind::BareMetal => ServerKind::BareMetal,
    }
}

/// A product number as the account takes it in.
fn number(id: &str, what: &str) -> Result<u64, CliError> {
    id.parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| failed(t!("worker_move.not_a_number", what, id)))
}

/// The UDP Forwarding line `env` has on record pointed at no server yet:
/// moved so, it would stay so, since a deploy to an environment kept in the
/// account cannot point one yet.
fn unpointed_udp(env: &Env) -> Option<&erpc_worker::manifest::Line> {
    env.lines
        .iter()
        .find(|l| l.kind == LineKind::Udp && l.is_pending())
}

/// Refuses environment `app.env`'s UDP Forwarding line on record, of `m`,
/// whose port is SSH's (`env`'s, 22 unless it says) or the app's own
/// (`run.port`), as a deploy kept in the account refuses it
/// ([`crate::worker::deploy_account::handed_lines`]), said with what can
/// be changed here first: `run.port`, the SSH port, or the line's port, by
/// a deploy that points it again. Nothing is reached.
fn udp_port_free(app: &App, m: &Manifest, env: &Env) -> Result<(), CliError> {
    let ports = crate::worker::deploy::Ports {
        ssh: env.ssh_port.unwrap_or(22),
        run: m.run.port,
        others_udp: Vec::new(),
    };
    for line in env.lines.iter().filter(|l| l.kind == LineKind::Udp) {
        let Some(port) = crate::worker::vps::udp_port(line) else {
            continue;
        };
        if let Some(taken) = crate::worker::deploy::udp_port_taken(port, &ports) {
            let scope = app.scope();
            let hint = if port == ports.ssh {
                t!("worker_move.udp_port_ssh_hint", scope)
            } else {
                t!("worker_move.udp_port_app_hint", scope)
            };
            return Err(failed(t!(
                "worker_move.udp_port",
                env = app.env.as_str(),
                id = line.id.as_str(),
                port,
                taken
            ))
            .hint(hint));
        }
    }
    Ok(())
}

/// The refusal of [`unpointed_udp`]'s `line` of environment `env`.
fn unpointed_said(env: &str, line: &erpc_worker::manifest::Line) -> String {
    t!("worker_move.udp", env, id = line.id.as_str())
}

/// What moving environment `env_name` of `m`, its facts `env` as
/// `erpc.toml` has them, takes to the account, or why it cannot be moved.
pub(crate) fn plan(m: &Manifest, env_name: &str, env: &Env) -> Result<Plan, CliError> {
    if !env.starting.is_empty() {
        let what: Vec<&str> = env.starting.keys().map(|s| s.as_str()).collect();
        return Err(failed(t!(
            "worker_move.starting",
            env = env_name,
            what = what.join(", ")
        ))
        .hint(t!("worker_move.starting_hint", env = env_name)));
    }
    // A UDP Forwarding line pointed at no server would stay so once moved:
    // a deploy there cannot point one yet (refused, with how to point it,
    // before this is planned).
    if let Some(line) = unpointed_udp(env) {
        return Err(failed(unpointed_said(env_name, line)));
    }
    // A backup's keys would go into the account's record, where deleting
    // the environment does not revoke them.
    if env.backup.is_some() {
        return Err(failed(t!("worker_move.backup", env = env_name)));
    }
    let server = env
        .resource
        .as_ref()
        .map(|r| Ok::<_, CliError>((server_kind(r.kind), number(&r.id, r.kind.as_str())?)))
        .transpose()?;
    let lines = env
        .lines
        .iter()
        .map(|l| {
            let kind = match l.kind {
                LineKind::Grpc => account::LineKind::Grpc,
                LineKind::Shreds => account::LineKind::Shreds,
                LineKind::Unlimited => account::LineKind::Unlimited,
                // Pointed at the server: one pending is refused above.
                LineKind::Udp => account::LineKind::Udp,
            };
            Ok((kind, number(&l.id, l.kind.label())?))
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    // Each entry as the account takes it: an IPv4-mapped IPv6 address in
    // hex, as the firewall commands write it.
    let strings = |list: &[erpc_worker::net::Cidr]| {
        list.iter()
            .map(crate::worker::firewall::account_text)
            .collect()
    };
    let mut facts = Facts::default();
    facts.host.clone_from(&env.host);
    facts.ssh_user.clone_from(&env.ssh_user);
    facts.ssh_port = env.ssh_port;
    facts.host_key.clone_from(&env.host_key);
    facts.firewall = account::Firewall::new(
        strings(&env.firewall.ssh_allow),
        strings(&env.firewall.app_allow),
    );
    // A backup's keys are not carried (refused before this is planned).
    facts.backup = None;
    let app = PutApp::new(0, m.chain.to_string(), m.template.clone(), wallet_of(m)?);
    Ok(Plan {
        name: m.name.clone(),
        env: env_name.to_owned(),
        app,
        facts,
        server,
        lines,
        scope: String::new(),
    })
}

/// Whether the app runs, by the worker's state as its agent says it: one
/// starting or waiting to come up counts as running, so that the record
/// never says it is stopped while it runs.
pub(crate) fn runs(state: Option<&str>) -> bool {
    matches!(state, Some("running" | "starting" | "waiting"))
}

/// The refusal of a move to an account that does not yet let this sign-in
/// end what an environment kept there runs on.
fn not_open() -> CliError {
    failed(t!("worker_move.not_open")).hint(t!("worker_move.not_open_hint"))
}

/// An account's refusal or failure, said, with the exit status it calls
/// for: not signed in, the network, or a refusal.
fn account_failed(e: &WorkerError) -> CliError {
    match e {
        WorkerError::Api(erpc_api::ApiError::Unauthorized) | WorkerError::Session(_) => {
            CliError::new(Code::NotSignedIn, e.to_string()).hint(t!("worker_vps.login_hint"))
        }
        WorkerError::Api(_) => CliError::new(Code::Network, e.to_string()),
        _ => CliError::new(Code::Failed, e.to_string()),
    }
}

/// Whether a server or line on the account's record is not ended: one the
/// account reads as gone, or cancelled, is no longer the environment's.
fn live(state: &account::State) -> bool {
    *state != account::State::Gone && state.as_str() != "cancelled"
}

/// How many servers, in the slot in use and in all, and lines `env` holds
/// that are not ended.
fn holding(env: &EnvDetail) -> (usize, usize, usize) {
    let servers: Vec<_> = env.servers.iter().filter(|s| live(&s.state)).collect();
    let active = servers
        .iter()
        .filter(|s| s.slot == account::Slot::Active)
        .count();
    let lines = env.lines.iter().filter(|l| live(&l.state)).count();
    (active, servers.len(), lines)
}

/// Asks the account whether it lets this sign-in end what environment
/// `plan.env` would run on there: before anything is reached, SSH
/// included.
pub(crate) async fn probe(api: &impl Account, plan: &Plan) -> Result<(), CliError> {
    api.may_manage(&plan.name, &plan.env)
        .await
        .map_err(|e| match &e {
            WorkerError::Refused(r) if r.status == 403 => not_open(),
            _ => not_moved(&plan.env, account_failed(&e)),
        })
}

/// The app's record as `plan` writes it, as JSON: what is compared with the
/// record the account has.
fn planned(plan: &PutApp) -> Value {
    serde_json::to_value(plan).unwrap_or(Value::Null)
}

/// Whether `a`, the app's record in the account, says what `plan` would
/// write of it.
fn app_as_planned(a: &account::App, plan: &PutApp) -> bool {
    let want = planned(plan);
    let source = a
        .wallet
        .as_ref()
        .and_then(|w| w.source_kind.as_ref())
        .and_then(|k| serde_json::to_value(k).ok());
    a.chain == want["chain"].as_str().unwrap_or_default()
        && a.template.as_deref() == want["template"].as_str()
        && a.wallet.as_ref().map(|w| w.pubkey.as_str()) == want["wallet"]["pubkey"].as_str()
        && source.as_ref() == want["wallet"].get("sourceKind")
}

/// Whether `a` is another app than `plan`'s: on another chain, or with
/// another wallet, or with one where erpc.toml has none. Its template and
/// where its key is kept are brought to erpc.toml's.
fn app_is_another(a: &account::App, plan: &PutApp) -> bool {
    let want = planned(plan);
    a.chain != want["chain"].as_str().unwrap_or_default()
        || a.wallet
            .as_ref()
            .is_some_and(|w| Some(w.pubkey.as_str()) != want["wallet"]["pubkey"].as_str())
}

mod adopt_ops;
mod pricing;
mod run_flow;
#[cfg(test)]
mod tests;

pub(crate) use adopt_ops::run;
#[cfg(test)]
use pricing::can_be_ours;
#[cfg(test)]
pub(crate) use pricing::{PriceAsk, take_in};
use run_flow::not_moved;
#[cfg(test)]
use run_flow::{
    Read, ask, finish, loses, loses_parts, moved_said, part_way, question, run_with, trusted,
    works_once_moved,
};
