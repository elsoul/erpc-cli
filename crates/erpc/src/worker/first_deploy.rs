// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The first `erpc worker deploy` that starts a new server makes the app
//! an ERPC Worker in the ERPC account: the environment is kept there
//! (`account = true`), its server is started through the account
//! ([`crate::worker::server::for_deploy`]), and the deploy then goes on as
//! a deploy to an environment kept there goes: it waits for the server,
//! logs in to it once at a terminal ([`crate::worker::first_login`]), asks
//! whether to trust what the account then has, and deploys.
//!
//! It is the way for an environment `erpc.toml` has nothing for yet (no
//! `[env.<name>]`, or an empty one) when `--new-server` asks for a new
//! server or the person picks one at the terminal. Everything else goes
//! as before: an environment with anything in `erpc.toml`, `--host`,
//! `--server`, a server of the account picked at the terminal, and
//! `--inline` or `--vault`, which name where a new environment is kept.
//! So does a deploy that asks for what an environment kept in the account
//! does not take yet (a UDP Forwarding line, `--forget-line`), and it says
//! why. A gRPC, Shreds or Unlimited line asked is started in the account
//! ([`crate::worker::line_start`]), and `--plan` at the cores its name
//! says ([`sized_start`]). An app whose `erpc.toml` names a wallet goes the
//! account way too: its record is made with the wallet's public side, and
//! its key is handed over at the terminal as on any deploy.
//!
//! Everything that would refuse the deploy is asked before anything is
//! written or bought: a terminal and no `--json` (the first login is asked
//! there only), what the deploy needs on this machine, the sign-in, each
//! line's plan in the hourly catalogue. The account's records of the app
//! and the environment are made when missing (free, said on stderr); the
//! server's price is said and asked, then each line's (`--yes` says them on
//! stderr instead); then the lines asked are kept on this machine, owed,
//! `erpc.toml` gets `account = true`, and only then is the start sent,
//! under a key kept on this machine.
//!
//! A run that stopped is run again: an environment `erpc.toml` keeps in the
//! account whose record names no server, no address, no line and no
//! deploy goes the same way, a start kept on this machine or open in the
//! account first, and buys no second server. There `--yes` answers the
//! prices only with `--new-server`, and takes only the size `--plan`
//! names. One whose record names a server and no deploy, with a line asked
//! or kept on this machine for it, has its lines started before the deploy
//! ([`First::Owed`]). One the account signed in to has no record of at all
//! (another account's, or deleted: a first deploy makes the records before
//! it writes `account = true`) is refused as before, unless `--new-server`
//! asks for a new server in the account signed in to.

use std::path::{Path, PathBuf};

use erpc_api::worker::{Code as AccountCode, EnvDetail, WorkerError};
use erpc_worker::manifest::{Env, LineKind, Manifest};

use crate::cli::error::{CliError, Code};
use crate::node::common::Say;
use crate::worker::App;
use crate::worker::account::{self as kept, Account};
use crate::worker::deploy::{Picked, Where};
use crate::worker::line_start::{Agreed, Lines, Owing, Priced};
use crate::worker::server::{Region, Size};

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// What the deploy does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum First {
    /// As before.
    AsBefore,
    /// Deploy to this server of the account, picked at the terminal, as
    /// `--server` would.
    Picked(i64),
    /// `erpc.toml` keeps the environment in the account, and its server is
    /// on the account's record: the deploy to it follows, the data lines
    /// asked started first ([`crate::worker::line_start`]).
    Started,
    /// A first deploy that stopped after its server was started, or an
    /// environment moved into the account, before its first deploy there:
    /// the data lines asked, and those kept on this machine for it, are
    /// started, then the deploy to it follows.
    Owed,
}

/// What the deploy does next, and the lines it starts once its server is
/// logged in to (none: it starts none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Next {
    pub(crate) first: First,
    pub(crate) lines: Option<Lines>,
}

impl Next {
    /// `first`, starting no line.
    const fn without_lines(first: First) -> Self {
        Self { first, lines: None }
    }
}

/// Why a first deploy keeps the environment in `erpc.toml`, as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// A UDP Forwarding line (or its options) asked for, or `--forget-line`.
    Lines,
}

/// Which way a deploy goes, from `erpc.toml` and the command line alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// As before.
    AsBefore,
    /// As before, and said why.
    Said(Why),
    /// A new server in the account: asked for with `--new-server`
    /// (`asked`), or offered at the terminal beside the account's.
    New { asked: bool },
    /// Kept in the account already: what the account has decides.
    Resume,
    /// Refused before anything: the first login is asked at a terminal.
    NeedsTerminal,
}

/// Which way the deploy of environment `env` (`None`: `erpc.toml` has no
/// table for it) goes, asked as `at` asks, under `--json` or not, at a
/// terminal or not.
fn without_access(env: &Env) -> Env {
    Env {
        access: None,
        ..env.clone()
    }
}

fn way(env: Option<&Env>, at: &Where, (json, terminal): (bool, bool)) -> Way {
    if let Some(env) = env {
        let stripped = without_access(env);
        if stripped == crate::worker::EnvRecord::kept_in_account() {
            return Way::Resume;
        }
        if stripped != Env::default() {
            return Way::AsBefore;
        }
    }
    // Where it goes, or where it is kept, is named.
    if at.host.is_some() || at.vps.is_some() || at.inline || at.vault.is_some() {
        return Way::AsBefore;
    }
    // Nobody to pick, nothing asked for: refused as before.
    if !at.new_vps && !terminal {
        return Way::AsBefore;
    }
    // The account's deploy starts no UDP Forwarding line yet; the other
    // data lines are started in the account.
    if udp_or_forget(at) {
        return Way::Said(Why::Lines);
    }
    if json || !terminal {
        return Way::NeedsTerminal;
    }
    Way::New { asked: at.new_vps }
}

/// Whether `at` asks for a UDP Forwarding line, or one of its options, or
/// forgets a line: what a deploy the account way does not start with yet.
/// `--udp-any-source` alone, which a deploy there takes for a UDP
/// Forwarding line the record holds, goes on to that deploy as before
/// ([`crate::worker::deploy_account::ready`]).
fn udp_or_forget(at: &Where) -> bool {
    at.lines.iter().any(|(kind, _)| *kind == LineKind::Udp)
        || at.udp_port.is_some()
        || at.udp_region.is_some()
        || at.udp_any_source
        || !at.forget_lines.is_empty()
}

/// Why, as the note says it.
fn why_said(why: Why) -> String {
    match why {
        Why::Lines => t!("worker_first_deploy.why_lines"),
    }
}

/// Whether the account's `record` names a server, an address, a line or a
/// deploy: then it is deployed to as before, and nothing is started.
fn names_something(record: &EnvDetail) -> bool {
    !record.servers.is_empty()
        || record.facts.host.is_some()
        || !record.lines.is_empty()
        || record.deployed.is_some()
}

/// The region of the new server: `--region`, one the account names, else
/// the one nearest this machine by its time zone.
fn region(at: &Where) -> Result<Region<'_>, CliError> {
    let regions = crate::worker::vps::REGIONS;
    match at.region.as_deref() {
        Some(r) if regions.contains(&r) => Ok(Region::Asked(r)),
        Some(r) => Err(CliError::new(
            Code::Usage,
            t!(
                "worker_vps.buy.bad_region",
                region = r,
                regions = regions.join(", ")
            ),
        )),
        None => Ok(Region::Else(crate::worker::vps::nearest_region())),
    }
}

/// `e`, with `more` after its hint.
fn and_hint(e: CliError, more: String) -> CliError {
    let hint = match &e.hint {
        Some(hint) => format!("{hint}; {more}"),
        None => more,
    };
    e.hint(hint)
}

/// Writes `account = true` for environment `app.env` of the app named
/// `name` to `erpc.toml` at `path`, unless it is there already; refused
/// when the environment has anything else there now.
fn keep_in_account(path: &Path, app: &App, name: &str) -> Result<(), CliError> {
    let env = app.env.as_str();
    let now = Manifest::load(path).map_err(|e| failed(e.to_string()))?;
    let unwritten = |error: String| failed(t!("worker_first_deploy.not_written", env, error));
    let existing_access = match now.env.get(env) {
        Some(e) if without_access(e) == crate::worker::EnvRecord::kept_in_account() => {
            return Ok(());
        }
        Some(e) if without_access(e) != Env::default() => {
            return Err(unwritten(t!("worker_first_deploy.file_changed", env)));
        }
        Some(e) => e.access.clone(),
        None => None,
    };
    let saved = Env {
        account: true,
        access: existing_access,
        ..Env::default()
    };
    crate::worker::EnvRecord {
        path,
        app: name,
        env,
    }
    .save(&saved, None)
    .map_err(unwritten)
}

/// What a first deploy reaches beyond `erpc.toml`: this machine, the
/// sign-in, the account, the terminal. The real one is [`Live`]; a test
/// brings a stand-in.
pub(crate) trait Reach {
    /// What a deploy needs on this machine, and `erpc.toml` with where it
    /// is ([`crate::worker::deploy::ready_to_start`]).
    fn ready(&self, app: &App, at: &Where) -> Result<(PathBuf, Manifest), CliError>;
    /// Signs in.
    async fn sign_in(&self) -> Result<(), CliError>;
    /// The account's record of environment `app.env` of the app named
    /// `name`; `None` when it has no record of the app or the environment.
    async fn record(&self, app: &App, name: &str) -> Result<Option<EnvDetail>, CliError>;
    /// Which server the environment runs on, asked at the terminal, a new
    /// one offered last as `offer` says ([`crate::worker::deploy::pick`]).
    async fn pick(&self, offer: String) -> Result<Picked, CliError>;
    /// Starts its server of `size` in `region`
    /// ([`crate::worker::server::for_deploy`]), `yes` answering the price,
    /// with the data lines started after it and their prices, `agreed` run
    /// after the yes and before the start is sent; what the account then
    /// keeps, said.
    async fn start(
        &self,
        app: &App,
        m: &Manifest,
        asked: (Region<'_>, bool, Size<'_>, &[Priced]),
        agreed: impl FnOnce() -> Result<(), CliError>,
    ) -> Result<String, CliError>;
    /// The name of `--plan`'s product and the cores it says
    /// ([`crate::worker::vps::plan_cores`]).
    async fn plan_cores(&self, plan: &str) -> Result<(String, Option<u16>), CliError>;
    /// What is free to be rented now, by cores and region
    /// ([`crate::worker::vps::stock`]).
    async fn stock(&self) -> Result<Vec<(u16, &'static str)>, CliError>;
    /// The lines `lines` asks for, each one's plan read, and those kept on
    /// this machine for environment `app.env` of the app named `name`
    /// ([`crate::worker::line_start::owing`]); `fresh` when `erpc.toml` has
    /// nothing for it.
    async fn owing(
        &self,
        app_name: (&App, &str),
        lines: &[(LineKind, Option<String>)],
        fresh: bool,
    ) -> Result<Owing, CliError>;
    /// The kinds of the lines kept on this machine for environment
    /// `app.env` of the app named `name`, each with whether its start is
    /// asked: read only.
    async fn kept_kinds(&self, app: &App, name: &str) -> Result<Vec<(LineKind, bool)>, CliError>;
    /// Asks `question` at the terminal.
    fn confirm(&self, question: &str) -> Result<bool, String>;
    /// Whether a server start this machine kept for environment `app.env`
    /// of the app named `name` is to be sent again under its key
    /// ([`crate::worker::server::kept_to_send_again`]).
    async fn kept_server(&self, app: &App, name: &str) -> Result<bool, CliError>;
}

/// This machine, its sign-in, the ERPC account and the terminal.
#[derive(Default)]
pub(crate) struct Live {
    signed: core::cell::OnceCell<kept::Signed>,
}

impl Live {
    fn signed(&self) -> Result<&kept::Signed, CliError> {
        self.signed.get().ok_or_else(|| {
            CliError::new(Code::NotSignedIn, t!("worker_vps.no_session"))
                .hint(t!("worker_vps.login_hint"))
        })
    }
}

mod owing_step;
mod server_step;
mod sizing;
#[cfg(test)]
mod tests;

pub(crate) use server_step::first;
#[cfg(test)]
use server_step::first_with;
#[cfg(test)]
use sizing::offered;
pub(crate) use sizing::{after_start, after_started, held_after};
