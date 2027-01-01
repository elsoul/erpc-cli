// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker run`: build the app for this machine and run it here, the
//! way a server will run it.
//!
//! The app gets a clean environment: `[vars]`, the `[secrets]` read from
//! their stores, and the few variables a program needs to run at all, and
//! nothing else of erpc's -- no 1Password token, no SSH agent. The trading
//! key goes in on the app's standard input, a pipe erpc writes the 64
//! bytes to and closes; `ERPC_WORKER_KEY_FD=0` tells the app to read it
//! there. (A descriptor of its own would need code erpc does not allow
//! itself, and a pipe on standard input is the same pipe.) The key is
//! never in a file, an argument or the environment.
//!
//! `--check` starts the app, waits until it is healthy, stops it, and says
//! how it went: the check `deploy` makes before it ships a release.
//!
//! `--grpc` and `--shreds` give the app data lines that let in this
//! machine's address (`--ip`), as `GRPC_ENDPOINT` and `SHREDS_ENDPOINT`: an
//! active line of the account's that lets it in already is taken up, else a
//! new hourly one is started, after the person's yes to its price. The
//! lines are not written to erpc.toml. When the run ends, Ctrl-C included,
//! the hourly ones are ended, after the person's yes; `--keep-lines` keeps
//! them for the next run. Ctrl-C is taken for that from before the first
//! line is asked for until the last is ended ([`Hold`]): one that comes
//! while a line is being bought waits for the purchase to be on record,
//! and the line is then ended with the rest. A further one, while the app
//! stops, kills the app and not erpc, which has the lines to end.

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use erpc_core::i18n::Lang;
use erpc_worker::manifest::{Line, LineKind, Manifest};
use erpc_worker::server::{listened_on, probe};
use serde_json::json;
use zeroize::Zeroizing;

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::cli::interrupt::{Claim, Hold};
use crate::node::common::Say;
use crate::worker::deploy::said_in;
use crate::worker::running::{Running, unless_ending};
use crate::worker::secrets;
use crate::worker::vps::{self, Api, LineTarget};
use crate::worker::{Dir, load};

/// What the app's environment keeps of erpc's own, so that it runs and
/// prints as it would from a shell.
const PASSED: [&str; 7] = ["PATH", "HOME", "TERM", "LANG", "LC_ALL", "TZ", "TMPDIR"];

/// How long a start without a health URL must stay up to count as healthy.
const SETTLE: Duration = Duration::from_secs(5);

/// The data lines a run was asked for.
pub(crate) struct Lines {
    /// Each kind, with the plan asked for a new one.
    pub(crate) kinds: Vec<(LineKind, Option<String>)>,
    /// The address they let in.
    pub(crate) ip: Option<Ipv4Addr>,
    /// Whether they outlive the run.
    pub(crate) keep: bool,
}

fn failed(message: impl Into<String>) -> CliError {
    CliError::new(Code::Failed, message)
}

/// `erpc worker run` and `erpc worker run --check`.
pub(crate) async fn run(json: bool, dir: &Dir, check: bool, lines: &Lines) -> Outcome {
    match start_and_watch(json, dir, check, lines, Api::open).await {
        Ok(outcome) => outcome,
        Err(e) => e.into(),
    }
}

/// `account` opens the session with user-api, for a run that holds lines.
async fn start_and_watch(
    json: bool,
    dir: &Dir,
    check: bool,
    lines: &Lines,
    account: impl AsyncFnOnce() -> Result<Api, CliError>,
) -> Result<Outcome, CliError> {
    let say = Say { quiet: json };
    let (path, m) = load(dir)?;
    let root = crate::worker::build::app_root(&path);
    let given: Vec<&str> = lines.kinds.iter().map(|(k, _)| k.setting()).collect();
    let missing = m.missing_besides(&given);
    if !missing.is_empty() {
        let (scope, first) = (dir.scope(), missing[0].first());
        let settings = missing
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let hint = missing_run_hint(&m, first, &scope);
        return Err(failed(t!("worker_run.missing", name = m.name, settings)).hint(hint));
    }
    if m.wallet.is_some() {
        secrets::may_read_key().map_err(failed)?;
    }
    // What is kept in the keystore is opened now, not after the build.
    secrets::ready_for(&m).map_err(failed)?;
    port_free(&m)?;
    let bin = build(&m, &root, &say)?;
    let mut command = Command::new(&bin);
    command
        .args(&m.run.args)
        .current_dir(&root)
        .env_clear()
        .envs(
            PASSED
                .iter()
                .filter_map(|n| std::env::var_os(n).map(|v| (n, v))),
        )
        .envs(&m.vars);
    for (name, reference) in &m.secrets {
        let value = secrets::read(reference).map_err(failed)?;
        command.env(name, value.as_str());
    }
    let key = if let Some(wallet) = &m.wallet {
        let keypair =
            secrets::read_key(&wallet.source, wallet.pubkey.as_deref()).map_err(failed)?;
        command.env("ERPC_WORKER_KEY_FD", "0");
        if let Some(pubkey) = &wallet.pubkey {
            command.env("ERPC_WORKER_PUBKEY", pubkey);
        }
        let mut bytes = Zeroizing::new([0_u8; 64]);
        bytes.copy_from_slice(keypair.bytes());
        Some(bytes)
    } else {
        // Said only to an app that trades with a key: the hello app, or one
        // made by hand, has none to make.
        if crate::worker::lacks_its_key(&m) {
            let dir_scope = dir.scope();
            say.line(&t!("worker_run.watch_only", dir_scope));
        }
        None
    };
    let Some(ip) = lines.ip.filter(|_| !lines.kinds.is_empty()) else {
        let app = spawn(json, &m, &bin, command, key, &say).await?;
        if check {
            return Ok(check_and_stop(json, &m, app, None).await);
        }
        return watch(&m, app, &say, None, &dir.scope()).await;
    };
    let api = account().await?;
    // From here until the lines are let go, Ctrl-C stops the run and not
    // erpc, whatever erpc is in the middle of. Nor does a further one end
    // erpc, which would leave them charged: it kills an app that is slow to
    // stop ([`Running::stop`]), and is a no to the question whether to end a
    // line.
    let mut interrupt = Hold::new();
    let _kept = Claim::new();
    let mut held = Vec::new();
    let ran = match take_lines(&api, lines, ip, &mut held, &say, &mut interrupt).await {
        Ok(()) => {
            for line in &held {
                command.env(line.kind.setting(), &line.endpoint);
            }
            match spawn(json, &m, &bin, command, key, &say).await {
                Ok(app) if check => Ok(check_and_stop(json, &m, app, Some(&mut interrupt)).await),
                Ok(app) => watch(&m, app, &say, Some(&mut interrupt), &dir.scope()).await,
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    let_go(&api, &held, lines.keep, ip, &dir.scope(), &say).await;
    ran
}

fn missing_run_hint(m: &Manifest, first: &str, scope: &str) -> String {
    // A line's setting comes from the line's flag, not from a secret.
    match LineKind::ALL.into_iter().find(|k| k.setting() == first) {
        Some(kind) if kind.on_run() => t!(
            "worker_run.missing_line_hint",
            first,
            flag = kind.flag(),
            dir_scope = scope
        ),
        _ if m.access_secret_conflict(first).is_some() => format!(
            "`[access]` mints {first} per server on `erpc worker deploy{scope}` (not during a local run); deploy to an environment kept in the ERPC account (`account = true`) or test locally without `[access]`"
        ),
        // A secret is kept with the flag that gives its value, when
        // nobody has to type it: as `init`'s next steps name it.
        _ => t!(
            "worker_run.missing_hint",
            first,
            how = crate::worker::secret_flag(m, first),
            dir_scope = scope
        ),
    }
}

/// Takes up or starts each line asked for, and waits until it is active
/// and lets in `ip`. Each goes into `held` as soon as the account has it,
/// so that it is ended however this ends, Ctrl-C included.
async fn take_lines(
    api: &Api,
    lines: &Lines,
    ip: Ipv4Addr,
    held: &mut Vec<Line>,
    say: &Say,
    interrupt: &mut Hold,
) -> Result<(), CliError> {
    let charged = vps::charged(api).await?;
    // This machine, by its address: a run takes no UDP Forwarding line
    // (a laptop behind NAT cannot receive it), so no port or region.
    let target = LineTarget {
        ip,
        udp_port: None,
        region: None,
    };
    for (kind, plan) in &lines.kinds {
        let kind = *kind;
        let label = kind.label();
        let line = take_line(
            kind,
            held,
            interrupt,
            async || {
                let Some(id) = vps::line_letting_in(api, kind, ip).await? else {
                    return Ok(None);
                };
                let mut line = Line {
                    kind,
                    id,
                    endpoint: String::new(),
                    hourly: true,
                    sources: Vec::new(),
                };
                line.hourly = vps::is_charged(&charged, &line);
                say.line(&t!(
                    "worker_run.line.taking_up",
                    kind = label,
                    id = line.id,
                    ip
                ));
                Ok(Some((line.id, line.hourly)))
            },
            async |named| {
                let mut record = Unrecorded(named);
                let plan = plan.as_deref();
                // A run takes gRPC and Shreds lines only, and a start takes
                // up a line in place of a new one for UDP Forwarding alone:
                // what a run's start gets, it bought.
                vps::start_line(api, kind, &target, plan, "", say, &mut record)
                    .await
                    .map(vps::Got::into_id)
            },
            async |id, hourly| vps::wait_line(api, kind, id, &target, hourly, say).await,
        )
        .await?;
        say.line(&t!(
            "worker_run.line.active",
            kind = label,
            id = line.id,
            setting = kind.setting(),
            endpoint = line.endpoint
        ));
    }
    Ok(())
}

/// What a line's start is given to name the line with, as soon as the
/// account has it.
type Named<'a> = &'a mut dyn FnMut(&str) -> Result<(), CliError>;

/// A run's lines are on no record (nothing goes into erpc.toml), so a
/// start's request is not kept either: a start that gets no answer cannot
/// be sent again with its key. A run is started by a person at a terminal,
/// who is told so, and the next run takes up a line that lets its address
/// in rather than buy one. The line user-api names goes to what the run
/// holds.
struct Unrecorded<'a, 'b>(&'a mut (dyn FnMut(&str) -> Result<(), CliError> + 'b));

impl vps::StartRecord for Unrecorded<'_, '_> {
    fn pending(&self) -> Option<erpc_worker::manifest::Start> {
        None
    }

    fn begin(&mut self, _: &erpc_worker::manifest::Start) -> Result<(), String> {
        Ok(())
    }

    fn settle(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// Whatever kept an answer from settling the start, a run says the
    /// same of it: the line may have been started, where to look, and
    /// that the next run takes it up. No request is kept, so nothing is
    /// said to stay on a record or to be carried on.
    fn stays_hint(&self, _: vps::Stays) -> String {
        t!("worker_run.line.maybe_started")
    }
}

impl vps::LineRecord for Unrecorded<'_, '_> {
    fn named(&mut self, id: &str) -> Result<(), CliError> {
        (self.0)(id)
    }
}

mod check_stop;
mod spawn_watch;
#[cfg(test)]
mod tests;

use check_stop::check_and_stop;
use spawn_watch::{build, let_go, port_free, spawn, take_line, watch};

#[cfg(test)]
#[cfg(unix)]
pub(crate) use tests::with_a_line;
