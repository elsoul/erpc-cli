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

/// One line's way into `held`: the one `find` knows, else the one `start`
/// buys, then `wait` until it is active.
///
/// Ctrl-C is answered between these and during the wait, and never by
/// dropping a request half-way: a purchase that was sent is let finish, so
/// that the line it made is in `held`, and with it among the lines the run
/// ends, before the run stops. No line is asked for after a Ctrl-C.
async fn take_line(
    kind: LineKind,
    held: &mut Vec<Line>,
    interrupt: &mut Hold,
    find: impl AsyncFnOnce() -> Result<Option<(String, bool)>, CliError>,
    start: impl AsyncFnOnce(Named<'_>) -> Result<String, CliError>,
    wait: impl AsyncFnOnce(&str, bool) -> Result<Line, CliError>,
) -> Result<Line, CliError> {
    let interrupted = || failed(t!("worker_run.check.interrupted"));
    if interrupt.came() {
        return Err(interrupted());
    }
    let found = find().await?;
    let (id, hourly) = if let Some(found) = found {
        found
    } else {
        if interrupt.came() {
            return Err(interrupted());
        }
        let mut named = None;
        let started = start(&mut |id: &str| {
            named = Some(id.to_owned());
            Ok(())
        })
        .await;
        let started = match (started, named) {
            (started, Some(id)) => {
                // Ended with the rest when this run ends, which the
                // hint for a deploy's line does not say.
                let started = started.map_err(|e| e.hint(t!("worker_run.line.made_anyway")));
                held.push(Line {
                    kind,
                    id,
                    endpoint: String::new(),
                    hourly: true,
                    sources: Vec::new(),
                });
                started
            }
            (started, None) => started,
        };
        (started?, true)
    };
    if !held.iter().any(|l| l.kind == kind) {
        held.push(Line {
            kind,
            id: id.clone(),
            endpoint: String::new(),
            hourly,
            sources: Vec::new(),
        });
    }
    // Ctrl-C, now or while the line was found or bought, stops the run,
    // and the line is ended with the rest rather than left charged.
    let line = tokio::select! {
        biased;
        () = interrupt.wait() => return Err(interrupted()),
        line = wait(&id, hourly) => line?,
    };
    if let Some(on) = held.iter_mut().find(|l| l.kind == kind) {
        *on = line.clone();
    }
    Ok(line)
}

/// Ends the hourly lines in `held`, after the person's yes, unless they
/// are kept. One that is not ended is said, with what it costs.
async fn let_go(api: &Api, held: &[Line], keep: bool, ip: Ipv4Addr, dir_scope: &str, say: &Say) {
    for line in held {
        let (kind, id) = (line.kind.label(), &line.id);
        let flag = match line.kind {
            LineKind::Shreds => "shreds",
            _ => "grpc",
        };
        if !line.hourly {
            say.line(&t!("worker_run.line.not_hourly", kind, id));
        } else if keep {
            crate::cli::interrupt::say(&t!("worker_run.line.kept", kind, id, dir_scope, flag, ip));
        } else {
            match vps::end_line(api, line, say).await {
                Ok(_) => say.line(&t!("worker_run.line.ended", kind, id)),
                Err(e) => crate::cli::interrupt::say(&t!(
                    "worker_run.line.not_ended",
                    kind,
                    id,
                    message = e.message,
                    dir_scope,
                    flag,
                    ip
                )),
            }
        }
    }
}

/// Refuses a run while another program answers on the port the app is to
/// have: the health check would take that program's answer for the app's.
/// Mostly the app could not listen there. It may be able to, as on macOS
/// beside a program that listens on every address (`0.0.0.0`, `[::]`), and
/// is refused all the same: until it listens, or when it fails to, the
/// answer is the other program's, and nothing in it says so.
fn port_free(m: &Manifest) -> Result<(), CliError> {
    let health = m.run.health.as_ref().and_then(|h| h.http.clone());
    let own = m.run.port.map(|port| format!("http://127.0.0.1:{port}/"));
    let taken = [health, own]
        .into_iter()
        .flatten()
        .find_map(|url| listened_on(&url));
    let Some(port) = taken else {
        return Ok(());
    };
    let who = if cfg!(windows) {
        format!("netstat -ano | findstr :{port}")
    } else {
        format!("lsof -nP -iTCP:{port} -sTCP:LISTEN")
    };
    Err(failed(t!("worker_run.port_taken", name = m.name, port))
        .hint(t!("worker_run.port_taken_hint", who)))
}

/// Starts the app and hands it its key. An app that could not be started,
/// or did not take its key, because erpc is ending is nothing to report.
async fn spawn(
    json: bool,
    m: &Manifest,
    bin: &Path,
    mut command: Command,
    key: Option<Zeroizing<[u8; 64]>>,
    say: &Say,
) -> Result<Running, CliError> {
    // Again: a build, or a wait for a line, may have taken a while.
    port_free(m)?;
    command.stdin(if key.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    if json {
        // stdout is erpc's result; the app's output goes beside erpc's progress.
        command.stdout(Stdio::from(std::io::stderr()));
    }
    let app = match Running::start(&mut command) {
        Ok(app) => app,
        Err(e) => {
            unless_ending().await;
            let bin = bin.display();
            return Err(failed(t!("worker_run.could_not_start", bin, error = e)));
        }
    };
    if let Some(key) = key {
        let handed = app
            .stdin()
            .ok_or_else(|| failed(t!("worker_run.no_stdin")))
            .and_then(|mut pipe| {
                pipe.write_all(&key[..])
                    .map_err(|e| failed(t!("worker_run.key_not_handed", error = e)))
            });
        drop(key);
        if let Err(e) = handed {
            app.done().await;
            return Err(e);
        }
    }
    say.line(&t!("worker_run.started", name = m.name, pid = app.id()));
    Ok(app)
}

/// Resolves on Ctrl-C when lines are held (erpc then stays to end them),
/// at once when it came before the app was started. Without lines, never:
/// Ctrl-C then ends erpc, which stops the app first
/// ([`crate::cli::interrupt`]).
async fn stopped_by_ctrl_c(interrupt: Option<&mut Hold>) {
    match interrupt {
        Some(interrupt) => interrupt.wait().await,
        None => core::future::pending::<()>().await,
    }
}

/// Builds the app for this machine and returns its binary.
fn build(m: &Manifest, root: &Path, say: &Say) -> Result<PathBuf, CliError> {
    // Built already, for the servers: run as it is where this machine is
    // one of their kind, and said to be the servers' where it is not.
    if let Some(path) = &m.build.prebuilt {
        return crate::worker::build::prebuilt_here(m, root, path, say);
    }
    let (program, args) = m
        .build
        .command
        .split_first()
        .ok_or_else(|| failed(t!("worker_run.build.empty")))?;
    let command = m.build.command.join(" ");
    say.line(&t!("worker_run.build.building", command));
    let status = Command::new(program)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(std::io::stderr()))
        .status()
        .map_err(|e| failed(t!("worker_run.build.could_not_run", program, error = e)))?;
    if !status.success() {
        return Err(failed(t!("worker_run.build.failed", status)));
    }
    let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || root.join("target"),
        |d| {
            let d = PathBuf::from(d);
            if d.is_absolute() { d } else { root.join(d) }
        },
    );
    let bin = target.join("release").join(m.bin());
    if bin.is_file() {
        Ok(bin)
    } else {
        Err(
            failed(t!("worker_run.build.no_binary", bin = bin.display()))
                .hint(t!("worker_run.build.no_binary_hint")),
        )
    }
}

/// Runs until the app ends, or Ctrl-C when lines are held; says once
/// when it is healthy.
async fn watch(
    m: &Manifest,
    app: Running,
    say: &Say,
    interrupt: Option<&mut Hold>,
    dir_scope: &str,
) -> Result<Outcome, CliError> {
    let health = m.run.health.as_ref().and_then(|h| h.http.clone());
    let mut healthy = health.is_none();
    if healthy {
        say.line(&t!("worker_run.running"));
    }
    let mut ctrl_c = std::pin::pin!(stopped_by_ctrl_c(interrupt));
    loop {
        // Asked before the app is looked at: an answer counts only while the
        // app still runs.
        let answered = !healthy && health.as_deref().is_some_and(probe);
        if let Some(status) = app.ended().await.map_err(|e| failed(e.to_string()))? {
            return if status.success() {
                Ok(stopped(m, dir_scope))
            } else {
                Err(failed(t!("worker_run.ended", name = m.name, status)))
            };
        }
        if answered {
            healthy = true;
            say.line(&t!("worker_run.healthy"));
        }
        tokio::select! {
            () = &mut ctrl_c => {
                app.stop().await;
                return Ok(stopped(m, dir_scope));
            }
            () = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
}

fn stopped(m: &Manifest, dir_scope: &str) -> Outcome {
    let stopped = t!("worker_run.stopped", name = m.name);
    let mut report = crate::cli::ui::Report::new().marked("👋", stopped.clone());
    let mut plain = stopped;
    // An app that trades with a key may have held positions when it stopped.
    if m.wallet.is_some() {
        let kept = t!("worker_run.positions_kept", dir_scope);
        report = report.detail(kept.clone());
        plain.push('\n');
        plain.push_str(&kept);
    }
    Outcome::Done(report.or_plain(plain))
}

/// Starts, waits for health or the timeout (or Ctrl-C, when lines are
/// `taken`), stops, and reports.
async fn check_and_stop(
    json: bool,
    m: &Manifest,
    app: Running,
    interrupt: Option<&mut Hold>,
) -> Outcome {
    // The reason is English in `--json` output, which scripts read.
    let lang = if json {
        Lang::En
    } else {
        crate::cli::i18n::lang()
    };
    let started = Instant::now();
    let health = m.run.health.as_ref();
    let timeout = Duration::from_secs(u64::from(health.map_or(30, |h| h.timeout_secs)));
    let url = health.and_then(|h| h.http.as_deref());
    let mut ctrl_c = std::pin::pin!(stopped_by_ctrl_c(interrupt));
    let verdict = loop {
        // Asked before the app is looked at, as in `watch`.
        let up = match url {
            Some(url) => probe(url),
            None => started.elapsed() >= SETTLE,
        };
        if let Ok(Some(status)) = app.ended().await {
            break Err(said_in!(lang, t!("worker_run.check.ended", status)));
        }
        if up {
            break Ok(());
        }
        if started.elapsed() >= timeout {
            break Err(said_in!(
                lang,
                t!("worker_run.check.timeout", secs = timeout.as_secs())
            ));
        }
        tokio::select! {
            () = &mut ctrl_c => break Err(said_in!(lang, t!("worker_run.check.interrupted"))),
            () = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    };
    app.done().await;
    let after = started.elapsed();
    if json {
        crate::print_json(&json!({
            "name": m.name,
            "healthy": verdict.is_ok(),
            "after_ms": u64::try_from(after.as_millis()).unwrap_or(u64::MAX),
            "reason": verdict.as_ref().err(),
        }));
    }
    match verdict {
        Ok(()) if json => Outcome::Done(String::new()),
        Ok(()) => {
            let secs = format!("{:.1}", after.as_secs_f64());
            let text = t!("worker_run.check.healthy", name = m.name, secs);
            Outcome::Done(
                crate::cli::ui::Report::new()
                    .done(text.clone())
                    .or_plain(text),
            )
        }
        Err(why) if json => {
            let _ = why;
            Outcome::Problems(String::new())
        }
        Err(why) => {
            let text = t!("worker_run.check.failed", name = m.name, why);
            Outcome::Problems(
                crate::cli::ui::Report::new()
                    .marked("🩺", text.clone())
                    .or_plain(text),
            )
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
pub(crate) use tests::with_a_line;

#[cfg(test)]
mod tests {
    use clap::{CommandFactory as _, Parser};
    use erpc_core::i18n::Lang;
    use erpc_worker::manifest::{Line, LineKind};

    use super::{failed, take_line};
    use crate::cli::i18n::speaking;
    use crate::cli::interrupt::Hold;
    use crate::worker::Action;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        action: Action,
    }

    #[test]
    fn a_line_for_a_run_needs_the_address_it_lets_in() {
        let parse = |args: &[&str]| {
            Cli::command()
                .try_get_matches_from(["worker", "run"].iter().chain(args))
                .is_ok()
        };
        assert!(!parse(&["--grpc"]));
        assert!(!parse(&["--shreds"]));
        assert!(!parse(&["--grpc", "--ip", "2001:db8::1"]));
        assert!(!parse(&["--shreds-plan", "p", "--ip", "203.0.113.7"]));
        assert!(parse(&["--grpc", "--shreds", "--ip", "203.0.113.7"]));
        assert!(parse(&[
            "--shreds",
            "--shreds-plan",
            "p",
            "--ip",
            "203.0.113.7",
            "--keep-lines"
        ]));
    }

    /// A run of an app that lacks a setting names the command that keeps
    /// it, with the flag that gives its value when nobody has to type it:
    /// the one `init` named for the app's template.
    #[test]
    fn a_run_names_a_missing_secret_with_the_flag_that_gives_its_value() {
        use futures_util::FutureExt as _;
        let home = tempfile::tempdir().expect("a directory");
        let dir = crate::worker::Dir::at(home.path());
        let scope = dir.scope();
        let lines = super::Lines {
            kinds: Vec::new(),
            ip: None,
            keep: false,
        };
        let hint = |template: &str, requires: &str| {
            let text = format!(
                "name = \"bot\"\nchain = \"solana\"\n{template}[run]\nrequires = [{requires}]\n"
            );
            std::fs::write(home.path().join("erpc.toml"), text).expect("erpc.toml");
            // Refused before anything is built, started or waited for.
            let refused =
                super::start_and_watch(true, &dir, true, &lines, super::Api::open).now_or_never();
            let e = refused.expect("refused at once").expect_err("missing");
            assert!(e.message.contains("bot"), "{}", e.message);
            e.hint.expect("a hint")
        };
        let said = |command: &str| {
            format!("`{command}{scope}` keeps a secret; a plain setting goes in [vars]")
        };
        let pumpfun = "template = \"solana/pumpfun@1\"\n";
        // The bot's own token is made, and the RPC key is the account's.
        let made = hint(pumpfun, "\"API_TOKEN\"");
        assert_eq!(made, said("erpc worker secret put API_TOKEN --generate"));
        assert_eq!(
            hint(pumpfun, "[\"ERPC_API_KEY\", \"SOLANA_RPC_ENDPOINT\"]"),
            said("erpc worker secret put ERPC_API_KEY --from-account")
        );
        // A secret the operator has to give is typed, and so is every
        // secret of an app that was made by hand.
        assert_eq!(
            hint(pumpfun, "\"X_TOKEN\""),
            said("erpc worker secret put X_TOKEN")
        );
        assert_eq!(
            hint("", "\"API_TOKEN\""),
            said("erpc worker secret put API_TOKEN")
        );
        // Said in the language of the run, with the same command.
        for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
            let there = speaking(lang, || hint(pumpfun, "\"API_TOKEN\""));
            assert_ne!(there, made, "{lang:?}");
            let command = format!("`erpc worker secret put API_TOKEN --generate{scope}`");
            assert!(there.contains(&command), "{there}");
            assert!(!there.contains('{'), "{there}");
        }
    }

    fn line(kind: LineKind, id: &str) -> Line {
        Line {
            kind,
            id: id.to_owned(),
            endpoint: format!("line-{id}.example"),
            hourly: true,
            sources: Vec::new(),
        }
    }

    /// A hold a test presses Ctrl-C on by sending to the returned sender.
    fn hold() -> (tokio::sync::oneshot::Sender<()>, Hold) {
        let (press, pressed) = tokio::sync::oneshot::channel::<()>();
        let interrupt = Hold::of(async move {
            let _ = pressed.await;
        });
        (press, interrupt)
    }

    /// `erpc worker run --grpc` in `dir`, on an hourly line the account has
    /// already (77), of an app that ignores Ctrl-C and SIGTERM and says which
    /// process it is in the file `pid`. For a child of the tests of
    /// [`crate::cli::interrupt`], which are sent signals.
    #[cfg(unix)]
    pub(crate) async fn with_a_line(dir: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let bin = dir.join("target/release/bot");
        std::fs::create_dir_all(bin.parent().expect("a parent")).expect("target/release");
        let script = "#!/bin/sh\ntrap '' INT TERM\necho $$ > pid\nwhile :; do sleep 0.05; done\n";
        std::fs::write(&bin, script).expect("the app");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("its mode");
        std::fs::write(
            dir.join("erpc.toml"),
            "name = \"bot\"\nchain = \"solana\"\n[build]\ncommand = [\"true\"]\n",
        )
        .expect("erpc.toml");
        let ip = std::net::Ipv4Addr::new(203, 0, 113, 7);
        let stub = crate::worker::vps::stub::Stub::serve(move |_| {
            // Built, not written out: the endpoint gate reads literals.
            let endpoint = ["https", "grpc.example.net"].join("://");
            let line = serde_json::json!({ "id": 77, "status": "active",
                "whiteListIp": ip.to_string(), "endpoint": endpoint });
            let charged = serde_json::json!({ "productType": "grpc", "userProductId": 77 });
            let reply = serde_json::json!({
                "data": [line], "message": { "hourlyResources": [charged] } });
            (200, reply)
        })
        .await;
        let lines = super::Lines {
            kinds: vec![(LineKind::Grpc, None)],
            ip: Some(ip),
            keep: false,
        };
        let dir = crate::worker::Dir::at(dir);
        let ran = super::start_and_watch(false, &dir, false, &lines, async || Ok(stub.api())).await;
        assert!(ran.is_ok(), "{:?}", ran.err().map(|e| e.message));
    }

    /// What left a line charged with nothing said: Ctrl-C while the line
    /// was being bought. The purchase is let finish, the line it made is
    /// held, to be ended with the rest, and the run stops before waiting.
    #[tokio::test]
    async fn ctrl_c_while_a_line_is_bought_keeps_the_line_to_end_it() {
        let (press, mut interrupt) = hold();
        let mut held = vec![line(LineKind::Grpc, "41")];
        let waited = std::cell::Cell::new(false);
        let taken = take_line(
            LineKind::Shreds,
            &mut held,
            &mut interrupt,
            async || Ok(None),
            async |named| {
                named("77")?;
                // Ctrl-C, with the request still under way.
                press.send(()).expect("the hold listens");
                tokio::task::yield_now().await;
                Ok("77".to_owned())
            },
            async |_, _| {
                waited.set(true);
                Ok(line(LineKind::Shreds, "77"))
            },
        )
        .await;
        assert_eq!(
            taken.expect_err("the run stops").message,
            t!("worker_run.check.interrupted")
        );
        assert!(!waited.get(), "the line was waited for after Ctrl-C");
        let ids: Vec<&str> = held.iter().map(|l| l.id.as_str()).collect();
        assert_eq!(ids, ["41", "77"], "both lines are there to be ended");
    }

    /// A run keeps no record of a start: what it says of one that is not
    /// settled is that the line may have been started and where to look,
    /// never that a request stays on record or that the same command
    /// carries on with it. The next run makes a key of its own.
    #[tokio::test]
    async fn a_start_of_a_run_that_is_not_settled_says_nothing_of_a_record() {
        use crate::node::common::Say;
        use crate::worker::vps::{Sent, start_on_record};
        use erpc_ai::actions::StartError;
        use erpc_worker::manifest::Start;
        use serde_json::json;
        let wanted = Start {
            key: String::new(),
            family: "grpc".to_owned(),
            product: "prod_Grpc1".to_owned(),
            region: None,
            ip: Some("203.0.113.10".to_owned()),
        };
        let quiet = Say { quiet: true };
        let not_settled = [
            Ok(
                json!({ "done": false, "httpStatus": 409, "code": "PURCHASE_IN_PROGRESS",
                "message": "Another purchase is already in progress. Please retry shortly." }),
            ),
            Ok(json!({ "done": false, "httpStatus": 409, "message": "PURCHASE_IN_PROGRESS" })),
            Ok(json!({ "done": false, "httpStatus": 409,
                "message": "Stored purchase identity is invalid; retry with the same key." })),
            Ok(json!({ "done": false, "httpStatus": 502,
                "message": "Promotion status is unknown; retry with the same key." })),
            Ok(json!({ "done": true, "httpStatus": 202, "success": true })),
            Err(StartError::Unanswered("it timed out".to_owned())),
        ];
        let mut keys = Vec::new();
        for reply in not_settled {
            let mut held = |_: &str| Ok(());
            let mut record = super::Unrecorded(&mut held);
            let error = start_on_record(&wanted, "userGrpcId", &mut record, &quiet, async |key| {
                keys.push(key()?);
                reply
            })
            .await
            .expect_err("not settled");
            let hint = error.hint.unwrap_or_default();
            assert!(
                hint.contains("may have been started") && hint.contains("dashboard"),
                "{hint}"
            );
            // user-api's own words apart (its message is passed on as it
            // is), nothing erpc says speaks of a record or of carrying on.
            let said = format!(
                "{} {hint}",
                error.message.split(": ").next().unwrap_or_default()
            );
            for wrong in ["on record", "same command", "same request", "carries on"] {
                assert!(!said.contains(wrong), "{wrong}: {said}");
            }
        }
        // No request is kept: every run makes a key of its own.
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), 6);
        // The line user-api names is the run's to hold.
        let mut named = Vec::new();
        let mut hold = |id: &str| {
            named.push(id.to_owned());
            Ok(())
        };
        let mut record = super::Unrecorded(&mut hold);
        let made = start_on_record(&wanted, "userGrpcId", &mut record, &quiet, async |key| {
            key()?;
            Ok(json!({ "done": true, "httpStatus": 200, "userGrpcId": 100_002 }))
        })
        .await
        .expect("made");
        assert!(
            matches!(made, Sent::Made { ref id, .. } if id == "100002"),
            "{made:?}"
        );
    }

    /// A purchase that fails after the account made the line all the same:
    /// the line is held too.
    #[tokio::test]
    async fn a_line_made_by_a_start_that_failed_is_held() {
        let (_press, mut interrupt) = hold();
        let mut held = Vec::new();
        let taken = take_line(
            LineKind::Grpc,
            &mut held,
            &mut interrupt,
            async || Ok(None),
            async |named| {
                named("12")?;
                Err(failed("it never became active"))
            },
            async |_, _| unreachable!("a start that failed is not waited for"),
        )
        .await;
        assert!(taken.is_err());
        assert_eq!(
            held,
            [Line {
                endpoint: String::new(),
                ..line(LineKind::Grpc, "12")
            }]
        );
    }

    /// After a Ctrl-C nothing more is asked of the account: no line is
    /// looked for and none is bought.
    #[tokio::test]
    async fn no_line_is_asked_for_after_ctrl_c() {
        let (press, mut interrupt) = hold();
        press.send(()).expect("the hold listens");
        let mut held = Vec::new();
        let taken = take_line(
            LineKind::Grpc,
            &mut held,
            &mut interrupt,
            async || unreachable!("looked for a line after Ctrl-C"),
            async |_| unreachable!("bought a line after Ctrl-C"),
            async |_, _| unreachable!("waited for a line after Ctrl-C"),
        )
        .await;
        assert!(taken.is_err());
        assert!(held.is_empty());

        // Between finding that there is none and buying one, too.
        let (press, mut interrupt) = hold();
        let taken = take_line(
            LineKind::Grpc,
            &mut held,
            &mut interrupt,
            async || {
                press.send(()).expect("the hold listens");
                Ok(None)
            },
            async |_| unreachable!("bought a line after Ctrl-C"),
            async |_, _| unreachable!("waited for a line after Ctrl-C"),
        )
        .await;
        assert!(taken.is_err());
        assert!(held.is_empty());
    }

    /// Ctrl-C while a line becomes active stops the wait, with the line
    /// held; without one the line is taken as it became.
    #[tokio::test]
    async fn a_line_is_held_through_its_wait_and_taken_as_it_became() {
        let (press, mut interrupt) = hold();
        let mut held = Vec::new();
        let taken = take_line(
            LineKind::Grpc,
            &mut held,
            &mut interrupt,
            async || Ok(Some(("9".to_owned(), true))),
            async |_| unreachable!("a line found is not bought"),
            async |_, _| {
                press.send(()).expect("the hold listens");
                core::future::pending().await
            },
        )
        .await;
        assert!(taken.is_err());
        assert_eq!(held.len(), 1);

        let (_press, mut interrupt) = hold();
        let mut held = Vec::new();
        let taken = take_line(
            LineKind::Grpc,
            &mut held,
            &mut interrupt,
            async || Ok(Some(("9".to_owned(), true))),
            async |_| unreachable!("a line found is not bought"),
            async |id, _| Ok(line(LineKind::Grpc, id)),
        )
        .await
        .expect("the line");
        assert_eq!(taken.endpoint, "line-9.example");
        assert_eq!(held, [taken]);
    }

    #[test]
    fn a_line_left_charged_is_said_with_how_to_take_it_up() {
        for lang in [Lang::En, Lang::Ja, Lang::Zh, Lang::Ru] {
            let said = speaking(lang, || {
                t!(
                    "worker_run.line.not_ended",
                    kind = "Shreds",
                    id = 77,
                    message = "no",
                    dir_scope = " --dir bot",
                    flag = "shreds",
                    ip = "203.0.113.7"
                )
            });
            assert!(!said.contains('{'), "{said}");
            assert!(
                said.contains("erpc worker run --dir bot --shreds --ip 203.0.113.7"),
                "{said}"
            );
        }
    }

    #[test]
    fn what_run_says_is_said_in_the_language_of_the_run() {
        let english = t!("worker_run.started", name = "bot", pid = 42);
        assert_eq!(english, "bot started (pid 42)");
        for lang in [Lang::Ja, Lang::Ru] {
            let said = speaking(lang, || t!("worker_run.started", name = "bot", pid = 42));
            assert_ne!(said, english);
            assert!(!said.contains('{'), "{said}");
            assert!(said.contains("bot") && said.contains("42"), "{said}");
        }
    }

    #[tokio::test]
    async fn run_with_access_required_var_hints_deploy_instead_of_secret_put() {
        use super::{Lines, start_and_watch};
        use crate::worker::Dir;

        let tmp = tempfile::tempdir().expect("dir");
        std::fs::write(
            tmp.path().join("erpc.toml"),
            "name = \"bot\"\nchain = \"solana\"\n\
             [run]\nrequires = [\"ERPC_API_KEY\"]\n\
             [access]\nrpc = true\n\
             [env.prod]\naccount = true\n",
        )
        .expect("write erpc.toml");
        let dir = Dir::at(tmp.path());
        let err = start_and_watch(
            false,
            &dir,
            false,
            &Lines {
                kinds: Vec::new(),
                ip: None,
                keep: false,
            },
            super::Api::open,
        )
        .await
        .expect_err("refused locally");
        let hint = err.hint.unwrap_or_default();
        assert!(hint.contains("[access]"), "{hint}");
        assert!(hint.contains("erpc worker deploy"), "{hint}");
        assert!(!hint.contains("secret put"), "{hint}");
    }
}
