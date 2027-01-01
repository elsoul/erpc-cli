// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// One line's way into `held`: the one `find` knows, else the one `start`
/// buys, then `wait` until it is active.
///
/// Ctrl-C is answered between these and during the wait, and never by
/// dropping a request half-way: a purchase that was sent is let finish, so
/// that the line it made is in `held`, and with it among the lines the run
/// ends, before the run stops. No line is asked for after a Ctrl-C.
pub(super) async fn take_line(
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
pub(super) async fn let_go(
    api: &Api,
    held: &[Line],
    keep: bool,
    ip: Ipv4Addr,
    dir_scope: &str,
    say: &Say,
) {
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
pub(super) fn port_free(m: &Manifest) -> Result<(), CliError> {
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
pub(super) async fn spawn(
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
pub(super) async fn stopped_by_ctrl_c(interrupt: Option<&mut Hold>) {
    match interrupt {
        Some(interrupt) => interrupt.wait().await,
        None => core::future::pending::<()>().await,
    }
}

/// Builds the app for this machine and returns its binary.
pub(super) fn build(m: &Manifest, root: &Path, say: &Say) -> Result<PathBuf, CliError> {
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
pub(super) async fn watch(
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

pub(super) fn stopped(m: &Manifest, dir_scope: &str) -> Outcome {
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
