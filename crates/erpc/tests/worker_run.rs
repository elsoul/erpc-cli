// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker run`, with a shell script in the place of the app's binary.

#![cfg(unix)]
#![allow(clippy::expect_used)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

/// An app named `bot` whose binary is the shell script `script`; it is
/// built by a command that does nothing.
fn app(script: &str, run: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let bin = dir.path().join("target/release/bot");
    std::fs::create_dir_all(bin.parent().expect("a parent")).expect("target/release");
    std::fs::write(&bin, format!("#!/bin/sh\n{script}\n")).expect("the app");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    std::fs::write(
        dir.path().join("erpc.toml"),
        format!(
            "name = \"bot\"\nchain = \"solana\"\n[run]\n{run}\n[build]\ncommand = [\"true\"]\n"
        ),
    )
    .expect("erpc.toml");
    dir
}

/// `erpc worker run <args>` in `dir`, in a process group of its own: a
/// signal sent to it goes to it alone, wherever the tests are run.
fn erpc_run(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_erpc"));
    command
        .args(["worker", "run"])
        .args(args)
        .current_dir(dir)
        .env("ERPC_HOME", dir.join("home"))
        .env_remove("CARGO_TARGET_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    command
}

fn kill(signal: &str, pid: &str) -> bool {
    Command::new("kill")
        .args([&format!("-{signal}"), pid])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// What `file` says once it is written whole, a line.
fn line_of(file: &Path) -> String {
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if let Ok(text) = std::fs::read_to_string(file)
            && text.ends_with('\n')
        {
            return text.trim().to_owned();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("{} was never written", file.display());
}

fn ended(erpc: &mut Child) -> ExitStatus {
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        if let Some(status) = erpc.try_wait().expect("erpc's status") {
            return status;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = erpc.kill();
    panic!("erpc did not end");
}

/// Hears erpc, whose standard error is piped, say that it waits for the app
/// and that asking again kills it.
fn waiting(erpc: &mut Child) -> Receiver<()> {
    let stderr = BufReader::new(erpc.stderr.take().expect("stderr"));
    let (says, said) = channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            if line.contains("for the app to stop") {
                let _ = says.send(());
            }
        }
    });
    said
}

/// The app's process, killed when the test is over whatever became of it.
struct App(String);

impl App {
    fn runs(&self) -> bool {
        kill("0", &self.0)
    }
}

impl Drop for App {
    fn drop(&mut self) {
        kill("KILL", &self.0);
    }
}

#[test]
fn a_signal_to_erpc_alone_stops_the_app_with_it() {
    for (name, signal) in [("HUP", 1), ("INT", 2), ("TERM", 15)] {
        // It says which signal it was asked with, and takes a while to end.
        let dir = app(
            "for s in HUP INT TERM; do trap \"sleep 0.3; echo $s > asked; exit 0\" $s; done\n\
             echo $$ > pid\n\
             while :; do sleep 0.05; done",
            "",
        );
        let mut erpc = erpc_run(dir.path(), &[]).spawn().expect("erpc");
        let app = App(line_of(&dir.path().join("pid")));
        assert!(kill(name, &erpc.id().to_string()));
        assert_eq!(ended(&mut erpc).signal(), Some(signal), "by {name}");
        assert!(!app.runs(), "the app runs on after {name}");
        assert_eq!(line_of(&dir.path().join("asked")), name);
    }
}

#[test]
fn an_app_that_does_not_stop_is_killed_when_erpc_is_asked_again() {
    let dir = app(
        "trap '' TERM\necho $$ > pid\nwhile :; do sleep 0.05; done",
        "",
    );
    let mut erpc = erpc_run(dir.path(), &[])
        .stderr(Stdio::piped())
        .spawn()
        .expect("erpc");
    let said = waiting(&mut erpc);
    let app = App(line_of(&dir.path().join("pid")));
    let pid = erpc.id().to_string();
    assert!(kill("TERM", &pid));
    assert!(
        said.recv_timeout(Duration::from_secs(10)).is_ok(),
        "erpc waits, and says so"
    );
    assert!(app.runs());
    assert!(kill("TERM", &pid));
    assert_eq!(ended(&mut erpc).signal(), Some(15));
    assert!(!app.runs());
}

/// A terminal that closes sends SIGHUP twice, from its shell and from the
/// system. The second was taken for a person asking again, and the app was
/// killed while it wound down.
#[test]
fn a_further_sighup_leaves_the_app_its_time_to_wind_down() {
    let dir = app(
        "trap 'echo HUP > asked; sleep 2; echo done > wound_down; exit 0' HUP\n\
         echo $$ > pid\n\
         while :; do sleep 0.05; done",
        "",
    );
    let mut erpc = erpc_run(dir.path(), &[])
        .stderr(Stdio::piped())
        .spawn()
        .expect("erpc");
    let said = waiting(&mut erpc);
    let _app = App(line_of(&dir.path().join("pid")));
    let pid = erpc.id().to_string();
    assert!(kill("HUP", &pid));
    // The app has it from erpc, which has thus taken the first.
    line_of(&dir.path().join("asked"));
    assert!(kill("HUP", &pid));
    // And one from a shell that took its time to leave.
    assert!(said.recv_timeout(Duration::from_secs(10)).is_ok());
    assert!(kill("HUP", &pid));
    assert_eq!(ended(&mut erpc).signal(), Some(1));
    assert!(dir.path().join("wound_down").exists(), "it was killed");
}

/// `erpc worker run --check && next`: a check that is asked to stop while
/// the app winds down has found nothing out, however long the app stays up
/// or whatever its health URL answers. It said healthy, with exit status 0.
fn a_check_asked_to_stop(script: &str, run: &str, signal: (&str, i32), meanwhile: impl FnOnce()) {
    let dir = app(
        &format!(
            "trap 'echo {0} > asked; {script}; echo done > wound_down; exit 0' {0}\n\
             echo $$ > pid\n\
             while :; do sleep 0.05; done",
            signal.0
        ),
        run,
    );
    let mut erpc = erpc_run(dir.path(), &["--check"]).spawn().expect("erpc");
    let _app = App(line_of(&dir.path().join("pid")));
    assert!(kill(signal.0, &erpc.id().to_string()));
    line_of(&dir.path().join("asked"));
    meanwhile();
    let status = ended(&mut erpc);
    assert_eq!(status.signal(), Some(signal.1), "{status}");
    assert!(dir.path().join("wound_down").exists(), "it was killed");
}

#[test]
fn a_check_asked_to_stop_does_not_count_the_time_the_app_winds_down() {
    // Without a health URL an app that is up for 5 seconds is healthy.
    a_check_asked_to_stop("sleep 6", "", ("INT", 2), || {});
}

#[test]
fn a_check_asked_to_stop_does_not_ask_the_health_url_any_more() {
    let at = TcpListener::bind("127.0.0.1:0")
        .and_then(|free| free.local_addr())
        .expect("a free port");
    let port = at.port();
    let run =
        format!("health = {{ http = \"http://127.0.0.1:{port}/healthz\", timeout_secs = 20 }}");
    a_check_asked_to_stop("sleep 2", &run, ("TERM", 15), || {
        healthy_on(at);
    });
}

/// Answers every request on `at` as a healthy app does, and says where that
/// is when the system picks the port.
fn healthy_on(at: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind(at).expect("the port");
    let at = listener.local_addr().expect("its address");
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            let _ = stream.read(&mut [0; 512]);
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n");
        }
    });
    at
}

/// What answers on the app's port may be another program, whose word was
/// taken for the health of an app that had failed to listen there.
#[test]
fn a_check_refuses_a_port_another_program_answers_on() {
    let port = healthy_on(SocketAddr::from(([127, 0, 0, 1], 0))).port();
    let dir = app(
        "echo $$ > pid\nsleep 5\nexit 1",
        &format!("health = {{ http = \"http://127.0.0.1:{port}/healthz\", timeout_secs = 5 }}"),
    );
    let out = erpc_run(dir.path(), &["--check"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("erpc");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains(&format!("port {port} is taken")), "{said}");
    assert!(!dir.path().join("pid").exists(), "the app was started");
}
