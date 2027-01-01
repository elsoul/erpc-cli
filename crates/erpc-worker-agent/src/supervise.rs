// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc-worker-agent supervise`: the worker's unit process.
//!
//! It holds the trading key and the secrets in memory, and nowhere else:
//! the process is marked undumpable and its pages locked before anything
//! secret arrives, and every buffer that held a secret is wiped when it is
//! dropped. It starts the app from `current` with a cleared environment
//! (the release's settings, the secrets, nothing of its own) and the key
//! on the app's standard input, a pipe it writes the 64 bytes to and
//! closes. When the app ends it is started again after a pause that grows
//! with each quick failure. The app's health is probed the way `erpc
//! worker run --check` probes it.
//!
//! The socket takes one JSON request per connection from root only
//! ([`erpc_worker::server::Request`]) and answers with the worker's
//! status. Nothing it answers carries a secret.

use std::collections::BTreeMap;

use std::io::Write as _;

use std::os::unix::fs::PermissionsExt as _;

use std::os::unix::net::{UnixListener, UnixStream};

use std::path::{Path, PathBuf};

use std::process::{Child, Command, Stdio};

use std::sync::Arc;

use std::sync::atomic::{AtomicBool, Ordering};

use std::sync::mpsc::{Receiver, Sender, channel};

use std::time::{Duration, Instant};

use erpc_worker::server::{self, Launch, Reply, Request, Status};

use zeroize::Zeroizing;

/// The biggest request read: a key and a few secrets fit many times over.
const MAX_REQUEST: u64 = 1024 * 1024;

/// The pause before the first restart, and the longest one.
const FIRST_PAUSE: Duration = Duration::from_secs(1);

const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// How long the app must stay up for the pause to start over.
const STEADY: Duration = Duration::from_secs(300);

/// How long the app has to stop before it is killed.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Without a health URL, how long a start must stay up to be healthy.
const SETTLE: Duration = Duration::from_secs(5);

type Asked = (Request, Sender<Reply>);

/// A line in the agent's log, which `erpc worker logs` shows.
fn say(line: &str) {
    eprintln!("erpc-worker-agent: {line}");
    #[cfg(test)]
    tests::SAID.with_borrow_mut(|said| said.push(line.to_owned()));
}

/// Makes this process undumpable and locks its memory, before any secret
/// is in it. A failure to lock is said and survived: the unit forbids
/// swap as well.
fn harden() {
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        say(&format!("could not make the process undumpable: {e}"));
    }
    if let Err(e) =
        rustix::mm::mlockall(rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE)
    {
        say(&format!(
            "could not lock memory ({e}); the unit's MemorySwapMax=0 keeps it from swap"
        ));
    }
}

/// An app that is running.
struct Running {
    child: Child,
    release: String,
    started: Instant,
    health_url: Option<String>,
    healthy: bool,
    last_probe: Option<Instant>,
}

/// The worker.
struct Supervisor {
    dir: PathBuf,
    state_dir: PathBuf,
    secrets: BTreeMap<String, Zeroizing<String>>,
    keys: BTreeMap<String, Zeroizing<[u8; 64]>>,
    wanted: bool,
    running: Option<Running>,
    restarts: u32,
    last_exit: Option<String>,
    next_start: Option<Instant>,
    pause: Duration,
    reason: Option<String>,
}

fn parse_held_key(bytes: &[u8]) -> Result<(String, Zeroizing<[u8; 64]>), String> {
    let mut held = Zeroizing::new([0_u8; 64]);
    if bytes.len() != held.len() {
        return Err(format!("a key is 64 bytes, not {}", bytes.len()));
    }
    held.copy_from_slice(bytes);
    let pubkey = server::base58_pubkey(&held[32..]);
    Ok((pubkey, held))
}

/// Runs the worker until SIGTERM or SIGINT.
pub(crate) fn run(dir: &Path, socket: &Path, state_dir: &Path) -> Result<(), String> {
    harden();
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .map_err(|e| format!("could not take signal {signal}: {e}"))?;
    }
    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("could not make {}: {e}", state_dir.display()))?;
    let listener = listen(socket)?;
    let (tx, rx) = channel::<Asked>();
    std::thread::spawn(move || accept(&listener, &tx));

    let mut worker = Supervisor {
        dir: dir.to_owned(),
        state_dir: state_dir.to_owned(),
        secrets: BTreeMap::new(),
        keys: BTreeMap::new(),
        wanted: std::fs::read_to_string(server::wanted_file(state_dir))
            .is_ok_and(|w| w.trim() == "1"),
        running: None,
        restarts: 0,
        last_exit: None,
        next_start: None,
        pause: FIRST_PAUSE,
        reason: None,
    };
    say(&format!(
        "supervising {} (locked until erpc hands the key over; wanted: {})",
        dir.display(),
        worker.wanted
    ));
    while !stop.load(Ordering::Relaxed) {
        worker.serve(&rx);
        worker.tick();
    }
    say("stopping");
    worker.stop_app();
    let _ = std::fs::remove_file(socket);
    Ok(())
}

fn listen(socket: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not make {}: {e}", parent.display()))?;
    }
    // Left by an agent that was killed; nothing listens on it.
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket)
        .map_err(|e| format!("could not listen on {}: {e}", socket.display()))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("could not restrict {}: {e}", socket.display()))?;
    Ok(listener)
}

/// Takes connections, one request each, and hands them to the supervisor.
fn accept(listener: &UnixListener, tx: &Sender<Asked>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = answer(stream, &tx);
        });
    }
}

mod operations;
mod setup;

#[cfg(test)]
use operations::probe;
#[cfg(test)]
use setup::refused;
use setup::{answer, request};

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    thread_local! {
        /// What [`super::say`] said on this thread, which is one test's.
        pub(super) static SAID: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// A worker wanted running, with nothing unlocked and no release, in
    /// directories of its own.
    fn wanted_worker(root: &std::path::Path) -> super::Supervisor {
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        let mut worker = super::Supervisor {
            dir: root.join("worker"),
            state_dir,
            secrets: std::collections::BTreeMap::new(),
            keys: std::collections::BTreeMap::new(),
            wanted: false,
            running: None,
            restarts: 0,
            last_exit: None,
            next_start: None,
            pause: super::FIRST_PAUSE,
            reason: None,
        };
        worker.want(true);
        worker
    }

    #[test]
    fn a_lock_keeps_the_app_stopped_until_it_is_started_again() {
        use erpc_worker::server::Request;
        let tmp = tempfile::tempdir().expect("tmp");
        let mut worker = wanted_worker(tmp.path());
        let wanted = || std::fs::read_to_string(tmp.path().join("state/wanted")).expect("wanted");
        assert_eq!(wanted().trim(), "1");
        // A lock is a stop that also forgets. An app that needs no key or
        // secret is not locked out of starting, so only `wanted` keeps it
        // down: left set, the next tick started it again, and so did the
        // agent after a restart, which reads the same file.
        worker.handle(Request::Lock {}).expect("locked");
        assert!(!worker.wanted, "a locked worker is not wanted running");
        assert_eq!(wanted().trim(), "0", "and stays so after a restart");
        worker.tick();
        assert!(worker.running.is_none());
        assert!(worker.keys.is_empty() && worker.secrets.is_empty());
    }

    /// The agent writes the file and root's `ctl` reads a neighbour's. If
    /// the two named different files, or disagreed on what is written,
    /// `ctl` would see "never asked to run" for a worker that runs, and a
    /// release on that worker's port would no longer be refused by name.
    #[test]
    fn what_the_agent_records_of_wanted_is_what_ctl_reads_of_a_neighbour() {
        use erpc_worker::server::{self, Request};
        let tmp = tempfile::tempdir().expect("tmp");
        let state = tmp.path().join("state");
        let kept = || crate::ctl::kept_running(&server::wanted_file(&state));
        assert!(!kept(), "no agent has run here yet");
        let mut worker = wanted_worker(tmp.path());
        assert!(kept(), "asked to run");
        worker.handle(Request::Lock {}).expect("locked");
        assert!(!kept(), "locked, so stopped");
        worker.want(true);
        assert!(kept(), "and asked again");
        // The name on disk is part of what a running agent and a newer
        // `ctl` share across an upgrade.
        assert!(state.join("wanted").is_file());
    }

    #[test]
    fn an_app_whose_port_another_program_holds_is_not_started() {
        use std::os::unix::fs::PermissionsExt as _;

        use erpc_worker::server::{self, Health, Launch, Request};
        let tmp = tempfile::tempdir().expect("tmp");
        let mut worker = wanted_worker(tmp.path());
        let other = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = other.local_addr().expect("address").port();
        let url = format!("http://127.0.0.1:{port}/healthz");

        let release = worker.dir.join("releases/20261029T120000Z-1a2b3c4d");
        std::fs::create_dir_all(&release).expect("release");
        let app = release.join("app");
        std::fs::write(&app, "#!/bin/sh\nexec sleep 30\n").expect("app");
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let launch = Launch {
            format: server::LAUNCH_FORMAT,
            bin: "app".to_owned(),
            args: Vec::new(),
            vars: std::collections::BTreeMap::new(),
            secrets: Vec::new(),
            pubkey: None,
            health: Health {
                http: Some(url.clone()),
                timeout_secs: 5,
            },
            keep_releases: 2,
        };
        std::fs::write(
            release.join(server::LAUNCH_FILE),
            serde_json::to_vec(&launch).expect("json"),
        )
        .expect("launch");
        std::os::unix::fs::symlink(&release, worker.dir.join("current")).expect("current");

        // The other program would answer the probe, and the start would
        // be called healthy although the app could not listen.
        worker.tick();
        assert!(worker.running.is_none(), "not started");
        let status = worker.status();
        assert_eq!(status.state, "waiting");
        let refused = status.reason.expect("a reason");
        assert_eq!(server::taken_port(&refused), Some(port), "{refused}");

        // The log says so once, however often the start is tried again.
        let said = || {
            let all = SAID.with_borrow(Clone::clone);
            let not_starting = all.into_iter().filter(|line| line.contains(&refused));
            not_starting.collect::<Vec<_>>()
        };
        let line = format!("not starting 20261029T120000Z-1a2b3c4d: {refused}");
        let line = line.as_str();
        assert_eq!(said(), [line]);
        assert!(!worker.start_app(), "tried again");
        assert_eq!(worker.handle(Request::Start {}), Err(refused.clone()));
        assert_eq!(said(), [line]);

        // With the port free it starts when asked to. It is free a moment
        // after the listener is dropped: a program another test started
        // just then holds a copy of it until it runs.
        drop(other);
        let dropped = std::time::Instant::now();
        while server::listened_on(&url).is_some() {
            assert!(dropped.elapsed().as_secs() < 10, "the port stays taken");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        worker.handle(Request::Start {}).expect("started");
        assert!(worker.running.is_some());
        assert_eq!(worker.status().reason, None);
        worker.stop_app();

        // Taken again once the app has ended: that is news, and said. The
        // port's number was let go above, and until it is taken back here
        // the system may give it to anyone: a listener or a connection of
        // a test that runs beside this one. So it is waited for, as it
        // was waited to be free.
        let stopped = std::time::Instant::now();
        let other = loop {
            match std::net::TcpListener::bind(("127.0.0.1", port)) {
                Ok(listener) => break listener,
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
                    assert!(
                        stopped.elapsed().as_secs() < 10,
                        "the port stays another program's"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        };
        assert!(!worker.start_app(), "not started");
        assert_eq!(said(), [line, line]);
        drop(other);
    }

    #[test]
    fn only_root_is_answered() {
        let (mut ours, theirs) = UnixStream::pair().expect("pair");
        writeln!(ours, r#"{{"op":"status"}}"#).expect("write");
        let asked = super::request(&theirs);
        // The peer is this test process: not root in CI, root when run as
        // root (in a container, say).
        if rustix::process::geteuid().is_root() {
            assert!(asked.is_ok(), "{asked:?}");
        } else {
            let refused = asked.expect_err("refused");
            assert!(refused.contains("only root"), "{refused}");
        }
    }

    #[test]
    fn patch_secrets_preserves_key_and_other_secrets_without_logging_names_or_values() {
        use std::collections::BTreeMap;
        use std::time::{Duration, Instant};

        use erpc_worker::server::Request;
        use zeroize::Zeroizing;

        SAID.with_borrow_mut(Vec::clear);
        let tmp = tempfile::tempdir().expect("tmp");
        let mut worker = wanted_worker(tmp.path());
        worker
            .handle(Request::Unlock {
                secrets: BTreeMap::from([
                    (
                        "CUSTOM_SECRET".to_owned(),
                        Zeroizing::new("keep-me".to_owned()),
                    ),
                    (
                        "ERPC_API_KEY".to_owned(),
                        Zeroizing::new("old-rpc".to_owned()),
                    ),
                    (
                        "ERPC_AI_TOKEN".to_owned(),
                        Zeroizing::new("old-ai".to_owned()),
                    ),
                ]),
                key: Some(Zeroizing::new(vec![7_u8; 64])),
            })
            .expect("unlock");
        worker.reason = Some("locked".to_owned());
        worker.next_start = Some(Instant::now() + Duration::from_secs(30));

        worker
            .handle(Request::PatchSecrets {
                set: BTreeMap::from([(
                    "ERPC_API_KEY".to_owned(),
                    Zeroizing::new("fresh-rpc-secret".to_owned()),
                )]),
                unset: vec!["ERPC_AI_TOKEN".to_owned()],
                key: None,
            })
            .expect("patch-secrets");

        let expected_pk = erpc_worker::server::base58_pubkey(&[7_u8; 32]);
        assert_eq!(worker.keys.get(&expected_pk).map(|k| k[0]), Some(7));
        assert_eq!(worker.status().held_pubkeys, vec![expected_pk]);
        assert_eq!(worker.secrets.len(), 2);
        assert_eq!(
            worker.secrets.get("CUSTOM_SECRET"),
            Some(&Zeroizing::new("keep-me".to_owned()))
        );
        assert_eq!(
            worker.secrets.get("ERPC_API_KEY"),
            Some(&Zeroizing::new("fresh-rpc-secret".to_owned()))
        );
        assert!(!worker.secrets.contains_key("ERPC_AI_TOKEN"));
        assert_eq!(worker.reason, None);
        assert!(worker.next_start.is_none());

        let logs = SAID.with_borrow(Clone::clone);
        assert!(
            logs.iter()
                .any(|l| l == "patched secrets: key held, 2 secret(s)"),
            "{logs:?}"
        );
        for forbidden in [
            "CUSTOM_SECRET",
            "ERPC_API_KEY",
            "ERPC_AI_TOKEN",
            "fresh-rpc-secret",
        ] {
            assert!(
                logs.iter().all(|l| !l.contains(forbidden)),
                "log leaked {forbidden}: {logs:?}"
            );
        }
    }

    fn stage_and_run(
        worker: &mut super::Supervisor,
        id: &str,
        script: &str,
        vars: std::collections::BTreeMap<String, String>,
        secrets: Vec<String>,
        pubkey: Option<String>,
    ) -> String {
        use std::os::unix::fs::PermissionsExt as _;

        use erpc_worker::server::{self, Health, Launch};

        let dir = worker.dir.join("releases").join(id);
        std::fs::create_dir_all(&dir).expect("release dir");
        let app = dir.join("app");
        std::fs::write(&app, script).expect("script");
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let launch = Launch {
            format: server::LAUNCH_FORMAT,
            bin: "app".to_owned(),
            args: Vec::new(),
            vars,
            secrets,
            pubkey,
            health: Health {
                http: None,
                timeout_secs: 5,
            },
            keep_releases: 2,
        };
        std::fs::write(
            dir.join(server::LAUNCH_FILE),
            serde_json::to_vec(&launch).expect("json"),
        )
        .expect("write launch");
        let current = worker.dir.join("current");
        let _ = std::fs::remove_file(&current);
        std::os::unix::fs::symlink(&dir, &current).expect("current symlink");
        assert!(worker.start_app(), "{id} started");
        let mut child = worker.running.take().expect("running child").child;
        let _ = child.wait();
        std::fs::read_to_string(worker.state_dir.join("env.out")).expect("read env.out")
    }

    #[test]
    fn start_app_passes_only_launch_secrets_and_lets_launch_vars_override_retained_secrets() {
        use std::collections::BTreeMap;

        use erpc_worker::server::Request;
        use zeroize::Zeroizing;

        let tmp = tempfile::tempdir().expect("tmp");
        let mut worker = wanted_worker(tmp.path());
        worker
            .handle(Request::Unlock {
                secrets: BTreeMap::from([
                    (
                        "ERPC_API_KEY".to_owned(),
                        Zeroizing::new("minted-key".to_owned()),
                    ),
                    (
                        "SOLANA_RPC_ENDPOINT".to_owned(),
                        Zeroizing::new("https://edge.erpc.global/?api-key=minted-key".to_owned()),
                    ),
                    (
                        "ERPC_AI_TOKEN".to_owned(),
                        Zeroizing::new("retained-r1-ai".to_owned()),
                    ),
                    (
                        "SHARED_KEY".to_owned(),
                        Zeroizing::new("secret-value".to_owned()),
                    ),
                ]),
                key: None,
            })
            .expect("unlock");

        let dump_script = "#!/bin/sh\n\
            printf 'API=%s\\nRPC=%s\\nAI=%s\\nSHARED=%s\\n' \
            \"${ERPC_API_KEY:-NONE}\" \"${SOLANA_RPC_ENDPOINT:-NONE}\" \
            \"${ERPC_AI_TOKEN:-NONE}\" \"${SHARED_KEY:-NONE}\" \
            > \"$ERPC_WORKER_STATE_DIR/env.out\"\n\
            exit 0\n";

        let out_r2 = stage_and_run(
            &mut worker,
            "20261213T100000Z-22222222",
            dump_script,
            BTreeMap::from([
                (
                    "SOLANA_RPC_ENDPOINT".to_owned(),
                    "override-rpc-endpoint".to_owned(),
                ),
                ("SHARED_KEY".to_owned(), "var-wins".to_owned()),
            ]),
            vec!["ERPC_API_KEY".to_owned(), "SHARED_KEY".to_owned()],
            None,
        );
        assert_eq!(
            out_r2,
            "API=minted-key\nRPC=override-rpc-endpoint\nAI=NONE\nSHARED=var-wins\n"
        );

        let out_r1 = stage_and_run(
            &mut worker,
            "20261213T090000Z-11111111",
            dump_script,
            BTreeMap::new(),
            vec![
                "ERPC_AI_TOKEN".to_owned(),
                "ERPC_API_KEY".to_owned(),
                "SOLANA_RPC_ENDPOINT".to_owned(),
            ],
            None,
        );
        assert_eq!(
            out_r1,
            "API=minted-key\nRPC=https://edge.erpc.global/?api-key=minted-key\nAI=retained-r1-ai\nSHARED=NONE\n"
        );
    }

    #[test]
    fn patch_secrets_stages_key_by_pubkey_for_new_release_and_rollback_until_unlock_prunes() {
        use std::collections::BTreeMap;

        use erpc_worker::server::{self, Request};
        use zeroize::Zeroizing;

        let tmp = tempfile::tempdir().expect("tmp");
        let mut worker = wanted_worker(tmp.path());

        let mut key_a = vec![11_u8; 64];
        key_a[..32].fill(65); // 'A'
        let pk_a = server::base58_pubkey(&key_a[32..]);

        let mut key_b = vec![22_u8; 64];
        key_b[..32].fill(66); // 'B'
        let pk_b = server::base58_pubkey(&key_b[32..]);

        worker
            .handle(Request::Unlock {
                secrets: BTreeMap::from([(
                    "ERPC_AI_TOKEN".to_owned(),
                    Zeroizing::new("r1-ai".to_owned()),
                )]),
                key: Some(Zeroizing::new(key_a)),
            })
            .expect("unlock key A");

        // Stage Key B alongside Key A via PatchSecrets before activating R2.
        worker
            .handle(Request::PatchSecrets {
                set: BTreeMap::new(),
                unset: Vec::new(),
                key: Some(Zeroizing::new(key_b.clone())),
            })
            .expect("stage key B");
        assert_eq!(worker.keys.len(), 2);

        let key_script = "#!/bin/sh\n\
            seed=$(dd bs=1 count=1 2>/dev/null)\n\
            printf 'PK=%s\\nSEED=%s\\nAI=%s\\n' \
            \"${ERPC_WORKER_PUBKEY:-NONE}\" \"$seed\" \"${ERPC_AI_TOKEN:-NONE}\" \
            > \"$ERPC_WORKER_STATE_DIR/env.out\"\n\
            exit 0\n";

        // R2 requests Pubkey B (no AI secret): receives Key B ('B') and AI=NONE.
        let out_r2 = stage_and_run(
            &mut worker,
            "20261213T110000Z-33333333",
            key_script,
            BTreeMap::new(),
            Vec::new(),
            Some(pk_b.clone()),
        );
        assert_eq!(out_r2, format!("PK={pk_b}\nSEED=B\nAI=NONE\n"));

        // Rollback to R1 (Pubkey A + ERPC_AI_TOKEN): still receives Key A ('A') and r1-ai!
        let out_r1 = stage_and_run(
            &mut worker,
            "20261213T103000Z-22221111",
            key_script,
            BTreeMap::new(),
            vec!["ERPC_AI_TOKEN".to_owned()],
            Some(pk_a),
        );
        assert!(out_r1.ends_with("\nSEED=A\nAI=r1-ai\n"), "{out_r1}");

        // Post-activate Unlock with Key B prunes Key A and retired secrets.
        worker
            .handle(Request::Unlock {
                secrets: BTreeMap::new(),
                key: Some(Zeroizing::new(key_b)),
            })
            .expect("prune unlock");
        assert_eq!(worker.status().held_pubkeys, vec![pk_b]);
        assert!(worker.secrets.is_empty());
    }
}
