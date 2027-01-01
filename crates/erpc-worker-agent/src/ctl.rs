// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc-worker-agent ctl`: what erpc runs as root over SSH.
//!
//! It owns the worker's directory: it checks a release against the
//! digests its `release.json` states before the release may run, moves
//! `current` and `previous` with a rename each (so a reader sees one
//! release or the other, never neither), and holds `.lock` while it does,
//! so two deploys cannot interleave. Activation is: check, point `current`
//! at the release, have the agent restart the app, and wait for it to be
//! healthy; when it is not, point `current` back and restart again. The
//! releases past `keep_releases` are then removed, never `current` or
//! `previous`.
//!
//! Everything it prints is one JSON object on standard output, for erpc to
//! read, whose `ok` says whether it did what was asked.

use std::fs::File;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};

use std::os::unix::net::UnixStream;

use std::path::{Path, PathBuf};

use std::process::ExitCode;

use std::time::{Duration, Instant};

use erpc_worker::release::{self, Release};

use erpc_worker::server::{self, Launch, Reply, Status};

use serde_json::{Value, json};

use sha2::{Digest as _, Sha256};

use crate::Verb;

use crate::wafctl;

/// The biggest unlock read from standard input.
const MAX_UNLOCK: u64 = 256 * 1024;

/// What the health wait adds to the release's own timeout, for the app's
/// own start.
const SLACK: Duration = Duration::from_secs(5);

/// The most that is read of a worker's `wanted` file: its agent writes
/// `1` or `0` and a newline.
const MAX_WANTED: u64 = 8;

/// Where erpc stages a release's files before `install` moves them in.
const UPLOADS: &str = "/opt/erpc/uploads";

/// Runs one verb and prints its JSON answer.
pub(crate) fn run(id: &str, dir: &Path, socket: &Path, verb: &Verb) -> ExitCode {
    let answer = match verb {
        Verb::Setup {
            restart_agent,
            keep_agent,
        } => setup(
            id,
            dir,
            socket,
            Asked::from_flags(*restart_agent, *keep_agent),
            &Host::real(),
        ),
        Verb::Install { release } => locked(dir, || {
            install(id, dir, Path::new(UPLOADS), release, wanted_running)
        }),
        Verb::Remove => remove(id, dir),
        Verb::FirewallApply => crate::firewall::apply(id),
        Verb::FirewallConfirm => crate::firewall::confirm(),
        Verb::FirewallShow => crate::firewall::show().map(|mut shown| {
            shown["waf"] = wafctl::status(&wafctl::Host::server(), id);
            shown
        }),
        Verb::WafApply => locked(dir, || {
            wafctl::apply(&wafctl::Host::server(), id, &wafctl::config_on_stdin()?)
        }),
        Verb::WafRemove => locked(dir, || wafctl::remove(&wafctl::Host::server(), id)),
        Verb::Status => status(id, dir, socket),
        Verb::Unlock => unlock(socket),
        Verb::PatchSecrets => apply_patch(socket),
        Verb::Lock => forward(socket, r#"{"op":"lock"}"#),
        Verb::Start => forward(socket, r#"{"op":"start"}"#),
        Verb::Stop => forward(socket, r#"{"op":"stop"}"#),
        Verb::Restart => forward(socket, r#"{"op":"restart"}"#),
        Verb::Activate { release } => {
            locked(dir, || activate(dir, socket, release, wanted_running))
        }
        Verb::Rollback { to } => {
            locked(dir, || rollback(dir, socket, to.as_deref(), wanted_running))
        }
        Verb::Releases => releases(dir).map(|r| json!({ "ok": true, "releases": r })),
        Verb::BenchRpc => crate::bench::run(),
        Verb::BackupSetup { at } => crate::backup::setup(id, at),
        Verb::BackupRemove => crate::backup::remove(id),
        Verb::BackupStatus => Ok(crate::backup::status(id)),
        Verb::BackupNow => crate::backup::now(id),
        Verb::Services { redis, postgres } => crate::services::ensure(id, *redis, *postgres),
    };
    let body = answer.unwrap_or_else(|e| json!({ "ok": false, "error": e }));
    println!("{body}");
    // The answer is the JSON, `ok` included; exiting 0 whenever there is one
    // lets erpc read why a verb failed (ssh drops what a failed command
    // printed). A crash still exits otherwise.
    ExitCode::SUCCESS
}

/// Holds the worker's lock around `change`.
fn locked(dir: &Path, change: impl FnOnce() -> Result<Value, String>) -> Result<Value, String> {
    std::fs::create_dir_all(dir.join("releases"))
        .map_err(|e| format!("could not make {}: {e}", dir.display()))?;
    let lock = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join(".lock"))
        .map_err(|e| format!("could not open the lock: {e}"))?;
    lock.try_lock().map_err(|_| {
        "another erpc is changing this worker; try again when it is done".to_owned()
    })?;
    let result = change();
    let _ = lock.unlock();
    result
}

/// Sends one request line and reads the answer.
fn ask(socket: &Path, line: &[u8]) -> Result<Reply, String> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("the agent is not answering on {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(90)))
        .map_err(|e| e.to_string())?;
    stream.write_all(line).map_err(|e| e.to_string())?;
    if !line.ends_with(b"\n") {
        stream.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    let mut answer = String::new();
    BufReader::new(stream)
        .read_line(&mut answer)
        .map_err(|e| format!("could not read the agent's answer: {e}"))?;
    serde_json::from_str(&answer).map_err(|e| format!("the agent's answer is not JSON: {e}"))
}

fn forward(socket: &Path, line: &str) -> Result<Value, String> {
    let reply = ask(socket, line.as_bytes())?;
    serde_json::to_value(&reply).map_err(|e| e.to_string())
}

fn agent_status(socket: &Path) -> Result<Status, String> {
    ask(socket, br#"{"op":"status"}"#)?
        .status
        .ok_or_else(|| "the agent gave no status".to_owned())
}

/// The unlock request is read from standard input and passed on as it is:
/// it carries the key, so it is not parsed or copied here more than once,
/// and the buffer is wiped.
fn unlock(socket: &Path) -> Result<Value, String> {
    #[allow(clippy::cast_possible_truncation, reason = "256 KiB")]
    let line = crate::wiped::read(&mut std::io::stdin().lock(), MAX_UNLOCK as usize, false)
        .map_err(|e| format!("could not read standard input: {e}"))?
        .ok_or("the unlock on standard input is too long")?;
    let body = line.trim_ascii();
    if !body.starts_with(br#"{"op":"unlock""#) || body.contains(&b'\n') {
        return Err("standard input is not one unlock request".to_owned());
    }
    let reply = ask(socket, body)?;
    serde_json::to_value(&reply).map_err(|e| e.to_string())
}

/// Reads a `patch-secrets` request from standard input into one wiped buffer
/// and forwards it to the agent socket without parsing or retaining copies.
fn apply_patch(socket: &Path) -> Result<Value, String> {
    apply_patch_from(&mut std::io::stdin().lock(), socket)
}

fn apply_patch_from(from: &mut impl std::io::Read, socket: &Path) -> Result<Value, String> {
    #[allow(clippy::cast_possible_truncation, reason = "256 KiB")]
    let line = crate::wiped::read(from, MAX_UNLOCK as usize, false)
        .map_err(|e| format!("could not read standard input: {e}"))?
        .ok_or("the patch-secrets request on standard input is too long")?;
    let body = line.trim_ascii();
    if !body.starts_with(br#"{"op":"patch-secrets""#) || body.contains(&b'\n') {
        return Err("standard input is not one patch-secrets request".to_owned());
    }
    let reply = ask(socket, body)?;
    serde_json::to_value(&reply).map_err(|e| e.to_string())
}

/// The release a link points at, by id.
fn pointed(dir: &Path, link: &str) -> Option<String> {
    let target = std::fs::read_link(dir.join(link)).ok()?;
    let id = target.file_name()?.to_str()?.to_owned();
    release::is_id(&id).then_some(id)
}

/// Points `link` at `releases/<id>` in one rename.
fn point(dir: &Path, link: &str, id: &str) -> Result<(), String> {
    let tmp = dir.join(format!(".{link}.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(format!("releases/{id}"), &tmp)
        .and_then(|()| std::fs::rename(&tmp, dir.join(link)))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("could not point {link} at {id}: {e}")
        })
}

fn sha256(path: &Path) -> Result<String, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
    Ok(Sha256::digest(&bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use core::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        }))
}

mod lifecycle;
mod operations;
mod setup;

use lifecycle::{install, remove, status};
#[cfg(test)]
use operations::{AgentNext, differ, keep_from_needrestart, runs_another_agent};
use operations::{Asked, Host, copy_tree, prune, setup};
pub(crate) use operations::{INSTALLED, runs_installed, systemctl};
#[cfg(test)]
use setup::healthy;
pub(crate) use setup::kept_running;
use setup::{
    activate, checked, port_clash, release_ids, releases, restart, rollback, wanted_running,
};

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use erpc_worker::release::{FILE_NAME, Release, Shipped};
    use erpc_worker::server::{self, Health, LAUNCH_FILE, Launch, Reply, Status};
    use serde_json::Value;
    use sha2::{Digest as _, Sha256};

    use super::{Asked, Host};

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        Sha256::digest(bytes)
            .iter()
            .fold(String::with_capacity(64), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }

    /// A launch file whose app is probed on `port`, or not probed.
    fn launch_on(port: Option<u16>) -> Launch {
        Launch {
            format: server::LAUNCH_FORMAT,
            bin: "bot".to_owned(),
            args: Vec::new(),
            vars: std::collections::BTreeMap::new(),
            secrets: Vec::new(),
            pubkey: None,
            health: Health {
                http: port.map(|p| format!("http://127.0.0.1:{p}/healthz")),
                timeout_secs: 1,
            },
            keep_releases: 2,
        }
    }

    /// Another worker under `workers`, whose release in use is probed on
    /// `port`.
    fn neighbour(workers: &Path, name: &str, port: Option<u16>) {
        let dir = workers.join(name).join("current");
        std::fs::create_dir_all(&dir).expect("dir");
        let launch = serde_json::to_vec(&launch_on(port)).expect("json");
        std::fs::write(dir.join(LAUNCH_FILE), launch).expect("launch");
    }

    /// Every neighbour is kept running, or none is: what `wanted_running`
    /// tells `install`, `activate` and `rollback` on a server.
    fn running(_: &str) -> bool {
        true
    }
    fn stopped(_: &str) -> bool {
        false
    }

    /// Stages release `id` in `uploads/<worker>/<id>`, as erpc uploads one.
    fn stage(uploads: &Path, id: &str) {
        stage_on(uploads, id, None);
    }

    /// [`stage`], for a release probed on `port`.
    fn stage_on(uploads: &Path, id: &str, port: Option<u16>) {
        let dir = uploads.join("bot-default").join(id);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("bot"), b"the binary").expect("bin");
        std::fs::write(dir.join("config.jsonc"), b"{}").expect("file");
        let release = Release {
            format: erpc_worker::release::FORMAT,
            id: id.to_owned(),
            app: "bot".to_owned(),
            bin: "bot".to_owned(),
            target: "x86_64-unknown-linux-gnu".to_owned(),
            glibc: None,
            sha256: hex(b"the binary"),
            size: 10,
            built_at: "2026-10-29T12:00:00Z".to_owned(),
            source: None,
            manifest_sha256: hex(b"erpc.toml"),
            files: vec![Shipped {
                path: "config.jsonc".to_owned(),
                sha256: hex(b"{}"),
            }],
            erpc_version: "0.0.1".to_owned(),
        };
        std::fs::write(
            dir.join(FILE_NAME),
            serde_json::to_vec(&release).expect("json"),
        )
        .expect("release");
        std::fs::write(
            dir.join(LAUNCH_FILE),
            serde_json::to_vec(&launch_on(port)).expect("json"),
        )
        .expect("launch");
    }

    #[test]
    fn the_needrestart_rule_is_written_once_and_put_back_when_changed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let path = tmp.path().join("needrestart/conf.d/50-erpc-worker.conf");
        super::keep_from_needrestart(&path).expect("written");
        let wanted = erpc_worker::server::needrestart_conf();
        assert_eq!(std::fs::read_to_string(&path).expect("read"), wanted);
        // Left as it is when it is right, and put back when it is not.
        let before = std::fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("time");
        super::keep_from_needrestart(&path).expect("kept");
        let after = std::fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("time");
        assert_eq!(before, after, "not rewritten");
        std::fs::write(&path, "# emptied\n").expect("write");
        super::keep_from_needrestart(&path).expect("restored");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), wanted);
    }

    /// The child's side of the mode test: writes the rule where
    /// `ERPC_TEST_NEEDRESTART` says. Without it, it does nothing, which is
    /// how it runs among the other tests.
    #[test]
    fn needrestart_child() {
        let Some(path) = std::env::var_os("ERPC_TEST_NEEDRESTART") else {
            return;
        };
        super::keep_from_needrestart(Path::new(&path)).expect("written");
    }

    #[test]
    fn the_needrestart_rule_and_its_directory_are_readable_whatever_the_umask() {
        let tmp = tempfile::tempdir().expect("tmp");
        let path = tmp.path().join("needrestart/conf.d/50-erpc-worker.conf");
        // The umask is the whole process's, and the other tests write
        // files meanwhile: the rule is written by this test binary run
        // again, under a umask that leaves a new file or directory to its
        // owner alone.
        let status = std::process::Command::new("sh")
            .args(["-c", "umask 077 && exec \"$@\"", "sh"])
            .arg(std::env::current_exe().expect("this test binary"))
            .args(["--exact", "ctl::tests::needrestart_child", "--nocapture"])
            .env("ERPC_TEST_NEEDRESTART", &path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("the child");
        assert!(status.success(), "the child failed: {status}");
        let mode = |path: &Path| {
            let meta = std::fs::metadata(path).expect("there");
            meta.permissions().mode() & 0o7777
        };
        assert_eq!(mode(&path), 0o644);
        assert_eq!(mode(&tmp.path().join("needrestart/conf.d")), 0o755);
        assert_eq!(mode(&tmp.path().join("needrestart")), 0o755);
    }

    #[test]
    fn setup_tells_needrestart_before_it_touches_the_unit() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("workers/bot-default");
        let units = tmp.path().join("systemd");
        let rule = tmp.path().join("needrestart/conf.d/50-erpc-worker.conf");
        let socket = tmp.path().join("agent.sock");
        agent_saying(&socket, || status("stopped"));
        // What systemd was asked, and whether the rule was there by then.
        // The unit is not active, so it is started.
        let asked = std::cell::RefCell::new(Vec::new());
        let systemctl = |args: &[&str]| {
            asked.borrow_mut().push((args.join(" "), rule.exists()));
            if args.first() == Some(&"is-active") {
                Err("inactive".to_owned())
            } else {
                Ok(String::new())
            }
        };
        let host = Host {
            units: &units,
            needrestart: &rule,
            systemctl: &systemctl,
        };
        let setup =
            |host: &Host<'_>| super::setup("bot-default", &dir, &socket, Asked::IfChanged, host);

        // Nowhere to write the unit: the setup ends there, and the rule
        // is written already.
        let failed = setup(&host).expect_err("no unit");
        assert!(failed.contains("could not write"), "{failed}");
        assert_eq!(
            std::fs::read_to_string(&rule).expect("the rule"),
            server::needrestart_conf()
        );
        assert!(asked.borrow().is_empty(), "{asked:?}");

        // With it, the unit is written and its agent started, the rule
        // there before systemd is asked for anything.
        std::fs::remove_file(&rule).expect("removed");
        std::fs::create_dir(&units).expect("units");
        let answer = setup(&host).expect("set up");
        assert_eq!(answer["agent"], "started", "{answer}");
        assert_eq!(answer["unit"], "written", "{answer}");
        assert_eq!(answer["needrestart_error"], Value::Null, "{answer}");
        let unit = server::unit_name("bot-default");
        assert_eq!(
            std::fs::read_to_string(units.join(&unit)).expect("the unit"),
            server::unit("bot-default")
        );
        assert_eq!(
            *asked.borrow(),
            [
                ("daemon-reload".to_owned(), true),
                (format!("enable --quiet {unit}"), true),
                (format!("is-active {unit}"), true),
                (format!("start {unit}"), true),
            ]
        );

        // A rule that cannot be written is said, and stops nothing.
        let file = tmp.path().join("file");
        std::fs::write(&file, "").expect("a file");
        let under_a_file = file.join("conf.d/50-erpc-worker.conf");
        let answer = setup(&Host {
            needrestart: &under_a_file,
            ..host
        })
        .expect("set up all the same");
        let said = answer["needrestart_error"].as_str().expect("said");
        assert!(said.starts_with("could not write "), "{said}");
        assert_eq!(answer["unit"], "unchanged", "{answer}");
    }

    #[test]
    fn a_wanted_file_that_is_not_the_agents_counts_as_kept_running() {
        use rustix::fs::{CWD, Mode, mkfifoat};
        let tmp = tempfile::tempdir().expect("tmp");
        let wanted = tmp.path().join("wanted");
        // As the agent writes it, and before it was ever asked to run.
        assert!(!super::kept_running(&wanted), "never asked to run");
        std::fs::write(&wanted, "1\n").expect("write");
        assert!(super::kept_running(&wanted));
        std::fs::write(&wanted, "0\n").expect("write");
        assert!(!super::kept_running(&wanted));

        // What the worker's app can put there instead. Each would say
        // "stopped" to a reader that trusted it, or hold it; none is
        // followed, waited for or read past what the agent writes, and
        // each counts as kept running.
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::write(&elsewhere, "0\n").expect("write");
        std::fs::remove_file(&wanted).expect("removed");
        std::os::unix::fs::symlink(&elsewhere, &wanted).expect("link");
        assert!(super::kept_running(&wanted), "a link is not followed");

        // A FIFO nobody writes to: an open that waited would not return.
        std::fs::remove_file(&wanted).expect("removed");
        mkfifoat(CWD, &wanted, Mode::RUSR | Mode::WUSR).expect("fifo");
        let (tx, rx) = std::sync::mpsc::channel();
        let fifo = wanted.clone();
        std::thread::spawn(move || tx.send(super::kept_running(&fifo)));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(10)).ok(),
            Some(true),
            "a FIFO is not waited for"
        );

        std::fs::remove_file(&wanted).expect("removed");
        std::fs::write(&wanted, format!("0{}", "\n".repeat(4096))).expect("write");
        assert!(super::kept_running(&wanted), "more than the agent writes");
        std::fs::write(&wanted, "no\n").expect("write");
        assert!(super::kept_running(&wanted), "other words");
        std::fs::remove_file(&wanted).expect("removed");
        std::fs::create_dir(&wanted).expect("dir");
        assert!(super::kept_running(&wanted), "a directory");
    }

    #[test]
    fn a_release_on_a_running_neighbours_port_is_refused_by_name() {
        let tmp = tempfile::tempdir().expect("tmp");
        // A worker's release in use, as `current` points at it.
        let put = |worker: &str, port: Option<u16>| neighbour(tmp.path(), worker, port);
        put("api-default", Some(3000));
        put("quiet-default", None);
        // This worker's own earlier release is no neighbour.
        put("bot-default", Some(3005));
        let ours = tmp.path().join("bot-default");
        let clash = |port, runs: bool| super::port_clash(&ours, &launch_on(port), |_| runs);

        let refused = clash(Some(3000), true).expect("refused");
        assert_eq!(erpc_worker::server::taken_port(&refused), Some(3000));
        assert!(refused.contains("api-default"), "{refused}");
        // A neighbour that was stopped does not hold its port.
        assert_eq!(clash(Some(3000), false), None);
        assert_eq!(clash(Some(3001), true), None);
        assert_eq!(clash(Some(3005), true), None);
        // Without a health URL there is no port to compare.
        assert_eq!(clash(None, true), None);
    }

    const ONE: &str = "20261029T120000Z-1a2b3c4d";
    const TWO: &str = "20261029T130000Z-1a2b3c4d";
    const THREE: &str = "20261029T140000Z-1a2b3c4d";

    #[test]
    fn an_agent_that_runs_is_kept_when_asked_and_restarted_only_when_due() {
        use super::AgentNext::{self, Keep, Leave, Restart, Start};
        use super::Asked;
        // (active, restart asked, changed, keep asked): every row. Changed
        // is the unit's text, or the agent installed since this one
        // started.
        let rows = [
            // Not running: started, whatever else. It comes up locked, and
            // there is nothing to lose.
            (false, false, false, false, Start),
            (false, false, false, true, Start),
            (false, false, true, false, Start),
            (false, false, true, true, Start),
            (false, true, false, false, Start),
            (false, true, false, true, Start),
            (false, true, true, false, Start),
            (false, true, true, true, Start),
            // Running, and not asked to be kept: restarted when asked or
            // when what it runs from changed, else left.
            (true, false, false, false, Leave),
            (true, false, true, false, Restart),
            (true, true, false, false, Restart),
            (true, true, true, false, Restart),
            // Running, and asked to be kept: kept, whatever changed. The
            // two flags are not given together; keeping would win.
            (true, false, false, true, Keep),
            (true, false, true, true, Keep),
            (true, true, false, true, Keep),
            (true, true, true, true, Keep),
        ];
        for (active, restart, changed, keep, next) in rows {
            assert_eq!(
                AgentNext::of(active, Asked::from_flags(restart, keep), changed),
                next,
                "active {active}, restart {restart}, changed {changed}, keep {keep}"
            );
        }
        assert_eq!(
            [Start, Restart, Leave, Keep].map(AgentNext::as_str),
            ["started", "restarted", "running", "kept"]
        );
    }

    #[test]
    fn a_replaced_binary_is_another_file_than_the_one_that_runs() {
        let tmp = tempfile::tempdir().expect("tmp");
        let installed = tmp.path().join("agent");
        std::fs::write(&installed, b"the agent").expect("write");
        // What runs is what is installed, by this name or another.
        let running = tmp.path().join("running");
        std::fs::hard_link(&installed, &running).expect("link");
        assert_eq!(super::differ(&running, &installed), Some(false));
        // Installed again, as `install` does: a new file under the name,
        // and the one that runs is the old one.
        std::fs::remove_file(&installed).expect("remove");
        std::fs::write(&installed, b"the agent").expect("write");
        assert_eq!(super::differ(&running, &installed), Some(true));
        // What cannot be read says nothing, and restarts nothing.
        assert_eq!(super::differ(&tmp.path().join("gone"), &installed), None);
        assert_eq!(
            super::differ(Path::new("/proc/self/exe"), Path::new("/proc/self/exe")),
            Some(false)
        );

        // A unit's main process, as /proc has it: the file it runs,
        // against the one installed.
        let proc = tmp.path().join("proc");
        std::fs::create_dir_all(proc.join("4242")).expect("proc");
        std::fs::hard_link(&running, proc.join("4242/exe")).expect("link");
        assert_eq!(
            super::runs_installed(&proc, 4242, &installed),
            Some(false),
            "it runs the file from before"
        );
        assert_eq!(super::runs_installed(&proc, 4242, &running), Some(true));
        // No such process, and no main process at all.
        assert_eq!(super::runs_installed(&proc, 4243, &installed), None);
        assert_eq!(super::runs_installed(&proc, 0, &installed), None);
        // This process runs the file it runs from.
        assert_eq!(
            super::runs_installed(
                Path::new("/proc"),
                std::process::id(),
                Path::new(super::INSTALLED)
            ),
            Some(true)
        );
    }

    #[test]
    fn an_agent_is_another_only_where_its_unit_is_seen_to_run_another_file() {
        use std::cell::RefCell;
        // What systemd says the unit's main process is.
        let asked = RefCell::new(Vec::new());
        let another = |pid: Result<String, String>| {
            super::runs_another_agent("erpc-worker-bot-default.service", &|args: &[&str]| {
                asked.borrow_mut().push(args.join(" "));
                pid.clone()
            })
        };
        // This process: the file `ctl` runs from is the one it runs.
        assert!(!another(Ok(format!("{}\n", std::process::id()))));
        assert_eq!(
            asked.borrow().as_slice(),
            ["show --property=MainPID --value erpc-worker-bot-default.service"]
        );
        // A process of another program: another file than the agent.
        let mut other = std::process::Command::new("sleep")
            .arg("60")
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("another program");
        let pid = other.id().to_string();
        assert!(another(Ok(pid.clone())), "it runs another file");
        other.kill().expect("ended");
        other.wait().expect("gone");
        // What cannot be told is not "another": a process that is gone,
        // no main process, a systemd that does not answer or says
        // something that is no process.
        for untold in [
            Ok(pid),
            Ok("0".to_owned()),
            Ok(String::new()),
            Ok("n/a".to_owned()),
            Err("Failed to connect to bus".to_owned()),
        ] {
            assert!(!another(untold.clone()), "{untold:?}");
        }
    }

    #[test]
    fn a_release_whose_digests_match_is_installed_and_a_tampered_one_is_not_kept() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (dir, uploads) = (tmp.path().join("worker"), tmp.path().join("uploads"));
        stage(&uploads, ONE);
        let answer = super::install("bot-default", &dir, &uploads, ONE, running).expect("installs");
        assert_eq!(answer["installed"], true);
        assert!(dir.join("releases").join(ONE).join("bot").is_file());
        assert!(
            !uploads.join("bot-default").exists(),
            "the upload is cleared"
        );

        // The binary changed on the way: refused, and nothing is kept.
        stage(&uploads, TWO);
        std::fs::write(
            uploads.join("bot-default").join(TWO).join("bot"),
            b"another",
        )
        .expect("tamper");
        let refused =
            super::install("bot-default", &dir, &uploads, TWO, running).expect_err("refused");
        assert!(refused.contains("not the one that was built"), "{refused}");
        assert!(!dir.join("releases").join(TWO).exists());

        // A shipped file changed: refused the same way.
        stage(&uploads, THREE);
        std::fs::write(
            uploads.join("bot-default").join(THREE).join("config.jsonc"),
            b"{\"x\":1}",
        )
        .expect("tamper");
        let refused =
            super::install("bot-default", &dir, &uploads, THREE, running).expect_err("refused");
        assert!(refused.contains("config.jsonc"), "{refused}");
        assert!(!dir.join("releases").join(THREE).exists());
    }

    #[test]
    fn a_release_changed_after_it_was_installed_is_not_activated() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (dir, uploads) = (tmp.path().join("worker"), tmp.path().join("uploads"));
        stage(&uploads, ONE);
        super::install("bot-default", &dir, &uploads, ONE, running).expect("installs");
        std::fs::write(dir.join("releases").join(ONE).join("bot"), b"changed").expect("tamper");
        assert!(super::checked(&dir, ONE).is_err());
        assert!(
            super::checked(&dir, "../../etc").is_err(),
            "not a release id"
        );
    }

    #[test]
    fn pruning_never_removes_current_or_previous() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path();
        for id in [ONE, TWO, THREE] {
            std::fs::create_dir_all(dir.join("releases").join(id)).expect("dir");
        }
        // The two oldest are the live ones: neither goes, though only one
        // release is to be kept.
        super::point(dir, "current", ONE).expect("current");
        super::point(dir, "previous", TWO).expect("previous");
        let removed = super::prune(dir, 1).expect("prunes");
        assert!(removed.is_empty(), "{removed:?}");
        super::point(dir, "current", THREE).expect("current");
        let removed = super::prune(dir, 1).expect("prunes");
        assert_eq!(removed, [ONE]);
        assert_eq!(super::release_ids(dir).expect("ids"), [TWO, THREE]);
    }

    /// A status in `state`, with no app running.
    fn status(state: &str) -> Status {
        Status {
            state: state.to_owned(),
            healthy: false,
            wanted: true,
            key_held: true,
            held_pubkeys: Vec::new(),
            secrets_held: Vec::new(),
            release: None,
            pid: None,
            up_secs: None,
            restarts: 0,
            last_exit: None,
            reason: None,
        }
    }

    /// A stand-in agent on `socket`: every request is answered with the
    /// status `status` gives then.
    fn agent_saying(socket: &Path, status: impl Fn() -> Status + Send + 'static) {
        let listener = UnixListener::bind(socket).expect("bind");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut line = String::new();
                if BufReader::new(&stream).read_line(&mut line).is_err() {
                    continue;
                }
                let reply = Reply {
                    ok: true,
                    error: None,
                    status: Some(status()),
                };
                let _ = writeln!(stream, "{}", serde_json::to_string(&reply).expect("json"));
            }
        });
    }

    /// An agent on `socket` whose app never comes up healthy on `bad`, and
    /// is healthy on any other release `current` points at.
    fn fake_agent(socket: &Path, dir: &Path, bad: &'static str) {
        let dir = dir.to_owned();
        agent_saying(socket, move || {
            let release = super::pointed(&dir, "current");
            Status {
                healthy: release.as_deref() != Some(bad),
                release,
                pid: Some(1),
                up_secs: Some(1),
                ..status("running")
            }
        });
    }

    #[test]
    fn a_start_the_agent_refused_ends_the_health_wait_at_once() {
        let tmp = tempfile::tempdir().expect("tmp");
        let socket = tmp.path().join("agent.sock");
        let refused = server::port_taken(3000, None);
        let reason = std::sync::Arc::new(std::sync::Mutex::new(Some(refused.clone())));
        let said = std::sync::Arc::clone(&reason);
        agent_saying(&socket, move || Status {
            reason: said.lock().expect("reason").clone(),
            ..status("waiting")
        });
        // The agent's own words, long before the timeout: it tries again
        // only every minute, and the port is no freer then.
        let asked = Instant::now();
        let why = super::healthy(&socket, ONE, Duration::from_secs(10)).expect_err("refused");
        assert_eq!(why, refused);
        assert!(asked.elapsed() < Duration::from_secs(5), "not at once");
        // An app that ended and waits to be started again gives no reason:
        // that one is waited for.
        *reason.lock().expect("reason") = None;
        let why = super::healthy(&socket, ONE, Duration::from_secs(1)).expect_err("not healthy");
        assert!(why.contains("was not healthy within 1s"), "{why}");
    }

    /// A worker under `tmp` with `ONE` (probed on 3000) as `previous`,
    /// `TWO` (on 3001) as `current`, and `THREE` (on 3000) installed, all
    /// while its neighbour `api-default`, on 3000, was stopped.
    fn beside_a_neighbour_on_3000(tmp: &Path) -> std::path::PathBuf {
        let workers = tmp.join("workers");
        let (dir, uploads) = (workers.join("bot-default"), tmp.join("uploads"));
        neighbour(&workers, "api-default", Some(3000));
        for (id, port) in [(ONE, 3000), (TWO, 3001), (THREE, 3000)] {
            stage_on(&uploads, id, Some(port));
            super::install("bot-default", &dir, &uploads, id, stopped).expect("installs");
        }
        super::point(&dir, "current", TWO).expect("current");
        super::point(&dir, "previous", ONE).expect("previous");
        dir
    }

    #[test]
    fn a_release_on_a_running_neighbours_health_port_is_not_installed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let workers = tmp.path().join("workers");
        let (dir, uploads) = (workers.join("bot-default"), tmp.path().join("uploads"));
        let installed = dir.join("releases").join(ONE);
        neighbour(&workers, "api-default", Some(3000));
        stage_on(&uploads, ONE, Some(3000));
        let taken = server::port_taken(3000, Some("api-default"));

        // Refused by the neighbour's name, and the release is not kept.
        let refused =
            super::install("bot-default", &dir, &uploads, ONE, running).expect_err("refused");
        assert_eq!(refused, taken);
        assert!(!installed.exists(), "the release is not kept");

        // A neighbour that was stopped holds no port: installed.
        let answer = super::install("bot-default", &dir, &uploads, ONE, stopped).expect("installs");
        assert_eq!(answer["installed"], true);
        assert!(installed.join("bot").is_file());

        // Installed by a deploy that went no further, and the neighbour
        // runs again since: the next deploy is refused the same way.
        let refused =
            super::install("bot-default", &dir, &uploads, ONE, running).expect_err("refused");
        assert_eq!(refused, taken);
        let answer = super::install("bot-default", &dir, &uploads, ONE, stopped).expect("there");
        assert_eq!(answer["installed"], false);

        // An app without a health URL has no port to compare.
        stage_on(&uploads, TWO, None);
        super::install("bot-default", &dir, &uploads, TWO, running).expect("installs");
    }

    #[test]
    fn a_release_on_a_running_neighbours_health_port_is_not_activated() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = beside_a_neighbour_on_3000(tmp.path());
        // Nothing listens here yet: an agent asked to restart would fail
        // the call, so the refusal comes before anything is asked of it.
        let socket = tmp.path().join("agent.sock");
        let links = || {
            (
                super::pointed(&dir, "current"),
                super::pointed(&dir, "previous"),
            )
        };
        let as_it_was = (Some(TWO.to_owned()), Some(ONE.to_owned()));

        let answer = super::activate(&dir, &socket, THREE, running).expect("answers");
        assert_eq!(answer["ok"], false, "{answer}");
        assert_eq!(answer["unchanged"], true, "{answer}");
        assert_eq!(
            answer["error"],
            server::port_taken(3000, Some("api-default")),
            "{answer}"
        );
        assert_eq!(links(), as_it_was);

        // A neighbour that was stopped refuses nothing.
        fake_agent(&socket, &dir, ONE);
        let answer = super::activate(&dir, &socket, THREE, stopped).expect("answers");
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(links(), (Some(THREE.to_owned()), Some(TWO.to_owned())));
    }

    #[test]
    fn a_rollback_onto_a_running_neighbours_health_port_is_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = beside_a_neighbour_on_3000(tmp.path());
        let socket = tmp.path().join("agent.sock");
        let links = || {
            (
                super::pointed(&dir, "current"),
                super::pointed(&dir, "previous"),
            )
        };
        let as_it_was = (Some(TWO.to_owned()), Some(ONE.to_owned()));

        // To the previous release, and to one named: the neighbour was
        // given the port they are probed on since they ran.
        for to in [None, Some(THREE)] {
            let answer = super::rollback(&dir, &socket, to, running).expect("answers");
            assert_eq!(answer["ok"], false, "{answer}");
            assert_eq!(answer["unchanged"], true, "{answer}");
            assert_eq!(
                answer["error"],
                server::port_taken(3000, Some("api-default")),
                "{answer}"
            );
            assert_eq!(links(), as_it_was);
        }

        // A neighbour that was stopped refuses nothing.
        fake_agent(&socket, &dir, THREE);
        let answer = super::rollback(&dir, &socket, None, stopped).expect("answers");
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(links(), (Some(ONE.to_owned()), Some(TWO.to_owned())));
    }

    #[test]
    fn an_unhealthy_release_puts_both_links_back() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (dir, uploads) = (tmp.path().join("worker"), tmp.path().join("uploads"));
        for id in [ONE, TWO, THREE] {
            stage(&uploads, id);
            super::install("bot-default", &dir, &uploads, id, running).expect("installs");
        }
        super::point(&dir, "current", TWO).expect("current");
        super::point(&dir, "previous", ONE).expect("previous");
        let socket = tmp.path().join("agent.sock");
        fake_agent(&socket, &dir, THREE);
        let answer = super::activate(&dir, &socket, THREE, running).expect("answers");
        assert_eq!(answer["ok"], false, "{answer}");
        assert_eq!(answer["rolled_back"], true, "{answer}");
        assert_eq!(answer["running"], TWO, "{answer}");
        assert_eq!(super::pointed(&dir, "current").as_deref(), Some(TWO));
        assert_eq!(super::pointed(&dir, "previous").as_deref(), Some(ONE));
    }

    #[test]
    fn a_healthy_release_becomes_current_and_the_old_one_previous() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (dir, uploads) = (tmp.path().join("worker"), tmp.path().join("uploads"));
        for id in [ONE, TWO] {
            stage(&uploads, id);
            super::install("bot-default", &dir, &uploads, id, running).expect("installs");
        }
        super::point(&dir, "current", ONE).expect("current");
        let socket = tmp.path().join("agent.sock");
        fake_agent(&socket, &dir, THREE);
        let answer = super::activate(&dir, &socket, TWO, running).expect("answers");
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(super::pointed(&dir, "current").as_deref(), Some(TWO));
        assert_eq!(super::pointed(&dir, "previous").as_deref(), Some(ONE));
    }

    #[test]
    fn patch_secrets_forwards_single_wiped_line_and_refuses_other_shapes() {
        use std::os::unix::net::UnixListener;
        let tmp = tempfile::tempdir().expect("tmp");
        let socket = tmp.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut got = String::new();
            std::io::BufReader::new(&stream)
                .read_line(&mut got)
                .expect("read");
            stream
                .write_all(br#"{"ok":true,"error":null,"status":null}"#)
                .expect("write");
            stream.write_all(b"\n").expect("nl");
            got
        });
        let input = br#"{"op":"patch-secrets","set":{"ERPC_API_KEY":"k1"},"unset":[]}"#;
        let answer = super::apply_patch_from(&mut &input[..], &socket).expect("forwarded");
        assert_eq!(answer["ok"], true);
        let received = server.join().expect("server");
        assert_eq!(
            received.trim(),
            r#"{"op":"patch-secrets","set":{"ERPC_API_KEY":"k1"},"unset":[]}"#
        );

        assert!(
            super::apply_patch_from(&mut &br#"{"op":"unlock"}"#[..], &socket).is_err(),
            "wrong op refused"
        );
        assert!(
            super::apply_patch_from(
                &mut &b"{\"op\":\"patch-secrets\"}\n{\"op\":\"lock\"}"[..],
                &socket,
            )
            .is_err(),
            "two lines refused"
        );
    }
}
