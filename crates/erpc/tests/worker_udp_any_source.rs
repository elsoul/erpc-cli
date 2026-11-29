// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker deploy --udp-any-source` without `--udp`: for an
//! environment kept in `erpc.toml`, or none, refused as clap refused it
//! when the flag required `--udp`, word for word and with its exit status;
//! for one kept in the ERPC account, past clap, to what a deploy there
//! refuses. Nothing is reached either way.

use std::path::Path;
use std::process::{Command, Output, Stdio};

/// `erpc` run with `args` and nothing of this machine: an empty home,
/// no PATH to run anything from, no terminal.
fn erpc(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_erpc"));
    command.env_clear().env("ERPC_HOME", home).env("PATH", home);
    if let Some(root) = std::env::var_os("SYSTEMROOT") {
        command.env("SYSTEMROOT", root);
    }
    command.args(args).stdin(Stdio::null()).output()
}

/// An app directory under `root` named `name`, its erpc.toml's
/// environment prod as `env`.
fn app(root: &Path, name: &str, env: &str) -> std::io::Result<String> {
    let dir = root.join(name);
    std::fs::create_dir(&dir)?;
    std::fs::write(
        dir.join("erpc.toml"),
        format!("name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[env.prod]\n{env}\n"),
    )?;
    Ok(dir.to_string_lossy().into_owned())
}

/// What clap says when `--udp` is missing, `usage` the rest of the usage
/// line after `erpc worker deploy`; clap names the command by the file it
/// was run from.
fn clap_refusal(usage: &str) -> String {
    let bin = Path::new(env!("CARGO_BIN_EXE_erpc"))
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    format!(
        "error: the following required arguments were not provided:\n  --udp\n\n\
         Usage: {bin} worker deploy {usage}\n\nFor more information, try '--help'.\n"
    )
}

/// The same, as `--json` gives it.
const CLAP_REFUSAL_JSON: &str = "{\"error\":{\"code\":\"usage\",\"exit\":2,\
    \"hint\":\"add --help to the command to see what it takes\",\
    \"message\":\"the following required arguments were not provided:\"}}\n";

#[test]
fn udp_any_source_without_udp_is_refused_as_clap_refused_it_outside_the_account() {
    let home = tempfile::tempdir().expect("a directory");
    let apps = tempfile::tempdir().expect("a directory");
    let in_toml = app(apps.path(), "toml", "host = \"203.0.113.10\"").expect("an app");
    let kept = app(apps.path(), "kept", "account = true").expect("an app");
    let none = apps.path().join("none");
    std::fs::create_dir(&none).expect("a directory");
    let none = none.to_str().expect("a path").to_owned();
    let deploy = |dir: &str, more: &[&str]| {
        let mut args = vec!["worker", "deploy", "--udp-any-source"];
        args.extend_from_slice(more);
        args.extend_from_slice(&["--env", "prod", "--dir", dir]);
        args.iter()
            .map(|a| (*a).to_owned())
            .collect::<Vec<String>>()
    };
    let run = |args: &[String]| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        erpc(home.path(), &args).expect("erpc runs")
    };
    let plain = "--udp --udp-any-source --env <NAME> --dir <DIR> [APP]";
    let with_port = "--udp --udp-any-source --udp-port <PORT> --env <NAME> --dir <DIR> [APP]";
    for (dir, more, usage) in [
        // An environment erpc.toml keeps, and a directory with no erpc.toml.
        (&in_toml, &[][..], plain),
        (&none, &[][..], plain),
        // Another UDP option still needs --udp, kept in the account or not.
        (&in_toml, &["--udp-port", "20000"][..], with_port),
        (&kept, &["--udp-port", "20000"][..], with_port),
    ] {
        let args = deploy(dir, more);
        let out = run(&args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert_eq!(stderr, clap_refusal(usage), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        // With --json: clap's first line, in the object every failure is.
        let mut json = vec!["--json".to_owned()];
        json.extend(args.iter().cloned());
        let out = run(&json);
        assert_eq!(out.status.code(), Some(2), "{json:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            CLAP_REFUSAL_JSON,
            "{json:?}"
        );
    }
}

#[test]
fn udp_any_source_without_udp_gets_past_clap_for_an_environment_kept_in_the_account() {
    let home = tempfile::tempdir().expect("a directory");
    let apps = tempfile::tempdir().expect("a directory");
    let kept = app(apps.path(), "kept", "account = true").expect("an app");
    let before = std::fs::read_to_string(Path::new(&kept).join("erpc.toml")).expect("read");
    // --host beside it is refused before the account or the server is
    // reached: what stops it is the deploy there, not clap.
    let out = erpc(
        home.path(),
        &[
            "--json",
            "worker",
            "deploy",
            "--udp-any-source",
            "--host",
            "203.0.113.20",
            "--env",
            "prod",
            "--dir",
            &kept,
        ],
    )
    .expect("erpc runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("\"code\":\"failed\"")
            && stdout.contains("environment prod is kept in the ERPC account"),
        "{stdout}"
    );
    assert!(!stdout.contains("required arguments"), "{stdout}");
    assert_eq!(
        std::fs::read_to_string(Path::new(&kept).join("erpc.toml")).expect("read"),
        before
    );
}
