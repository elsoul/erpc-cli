// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::prebuilt::prebuilt_read;
use super::*;

/// Runs `cargo <subcommand> … --target <target>` for the app and returns
/// the binary it built. cargo's own lines (compiling, the app's warnings)
/// are kept in a log beside the build, not shown: they are the app's, and
/// read as erpc's trouble. A failed build shows them on stderr, with
/// --json too, since they say what to fix. At a terminal the build is a
/// spinner with tips while cargo runs ([`crate::worker::tips`]).
pub(super) fn cargo(
    m: &Manifest,
    root: &Path,
    subcommand: &str,
    target: &str,
    say: &Say,
) -> Result<PathBuf, CliError> {
    let rest = cargo_build_args(m)?;
    let triple = m.build.target.triple();
    let args = rest.join(" ");
    let building =
        crate::worker::tips::busy(say, t!("worker_build.building", subcommand, target, args));
    let out = Command::new("cargo")
        .arg(subcommand)
        .args(&rest)
        .args(["--target", target])
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| failed(t!("worker_build.could_not_run", subcommand, error = e)))?;
    drop(building);
    let log = target_dir(root).join(BUILD_LOG);
    let mut text = out.stdout;
    text.extend_from_slice(&out.stderr);
    let kept = std::fs::create_dir_all(target_dir(root)).and_then(|()| std::fs::write(&log, &text));
    if !out.status.success() {
        // Above a deploy's spinner, which may still wait for the server.
        let cargo_said = String::from_utf8_lossy(&out.stderr);
        crate::worker::tips::above(|| eprint!("{cargo_said}"));
        let status = out.status;
        let e = failed(t!("worker_build.failed", triple, status));
        return Err(match failure_hint(kept.is_ok(), &log) {
            Some(hint) => e.hint(hint),
            None => e,
        });
    }
    let count = warnings(&String::from_utf8_lossy(&text));
    if let Some(line) = warnings_line(count, &log, kept.as_ref().err()) {
        say.line(&line);
    }
    let profile = if rest.iter().any(|a| a == "--release" || a == "-r") {
        "release"
    } else {
        "debug"
    };
    let binary = target_dir(root).join(triple).join(profile).join(m.bin());
    if !binary.is_file() {
        let bin = binary.display();
        return Err(
            failed(t!("worker_build.no_binary", bin)).hint(t!("worker_build.no_binary_hint"))
        );
    }
    Ok(binary)
}

pub(super) const fn is_gnu(target: Target) -> bool {
    matches!(target, Target::X86_64Gnu | Target::Aarch64Gnu)
}

/// The arguments after `cargo build` in `build.command`, which the
/// cross-build passes to `cargo zigbuild`. A `--target` there is refused:
/// the target is `build.target`'s.
pub(super) fn cargo_build_args(m: &Manifest) -> Result<Vec<String>, CliError> {
    let command = &m.build.command;
    match command.as_slice() {
        [cargo, build, rest @ ..] if cargo == "cargo" && build == "build" => {
            if rest
                .iter()
                .any(|a| a == "--target" || a.starts_with("--target="))
            {
                return Err(failed(t!("worker_build.command_has_target")));
            }
            Ok(rest.to_vec())
        }
        _ => {
            let command = command.join(" ");
            Err(failed(t!("worker_build.not_cargo", command)))
        }
    }
}

/// How far [`missing_tools`] may go to find out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Look only: nothing is run. For `check`, which `erpc ai` runs
    /// without asking, in a directory that may be anyone's: `cargo` and
    /// `rustup` read the directory they run in (`.cargo/config.toml`,
    /// `rust-toolchain.toml`), and an alias there runs whatever it names.
    Look,
    /// Also ask, in the app's directory, `rustc` which Rust would build
    /// the app, and `rustup` whether the target's standard library is
    /// installed. For a build (a deploy's, before it buys anything), which
    /// runs cargo there anyway.
    Toolchain,
}

/// Everything this machine lacks to build `m` for its servers, each with
/// what installs it: all of them at once, so that a deploy can say so
/// before anything is bought, and `check` before a deploy. Nothing when
/// this is a Linux machine of the servers' kind, which builds the app
/// with cargo alone.
///
/// An app built already (`build.prebuilt`) needs no tool, and its binary
/// has to be one a server runs: it is read here as the build reads it
/// ([`prebuilt_read`]), so that a script, a binary for another system or
/// one cut short stops a deploy before a server is bought for it, not
/// after.
///
/// `cargo`, `zig` and `cargo-zigbuild` are looked for on `PATH` (and in
/// cargo's own `bin`), not run; a prebuilt binary is read, not run.
pub(crate) fn missing_tools(m: &Manifest, root: &Path, probe: Probe) -> Vec<(String, String)> {
    match way(m, root, probe) {
        Ok(Way::Prebuilt(path)) => prebuilt_read(m, root, &path)
            .err()
            .map(|e| (e.message, e.hint.unwrap_or_default()))
            .into_iter()
            .collect(),
        Ok(_) => Vec::new(),
        Err(lacking) => lacking,
    }
}

/// The directories a program is looked for in: `PATH`, then cargo's
/// `bin` (`$CARGO_HOME/bin`, else `~/.cargo/bin`), where cargo finds its
/// subcommands too.
pub(super) fn search_path() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
    dirs.extend(cargo_home.map(|c| c.join("bin")));
    dirs
}

/// Whether `program` is an executable file in one of `dirs`. Nothing is
/// run to find out.
pub(super) fn on_path(program: &str, dirs: &[PathBuf]) -> bool {
    let names: &[String] = &if cfg!(windows) {
        vec![
            format!("{program}.exe"),
            format!("{program}.cmd"),
            program.to_owned(),
        ]
    } else {
        vec![program.to_owned()]
    };
    dirs.iter()
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .any(|candidate| is_executable(&candidate))
}

#[cfg(unix)]
pub(super) fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
pub(super) fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// Where cargo's output from the last build is kept, in the target
/// directory.
pub(super) const BUILD_LOG: &str = "erpc-build.log";

/// The hint on a failed build: where its full output is, when it was kept.
pub(super) fn failure_hint(kept: bool, log: &Path) -> Option<String> {
    kept.then(|| t!("worker_build.log_hint", path = log.display()))
}

/// The line after a build that succeeded with warnings: how many, and
/// where they are, or why they could not be kept. None without warnings.
pub(super) fn warnings_line(
    count: usize,
    log: &Path,
    unkept: Option<&std::io::Error>,
) -> Option<String> {
    let path = log.display();
    (count > 0).then(|| match unkept {
        None => t!("worker_build.warnings", count, path),
        Some(error) => t!("worker_build.warnings_no_log", count, path, error),
    })
}

/// How many warnings cargo's output holds: its own count per crate, else
/// the warnings themselves. A manifest's warnings are cargo's about
/// Cargo.toml, not the code's, and are left out.
pub(super) fn warnings(output: &str) -> usize {
    // cargo's summary per crate and target: "warning: `bot` (bin "bot")
    // generated 6 warnings (2 duplicates)". The duplicates are counted in
    // another summary already; a manifest's are about Cargo.toml.
    let summaries: Vec<&str> = output
        .lines()
        .filter(|l| l.starts_with("warning: `") && l.contains(" generated "))
        .collect();
    if summaries.is_empty() {
        return output.lines().filter(|l| l.starts_with("warning:")).count();
    }
    summaries
        .iter()
        .filter(|l| !l.contains(" (manifest) "))
        .filter_map(|l| {
            let (_, after) = l.split_once(" generated ")?;
            let count: usize = after.split_whitespace().next()?.parse().ok()?;
            let duplicates = after
                .split_once('(')
                .and_then(|(_, d)| d.split_whitespace().next()?.parse::<usize>().ok())
                .filter(|_| after.contains(" duplicate"))
                .unwrap_or(0);
            Some(count.saturating_sub(duplicates))
        })
        .sum()
}

pub(super) fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || root.join("target"),
        |d| {
            let d = PathBuf::from(d);
            if d.is_absolute() { d } else { root.join(d) }
        },
    )
}

/// The files `run.files` names, with their digests; a missing one is an
/// error now rather than a release without it.
pub(super) fn shipped(m: &Manifest, root: &Path) -> Result<Vec<Shipped>, CliError> {
    m.run
        .files
        .iter()
        .map(|path| {
            let full = root.join(path);
            if !full.is_file() {
                let full = full.display();
                return Err(failed(t!("worker_build.not_a_file", path, full)));
            }
            Ok(Shipped {
                path: path.clone(),
                sha256: sha256_file(&full)?.0,
            })
        })
        .collect()
}

/// The commit checked out at `root`, and whether there are changes, when
/// `root` is in a git repository.
pub(super) fn source(root: &Path) -> Option<Source> {
    let vcs = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    let commit = vcs(&["rev-parse", "HEAD"]).filter(|c| c.len() >= 40)?;
    let dirty = vcs(&["status", "--porcelain"]).is_none_or(|s| !s.is_empty());
    Some(Source { commit, dirty })
}
