// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker build`: the app built for the servers it deploys to.
//!
//! The operator's machine is a Mac or another Linux; the servers are x86
//! Linux. `cargo zigbuild` cross-builds with zig as the linker, without
//! Docker, and for a glibc target pins the oldest glibc the binary may need
//! ([`GLIBC_FLOOR`]), so one build runs on every supported Ubuntu.
//!
//! `build.command` says how the app builds for this machine (`cargo build
//! --release`, as `run` uses it); the cross-build is the same command as
//! `cargo zigbuild … --target <triple>`. The binary's digest, the commit it
//! came from and the files shipped with it go into `release.json` beside
//! it ([`erpc_worker::release`]), which `deploy` carries to the server.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use erpc_worker::manifest::{Manifest, Target};
use erpc_worker::release::{self, Release, Shipped, Source};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::node::common::Say;
use crate::worker::{Dir, load};

/// The oldest glibc a `-gnu` build may need: Ubuntu 20.04's. Every Ubuntu
/// ERPC servers run is newer.
pub(crate) const GLIBC_FLOOR: &str = "2.31";

fn failed(message: impl Into<String>) -> CliError {
    CliError::new(Code::Failed, message)
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn could_not_read(path: &Path, error: &std::io::Error) -> CliError {
    let path = path.display();
    failed(t!("worker_build.could_not_read", path, error))
}

/// The bytes of the file at `path`.
fn read(path: &Path) -> Result<Vec<u8>, CliError> {
    std::fs::read(path).map_err(|e| could_not_read(path, &e))
}

fn sha256_file(path: &Path) -> Result<(String, u64), CliError> {
    let bytes = read(path)?;
    Ok((hex(&Sha256::digest(&bytes)), bytes.len() as u64))
}

/// A release built: its record and where the binary is.
pub(crate) struct Built {
    pub(crate) release: Release,
    pub(crate) binary: PathBuf,
    pub(crate) record: PathBuf,
    /// The binary as it was read, once: the bytes that were checked for
    /// the servers and hashed into the release. A deploy uploads these,
    /// so what was checked, what the record names and what is shipped
    /// cannot differ, whatever happens to the file meanwhile.
    pub(crate) bytes: Vec<u8>,
}

/// `erpc worker build`.
pub(crate) fn build(json: bool, dir: &Dir) -> Outcome {
    let say = Say { quiet: json };
    let built = match load(dir).and_then(|(path, m)| for_servers(&m, &path, &say)) {
        Ok(built) => built,
        Err(e) => return e.into(),
    };
    let r = &built.release;
    if json {
        crate::print_json(&json!({
            "release": r,
            "binary": built.binary,
            "record": built.record,
        }));
        return Outcome::Done(String::new());
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a size shown, not computed with"
    )]
    let mib = r.size as f64 / (1024.0 * 1024.0);
    let size = format!("{mib:.1} MiB");
    let (app, id, binary) = (&r.app, &r.id, built.binary.display());
    let built_line = t!("worker_build.built", app, id);
    let glibc = r
        .glibc
        .as_deref()
        .map_or_else(String::new, |glibc| t!("worker_build.glibc", glibc));
    let target = format!("{}{glibc}", r.target);
    let mut lines = vec![
        built_line.clone(),
        format!("  {}", t!("worker_build.binary_for", binary, target, size)),
        format!("  sha256 {}", r.sha256),
    ];
    let commit = |s: &Source| s.commit[..s.commit.len().min(12)].to_owned();
    match &r.source {
        Some(s) if s.dirty => lines.push(format!(
            "  {}",
            t!("worker_build.from_dirty", commit = commit(s))
        )),
        Some(s) => lines.push(format!("  {}", t!("worker_build.from", commit = commit(s)))),
        None => lines.push(format!("  {}", t!("worker_build.not_from_git"))),
    }
    lines.push(format!("  {}", built.record.display()));
    let source = match &r.source {
        Some(s) if s.dirty => t!("worker_build.dirty", commit = commit(s)),
        Some(s) => commit(s),
        None => t!("worker_build.not_from_git"),
    };
    let drawn = crate::cli::ui::Report::new().done(built_line).fields([
        (t!("worker_build.field.binary"), binary.to_string()),
        (t!("worker_build.field.target"), target),
        (t!("worker_build.field.size"), size),
        ("sha256".to_owned(), r.sha256.clone()),
        (t!("worker_build.field.source"), source),
        (
            t!("worker_build.field.record"),
            built.record.display().to_string(),
        ),
    ]);
    Outcome::Done(drawn.or_plain(lines.join("\n")))
}

/// The app's directory, from the path of its erpc.toml: the file's
/// directory, or `.` for one given with none (`--dir erpc.toml`), whose
/// parent is the empty path, where no program can be started.
pub(crate) fn app_root(manifest_path: &Path) -> PathBuf {
    match manifest_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_owned(),
        _ => PathBuf::from("."),
    }
}

/// Builds the app at `manifest_path` for its servers and writes its
/// `release.json`.
pub(crate) fn for_servers(
    m: &Manifest,
    manifest_path: &Path,
    say: &Say,
) -> Result<Built, CliError> {
    let root = app_root(manifest_path);
    let triple = m.build.target.triple();
    let files = shipped(m, &root)?;
    let (binary, glibc, bytes) = binary_for_servers(m, &root, say)?;
    let (sha256, size) = (hex(&Sha256::digest(&bytes)), bytes.len() as u64);
    let (manifest_sha256, _) = sha256_file(manifest_path)?;
    let built_at = erpc_ops::run::utc_now();
    let release = Release {
        format: release::FORMAT,
        id: release::id(&built_at, &sha256),
        app: m.name.clone(),
        bin: m.bin().to_owned(),
        target: triple.to_owned(),
        glibc,
        sha256,
        size,
        built_at,
        source: source(&root),
        manifest_sha256,
        files,
        erpc_version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    // Beside the binary cargo built; a prebuilt binary's directory is the
    // operator's, so its record goes with erpc's own build output.
    let record_name = format!("{}.{}", m.bin(), release::FILE_NAME);
    let record = if m.build.prebuilt.is_some() {
        let dir = target_dir(&root).join("erpc");
        std::fs::create_dir_all(&dir).map_err(|e| {
            let path = dir.display();
            failed(t!("worker_build.could_not_write", path, error = e))
        })?;
        dir.join(record_name)
    } else {
        binary.with_file_name(record_name)
    };
    let text = serde_json::to_string_pretty(&release).map_err(|e| failed(e.to_string()))?;
    std::fs::write(&record, format!("{text}\n")).map_err(|e| {
        let path = record.display();
        failed(t!("worker_build.could_not_write", path, error = e))
    })?;
    Ok(Built {
        release,
        binary,
        record,
        bytes,
    })
}

/// The app's binary for its servers, built or taken as it is: where it
/// is, the glibc it needs, and its bytes. The file is read once: what is
/// checked here is what is hashed and what a deploy uploads.
fn binary_for_servers(
    m: &Manifest,
    root: &Path,
    say: &Say,
) -> Result<(PathBuf, Option<String>, Vec<u8>), CliError> {
    let triple = m.build.target.triple();
    match way(m, root, Probe::Toolchain).map_err(first_lacking)? {
        Way::Prebuilt(path) => {
            let (binary, elf, bytes) = prebuilt(m, root, &path, say)?;
            Ok((binary, elf.glibc(), bytes))
        }
        Way::Cross => {
            let glibc = is_gnu(m.build.target).then(|| GLIBC_FLOOR.to_owned());
            let zig_target = glibc
                .as_deref()
                .map_or_else(|| triple.to_owned(), |g| format!("{triple}.{g}"));
            let binary = cargo(m, root, "zigbuild", &zig_target, say)?;
            let bytes = read(&binary)?;
            Ok((binary, glibc, bytes))
        }
        Way::Native => {
            let binary = cargo(m, root, "build", triple, say)?;
            let bytes = read(&binary)?;
            // Linked against this machine's glibc, not the floor the
            // cross-build pins: what it needs is read from the binary.
            let glibc = fit(&bytes, &binary, m.build.target)?.glibc();
            say.line(&match &glibc {
                Some(glibc) => t!("worker_build.native", glibc, floor = GLIBC_FLOOR),
                None => t!("worker_build.native_no_glibc"),
            });
            Ok((binary, glibc, bytes))
        }
    }
}

/// How the binary for the servers comes to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Way {
    /// `build.prebuilt`: built already, by any toolchain; shipped as it is.
    Prebuilt(String),
    /// `cargo zigbuild`: from any machine, for the oldest glibc the servers
    /// may run ([`GLIBC_FLOOR`]).
    Cross,
    /// `cargo build` on a Linux machine of the servers' kind, when the
    /// cross-build's tools are not installed: nothing to install, and the
    /// binary needs the glibc it was linked against.
    Native,
}

/// The way this machine builds `m` for its servers, or what it lacks for
/// any, each with what installs it.
pub(crate) fn way(m: &Manifest, root: &Path, probe: Probe) -> Result<Way, Vec<(String, String)>> {
    if let Some(path) = &m.build.prebuilt {
        return Ok(Way::Prebuilt(path.clone()));
    }
    let search = search_path();
    let mut lacking = Vec::new();
    if !on_path("cargo", &search) {
        lacking.push((
            t!("worker_build.no_cargo"),
            t!("worker_build.no_cargo_hint"),
        ));
        return Err(lacking);
    }
    // The Rust that would build the app, whichever way it is built: none
    // that runs, or one older than the app asks for, and cargo refuses the
    // build, which for a deploy is after the server was bought.
    if probe == Probe::Toolchain {
        let (rustc, named) = compiler();
        lacking.extend(rust_lacking(
            rust_here(root, &rustc),
            rust_needed(root),
            named,
        ));
    }
    let (zig, zigbuild) = (on_path("zig", &search), on_path("cargo-zigbuild", &search));
    if !(zig && zigbuild)
        && builds_natively(m.build.target, std::env::consts::OS, std::env::consts::ARCH)
    {
        return if lacking.is_empty() {
            Ok(Way::Native)
        } else {
            Err(lacking)
        };
    }
    if !zig {
        lacking.push((t!("worker_build.no_zig"), t!("worker_build.no_zig_hint")));
    }
    if !zigbuild {
        lacking.push((
            t!("worker_build.no_zigbuild"),
            t!("worker_build.no_zigbuild_hint"),
        ));
    }
    let triple = m.build.target.triple();
    // Without rustup the toolchain is the operator's own; cargo says what
    // is missing then.
    if probe == Probe::Toolchain
        && let Ok(out) = Command::new("rustup")
            .args(["target", "list", "--installed"])
            .current_dir(root)
            .stdin(Stdio::null())
            .output()
    {
        let installed = String::from_utf8_lossy(&out.stdout);
        if out.status.success() && !installed.lines().any(|l| l.trim() == triple) {
            lacking.push((
                t!("worker_build.no_std", triple),
                t!("worker_build.no_std_hint", triple),
            ));
        }
    }
    if lacking.is_empty() {
        Ok(Way::Cross)
    } else {
        Err(lacking)
    }
}

mod cargo_probe;
mod prebuilt;
#[cfg(test)]
mod tests;

pub(crate) use cargo_probe::{Probe, missing_tools};
use cargo_probe::{cargo, is_gnu, on_path, search_path, shipped, source, target_dir};
#[cfg(test)]
use cargo_probe::{cargo_build_args, failure_hint, warnings, warnings_line};
pub(crate) use prebuilt::prebuilt_here;
use prebuilt::{
    builds_natively, compiler, first_lacking, fit, prebuilt, rust_here, rust_lacking, rust_needed,
};
#[cfg(test)]
use prebuilt::{older, prebuilt_read, rust_version_of};
