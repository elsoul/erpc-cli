// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::cargo_probe::is_gnu;
use super::*;

/// What the Rust that would build the app lacks: the compiler not running
/// there at all (`have` is `None`), or older than the app asks for
/// (`need`). `named` is the variable that named the compiler, when one did
/// ([`compiler`]): what to do is then about that variable, not rustup.
pub(super) fn rust_lacking(
    have: Option<String>,
    need: Option<String>,
    named: Option<&str>,
) -> Option<(String, String)> {
    let Some(have) = have else {
        return Some(match named {
            Some(var) => (
                t!("worker_build.no_rustc_named", var),
                t!("worker_build.no_rustc_named_hint", var),
            ),
            None => (
                t!("worker_build.no_rustc"),
                t!("worker_build.no_rustc_hint"),
            ),
        });
    };
    let need = need.filter(|need| older(&have, need))?;
    let hint = match named {
        Some(var) => t!("worker_build.old_rust_named_hint", var, need),
        None => t!("worker_build.old_rust_hint", need),
    };
    Some((t!("worker_build.old_rust", have, need), hint))
}

/// The Rust the app at `root` says it needs: `package.rust-version` in its
/// `Cargo.toml`, or, where that is `{ workspace = true }`, the workspace's
/// (`workspace.package.rust-version`), in that file or the first
/// `Cargo.toml` above it that has a `[workspace]`.
pub(super) fn rust_needed(root: &Path) -> Option<String> {
    // Walked up from the app's absolute path: a relative one (`--dir .` in
    // a workspace's member) has no parent to walk to.
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_owned());
    let read = |dir: &Path| -> Option<toml::Table> {
        std::fs::read_to_string(dir.join("Cargo.toml"))
            .ok()?
            .parse()
            .ok()
    };
    let cargo = read(&root)?;
    let declared = cargo.get("package")?.get("rust-version")?;
    if let Some(version) = declared.as_str() {
        return Some(version.to_owned());
    }
    if declared.get("workspace").and_then(toml::Value::as_bool) != Some(true) {
        return None;
    }
    let workspace = std::iter::once(cargo)
        .chain(root.ancestors().skip(1).filter_map(read))
        .find_map(|table| table.get("workspace").cloned())?;
    workspace
        .get("package")?
        .get("rust-version")?
        .as_str()
        .map(str::to_owned)
}

/// The compiler cargo builds with, as cargo picks it from the
/// environment: the one `RUSTC` names, else `CARGO_BUILD_RUSTC`, else
/// `rustc`; with the variable that named it. A `build.rustc` in the app's
/// cargo configuration is not read.
pub(super) fn compiler() -> (std::ffi::OsString, Option<&'static str>) {
    ["RUSTC", "CARGO_BUILD_RUSTC"]
        .into_iter()
        .find_map(|var| {
            std::env::var_os(var)
                .filter(|named| !named.is_empty())
                .map(|named| (named, Some(var)))
        })
        .unwrap_or_else(|| ("rustc".into(), None))
}

/// The Rust that builds the app at `root`: `rustc --version` asked of the
/// compiler cargo builds with ([`compiler`]), run there, where a
/// `rust-toolchain.toml` of the app's picks it (a `RUSTUP_TOOLCHAIN` in the
/// environment outranks that file). `None` when it does not run, which
/// cargo then says.
pub(super) fn rust_here(root: &Path, rustc: &std::ffi::OsStr) -> Option<String> {
    let out = Command::new(rustc)
        .arg("--version")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| rust_version_of(&String::from_utf8_lossy(&out.stdout)))
        .flatten()
}

/// The version in `rustc --version`'s line (`rustc 1.98.0 (…)`), without a
/// pre-release tag (`1.99.0-nightly` is `1.99.0`).
pub(super) fn rust_version_of(line: &str) -> Option<String> {
    let version = line.strip_prefix("rustc ")?.split_whitespace().next()?;
    Some(version.split('-').next().unwrap_or(version).to_owned())
}

/// Whether Rust `have` is older than `need`, each `major.minor` or
/// `major.minor.patch`, as Cargo compares `rust-version`.
pub(super) fn older(have: &str, need: &str) -> bool {
    let parts = |version: &str| {
        let mut parts: Vec<u64> = version
            .split('.')
            .map(|part| part.parse().unwrap_or(0))
            .collect();
        parts.resize(3, 0);
        parts
    };
    parts(have) < parts(need)
}

/// Whether a machine running `os` on `arch` builds for `target` with its
/// own toolchain: Linux of the target's architecture, for a glibc target.
/// A musl target needs a musl toolchain, which the cross-build brings.
pub(super) fn builds_natively(target: Target, os: &str, arch: &str) -> bool {
    os == "linux" && is_gnu(target) && target.triple().starts_with(&format!("{arch}-"))
}

/// The first thing this machine lacks, as the build's failure.
pub(super) fn first_lacking(lacking: Vec<(String, String)>) -> CliError {
    match lacking.into_iter().next() {
        Some((what, hint)) => failed(what).hint(hint),
        None => failed(t!("worker_build.no_way")),
    }
}

/// Why a file is not a program, in the words of the run.
pub(super) fn said(why: crate::worker::elf::NotAProgram) -> String {
    use crate::worker::elf::NotAProgram;
    match why {
        NotAProgram::MacOs => t!("worker_build.elf.macos"),
        NotAProgram::Windows => t!("worker_build.elf.windows"),
        NotAProgram::Script => t!("worker_build.elf.script"),
        NotAProgram::NotElf => t!("worker_build.elf.not_elf"),
        NotAProgram::Bits32 => t!("worker_build.elf.bits32"),
        NotAProgram::BigEndian => t!("worker_build.elf.big_endian"),
        NotAProgram::CutShort => t!("worker_build.elf.cut_short"),
        NotAProgram::NotExecutable => t!("worker_build.elf.not_executable"),
        NotAProgram::NothingToLoad => t!("worker_build.elf.nothing_to_load"),
        NotAProgram::SharedLibrary => t!("worker_build.elf.shared_library"),
    }
}

/// Checks that `bytes`, the binary at `binary`, are a program for
/// `target`'s machine and C library: what the servers can run.
pub(super) fn fit(
    bytes: &[u8],
    binary: &Path,
    target: Target,
) -> Result<crate::worker::elf::Elf, CliError> {
    use crate::worker::elf::Libc;
    let path = binary.display();
    let elf = crate::worker::elf::inspect(bytes).map_err(|why| {
        let refused = failed(t!("worker_build.not_for_servers", path, why = said(why)));
        // A static program built to load anywhere is told from a library
        // by a flag its linker writes. One without it reads as a library,
        // though it runs: the way out is said.
        if why == crate::worker::elf::NotAProgram::SharedLibrary {
            refused.hint(t!("worker_build.elf.shared_library_hint"))
        } else {
            refused
        }
    })?;
    let triple = target.triple();
    let arch = elf.machine.arch();
    if !triple.starts_with(&format!("{arch}-")) {
        return Err(failed(t!("worker_build.other_machine", path, arch, triple))
            .hint(t!("worker_build.other_machine_hint")));
    }
    // A static binary runs on any of them. One linked against a C library
    // needs the server to have that library, with its loader at the path
    // the binary names: glibc on a `-gnu` target, which is every ERPC
    // server; musl's loader is on none of them, nor is any other.
    let fits = match &elf.libc {
        Libc::Static => true,
        Libc::Glibc(_) => is_gnu(target),
        Libc::Musl | Libc::Other(_) => false,
    };
    if fits {
        Ok(elf)
    } else {
        let loader = match &elf.libc {
            Libc::Musl => "musl".to_owned(),
            Libc::Other(path) => path.clone(),
            Libc::Glibc(_) | Libc::Static => "glibc".to_owned(),
        };
        Err(failed(t!("worker_build.other_libc", path, loader, triple))
            .hint(t!("worker_build.other_libc_hint")))
    }
}

/// The most that is read of a binary built outside erpc: 1 GiB. `check`
/// reads the one `build.prebuilt` names, in a directory that may be
/// anyone's: whatever is under that name is not read without end.
pub(super) const MAX_PREBUILT: u64 = 1024 * 1024 * 1024;

/// The prebuilt binary `build.prebuilt` names, read once and checked for
/// the servers: where it is, what it is, and its bytes. Nothing of it is
/// run. A deploy asks this before it buys anything, `check` before a
/// deploy, and the build to ship it: each in the same words.
pub(super) fn prebuilt_read(
    m: &Manifest,
    root: &Path,
    path: &str,
) -> Result<(PathBuf, crate::worker::elf::Elf, Vec<u8>), CliError> {
    use std::io::Read as _;
    let binary = root.join(path);
    let not_there = || {
        let full = binary.display();
        failed(t!("worker_build.no_prebuilt", path, full)).hint(t!("worker_build.no_prebuilt_hint"))
    };
    let too_large = || {
        failed(t!(
            "worker_build.prebuilt_too_large",
            path = binary.display()
        ))
    };
    // Looked at before it is opened: opening a pipe waits for a writer.
    if !binary.is_file() {
        return Err(not_there());
    }
    // A file of the app: a link under that name that leads out of the
    // app's directory would have `check` read, and a deploy ship, a file
    // from elsewhere on this machine.
    let inside = match (std::fs::canonicalize(root), std::fs::canonicalize(&binary)) {
        (Ok(root), Ok(real)) => real.starts_with(root),
        _ => false,
    };
    if !inside {
        let full = binary.display();
        return Err(failed(t!("worker_build.prebuilt_outside", path, full))
            .hint(t!("worker_build.prebuilt_outside_hint")));
    }
    let file = std::fs::File::open(&binary).map_err(|e| could_not_read(&binary, &e))?;
    let opened = file.metadata().map_err(|e| could_not_read(&binary, &e))?;
    if !opened.is_file() {
        return Err(not_there());
    }
    if opened.len() > MAX_PREBUILT {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(MAX_PREBUILT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| could_not_read(&binary, &e))?;
    if bytes.len() as u64 > MAX_PREBUILT {
        return Err(too_large());
    }
    let elf = fit(&bytes, &binary, m.build.target)?;
    Ok((binary, elf, bytes))
}

/// The prebuilt binary `build.prebuilt` names, checked for the servers
/// and said to be shipped.
pub(super) fn prebuilt(
    m: &Manifest,
    root: &Path,
    path: &str,
    say: &Say,
) -> Result<(PathBuf, crate::worker::elf::Elf, Vec<u8>), CliError> {
    let read = prebuilt_read(m, root, path)?;
    say.line(&match read.1.glibc() {
        Some(glibc) => t!("worker_build.prebuilt_glibc", path, glibc),
        None => t!("worker_build.prebuilt", path),
    });
    Ok(read)
}

/// The prebuilt binary, for `erpc worker run` on this machine: the same
/// file, when this machine can run what the servers run.
pub(crate) fn prebuilt_here(
    m: &Manifest,
    root: &Path,
    path: &str,
    say: &Say,
) -> Result<PathBuf, CliError> {
    let (binary, ..) = prebuilt(m, root, path, say)?;
    let triple = m.build.target.triple();
    let here = format!("{}-", std::env::consts::ARCH);
    if std::env::consts::OS == "linux" && triple.starts_with(&here) {
        Ok(binary)
    } else {
        Err(failed(t!(
            "worker_build.prebuilt_not_here",
            path,
            triple,
            os = std::env::consts::OS,
            arch = std::env::consts::ARCH
        ))
        .hint(t!("worker_build.prebuilt_not_here_hint")))
    }
}
