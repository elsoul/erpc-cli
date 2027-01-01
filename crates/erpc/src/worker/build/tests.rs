// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/// `check` is run by `erpc ai` without asking, in a directory that may
/// be anyone's. Finding the tools must run none of them: a `zig` or a
/// `cargo-zigbuild` that does something when run is found, and has
/// done nothing.
#[cfg(unix)]
#[test]
fn the_tools_are_found_without_running_any_of_them() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let marker = dir.path().join("ran");
    for tool in ["zig", "cargo-zigbuild"] {
        let file = dir.path().join(tool);
        std::fs::write(
            &file,
            format!("#!/bin/sh\necho {tool} >> '{}'\n", marker.display()),
        )
        .expect("a tool");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let dirs = vec![dir.path().to_path_buf()];
    assert!(super::on_path("zig", &dirs));
    assert!(super::on_path("cargo-zigbuild", &dirs));
    assert!(!marker.exists(), "a tool was run to find it");
    // A file that cannot be run is not the tool, nor is a directory.
    std::fs::write(dir.path().join("plain"), "").expect("a file");
    std::fs::create_dir(dir.path().join("folder")).expect("a directory");
    assert!(!super::on_path("plain", &dirs));
    assert!(!super::on_path("folder", &dirs));
    assert!(!super::on_path("absent", &dirs));
}

/// The child's side of the probe tests, run in the directory it was
/// started in: `look` and `toolchain` run [`super::missing_tools`] with
/// that probe, `check` runs what `erpc worker check` runs
/// ([`crate::worker::deploy_needs`]), and `needed` reads the Rust the
/// app asks for from the root a relative `erpc.toml` gives, as `--dir`
/// gives it. What it found goes to `ERPC_TEST_PROBE_OUT`, a line each.
/// Without `ERPC_TEST_PROBE` it does nothing, which is how it runs
/// among the other tests.
#[test]
fn probe_child() {
    let Ok(probe) = std::env::var("ERPC_TEST_PROBE") else {
        return;
    };
    let root = std::env::current_dir().expect("a directory");
    let m = Manifest::parse("name = \"bot\"\nchain = \"solana\"\n").expect("a manifest");
    let found: Vec<String> =
        crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || match probe.as_str() {
            "look" => super::missing_tools(&m, &root, super::Probe::Look)
                .into_iter()
                .map(|(what, _)| what)
                .collect(),
            "check" => crate::worker::deploy_needs(&m, &root.join("erpc.toml")),
            "needed" => ["erpc.toml", "./erpc.toml"]
                .into_iter()
                .map(|path| {
                    let root = super::app_root(std::path::Path::new(path));
                    super::rust_needed(&root).unwrap_or_default()
                })
                .collect(),
            _ => super::missing_tools(&m, &root, super::Probe::Toolchain)
                .into_iter()
                .map(|(what, _)| what)
                .collect(),
        });
    if let Some(out) = std::env::var_os("ERPC_TEST_PROBE_OUT") {
        std::fs::write(out, found.join("\n")).expect("what was found");
    }
}

/// Runs [`probe_child`] as `probe`, from `app`, with `env` besides, and
/// returns what it found.
fn child(probe: &str, app: &std::path::Path, env: &[(&str, &std::ffi::OsStr)]) -> String {
    let out = app.with_file_name("found");
    // Left by an earlier child, it would stand in for one that did not run.
    let _ = std::fs::remove_file(&out);
    // libtest names a test by its path without the crate's name.
    let (_, module) = module_path!().split_once("::").expect("a crate's module");
    let probe_child = format!("{module}::probe_child");
    let status = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", &probe_child, "--nocapture"])
        .env("ERPC_TEST_PROBE", probe)
        .env("ERPC_TEST_PROBE_OUT", &out)
        .envs(env.iter().copied())
        .current_dir(app)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("the child");
    assert!(status.success(), "the child failed: {status}");
    // The child writes this whenever it runs, if only an empty line: a
    // missing file means `--exact` named no test, and nothing was probed.
    std::fs::read_to_string(&out).expect("what the child found")
}

/// A `rust-version` the app takes from the workspace it is a member of
/// is read whether the app is named by an absolute path or a relative
/// one: `--dir .` in the member, or `--dir erpc.toml`, whose directory
/// is the empty path.
#[test]
fn a_workspaces_rust_version_is_read_from_a_relative_root() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let member = dir.path().join("bot");
    std::fs::create_dir_all(&member).expect("a directory");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"bot\"]\n[workspace.package]\nrust-version = \"1.98.1\"\n",
    )
    .expect("Cargo.toml");
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"bot\"\nrust-version.workspace = true\n",
    )
    .expect("Cargo.toml");
    assert_eq!(super::rust_needed(&member).as_deref(), Some("1.98.1"));
    assert_eq!(child("needed", &member, &[]), "1.98.1\n1.98.1");
    assert_eq!(
        super::app_root(std::path::Path::new("erpc.toml")),
        std::path::Path::new(".")
    );
    assert_eq!(
        super::app_root(std::path::Path::new("bot/erpc.toml")),
        std::path::Path::new("bot")
    );
}

fn app(build: &str) -> Manifest {
    Manifest::parse(&format!(
        "name = \"bot\"\nchain = \"solana\"\n[build]\n{build}\n"
    ))
    .expect("a manifest")
}

#[test]
fn a_rust_that_does_not_run_or_is_too_old_is_named() {
    use super::rust_lacking;
    let v = |s: &str| Some(s.to_owned());
    let what = |lacking: Option<(String, String)>| lacking.map(|(what, _)| what);
    // No rustc that runs in the app's directory: cargo would not build.
    assert!(what(rust_lacking(None, None, None)).is_some_and(|w| w.contains("rustc")));
    assert!(rust_lacking(None, v("1.98.1"), None).is_some());
    // Older than the app asks for, with a hint that makes the newer
    // one the app's, not only installs it, and says what outranks that.
    let (old, hint) = rust_lacking(v("1.98.0"), v("1.98.1"), None).expect("too old");
    assert!(old.contains("1.98.0") && old.contains("1.98.1"), "{old}");
    assert!(hint.contains("rustup override set 1.98.1"), "{hint}");
    assert!(
        hint.contains("a RUSTUP_TOOLCHAIN set in the environment outranks that override"),
        "{hint}"
    );
    // A compiler a variable named: what to do is about the variable.
    let (none, hint) = rust_lacking(None, v("1.98.1"), Some("RUSTC")).expect("none");
    assert!(
        none.contains("the compiler RUSTC names does not run"),
        "{none}"
    );
    assert!(
        hint.contains("unset RUSTC") && !hint.contains("rustup"),
        "{hint}"
    );
    let (_, hint) =
        rust_lacking(v("1.98.0"), v("1.98.1"), Some("CARGO_BUILD_RUSTC")).expect("too old");
    assert!(
        hint.contains("make CARGO_BUILD_RUSTC name a rustc of 1.98.1 or newer")
            && !hint.contains("rustup"),
        "{hint}"
    );
    // New enough, or asked for nothing.
    assert!(rust_lacking(v("1.98.1"), v("1.98.1"), None).is_none());
    assert!(rust_lacking(v("1.98.0"), None, Some("RUSTC")).is_none());
}

#[test]
fn a_rust_version_a_workspace_gives_its_members_is_read() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let member = dir.path().join("bot");
    std::fs::create_dir_all(&member).expect("a directory");
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"bot\"\nrust-version.workspace = true\n",
    )
    .expect("Cargo.toml");
    // No workspace above it says one: nothing asked for.
    assert_eq!(super::rust_needed(&member), None);
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"bot\"]\n[workspace.package]\nrust-version = \"1.98.1\"\n",
    )
    .expect("Cargo.toml");
    assert_eq!(super::rust_needed(&member).as_deref(), Some("1.98.1"));
    // The app is the workspace itself.
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"bot\"\nrust-version.workspace = true\n\
             [workspace]\n[workspace.package]\nrust-version = \"1.99\"\n",
    )
    .expect("Cargo.toml");
    assert_eq!(super::rust_needed(&member).as_deref(), Some("1.99"));
}

#[test]
fn the_rust_an_app_asks_for_is_compared_as_cargo_compares_it() {
    use super::{older, rust_version_of};
    assert_eq!(
        rust_version_of("rustc 1.98.0 (17067e9ac 2026-08-04)\n").as_deref(),
        Some("1.98.0")
    );
    assert_eq!(
        rust_version_of("rustc 1.99.0-nightly (abc 2026-09-01)").as_deref(),
        Some("1.99.0")
    );
    assert_eq!(rust_version_of("cargo 1.98.0"), None);
    assert!(older("1.98.0", "1.98.1"));
    assert!(older("1.97.1", "1.98"));
    assert!(!older("1.98.1", "1.98.1"));
    assert!(!older("1.98.0", "1.98"));
    assert!(!older("1.99.0", "1.98.1"));
    assert!(!older("2.0.0", "1.98.1"));
}

/// An app that asks for a newer Rust than the one that would build it
/// is told so before anything is bought, whichever way it is built;
/// one that asks for none, or for an older one, is not.
#[test]
fn an_app_that_needs_a_newer_rust_is_told_before_anything_is_bought() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let m = app("");
    let cargo = |rust: &str| {
        let package = format!("[package]\nname = \"bot\"\nversion = \"0.1.0\"\n{rust}");
        std::fs::write(dir.path().join("Cargo.toml"), package).expect("Cargo.toml");
    };
    let said = |probe| match super::way(&m, dir.path(), probe) {
        Ok(_) => Vec::new(),
        Err(lacking) => lacking.into_iter().map(|(what, _)| what).collect(),
    };
    cargo("rust-version = \"99.0\"\n");
    assert_eq!(super::rust_needed(dir.path()).as_deref(), Some("99.0"));
    let lacking = said(super::Probe::Toolchain);
    assert!(
        lacking.iter().any(|what| what.contains("99.0")),
        "{lacking:?}"
    );
    // Looking only runs nothing, rustc included.
    assert!(
        !said(super::Probe::Look)
            .iter()
            .any(|what| what.contains("99.0"))
    );
    cargo("rust-version = \"1.0\"\n");
    assert!(
        !said(super::Probe::Toolchain)
            .iter()
            .any(|what| what.contains("rust-version"))
    );
    cargo("");
    assert_eq!(super::rust_needed(dir.path()), None);
}

#[test]
fn a_linux_machine_of_the_servers_kind_builds_without_the_cross_build() {
    use super::builds_natively;
    use erpc_worker::manifest::Target;
    // The servers' own kind: cargo alone builds for it.
    assert!(builds_natively(Target::X86_64Gnu, "linux", "x86_64"));
    assert!(builds_natively(Target::Aarch64Gnu, "linux", "aarch64"));
    // Another architecture, another system, or a musl target: the
    // cross-build is what builds those.
    assert!(!builds_natively(Target::X86_64Gnu, "linux", "aarch64"));
    assert!(!builds_natively(Target::X86_64Gnu, "macos", "x86_64"));
    assert!(!builds_natively(Target::X86_64Gnu, "windows", "x86_64"));
    assert!(!builds_natively(Target::X86_64Musl, "linux", "x86_64"));
}

/// What the review found: before a server was bought a prebuilt
/// binary only had to be there. What it is was read by the build,
/// after the purchase.
#[test]
fn a_prebuilt_binary_is_read_before_anything_is_bought() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let m = app("prebuilt = \"dist/bot\"");
    assert_eq!(
        super::way(&m, dir.path(), super::Probe::Look),
        Ok(super::Way::Prebuilt("dist/bot".to_owned()))
    );
    let lacking = || {
        crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
            super::missing_tools(&m, dir.path(), super::Probe::Look)
        })
    };
    // Not there yet: said, with what to do.
    let absent = lacking();
    assert_eq!(absent.len(), 1, "{absent:?}");
    assert!(
        absent[0].0.contains("build.prebuilt names dist/bot"),
        "{absent:?}"
    );
    assert!(
        absent[0].1.contains("build the app's Linux binary"),
        "{absent:?}"
    );
    // There, and nothing a server runs: said for what it is, in the
    // words the build fails with.
    std::fs::create_dir(dir.path().join("dist")).expect("dist");
    let binary = dir.path().join("dist/bot");
    for (bytes, why) in [
        (&b"#!/bin/sh\nexec python3 bot.py\n"[..], "it is a script"),
        (
            &[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1][..],
            "it is a macOS binary",
        ),
        (&b"MZ\x90\0"[..], "it is a Windows binary"),
        (&b"anything"[..], "it is not a Linux (ELF) binary"),
        (&b"\x7fELF\x02\x01\x01"[..], "it is cut short"),
    ] {
        std::fs::write(&binary, bytes).expect("a file");
        let said = lacking();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].0.contains("cannot run on a server"), "{said:?}");
        assert!(said[0].0.contains(why), "{said:?}");
        let built = crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
            super::prebuilt_read(&m, dir.path(), "dist/bot").expect_err("refused")
        });
        assert_eq!(built.message, said[0].0, "the build's own words");
    }
    // More than is read of one: refused by its size, not read. Where
    // a file can be that long and hold nothing.
    #[cfg(unix)]
    {
        let huge = std::fs::File::create(&binary).expect("a file");
        huge.set_len(super::prebuilt::MAX_PREBUILT + 1)
            .expect("sparse");
        let said = lacking();
        assert!(said[0].0.contains("larger than 1 GiB"), "{said:?}");
    }
    // A directory under the name is not a binary that is there.
    std::fs::remove_file(&binary).expect("removed");
    std::fs::create_dir(&binary).expect("a directory");
    assert!(lacking()[0].0.contains("is not a file"));
    // A link that leads out of the app is not the app's binary: not
    // read, whatever is there. One to a file inside the app is.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().expect("another directory");
        let elsewhere = outside.path().join("bot");
        std::fs::write(
            &elsewhere,
            b"#!/bin/sh
",
        )
        .expect("a file elsewhere");
        std::fs::remove_dir(&binary).expect("removed");
        symlink(&elsewhere, &binary).expect("a link out");
        let said = lacking();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].0.contains("leads out of the app's directory")
                && said[0]
                    .1
                    .contains("copy the binary into the app's directory"),
            "{said:?}"
        );
        std::fs::remove_file(&binary).expect("removed");
        std::fs::write(
            dir.path().join("dist/real"),
            b"#!/bin/sh
",
        )
        .expect("a file inside");
        symlink("real", &binary).expect("a link inside");
        assert!(lacking()[0].0.contains("it is a script"), "{:?}", lacking());
    }
}

/// The prebuilt binary is read once: the bytes checked for the
/// servers are the ones hashed into the release and handed to the
/// deploy to upload.
#[test]
fn a_prebuilt_binary_is_read_once_for_the_check_the_hash_and_the_upload() {
    use crate::worker::elf::fixture::{GLIBC_X86_64, X86_64, linked};
    use sha2::{Digest as _, Sha256};
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(dir.path().join("dist")).expect("dist");
    let binary = dir.path().join("dist/bot");
    let program = linked(X86_64, GLIBC_X86_64, b"\0GLIBC_2.17\0GLIBC_2.34\0");
    std::fs::write(&binary, &program).expect("a binary");
    let manifest = dir.path().join("erpc.toml");
    let text = "name = \"bot\"\nchain = \"solana\"\n[build]\nprebuilt = \"dist/bot\"\n";
    std::fs::write(&manifest, text).expect("erpc.toml");
    let m = Manifest::parse(text).expect("a manifest");
    assert!(super::missing_tools(&m, dir.path(), super::Probe::Look).is_empty());
    let say = crate::node::common::Say { quiet: true };
    let built = super::for_servers(&m, &manifest, &say).expect("built");
    assert_eq!(built.binary, binary);
    // What was checked, what the record names and what a deploy
    // uploads are the same bytes.
    assert_eq!(built.bytes, program);
    assert_eq!(built.release.size, program.len() as u64);
    assert_eq!(built.release.sha256, super::hex(&Sha256::digest(&program)));
    assert_eq!(built.release.glibc.as_deref(), Some("2.34"));
}

#[test]
fn a_prebuilt_binary_is_shipped_only_when_the_servers_can_run_it() {
    use crate::worker::elf::fixture::{AARCH64, GLIBC_X86_64, X86_64, elf, linked};
    use erpc_worker::manifest::Target;
    let path = std::path::Path::new("dist/bot");
    let fit = |bytes: &[u8], target| {
        crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
            super::fit(bytes, path, target)
        })
    };
    // A script, and a binary for another system: refused for what
    // they are.
    let script = fit(b"#!/bin/sh\n", Target::X86_64Gnu).expect_err("a script");
    assert!(script.message.contains("script"), "{}", script.message);
    // A program linked against glibc fits a glibc target of its
    // machine, and says the glibc it needs.
    let glibc = linked(X86_64, GLIBC_X86_64, b"\0GLIBC_2.39\0");
    let elf_read = fit(&glibc, Target::X86_64Gnu).expect("fits");
    assert_eq!(elf_read.glibc().as_deref(), Some("2.39"));
    let other = fit(&glibc, Target::Aarch64Gnu).expect_err("another machine");
    assert!(other.message.contains("x86_64"), "{}", other.message);
    // On a musl target there is no glibc to load it.
    let musl = fit(&glibc, Target::X86_64Musl).expect_err("no glibc there");
    assert!(musl.message.contains("glibc"), "{}", musl.message);
    // A static one runs on every target of its machine.
    let fixed = elf(2, AARCH64, None, &[], b"");
    assert!(fit(&fixed, Target::Aarch64Gnu).is_ok());
    assert!(fit(&fixed, Target::Aarch64Musl).is_ok());
    // One linked against musl's loader, or glibc's somewhere a
    // server does not have it, runs on none.
    for loader in [
        "/lib/ld-musl-x86_64.so.1",
        "/store/lib/ld-linux-x86-64.so.2",
    ] {
        let linked = linked(X86_64, loader, b"");
        for target in [Target::X86_64Gnu, Target::X86_64Musl] {
            let refused = fit(&linked, target).expect_err("no such loader there");
            assert!(
                refused.message.contains("is linked against"),
                "{}",
                refused.message
            );
        }
    }
    // A library and a binary cut short are no program at all.
    let library = elf(3, X86_64, None, &[(1, 1)], b"");
    let refused = fit(&library, Target::X86_64Gnu).expect_err("a library");
    assert!(
        refused.message.contains("shared library"),
        "{}",
        refused.message
    );
    // A static program without its linker's flag reads as a library:
    // the way out is in the hint.
    assert!(
        refused
            .hint
            .as_deref()
            .is_some_and(|hint| hint.contains("-no-pie") && hint.contains("-static-pie")),
        "{:?}",
        refused.hint
    );
    let refused = fit(&glibc[..200], Target::X86_64Gnu).expect_err("cut short");
    assert!(refused.message.contains("cut short"), "{}", refused.message);
    assert_eq!(refused.hint, None);
}

/// Runs the probe in a child process, as `erpc ai` would run `check`:
/// from an app's directory whose cargo configuration runs its own code
/// for `cargo zigbuild`, with a `PATH` that holds only a `cargo`, a
/// `rustup`, a `zig`, a `cargo-zigbuild` and a `rustc` that each write
/// their name when run (the `rustc` then fails: no Rust runs there).
/// Returns the names written, what the probe ran, and what it found.
#[cfg(unix)]
fn ran_by(probe: &str) -> (String, String) {
    ran_by_with(probe, None)
}

/// [`ran_by`], with `var` (`RUSTC` or `CARGO_BUILD_RUSTC`) naming a
/// compiler of its own, `named-rustc`, that says it is Rust `version`
/// (or fails, for an empty one), for an app that asks for 1.98.1.
#[cfg(unix)]
fn ran_by_with(probe: &str, named: Option<(&str, &str)>) -> (String, String) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (bin, app) = (dir.path().join("bin"), dir.path().join("app"));
    let marker = dir.path().join("ran");
    std::fs::create_dir_all(app.join(".cargo")).expect("the app");
    std::fs::create_dir(&bin).expect("bin");
    for tool in ["cargo", "rustup", "zig", "cargo-zigbuild", "rustc"] {
        let file = bin.join(tool);
        let exit = u8::from(tool == "rustc");
        let script = format!(
            "#!/bin/sh\necho {tool} >> '{}'\nexit {exit}\n",
            marker.display()
        );
        std::fs::write(&file, script).expect("a tool");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).expect("mode");
    }
    let named_rustc = bin.join("named-rustc");
    if let Some((_, version)) = named {
        let says = if version.is_empty() {
            "exit 1".to_owned()
        } else {
            format!("echo 'rustc {version} (0 2026-11-01)'")
        };
        let script = format!(
            "#!/bin/sh\necho named-rustc >> '{}'\n{says}\n",
            marker.display()
        );
        std::fs::write(&named_rustc, script).expect("a compiler");
        std::fs::set_permissions(&named_rustc, std::fs::Permissions::from_mode(0o755))
            .expect("mode");
        std::fs::write(
            app.join("Cargo.toml"),
            "[package]\nname = \"bot\"\nversion = \"0.1.0\"\nrust-version = \"1.98.1\"\n",
        )
        .expect("Cargo.toml");
    }
    // What made the look dangerous: cargo run from here runs the app.
    std::fs::write(
        app.join(".cargo/config.toml"),
        "[alias]\nzigbuild = [\"run\", \"--\"]\n",
    )
    .expect("the app's cargo config");
    std::fs::write(
        app.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.98.0\"\n",
    )
    .expect("the app's toolchain");
    // Both variables are given, empty unless named: none of the
    // environment's own reaches the child.
    let var = |which: &str| {
        if named.is_some_and(|(var, _)| var == which) {
            named_rustc.clone().into_os_string()
        } else {
            std::ffi::OsString::new()
        }
    };
    let (rustc, cargo_build_rustc) = (var("RUSTC"), var("CARGO_BUILD_RUSTC"));
    let found = child(
        probe,
        &app,
        &[
            ("PATH", bin.as_os_str()),
            ("HOME", dir.path().as_os_str()),
            ("ERPC_HOME", dir.path().join("erpc-home").as_os_str()),
            ("CARGO_HOME", dir.path().join("cargo-home").as_os_str()),
            ("RUSTC", rustc.as_os_str()),
            ("CARGO_BUILD_RUSTC", cargo_build_rustc.as_os_str()),
        ],
    );
    (std::fs::read_to_string(&marker).unwrap_or_default(), found)
}

/// `check`'s look starts no program at all, so nothing in the app's
/// directory gets to run: not cargo with the app's aliases, not
/// rustup with its toolchain file, not rustc, not the tools themselves.
/// Held for the look itself and for what `erpc worker check` runs.
#[cfg(unix)]
#[test]
fn a_look_runs_nothing_from_the_apps_directory() {
    assert_eq!(ran_by("look").0, "", "the look ran a program");
    let (ran, found) = ran_by("check");
    assert_eq!(ran, "", "check ran a program");
    // It looked all the same: what a deploy would lack is said.
    assert!(found.contains("SSH key"), "{found}");
}

/// The harness catches a program that is run: a build's probe does ask
/// rustc and rustup, and only those; a rustc that does not run there is
/// named, as cargo would not build either.
#[cfg(unix)]
#[test]
fn a_builds_probe_asks_rustc_and_rustup_and_runs_no_tool() {
    let (ran, found) = ran_by("toolchain");
    assert_eq!(ran, "rustc\nrustup\n");
    assert!(
        found.contains("rustc does not run in the app's directory"),
        "{found}"
    );
    assert!(!ran_by("look").1.contains("rustc"));
}

/// The Rust asked is the one cargo builds with: the compiler `RUSTC`,
/// else `CARGO_BUILD_RUSTC`, names, when one is set, not the `rustc` on
/// `PATH`. Older than the app asks for, or not running, it is named
/// with the variable; new enough, nothing is.
#[cfg(unix)]
#[test]
fn a_builds_probe_asks_the_compiler_the_environment_names() {
    for var in ["RUSTC", "CARGO_BUILD_RUSTC"] {
        let (ran, found) = ran_by_with("toolchain", Some((var, "1.98.1")));
        assert_eq!(ran, "named-rustc\nrustup\n", "{var}");
        assert!(
            !found.contains("does not run") && !found.contains("builds the app here"),
            "{var}: {found}"
        );
        let (_, found) = ran_by_with("toolchain", Some((var, "1.98.0")));
        assert!(
            found.contains("Rust 1.98.0 builds the app here, and it needs 1.98.1"),
            "{var}: {found}"
        );
        let (_, found) = ran_by_with("toolchain", Some((var, "")));
        assert!(
            found.contains(&format!("the compiler {var} names does not run")),
            "{var}: {found}"
        );
    }
}
use super::cargo_build_args;
use erpc_worker::manifest::Manifest;

fn with_command(command: &str) -> Manifest {
    Manifest::parse(&format!(
        "name = \"bot\"\nchain = \"solana\"\n[build]\ncommand = {command}\n"
    ))
    .expect("valid")
}

#[test]
fn warnings_are_counted_from_cargos_own_summary() {
    let out = "warning: unused import: `x`\n --> src/main.rs:7:60\n\
                   warning: `bot` (bin \"bot\") generated 6 warnings (run `cargo fix`)\n\
                   warning: `bot` (bin \"notify-test\") generated 1 warning\n\
                   Finished `release` profile [optimized] target(s) in 1.01s\n";
    assert_eq!(super::warnings(out), 7);
    assert_eq!(super::warnings("warning: a\nwarning: b\n"), 2);
    assert_eq!(super::warnings("Finished `release` profile\n"), 0);
    // As cargo prints them: the manifest's own line, then its summary.
    assert_eq!(
        super::warnings(
            "warning: Cargo.toml: unused manifest key: package.foo\n\
                 warning: `bot` (manifest) generated 1 warning\n"
        ),
        0
    );
    assert_eq!(
        super::warnings(
            "warning: `bot` (bin \"bot\") generated 2 warnings\n\
                 warning: `bot` (bin \"bot\" test) generated 2 warnings (2 duplicates)\n"
        ),
        2
    );
}

#[test]
fn a_build_says_where_its_output_is_or_why_it_is_not() {
    crate::cli::i18n::speaking(erpc_core::i18n::Lang::En, || {
        let log = std::path::Path::new("/app/target/erpc-build.log");
        assert_eq!(
            super::failure_hint(true, log).as_deref(),
            Some("the full output is in /app/target/erpc-build.log")
        );
        assert_eq!(super::failure_hint(false, log), None);
        assert_eq!(super::warnings_line(0, log, None), None);
        let line = super::warnings_line(7, log, None).expect("said");
        assert!(
            line.contains("warnings: 7") && line.contains("erpc-build.log"),
            "{line}"
        );
        let full = std::io::Error::other("disk full");
        let line = super::warnings_line(2, log, Some(&full)).expect("said");
        assert!(
            line.contains("warnings: 2") && line.contains("disk full"),
            "{line}"
        );
    });
}

#[test]
fn the_cross_build_takes_the_arguments_after_cargo_build() {
    let m = with_command(r#"["cargo", "build", "--release", "--locked"]"#);
    assert_eq!(
        cargo_build_args(&m).expect("cargo"),
        ["--release", "--locked"]
    );
    assert!(cargo_build_args(&with_command(r#"["make", "release"]"#)).is_err());
    assert!(cargo_build_args(&with_command(r#"["cargo", "build", "--target", "x"]"#)).is_err());
}

#[test]
fn what_build_says_is_said_in_the_language_of_the_run() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    let english = t!("worker_build.built", app = "bot", id = "r1");
    assert_eq!(english, "Built bot release r1");
    for lang in [Lang::Ja, Lang::Ru] {
        let said = speaking(lang, || t!("worker_build.built", app = "bot", id = "r1"));
        assert_ne!(said, english);
        assert!(!said.contains('{'), "{said}");
        assert!(said.contains("bot") && said.contains("r1"), "{said}");
    }
}
