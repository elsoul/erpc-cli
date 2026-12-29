// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use super::*;

fn pairs(args: &[String]) -> Vec<&str> {
    args.chunks(2)
        .map(|pair| {
            assert_eq!(pair[0], "--exclude");
            pair[1].as_str()
        })
        .collect()
}

#[test]
fn a_backup_never_carries_key_material() {
    let args = backup_excludes(false, &[]).expect("excludes");
    let patterns = pairs(&args);
    for wanted in [
        "/root/.ssh/id_*",
        "/home/*/**/*keypair*.json",
        "/home/*/.config/solana/id.json",
        "/Users/*/.erpc/backup.env",
        "/root/.erpc/state/credentials.toml*",
        "/etc/shadow",
        "/etc/ssh/ssh_host_*_key",
    ] {
        assert!(patterns.contains(&wanted), "{wanted} is not left out");
    }
    assert!(!patterns.contains(&"/proc/*"), "a named path is not /");
    let whole = backup_excludes(true, &[]).expect("excludes");
    assert!(pairs(&whole).contains(&"/proc/*"));
}

/// Runs the pinned restic, as `erpc backup init` installed it, over a
/// tree of sample files and checks which ones a backup would carry.
/// Ignored by default: it needs that restic and no network.
/// `cargo test -p erpc --bin erpc -- --ignored restic_leaves_out`
#[test]
#[ignore = "needs the pinned restic in ~/.erpc/bin"]
fn restic_leaves_out_key_material_at_any_depth() {
    let program =
        crate::account::session::beside_config(&format!("bin/restic-{}", restic::VERSION))
            .expect("config dir");
    assert!(program.is_file(), "run `erpc backup init` first");
    let dir = tempfile::tempdir().expect("dir");
    let home = dir.path().join("home/solv");
    let files = [
        ("validator-keypair.json", false),
        ("validator/vote-account-keypair.json", false),
        ("a/b/c/staked-identity.json", false),
        (".config/solana/id.json", false),
        (".ssh/id_ed25519", false),
        (".ssh/known_hosts", true),
        (".erpc/storage-key", false),
        ("notes/keypairs.txt", true),
        ("app/config.json", true),
    ];
    for (name, _) in files {
        let path = home.join(name);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, b"x").expect("write");
    }
    let homes = format!("{}/home/*", dir.path().display());
    let mut args: Vec<String> = Vec::new();
    for p in secret_patterns_in(&[&homes]) {
        args.push("--exclude".to_owned());
        args.push(p);
    }
    let repo = dir.path().join("repo");
    let run = |extra: &[&str]| {
        std::process::Command::new(&program)
            .env_clear()
            .env("RESTIC_REPOSITORY", &repo)
            .env("RESTIC_PASSWORD", "test-only")
            .env("RESTIC_CACHE_DIR", dir.path().join("cache"))
            .args(extra)
            .output()
            .expect("restic")
    };
    assert!(run(&["init"]).status.success());
    let mut backup = vec!["backup", "--dry-run", "-vv"];
    backup.extend(args.iter().map(String::as_str));
    let home_arg = home.display().to_string();
    backup.push(&home_arg);
    let out = run(&backup);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stdout);
    // A restore of part of the snapshot still leaves key material out.
    let full = run(&["backup", "-q", &home_arg]);
    assert!(full.status.success());
    let target = dir.path().join("restored");
    let mut restore = vec![
        "restore".to_owned(),
        format!("latest:{home_arg}"),
        "--target".to_owned(),
        target.display().to_string(),
    ];
    for p in secret_patterns_in(&[&homes]) {
        if let Some(p) = relative_to(&p, &home_arg) {
            restore.push("--exclude".to_owned());
            restore.push(p);
        }
    }
    let restore: Vec<&str> = restore.iter().map(String::as_str).collect();
    let out = run(&restore);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for (name, kept) in files {
        assert_eq!(target.join(name).exists(), kept, "restored {name}");
    }
    for (name, kept) in files {
        let listed = said.lines().any(|l| {
            l.starts_with("new ")
                && l.split_once(", saved")
                    .is_some_and(|(path, _)| path.ends_with(&format!("/{name}")))
        });
        assert_eq!(listed, kept, "{name}: kept {listed}, wanted {kept}\n{said}");
    }
}

#[test]
fn an_exclude_cannot_take_key_material_back_in() {
    assert!(backup_excludes(false, &["!/root/.ssh/id_ed25519".to_owned()]).is_err());
    assert!(backup_excludes(false, &["  !x".to_owned()]).is_err());
    assert!(backup_excludes(false, &[String::new()]).is_err());
    let extra = backup_excludes(false, &["/var/cache/**".to_owned()]).expect("a path");
    assert_eq!(pairs(&extra).last(), Some(&"/var/cache/**"));
}

#[test]
fn a_restore_leaves_the_system_identity_alone_unless_asked() {
    let default = restore_excludes(false, None);
    let default = pairs(&default);
    assert!(default.contains(&"/etc/machine-id"));
    assert!(default.contains(&"/root/.ssh/id_*"));
    let system = restore_excludes(true, None);
    let system = pairs(&system);
    assert!(!system.contains(&"/etc/machine-id"));
    assert!(
        system.contains(&"/root/.ssh/id_*"),
        "key material came back"
    );
}

#[test]
fn a_pattern_is_written_again_under_a_restored_directory() {
    let cases = [
        (
            "/home/*/**/*keypair*.json",
            "/home/solv",
            Some("/**/*keypair*.json"),
        ),
        (
            "/home/*/**/*keypair*.json",
            "/home/solv/val/a",
            Some("/**/*keypair*.json"),
        ),
        ("/home/*/.ssh/id_*", "/home/solv", Some("/.ssh/id_*")),
        ("/home/*/.ssh/id_*", "/home/solv/.ssh", Some("/id_*")),
        ("/home/*/.ssh/id_*", "/etc", None),
        ("/etc/shadow", "/etc", Some("/shadow")),
        ("/etc/wireguard", "/etc/wireguard/peers", Some("/**")),
        (
            "/etc/ssh/ssh_host_*_key",
            "/etc/ssh",
            Some("/ssh_host_*_key"),
        ),
        ("/root/.erpc/storage-key", "/home/solv", None),
    ];
    for (pattern, dir, want) in cases {
        assert_eq!(
            relative_to(pattern, dir).as_deref(),
            want,
            "{pattern} under {dir}"
        );
    }
    for (path, want) in [
        ("/etc", Ok("/etc")),
        ("/home/solv/", Ok("/home/solv")),
        ("/home/solv/.", Err(())),
        ("/home/./solv", Err(())),
        ("/home//solv", Err(())),
        ("/home/../root", Err(())),
        ("/", Err(())),
        ("etc", Err(())),
    ] {
        assert_eq!(snapshot_dir(path).as_deref().map_err(drop), want, "{path}");
    }
    assert!(component_matches("ssh_host_*_key", "ssh_host_ed25519_key"));
    assert!(!component_matches(
        "ssh_host_*_key",
        "ssh_host_ed25519_key.pub"
    ));
    assert!(component_matches("*keypair*.json", "vote-keypair.json"));
}

#[test]
fn a_part_restored_in_place_goes_back_into_its_own_directory() {
    let snapshot = Snapshot {
        id: "abcdef0123".to_owned(),
        short_id: "abcdef01".to_owned(),
        host: "node".to_owned(),
        time: String::new(),
    };
    let plan = |under, in_place, target: Option<&str>| {
        restore_plan(&snapshot, under, in_place, target.map(Path::new))
    };
    assert_eq!(
        plan(Some("/etc"), true, None),
        ("abcdef0123:/etc".to_owned(), PathBuf::from("/etc"))
    );
    assert_eq!(
        plan(None, true, None),
        ("abcdef0123".to_owned(), PathBuf::from("/"))
    );
    assert_eq!(
        plan(Some("/etc"), false, None),
        (
            "abcdef0123:/etc".to_owned(),
            PathBuf::from("erpc-restore-abcdef01")
        )
    );
    assert_eq!(
        plan(None, false, Some("/srv/r")),
        ("abcdef0123".to_owned(), PathBuf::from("/srv/r"))
    );
}

#[test]
fn the_host_file_reads_back_what_was_written() {
    let host = Host {
        name: "node-1".to_owned(),
        credentials: Credentials {
            key_id: "erpcsk_TESTONLY".to_owned(),
            key_secret: SecretString::from("s3cret".to_owned()),
            password: SecretString::from("pa55".to_owned()),
        },
        restic_key: "abcdef01".to_owned(),
    };
    let back = Host::parse(&host.render()).expect("parses");
    assert_eq!(back.name, "node-1");
    assert_eq!(back.credentials.key_id, "erpcsk_TESTONLY");
    assert_eq!(back.credentials.key_secret.expose_secret(), "s3cret");
    assert_eq!(back.credentials.password.expose_secret(), "pa55");
    assert_eq!(back.restic_key, "abcdef01");
    assert!(Host::parse("RESTIC_REST_USERNAME=x\n").is_err());
}

#[test]
fn the_current_key_is_the_one_restic_marks() {
    let listing = r#"[{"current":false,"id":"aaaa1111","hostName":"a"},{"current":true,"id":"bbbb2222","hostName":"b"}]"#;
    assert_eq!(current_key(listing).as_deref(), Some("bbbb2222"));
    assert_eq!(current_key(r#"[{"current":true,"id":"../x"}]"#), None);
    assert_eq!(current_key("not json"), None);
}

#[test]
fn a_random_secret_is_64_hex_digits_and_new_each_time() {
    let a = random_secret().expect("random");
    let b = random_secret().expect("random");
    assert_eq!(a.len(), 64);
    assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a.as_str(), b.as_str());
}
