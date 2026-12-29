// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn plan(every: Every, paths: &[&str]) -> Plan {
    Plan {
        program: PathBuf::from("/usr/local/bin/erpc"),
        at: (3, 5),
        every,
        paths: paths.iter().map(PathBuf::from).collect(),
        exclude: vec!["/srv/cache/*".to_owned()],
        home: PathBuf::from("/root"),
        erpc_home: None,
    }
}

#[cfg(unix)]
#[test]
fn a_program_others_can_change_is_not_run_as_root() {
    let dir = tempfile::tempdir().expect("dir");
    let program = dir.path().join("erpc");
    std::fs::write(&program, b"x").expect("write");
    // A user's own file is not root's, whoever runs the test.
    let is_root = std::fs::metadata("/").is_ok_and(|_| {
        std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .is_ok_and(|o| o.stdout.starts_with(b"0"))
    });
    if !is_root {
        assert!(root_only(&program).is_err());
    }
    assert!(root_only(Path::new("/no/such/erpc")).is_err());
    // A state directory a user owns, under the root one erpc found.
    let state = dir.path().join(".erpc");
    std::fs::create_dir_all(state.join("bin")).expect("mkdir");
    std::fs::write(state.join("backup.env"), b"x").expect("write");
    if !is_root {
        assert!(root_only(&state.join("backup.env")).is_err());
    }
    let paths = root_paths(&plan(Every::Daily, &[])).expect("paths");
    assert_eq!(paths[0], PathBuf::from("/usr/local/bin/erpc"));
    assert!(paths[1].ends_with(format!("bin/restic-{}", crate::storage::restic::VERSION)));
    assert!(paths[2].ends_with("backup.env"));
}

#[test]
fn a_time_of_day_is_hours_and_minutes() {
    assert_eq!(parse_at("03:00"), Ok((3, 0)));
    assert_eq!(parse_at("23:59"), Ok((23, 59)));
    for bad in ["24:00", "3", "03:60", "x:y", ""] {
        assert!(parse_at(bad).is_err(), "{bad} was taken");
    }
}

#[test]
fn the_timer_runs_at_the_hour_asked_and_catches_up() {
    let (service, timer) = systemd_units(&plan(Every::Daily, &[]));
    assert!(timer.contains("OnCalendar=*-*-* 03:05:00\n"));
    assert!(timer.contains("Persistent=true\n"));
    assert!(service.contains(
        "ExecStart=\"/usr/local/bin/erpc\" \"backup\" \"run\" \"--exclude\" \"/srv/cache/*\"\n"
    ));
    assert!(service.contains("IOSchedulingClass=idle\n"));
    assert!(service.contains("Environment=\"HOME=/root\"\n"));
    let (_, weekly) = systemd_units(&plan(Every::Weekly, &["/srv"]));
    assert!(weekly.contains("OnCalendar=Sun *-*-* 03:05:00\n"));
}

#[test]
fn a_path_cannot_break_out_of_its_word() {
    let (service, _) = systemd_units(&plan(Every::Daily, &["/a\" ; rm -rf / \"", "/100%$HOME"]));
    assert!(service.contains("\"--\" \"/a\\\" ; rm -rf / \\\"\" \"/100%%$$HOME\""));
    let plist = launchd_plist(
        &plan(Every::Daily, &["/a</string><string>x"]),
        Path::new("/l"),
    );
    assert!(plist.contains("<string>/a&lt;/string&gt;&lt;string&gt;x</string>"));
}

#[test]
fn the_launchd_job_runs_at_the_hour_asked() {
    let plist = launchd_plist(
        &plan(Every::Weekly, &["/home/operator/Documents"]),
        Path::new("/home/operator/.erpc/state/backup.log"),
    );
    assert!(plist.contains("<key>Hour</key><integer>3</integer>"));
    assert!(plist.contains("<key>Minute</key><integer>5</integer>"));
    assert!(plist.contains("<key>Weekday</key><integer>0</integer>"));
    assert!(plist.contains("<string>--</string>\n    <string>/home/operator/Documents</string>"));
    assert!(!plist.contains("http"), "a URL in the plist");
    let daily = launchd_plist(&plan(Every::Daily, &["/d"]), Path::new("/l"));
    assert!(!daily.contains("Weekday"));
}

#[test]
fn unix_seconds_read_as_utc() {
    assert_eq!(utc(0), "1970-01-01 00:00 UTC");
    assert_eq!(utc(1_793_305_200), "2026-10-29 20:20 UTC");
    assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
}
