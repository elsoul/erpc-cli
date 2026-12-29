// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::{Every, LABEL, Plan, SYSTEMD_DIR, UNIT, launchd_plist, systemd_units};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};

/// Writes `text` to `path` through a temporary file beside it.
pub(super) fn put(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let dir = path.parent().ok_or("no directory")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("could not make {}: {e}", dir.display()))?;
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| format!("could not write in {}: {e}", dir.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.as_file().sync_all())
        .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("could not set the mode of {}: {e}", path.display()))?;
    }
    file.persist(path)
        .map_err(|e| format!("could not keep {}: {}", path.display(), e.error))?;
    Ok(())
}

/// Runs a system tool and says why it failed.
pub(super) fn tool(program: &str, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("could not run {program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "`{program} {}` failed: {}",
            args.join(" "),
            crate::storage::clean(String::from_utf8_lossy(&out.stderr).trim())
        ))
    }
}

/// This process's user id.
pub(super) fn uid() -> Result<String, String> {
    tool("/usr/bin/id", &["-u"])
}

pub(super) fn launchd_path() -> Result<PathBuf, String> {
    let home = std::env::home_dir().ok_or("no home directory")?;
    Ok(home.join(format!("Library/LaunchAgents/{LABEL}.plist")))
}

pub(super) fn log_path() -> Result<PathBuf, String> {
    Ok(crate::account::session::state_dir()?.join("backup.log"))
}

/// Installs, replaces or removes the schedule. Says what it did.
///
/// # Errors
///
/// When the platform has no scheduler erpc knows, the user may not install
/// one, or a file or tool fails.
pub(crate) fn apply(plan: &Plan) -> Result<String, CliError> {
    if cfg!(target_os = "linux") {
        apply_systemd(plan)
    } else if cfg!(target_os = "macos") {
        apply_launchd(plan)
    } else {
        Err(CliError::new(
            Code::Failed,
            "erpc backup schedule knows systemd and launchd only",
        ))
    }
}

/// Whether only root can change `program`: it and every directory above
/// it are root's and writable by no one else. The timer runs it as root
/// every day, so a program a user could replace would be that user's way
/// to root.
#[cfg(unix)]
pub(super) fn root_only(program: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut at = Some(program);
    while let Some(path) = at {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(format!(
                "{} can be changed by someone other than root",
                path.display()
            ));
        }
        at = path.parent();
    }
    Ok(())
}

/// What the timer runs or reads as root: erpc, and in erpc's directory the
/// pinned restic and this machine's credentials. A user who could change
/// any of them could choose what root runs, or with which credentials.
pub(super) fn root_paths(plan: &Plan) -> Result<Vec<PathBuf>, String> {
    let config = crate::account::session::beside_config("")?;
    Ok(vec![
        plan.program.clone(),
        crate::storage::restic::program_path()?,
        config.join("backup.env"),
    ])
}

#[cfg(not(unix))]
pub(super) fn root_only(_program: &Path) -> Result<(), String> {
    Err("a root schedule needs a Unix system".to_owned())
}

pub(super) fn apply_systemd(plan: &Plan) -> Result<String, CliError> {
    if uid()? != "0" {
        return Err(
            CliError::new(Code::Failed, "a backup schedule is set up as root")
                .hint("run `sudo erpc backup init`, then `sudo erpc backup schedule daily`"),
        );
    }
    if plan.every != Every::Off
        && let Err(e) =
            root_paths(plan).and_then(|paths| paths.iter().try_for_each(|p| root_only(p)))
    {
        return Err(CliError::new(
            Code::Failed,
            format!("the timer would run erpc as root, and {e}"),
        )
        .hint(
            "install erpc where only root can write, for example \
             `sudo install -m 0755 ~/.erpc/bin/erpc /usr/local/bin/erpc`, \
             then run `sudo /usr/local/bin/erpc backup schedule daily`",
        ));
    }
    let dir = Path::new(SYSTEMD_DIR);
    let service = dir.join(format!("{UNIT}.service"));
    let timer = dir.join(format!("{UNIT}.timer"));
    let systemctl = "/usr/bin/systemctl";
    if plan.every == Every::Off {
        let _ = tool(systemctl, &["disable", "--now", &format!("{UNIT}.timer")]);
        for path in [&timer, &service] {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("could not remove {}: {e}", path.display()).into()),
            }
        }
        tool(systemctl, &["daemon-reload"])?;
        return Ok("Scheduled backups are off.".to_owned());
    }
    let (service_text, timer_text) = systemd_units(plan);
    put(&service, &service_text)?;
    put(&timer, &timer_text)?;
    tool(systemctl, &["daemon-reload"])?;
    tool(systemctl, &["enable", "--now", &format!("{UNIT}.timer")])?;
    Ok(format!(
        "Backups run {} at {:02}:{:02} (within 30 minutes after), as root.\n  timer   {}\n  log     journalctl -u {UNIT}.service",
        if plan.every == Every::Weekly {
            "every Sunday"
        } else {
            "every day"
        },
        plan.at.0,
        plan.at.1,
        timer.display()
    ))
}

pub(super) fn apply_launchd(plan: &Plan) -> Result<String, CliError> {
    let path = launchd_path()?;
    let domain = format!("gui/{}", uid()?);
    let _ = tool("/bin/launchctl", &["bootout", &format!("{domain}/{LABEL}")]);
    if plan.every == Every::Off {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("could not remove {}: {e}", path.display()).into()),
        }
        return Ok("Scheduled backups are off.".to_owned());
    }
    let log = log_path()?;
    put(&path, &launchd_plist(plan, &log))?;
    let display = path.display().to_string();
    tool("/bin/launchctl", &["bootstrap", &domain, &display])?;
    Ok(format!(
        "Backups run {} at {:02}:{:02}, as you, while you are signed in.\n  job     {}\n  log     {}",
        if plan.every == Every::Weekly {
            "every Sunday"
        } else {
            "every day"
        },
        plan.at.0,
        plan.at.1,
        path.display(),
        log.display()
    ))
}

/// The schedule installed now, as the line it was written with.
pub(super) fn installed() -> Option<String> {
    if cfg!(target_os = "linux") {
        let timer = std::fs::read_to_string(format!("{SYSTEMD_DIR}/{UNIT}.timer")).ok()?;
        timer
            .lines()
            .find_map(|l| l.strip_prefix("OnCalendar="))
            .map(|c| format!("systemd timer, OnCalendar={c}"))
    } else {
        let plist = std::fs::read_to_string(launchd_path().ok()?).ok()?;
        let number = |key: &str| {
            let at = plist.find(&format!("<key>{key}</key><integer>"))?;
            let rest = &plist[at + key.len() + 20..];
            rest.split('<').next().map(ToOwned::to_owned)
        };
        let (h, m) = (number("Hour")?, number("Minute")?);
        let h: u8 = h.parse().ok()?;
        let m: u8 = m.parse().ok()?;
        let when = if number("Weekday").is_some() {
            "every Sunday"
        } else {
            "every day"
        };
        Some(format!("launchd, {when} at {h:02}:{m:02}"))
    }
}

/// Where the last run's result is kept.
pub(super) fn last_path() -> Result<PathBuf, String> {
    Ok(crate::account::session::state_dir()?.join("backup-last.json"))
}

/// Keeps what a run did, for `erpc backup status`. A failure to keep it is
/// not the backup's failure, so it is only said.
pub(crate) fn record(host: &str, code: i32) {
    let value = json!({ "host": host, "at": crate::account::commands::now(), "exit": code });
    if let Err(e) = last_path().and_then(|p| put(&p, &value.to_string())) {
        crate::cli::interrupt::say(&format!("(the result of this run was not kept: {e})"));
    }
}

/// `YYYY-MM-DD HH:MM UTC` for Unix seconds.
pub(super) fn utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let secs = seconds.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60
    )
}

/// `erpc backup status`.
#[must_use]
pub(crate) fn status(json: bool) -> Outcome {
    let schedule = installed();
    let last: Option<Value> = last_path()
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok());
    if json {
        crate::print_json(&json!({ "schedule": schedule, "lastRun": last }));
        return Outcome::Done(String::new());
    }
    let mut out = format!(
        "Schedule   {}\n",
        schedule
            .as_deref()
            .unwrap_or("none (`erpc backup schedule daily`)")
    );
    match last {
        Some(last) => {
            let at = last["at"].as_i64().map_or_else(|| "?".to_owned(), utc);
            let outcome = match last["exit"].as_i64() {
                Some(0) => "succeeded".to_owned(),
                Some(3) => "succeeded, without some files it could not read".to_owned(),
                Some(code) => format!("failed (restic exit {code})"),
                None => "unknown".to_owned(),
            };
            let _ = write!(out, "Last run   {at}, {outcome}");
        }
        None => out.push_str("Last run   none on this machine yet"),
    }
    Outcome::Done(out)
}
