// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{Done, Failure, Host, backup_excludes, restore_excludes, restore_plan, snapshot_dir};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::storage::restic::{self, Credentials};

pub(super) async fn backup(
    json: bool,
    paths: &[PathBuf],
    exclude: &[String],
    dry_run: bool,
) -> Done {
    let host = Host::require()?;
    let program = restic::ensure().await?;
    let whole_system = paths.is_empty();
    if whole_system && !cfg!(target_os = "linux") {
        return Err(Failure(
            CliError::new(Code::Usage, "name what to back up").hint(
                "for example `erpc backup run ~/Documents`; only Linux backs up / by default",
            ),
        ));
    }
    let mut command = restic::command(&program, &host.credentials);
    command.args(["backup", "--host", &host.name, "--tag", "erpc"]);
    command.args(backup_excludes(whole_system, exclude)?);
    if dry_run {
        command.args(["--dry-run", "-v"]);
    }
    if json {
        command.arg("--json");
    }
    if whole_system {
        command.arg("/");
    } else {
        command.arg("--");
        command.args(paths);
    }
    let status = restic::loud(command)?;
    if !dry_run {
        crate::storage::backup_schedule::record(&host.name, status.code().unwrap_or(-1));
    }
    match status.code() {
        Some(0) => Ok(Outcome::Done(if json || dry_run {
            String::new()
        } else {
            format!("Backed up {}.", host.name)
        })),
        Some(restic::exit::INCOMPLETE) => Ok(Outcome::Done(
            "Backed up, except files restic could not read (listed above).".to_owned(),
        )),
        Some(restic::exit::LOCKED) => Err(Failure(
            CliError::new(Code::Failed, "the repository is locked by another run")
                .hint("wait for it to finish; a lock left by a crash expires by itself"),
        )),
        _ => Err("the backup failed (restic said why, above)".into()),
    }
}

pub(super) async fn snapshots(json: bool, all_hosts: bool) -> Done {
    let host = Host::require()?;
    let program = restic::ensure().await?;
    let mut command = restic::command(&program, &host.credentials);
    command.arg("snapshots");
    if !all_hosts {
        command.args(["--host", &host.name]);
    }
    if json {
        command.arg("--json");
    }
    let status = restic::loud(command)?;
    if status.success() {
        Ok(Outcome::Done(String::new()))
    } else {
        Err("restic could not list the snapshots (it said why, above)".into())
    }
}

/// How `restore` was asked to restore.
pub(super) struct Restore {
    pub(super) target: Option<PathBuf>,
    pub(super) in_place: bool,
    pub(super) from_host: Option<String>,
    pub(super) include_system: bool,
    pub(super) path: Option<String>,
    pub(super) yes: bool,
}

/// One snapshot as `restic snapshots --json` lists it.
pub(super) struct Snapshot {
    pub(super) id: String,
    pub(super) short_id: String,
    pub(super) host: String,
    pub(super) time: String,
}

pub(super) fn find_snapshot(
    program: &Path,
    credentials: &Credentials,
    wanted: &str,
    host: &str,
) -> Result<Snapshot, Failure> {
    let mut command = restic::command(program, credentials);
    command.args(["snapshots", "--json"]);
    if wanted == "latest" {
        command.args(["--latest", "1", "--host", host]);
    } else {
        if wanted.is_empty() || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure(CliError::new(
                Code::Usage,
                "a snapshot is its id (hex, as `erpc backup snapshots` shows it) or `latest`",
            )));
        }
        command.arg(wanted);
    }
    let ran = restic::quiet(command)?;
    if !ran.status.success() {
        return Err(format!("restic could not find the snapshot: {}", ran.reason()).into());
    }
    let listed: Vec<Value> =
        serde_json::from_str(&ran.stdout).map_err(|_| "restic's snapshot list was unreadable")?;
    let item = listed.last().ok_or_else(|| {
        if wanted == "latest" {
            format!("{host} has no snapshots yet")
        } else {
            format!("there is no snapshot {wanted}")
        }
    })?;
    let text = |k: &str| item[k].as_str().unwrap_or_default().to_owned();
    Ok(Snapshot {
        id: text("id"),
        short_id: text("short_id"),
        host: text("hostname"),
        time: text("time"),
    })
}

pub(super) async fn restore(json: bool, wanted: &str, how: &Restore) -> Done {
    // The directory, written one way only, so restic restores the same
    // directory the excludes are written again for.
    let under = how
        .path
        .as_deref()
        .map(snapshot_dir)
        .transpose()
        .map_err(|e| Failure(CliError::new(Code::Usage, e)))?;
    let excludes = restore_excludes(how.include_system, under.as_deref());
    if excludes.chunks(2).any(|pair| pair[1] == "/**") {
        return Err(Failure(CliError::new(
            Code::Usage,
            "that directory is left out of every restore: it is key material, or this machine's \
             system identity (see --include-system)",
        )));
    }
    let host = Host::require()?;
    let program = restic::ensure().await?;
    let from = how.from_host.clone().unwrap_or_else(|| host.name.clone());
    let snapshot = find_snapshot(&program, &host.credentials, wanted, &from)?;
    if snapshot.host != from {
        return Err(Failure(
            CliError::new(
                Code::Failed,
                format!(
                    "snapshot {} was made on {}, not {from}",
                    snapshot.short_id,
                    crate::storage::clean(&snapshot.host)
                ),
            )
            .hint(format!(
                "pass --from-host {} to restore it here",
                crate::storage::clean(&snapshot.host)
            )),
        ));
    }
    let (source, target) = restore_plan(
        &snapshot,
        under.as_deref(),
        how.in_place,
        how.target.as_deref(),
    );
    if how.in_place {
        crate::cli::interrupt::say(&format!(
            "Restore {} of snapshot {} of {} ({}) over this machine, into {}. Files it holds \
             replace the ones there.",
            under.as_deref().unwrap_or("everything"),
            snapshot.short_id,
            crate::storage::clean(&snapshot.host),
            crate::storage::clean(&snapshot.time),
            target.display(),
        ));
        crate::node::common::go_ahead(how.yes, "nothing was restored")?;
    } else if target.exists() {
        return Err(Failure(
            CliError::new(Code::Failed, format!("{} exists already", target.display()))
                .hint("a restore goes into a new directory; name another with --target"),
        ));
    }
    let mut command = restic::command(&program, &host.credentials);
    command
        .args(["restore", &source, "--target"])
        .arg(&target)
        .args(excludes);
    if json {
        command.arg("--json");
    }
    let status = restic::loud(command)?;
    if !status.success() {
        return Err("the restore failed (restic said why, above)".into());
    }
    if json {
        // restic printed its own JSON; a second document would break it.
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(format!(
        "Restored snapshot {} into {}.\nThe key-file names docs/backup.md lists were left out{}.",
        snapshot.short_id,
        target.display(),
        if how.include_system {
            ""
        } else {
            ", and so was this machine's system identity"
        }
    )))
}

pub(super) async fn check(json: bool, read_data: &str) -> Done {
    if !read_data
        .bytes()
        .all(|b| b.is_ascii_digit() || b"%/.".contains(&b))
        || read_data.is_empty()
    {
        return Err(Failure(CliError::new(
            Code::Usage,
            "--read-data is a share, such as 5% or 1/20",
        )));
    }
    let host = Host::require()?;
    let program = restic::ensure().await?;
    let mut command = restic::command(&program, &host.credentials);
    command.args(["check", "--read-data-subset", read_data]);
    if json {
        command.arg("--json");
    }
    let status = restic::loud(command)?;
    if status.success() {
        Ok(Outcome::Done(String::new()))
    } else {
        Err("the check found a problem (restic said what, above)".into())
    }
}
