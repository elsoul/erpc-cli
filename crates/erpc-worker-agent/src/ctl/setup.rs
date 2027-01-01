// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A release on disk, checked: its records parse, its binary and files
/// have the digests `release.json` states, and its launch file names the
/// same binary.
pub(super) fn checked(dir: &Path, id: &str) -> Result<(PathBuf, Release, Launch), String> {
    if !release::is_id(id) {
        return Err(format!("`{id}` is not a release id"));
    }
    let release_dir = dir.join("releases").join(id);
    let read = |name: &str| {
        std::fs::read_to_string(release_dir.join(name))
            .map_err(|e| format!("release {id} has no readable {name}: {e}"))
    };
    let release = Release::parse(&read(release::FILE_NAME)?)?;
    let launch = Launch::parse(&read(server::LAUNCH_FILE)?)?;
    if release.id != id {
        return Err(format!(
            "release {id}'s release.json says it is {}",
            release.id
        ));
    }
    if launch.bin != release.bin {
        return Err(format!(
            "release {id} launches {}, and was built as {}",
            launch.bin, release.bin
        ));
    }
    if sha256(&release_dir.join(&release.bin))? != release.sha256 {
        return Err(format!(
            "release {id}'s binary is not the one that was built; it is not used"
        ));
    }
    for file in &release.files {
        if sha256(&release_dir.join(&file.path))? != file.sha256 {
            return Err(format!(
                "release {id}'s {} is not the one that was shipped",
                file.path
            ));
        }
    }
    Ok((release_dir, release, launch))
}

/// Waits until the agent runs `id` healthy, or says why it did not.
pub(super) fn healthy(socket: &Path, id: &str, timeout: Duration) -> Result<Status, String> {
    let started = Instant::now();
    let mut last = None;
    while started.elapsed() < timeout {
        let status = agent_status(socket)?;
        if status.release.as_deref() == Some(id) && status.healthy {
            return Ok(status);
        }
        if status.state == "locked" {
            return Err(status
                .reason
                .unwrap_or_else(|| "the worker is locked".to_owned()));
        }
        // A start the agent refused (the port is taken, the binary would
        // not run) does not come good by waiting: the agent tries again
        // only when something changes.
        if status.state == "waiting"
            && status.release.is_none()
            && let Some(refused) = &status.reason
        {
            return Err(refused.clone());
        }
        last = Some(status);
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(match last {
        Some(s) => format!(
            "release {id} was not healthy within {}s (state {}, last exit {})",
            timeout.as_secs(),
            s.state,
            s.last_exit.unwrap_or_else(|| "none".to_owned())
        ),
        None => format!("release {id} was not healthy within {}s", timeout.as_secs()),
    })
}

/// Whether a worker's agent is asked to keep its app running, as the
/// `wanted` file in its state says ([`kept_running`]).
pub(super) fn wanted_running(worker: &str) -> bool {
    kept_running(&server::wanted_file(&server::state_dir(worker)))
}

/// What a worker's `wanted` file says of its app: kept running, unless the
/// file says it is not.
///
/// This is read as root, and the file is in the worker's state directory,
/// which its app can write to. So it is opened without following a link
/// and without waiting (a FIFO would hold `ctl` here, with its own
/// worker's lock held), only a regular file is read, and no more of it
/// than [`MAX_WANTED`].
///
/// - No file: the agent was never asked to run the app. Not kept running.
/// - `0`: stopped. Not kept running.
/// - `1`: kept running.
/// - Anything else (a link, a FIFO, a directory, more than the agent
///   writes, other words): not what the agent writes, so nothing is known.
///   It counts as kept running. That errs towards refusing a release on
///   the worker's port, which costs a deploy on another port. The other
///   way, two apps could be given one port, and whichever starts first
///   would keep the other from starting.
pub(crate) fn kept_running(wanted: &Path) -> bool {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::open(wanted, flags, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(rustix::io::Errno::NOENT) => return false,
        Err(_) => return true,
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return true;
    }
    let mut said = Vec::new();
    match file.take(MAX_WANTED + 1).read_to_end(&mut said) {
        Ok(read) if read as u64 <= MAX_WANTED => said.trim_ascii() != b"0",
        _ => true,
    }
}

/// The refusal for a release whose health port is another worker's on
/// this server: one that is kept running (`runs`, by its name) and whose
/// release in use is probed on the same port. Two apps cannot listen on
/// one port, and the probe would take the other's answer for this app's.
/// Only health ports are compared: a release without a health URL, or
/// beside a neighbour without one, is not refused here.
pub(super) fn port_clash(
    dir: &Path,
    launch: &Launch,
    runs: impl Fn(&str) -> bool,
) -> Option<String> {
    let port_of = |launch: &Launch| {
        let url = launch.health.http.as_deref()?;
        server::health_address(url).map(|address| address.port())
    };
    let ours = port_of(launch)?;
    let this = dir.file_name()?;
    let mut others: Vec<_> = std::fs::read_dir(dir.parent()?)
        .ok()?
        .flatten()
        .filter(|entry| entry.file_name() != this)
        .collect();
    others.sort_by_key(std::fs::DirEntry::file_name);
    others.into_iter().find_map(|entry| {
        let name = entry.file_name().to_str()?.to_owned();
        let text =
            std::fs::read_to_string(entry.path().join("current").join(server::LAUNCH_FILE)).ok()?;
        let theirs = Launch::parse(&text).ok()?;
        (port_of(&theirs) == Some(ours) && runs(&name))
            .then(|| server::port_taken(ours, Some(&name)))
    })
}

pub(super) fn restart(socket: &Path) -> Result<(), String> {
    let reply = ask(socket, br#"{"op":"restart"}"#)?;
    // A restart that cannot start says so in the status; the health wait
    // reports it.
    if reply.ok || reply.status.is_some() {
        Ok(())
    } else {
        Err(reply
            .error
            .unwrap_or_else(|| "the agent refused".to_owned()))
    }
}

/// `activate`: `id` made current and waited for, and the release before
/// put back when it does not come up healthy. `runs` says whether another
/// worker on the server is kept running ([`port_clash`]).
pub(super) fn activate(
    dir: &Path,
    socket: &Path,
    id: &str,
    runs: impl Fn(&str) -> bool,
) -> Result<Value, String> {
    let (_, _, launch) = checked(dir, id)?;
    let before = pointed(dir, "current");
    let before_previous = pointed(dir, "previous");
    if before.as_deref() == Some(id) {
        return Ok(json!({ "ok": true, "release": id, "changed": false }));
    }
    if let Some(taken) = port_clash(dir, &launch, runs) {
        // Said before anything is switched: the release in use stays.
        return Ok(json!({ "ok": false, "release": id, "error": taken, "unchanged": true }));
    }
    point(dir, "current", id)?;
    if let Some(old) = &before {
        point(dir, "previous", old)?;
    }
    restart(socket)?;
    let timeout = Duration::from_secs(u64::from(launch.health.timeout_secs)) + SLACK;
    match healthy(socket, id, timeout) {
        Ok(status) => {
            let removed = prune(dir, launch.keep_releases)?;
            Ok(json!({
                "ok": true,
                "release": id,
                "previous": before,
                "changed": true,
                "status": status,
                "removed": removed,
            }))
        }
        Err(why) => {
            let Some(old) = before else {
                // A first release with nothing to go back to: leave it
                // stopped rather than failing over and over.
                let _ = ask(socket, br#"{"op":"stop"}"#);
                return Ok(
                    json!({ "ok": false, "release": id, "error": why, "rolled_back": false }),
                );
            };
            point(dir, "current", &old)?;
            if let Some(p) = &before_previous {
                point(dir, "previous", p)?;
            }
            restart(socket)?;
            let back = healthy(socket, &old, timeout);
            Ok(json!({
                "ok": false,
                "release": id,
                "error": why,
                "rolled_back": true,
                "running": old,
                "running_healthy": back.is_ok(),
            }))
        }
    }
}

/// `rollback`: the previous release, or `to`, made current and waited
/// for. `runs` is as for [`activate`]: the release gone back to may be
/// probed on a port a neighbour was given since.
pub(super) fn rollback(
    dir: &Path,
    socket: &Path,
    to: Option<&str>,
    runs: impl Fn(&str) -> bool,
) -> Result<Value, String> {
    let current = pointed(dir, "current");
    let target = match to {
        Some(id) => id.to_owned(),
        None => pointed(dir, "previous").ok_or("there is no previous release to go back to")?,
    };
    if current.as_deref() == Some(target.as_str()) {
        return Ok(json!({ "ok": true, "release": target, "changed": false }));
    }
    let (_, _, launch) = checked(dir, &target)?;
    if let Some(taken) = port_clash(dir, &launch, runs) {
        // Said before anything is switched: the release in use stays.
        return Ok(json!({ "ok": false, "release": target, "error": taken, "unchanged": true }));
    }
    point(dir, "current", &target)?;
    if let Some(old) = &current {
        point(dir, "previous", old)?;
    }
    restart(socket)?;
    let timeout = Duration::from_secs(u64::from(launch.health.timeout_secs)) + SLACK;
    let result = healthy(socket, &target, timeout);
    Ok(json!({
        "ok": result.is_ok(),
        "release": target,
        "previous": current,
        "changed": true,
        "error": result.err(),
    }))
}

/// Every release kept, newest first, with what its record says.
pub(super) fn releases(dir: &Path) -> Result<Vec<Value>, String> {
    let current = pointed(dir, "current");
    let previous = pointed(dir, "previous");
    let mut ids = release_ids(dir)?;
    ids.reverse();
    Ok(ids
        .into_iter()
        .map(|id| {
            let record =
                std::fs::read_to_string(dir.join("releases").join(&id).join(release::FILE_NAME))
                    .ok()
                    .and_then(|t| Release::parse(&t).ok());
            json!({
                "id": id,
                "current": current.as_deref() == Some(id.as_str()),
                "previous": previous.as_deref() == Some(id.as_str()),
                "built_at": record.as_ref().map(|r| r.built_at.clone()),
                "sha256": record.as_ref().map(|r| r.sha256.clone()),
                "commit": record.as_ref().and_then(|r| r.source.as_ref().map(|s| s.commit.clone())),
                "dirty": record.as_ref().and_then(|r| r.source.as_ref().map(|s| s.dirty)),
            })
        })
        .collect())
}

/// The release directories, oldest first (the ids sort by time).
pub(super) fn release_ids(dir: &Path) -> Result<Vec<String>, String> {
    let entries = match std::fs::read_dir(dir.join("releases")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("could not list the releases: {e}")),
    };
    let mut ids: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| release::is_id(n))
        .collect();
    ids.sort();
    Ok(ids)
}
