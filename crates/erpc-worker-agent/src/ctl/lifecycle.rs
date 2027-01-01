// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// `install`: the staged upload of `id`'s release, moved into its releases
/// and checked against its digests; nothing is kept when a digest differs,
/// or when the release is probed on the health port of another worker
/// that `runs` says is kept running ([`port_clash`]).
pub(super) fn install(
    id: &str,
    dir: &Path,
    uploads: &Path,
    release_id: &str,
    runs: impl Fn(&str) -> bool,
) -> Result<Value, String> {
    if !release::is_id(release_id) {
        return Err(format!("`{release_id}` is not a release id"));
    }
    let staged = uploads.join(id).join(release_id);
    let target = dir.join("releases").join(release_id);
    if target.exists() {
        // Installed by an earlier deploy that went no further.
        let (_, _, launch) = checked(dir, release_id)?;
        let _ = std::fs::remove_dir_all(&staged);
        if let Some(taken) = port_clash(dir, &launch, &runs) {
            return Err(taken);
        }
        return Ok(json!({ "ok": true, "release": release_id, "installed": false }));
    }
    let record = std::fs::read_to_string(staged.join(release::FILE_NAME))
        .map_err(|e| format!("nothing staged for {release_id}: {e}"))?;
    let bin = Release::parse(&record)?.bin;
    let tmp = dir
        .join("releases")
        .join(format!(".{release_id}.{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    copy_tree(&staged, &tmp, &bin)?;
    std::fs::rename(&tmp, &target).map_err(|e| {
        let _ = std::fs::remove_dir_all(&tmp);
        format!("could not move release {release_id} into place: {e}")
    })?;
    // Refused here, before the key or a secret is asked for: a release
    // that cannot have its health port is not kept.
    let refused = match checked(dir, release_id) {
        Ok((_, _, launch)) => port_clash(dir, &launch, &runs),
        Err(e) => Some(e),
    };
    if let Some(why) = refused {
        let _ = std::fs::remove_dir_all(&target);
        return Err(why);
    }
    let _ = std::fs::remove_dir_all(&staged);
    // The worker's upload directory too, once nothing else is staged in it.
    let _ = std::fs::remove_dir(uploads.join(id));
    Ok(json!({ "ok": true, "release": release_id, "installed": true }))
}

/// `remove`: the worker stopped and gone: its unit, its releases, its
/// state, its WAF, and anything staged for it.
pub(super) fn remove(id: &str, dir: &Path) -> Result<Value, String> {
    // Asked first, so that a firewall change another worker has waiting
    // refuses the removal with the worker still as it was.
    let held = crate::firewall::hold()?;
    let unit = server::unit_name(id);
    let unit_path = PathBuf::from("/etc/systemd/system").join(&unit);
    if unit_path.exists() {
        let _ = systemctl(&["disable", "--now", "--quiet", &unit]);
        // The dynamic user's state directory goes with the unit.
        let _ = systemctl(&["clean", "--what=state", "--what=runtime", &unit]);
        std::fs::remove_file(&unit_path)
            .map_err(|e| format!("could not remove {}: {e}", unit_path.display()))?;
        systemctl(&["daemon-reload"])?;
    }
    if dir.exists() {
        std::fs::remove_dir_all(dir)
            .map_err(|e| format!("could not remove {}: {e}", dir.display()))?;
    }
    let _ = std::fs::remove_dir_all(PathBuf::from(UPLOADS).join(id));
    // Its WAF goes too, which would only answer 502 from now on. A failure
    // is said, and does not keep the port open: that is closed below.
    let waf = wafctl::remove(&wafctl::Host::server(), id).err();
    // Its backup timer goes too, which would only fail from now on; the
    // snapshots in the repository stay. A failure here is said, and does
    // not keep the port open.
    let backup = crate::backup::remove(id).err();
    // Its opening goes too; closing a port cannot lock anyone out, so the
    // table is replaced at once.
    let firewall = crate::firewall::close(id, &held)?;
    Ok(json!({
        "ok": true,
        "removed": id,
        "firewall": firewall,
        "backup_error": backup,
        "waf_error": waf,
    }))
}

/// `status`: the agent's, with the releases on disk, and the worker's WAF
/// (null when it has none).
pub(super) fn status(id: &str, dir: &Path, socket: &Path) -> Result<Value, String> {
    let agent = agent_status(socket);
    Ok(json!({
        "ok": agent.is_ok(),
        "agent": agent.as_ref().ok(),
        "error": agent.as_ref().err(),
        "current": pointed(dir, "current"),
        "previous": pointed(dir, "previous"),
        "releases": release_ids(dir)?.len(),
        "waf": wafctl::status(&wafctl::Host::server(), id),
    }))
}
