// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Removes the oldest releases past `keep`, never `current` or `previous`.
pub(super) fn prune(dir: &Path, keep: u8) -> Result<Vec<String>, String> {
    let keep = usize::from(keep.max(1));
    let held = [pointed(dir, "current"), pointed(dir, "previous")];
    let ids = release_ids(dir)?;
    let mut removed = Vec::new();
    let excess = ids.len().saturating_sub(keep);
    for id in ids.into_iter().take(excess) {
        if held.iter().any(|h| h.as_deref() == Some(id.as_str())) {
            continue;
        }
        std::fs::remove_dir_all(dir.join("releases").join(&id))
            .map_err(|e| format!("could not remove release {id}: {e}"))?;
        removed.push(id);
    }
    Ok(removed)
}

/// Runs `systemctl` with `args`.
pub(crate) fn systemctl(args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new("systemctl")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("could not run systemctl: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "systemctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// What `setup` was asked to do about an agent that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asked {
    /// Neither flag: restart it only when what it runs from changed.
    IfChanged,
    /// `--restart-agent`: its binary was just replaced.
    Restart,
    /// `--keep-agent`: leave it running, whatever changed.
    Keep,
}

impl Asked {
    /// From the flags. They are not given together; were they, keeping
    /// comes first: a restarted agent has neither the key nor the secrets,
    /// and `--keep-agent` says nothing follows that hands them back.
    pub(super) const fn from_flags(restart_agent: bool, keep_agent: bool) -> Self {
        match (keep_agent, restart_agent) {
            (true, _) => Self::Keep,
            (false, true) => Self::Restart,
            (false, false) => Self::IfChanged,
        }
    }
}

/// What `setup` does about the worker's agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AgentNext {
    /// It does not run: it is started. It comes up locked, and there is
    /// nothing to lose.
    Start,
    /// It runs, and is restarted: it comes back locked.
    Restart,
    /// It runs what is installed: left as it is.
    Leave,
    /// It runs and was asked to be kept: left as it is, whatever changed.
    Keep,
}

impl AgentNext {
    /// From whether the unit is active, what was asked, and whether what
    /// the agent runs from changed: its unit's text, or the agent
    /// installed since it started.
    pub(super) const fn of(active: bool, asked: Asked, changed: bool) -> Self {
        match (active, asked, changed) {
            (false, ..) => Self::Start,
            (true, Asked::Keep, _) => Self::Keep,
            (true, Asked::Restart, _) | (true, Asked::IfChanged, true) => Self::Restart,
            (true, Asked::IfChanged, false) => Self::Leave,
        }
    }

    /// As the answer names it.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "started",
            Self::Restart => "restarted",
            Self::Leave => "running",
            Self::Keep => "kept",
        }
    }
}

/// Whether `a` and `b` are two files rather than one; `None` when either
/// cannot be read.
pub(super) fn differ(a: &Path, b: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let (a, b) = (std::fs::metadata(a).ok()?, std::fs::metadata(b).ok()?);
    Some((a.dev(), a.ino()) != (b.dev(), b.ino()))
}

/// How `setup` asks systemd: [`systemctl`], or a test's.
pub(super) type Systemctl<'a> = &'a dyn Fn(&[&str]) -> Result<String, String>;

/// What `setup` changes outside the worker's directory: where it writes,
/// and how it asks systemd. The server's own ([`Host::real`]), or a
/// test's.
pub(super) struct Host<'a> {
    /// Where systemd reads the worker's unit from.
    pub(super) units: &'a Path,
    /// What keeps needrestart from the workers.
    pub(super) needrestart: &'a Path,
    pub(super) systemctl: Systemctl<'a>,
}

impl Host<'static> {
    /// The server `ctl` runs on.
    pub(super) fn real() -> Self {
        Self {
            units: Path::new("/etc/systemd/system"),
            needrestart: Path::new(server::NEEDRESTART_CONF),
            systemctl: &systemctl,
        }
    }
}

/// The agent installed, as a file: the one this `ctl` runs from.
pub(crate) const INSTALLED: &str = "/proc/self/exe";

/// Whether process `pid`, as `proc` (the server's `/proc`) has it, runs
/// the file `installed`; `None` when that cannot be told (no such process,
/// or a file that cannot be read). The files themselves are compared, by
/// device and inode, not their paths: a binary replaced while it ran
/// keeps running from a file that has no name any more.
///
/// The one way a unit's main process is told from the agent installed:
/// a worker's agent here ([`runs_another_agent`]), and its WAF's proxy
/// ([`crate::wafctl`]).
pub(crate) fn runs_installed(proc: &Path, pid: u32, installed: &Path) -> Option<bool> {
    differ(&proc.join(pid.to_string()).join("exe"), installed).map(|other| !other)
}

/// Whether the agent that runs as `unit` is not the one installed, which
/// is the one this `ctl` runs from: an agent replaced while it ran, and
/// kept then (`--keep-agent`) or never restarted since. `false` when that
/// cannot be told.
pub(super) fn runs_another_agent(unit: &str, systemctl: Systemctl<'_>) -> bool {
    let Ok(pid) = systemctl(&["show", "--property=MainPID", "--value", unit]) else {
        return false;
    };
    let Ok(pid) = pid.trim().parse() else {
        return false;
    };
    runs_installed(Path::new("/proc"), pid, Path::new(INSTALLED)) == Some(false)
}

/// `setup`: the worker's directory and unit, written when they differ, and
/// its agent running. An agent that runs is restarted when `asked` says
/// its binary was just replaced, when its unit changed, or when it is not
/// the agent installed; it comes back locked. Asked to keep it, it is left
/// running whatever changed, and the answer says whether something newer
/// waits for its next restart: the unit is written all the same, so that
/// restart uses it.
///
/// needrestart is told to leave the workers alone first, before the unit
/// is written or its agent started; when that cannot be written the answer
/// says why (`needrestart_error`), and the setup goes on.
pub(super) fn setup(
    id: &str,
    dir: &Path,
    socket: &Path,
    asked: Asked,
    host: &Host<'_>,
) -> Result<Value, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let systemctl = host.systemctl;
    std::fs::create_dir_all(dir.join("releases"))
        .map_err(|e| format!("could not make {}: {e}", dir.display()))?;
    for d in [dir.to_owned(), dir.join("releases")] {
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("could not set {}'s mode: {e}", d.display()))?;
    }
    // Before anything installs a package on this server: needrestart would
    // restart the workers after it, and a restarted agent has no key.
    let needrestart = keep_from_needrestart(host.needrestart).err();
    let unit_path = host.units.join(server::unit_name(id));
    let wanted = server::unit(id);
    let written = std::fs::read_to_string(&unit_path).ok().as_deref() != Some(wanted.as_str());
    if written {
        std::fs::write(&unit_path, &wanted)
            .and_then(|()| {
                std::fs::set_permissions(&unit_path, std::fs::Permissions::from_mode(0o644))
            })
            .map_err(|e| format!("could not write {}: {e}", unit_path.display()))?;
        systemctl(&["daemon-reload"])?;
    }
    let unit = server::unit_name(id);
    systemctl(&["enable", "--quiet", &unit])?;
    let active = systemctl(&["is-active", &unit]).is_ok();
    // An agent kept while a newer one was installed is not the one
    // installed: the next setup that may restart it does.
    let changed = written || (active && runs_another_agent(&unit, systemctl));
    let next = AgentNext::of(active, asked, changed);
    match next {
        AgentNext::Start => {
            systemctl(&["start", &unit])?;
        }
        AgentNext::Restart => {
            systemctl(&["restart", &unit])?;
        }
        AgentNext::Leave | AgentNext::Keep => {}
    }
    // The agent answers once its socket is there.
    let since = Instant::now();
    while agent_status(socket).is_err() {
        if since.elapsed() > Duration::from_secs(15) {
            return Err(format!(
                "the agent did not come up: see journalctl -u {unit}"
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(json!({
        "ok": true,
        "unit": if written { "written" } else { "unchanged" },
        "agent": next.as_str(),
        "newer_waits": next == AgentNext::Keep && changed,
        "needrestart_error": needrestart,
    }))
}

/// Writes what keeps needrestart from restarting a worker
/// ([`server::needrestart_conf`]) to `path`, when it is not there as it
/// should be. On a server without needrestart the file waits for it. The
/// file is 0644 and a directory made for it 0755, whatever the umask, as
/// the rest of needrestart's configuration is.
pub(super) fn keep_from_needrestart(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let wanted = server::needrestart_conf();
    if std::fs::read_to_string(path).ok().as_deref() == Some(wanted.as_str()) {
        return Ok(());
    }
    let failed = |e: std::io::Error| format!("could not write {}: {e}", path.display());
    if let Some(dir) = path.parent() {
        make_dirs(dir).map_err(failed)?;
    }
    std::fs::write(path, wanted).map_err(failed)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).map_err(failed)
}

/// Makes `dir`, and the directories above it that are not there, 0755
/// whatever the umask. One that is there is left as it is.
pub(super) fn make_dirs(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    if let Some(above) = dir.parent() {
        make_dirs(above)?;
    }
    std::fs::create_dir(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
}

/// Copies `from` into `to`: directories 0755, files 0644, `bin` 0755, all
/// root's.
pub(super) fn copy_tree(from: &Path, to: &Path, bin: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(to).map_err(|e| format!("could not make {}: {e}", to.display()))?;
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    for entry in
        std::fs::read_dir(from).map_err(|e| format!("could not list {}: {e}", from.display()))?
    {
        let entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target, "")?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &target)
                .map_err(|e| format!("could not copy {}: {e}", entry.path().display()))?;
            let mode = if entry.file_name() == bin {
                0o755
            } else {
                0o644
            };
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))
                .map_err(|e| e.to_string())?;
        }
        // Links and anything else in an upload are left behind.
    }
    Ok(())
}
