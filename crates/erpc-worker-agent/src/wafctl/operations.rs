// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Host<'_> {
    /// Where the note of an apply of worker `id` that has not finished
    /// is: beside its config, in a directory of root's.
    pub(super) fn unfinished_path(&self, id: &str) -> PathBuf {
        self.configs.join(format!("{id}.applying"))
    }

    /// Whether an apply set out to write one of worker `id`'s files and
    /// the proxy has not been started from them since: its note is there
    /// ([`Host::begin`]). Anything at that path counts.
    pub(super) fn unfinished(&self, id: &str) -> bool {
        std::fs::symlink_metadata(self.unfinished_path(id)).is_ok()
    }

    /// Leaves the note that worker `id`'s files are being changed, before
    /// the first of them is written. An apply that ends from here on,
    /// before the proxy is restarted, is known by it.
    ///
    /// # Errors
    ///
    /// When the note cannot be written: nothing is written without it.
    pub(super) fn begin(&self, id: &str) -> Result<(), String> {
        put(&self.unfinished_path(id), UNFINISHED, 0o644).map(|_| ())
    }

    /// Takes the note away: systemd has read the unit files again and has
    /// been asked to start or restart worker `id`'s proxy, so what runs
    /// now was started from the files as they are.
    ///
    /// A note that cannot be removed stays, and this says why: its path
    /// and the system's reason. Until root removes it, every apply
    /// restarts the proxy and `status` says `before_config`, naming the
    /// note where it can tell ([`Host::stuck`]).
    pub(super) fn settled(&self, id: &str) -> Option<String> {
        let path = self.unfinished_path(id);
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Some(printable(&format!("{}: {e}", path.display()), SAID))
            }
            _ => None,
        }
    }

    /// Why what is at the note's path for worker `id` cannot be removed,
    /// as far as that can be told without trying ([`kept_by`]), after the
    /// path. None when nothing is there, or nothing found stands in the
    /// way. `status` says it, so that such a note is not taken for one an
    /// apply that was ended left.
    pub(super) fn stuck(&self, id: &str) -> Option<String> {
        use rustix::fs::{AtFlags, CWD, FileType, StatxFlags};
        let path = self.unfinished_path(id);
        let found =
            rustix::fs::statx(CWD, &path, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE).ok()?;
        // A filesystem that does not keep an attribute leaves its bit
        // clear (`stx_attributes_mask` says which it keeps).
        let why = kept_by(
            FileType::from_raw_mode(u32::from(found.stx_mode)),
            found.stx_attributes,
        )?;
        Some(printable(&format!("{}: {why}", path.display()), SAID))
    }

    /// Writes worker `id`'s config and unit where they differ from what
    /// is there, the note first ([`Host::begin`]), and says of each
    /// whether it was written. Both are root's to write and anyone's to
    /// read: the proxy runs as a user of its own, and neither holds a
    /// secret.
    pub(super) fn write(&self, id: &str, config: &str, unit: &str) -> Result<(bool, bool), String> {
        let (config_path, unit_path) = (self.config_path(id), self.unit_path(id));
        let differs =
            |path: &Path, text: &str| std::fs::read_to_string(path).ok().as_deref() != Some(text);
        if differs(&config_path, config) || differs(&unit_path, unit) {
            self.begin(id)?;
        }
        let config = put(&config_path, config, 0o644)?;
        Ok((config, put(&unit_path, unit, 0o644)?))
    }

    /// When worker `id`'s files last changed: the later of its config's
    /// time and its unit's ([`changed_at`]). None when either cannot be
    /// looked at.
    pub(super) fn files_changed_at(&self, id: &str) -> Option<u64> {
        let config = changed_at(&self.config_path(id))?;
        let unit = changed_at(&self.unit_path(id))?;
        Some(config.max(unit))
    }

    /// Whether the main process of `unit` was started after worker `id`'s
    /// files last changed, its config and its unit, by systemd's time for
    /// the one and the kernel's for the others. Not while an apply that
    /// set out to write them is unfinished, whatever the times say: the
    /// proxy has not been restarted from them by an apply since
    /// ([`Host::unfinished`]).
    pub(super) fn started(&self, unit: &str, id: &str) -> Started {
        if self.unfinished(id) {
            return Started::BeforeConfig;
        }
        let started = micros(&self.systemd.started(unit));
        match (started, self.files_changed_at(id)) {
            (Some(started), Some(changed)) if started >= changed + TICK_MICROS => {
                Started::AfterConfig
            }
            (Some(_), Some(_)) => Started::BeforeConfig,
            _ => Started::Unknown,
        }
    }

    /// Lets the clock get a tick past the time of worker `id`'s files,
    /// the later of the two, where it is not yet ([`until_past`]), so
    /// that a proxy started next is dated after both by enough to tell.
    pub(super) fn past_the_files(&self, id: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|now| u64::try_from(now.as_micros()).ok());
        if let (Some(now), Some(changed)) = (now, self.files_changed_at(id)) {
            std::thread::sleep(until_past(now, changed));
        }
    }

    /// What `waf-apply` does with the proxy of `unit`, worker `id`'s:
    /// `changed` says whether this apply wrote one of its files.
    ///
    /// A proxy that runs is restarted for new files, and for a new agent:
    /// the one installed may read the same config otherwise than the one
    /// that runs as the proxy, and has its fixes. And for a config or a
    /// unit that changed after it started, though not by this apply: it
    /// runs the file from before. Where which agent runs, or when the
    /// proxy started, cannot be told, it is restarted too, so that what
    /// runs after this is the agent installed, with these files. A server
    /// where either can never be told has its proxy restarted by every
    /// deploy, which forgets its bans and its counts.
    pub(super) fn next(&self, unit: &str, id: &str, changed: bool) -> Next {
        if self.state(unit) != "active" {
            return Next::Start;
        }
        if changed {
            return Next::Restart("changed");
        }
        match self.binary(unit) {
            Binary::Installed => match self.started(unit, id) {
                Started::AfterConfig => Next::Leave,
                Started::BeforeConfig => Next::Restart("older_than_config"),
                Started::Unknown => Next::Restart("unknown_start"),
            },
            Binary::Other => Next::Restart("other_binary"),
            Binary::Unknown => Next::Restart("unknown_binary"),
        }
    }

    /// Which agent binary the main process of `unit` runs
    /// ([`crate::ctl::runs_installed`]).
    pub(super) fn binary(&self, unit: &str) -> Binary {
        let pid = self.systemd.pid(unit);
        match crate::ctl::runs_installed(&self.proc, pid, &self.agent) {
            Some(true) => Binary::Installed,
            Some(false) => Binary::Other,
            None => Binary::Unknown,
        }
    }

    /// What systemd calls `unit`, when it is one of systemd's words for a
    /// state (lower-case letters and hyphens); `unknown` otherwise. It is
    /// said to erpc, which shows it.
    pub(super) fn state(&self, unit: &str) -> String {
        let state = self.systemd.state(unit);
        let word = !state.is_empty()
            && state.len() <= 32
            && state.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        if word { state } else { "unknown".to_owned() }
    }

    pub(super) fn unit_path(&self, id: &str) -> PathBuf {
        self.units.join(server::waf_unit_name(id))
    }

    pub(super) fn config_path(&self, id: &str) -> PathBuf {
        self.configs.join(format!("{id}.json"))
    }

    /// Where worker `id`'s proxy writes its stats:
    /// [`server::waf_stats_path`], under this host's runtime directory.
    pub(super) fn stats_path(&self, id: &str) -> PathBuf {
        let path = server::waf_stats_path(id);
        self.runtime
            .join(path.strip_prefix("/run/").unwrap_or(&path))
    }
}

/// The config `waf-apply` is handed on standard input.
pub(crate) fn config_on_stdin() -> Result<String, String> {
    let mut text = String::new();
    std::io::stdin()
        .lock()
        .take(MAX_CONFIG + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("could not read standard input: {e}"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CONFIG {
        return Err("the WAF config on standard input is larger than one can be".to_owned());
    }
    Ok(text)
}

/// What an apply that went through did: whether it wrote either file,
/// what it did with the proxy and why, and why the note could not be
/// removed, where it could not.
pub(super) type Applied = (bool, &'static str, Option<&'static str>, Option<String>);

/// What a worker's WAF was before `waf-apply` changed it.
pub(super) struct Before {
    pub(super) config: Option<String>,
    pub(super) unit: Option<String>,
}
