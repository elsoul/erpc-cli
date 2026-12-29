// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use super::Snapshot;

/// Key material and credentials, relative to a home directory. A backup
/// never carries them and a restore never writes them: the same list as
/// `slv backup`, plus erpc's own. In restic a `*` stays inside one path
/// component and `**` stands for any number of directories, none
/// included, so the key-file names are matched at any depth under a home
/// directory and the fixed places are matched where they are.
pub(super) const HOME_SECRETS: &[&str] = &[
    "**/*keypair*.json",
    "**/*identity*.json",
    ".config/solana/id.json",
    ".slv/keys",
    ".slv/wallet-rescue",
    ".slv/api.yml",
    ".slv/gateway/gateway.json",
    ".slv/backup.env",
    ".slv/restic-password",
    ".ssh/id_*",
    ".erpc/state/credentials.toml*",
    ".erpc/storage-key",
    ".erpc/backup.env",
    ".erpc/backup-password",
    ".erpc/backup-admin-key",
    ".erpc/keyless.toml",
];

/// Key material and credentials at fixed places.
pub(super) const SYSTEM_SECRETS: &[&str] = &[
    "/etc/ssh/ssh_host_*_key",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/wireguard",
    "/etc/doublezero/keys",
    "/etc/ssl/private",
    "/etc/nginx/ssl",
];

/// Pseudo-filesystems, mounts and volatile paths a backup of `/` leaves out.
pub(super) const VOLATILE: &[&str] = &[
    "/dev/*",
    "/proc/*",
    "/sys/*",
    "/tmp/*",
    "/run/*",
    "/mnt/*",
    "/media/*",
    "/lost+found",
    "/swapfile",
    "/snap/*",
    "/var/log/*",
    "backup-*.tar.zst",
    "backup-*.tar.gz",
];

/// What belongs to one machine's disks, network and SSH identity. A backup
/// keeps it; a restore leaves it alone unless asked.
pub(super) const SYSTEM_IDENTITY: &[&str] = &[
    "/etc/fstab",
    "/boot",
    "/etc/netplan",
    "/etc/machine-id",
    "/etc/ssh/ssh_host_*",
];

/// The home directories [`HOME_SECRETS`] is written out for.
pub(super) const HOMES: &[&str] = &["/root", "/home/*", "/Users/*", "/var/root"];

/// Every key-material pattern, written out for each home.
pub(super) fn secret_patterns() -> Vec<String> {
    secret_patterns_in(HOMES)
}

/// [`secret_patterns`], for the home directories `homes`.
pub(super) fn secret_patterns_in(homes: &[&str]) -> Vec<String> {
    let mut patterns: Vec<String> = homes
        .iter()
        .flat_map(|home| HOME_SECRETS.iter().map(move |p| format!("{home}/{p}")))
        .collect();
    patterns.extend(SYSTEM_SECRETS.iter().map(|p| (*p).to_owned()));
    if let Ok(cache) = crate::account::session::beside_config("cache") {
        patterns.push(cache.display().to_string());
    }
    patterns
}

/// The exclude arguments of a backup.
pub(super) fn backup_excludes(whole_system: bool, extra: &[String]) -> Result<Vec<String>, String> {
    if let Some(bad) = extra
        .iter()
        .find(|e| e.trim().is_empty() || e.trim_start().starts_with('!'))
    {
        return Err(format!(
            "--exclude {bad:?} is refused: restic reads a pattern that starts with ! as one \
             that takes files back in"
        ));
    }
    let mut patterns = secret_patterns();
    if whole_system {
        patterns.extend(VOLATILE.iter().map(|p| (*p).to_owned()));
    }
    patterns.extend(extra.iter().cloned());
    Ok(patterns
        .into_iter()
        .flat_map(|p| ["--exclude".to_owned(), p])
        .collect())
}

/// The exclude arguments of a restore.
///
/// Restoring part of a snapshot (`<id>:<dir>`), restic matches the
/// patterns against paths under `<dir>`, so each pattern is written again
/// relative to it; one that cannot reach under `<dir>` is left out.
pub(super) fn restore_excludes(include_system: bool, under: Option<&str>) -> Vec<String> {
    let mut patterns = secret_patterns();
    if !include_system {
        patterns.extend(SYSTEM_IDENTITY.iter().map(|p| (*p).to_owned()));
    }
    patterns
        .iter()
        .filter_map(|p| match under {
            Some(dir) => relative_to(p, dir),
            None => Some(p.clone()),
        })
        .flat_map(|p| ["--exclude".to_owned(), p])
        .collect()
}

/// What restic restores, and where. restic names a part of a snapshot as
/// `<id>:<dir>` (it refuses `--include` beside `--exclude`), and writes
/// that directory's contents into the target. So in place, a part goes
/// back into its own directory, never into `/`.
pub(super) fn restore_plan(
    snapshot: &Snapshot,
    under: Option<&str>,
    in_place: bool,
    target: Option<&Path>,
) -> (String, PathBuf) {
    let source = under.map_or_else(
        || snapshot.id.clone(),
        |dir| format!("{}:{dir}", snapshot.id),
    );
    let target = match (in_place, under, target) {
        (true, Some(dir), _) => PathBuf::from(dir),
        (true, None, _) => PathBuf::from("/"),
        (false, _, Some(target)) => target.to_owned(),
        (false, _, None) => PathBuf::from(format!("erpc-restore-{}", snapshot.short_id)),
    };
    (source, target)
}

/// `path` as a directory in a snapshot: absolute, and every component a
/// plain name. `.`, `..` and empty components are refused rather than
/// resolved: restic would resolve them, and the excludes must be written
/// for the same directory restic restores.
pub(super) fn snapshot_dir(path: &str) -> Result<String, String> {
    let refused = || format!("--path {path:?} is not a directory in the snapshot such as /etc");
    let rest = path.strip_prefix('/').ok_or_else(refused)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Err(refused());
    }
    if rest
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == ".." || c.chars().any(char::is_control))
    {
        return Err(refused());
    }
    Ok(format!("/{rest}"))
}

/// Whether one path component matches a pattern component in which `*`
/// stands for any characters.
pub(super) fn component_matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, rest)) => {
            let Some(after) = name.strip_prefix(head) else {
                return false;
            };
            (0..=after.len())
                .filter(|&i| after.is_char_boundary(i))
                .any(|i| component_matches(rest, &after[i..]))
        }
    }
}

/// `pattern`, an absolute restic pattern, as it applies to the paths under
/// the directory `dir`; `None` when it matches nothing there.
pub(super) fn relative_to(pattern: &str, dir: &str) -> Option<String> {
    let pat: Vec<&str> = pattern.split('/').filter(|c| !c.is_empty()).collect();
    let dir: Vec<&str> = dir.split('/').filter(|c| !c.is_empty()).collect();
    if !pattern.starts_with('/') {
        // Not anchored: restic matches it at any depth already.
        return Some(pattern.to_owned());
    }
    for (i, name) in dir.iter().enumerate() {
        match pat.get(i) {
            // The pattern names `dir` itself or a directory above it: all of
            // it is left out.
            None => return Some("/**".to_owned()),
            // From here the rest matches at any depth.
            Some(&"**") => return Some(format!("/**/{}", pat[i + 1..].join("/"))),
            Some(component) if component_matches(component, name) => {}
            Some(_) => return None,
        }
    }
    match &pat[dir.len()..] {
        [] => Some("/**".to_owned()),
        rest => Some(format!("/{}", rest.join("/"))),
    }
}
