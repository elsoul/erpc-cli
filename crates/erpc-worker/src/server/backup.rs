// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Worker state backup units, restic environment validation, and schedules.

use std::path::PathBuf;

use super::is_unit_id;

/// Where the pinned restic is installed on a server, root's.
pub const RESTIC_PATH: &str = "/usr/local/lib/erpc/restic";
/// The repository a worker backs up to: ERPC Global Storage's restic
/// backend, in the account's default region.
pub const BACKUP_REPOSITORY: &str = "rest:https://user-api.erpc.global/v3/storage/restic";
/// Where each worker's backup credentials are kept, root only.
pub const BACKUP_DIR: &str = "/etc/erpc/backup";
/// The variables a worker's backup credentials hold, and nothing else.
pub const BACKUP_KEYS: [&str; 5] = [
    "RESTIC_REPOSITORY",
    "RESTIC_REST_USERNAME",
    "RESTIC_REST_PASSWORD",
    "RESTIC_PASSWORD",
    "RESTIC_HOST",
];

/// The backup's service.
#[must_use]
pub fn backup_service_name(id: &str) -> String {
    format!("erpc-backup-{id}.service")
}

/// The backup's timer.
#[must_use]
pub fn backup_timer_name(id: &str) -> String {
    format!("erpc-backup-{id}.timer")
}

/// The worker's backup credentials.
#[must_use]
pub fn backup_env_path(id: &str) -> PathBuf {
    // A server's path, written whole: `join` would put a backslash in it
    // where erpc runs on Windows.
    PathBuf::from(format!("{BACKUP_DIR}/{id}.env"))
}

/// The name a worker's snapshots and restic key carry: its id, and `tag`,
/// eight hex digits that tell its server apart, since two apps or two
/// servers can have workers of the same id in one account.
#[must_use]
pub fn backup_host(id: &str, tag: &str) -> String {
    format!("erpc-worker-{id}-{tag}")
}

/// Whether `name` is a [`backup_host`] of worker `id`.
#[must_use]
pub fn is_backup_host(id: &str, name: &str) -> bool {
    name.strip_prefix("erpc-worker-")
        .and_then(|rest| rest.strip_prefix(id))
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|tag| {
            tag.len() == 8 && tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// What a worker's backup holds: its state, where systemd keeps it for a
/// dynamic user. `/var/lib/erpc-worker-<id>` is a link to it, and restic
/// given the link would keep the link alone.
#[must_use]
pub fn backup_source(id: &str) -> PathBuf {
    PathBuf::from(format!("/var/lib/private/erpc-worker-{id}"))
}

/// `HH:MM`, 24-hour, as hour and minute.
#[must_use]
pub fn time_of_day(text: &str) -> Option<(u8, u8)> {
    let (h, m) = text.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let h: u8 = h.parse().ok()?;
    let m: u8 = m.parse().ok()?;
    (h < 24 && m < 60).then_some((h, m))
}

/// Whether `text` is worker `id`'s backup credentials as erpc writes
/// them: each of [`BACKUP_KEYS`] once, as `KEY=value`, the repository
/// [`BACKUP_REPOSITORY`], the host a [`backup_host`] of `id`, and every
/// value plain enough that systemd reads it back unchanged. Nothing else:
/// the file becomes the environment of a program run as root.
#[must_use]
pub fn backup_env_ok(id: &str, text: &str) -> bool {
    // `lines` would take a CR off; the file keeps it, and systemd with it.
    if text.contains('\r') {
        return false;
    }
    let mut seen = [false; BACKUP_KEYS.len()];
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        let Some(i) = BACKUP_KEYS.iter().position(|k| *k == key) else {
            return false;
        };
        let plain = !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b));
        if seen[i]
            || !plain
            || (i == 0 && value != BACKUP_REPOSITORY)
            || (i == 4 && !is_backup_host(id, value))
        {
            return false;
        }
        seen[i] = true;
    }
    seen.iter().all(|s| *s)
}

/// The backup's service: restic, run as root with the credentials file,
/// backing up the worker's state at the lowest CPU and I/O priority. Root
/// for one reason, to read the dynamic user's state; it may write only
/// its cache. Exit 3 is restic's "some files could not be read".
///
/// # Panics
///
/// Never for an id [`is_unit_id`] accepts; the caller checks it.
#[must_use]
pub fn backup_service(id: &str) -> String {
    assert!(is_unit_id(id), "not a worker id: {id:?}");
    let source = backup_source(id);
    let env = backup_env_path(id);
    let source = source.display();
    let env = env.display();
    format!(
        "\
# Written by erpc worker backup. `erpc worker backup off` removes it.
[Unit]
Description=erpc backup of worker {id}
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile={env}
Environment=RESTIC_CACHE_DIR=/var/cache/erpc-backup-{id}
CacheDirectory=erpc-backup-{id}
CacheDirectoryMode=0700
ExecStart={RESTIC_PATH} backup --host ${{RESTIC_HOST}} --tag erpc-worker --tag {id} {source}
SuccessExitStatus=3
Nice=19
CPUSchedulingPolicy=batch
IOSchedulingClass=idle
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
SystemCallArchitectures=native
"
    )
}

/// The backup's timer: every day at `at`, within half an hour after, and a
/// run missed while the server was off as soon as it is back.
///
/// # Panics
///
/// Never for an id [`is_unit_id`] accepts and an hour and minute
/// [`time_of_day`] gives; the caller checks them.
#[must_use]
pub fn backup_timer(id: &str, (hour, minute): (u8, u8)) -> String {
    assert!(is_unit_id(id), "not a worker id: {id:?}");
    assert!(hour < 24 && minute < 60, "not a time of day");
    format!(
        "\
# Written by erpc worker backup. `erpc worker backup off` removes it.
[Unit]
Description=erpc backup of worker {id}, daily

[Timer]
OnCalendar=*-*-* {hour:02}:{minute:02}:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
"
    )
}
