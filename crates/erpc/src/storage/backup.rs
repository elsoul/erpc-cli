// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc backup`: this machine backed up to ERPC Global Storage with
//! restic.
//!
//! Who holds what:
//! - **The account**, in the store `erpc login` chose: the repository's
//!   master password ([`PASSWORD`]) and a `read_write` storage access key
//!   ([`ADMIN_KEY`]). Only `init` and `prune` use them.
//! - **This machine**, in `~/.erpc/backup.env` (0600): an `append_only`
//!   access key and the password of this machine's own restic key. `run`,
//!   `snapshots`, `restore` and `check` use only these. A machine that holds
//!   only these can add snapshots but not delete them, and its restic key
//!   can be removed without touching the others. The machine `init` ran on
//!   holds the account's secrets and the erpc session as well, so this
//!   protects only the machines that hold neither.
//!
//! restic encrypts everything before it leaves the machine; ERPC never
//! holds a password that opens the repository.

use std::path::PathBuf;

use clap::Subcommand;
use erpc_api::storage as api;
use secrecy::{ExposeSecret as _, SecretString};
use zeroize::Zeroizing;

use crate::account::account_secret::{self, Slot};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::storage::restic::{self, Credentials};

/// The repository's master password.
pub(crate) const PASSWORD: Slot = Slot {
    tag: "erpc-backup-password",
    title: "ERPC backup repository password",
    note: "erpc backup's restic repository opens with this password. Without it, and without \
           every machine's own key, the backups cannot be read.",
    service: "erpc-backup-password",
    file: "backup-password",
    what: "the backup repository password",
    instead: "",
};

/// The `read_write` storage access key `init` and `prune` sign in with, as
/// `<access key id>:<secret>`.
pub(crate) const ADMIN_KEY: Slot = Slot {
    tag: "erpc-backup-admin-key",
    title: "ERPC backup admin access key",
    note: "erpc backup signs in with this read_write storage access key to set up machines and \
           to prune.",
    service: "erpc-backup-admin-key",
    file: "backup-admin-key",
    what: "the backup admin access key",
    instead: "",
};

/// This machine's backup credentials, beside the config.
const HOST_FILE: &str = "backup.env";

/// What `erpc backup` does.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Set this machine up: restic, the access keys, the repository, and
    /// this machine's own restic key.
    Init {
        /// Use the password in this file for a repository made before, for
        /// example by `slv backup` (`~/.slv/restic-password`).
        #[arg(long)]
        password_file: Option<PathBuf>,
    },
    /// Back up this machine: on Linux `/` less system and volatile paths,
    /// elsewhere the paths given. Known key-file names are left out
    /// (docs/backup.md lists them).
    Run {
        /// What to back up (default on Linux: `/`).
        paths: Vec<PathBuf>,
        /// Leave this path or glob out too (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
        /// Show what would be backed up, and send nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// The snapshots of this machine.
    #[command(visible_alias = "ls")]
    Snapshots {
        /// Every machine's snapshots.
        #[arg(long)]
        all_hosts: bool,
    },
    /// Restore a snapshot into a new directory, or over this machine with
    /// --in-place.
    Restore {
        /// The snapshot's id, or `latest`.
        snapshot: String,
        /// The directory to restore into (default: ./erpc-restore-<id>; it
        /// must not exist yet).
        #[arg(long, conflicts_with = "in_place")]
        target: Option<PathBuf>,
        /// Write the files back where they were, over what is there now.
        #[arg(long)]
        in_place: bool,
        /// Restore a snapshot another machine made.
        #[arg(long)]
        from_host: Option<String>,
        /// Restore this machine's disks, network and SSH host identity too
        /// (/etc/fstab, /boot, /etc/netplan, /etc/machine-id, SSH host keys).
        #[arg(long)]
        include_system: bool,
        /// Restore only this directory of the snapshot, as an absolute path
        /// in it, e.g. /etc. Its contents land in the target, or with
        /// --in-place back in that directory.
        #[arg(long)]
        path: Option<String>,
        /// Go ahead without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Check the repository, reading back a part of the data.
    Check {
        /// How much of the data to read back, e.g. `5%` or `1/20`.
        #[arg(long, default_value = "5%")]
        read_data: String,
    },
    /// Forget old snapshots of one machine and free their space.
    Prune {
        /// Daily snapshots to keep.
        #[arg(long, default_value_t = 7)]
        keep_daily: u32,
        /// Weekly snapshots to keep.
        #[arg(long, default_value_t = 4)]
        keep_weekly: u32,
        /// Monthly snapshots to keep.
        #[arg(long, default_value_t = 6)]
        keep_monthly: u32,
        /// The machine whose snapshots to prune (default: this one).
        #[arg(long)]
        host: Option<String>,
        /// Show what would be forgotten, and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Go ahead without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Run `erpc backup run` on a timer: systemd on Linux, launchd on
    /// macOS.
    Schedule {
        /// How often, or `off` to stop.
        every: crate::storage::backup_schedule::Every,
        /// The time of day, 24-hour.
        #[arg(long, default_value = "03:00")]
        at: String,
        /// What to back up (default on Linux: `/`).
        paths: Vec<PathBuf>,
        /// Leave this path or glob out too (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
    },
    /// The schedule, and what the last run did.
    Status,
    /// Print the repository's master password, to keep a copy away from
    /// this machine.
    Password {
        /// Print it. Anyone who sees it, and can sign in to this account,
        /// can read every backup.
        #[arg(long)]
        show: bool,
    },
}

/// Runs `erpc backup <action>`.
pub(crate) async fn run(json: bool, action: Action) -> Outcome {
    let result = match action {
        Action::Init { password_file } => init(json, password_file.as_deref()).await,
        Action::Run {
            paths,
            exclude,
            dry_run,
        } => backup(json, &paths, &exclude, dry_run).await,
        Action::Snapshots { all_hosts } => snapshots(json, all_hosts).await,
        Action::Restore {
            snapshot,
            target,
            in_place,
            from_host,
            include_system,
            path,
            yes,
        } => {
            restore(
                json,
                &snapshot,
                &Restore {
                    target,
                    in_place,
                    from_host,
                    include_system,
                    path,
                    yes,
                },
            )
            .await
        }
        Action::Check { read_data } => check(json, &read_data).await,
        Action::Prune {
            keep_daily,
            keep_weekly,
            keep_monthly,
            host,
            dry_run,
            yes,
        } => {
            prune(
                json,
                [keep_daily, keep_weekly, keep_monthly],
                host.as_deref(),
                dry_run,
                yes,
            )
            .await
        }
        Action::Schedule {
            every,
            at,
            paths,
            exclude,
        } => schedule(json, every, &at, paths, exclude),
        Action::Status => Ok(crate::storage::backup_schedule::status(json)),
        Action::Password { show } => password(json, show),
    };
    result.unwrap_or_else(Outcome::from)
}

/// A failure as `erpc backup` reports it.
pub(crate) struct Failure(pub(crate) CliError);

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self(CliError::new(Code::Failed, message))
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self(CliError::new(Code::Failed, message.to_owned()))
    }
}

impl From<CliError> for Failure {
    fn from(e: CliError) -> Self {
        Self(e)
    }
}

impl From<api::StorageError> for Failure {
    fn from(e: api::StorageError) -> Self {
        Self(crate::storage::refused(e))
    }
}

impl From<Failure> for Outcome {
    fn from(f: Failure) -> Self {
        f.0.into()
    }
}

type Done = Result<Outcome, Failure>;

/// This machine's credentials, as kept in [`HOST_FILE`].
struct Host {
    name: String,
    credentials: Credentials,
    restic_key: String,
}

fn host_path() -> Result<PathBuf, String> {
    crate::account::session::beside_config(HOST_FILE)
}

impl Host {
    fn render(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "# erpc backup: this machine's credentials. Keep this file private.\n\
             RESTIC_REPOSITORY={}\n\
             RESTIC_REST_USERNAME={}\n\
             RESTIC_REST_PASSWORD={}\n\
             RESTIC_PASSWORD={}\n\
             ERPC_BACKUP_HOST={}\n\
             ERPC_BACKUP_RESTIC_KEY={}\n",
            restic::REPOSITORY,
            self.credentials.key_id,
            self.credentials.key_secret.expose_secret(),
            self.credentials.password.expose_secret(),
            self.name,
            self.restic_key,
        ))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let get = |name: &str| {
            text.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| k.trim() == name)
                .map(|(_, v)| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{HOST_FILE} has no {name}"))
        };
        Ok(Self {
            name: get("ERPC_BACKUP_HOST")?,
            credentials: Credentials {
                key_id: get("RESTIC_REST_USERNAME")?,
                key_secret: SecretString::from(get("RESTIC_REST_PASSWORD")?),
                password: SecretString::from(get("RESTIC_PASSWORD")?),
            },
            restic_key: get("ERPC_BACKUP_RESTIC_KEY")?,
        })
    }

    fn load() -> Result<Option<Self>, String> {
        account_secret::read_private(&host_path()?)?
            .map(|text| Self::parse(&text))
            .transpose()
    }

    /// This machine's credentials, or what to run to have them.
    fn require() -> Result<Self, Failure> {
        Self::load()?.ok_or_else(|| {
            Failure(
                CliError::new(Code::Failed, "this machine is not set up for backups")
                    .hint("run `erpc backup init` first"),
            )
        })
    }
}

mod commands;
mod excludes;
mod host_keys;
mod manage;
mod setup;

use commands::{Restore, Snapshot, backup, check, restore, snapshots};
use excludes::{backup_excludes, restore_excludes, restore_plan, snapshot_dir};
#[cfg(test)]
use excludes::{component_matches, relative_to, secret_patterns_in};
#[cfg(test)]
use host_keys::current_key;
use host_keys::done;
pub(crate) use host_keys::{add_restic_key, remove_restic_key};
use manage::{password, prune, schedule};
pub(crate) use setup::{Account, account, kept_admin_key, random_secret, signed_in};
use setup::{admin_key, init};

#[cfg(test)]
mod tests;
