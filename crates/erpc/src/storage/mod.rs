// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc storage` (`erpc st`): ERPC Global Storage from the terminal.
//!
//! The usage and the plan, the files kept, the storage access keys restic
//! signs in with, and buying a plan from ERPC Credit. Everything goes
//! through [`erpc_api::storage`] with the session `erpc login` holds.
//!
//! What comes back from the server is printed through [`clean`], so a file
//! name cannot carry a terminal escape sequence onto the screen.

pub(crate) mod backup;
pub(crate) mod backup_schedule;
pub(crate) mod crypt;
pub(crate) mod key;
pub(crate) mod restic;

use clap::Subcommand;
use erpc_api::storage::{self as api, Permission};
use erpc_auth::AuthClient;

use crate::account::commands::Outcome;

/// What `erpc storage` does.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Capacity, files, and this month's write and read operations.
    Usage,
    /// The storage plan this account holds.
    Plan,
    /// Upload a file, encrypted unless --no-encrypt.
    #[command(visible_alias = "upload")]
    Put {
        /// The file to upload.
        file: std::path::PathBuf,
        /// Its path in storage (default: the file's name).
        remote: Option<String>,
        /// The region it goes to (default: the plan's region).
        #[arg(long, value_parser = api::REGIONS)]
        region: Option<String>,
        /// Upload it as it is, readable by anyone who obtains the stored
        /// object.
        #[arg(long)]
        no_encrypt: bool,
    },
    /// Download a file, decrypting it if it was encrypted.
    #[command(visible_alias = "download", visible_alias = "dl")]
    Get {
        /// The file's path in storage, as `erpc storage ls` shows it.
        remote: String,
        /// Where to write it (default: the file's name, here).
        local: Option<std::path::PathBuf>,
        /// The region it is in (default: the plan's region).
        #[arg(long, value_parser = api::REGIONS)]
        region: Option<String>,
        /// Replace the local file if it exists.
        #[arg(long)]
        force: bool,
        /// Take a file that is not encrypted by erpc, as it is: one uploaded
        /// with --no-encrypt. Without it such a file is refused, since it
        /// may have been put in place of an encrypted one.
        #[arg(long)]
        plain: bool,
    },
    /// The key files are encrypted with.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// List stored files.
    #[command(visible_alias = "ls")]
    List {
        /// Only files whose path starts with this.
        prefix: Option<String>,
        /// Only this region (default: the plan's region).
        #[arg(long, value_parser = api::REGIONS, conflicts_with = "all_regions")]
        region: Option<String>,
        /// Every region. Costs five write operations instead of one.
        #[arg(long)]
        all_regions: bool,
        /// Stop after this many files.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Delete a stored file.
    #[command(visible_alias = "rm")]
    Delete {
        /// The file's path, as `erpc storage ls` shows it.
        path: String,
        /// The region it is in (default: the plan's region).
        #[arg(long, value_parser = api::REGIONS)]
        region: Option<String>,
        /// Delete without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Recount the usage from what is actually stored (once per 10 minutes).
    Sync {
        /// Only this region.
        #[arg(long, value_parser = api::REGIONS)]
        region: Option<String>,
    },
    /// Storage access keys, which restic signs in with.
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Buy a storage plan, paid from ERPC Credit.
    Buy {
        /// Capacity in GB: 5, 10, 15, … up to 5000.
        gb: u64,
        /// Pay a year at once instead of every month.
        #[arg(long)]
        annual: bool,
        /// The region files go to by default.
        #[arg(long, value_parser = api::REGIONS)]
        region: Option<String>,
        /// Buy without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Change the plan's capacity. Only a plan paid by card can be resized.
    #[command(visible_alias = "upgrade")]
    Resize {
        /// The new capacity in GB: 5, 10, 15, … up to 5000.
        gb: u64,
        /// Resize without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// What `erpc storage key` does.
#[derive(Subcommand)]
pub(crate) enum KeyAction {
    /// Which key this machine has, and where it is kept.
    Show,
    /// Print the key, to keep a copy away from this machine.
    Export {
        /// Print it. Required: anyone who sees it can read every encrypted
        /// file.
        #[arg(long)]
        show: bool,
    },
    /// Keep a key read from standard input: the one exported elsewhere.
    Import,
}

/// What `erpc storage keys` does.
#[derive(Subcommand)]
pub(crate) enum KeysAction {
    /// The active keys, without their secrets.
    List,
    /// Make a key. Its secret is shown this one time only.
    Create {
        /// A name to tell it by, such as the host it is for.
        #[arg(long)]
        label: Option<String>,
        /// What it may do.
        #[arg(long, value_enum, default_value_t = KeyPermission::AppendOnly)]
        permission: KeyPermission,
        /// Print the secret. Required: a secret on the screen can end up in
        /// scrollback or a recording, so it is shown only when asked for.
        #[arg(long)]
        show: bool,
    },
    /// Revoke a key, by the number `erpc storage keys list` shows.
    Revoke {
        /// The key's number.
        id: u64,
        /// Revoke without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// What a key may do, as the command line names it.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub(crate) enum KeyPermission {
    /// Add and read, never delete history: for scheduled backups.
    AppendOnly,
    /// Read only: for restoring.
    ReadOnly,
    /// Everything, deleting included: for pruning.
    ReadWrite,
}

impl From<KeyPermission> for Permission {
    fn from(p: KeyPermission) -> Self {
        match p {
            KeyPermission::AppendOnly => Self::AppendOnly,
            KeyPermission::ReadOnly => Self::ReadOnly,
            KeyPermission::ReadWrite => Self::ReadWrite,
        }
    }
}

/// The most units user-api sells in one plan.
const MAX_UNITS: u64 = 1000;

/// Runs `erpc storage`.
pub(crate) async fn run(json: bool, action: Action) -> Outcome {
    if let Action::Key { action } = action {
        return key_command(json, &action);
    }
    let client = match AuthClient::new() {
        Ok(client) => client,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let token = match access_token(&client).await {
        Ok(token) => token,
        Err(outcome) => return outcome,
    };
    let result = match action {
        Action::Usage => usage(&client, &token, json).await,
        Action::Plan => plan(&client, &token, json).await,
        Action::Put {
            file,
            remote,
            region,
            no_encrypt,
        } => {
            put(
                &client,
                &token,
                json,
                &file,
                remote.as_deref(),
                region.as_deref(),
                !no_encrypt,
            )
            .await
        }
        Action::Get {
            remote,
            local,
            region,
            force,
            plain,
        } => {
            get(
                &client,
                &token,
                json,
                &remote,
                local.as_deref(),
                region.as_deref(),
                GetFlags { force, plain },
            )
            .await
        }
        Action::Key { .. } => unreachable!("handled before signing in"),
        Action::List {
            prefix,
            region,
            all_regions,
            limit,
        } => {
            let region = match (region, all_regions) {
                (Some(region), _) => Some(region),
                (None, true) => None,
                (None, false) => plan_region(&client, &token).await,
            };
            list(
                &client,
                &token,
                json,
                prefix.as_deref(),
                region.as_deref(),
                limit,
            )
            .await
        }
        Action::Delete { path, region, yes } => {
            delete(&client, &token, json, &path, region.as_deref(), yes).await
        }
        Action::Sync { region } => sync(&client, &token, json, region.as_deref()).await,
        Action::Keys { action } => keys_action(&client, &token, json, action).await,
        Action::Resize { gb, yes } => resize(&client, &token, json, gb, yes).await,
        Action::Buy {
            gb,
            annual,
            region,
            yes,
        } => buy(&client, &token, json, gb, annual, region.as_deref(), yes).await,
    };
    result.unwrap_or_else(Outcome::from)
}

mod download;
mod format;
mod plan_ops;
mod transfer;
mod views;

use download::{GetFlags, get};
#[cfg(test)]
use download::{NOT_SEALED, Sink};
pub(crate) use format::{access_token, clean, refused};
use format::{bytes, euros, percent, thousands};
#[cfg(test)]
use plan_ops::units_for;
use plan_ops::{buy, key_command, resize};
use transfer::{ATTEMPTS, pause, plan_region, progress, put, transient};
use views::{delete, keys_action, list, plan, sync, usage};

#[cfg(test)]
mod tests;
