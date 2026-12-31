// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc worker` (`erpc w`): make an app from a template, run it here, and
//! deploy it to a VPS or bare-metal server, wrangler-style, from the
//! `erpc.toml` at the app's root.
//!
//! Every verb finds the app the same way: `--dir`, or the directory erpc
//! runs in, and the nearest `erpc.toml` at or above it. The manifest is
//! checked whole before anything else happens, so a verb never acts on
//! half of a file it could not read. A verb whose step is not done yet
//! says which step it waits for.

pub(crate) mod account;
pub(crate) mod backup;
pub(crate) mod bench;
pub(crate) mod build;
pub(crate) mod charges;
pub(crate) mod delete_account;
pub(crate) mod deploy;
pub(crate) mod deploy_account;
pub(crate) mod elf;
pub(crate) mod firewall;
pub(crate) mod first_deploy;
pub(crate) mod first_login;
pub(crate) mod import;
pub(crate) mod inventory;
pub(crate) mod keys;
pub(crate) mod keystore;
pub(crate) mod line_start;
pub(crate) mod move_account;
pub(crate) mod remote;
pub(crate) mod run;
pub(crate) mod running;
pub(crate) mod seal;
pub(crate) mod seal_keys;
pub(crate) mod secrets;
pub(crate) mod server;
pub(crate) mod server_end;
pub(crate) mod tips;
pub(crate) mod vps;
pub(crate) mod waf;

use std::path::{Path, PathBuf};

use clap::Args;
use erpc_worker::index::{self, Index};
use erpc_worker::manifest::{self, Chain, DEFAULT_ENV, LineKind, Manifest, ManifestError};
use erpc_worker::template::{self, Template};
use serde_json::json;

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::cli::prompt;
use crate::worker::secrets::StoreFlag;

/// Where the app is: its name, or its directory.
#[derive(Args, Debug, Clone, Default)]
pub(crate) struct Dir {
    /// The app, by the name erpc knows it by (`erpc worker list`)
    /// (default: the app the current directory is in).
    #[arg(id = "app_name", value_name = "APP", conflicts_with = "dir")]
    name: Option<String>,
    /// The app's directory, or a directory inside it; an app's name works
    /// too (default: the current directory).
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,
}

/// Where the app is, for a command whose own arguments are positional:
/// `--dir` only, which takes an app's name too.
#[derive(Args, Debug, Clone, Default)]
pub(crate) struct DirFlag {
    /// The app's directory, or a directory inside it, or the app's name
    /// (default: the current directory).
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,
}

impl From<DirFlag> for Dir {
    fn from(flag: DirFlag) -> Self {
        Self {
            name: None,
            dir: flag.dir,
        }
    }
}

impl Dir {
    /// The app at `dir`.
    pub(crate) fn at(dir: &Path) -> Self {
        Self {
            name: None,
            dir: Some(dir.to_path_buf()),
        }
    }

    /// What a hint adds to an app-level `erpc worker` command (check,
    /// key, secret, run, build) so that following it finds this app:
    /// `--dir <dir>` when one was given. An app given by name is named by
    /// the directory the name stands for, never by the name: `--dir <name>`
    /// would mean a directory of that name wherever the hint is followed.
    /// A hint binds it as `dir_scope`.
    pub(crate) fn scope(&self) -> String {
        self.scope_with(by_name, Path::exists)
    }

    /// Where the app's directory goes when no app was named: the `--dir`
    /// it was given, or none. `None` when the app was named.
    fn unnamed(&mut self) -> Option<&mut Option<PathBuf>> {
        if self.name.is_some() {
            None
        } else {
            Some(&mut self.dir)
        }
    }

    /// [`Dir::scope`], with names resolved by `resolve` and paths looked
    /// for with `exists`: a name given as the app, or as a `--dir` that is
    /// not a path here, is named by the directory it stands for, as
    /// [`locate`] finds it.
    fn scope_with(
        &self,
        resolve: impl Fn(&str) -> Result<PathBuf, CliError>,
        exists: impl Fn(&Path) -> bool,
    ) -> String {
        match (&self.name, &self.dir) {
            (Some(name), _) => named_scope(name, resolve(name)),
            (None, Some(dir)) => match dir
                .to_str()
                .filter(|n| !exists(dir) && manifest::is_slug(n, 32))
            {
                Some(name) => named_scope(name, resolve(name)),
                None => dir_scope_of(dir),
            },
            (None, None) => String::new(),
        }
    }
}

/// How a hint names an app erpc knows as `name`: after a verb that takes
/// the app as its argument (`check`, `run`, `deploy`), and after one whose
/// own arguments come first and which takes the app by `--dir` only
/// (`secret put`, `secret rm`, `key import`, `firewall allow`, `api`).
pub(crate) fn name_scopes(name: &str) -> (String, String) {
    let name = shell_word(name);
    (format!(" {name}"), format!(" --dir {name}"))
}

/// The scope of an app given by `name`, which `found` resolved: its
/// directory. Only a name that did not resolve, which the command fails on
/// before it gives any hint, is said as itself.
fn named_scope(name: &str, found: Result<PathBuf, CliError>) -> String {
    found.map_or_else(
        |_| format!(" --dir {}", shell_word(name)),
        |dir| dir_scope_of(&dir),
    )
}

/// ` --dir <dir>`, quoted for the shell; the current directory, which a
/// bare file name's parent is, as `.`.
fn dir_scope_of(dir: &Path) -> String {
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    format!(" --dir {}", shell_word(&dir.to_string_lossy()))
}

/// The scope of the app whose erpc.toml is `manifest`: its directory,
/// wherever the command was run from.
pub(crate) fn manifest_scope(manifest: &Path) -> String {
    manifest.parent().map(dir_scope_of).unwrap_or_default()
}

/// `app`'s environment in `m`, or why there is none, with the deploy that
/// makes one named for this app and environment. (Delete, which must not
/// be pointed at a purchase, reads the environment itself.)
pub(crate) fn env_of<'m>(
    m: &'m Manifest,
    app: &App,
) -> Result<&'m erpc_worker::manifest::Env, CliError> {
    m.env(&app.env).map_err(|e| {
        let error = CliError::new(Code::Failed, e);
        if m.env.is_empty() {
            let scope = app.scope();
            error.hint(t!("worker.env.none", scope))
        } else {
            error
        }
    })
}

/// `word` as a shell reads it back: as it is when it is plain, else in
/// single quotes.
pub(crate) fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:@%".contains(c));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// Where the app is, and which of its environments.
#[derive(Args, Debug, Clone)]
pub(crate) struct App {
    #[command(flatten)]
    pub(crate) dir: Dir,
    /// The environment: an `[env.<name>]` table in erpc.toml.
    #[arg(long, short = 'e', value_name = "NAME", default_value = DEFAULT_ENV)]
    pub(crate) env: String,
}

/// Where the app is and which environment, for a command whose own
/// arguments are positional: `--dir` only.
#[derive(Args, Debug, Clone)]
pub(crate) struct AppFlag {
    #[command(flatten)]
    pub(crate) dir: DirFlag,
    /// The environment: an `[env.<name>]` table in erpc.toml.
    #[arg(long, short = 'e', value_name = "NAME", default_value = DEFAULT_ENV)]
    pub(crate) env: String,
}

impl From<AppFlag> for App {
    fn from(flag: AppFlag) -> Self {
        Self {
            dir: flag.dir.into(),
            env: flag.env,
        }
    }
}

impl App {
    /// Environment `env` of the app in `dir`, for a test.
    #[cfg(test)]
    pub(crate) fn at(dir: impl Into<PathBuf>, env: &str) -> Self {
        Self {
            dir: Dir {
                name: None,
                dir: Some(dir.into()),
            },
            env: env.to_owned(),
        }
    }

    /// What a hint adds to an `erpc worker` command so that following it
    /// acts on this app and environment, never another: ` --env <name>`,
    /// and ` --dir <dir>` when one was given.
    pub(crate) fn scope(&self) -> String {
        format!(" --env {}{}", shell_word(&self.env), self.dir.scope())
    }
}

mod action;
mod action_slot;
mod check_cmd;
mod deploy_args;
mod dispatch;
mod dispatch_deploy;
mod init_cmd;
mod init_repo;
mod list_cmd;
mod locate;
mod sub_actions;
#[cfg(test)]
mod tests;

pub(crate) use action::Action;
pub(crate) use action_slot::Asking;
#[cfg(test)]
pub(crate) use check_cmd::deploy_needs;
#[cfg(test)]
use check_cmd::{check, keystore_warnings};
#[cfg(test)]
use deploy_args::DeployArgs;
pub(crate) use dispatch::run;
pub(crate) use dispatch_deploy::{any_source_alone, any_source_for_account};
#[cfg(test)]
use dispatch_deploy::{deploy_kept, firewall_ask, firewall_held};
#[cfg(test)]
use init_cmd::{InitRequest, describe};
pub(crate) use init_cmd::{lacks_its_key, secret_flag};
#[cfg(test)]
use init_repo::{app_name, choose, free_name, next_steps};
pub(crate) use list_cmd::index_path;
#[cfg(test)]
pub(crate) use locate::named;
pub(crate) use locate::{EnvRecord, by_name, load, load_env};
#[cfg(test)]
use locate::{asks_for_app, at_a_terminal, locate, pick_app_with, picked, settle_app};
pub(crate) use sub_actions::Port;
#[cfg(test)]
use sub_actions::{FirewallAction, SecretAction};
