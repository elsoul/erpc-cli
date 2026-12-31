// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use erpc_worker::manifest::Chain;

use super::deploy_args::DeployArgs;
use super::locate::pick_here;
use super::sub_actions::{BackupAction, FirewallAction, KeyAction, SecretAction, ServerAction};
use super::{Action, CliError, keys};

pub(super) fn parse_chain(name: &str) -> Result<Chain, String> {
    Chain::parse(name).ok_or_else(|| {
        let known: Vec<&str> = Chain::ALL.iter().map(|c| c.as_str()).collect();
        t!("worker.chain.unknown", chains = known.join(", "))
    })
}

/// Where the app a verb acts on goes when it was not named, and whether
/// the verb goes ahead without asking.
pub(super) struct AppSlot<'a> {
    /// Its `--dir`: what was given, or none.
    pub(super) dir: &'a mut Option<PathBuf>,
    /// It changes something, or runs the app, without a question of its
    /// own: given `--yes`, or a verb that never asks.
    pub(super) goes_ahead: bool,
}

impl Action {
    /// Where the app this verb acts on goes when it was not named: its
    /// `--dir` ([`Dir::unnamed`]), and whether the verb goes ahead without
    /// asking. `None` for a verb about no one app, and for an app given by
    /// name. Every verb is listed, so that a new one says which it is.
    ///
    /// A verb goes ahead when it is given `--yes`, and when it changes
    /// something or runs code in the app with no question of its own:
    /// `run` and `build` (cargo runs the app's build scripts), `key new`,
    /// `key import`, `secret put --generate` or `--from-account`, `secret
    /// rm`, `api` with a method other than GET, and `backup now`. The
    /// others only read, or ask before they buy, end, delete, send or
    /// change anything. After the pick, four may do something that costs
    /// nothing before a question of their own, or with none in that run:
    /// `server start` (the account's records of the app and environment,
    /// made when missing), `deploy` (`rustc`, and `rustup` to cross-build,
    /// in the app's directory, for an app it builds; and, starting a new
    /// server in the account, the same records as `server start`, or, for
    /// a start kept here that went through before, `account = true` in
    /// erpc.toml), `server
    /// end` run again after a stop (it may finish clearing the address of
    /// an end already said yes to) and `delete --release-server` of an
    /// environment the account no longer has (it may finish deleting the
    /// app's record an earlier yes agreed to, and puts the environment
    /// away here).
    pub(super) fn app_slot(&mut self) -> Option<AppSlot<'_>> {
        let (dir, goes_ahead) = match self {
            Self::Init { .. }
            | Self::Import { .. }
            | Self::Seal { .. }
            | Self::List { .. }
            | Self::Secret {
                action: SecretAction::Unlock | SecretAction::Lock,
            } => return None,
            // Read, or ask first (`key send` always asks).
            Self::Check { dir, .. }
            | Self::Key {
                action:
                    KeyAction::Show { dir }
                    | KeyAction::Balance { dir, .. }
                    | KeyAction::Send { dir, .. },
            }
            | Self::Secret {
                action: SecretAction::List { dir },
            } => (dir.unnamed(), false),
            // Change something, or run the app's code, asking nothing.
            Self::Run { dir, .. }
            | Self::Build { dir }
            | Self::Key {
                action: KeyAction::New { dir, .. },
            } => (dir.unnamed(), true),
            Self::Key {
                action: KeyAction::Import { dir, .. },
            }
            | Self::Secret {
                action: SecretAction::Rm { dir, .. },
            } => (Some(&mut dir.dir), true),
            // A value typed is asked for; one made here or read from the
            // account is not.
            Self::Secret {
                action: SecretAction::Put { dir, value, .. },
            } => (Some(&mut dir.dir), value.value() != keys::Value::Typed),
            Self::Api { app, method, .. } => {
                (Some(&mut app.dir.dir), !method.eq_ignore_ascii_case("GET"))
            }
            Self::Firewall {
                action:
                    FirewallAction::Allow { app, yes, .. } | FirewallAction::Deny { app, yes, .. },
            } => (Some(&mut app.dir.dir), *yes),
            Self::Bench { app, .. }
            | Self::Status { app }
            | Self::Logs { app, .. }
            | Self::Trades { app, .. }
            | Self::Releases { app }
            | Self::Firewall {
                action: FirewallAction::List { app },
            }
            | Self::Backup {
                action: BackupAction::Status { app },
            } => (app.dir.unnamed(), false),
            Self::Backup {
                action: BackupAction::Now { app },
            } => (app.dir.unnamed(), true),
            Self::Deploy(DeployArgs { app, yes, .. })
            | Self::Start { app, yes }
            | Self::Stop { app, yes, .. }
            | Self::Restart { app, yes }
            | Self::Rollback { app, yes, .. }
            | Self::Delete { app, yes, .. }
            | Self::Move { app, yes, .. }
            | Self::Server {
                action: ServerAction::Start { app, yes, .. } | ServerAction::End { app, yes },
            }
            | Self::Firewall {
                action: FirewallAction::Sync { app, yes },
            }
            | Self::Backup {
                action: BackupAction::On { app, yes, .. } | BackupAction::Off { app, yes },
            } => (app.dir.unnamed(), *yes),
        };
        dir.map(|dir| AppSlot { dir, goes_ahead })
    }
}

/// Who answers [`run`]'s question of which app, when it asks one.
pub(crate) struct Asking {
    /// Whether standard input and standard error are terminals.
    pub(super) tty: bool,
    /// What puts the app picked in the verb's `--dir`.
    pub(super) pick: fn(&mut Option<PathBuf>) -> Result<(), CliError>,
}

impl Asking {
    /// This process's terminal, and the apps this machine knows.
    pub(crate) fn here() -> Self {
        Self {
            tty: crate::account::session::has_terminal(),
            pick: pick_here,
        }
    }
}
