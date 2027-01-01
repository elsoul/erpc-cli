// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use super::check_cmd::{manifest_error, manifest_name};
use super::list_cmd::index_path;
use super::{Action, App, CliError, Code, Dir, Index, Manifest, manifest, manifest_scope, prompt};

/// The `erpc.toml` that governs `dir`, and what it says.
pub(crate) fn load(dir: &Dir) -> Result<(PathBuf, Manifest), CliError> {
    let path = locate(dir)?;
    let manifest = Manifest::load(&path).map_err(|e| manifest_error(&path, &e))?;
    Ok((path, manifest))
}

/// [`load`], with environment `app.env`'s server facts read from its
/// 1Password item when the environment keeps them there (decision 9): one
/// `op` read, then the rest of the command works as for an inline one. An
/// inventory environment with no item yet has no server: a deploy gives it
/// one.
pub(crate) fn load_env(app: &App) -> Result<(PathBuf, Manifest), CliError> {
    let (path, mut m) = load(&app.dir)?;
    // An environment kept in the ERPC account has none of its facts here,
    // and read as one with no server it would be bought one: only the
    // commands that read it from the account take it.
    if crate::worker::account::kept_there(&m, &app.env) {
        return Err(crate::worker::account::not_yet(app));
    }
    if let Some(env) = m.env.get(&app.env).cloned()
        && let Some(inventory) = &env.inventory
    {
        let facts = crate::worker::inventory::read(&inventory.vault, &m.name, &app.env)
            .map_err(|e| CliError::new(Code::Failed, e))?;
        if let Some(facts) = facts {
            m.env
                .insert(app.env.clone(), erpc_worker::inventory::merged(&env, facts));
        }
    }
    Ok((path, m))
}

/// Where environment `env` of app `app` is written: the `erpc.toml` at
/// `path`, and for an inventory environment its 1Password item.
pub(crate) struct EnvRecord<'a> {
    pub(crate) path: &'a Path,
    pub(crate) app: &'a str,
    pub(crate) env: &'a str,
}

impl EnvRecord<'_> {
    /// Saves `env`. An inventory environment's facts go to its item, and
    /// erpc.toml keeps only where they are; an inline one's go to
    /// erpc.toml. `deployed` is put on the item only.
    pub(crate) fn save(
        &self,
        env: &manifest::Env,
        deployed: Option<&erpc_worker::inventory::Deployed>,
    ) -> Result<(), String> {
        // An environment kept in the ERPC account keeps no server facts here
        // (`account = true`, plus optional `[env.<name>.access]`): its server
        // facts are never written to erpc.toml or an item.
        let without_access = manifest::Env {
            access: None,
            ..env.clone()
        };
        if env.account && without_access != Self::kept_in_account() {
            return Err(t!("worker.account_facts_not_saved", env = self.env));
        }
        let in_file = if let Some(inventory) = &env.inventory {
            crate::worker::inventory::write(&inventory.vault, self.app, self.env, env, deployed)?;
            erpc_worker::inventory::stripped(env)
        } else {
            env.clone()
        };
        std::fs::read_to_string(self.path)
            .map_err(|e| e.to_string())
            .and_then(|text| erpc_worker::edit::set_env(&text, self.env, &in_file))
            .and_then(|text| erpc_worker::edit::save(self.path, &text))
    }

    /// What erpc.toml keeps of an environment kept in the ERPC account.
    pub(crate) fn kept_in_account() -> manifest::Env {
        manifest::Env {
            account: true,
            ..manifest::Env::default()
        }
    }

    /// Removes the environment: from erpc.toml, and its item, archived (it
    /// stays recoverable in 1Password).
    pub(crate) fn forget(&self, env: &manifest::Env) -> Result<(), String> {
        if let Some(inventory) = &env.inventory {
            crate::worker::inventory::archive(&inventory.vault, self.app, self.env)?;
        }
        std::fs::read_to_string(self.path)
            .map_err(|e| e.to_string())
            .and_then(|text| erpc_worker::edit::remove_env(&text, self.env))
            .and_then(|(text, _)| erpc_worker::edit::save(self.path, &text))
    }
}

pub(super) fn locate(dir: &Dir) -> Result<PathBuf, CliError> {
    if let Some(name) = &dir.name {
        return by_name(name).map(|d| d.join(manifest::FILE_NAME));
    }
    // A --dir that is not there and reads as an app's name is that app; a
    // directory that is there wins.
    if let Some(path) = &dir.dir
        && !path.exists()
        && let Some(name) = path.to_str().filter(|n| manifest::is_slug(n, 32))
    {
        return by_name(name).map(|d| d.join(manifest::FILE_NAME));
    }
    let start = match &dir.dir {
        Some(path) if path.file_name().is_some_and(|n| n == manifest::FILE_NAME) => {
            return if path.is_file() {
                Ok(path.clone())
            } else {
                Err(CliError::new(
                    Code::Failed,
                    t!("worker.find.no_file", path = path.display()),
                ))
            };
        }
        Some(path) => path.clone(),
        None => std::env::current_dir()
            .map_err(|e| CliError::new(Code::Failed, t!("worker.find.no_cwd", error = e)))?,
    };
    manifest::locate(&start).ok_or_else(|| {
        CliError::new(
            Code::Failed,
            t!(
                "worker.find.no_manifest",
                file = manifest::FILE_NAME,
                dir = start.display()
            ),
        )
        .hint(if dir.dir.is_some() {
            t!("worker.find.no_app_here")
        } else {
            t!("worker.find.init_or_dir")
        })
    })
}

/// Whether a verb given no app asks which one: at a terminal erpc draws on
/// ([`at_a_terminal`]), not under `--json`, whose reader is a program, and
/// not for a verb that goes ahead without asking (`--yes`, or one that
/// never asks: [`Action::app_slot`]): a key typed ahead must not choose
/// what such a verb acts on.
pub(super) const fn asks_for_app(json: bool, goes_ahead: bool, terminal: bool) -> bool {
    !json && !goes_ahead && terminal
}

/// Whether a person at `tty` (stdin and stderr terminals) can be shown
/// the picker: erpc draws on that terminal, so not with `TERM=dumb`.
pub(super) fn at_a_terminal(tty: bool) -> bool {
    tty && crate::cli::ui::stderr_drawn()
}

/// No app named, no `--dir`, and no erpc.toml here ([`pick_app_with`]):
/// when the verb asks ([`asks_for_app`]), the app picked through `pick`,
/// its directory put in the verb's `--dir`, so that the verb and its hints
/// go on with it as with `--dir`. Otherwise nothing changes, and the verb
/// says there is no app here, as it always has.
pub(super) fn settle_app(
    action: &mut Action,
    json: bool,
    terminal: bool,
    pick: impl FnOnce(&mut Option<PathBuf>) -> Result<(), CliError>,
) -> Result<(), CliError> {
    match action.app_slot() {
        Some(slot) if slot.dir.is_none() && asks_for_app(json, slot.goes_ahead, terminal) => {
            pick(slot.dir)
        }
        _ => Ok(()),
    }
}

/// [`pick_app_with`] here: the current directory, the apps this machine
/// knows (`erpc worker list`), the question at the terminal.
pub(super) fn pick_here(dir: &mut Option<PathBuf>) -> Result<(), CliError> {
    pick_app_with(
        dir,
        || std::env::current_dir().ok(),
        || index_path().and_then(|p| Index::load(&p).map_err(|e| CliError::new(Code::Failed, e))),
        |question, options| prompt::pick(question, options, None),
    )
}

/// For a verb given no app: when there is no erpc.toml at or above the
/// current directory (`here`), the app picked through `pick` of those
/// `index` has, its directory put in `dir`.
pub(super) fn pick_app_with(
    dir: &mut Option<PathBuf>,
    here: impl FnOnce() -> Option<PathBuf>,
    index: impl FnOnce() -> Result<Index, CliError>,
    pick: impl FnOnce(&str, &[String]) -> Result<usize, String>,
) -> Result<(), CliError> {
    // A current directory that cannot be read is said by the lookup.
    let Some(here) = here() else {
        return Ok(());
    };
    if manifest::locate(&here).is_some() {
        return Ok(());
    }
    *dir = Some(picked(&index()?, &here, pick)?);
    Ok(())
}

/// The directory of the app picked through `pick`, of the apps in `index`
/// whose erpc.toml says a name, each shown by that name and its
/// directory; or, when there is none to pick, that there is no app in
/// `here` and why none can be picked, with `erpc worker init` first.
pub(super) fn picked(
    index: &Index,
    here: &Path,
    pick: impl FnOnce(&str, &[String]) -> Result<usize, String>,
) -> Result<PathBuf, CliError> {
    // Each by its name and its directory, which tells two of one name
    // apart.
    let apps: Vec<(String, &PathBuf)> = index
        .workers
        .iter()
        .filter_map(|e| {
            Some((
                format!("{}  {}", manifest_name(&e.dir)?, e.dir.display()),
                &e.dir,
            ))
        })
        .collect();
    let (file, dir) = (manifest::FILE_NAME, here.display());
    if apps.is_empty() {
        let error = if index.workers.is_empty() {
            CliError::new(Code::Failed, t!("worker.find.none_known", file, dir))
                .hint(t!("worker.find.none_known_hint"))
        } else {
            CliError::new(Code::Failed, t!("worker.find.none_readable", file, dir))
                .hint(t!("worker.find.none_readable_hint"))
        };
        return Err(error);
    }
    let options: Vec<String> = apps.iter().map(|(shown, _)| shown.clone()).collect();
    let at = pick(&t!("worker.find.which", file), &options)
        .map_err(|e| CliError::new(Code::Failed, e))?;
    Ok(apps[at].1.clone())
}

/// The directory of the app erpc knows as `name`, from the list `erpc
/// worker list` reads.
pub(crate) fn by_name(name: &str) -> Result<PathBuf, CliError> {
    let index =
        index_path().and_then(|p| Index::load(&p).map_err(|e| CliError::new(Code::Failed, e)))?;
    named(&index, name)
}

/// The directory `index` has for the app named `name`.
///
/// The name is the one in each app's erpc.toml, as `erpc worker list`
/// shows it, not the one the list was written with: an app renamed in its
/// erpc.toml is found by its new name only.
pub(crate) fn named(index: &Index, name: &str) -> Result<PathBuf, CliError> {
    let dirs: Vec<&PathBuf> = index
        .workers
        .iter()
        .filter(|e| manifest_name(&e.dir).as_deref() == Some(name))
        .map(|e| &e.dir)
        .collect();
    match dirs.as_slice() {
        [dir] => Ok((*dir).clone()),
        [] => Err(unread(index, name).unwrap_or_else(|| {
            CliError::new(Code::Failed, t!("worker.find.unknown", name))
                .hint(t!("worker.find.unknown_hint"))
                .mark("🔎")
        })),
        many => Err(CliError::new(
            Code::Failed,
            t!(
                "worker.find.ambiguous",
                name,
                dirs = many
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .hint(t!("worker.find.ambiguous_hint"))),
    }
}

/// Why no app is named `name` when `index` has one that was added under
/// that name and whose erpc.toml no longer says a name: a file that does
/// not parse, or one that is gone. erpc knows the app; it cannot read it.
pub(super) fn unread(index: &Index, name: &str) -> Option<CliError> {
    let entry = index
        .workers
        .iter()
        .find(|e| e.name == name && manifest_name(&e.dir).is_none())?;
    let path = entry.dir.join(manifest::FILE_NAME);
    let dir_scope = manifest_scope(&path);
    Some(
        CliError::new(
            Code::Failed,
            t!("worker.find.unreadable", name, path = path.display()),
        )
        .hint(t!(
            "worker.manifest.fix",
            file = manifest::FILE_NAME,
            dir_scope
        )),
    )
}
