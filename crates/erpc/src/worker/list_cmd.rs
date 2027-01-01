// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::PathBuf;

use super::{
    CliError, Code, Index, Manifest, ManifestError, Outcome, Path, dir_scope_of, index, json,
    manifest,
};

/// Where the index of apps on this machine is.
pub(crate) fn index_path() -> Result<PathBuf, CliError> {
    crate::account::session::beside_config(index::FILE_NAME)
        .map_err(|e| CliError::new(Code::Failed, e))
}

/// `erpc worker list`: every app this machine knows, as its erpc.toml says.
pub(super) fn list(json: bool, prune: bool) -> Outcome {
    let pruned = match prune.then(prune_gone).transpose() {
        Ok(n) => n,
        Err(e) => return e.into(),
    };
    let index = match index_path()
        .and_then(|p| Index::load(&p).map_err(|e| CliError::new(Code::Failed, e)))
    {
        Ok(index) => index,
        Err(e) => return e.into(),
    };
    let rows: Vec<serde_json::Value> = index
        .workers
        .iter()
        .map(|entry| {
            let path = entry.dir.join(manifest::FILE_NAME);
            match Manifest::load(&path) {
                Ok(m) => json!({
                    "name": m.name,
                    "dir": entry.dir,
                    "chain": m.chain,
                    "state": "ok",
                    "envs": m.env.iter().map(|(name, env)| json!({
                        "name": name,
                        "host": env.host,
                        "inventory_vault": env.inventory.as_ref().map(|i| &i.vault),
                        "account": env.account,
                        "service": m.unit_id(name),
                    })).collect::<Vec<_>>(),
                }),
                Err(ManifestError::Read(_)) => json!({
                    "name": entry.name,
                    "dir": entry.dir,
                    "state": "missing",
                }),
                Err(_) => json!({
                    "name": entry.name,
                    "dir": entry.dir,
                    "state": "invalid",
                }),
            }
        })
        .collect();
    // The worker items in the login vault that no app here names: workers
    // deployed from another machine, which a clone of their app takes up.
    let (vault_rows, vault_note) = elsewhere(&rows);
    if json {
        crate::print_json(&json!({
            "workers": rows,
            "in_vault": vault_rows,
            "vault_note": vault_note,
            "pruned": pruned,
        }));
        return Outcome::Done(String::new());
    }
    let mut drawn = list_drawn(&rows, &vault_rows, vault_note.as_ref());
    let pruned_line = pruned
        .filter(|n| *n > 0)
        .map(|count| t!("worker.list.pruned", count));
    if let Some(line) = &pruned_line {
        drawn = drawn.done(line.clone());
    }
    let any_gone = rows.iter().any(|r| r["state"] == "missing");
    if any_gone {
        drawn = drawn.hint(t!("worker.list.prune_hint"));
    }
    if rows.is_empty() && vault_rows.is_empty() {
        let mut text = t!("worker.list.none");
        if let Some(note) = vault_note {
            text.push('\n');
            text.push_str(&note);
        }
        return Outcome::Done(drawn.or_plain(text));
    }
    let mut lines = list_plain(&rows);
    vault_lines(&vault_rows, vault_note, &mut lines);
    if let Some(line) = pruned_line {
        lines.push(line);
    }
    if any_gone {
        lines.push(format!("hint: {}", t!("worker.list.prune_hint")));
    }
    Outcome::Done(drawn.or_plain(lines.join("\n")))
}

/// The plain lines `list` prints for the apps here.
pub(super) fn list_plain(rows: &[serde_json::Value]) -> Vec<String> {
    let mut lines = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap_or_default();
        let dir = row["dir"].as_str().unwrap_or_default();
        match row["state"].as_str() {
            Some("ok") => {
                let envs: Vec<String> = row["envs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|e| {
                        format!(
                            "{}={}",
                            e["name"].as_str().unwrap_or_default(),
                            e["host"]
                                .as_str()
                                .unwrap_or(if e["account"].as_bool() == Some(true) {
                                    "erpc"
                                } else if e["inventory_vault"].is_string() {
                                    "1password"
                                } else {
                                    "-"
                                })
                        )
                    })
                    .collect();
                let envs = if envs.is_empty() {
                    t!("worker.list.not_deployed")
                } else {
                    envs.join(" ")
                };
                lines.push(format!("{name}  {dir}  {envs}"));
            }
            Some("missing") => lines.push(format!("{name}  {dir}  {}", t!("worker.list.gone"))),
            _ => {
                let dir_scope = dir_scope_of(Path::new(dir));
                lines.push(format!(
                    "{name}  {dir}  {}",
                    t!("worker.list.invalid", dir_scope)
                ));
            }
        }
    }
    lines
}

/// Takes the apps whose erpc.toml is gone off the list; how many.
pub(super) fn prune_gone() -> Result<usize, CliError> {
    let path = index_path()?;
    erpc_worker::index::update(&path, |i| {
        let gone = gone_apps(i);
        for dir in &gone {
            i.forget(dir);
        }
        Ok((gone.len(), !gone.is_empty()))
    })
    .map_err(|e| CliError::new(Code::Failed, e))
}

/// The directories on the list with no erpc.toml in them any more: an app
/// moved or deleted. One that cannot be read for another reason (its
/// erpc.toml has problems) stays.
pub(super) fn gone_apps(index: &Index) -> Vec<PathBuf> {
    index
        .workers
        .iter()
        .filter(|e| !e.dir.join(manifest::FILE_NAME).exists())
        .map(|e| e.dir.clone())
        .collect()
}

/// What `list` shows at a terminal: each app, marked, its directory under it.
pub(super) fn list_drawn(
    rows: &[serde_json::Value],
    vault_rows: &[serde_json::Value],
    vault_note: Option<&String>,
) -> crate::cli::ui::Report {
    let mut drawn = crate::cli::ui::Report::new();
    if rows.is_empty() && vault_rows.is_empty() {
        drawn = drawn
            .info(t!("worker.list.none_drawn"))
            .next(["erpc worker init"]);
    }
    for row in rows {
        let name = row["name"].as_str().unwrap_or_default();
        let dir = row["dir"].as_str().unwrap_or_default();
        drawn = match row["state"].as_str() {
            Some("ok") => {
                let envs: Vec<String> = row["envs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|e| e["name"].as_str().unwrap_or_default().to_owned())
                    .collect();
                let state = if envs.is_empty() {
                    t!("worker.list.not_deployed")
                } else {
                    t!("worker.list.deployed", envs = envs.join(", "))
                };
                drawn
                    .marked("📦", format!("{name}  ·  {state}"))
                    .detail(crate::cli::ui::tidy(Path::new(dir)))
            }
            Some("missing") => drawn.warning(t!("worker.list.gone_drawn", name, dir)),
            _ => drawn.warning(t!("worker.list.invalid_drawn", name)).hint({
                let dir_scope = dir_scope_of(Path::new(dir));
                format!("`erpc worker check{dir_scope}`")
            }),
        };
    }
    for row in vault_rows {
        drawn = drawn.marked(
            "🔐",
            t!(
                "worker.list.in_vault",
                name = row["name"].as_str().unwrap_or_default(),
                env = row["env"].as_str().unwrap_or_default()
            ),
        );
    }
    if let Some(note) = vault_note {
        drawn = drawn.info(note.clone());
    }
    drawn
}

/// The lines `list` adds for the worker items found only in 1Password.
pub(super) fn vault_lines(
    vault_rows: &[serde_json::Value],
    vault_note: Option<String>,
    lines: &mut Vec<String>,
) {
    if !vault_rows.is_empty() {
        lines.push(String::new());
        lines.push(t!("worker.list.in_vault_heading"));
        for row in vault_rows {
            lines.push(format!(
                "{}  env {}  vault {}",
                row["name"].as_str().unwrap_or_default(),
                row["env"].as_str().unwrap_or_default(),
                row["vault"].as_str().unwrap_or_default()
            ));
        }
    }
    if let Some(note) = vault_note {
        lines.push(note);
    }
}

/// The worker items in the vault `erpc login` keeps the session in, less
/// the environments `rows` (the apps on this machine) already show, and a
/// note when the vault could not be read. Nothing when the session is not
/// in 1Password.
pub(super) fn elsewhere(rows: &[serde_json::Value]) -> (Vec<serde_json::Value>, Option<String>) {
    let Ok(crate::worker::secrets::Store::OnePassword { vault }) =
        crate::worker::secrets::choose(None, None)
    else {
        return (Vec::new(), None);
    };
    let known: std::collections::BTreeSet<(String, String)> = rows
        .iter()
        .flat_map(|row| {
            let name = row["name"].as_str().unwrap_or_default().to_owned();
            row["envs"].as_array().into_iter().flatten().map(move |e| {
                (
                    name.clone(),
                    e["name"].as_str().unwrap_or_default().to_owned(),
                )
            })
        })
        .collect();
    match crate::worker::inventory::list(&vault) {
        Ok(items) => (
            items
                .into_iter()
                .filter(|item| !known.contains(item))
                .map(|(name, env)| json!({ "name": name, "env": env, "vault": vault }))
                .collect(),
            None,
        ),
        Err(e) => (
            Vec::new(),
            Some(t!("worker.list.vault_unread", vault, error = e)),
        ),
    }
}
