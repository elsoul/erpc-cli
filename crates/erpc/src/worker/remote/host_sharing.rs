// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_guards::Removal;
use super::delete_prompts::server_left_running;
use super::release_types::Released;
use super::{CliError, Code, Env, Manifest};

/// The other environments on this machine's list that are, or may be, on
/// the server at `host`, by name: for the delete of environment `env_name`
/// of `m` kept in the ERPC account, whose server the account knows by that
/// address. One whose facts cannot be read here (one kept in the account,
/// an erpc.toml or an item that cannot be read) may be.
///
/// # Errors
///
/// When the list itself cannot be read.
pub(crate) fn sharing_host(
    path: &std::path::Path,
    m: &Manifest,
    env_name: &str,
    host: &str,
) -> Result<Sharing, CliError> {
    sharing_host_in(m, env_name, host, || {
        listed_on_this_machine(&app_dir(path), m, env_name)
    })
}

/// What of this machine's list is, or may be, on a server, as each is
/// named, and whether one of them could not be read (its erpc.toml or
/// 1Password item), which fixing it would settle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Sharing {
    pub(crate) named: Vec<String>,
    pub(crate) unread: bool,
}

impl Sharing {
    /// `named`, none of them unread.
    #[cfg(test)]
    pub(crate) fn named(named: Vec<String>) -> Self {
        Self {
            named,
            unread: false,
        }
    }
}

/// [`sharing_host`], with what else this machine's list has from `listed`.
/// An environment `m` does not have is refused: nothing would be compared,
/// and the check would pass for no reason.
pub(super) fn sharing_host_in(
    m: &Manifest,
    env_name: &str,
    host: &str,
    listed: impl FnOnce() -> Result<Vec<Listed>, CliError>,
) -> Result<Sharing, CliError> {
    let Some(mut env) = m.env.get(env_name).cloned() else {
        return Err(CliError::new(
            Code::Failed,
            t!("worker_remote.delete.no_env_to_compare", env = env_name),
        ));
    };
    env.host = Some(host.to_owned());
    env.account = false;
    let listed = listed()?;
    Ok(Sharing {
        named: sharing_server(&env, &listed),
        unread: listed.iter().any(|l| l.record.is_none() && !l.in_account),
    })
}

/// The directory of the app whose erpc.toml is at `path`, made absolute:
/// a bare `erpc.toml` has an empty parent, which names no directory.
pub(super) fn app_dir(path: &std::path::Path) -> std::path::PathBuf {
    std::path::absolute(path)
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .unwrap_or_default()
}

/// An environment on this machine's list besides the one being deleted:
/// what to call it, and its record with the server facts, or `None` when
/// they could not be read (its 1Password item, or its app's erpc.toml that
/// is there).
pub(super) struct Listed {
    pub(super) name: String,
    pub(super) record: Option<Env>,
    /// Whether it is kept in the ERPC account: this list does not say which
    /// server it is on, so its server is not known here, as one that could
    /// not be read is not.
    pub(super) in_account: bool,
}

/// [`listed_besides`] on this machine's list, with the facts of an
/// environment kept in 1Password read from its item.
///
/// # Errors
///
/// When the list itself cannot be read.
pub(super) fn listed_on_this_machine(
    dir: &std::path::Path,
    m: &Manifest,
    env_name: &str,
) -> Result<Vec<Listed>, CliError> {
    let index = crate::worker::index_path().and_then(|p| {
        erpc_worker::index::Index::load(&p).map_err(|e| CliError::new(Code::Failed, e))
    })?;
    Ok(listed_besides(
        dir,
        (m, env_name),
        &index.workers,
        &crate::worker::inventory::read,
    ))
}

/// What reads environment `env` of app `app` from its item in `vault`, as
/// [`crate::worker::inventory::read`] does.
pub(super) type ItemReader<'a> = &'a dyn Fn(&str, &str, &str) -> Result<Option<Env>, String>;

/// The other environments of `m` and of the apps in `entries` besides the
/// one in `dir`, each with its server facts: from erpc.toml, or for one
/// kept in 1Password, from its item through `read`. The environment being
/// deleted (`env_name`) is left out under any checkout of the app: the
/// same app and environment is the same worker. An app whose erpc.toml is
/// gone is passed over; one whose erpc.toml is there and cannot be read or
/// parsed, and one whose item cannot be read, are listed with no facts.
pub(super) fn listed_besides(
    dir: &std::path::Path,
    (m, env_name): (&Manifest, &str),
    entries: &[erpc_worker::index::Entry],
    read: ItemReader<'_>,
) -> Vec<Listed> {
    let canonical =
        |d: &std::path::Path| std::fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf());
    let this = canonical(dir);
    let others = |app: &Manifest| {
        app.env
            .iter()
            .filter(|(name, _)| !(app.name == m.name && name.as_str() == env_name))
            .map(|(name, e)| with_facts(&app.name, name, e, read))
            .collect::<Vec<_>>()
    };
    let mut listed = others(m);
    for entry in entries.iter().filter(|e| canonical(&e.dir) != this) {
        let file = entry.dir.join(erpc_worker::manifest::FILE_NAME);
        match Manifest::load(&file) {
            Ok(other) => listed.extend(others(&other)),
            Err(_) if matches!(file.try_exists(), Ok(false)) => {}
            Err(_) => listed.push(Listed {
                name: entry.name.clone(),
                record: None,
                in_account: false,
            }),
        }
    }
    listed
}

/// Environment `name` of app `app` as `<app> --env <name>`, with its
/// server facts: those in `env`, or for one kept in 1Password, its item's
/// through `read`. One kept in the ERPC account has none here, and is
/// listed with none: not as one with no server.
pub(super) fn with_facts(app: &str, name: &str, env: &Env, read: ItemReader<'_>) -> Listed {
    let record = match &env.inventory {
        _ if env.account => None,
        None => Some(env.clone()),
        Some(inventory) => match read(&inventory.vault, app, name) {
            Ok(Some(facts)) => Some(erpc_worker::inventory::merged(env, facts)),
            // No item yet: nothing was deployed, so there is no server.
            Ok(None) => Some(env.clone()),
            Err(_) => None,
        },
    };
    Listed {
        name: format!("{app} --env {name}"),
        record,
        in_account: env.account,
    }
}

/// What of `listed` is, or may be, on the server `env` is on, as each is
/// named: one on the same server, and one whose server could not be read.
pub(super) fn sharing_server(env: &Env, listed: &[Listed]) -> Vec<String> {
    let mut named: Vec<String> = Vec::new();
    for l in listed {
        let name = match &l.record {
            Some(record) if same_server(env, record) => l.name.clone(),
            Some(_) => continue,
            None if l.in_account => {
                t!("worker_remote.delete.server_in_account", name = l.name)
            }
            None => t!("worker_remote.delete.server_unknown", name = l.name),
        };
        if !named.contains(&name) {
            named.push(name);
        }
    }
    named
}

/// Whether records `a` and `b` are on one server: the same ERPC server, by
/// kind and id, or the same address as written.
pub(super) fn same_server(a: &Env, b: &Env) -> bool {
    let id = |e: &Env| {
        e.resource
            .as_ref()
            .filter(|r| !r.id.is_empty())
            .map(|r| (r.kind, r.id.clone()))
    };
    let same_id = id(a).is_some() && id(a) == id(b);
    let same_host = a.host.is_some() && a.host == b.host;
    same_id || same_host
}

/// Why the record must stay after the removal and the release: a worker
/// that could not be removed may still run (with its key), unless its
/// server was ended.
pub(super) fn must_keep(
    removal: &Removal,
    released: &Released,
    host: Option<&str>,
) -> Option<String> {
    match removal {
        Removal::Failed(e) if released.server.is_none() => Some(t!(
            "worker_remote.must_keep",
            host = host.map_or_else(|| t!("worker_remote.its_server"), str::to_owned),
            error = e
        )),
        _ => None,
    }
}

/// After a plain delete: what still runs, perhaps charged, and is no
/// longer on record. With what the account is charged for (`charged`), an
/// hourly server or line not among it is not mentioned: it is gone.
pub(super) fn say_still_charged(text: &mut String, env: &Env, charged: Option<&[(String, i64)]>) {
    use core::fmt::Write as _;
    let server_charged = |r: &erpc_worker::manifest::Resource| {
        let kind = match r.kind {
            erpc_worker::manifest::ResourceKind::BareMetal => "bare_metal",
            _ => "vps",
        };
        charged.is_none_or(|c| {
            r.id.parse::<i64>()
                .is_ok_and(|id| c.iter().any(|(t, n)| t == kind && *n == id))
        })
    };
    if let Some(r) = server_left_running(env, false).filter(|r| server_charged(r)) {
        let _ = write!(
            text,
            "\nwarning: {}",
            t!(
                "worker_remote.still_charged.server",
                kind = r.kind.as_str(),
                id = r.id
            )
        );
    }
    for hourly in [true, false] {
        let ids: Vec<&str> = env
            .lines
            .iter()
            .filter(|l| l.hourly == hourly)
            .filter(|l| !hourly || charged.is_none_or(|c| crate::worker::vps::is_charged(c, l)))
            .map(|l| l.id.as_str())
            .collect();
        if !ids.is_empty() {
            let ids = ids.join(", ");
            let _ = write!(
                text,
                "\nwarning: {}",
                if hourly {
                    t!("worker_remote.still_charged.line_hourly", ids)
                } else {
                    t!("worker_remote.still_charged.line_not_hourly", ids)
                }
            );
        }
    }
}
