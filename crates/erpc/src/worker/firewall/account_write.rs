// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_lists::{Unread, written_text};
use super::decide::Ask;
use super::sync_ops::{Synced, sync};
use super::toml_view::edited;
use super::{
    ACCOUNT_SSH_MAX, App, Cidr, CliError, Code, Env, IpAddr, Opening, Port, Remote, Say, Server,
    Session, Target, UnitId, Value, WafConfig, controller, failed, kept, open, target,
};

/// What `allow` or `deny` asks of an environment kept in the account.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Change<'a> {
    /// Which list.
    pub(crate) to: Port,
    /// The addresses, as typed.
    pub(crate) addresses: &'a [String],
    /// Let them in, or take them off.
    pub(crate) allow: bool,
}

/// The lists once `change` is made to `env`, with what is left `unread`:
/// none when nothing changes. `deny` takes an entry erpc does not read off
/// by its text as the account has it, or as erpc shows it.
pub(super) fn account_edited(
    behind_waf: bool,
    env: &Env,
    unread: &Unread,
    change: Change<'_>,
) -> Result<Option<(Env, Unread)>, CliError> {
    let mut left = unread.clone();
    let mut rest: Vec<String> = Vec::new();
    let mut taken = false;
    for typed in change.addresses {
        let typed = typed.trim();
        let list = match change.to {
            Port::Ssh => &mut left.ssh,
            Port::App => &mut left.app,
        };
        let names = |e: &String| e == typed || kept::shown(e) == typed;
        if !change.allow && list.iter().any(names) {
            list.retain(|e| !names(e));
            taken = true;
        } else {
            rest.push(typed.to_owned());
        }
    }
    let changed = if rest.is_empty() {
        None
    } else {
        edited(behind_waf, env, change.to, &rest, change.allow)?
    };
    Ok(match (changed, taken) {
        (Some(env), _) => Some((env, left)),
        (None, true) => Some((env.clone(), left)),
        (None, false) => None,
    })
}

/// `raw`, one of the account's lists as it keeps it, with only what is
/// left after a `deny`: the entries still `unread`, and those whose
/// address is in `kept`, each as the account had it.
pub(super) fn raw_left(raw: &[String], unread: &[String], kept: &[Cidr]) -> Vec<String> {
    raw.iter()
        .filter(|e| match Cidr::parse_any(e) {
            Ok(cidr) => kept.contains(&cidr),
            Err(_) => unread.contains(e),
        })
        .cloned()
        .collect()
}

/// A worker's server, reached over a connection of its own.
pub(crate) struct Reached {
    pub(super) session: Session,
    pub(super) target: Target,
    pub(super) id: UnitId,
}

impl Reached {
    /// Reaches the server `env` names for `app`, with the address this
    /// machine connects from, when the server says it.
    pub(super) fn open(
        app: &App,
        env: &Env,
        id: &UnitId,
    ) -> Result<(Self, Option<IpAddr>), CliError> {
        let target = target(app, env)?;
        let session = open(&target)?;
        let me = controller(&session);
        Ok((
            Self {
                session,
                target,
                id: id.clone(),
            },
            me,
        ))
    }

    pub(super) fn remote(&self) -> Remote<'_> {
        Remote {
            session: &self.session,
            target: &self.target,
            id: &self.id,
        }
    }
}

impl Server for Reached {
    fn allow_ssh(&self, addresses: Vec<IpAddr>) -> Result<(), CliError> {
        self.remote().allow_ssh(addresses)
    }

    fn shown(&self) -> Result<Value, CliError> {
        self.remote().shown()
    }

    fn apply(&self, opening: Option<Opening>) -> Result<(), CliError> {
        self.remote().apply(opening)
    }

    fn waf_apply(&self, config: &WafConfig) -> Result<Value, CliError> {
        self.remote().waf_apply(config)
    }

    fn waf_remove(&self) -> Result<Value, CliError> {
        self.remote().waf_remove()
    }
}

/// What a write to the account's record that did not go as sent is said
/// as, `server` what became of the server's firewall: changed, or not.
pub(super) fn unwritten_said(
    unwritten: crate::worker::deploy_account::Unwritten,
    app: &App,
    repair: Option<&str>,
) -> CliError {
    use crate::worker::deploy_account::Unwritten;
    let (env, scope) = (app.env.as_str(), app.scope());
    let server_changed = repair.is_none();
    let server = if server_changed {
        t!("worker_firewall.server_changed")
    } else {
        t!("worker_firewall.server_not_changed")
    };
    // A repair (the server not changed) is finished by the same deny, named
    // in full: a sync is refused while something still stops the lists.
    let again = |hint: String| match repair {
        None => hint,
        Some(command) => t!("worker_firewall.account_repair_again_hint", command),
    };
    match unwritten {
        Unwritten::Conflict => failed(t!("worker_firewall.account_conflict", env, server))
            .hint(again(t!("worker_firewall.account_conflict_hint", scope))),
        Unwritten::Lost(error) => failed(t!(
            "worker_firewall.account_write_unknown",
            env,
            server,
            error
        ))
        .hint(again(t!(
            "worker_firewall.account_write_unknown_hint",
            scope
        ))),
        Unwritten::Differs => failed(t!("worker_firewall.account_answer_differs", env, server))
            .hint(t!("worker_firewall.account_answer_differs_hint", scope)),
        Unwritten::Refused(error) => failed(t!(
            "worker_firewall.account_not_written",
            env,
            server,
            error
        ))
        .hint(again(t!("worker_firewall.account_not_written_hint", scope))),
        Unwritten::NotSignedIn(error) => CliError::new(
            Code::NotSignedIn,
            t!("worker_firewall.account_not_written", env, server, error),
        )
        .hint(t!("worker_vps.login_hint")),
        Unwritten::TooLong => failed(t!(
            "worker_firewall.account_too_long_to_write",
            env,
            server,
            max = ACCOUNT_SSH_MAX
        )),
    }
}

/// Writes `ssh` and `app_allow`, each entry as written to the account, to
/// its record of the environment `held` keeps, built on the record read
/// and trusted as written. `repair` is the deny that changes the account
/// alone, the server not changed, which finishes the write when it does
/// not go as sent; none when the server has the change by then. What this
/// machine's record could not follow is said on stderr, under `--json`
/// too: nothing is trusted unasked after it.
pub(super) async fn write_lists(
    api: &impl kept::Account,
    (held, pins): (&kept::Kept, &std::path::Path),
    app: &App,
    (ssh, app_allow): (&[String], &[String]),
    repair: Option<&str>,
) -> Result<(), CliError> {
    let mut account = crate::worker::deploy_account::Deploying::new(
        api,
        &held.manifest.name,
        held,
        pins.to_path_buf(),
    );
    let written = account.write_lists(app, ssh, app_allow).await;
    for warning in &account.warnings {
        Say { quiet: false }.line(&format!("warning: {warning}"));
    }
    written.map_err(|u| unwritten_said(u, app, repair))
}

/// The firewall step for an environment kept in the account, on `server`
/// (`me` the address this machine connects from): the server first, as
/// for erpc.toml, then the account's record of the lists, through `api`:
/// SSH as the server now lets it in (erpc's own address added), the app's
/// list as `env` has it. The app's list put on the server is then the one
/// this machine last saw; a record of it that cannot be written is said on
/// stderr, under `--json` too.
pub(super) async fn apply_account(
    server: &dyn Server,
    me: Option<IpAddr>,
    api: &impl kept::Account,
    (held, pins): (&kept::Kept, &std::path::Path),
    app: &App,
    env: &Env,
    say: &Say,
) -> Result<Synced, CliError> {
    let scope = app.scope();
    let synced = sync(
        server,
        &held.manifest,
        &app.env,
        env,
        me,
        Ask::from_record(&scope),
        say,
    )?;
    let raw = &held.record.facts.firewall;
    let ssh_now: Vec<Cidr> = synced
        .ssh_allow
        .iter()
        .filter_map(|a| Cidr::parse(&a.to_string()).ok())
        .collect();
    let ssh = written_text(&raw.ssh_allow, &ssh_now);
    let app_allow = written_text(&raw.app_allow, &env.firewall.app_allow);
    write_lists(api, (held, pins), app, (&ssh, &app_allow), None).await?;
    let key = kept::pin_key(&held.uid, &held.manifest.name, &app.env);
    if let Err(error) = kept::see_app(pins, &key, &app_allow) {
        Say { quiet: false }.line(&format!(
            "warning: {}",
            t!("worker_deploy_account.seen_not_updated", error)
        ));
    }
    Ok(synced)
}

/// After the yes and before the server is asked: the account's record is
/// read again, and a record another sign-in changed since `held` read it
/// changes nothing.
pub(super) async fn still_as_read(
    api: &impl kept::Account,
    held: &kept::Kept,
    app: &App,
) -> Result<(), CliError> {
    let env = app.env.as_str();
    let fresh = api
        .env(&held.manifest.name, env)
        .await
        .map_err(|e| kept::worker_error(&held.manifest.name, app, &e))?;
    if fresh.revision != held.record.revision {
        return Err(
            failed(t!("worker_firewall.account_changed_since_read", env))
                .hint(t!("worker_firewall.account_changed_since_read_hint")),
        );
    }
    Ok(())
}

/// What changed in the account's list of who may reach the app since this
/// machine last put it on the server (`seen`), in a line: none when
/// nothing did. A list never seen here is said whole.
pub(super) fn app_changes(seen: Option<&[String]>, now: &[String]) -> Option<String> {
    let shown = |list: &[&String]| -> String {
        list.iter()
            .map(|e| kept::shown(e))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match seen {
        None if now.is_empty() => None,
        None => Some(t!(
            "worker_firewall.app_list_first_seen",
            entries = shown(&now.iter().collect::<Vec<_>>())
        )),
        Some(seen) => {
            let added: Vec<&String> = now.iter().filter(|e| !seen.contains(e)).collect();
            let removed: Vec<&String> = seen.iter().filter(|e| !now.contains(e)).collect();
            if added.is_empty() && removed.is_empty() {
                return None;
            }
            let none = t!("worker_firewall.app_list_none");
            Some(t!(
                "worker_firewall.app_list_changed",
                added = if added.is_empty() {
                    none.clone()
                } else {
                    shown(&added)
                },
                removed = if removed.is_empty() {
                    none
                } else {
                    shown(&removed)
                }
            ))
        }
    }
}

/// [`app_changes`] for the environment `held` keeps, by this machine's
/// record beside its pins at `pins`: unreadable is read as never seen.
pub(crate) fn app_changes_of(
    held: &kept::Kept,
    pins: &std::path::Path,
    app: &App,
) -> Option<String> {
    let key = kept::pin_key(&held.uid, &held.manifest.name, &app.env);
    let seen = kept::app_seen(pins, &key).ok().flatten();
    app_changes(seen.as_deref(), &held.record.facts.firewall.app_allow)
}
