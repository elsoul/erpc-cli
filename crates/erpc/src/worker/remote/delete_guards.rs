// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::host_sharing::{Listed, sharing_server};
use super::release_types::ends_server;
use super::status_cmd::hourly_items;
use super::{CliError, Code, Env, OnAccount, ResourceKind, UnitId, failed};

/// What `delete` says it is about to do: with `--forget`, and with the
/// hourly server on record missing from the account signed in to
/// (`missing`, that account, asked only as [`asks_account`] says), which
/// is not ended but leaves the record: the person's yes is given knowing
/// which account was looked at.
pub(super) fn delete_prompt(
    env: &Env,
    id: &UnitId,
    env_name: &str,
    release_server: bool,
    (forget, missing): (bool, Option<&str>),
) -> String {
    let server = env.resource.as_ref();
    let (kind, server_id) = server.map_or(("", ""), |r| (r.kind.as_str(), r.id.as_str()));
    format!(
        "{}{}",
        match (&env.host, &env.resource) {
            (Some(host), _) if forget => t!(
                "worker_remote.delete_prompt.forget_unreached",
                env = env_name,
                host,
                id = id.as_str()
            ),
            (Some(host), _) => t!("worker_remote.delete_prompt.remove", id = id.as_str(), host),
            (None, Some(_)) => t!("worker_remote.delete_prompt.never_reached", env = env_name),
            (None, None) => t!("worker_remote.delete_prompt.no_server", env = env_name),
        },
        match (
            release_server,
            env.lines.is_empty(),
            ends_server(env),
            missing
        ) {
            (true, true, true, Some(account)) => t!(
                "worker_remote.delete_prompt.then_missing",
                kind,
                id = server_id,
                account
            ),
            (true, false, true, Some(account)) => t!(
                "worker_remote.delete_prompt.then_lines_missing",
                kind,
                id = server_id,
                account
            ),
            (true, true, true, None) => t!("worker_remote.delete_prompt.then_server"),
            (true, false, true, None) => t!("worker_remote.delete_prompt.then_lines_and_server"),
            (true, false, false, _) => t!("worker_remote.delete_prompt.then_lines"),
            (true, true, false, _) => t!("worker_remote.delete_prompt.no_server_to_end"),
            // `--forget` of a server never reached and missing from the
            // account: it leaves the record unended; the lines run on.
            (false, _, true, Some(account)) => {
                let mut said = t!(
                    "worker_remote.delete_prompt.forget_missing",
                    kind,
                    id = server_id,
                    account
                );
                let lines = hourly_items(&Env {
                    resource: None,
                    ..env.clone()
                });
                if !lines.is_empty() {
                    said.push_str(&t!(
                        "worker_remote.delete_prompt.keeps_charging",
                        items = lines.join(", ")
                    ));
                }
                said
            }
            // A plain delete leaves the hourly server and lines running:
            // said before the yes, not only after.
            (false, ..) => {
                let items = hourly_items(env);
                if items.is_empty() {
                    String::new()
                } else {
                    t!(
                        "worker_remote.delete_prompt.keeps_charging",
                        items = items.join(", ")
                    )
                }
            }
        }
    )
}

/// How taking the worker off its server went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Removal {
    /// Removed.
    Done,
    /// No server is on record: nothing is on one.
    NoHost,
    /// Not reached, as the operator asked (`--forget`): they say the
    /// worker no longer runs there.
    Skipped,
    /// It could not be removed, and why.
    Failed(String),
}

impl Removal {
    /// The name a script reads.
    pub(super) const fn as_str(&self) -> &'static str {
        match self {
            Self::Done => "removed",
            Self::NoHost => "no_server_on_record",
            Self::Skipped => "not_reached_as_asked",
            Self::Failed(_) => "failed",
        }
    }
}

/// A delete refused before anything is done: a plain delete of an
/// environment whose server was bought and never reached would forget the
/// only record of it, still charged. With `--forget` (`forget`), an hourly
/// server is not refused here from the record alone, which may be stale
/// (the server ended in the dashboard, say): the account is asked first,
/// and [`refuse_unconfirmed`] refuses it unless the account has no such
/// server.
pub(super) fn refuse_delete(
    env: &Env,
    (release_server, forget): (bool, bool),
    scope: &str,
) -> Option<CliError> {
    let resource = env.resource.as_ref()?;
    if release_server || env.host.is_some() || forgets_on_account(env, release_server, forget) {
        return None;
    }
    Some(
        failed(if resource.hourly {
            t!(
                "worker_remote.refuse.hourly",
                kind = resource.kind.as_str(),
                id = resource.id
            )
        } else {
            t!(
                "worker_remote.refuse.plain",
                kind = resource.kind.as_str(),
                id = resource.id
            )
        })
        .hint({
            let mut hint = t!(
                "worker_remote.refuse.hint",
                deploy = format!("erpc worker deploy{scope}"),
                delete = format!("erpc worker delete --release-server{scope}")
            );
            // `--forget` is named only where it would ask the account.
            if !forget && forgets_on_account(env, false, true) {
                hint.push_str(&t!(
                    "worker_remote.refuse.forget_hint",
                    forget = format!("erpc worker delete --forget{scope}")
                ));
            }
            hint
        }),
    )
}

/// Whether a plain `delete --forget` (`forget`, not `release_server`)
/// takes the hourly server on record, never reached, off the record only
/// as the account signed in to says: when the account no longer has it.
/// Only an hourly VPS can be looked up there ([`crate::worker::vps::on_account`]);
/// any other server is refused from the record, as it always was.
pub(super) fn forgets_on_account(env: &Env, release_server: bool, forget: bool) -> bool {
    !release_server
        && forget
        && env.host.is_none()
        && ends_server(env)
        && env
            .resource
            .as_ref()
            .is_some_and(|r| r.kind == ResourceKind::Vps)
}

/// The refusal of a plain `delete --forget` of an hourly server never
/// reached ([`forgets_on_account`]) once the account has been asked
/// (`seen`): it goes on only when the account signed in to does not have
/// the server, which the person is then asked about ([`agreed`]). One the
/// account still has is charged, and one it could not be asked about may
/// be: either is refused, as it always was, with how to go on.
pub(super) fn refuse_unconfirmed(
    env: &Env,
    (release_server, forget): (bool, bool),
    seen: &OnAccount,
    scope: &str,
) -> Option<CliError> {
    if !forgets_on_account(env, release_server, forget) {
        return None;
    }
    let resource = env.resource.as_ref()?;
    let (kind, id) = (resource.kind.as_str(), resource.id.as_str());
    let delete = format!("erpc worker delete --release-server{scope}");
    match seen {
        OnAccount::Missing { .. } => None,
        OnAccount::There => Some(
            failed(t!("worker_remote.refuse.forget_there", kind, id))
                .hint(t!("worker_remote.refuse.forget_there_hint", delete)),
        ),
        OnAccount::Unknown => Some(
            failed(t!("worker_remote.refuse.forget_unknown", kind, id))
                .hint(t!("worker_remote.refuse.forget_unknown_hint", delete)),
        ),
    }
}

/// The stop `delete --release-server --yes` makes before anything is
/// removed when the server it would end is, or may be, another app's or
/// environment's too: named by `listed`, which gives what else this
/// machine's list has and is read only when `--yes` (`yes`) would end the
/// server on record. Without `--yes` each end is asked, and nothing stops
/// here.
pub(super) fn shared_server_stop(
    (release_server, yes): (bool, bool),
    env: &Env,
    listed: impl FnOnce() -> Result<Vec<Listed>, CliError>,
    scope: &str,
) -> Option<CliError> {
    if !(release_server && yes && ends_server(env)) {
        return None;
    }
    let (sharing, unread) = match listed() {
        Ok(listed) => (
            sharing_server(env, &listed),
            listed.iter().any(|l| l.record.is_none() && !l.in_account),
        ),
        Err(e) => return Some(e),
    };
    (!sharing.is_empty()).then(|| {
        let delete = format!("erpc worker delete --release-server{scope}");
        CliError::new(
            Code::Usage,
            t!(
                "worker_remote.delete.server_shared",
                others = sharing.join(", ")
            ),
        )
        .hint(if unread {
            t!("worker_remote.delete.server_shared_unread_hint", delete)
        } else {
            t!("worker_remote.delete.server_shared_hint", delete)
        })
    })
}
