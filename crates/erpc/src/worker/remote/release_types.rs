// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_guards::{Removal, forgets_on_account};
use super::{Env, Line, OnAccount, Resource, Say, Value};

/// What `delete --release-server` ended, and what it could not.
#[derive(Default)]
pub(super) struct Released {
    /// The lines ended, as user-api answered.
    pub(super) lines: Vec<Value>,
    /// The lines on record the account is no longer charged for.
    pub(super) dropped: Vec<String>,
    /// The server ended, as user-api answered.
    pub(super) server: Option<Value>,
    /// The server on record, missing from the account signed in to: not
    /// ended, and off the record.
    pub(super) server_gone: Option<GoneServer>,
    /// What could not be ended, and why.
    pub(super) failed: Vec<String>,
    /// The ids of the lines that could not be ended.
    pub(super) lines_failed: Vec<String>,
    /// The lines not billed by the hour, which erpc does not end.
    pub(super) kept: Vec<String>,
    /// Their ids, which stay on record if anything else does.
    pub(super) kept_ids: Vec<String>,
}

/// A server that leaves the record without being ended: which, and the
/// account it is missing from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GoneServer {
    pub(super) server: Resource,
    pub(super) account: String,
}

/// What a release does with the hourly server on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ServerEnd<'a> {
    /// End it.
    End,
    /// Missing from `account`: not ended; it leaves the record.
    Gone(&'a str),
}

/// What a release (or a plain `--forget`) does with the server, from the account the person
/// agreed it is missing from (`missing`, from [`agreed`]; asked only as
/// [`asks_account`] says) and from how the removal went: a missing server
/// leaves the record only when no worker could be on it as far as erpc
/// knows, never reached (`NoHost`), or not reached because the person said
/// so (`--forget`, `Skipped`). Whatever an attempt to reach a server
/// answered, erpc never judges from it that the server has ended.
pub(super) fn server_end<'a>(missing: Option<&'a str>, removal: &Removal) -> ServerEnd<'a> {
    match (missing, removal) {
        (Some(account), Removal::NoHost | Removal::Skipped) => ServerEnd::Gone(account),
        _ => ServerEnd::End,
    }
}

impl Released {
    /// Whether the server is off the account: ended now, or before.
    pub(super) const fn server_off(&self) -> bool {
        self.server.is_some() || self.server_gone.is_some()
    }
}

/// That `gone` was not ended and leaves the record, as it is missing
/// from the account signed in to.
pub(super) fn gone_sentence(gone: &GoneServer) -> String {
    t!(
        "worker_remote.released.server_gone",
        kind = gone.server.kind.as_str(),
        id = gone.server.id,
        account = gone.account
    )
}

/// The hourly server on record that leaves it unended, as `server` says
/// ([`server_end`]): none unless it is missing from the account.
pub(super) fn gone_server(env: &Env, server: &ServerEnd<'_>) -> Option<GoneServer> {
    match server {
        ServerEnd::Gone(account) => {
            env.resource
                .as_ref()
                .filter(|_| ends_server(env))
                .map(|r| GoneServer {
                    server: r.clone(),
                    account: (*account).to_owned(),
                })
        }
        ServerEnd::End => None,
    }
}

/// What a release ended, dropped and kept, in words.
pub(super) fn say_released(text: &mut String, released: &Released, had_server: bool) {
    use core::fmt::Write as _;
    if !released.lines.is_empty() {
        text.push_str(&t!("worker_remote.released.lines"));
    }
    for gone in &released.dropped {
        text.push_str(&t!("worker_remote.released.dropped", line = gone));
    }
    if released.server.is_some() {
        text.push_str(&t!("worker_remote.released.server"));
    } else if let Some(gone) = &released.server_gone {
        text.push_str(&gone_sentence(gone));
    } else if !had_server {
        text.push_str(&t!("worker_remote.released.no_server"));
    }
    for kept in &released.kept {
        let _ = write!(
            text,
            "\nwarning: {}",
            t!("worker_remote.released.kept", line = kept)
        );
    }
}

/// What a release does with one recorded line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineEnd {
    /// End it.
    End,
    /// Nothing to end: the account is not charged for it.
    Drop,
    /// Not billed by the hour: erpc does not end it, and says so.
    Keep,
}

/// What a release does with `line`, given whether user-api lists it and
/// what the account is charged for (`None` where that could not be read:
/// then it tries to end it). It is dropped only when it is gone by the rule
/// deploy goes by too ([`crate::worker::vps::is_gone`]): a line just started
/// is ended, and stays on record if that fails.
pub(super) fn line_end(
    line: &Line,
    listed: Option<bool>,
    charged: Option<&[(String, i64)]>,
) -> LineEnd {
    if !line.hourly {
        return LineEnd::Keep;
    }
    match (listed, charged) {
        (Some(listed), Some(charged))
            if crate::worker::vps::is_gone(
                (true, line.is_pending()),
                listed,
                crate::worker::vps::is_charged(charged, line),
            ) =>
        {
            LineEnd::Drop
        }
        _ => LineEnd::End,
    }
}

/// The hourly server whose place on the account `delete` asks about: on
/// `--release-server`, one never reached, or one the person said is not to
/// be reached (`forget`); on a plain `--forget`, one never reached, which
/// the record alone would keep charged ([`forgets_on_account`]). A server
/// that was reached is removed from and ended as before, whatever the
/// account says: only the person can say it no longer answers.
pub(super) fn asks_account(env: &Env, release_server: bool, forget: bool) -> Option<&Resource> {
    let asks = if release_server {
        env.host.is_none() || forget
    } else {
        forgets_on_account(env, release_server, forget)
    };
    env.resource.as_ref().filter(|_| asks && ends_server(env))
}

/// What the account signed in to says of the server [`asks_account`]
/// names ([`crate::worker::vps::on_account`]). Without a session it is not
/// known: the end is tried as before, and says why it failed.
pub(super) async fn account_view(
    env: &Env,
    release_server: bool,
    forget: bool,
    say: &Say,
) -> OnAccount {
    let Some(resource) = asks_account(env, release_server, forget) else {
        return OnAccount::Unknown;
    };
    match crate::worker::vps::Api::open().await {
        Ok(api) => crate::worker::vps::on_account(&api, resource, say).await,
        Err(_) => OnAccount::Unknown,
    }
}

/// Whether `env` has an hourly ERPC server on record to end. One that has
/// none (a server of one's own, or what a partial release left) has
/// nothing to end, which is not a failure.
pub(super) fn ends_server(env: &Env) -> bool {
    env.resource
        .as_ref()
        .is_some_and(|r| r.hourly && !r.id.is_empty())
}
