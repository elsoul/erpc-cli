// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_guards::Removal;
use super::release_types::{GoneServer, LineEnd, Released, ServerEnd, ends_server, line_end};
use super::{CliError, Env, Say, failed};

/// Ends `env`'s lines, then its hourly server as `server` says, whatever
/// happens to each line: a line that cannot be ended never keeps the
/// server charged. With `--yes` (`yes`) each end is said and done; without
/// it, each is asked at a terminal.
pub(super) async fn release(env: &Env, say: &Say, server: ServerEnd<'_>, yes: bool) -> Released {
    release_through(env, say, server, yes, crate::worker::vps::Api::open).await
}

/// [`release`], with the lines ended through the session `open` gives,
/// in which `--yes` (`yes`) answers each end as it does the server's. The
/// lines are ended whatever becomes of the server: one missing from the
/// account (`ServerEnd::Gone`) leaves its lines, a UDP Forwarding line
/// sending to it among them, to be ended like any other.
pub(super) async fn release_through<O, F>(
    env: &Env,
    say: &Say,
    server: ServerEnd<'_>,
    yes: bool,
    open: O,
) -> Released
where
    O: FnOnce() -> F,
    F: core::future::Future<Output = Result<crate::worker::vps::Api, CliError>>,
{
    let mut out = Released::default();
    if !env.lines.is_empty() {
        match open().await.map(|api| api.releasing(yes)) {
            Ok(api) => {
                // What the account is charged for: a line on record that is
                // not among it has nothing to end.
                let charged = crate::worker::vps::charged(&api).await.ok();
                for line in &env.lines {
                    let label = format!("{} line {}", line.kind.label(), line.id);
                    // Whether it is listed matters only for one not charged.
                    let listed = match &charged {
                        Some(c) if !crate::worker::vps::is_charged(c, line) => {
                            crate::worker::vps::line_row(&api, line.kind, &line.id)
                                .await
                                .ok()
                                .map(|row| row.is_some())
                        }
                        _ => None,
                    };
                    match line_end(line, listed, charged.as_deref()) {
                        LineEnd::Drop => {
                            out.dropped.push(label);
                            continue;
                        }
                        LineEnd::Keep => {
                            out.kept.push(label);
                            out.kept_ids.push(line.id.clone());
                            continue;
                        }
                        LineEnd::End => {}
                    }
                    match crate::worker::vps::end_line(&api, line, say).await {
                        Ok(answer) => out.lines.push(answer),
                        Err(e) => {
                            out.failed.push(format!(
                                "{}: {}",
                                t!(
                                    "worker_remote.line_label",
                                    kind = line.kind.label(),
                                    id = line.id
                                ),
                                e.message
                            ));
                            out.lines_failed.push(line.id.clone());
                        }
                    }
                }
            }
            Err(e) => {
                for line in &env.lines {
                    out.lines_failed.push(line.id.clone());
                }
                out.failed
                    .push(t!("worker_remote.release.lines_failed", error = e.message));
            }
        }
    }
    if let Some(resource) = env.resource.as_ref().filter(|_| ends_server(env)) {
        match server {
            ServerEnd::Gone(account) => {
                out.server_gone = Some(GoneServer {
                    server: resource.clone(),
                    account: account.to_owned(),
                });
            }
            ServerEnd::End => match crate::worker::vps::end(env, say, yes).await {
                Ok(answer) => out.server = Some(answer),
                Err(e) => out
                    .failed
                    .push(t!("worker_remote.release.server_failed", error = e.message)),
            },
        }
    }
    out
}

/// What became of the backup keys on record, from `forget`: the lines that
/// say it, and the problem that keeps the record when its access key is
/// not revoked. The record loses the keys only once they are revoked.
pub(super) fn backup_forgotten(
    env: &mut Env,
    forgotten: Result<Vec<String>, Vec<String>>,
) -> (Vec<String>, Option<String>) {
    match forgotten {
        Ok(said) => {
            env.backup = None;
            (said, None)
        }
        Err(left) => (
            left.iter().map(|l| format!("left: {l}")).collect(),
            Some(t!(
                "worker_remote.backup_not_revoked",
                why = left.join("; ")
            )),
        ),
    }
}

/// How a delete was asked, for the hint that runs it again.
pub(super) struct Again<'a> {
    pub(super) release_server: bool,
    pub(super) scope: &'a str,
    pub(super) env: &'a str,
}

/// The failure of a delete that did not end or remove everything, with
/// what was not kept on record, and whether what is left was written.
pub(super) fn partly_released(
    record: &crate::worker::EnvRecord<'_>,
    env: &Env,
    released: &Released,
    removal: &Removal,
    problems: &[String],
    again: &Again<'_>,
) -> (CliError, bool) {
    let kept = record.save(&left_over(env, released, removal), None);
    let written = kept.is_ok();
    let problems = problems.join("; ");
    let e = failed(match removal {
        Removal::Done => t!("worker_remote.partly.removed", problems),
        Removal::NoHost => t!("worker_remote.partly.no_host", problems),
        Removal::Skipped => t!("worker_remote.partly.skipped", problems),
        Removal::Failed(_) => t!("worker_remote.partly.not_removed", problems),
    })
    .hint(match kept {
        Ok(()) => retry_hint(env, released, removal, again),
        Err(err) => t!("worker_remote.partly.not_kept", error = err),
    });
    (e, written)
}

/// How to carry on after a delete that left something on record.
pub(super) fn retry_hint(
    env: &Env,
    released: &Released,
    removal: &Removal,
    again: &Again<'_>,
) -> String {
    let flags = match (again.release_server, matches!(removal, Removal::Skipped)) {
        (true, true) => " --release-server --forget",
        (true, false) => " --release-server",
        (false, true) => " --forget",
        (false, false) => "",
    };
    let mut hint = t!(
        "worker_remote.retry.again",
        command = format!("erpc worker delete{flags}{scope}", scope = again.scope)
    );
    if env.backup.is_some() {
        hint.push_str(&t!("worker_remote.retry.backup"));
        hint.push_str(&crate::worker::backup::stuck(again.env));
    }
    if ends_server(env) && !released.server_off() {
        hint.push_str(&t!("worker_remote.retry.server"));
    }
    if !released.lines_failed.is_empty() {
        hint.push_str(&t!("worker_remote.retry.lines"));
    }
    if matches!(removal, Removal::Failed(_)) {
        hint.push_str(&t!("worker_remote.retry.forget"));
    }
    hint
}

/// What stays on record after a delete that did not do everything: the
/// lines not ended, and the server, whole, when the worker may still run
/// on it or it was not ended.
pub(super) fn left_over(env: &Env, released: &Released, removal: &Removal) -> Env {
    // The lines not ended, and the ones erpc does not end (not hourly).
    let lines = env
        .lines
        .iter()
        .filter(|l| released.lines_failed.contains(&l.id) || released.kept_ids.contains(&l.id))
        .cloned()
        .collect();
    // The server is gone from the record once it is ended, or when there
    // was none to end and the worker is off it.
    let worker_off = !matches!(removal, Removal::Failed(_));
    if released.server_off() || (worker_off && !ends_server(env)) {
        // The backup keys stay while they are not revoked.
        Env {
            inventory: env.inventory.clone(),
            lines,
            backup: env.backup.clone(),
            ..Env::default()
        }
    } else {
        Env {
            lines,
            ..env.clone()
        }
    }
}
