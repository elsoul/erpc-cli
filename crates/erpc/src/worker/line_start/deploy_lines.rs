// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::decide::{After, after, support};
use super::deploy_wait::for_deploy_with;
use super::reach::{Agreed, Live, Reach};
use super::{
    AccountCode, App, CliError, Code, FILE, Kept, LineKind, MISMATCH, Path, WorkerError, clean,
    failed, kept, place, put,
};

/// Asks whether to let `line`, a start of a `kind` line kept here that is
/// not sent again, go, the account listing no start of the kind open and
/// naming no such line: at a terminal only, never under `yes`.
pub(super) fn let_go_asked(
    reach: &impl Reach,
    line: &Kept,
    kind: LineKind,
    app: &App,
    yes: bool,
) -> Result<(), CliError> {
    let env = app.env.as_str();
    let start = line.start.as_deref().map(clean);
    let named = start.as_deref().map_or_else(String::new, |start| {
        t!("worker_first_deploy.line_start_named", start)
    });
    let why = if line.resend {
        t!(
            "worker_first_deploy.line_stranded_other",
            plan = clean(&line.product_id),
            place = place(kind, (line.ip.as_deref(), line.region.as_deref()))
        )
    } else {
        t!("worker_first_deploy.line_stranded_held")
    };
    let message = t!(
        "worker_first_deploy.line_stranded",
        kind = kind.label(),
        env,
        start = named.as_str(),
        why
    );
    let hint = t!(
        "worker_first_deploy.line_stranded_hint",
        scope = app.scope()
    );
    let hint = match &start {
        Some(start) => format!(
            "{hint}; {}",
            t!("worker_server.support_hint", start = start.as_str())
        ),
        None => hint,
    };
    if yes {
        return Err(failed(message).hint(hint));
    }
    let question = format!(
        "{message}\n{}",
        t!(
            "worker_first_deploy.line_let_go_question",
            kind = kind.label()
        )
    );
    if reach.confirm(&question).map_err(failed)? {
        Ok(())
    } else {
        Err(CliError::new(Code::Declined, message).hint(hint))
    }
}

/// The stop of the start `sent` of a line of `kind` kept under `file_key`
/// in `store`, answered `e`: the answer by its status and code alone (its
/// message may name steps erpc does not take), then what became of the
/// start kept here, in a sentence of its own.
pub(super) fn not_started(
    e: &WorkerError,
    (app, name, kind): (&App, &str, LineKind),
    (store, file_key, sent): (&Path, &str, &Kept),
) -> CliError {
    let env = app.env.as_str();
    let scope = app.scope();
    let then = after(e);
    let mut error = kept::worker_error(name, app, e);
    let (why, start, code, reason) = match e {
        WorkerError::Refused(r) => (
            r.code.as_ref().map_or_else(
                || format!("HTTP {}", r.status),
                |code| format!("HTTP {}, {code}", r.status),
            ),
            r.start_id().map(|s| clean(&s)),
            r.code.clone(),
            r.reason(),
        ),
        _ => (error.message.clone(), None, None, None),
    };
    let start = start.or_else(|| sent.start.clone());
    let start_said = start.clone().unwrap_or_default();
    let (kind_said, why) = (kind.label(), why.as_str());
    let fate = match then {
        After::Gone => {
            let asked = Kept {
                agreed: false,
                key: None,
                ip: None,
                region: None,
                resend: false,
                start: None,
                ..sent.clone()
            };
            put(store, file_key, Some(&asked), Some(sent))
                .map(|()| t!("worker_first_deploy.line_key_let_go", kind = kind_said))
        }
        After::Again | After::Busy => {
            let again = Kept {
                resend: true,
                start: start.clone(),
                ..sent.clone()
            };
            put(store, file_key, Some(&again), Some(sent))
                .map(|()| t!("worker_first_deploy.line_key_again"))
        }
        After::Held => {
            let held = Kept {
                start: start.clone(),
                unsettled: (code == Some(AccountCode::StartUnsettled))
                    .then(|| reason.clone().unwrap_or_default()),
                ..sent.clone()
            };
            put(store, file_key, Some(&held), Some(sent))
                .map(|()| t!("worker_first_deploy.line_key_held"))
        }
    };
    let unkept = fate.is_err();
    let fate = fate.unwrap_or_else(|error| t!("worker_server.unkept", error));
    error.message = answer_said(
        (then, code.as_ref(), reason.as_deref()),
        (kind_said, env, why),
        &start_said,
    );
    let mismatch = code == Some(AccountCode::StartUnsettled) && reason.as_deref() == Some(MISMATCH);
    let hint = answer_hint(
        (then, code.as_ref(), unkept),
        (kind_said, scope.as_str()),
        (start.as_deref(), mismatch),
    );
    // Signed out, signing in again comes first.
    if error.code != Code::NotSignedIn {
        error.hint = Some(hint);
    }
    error.message = format!("{}\n{fate}", error.message);
    error
}

/// What the account's answer to a line start says, by its class `then`,
/// its `code` and `reason`: of a line of `kind` of environment `env`, `why`
/// its status and code, `start` the start's id.
pub(super) fn answer_said(
    (then, code, reason): (After, Option<&AccountCode>, Option<&str>),
    (kind, env, why): (&str, &str, &str),
    start: &str,
) -> String {
    match (then, code) {
        (After::Gone, Some(AccountCode::StartEnded)) => {
            t!("worker_first_deploy.line_ended", kind, env, why)
        }
        (After::Gone, Some(AccountCode::StartPending)) => {
            t!("worker_first_deploy.line_other_open", kind, env, start, why)
        }
        (After::Gone, _) => {
            t!("worker_first_deploy.line_not_started", kind, env, why)
        }
        (After::Again, Some(_)) => t!("worker_first_deploy.line_again", kind, env, why),
        (After::Busy, _) => t!("worker_first_deploy.line_busy", kind, env, why),
        (After::Held, Some(AccountCode::StartUnsettled)) if reason == Some("start_mismatch") => {
            t!("worker_first_deploy.line_mismatch", kind, env, start, why)
        }
        (After::Held, Some(AccountCode::StartUnsettled)) => t!(
            "worker_first_deploy.line_unsettled",
            kind,
            env,
            reason = clean(reason.unwrap_or_default()),
            start,
            why
        ),
        // No answer, or one this version does not know.
        (After::Again | After::Held, _) => {
            t!("worker_first_deploy.line_held", kind, env, why)
        }
    }
}

/// The hint of the stop of a line start answered as `then` and `code`
/// says (`unkept`: what became of its key could not be kept), for a line
/// of `kind`, in `scope`; `start` the start's id, and `mismatch` whether
/// the account said it bought a line it did not put on the record.
pub(super) fn answer_hint(
    (then, code, unkept): (After, Option<&AccountCode>, bool),
    (kind, scope): (&str, &str),
    (start, mismatch): (Option<&str>, bool),
) -> String {
    match then {
        // A line bought and not on the record: support settles it.
        After::Held if mismatch => t!(
            "worker_first_deploy.line_mismatch_hint",
            scope,
            support = support(start)
        ),
        After::Gone if code == Some(&AccountCode::StartPending) => t!(
            "worker_first_deploy.line_other_open_hint",
            kind,
            start = start.unwrap_or_default(),
            scope
        ),
        After::Gone => {
            let again = t!("worker_first_deploy.line_asked_again_hint", kind, scope);
            if code == Some(&AccountCode::InsufficientCredit) {
                format!("{}; {again}", crate::worker::server::add_credit())
            } else {
                again
            }
        }
        // The mark to send it again could not be kept: the next run does
        // not send it again.
        After::Again | After::Busy if unkept => {
            t!("worker_first_deploy.line_again_unkept_hint", scope)
        }
        After::Again => t!("worker_first_deploy.line_again_hint", scope),
        After::Busy => t!("worker_first_deploy.line_busy_hint", scope),
        After::Held => {
            let held = t!("worker_first_deploy.line_held_hint", kind, scope);
            match start {
                Some(start) => format!("{}; {held}", t!("worker_server.support_hint", start)),
                None => held,
            }
        }
    }
}

/// The lines a deploy starts once its server is logged in to: those its
/// command line names (when it owes them), what its own yes agreed to,
/// and whether `--yes` says their prices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lines {
    pub(crate) named: Vec<(LineKind, Option<String>)>,
    pub(crate) agreed: Agreed,
    pub(crate) yes: bool,
}

/// [`start_lines`] for the first deploy of `app`, once its server is
/// logged in to: the lines `lines` names and those kept here, signed in,
/// the hourly catalogue read through user-api ([`for_deploy_with`]).
pub(crate) async fn for_deploy(app: &App, lines: &Lines) -> Result<(), CliError> {
    let (_, m) = crate::worker::load(&app.dir)?;
    let signed = kept::Signed::open().await?;
    let api = crate::worker::vps::Api::open().await?;
    let store = crate::account::session::beside_config(FILE).map_err(failed)?;
    for_deploy_with(
        &Live {
            signed: &signed,
            api: &api,
        },
        (app, &m),
        lines,
        &store,
    )
    .await
}
