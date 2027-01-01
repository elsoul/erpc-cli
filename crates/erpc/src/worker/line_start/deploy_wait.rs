// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::decide::{Run, Target, WAIT, ready};
use super::deploy_lines::Lines;
use super::reach::{Plan, Reach};
use super::send_step::start_lines;
use super::{
    App, CliError, Code, EnvDetail, Ipv4Addr, LineKind, Path, Say, account, clean, euros, failed,
    kept, kinds_kept, load,
};

/// [`for_deploy`] through `reach`, for `m` as `erpc.toml` has it, with
/// what is kept here in `store`: nothing read beyond the account's id when
/// there is no line to start; else the server's address and region read
/// from the environment's record, and whether the app needs a line told by
/// the settings `erpc.toml` requires.
pub(super) async fn for_deploy_with(
    reach: &impl Reach,
    (app, m): (&App, &erpc_worker::manifest::Manifest),
    lines: &Lines,
    store: &Path,
) -> Result<(), CliError> {
    let uid = reach.uid().await?;
    let pin = kept::pin_key(&uid, &m.name, &app.env);
    if lines.named.is_empty() && kinds_kept(&load(store).map_err(failed)?, &pin).is_empty() {
        return Ok(());
    }
    let record = reach
        .env(&m.name, &app.env)
        .await
        .map_err(|e| kept::worker_error(&m.name, app, &e))?;
    let (ip, region) = target_of(&record, app)?;
    // Whether the app needs a line of `kind`, the lines of `present`
    // giving their settings.
    let needs = |kind: LineKind, present: &[LineKind]| {
        let provided: Vec<&str> = present.iter().map(|k| k.setting()).collect();
        m.missing_besides(&provided)
            .iter()
            .any(|r| r.met(|n| n == kind.setting()))
    };
    start_lines(
        reach,
        (app, &m.name),
        &lines.named,
        Target {
            ip,
            region: region.as_deref(),
        },
        &Run {
            store,
            yes: lines.yes,
            agreed: lines.agreed,
            needs: &needs,
        },
    )
    .await
    .map(|_| ())
}

/// The address and region of the server in use `record` names, as a line
/// is started for it: refused when the record gives no IPv4 address.
pub(super) fn target_of(
    record: &EnvDetail,
    app: &App,
) -> Result<(Ipv4Addr, Option<String>), CliError> {
    let server = record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active);
    let address = record
        .facts
        .host
        .as_deref()
        .or_else(|| server.and_then(|s| s.address.as_deref()));
    let ip = address
        .and_then(|a| a.trim().parse::<Ipv4Addr>().ok())
        .ok_or_else(|| {
            failed(t!(
                "worker_first_deploy.line_no_address",
                env = app.env.as_str()
            ))
            .hint(t!(
                "worker_first_deploy.line_no_address_hint",
                scope = app.scope()
            ))
        })?;
    Ok((ip, server.and_then(|s| s.region.clone())))
}

/// How a line's start is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asking<'a> {
    /// A new start; `since`: the price agreed to before, when it was
    /// another.
    New { since: Option<&'a str> },
    /// The start kept here, sent again under its key.
    Again,
    /// A line agreed to on an earlier run at this price, never sent: asked
    /// once more in this run.
    Earlier,
}

/// Asks the price of `plan` for a line of `kind` of environment `env`,
/// for `place`, or says it under `yes`: the hourly catalogue's.
pub(super) fn ask(
    reach: &impl Reach,
    (kind, plan, env, place): (LineKind, &Plan, &str, &str),
    asking: Asking<'_>,
    yes: bool,
) -> Result<(), CliError> {
    let price = euros(plan);
    let (name, product) = (clean(&plan.name), clean(&plan.id));
    let (name, product, price_said) = (name.as_str(), product.as_str(), price.as_str());
    let before = match asking {
        Asking::Again => Some(t!("worker_first_deploy.line_same_start")),
        Asking::New { since: Some(was) } => Some(t!(
            "worker_first_deploy.line_price_since",
            kind = kind.label(),
            was,
            price = price.as_str()
        )),
        Asking::New { since: None } | Asking::Earlier => None,
    };
    let with = |text: String| match &before {
        Some(before) => format!("{before}\n{text}"),
        None => text,
    };
    let kind_said = kind.label();
    if yes {
        let note = if asking == Asking::Earlier {
            t!(
                "worker_first_deploy.line_note_agreed",
                kind = kind_said,
                name,
                product,
                env,
                place,
                price = price_said
            )
        } else {
            t!(
                "worker_first_deploy.line_note",
                kind = kind_said,
                name,
                product,
                env,
                place,
                price = price_said
            )
        };
        Say { quiet: false }.line(&with(note));
        return Ok(());
    }
    let question = if asking == Asking::Earlier {
        t!(
            "worker_first_deploy.line_question_agreed",
            kind = kind_said,
            name,
            product,
            env,
            place,
            price = price_said
        )
    } else {
        t!(
            "worker_first_deploy.line_question",
            kind = kind_said,
            name,
            product,
            env,
            place,
            price = price_said
        )
    };
    if reach.confirm(&with(question)).map_err(failed)? {
        Ok(())
    } else {
        Err(CliError::new(
            Code::Declined,
            t!(
                "worker_first_deploy.line_declined",
                kind = kind.label(),
                env
            ),
        ))
    }
}

/// Waits for the line of `kind` to be active with its endpoint, reading
/// the environment's record as [`WAIT`] says.
pub(super) async fn wait(
    reach: &impl Reach,
    (app, name): (&App, &str),
    kind: LineKind,
    say: &Say,
) -> Result<(), CliError> {
    let env = app.env.as_str();
    let (tries, pause) = WAIT;
    let mut told = false;
    for _ in 0..tries {
        let record = reach
            .env(name, env)
            .await
            .map_err(|e| kept::worker_error(name, app, &e))?;
        if ready(&record, kind) {
            return Ok(());
        }
        if !told {
            say.line(&t!(
                "worker_first_deploy.line_waiting",
                kind = kind.label(),
                env
            ));
            told = true;
        }
        reach.pause(pause).await;
    }
    Err(failed(t!(
        "worker_first_deploy.line_not_ready",
        kind = kind.label(),
        env
    ))
    .hint(t!(
        "worker_first_deploy.line_not_ready_hint",
        scope = app.scope()
    )))
}
