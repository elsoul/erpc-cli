// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::decide::{Asked, Decided, Run, Target, decide, mismatch_kept, on_record, to_start};
use super::deploy_lines::{let_go_asked, not_started};
use super::deploy_wait::{Asking, ask, wait};
use super::reach::{Agreed, Plan, Reach};
use super::{
    App, CliError, Code, Kept, LineKind, Path, Say, StartKey, WorkerError, clean, euros, failed,
    file_key, forget, kept, kinds_kept, load, place, put,
};

/// Starts each line `lines` asks for (kind and plan, `None`: the one kept
/// here, or the cheapest), and each line kept here for the environment,
/// that environment `app.env` of the app named `name` does not have yet,
/// for `target`, and waits for each to be active. Every line is asked (said
/// under `--yes`) before any is sent, but one this run's own yes agreed to
/// at its price; a no lets the line kept here go, and the run goes on
/// without it unless the app needs it, when it stops, nothing bought. What
/// is said goes to stderr, line by line, and comes back too.
pub(crate) async fn start_lines(
    reach: &impl Reach,
    (app, name): (&App, &str),
    lines: &[(LineKind, Option<String>)],
    target: Target<'_>,
    run: &Run<'_>,
) -> Result<Vec<String>, CliError> {
    let env = app.env.as_str();
    let say = Say { quiet: false };
    let uid = reach.uid().await?;
    let pin = kept::pin_key(&uid, name, env);
    let kept_here = kinds_kept(&load(run.store).map_err(failed)?, &pin);
    let record = reach
        .env(name, env)
        .await
        .map_err(|e| kept::worker_error(name, app, &e))?;
    let mut present: Vec<LineKind> = LineKind::ALL
        .into_iter()
        .filter(|kind| on_record(&record, *kind).is_some())
        .collect();
    let (mut declined, mut held, mut ready) = (Vec::new(), Vec::new(), Vec::new());
    // Every line asked first: a no buys nothing.
    for (kind, asked) in to_start(lines, &kept_here) {
        match Box::pin(prepare(
            reach,
            (app, name, &pin),
            (kind, &asked),
            target,
            run,
        ))
        .await?
        {
            Prepared::OnRecord => {}
            Prepared::Declined => declined.push(kind),
            Prepared::Mismatch(stop) => held.push((kind, *stop)),
            Prepared::Send(line) => {
                present.push(kind);
                ready.push((kind, line));
            }
        }
    }
    // A line held by a start that bought one not on the record stops the
    // run only when the app needs it; else it goes on, the start kept.
    if let Some(at) = held.iter().position(|(k, _)| (run.needs)(*k, &present)) {
        return Err(held.swap_remove(at).1);
    }
    for (kind, stop) in &held {
        say.line(&format!(
            "note: {}\n{}",
            stop.message,
            t!(
                "worker_first_deploy.line_mismatch_goes_on",
                kind = kind.label()
            )
        ));
    }
    if let Some(kind) = declined.iter().find(|k| (run.needs)(**k, &present)) {
        return Err(CliError::new(
            Code::Declined,
            t!(
                "worker_first_deploy.line_declined_needed",
                kind = kind.label(),
                env,
                setting = kind.setting()
            ),
        )
        .hint(t!(
            "worker_first_deploy.line_declined_needed_hint",
            flag = kind.flag(),
            scope = app.scope()
        )));
    }
    for kind in &declined {
        say.line(&format!(
            "note: {}",
            t!(
                "worker_first_deploy.line_declined_goes_on",
                kind = kind.label(),
                env
            )
        ));
    }
    let mut said = Vec::new();
    for (kind, line) in ready {
        said.push(send(reach, (app, name, &pin), kind, run.store, *line).await?);
    }
    for kind in present {
        wait(reach, (app, name), kind, &say).await?;
    }
    Ok(said)
}

/// The address and region a line of `kind` is started for, from
/// `target`: refused for an Unlimited RPC with no region.
pub(super) fn here_of(
    kind: LineKind,
    target: Target<'_>,
) -> Result<(Option<String>, Option<String>), CliError> {
    let ip = matches!(kind, LineKind::Grpc | LineKind::Shreds).then(|| target.ip.to_string());
    let region = (kind == LineKind::Unlimited)
        .then(|| target.region.map(str::to_owned))
        .flatten();
    if kind == LineKind::Unlimited && region.is_none() {
        return Err(
            failed(t!("worker_vps.line.no_region")).hint(t!("worker_vps.line.no_region_hint"))
        );
    }
    Ok((ip, region))
}

/// What a run does of a line, once asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Prepared {
    /// On the environment's record already: used as it is.
    OnRecord,
    /// Declined, and the line kept here for it let go.
    Declined,
    /// Held by a start kept here that bought a line not on the record:
    /// the stop it makes when the app needs the line.
    Mismatch(Box<CliError>),
    /// To be sent: what is kept here for it now, and the start to send.
    Send(Box<(Option<Kept>, Kept)>),
}

/// The line of `kind` (`asked` as the run asks its plan), read and asked,
/// unless the record has it: nothing sent.
pub(super) async fn prepare(
    reach: &impl Reach,
    (app, name, pin): (&App, &str, &str),
    (kind, asked): (LineKind, &Asked),
    target: Target<'_>,
    run: &Run<'_>,
) -> Result<Prepared, CliError> {
    let (env, store, yes) = (app.env.as_str(), run.store, run.yes);
    let read = |e: &WorkerError| kept::worker_error(name, app, e);
    let file_key = file_key(pin, kind);
    let mut kept_now = load(store).map_err(failed)?.starts.remove(&file_key);
    let record = reach.env(name, env).await.map_err(|e| read(&e))?;
    if on_record(&record, kind).is_some() {
        // On record: what was kept here for it went through, or is not
        // needed.
        if let Some(line) = &kept_now {
            forget(store, &file_key, line).map_err(failed)?;
        }
        return Ok(Prepared::OnRecord);
    }
    let (ip, region) = here_of(kind, target)?;
    let here = (ip.as_deref(), region.as_deref());
    let open = reach.open_lines(name, env).await.map_err(|e| read(&e))?;
    let plan_asked = match asked {
        Asked::Plan(p) => Some(p.as_str()),
        Asked::Cheapest | Asked::Kept => None,
    };
    let decided = decide(&open, kept_now.as_ref(), (kind, plan_asked), here, app)?;
    let again = match decided {
        Decided::Again(line) => Some(line),
        Decided::New => None,
        Decided::Mismatch(line) => {
            return Ok(Prepared::Mismatch(Box::new(mismatch_kept(
                kind, &line, app,
            ))));
        }
        Decided::Stranded(line) => {
            let_go_asked(reach, &line, kind, app, yes)?;
            put(store, &file_key, None, Some(&line))
                .map_err(|error| failed(t!("worker_server.not_kept", error)))?;
            kept_now = None;
            None
        }
    };
    let to_send = if let Some(line) = again {
        let plan = reach.plan(kind, Some(&line.product_id)).await?;
        ask(
            reach,
            (kind, &plan, env, &place(kind, here)),
            Asking::Again,
            yes,
        )?;
        Kept {
            name: plan.name.clone(),
            price: euros(&plan),
            agreed: true,
            resend: false,
            ..line
        }
    } else {
        let id = plan_asked
            .map(str::to_owned)
            .or_else(|| kept_now.as_ref().map(|k| k.product_id.clone()));
        let plan = reach.plan(kind, id.as_deref()).await?;
        match agreed_or_asked(
            reach,
            (kind, &plan, env),
            here,
            kept_now.as_ref(),
            (run.agreed, yes),
        ) {
            Ok(()) => {}
            // A no: the line kept here for it goes.
            Err(no) if no.code == Code::Declined => {
                put(store, &file_key, None, kept_now.as_ref())
                    .map_err(|error| failed(t!("worker_server.unkept", error)))?;
                return Ok(Prepared::Declined);
            }
            Err(e) => return Err(e),
        }
        Kept {
            key: Some(reach.new_key()?.as_str().to_owned()),
            ip,
            region,
            ..Kept::owed(&plan, true)
        }
    };
    Ok(Prepared::Send(Box::new((kept_now, to_send))))
}

/// Sends `to_send`, the start of a line of `kind`, kept first under its
/// key in `store` in place of `kept_now`: what was said of it.
pub(super) async fn send(
    reach: &impl Reach,
    (app, name, pin): (&App, &str, &str),
    kind: LineKind,
    store: &Path,
    (kept_now, to_send): (Option<Kept>, Kept),
) -> Result<String, CliError> {
    let env = app.env.as_str();
    let file_key = file_key(pin, kind);
    let key = StartKey::new(to_send.key.clone().unwrap_or_default())
        .map_err(|e| failed(e.to_string()))?;
    // Kept before it is sent, as not to be sent again: an answer lost on
    // the way, or a stop, leaves the next run to read the account first.
    put(store, &file_key, Some(&to_send), kept_now.as_ref())
        .map_err(|error| failed(t!("worker_server.not_kept", error)))?;
    match reach.start(name, env, &key, &to_send.body(kind)).await {
        Ok(_) => {
            let say = Say { quiet: false };
            let line = t!("worker_first_deploy.line_started", kind = kind.label(), env);
            say.line(&line);
            if let Err(error) = forget(store, &file_key, &to_send) {
                say.line(&format!("warning: {}", t!("worker_server.unkept", error)));
            }
            Ok(line)
        }
        Err(e) => Err(not_started(
            &e,
            (app, name, kind),
            (store, &file_key, &to_send),
        )),
    }
}

/// A new start of a line of `kind` at `plan` for environment `env`, for
/// `here`: said, not asked, when this run's own yes (`agreed`) agreed to
/// it at this price, kept here as `kept`; else asked (said under `yes`),
/// once more for one agreed to on an earlier run, with the price agreed to
/// then when it was another.
pub(super) fn agreed_or_asked(
    reach: &impl Reach,
    (kind, plan, env): (LineKind, &Plan, &str),
    here: (Option<&str>, Option<&str>),
    kept: Option<&Kept>,
    (agreed, yes): (Agreed, bool),
) -> Result<(), CliError> {
    let price = euros(plan);
    let place = place(kind, here);
    let owed = kept.filter(|k| k.key.is_none() && k.agreed && k.product_id == plan.id);
    let same = owed.is_some_and(|k| k.price == price);
    if agreed.has(kind) && same {
        Say { quiet: false }.line(&t!(
            "worker_first_deploy.line_agreed",
            kind = kind.label(),
            name = clean(&plan.name),
            product = clean(&plan.id),
            env,
            place = place.as_str(),
            price = price.as_str()
        ));
        return Ok(());
    }
    let asking = match owed {
        Some(_) if same => Asking::Earlier,
        Some(k) => Asking::New {
            since: Some(k.price.as_str()),
        },
        None => Asking::New { since: None },
    };
    ask(reach, (kind, plan, env, &place), asking, yes)
}
