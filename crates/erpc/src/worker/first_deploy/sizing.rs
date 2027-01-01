// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{App, CliError, LineKind, Where, and_hint, failed, kept};

/// What is free now, as `free` lists it, each once, fewest cores first.
pub(super) fn free_said(free: &[(u16, &'static str)]) -> String {
    let mut seen: Vec<(u16, &str)> = Vec::new();
    for f in free {
        if !seen.contains(f) {
            seen.push(*f);
        }
    }
    seen.sort_unstable();
    seen.iter()
        .map(|(c, r)| {
            t!(
                "worker_first_deploy.free_one",
                worker = worker_cored(*c),
                region = *r
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The stop of a `--plan` start whose size (`cores` in `here`) is not
/// free: with what is free now, when it was read.
pub(super) fn not_free(
    (cores, here): (u16, &str),
    free: Option<&[(u16, &'static str)]>,
    app: &App,
) -> CliError {
    let message = match free {
        Some(free) => {
            let listed = free_said(free);
            t!(
                "worker_first_deploy.plan_not_free",
                worker = worker_cored(cores),
                region = here,
                free = if listed.is_empty() {
                    t!("worker_first_deploy.free_none")
                } else {
                    listed
                }
            )
        }
        // What is free was not read: none is said.
        None => t!(
            "worker_first_deploy.plan_not_free_unread",
            worker = worker_cored(cores),
            region = here
        ),
    };
    failed(message).hint(t!(
        "worker_first_deploy.plan_not_free_hint",
        scope = app.scope()
    ))
}

/// The ERPC Worker of `cores`, as a person reads it.
pub(super) fn worker_cored(cores: u16) -> String {
    use crate::worker::vps::{Spec, worker};
    worker(&Spec::sized(Some(cores), None))
}

/// Whether `cores` in `here` is free now, by `free` (not read: taken to be),
/// and what to offer in its place, in turn: a bigger size free in `here`,
/// fewest cores first, then the same size in another region, `near` (this
/// machine's) and those nearest it first.
pub(super) fn offered<'a>(
    cores: u16,
    (here, near): (&'a str, &'static str),
    free: Option<&[(u16, &'static str)]>,
) -> (bool, Vec<(u16, &'a str)>) {
    let Some(free) = free else {
        return (true, Vec::new());
    };
    let has = |c: u16, r: &str| free.contains(&(c, r));
    let mut bigger: Vec<u16> = free
        .iter()
        .filter(|(c, r)| *c > cores && *r == here)
        .map(|(c, _)| *c)
        .collect();
    bigger.sort_unstable();
    bigger.dedup();
    let mut others: Vec<(u16, &'a str)> = bigger.into_iter().map(|c| (c, here)).collect();
    let mut regions = vec![near];
    regions.extend(crate::worker::vps::regions_by_nearness(near));
    others.extend(
        regions
            .into_iter()
            .filter(|r| *r != here && has(cores, r))
            .map(|r| (cores, r)),
    );
    (has(cores, here), others)
}

/// The deploy's options once its server was started here ([`First::Started`],
/// [`First::Owed`]): `--new-server` and `--region` were for the start, and
/// the data lines asked are started before the deploy
/// ([`crate::worker::line_start`]); the deploy to an environment kept in
/// the account that follows refuses all of them
/// ([`crate::worker::deploy_account::refuse_options`]). The lines it took
/// off come back.
pub(crate) fn after_started(at: &mut Where) -> Vec<(LineKind, Option<String>)> {
    at.new_vps = false;
    at.region = None;
    at.plan = None;
    std::mem::take(&mut at.lines)
}

/// What the deploy reads of an environment kept in the account (`held`),
/// once a run decided whether it started its server (`started`): one that
/// started it is never read as an environment with no server, which the
/// deploy would buy one for as before.
pub(crate) fn held_after<T>(
    started: bool,
    held: Option<T>,
    app: &App,
) -> Result<Option<T>, CliError> {
    match held {
        None if started => Err(kept::not_yet(app)),
        held => Ok(held),
    }
}

/// What follows a deploy that started its server, when it stops: the
/// environment is kept in the account now, with its server.
pub(crate) fn after_start(e: CliError, app: &App) -> CliError {
    and_hint(
        e,
        t!(
            "worker_first_deploy.started_hint",
            env = app.env.as_str(),
            scope = app.scope()
        ),
    )
}
