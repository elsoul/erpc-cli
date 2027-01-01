// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::lines_udp::{LineNext, line_next};
use super::starts_record::{LineStart, keep, line_name};
use super::udp_preflight::{
    Ports, Step, and_hint, end_started, line_target, udp_port_free, udp_public,
};
use super::{Api, CliError, Env, Ipv4Addr, LineKind, Server, StartOf, Where, failed, vps};

/// What became of a line [`end_started`] offered to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    Yes,
    /// Not ended, and the step failed for good: deploying again does not
    /// carry on with it.
    KeptRefused,
    /// Not ended: deploying again carries on with it.
    Kept,
}

/// The step's error `e`, with what became of line `id` after its own hint
/// ([`and_hint`]): ended; kept, charged until it is ended, and how to end
/// it alone; or kept, and how to carry on with it.
pub(super) fn end_said(e: CliError, ended: Ended, id: &str, scope: &str) -> CliError {
    match ended {
        Ended::Yes => and_hint(e, t!("worker_deploy.line.ended", id)),
        Ended::KeptRefused => and_hint(e, t!("worker_deploy.line.udp_end_alone", id, scope)),
        Ended::Kept => and_hint(e, t!("worker_deploy.line.not_ended", id, scope)),
    }
}

/// How the deploy came by a data line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Came {
    /// On record from an earlier deploy, and taken up again.
    OnRecord,
    /// The account's UDP Forwarding line pointed nowhere, started before
    /// this deploy and taken up by it on the person's yes in place of a
    /// new one ([`vps::Got::TakenUp`]): this deploy bought nothing for it,
    /// and it may be in use elsewhere.
    TakenUp,
    /// Bought by this deploy.
    Bought,
}

/// Whether a line of `kind` that this deploy came by so (`came`) is
/// offered to be ended when a step after its start fails: only one it
/// bought, and not an Unlimited RPC, which cannot be ended while it is
/// being set up.
pub(super) fn offered_to_end(kind: LineKind, came: Came) -> bool {
    came == Came::Bought && kind != LineKind::Unlimited
}

/// Line `id`, taken up by this deploy and not bought by it
/// ([`Came::TakenUp`]), after a step failed with `e`: it is not offered to
/// be ended, and the hint says it as it is. When user-api refused to point
/// it for good, the step's own hint (that the line is better ended) gives
/// way to one that says the refusal comes back the same and names only
/// `--forget-line`, which ends nothing; and the next deploy is not said to
/// carry on with it ([`AfterWait::KeptRefused`]).
pub(super) fn taken_up_kept(e: CliError, id: &str, scope: &str) -> AfterWait {
    if vps::is_refused_for_good(&e) {
        let hint = t!("worker_deploy.line.taken_up_refused", id, scope);
        return AfterWait::KeptRefused(e.hint(hint));
    }
    AfterWait::Said(and_hint(e, t!("worker_deploy.line.taken_up_kept", id)))
}

/// What becomes of line `id` of `kind` after a step that followed its
/// start failed with `e` (it was not seen, or its wait failed), by how this
/// deploy came by it (`came`).
#[derive(Debug)]
pub(super) enum AfterWait {
    /// Cancelled while it was waited for, however the deploy came by it:
    /// charged no more, and neither to be ended nor waited for again; its
    /// own hint says what is left to do.
    Cancelled(CliError),
    /// Bought here: offered to be ended ([`end_started`]).
    EndStarted(CliError),
    /// Taken up here, and refused for good ([`taken_up_kept`]): said as it
    /// is, not offered to be ended, and not named among what the next
    /// deploy is said to carry on with, since it would be refused the same.
    KeptRefused(CliError),
    /// On record from before, taken up here ([`taken_up_kept`]), or an
    /// Unlimited RPC, which cannot be ended while it is being set up: said
    /// with what to do about it.
    Said(CliError),
}

/// Decides [`AfterWait`] for a line user-api did not show after its start
/// ([`vps::first_sight`] failed with `e`): one this deploy bought is
/// offered to be ended, one it took up is said as it is, and an Unlimited
/// RPC's error is left as it is.
pub(super) fn after_first_sight(
    kind: LineKind,
    id: &str,
    came: Came,
    e: CliError,
    scope: &str,
) -> AfterWait {
    if offered_to_end(kind, came) {
        return AfterWait::EndStarted(e);
    }
    if came == Came::TakenUp {
        return taken_up_kept(e, id, scope);
    }
    AfterWait::Said(e)
}

/// Decides [`AfterWait`] for a line whose wait failed with `e`, in this
/// order: a cancelled UDP Forwarding line first, since one this deploy
/// bought is no longer one to end.
pub(super) fn after_wait(
    kind: LineKind,
    id: &str,
    came: Came,
    e: CliError,
    scope: &str,
) -> AfterWait {
    if kind == LineKind::Udp && vps::is_udp_cancelled(&e, id) {
        return AfterWait::Cancelled(e);
    }
    if offered_to_end(kind, came) {
        return AfterWait::EndStarted(e);
    }
    if came == Came::TakenUp {
        return taken_up_kept(e, id, scope);
    }
    // Refused for good: waiting again does not help; ending it does.
    if kind == LineKind::Udp && vps::is_refused_for_good(&e) {
        return AfterWait::Said(and_hint(
            e,
            t!("worker_deploy.line.udp_end_alone", id, scope),
        ));
    }
    AfterWait::Said(and_hint(
        e,
        t!("worker_deploy.line.still_waiting", id, scope),
    ))
}

/// The UDP Forwarding line's port, region and list again, now that the
/// server (`ip` in `region`) and the other workers on it are known, before
/// any line is started: refused at the UDP step, the lines before it would
/// be left charged. Nothing when no UDP line is asked for.
pub(super) async fn udp_before_lines(
    api: &Api,
    at: &Where,
    ports: &Ports,
    (ip, region): (Ipv4Addr, Option<&str>),
    env: &Env,
    (nothing_bought, scope): (bool, &str),
) -> Result<(), CliError> {
    let Some((_, plan)) = at
        .lines()
        .into_iter()
        .find(|(kind, _)| *kind == LineKind::Udp)
    else {
        return Ok(());
    };
    udp_public(ip)?;
    let target = line_target(LineKind::Udp, at, ip, region, &env.lines);
    let (port, udp_region) = vps::udp_target(&target)?;
    udp_port_free(port, ports)?;
    let check = vps::UdpCheck {
        plan,
        on_record: env
            .lines
            .iter()
            .find(|l| l.kind == LineKind::Udp)
            .map(|l| l.id.as_str()),
        pending: env.starting.contains_key(&StartOf::Udp),
        region: Some(udp_region),
        nothing_bought,
        scope,
    };
    vps::udp_ready(api, &check).await
}

/// The data lines asked for: one `env` names and the account still has
/// is taken up again, else a new one is started for the server, its
/// request on record first ([`LineStart`]). A new line goes into erpc.toml
/// as soon as user-api names it, before it is active, so a deploy that
/// stops waiting leaves it on record: the next one takes it up, and
/// `delete --release-server` ends it. A gRPC, Shreds or UDP Forwarding
/// line this deploy bought that user-api does not list after its start, or
/// that does not become active, is offered to be ended at once; an
/// Unlimited RPC cannot be ended while it is being set up, and a UDP
/// Forwarding line taken up in place of a new one was not bought by this
/// deploy and is not its to end ([`Came`]).
pub(super) async fn lines(
    at: &Where,
    ports: &Ports,
    server: &Server,
    env: &mut Env,
    step: Step<'_>,
) -> Result<(), CliError> {
    let api = Api::open().await?.accepting(at.starts.accepted());
    lines_with(&api, at, ports, server, env, step).await
}

/// [`lines`], through `api`.
pub(super) async fn lines_with(
    api: &Api,
    at: &Where,
    ports: &Ports,
    server: &Server,
    env: &mut Env,
    step: Step<'_>,
) -> Result<(), CliError> {
    let Step {
        record,
        on_record,
        scope,
        say,
    } = step;
    let host = &server.target.host;
    let region = server.resource.region.as_deref();
    let ip: Ipv4Addr = host.parse().map_err(|_| {
        failed(t!("worker_deploy.line.not_ipv4", host)).hint(t!("worker_deploy.line.not_ipv4_hint"))
    })?;
    let nothing_bought = on_record.borrow().is_empty();
    udp_before_lines(api, at, ports, (ip, region), env, (nothing_bought, scope)).await?;
    for (kind, plan) in at.lines() {
        let target = line_target(kind, at, ip, region, &env.lines);
        let (known, next) = line_next(api, kind, env, record, say).await?;
        let (id, hourly, came) = match (known, next) {
            (Some(line), LineNext::TakeUp) => {
                say.line(&t!("worker_deploy.line.taking_up", id = line.id));
                (line.id, line.hourly, Came::OnRecord)
            }
            (Some(line), LineNext::Wait(why)) => {
                let (name, id, why) = (line_name(kind, &line.id), &line.id, why.says());
                let hint = if line.hourly {
                    t!("worker_deploy.line.wait_hint", id)
                } else {
                    t!("worker_deploy.line.wait_hint_unbilled", id)
                };
                return Err(failed(t!("worker_deploy.line.wait", name, why)).hint(hint));
            }
            _ => {
                let mut start = LineStart {
                    kind,
                    env: &mut *env,
                    record,
                    on_record,
                    scope,
                };
                let got = vps::start_line(api, kind, &target, plan, scope, say, &mut start).await?;
                let came = match got {
                    vps::Got::Bought(_) => Came::Bought,
                    vps::Got::TakenUp(_) => Came::TakenUp,
                };
                let id = got.into_id();
                match vps::first_sight(api, kind, &id, true, scope).await {
                    Ok(line) => keep(env, line, record)?,
                    // Bought and charged, and user-api does not show it:
                    // offered to be ended, as one that never becomes active
                    // is. One taken up was started before this deploy, and
                    // is not its to end.
                    Err(e) => {
                        let decided = after_first_sight(kind, &id, came, e, scope);
                        return Err(settle(api, (kind, &id), env, step, decided).await);
                    }
                }
                (id, true, came)
            }
        };
        say.line(&t!("worker_deploy.line.waiting", id));
        if kind == LineKind::Unlimited {
            say.line(&t!("worker_deploy.line.unlimited_slow"));
        }
        match vps::wait_line(api, kind, &id, &target, hourly, say).await {
            Ok(line) => {
                let endpoint = &line.endpoint;
                say.line(&t!("worker_deploy.line.active", id, endpoint));
                // Said here, where it stays on the screen: the line is up
                // and nothing can reach the app from it, or anything can.
                if kind == LineKind::Udp && line.sources.is_empty() {
                    let said = if at.udp_any_source {
                        t!("worker_deploy.line.udp_unnamed_open", id)
                    } else {
                        t!("worker_deploy.line.udp_unnamed_closed", id, scope)
                    };
                    say.line(&format!("warning: {said}"));
                }
                keep(env, line, record)?;
            }
            Err(e) => {
                let decided = after_wait(kind, &id, came, e, scope);
                return Err(settle(api, (kind, &id), env, step, decided).await);
            }
        }
    }
    Ok(())
}

/// Does what was decided of line `id` of `kind` after a step failed
/// ([`AfterWait`]), and returns the error to stop with: one cancelled, or
/// taken up and refused for good, is no longer among what this deploy says
/// is charged and carried on with; one bought here is offered to be ended.
pub(super) async fn settle(
    api: &Api,
    (kind, id): (LineKind, &str),
    env: &mut Env,
    step: Step<'_>,
    decided: AfterWait,
) -> CliError {
    match decided {
        AfterWait::Cancelled(e) | AfterWait::KeptRefused(e) => {
            let gone = line_name(kind, id);
            step.on_record.borrow_mut().retain(|w| *w != gone);
            e
        }
        AfterWait::EndStarted(e) => end_started(api, (kind, id), env, step, e).await,
        AfterWait::Said(e) => e,
    }
}
