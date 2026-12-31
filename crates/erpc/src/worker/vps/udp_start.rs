// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_presence::{udp_row, udp_rows};
use super::api_client::Api;
use super::catalog::{how_chosen, product_name};
use super::confirm::{Answerer, LineTarget, failed};
use super::start_answer::LineRecord;
use super::udp_query::{choose_udp_plan, udp_bad_region, udp_plans, udp_region_ok, udp_target};
use super::{CliError, Code, Confirm, LineKind, Say, UdpFamily, Value, hourly, is_row_of};

/// The line in `rows` (one product's list of the account's lines) that is
/// started and pointed nowhere, if there is one, other than `except` (the
/// environment's own on record): what a deploy that stopped before
/// pointing it leaves, or a start from the dashboard or `erpc ai` not
/// pointed yet. Billed by the hour and neither cancelled nor suspended:
/// the account bills a UDP Forwarding line, Standard or Premium, from its
/// purchase, so starting another beside it would pay for two.
pub(super) fn unpointed_udp_line(rows: &[Value], except: Option<&str>) -> Option<String> {
    rows.iter()
        .find(|row| {
            row["billingCycle"].as_str() == Some("hourly")
                && !matches!(row["status"].as_str(), Some("cancelled" | "suspended"))
                && row["destination"].as_str().is_none_or(str::is_empty)
                && except.is_none_or(|id| !is_row_of(row, id))
        })
        .and_then(|row| {
            row["id"]
                .as_i64()
                .map(|n| n.to_string())
                .or_else(|| row["id"].as_str().map(ToOwned::to_owned))
        })
}

/// Offers the account's unpointed line `id` of `family`
/// ([`unpointed_udp_line`]) to the person at the terminal (`confirm`) in
/// place of a new one, and says whether they took it up. `to` is where the
/// line would send, and the region it would send from.
pub(super) async fn take_up_unpointed(
    confirm: &dyn Confirm,
    family: &UdpFamily,
    id: &str,
    to: (&str, &str),
) -> bool {
    let (destination, region) = to;
    let ask = erpc_ai::confirm::Confirmation {
        title: t!("worker_vps.adopt.title", name = family.name, id),
        lines: vec![
            (
                t!("worker_vps.adopt.charged"),
                t!("worker_vps.adopt.charged_already"),
            ),
            (
                t!("worker_vps.adopt.sends_to"),
                t!("worker_vps.adopt.destination", destination, region),
            ),
            (
                t!("worker_vps.adopt.otherwise"),
                t!("worker_vps.adopt.a_second"),
            ),
        ],
    };
    confirm.confirm(&ask).await
}

/// What becomes of the account's unpointed line `id` of `family`, by who
/// answers the start: the person is asked ([`take_up_unpointed`]), and
/// `--yes` refuses, naming it: whose line it is (this app's, or another's
/// whose deploy stopped before pointing it) is no price to accept, and
/// taking up another's would leave two records naming one line. With
/// nobody to answer, the start that follows refuses for that reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unpointed {
    Ask,
    Refuse,
    Pass,
}

impl Unpointed {
    pub(super) const fn by(who: Option<Answerer>) -> Self {
        match who {
            Some(Answerer::Person) => Self::Ask,
            Some(Answerer::Yes) => Self::Refuse,
            None => Self::Pass,
        }
    }
}

/// What a UDP Forwarding start is checked against before what it would
/// follow is bought ([`udp_ready`]).
#[derive(Debug, Default)]
pub(crate) struct UdpCheck<'a> {
    /// The plan asked for (`--udp-plan`); the cheapest when none is.
    pub(crate) plan: Option<&'a str>,
    /// The environment's own UDP Forwarding line on record: the deploy
    /// takes it up, so it is never the line the start stops for.
    pub(crate) on_record: Option<&'a str>,
    /// Whether a UDP Forwarding start is on record, which is sent again.
    pub(crate) pending: bool,
    /// The region the line would send from, when it is known yet.
    pub(crate) region: Option<&'a str>,
    /// Whether nothing was bought by this deploy before the check: what a
    /// refusal then says of what is charged.
    pub(crate) nothing_bought: bool,
    /// The app and environment, as a hint's command names them.
    pub(crate) scope: &'a str,
}

/// What `deploy --udp` would be refused for at the UDP step, asked before
/// the server and the other lines are bought (and again before any line is
/// started, the server known): the plan asked for (or the cheapest), the
/// region it would send from when it is known, its product's list of the
/// account's lines, and, under `--yes`, no line of that product pointed
/// nowhere that the start would stop for ([`Unpointed`]), other than the
/// environment's own on record and unless a start is on record. Asked only
/// at the UDP step, a refusal would leave what was bought before it
/// charged. It only reads.
///
/// # Errors
///
/// What [`udp_start`] would refuse for.
pub(crate) async fn udp_ready(api: &Api, check: &UdpCheck<'_>) -> Result<(), CliError> {
    // The environment's own line, when the account lists it: the deploy
    // takes it up and starts nothing, so no start is judged, only the
    // region it would be pointed from, against its own product (a Premium
    // line in dublin is not refused for Standard's regions).
    let offered = udp_plans(&api.read(hourly::CATALOG_URL).await?);
    if let Some(id) = check.on_record
        && let Some((family, row)) = udp_row(api, id)
            .await
            .map_err(|e| list_refused(&e, check.nothing_bought))?
    {
        // A plan asked for is still one the catalogue offers, and of the
        // line's own product: a line keeps its product, and the deploy
        // takes it up whatever the plan says.
        if let Some(plan) = check.plan {
            let asked = choose_udp_plan(&offered, Some(plan))?;
            if asked.family.family != family.family {
                return Err(CliError::new(
                    Code::Usage,
                    t!(
                        "worker_vps.line.udp_other_product",
                        id,
                        name = family.name,
                        plan,
                        asked = asked.family.name
                    ),
                )
                .hint(t!(
                    "worker_vps.line.udp_other_product_hint",
                    id,
                    plan,
                    scope = check.scope
                )));
            }
        }
        // One that ended or was suspended sends nothing: the deploy would
        // be refused at the UDP step, after the lines before it.
        match row["status"].as_str() {
            Some("cancelled") => {
                return Err(failed(t!("worker_vps.line.udp_cancelled", id))
                    .hint(t!("worker_vps.line.udp_cancelled_hint", id)));
            }
            Some("suspended") => {
                let kind = LineKind::Udp.label();
                return Err(failed(t!("worker_vps.line.suspended", kind, id))
                    .hint(t!("worker_vps.line.suspended_hint")));
            }
            _ => {}
        }
        return match check.region {
            Some(region) if !family.regions.contains(&region) => {
                Err(udp_bad_region(family, region))
            }
            _ => Ok(()),
        };
    }
    let chosen = choose_udp_plan(&offered, check.plan)?;
    if let Some(region) = check.region {
        udp_region_ok(chosen, region, &offered)?;
    }
    let listed = udp_rows(api, chosen.family)
        .await
        .map_err(|e| list_refused(&e, check.nothing_bought))?;
    if !check.pending
        && let Some(id) = unpointed_udp_line(&listed, check.on_record)
        && Unpointed::by(api.start_answerer()) == Unpointed::Refuse
    {
        let name = chosen.family.name;
        return Err(failed(t!("worker_vps.adopt.not_under_yes", name, id))
            .hint(t!("worker_vps.adopt.not_under_yes_hint", id)));
    }
    Ok(())
}

/// A product's list user-api would not give, as the refusal of a UDP
/// Forwarding start: nothing started and nothing charged when nothing was
/// bought before it; else only that no UDP line was started, since what
/// was bought before it is charged, and said so after.
pub(super) fn list_refused(e: &CliError, nothing_bought: bool) -> CliError {
    let message = if nothing_bought {
        t!("worker_vps.line.udp_not_startable", error = e.message)
    } else {
        t!("worker_vps.line.udp_not_started", error = e.message)
    };
    CliError::new(e.code, message).hint(t!("worker_vps.line.udp_not_startable_hint"))
}

/// What a UDP Forwarding start comes to before anything is started.
pub(super) enum UdpStart {
    /// The account's unpointed line, taken up in place of a new one.
    TakenUp(String),
    /// A new line of this product, at this plan.
    Buy(&'static UdpFamily, String),
}

/// The part of [`start_line`] that is UDP Forwarding's, before anything is
/// started: the plan, the regions its product sends from, the product's
/// list, and the account's unpointed line, which is offered in place of a
/// new one ([`take_up_unpointed`]) and goes on `record` when taken up.
pub(super) async fn udp_start(
    api: &Api,
    target: &LineTarget,
    asked_plan: Option<&str>,
    record: &mut dyn LineRecord,
    say: &Say,
) -> Result<UdpStart, CliError> {
    let ip = target.ip;
    let (port, region) = udp_target(target)?;
    let offered = udp_plans(&api.read(hourly::CATALOG_URL).await?);
    let chosen = choose_udp_plan(&offered, asked_plan)?;
    udp_region_ok(chosen, region, &offered)?;
    // The product's list is read before anything is started: every step
    // after the start reads it, so a start whose list is refused would be
    // charged and then go no further.
    // Reached after the server, and perhaps other lines, were bought: the
    // refusal says no UDP line was started, and what is charged is said
    // after it.
    let listed = udp_rows(api, chosen.family)
        .await
        .map_err(|e| list_refused(&e, false))?;
    // Not while a start is on record: the line that start may have made is
    // listed unpointed too, and the start sent again with its key is what
    // finds it.
    let destination = format!("{ip}:{port}");
    let unpointed = record
        .pending()
        .is_none()
        .then(|| unpointed_udp_line(&listed, None))
        .flatten();
    if let Some(id) = unpointed {
        let name = chosen.family.name;
        match Unpointed::by(api.start_answerer()) {
            Unpointed::Ask => {
                let to = (destination.as_str(), region);
                if take_up_unpointed(api.person(), chosen.family, &id, to).await {
                    record.named(&id)?;
                    say.line(&t!("worker_vps.line.udp_taken_up", id));
                    return Ok(UdpStart::TakenUp(id));
                }
            }
            Unpointed::Refuse => {
                return Err(failed(t!("worker_vps.adopt.not_under_yes", name, id))
                    .hint(t!("worker_vps.adopt.not_under_yes_hint", id)));
            }
            Unpointed::Pass => {}
        }
    }
    let name = product_name(api, &chosen.id)
        .await
        .unwrap_or_else(|| chosen.id.clone());
    say.line(&t!(
        "worker_vps.line.buying_udp",
        name,
        product = chosen.id,
        how = how_chosen(asked_plan),
        price = format!("{:.4}", chosen.cents / 100.0),
        ip,
        port,
        region,
    ));
    Ok(UdpStart::Buy(chosen.family, chosen.id.clone()))
}

/// The line [`start_line`] came to, by its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Got {
    /// Bought by this start.
    Bought(String),
    /// The account's UDP Forwarding line pointed nowhere, started before
    /// and taken up on the person's yes in place of a new one
    /// ([`take_up_unpointed`]): nothing was bought, and it is charged as
    /// it was before.
    TakenUp(String),
}

impl Got {
    pub(crate) fn into_id(self) -> String {
        match self {
            Self::Bought(id) | Self::TakenUp(id) => id,
        }
    }
}
