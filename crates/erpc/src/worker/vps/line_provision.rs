// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_presence::{LineProduct, line_product, line_row};
use super::api_client::Api;
use super::catalog::{Plan, how_chosen, plan, reason};
use super::confirm::{LineTarget, failed};
use super::line_wait::{wait_line_saying, wait_udp_line};
use super::start_answer::LineRecord;
use super::start_record::{Sent, named_id, refused_hint, start_on_record};
use super::udp_query::line_endpoint;
use super::udp_start::{Got, UdpStart, udp_start};
use super::{CliError, Duration, Ipv4Addr, Line, LineKind, Say, Start, account, json};

/// Starts an hourly data line of `kind` for the server `target` names,
/// once its price is answered (by the person, or by `--yes` on a deploy,
/// which says it). It may not be active yet, nor let the server in (nor,
/// for UDP Forwarding, send to it): [`wait_line`] sees to that. Its
/// request goes through `record`, as a VPS's does ([`buy`]), and so does
/// the line user-api names. For UDP Forwarding, the account's line
/// pointed nowhere may be taken up in its place, and nothing bought
/// ([`Got::TakenUp`]).
pub(crate) async fn start_line(
    api: &Api,
    kind: LineKind,
    target: &LineTarget,
    asked_plan: Option<&str>,
    scope: &str,
    say: &Say,
    record: &mut dyn LineRecord,
) -> Result<Got, CliError> {
    let product = line_product(kind);
    let ip = target.ip;
    // What makes it this purchase, besides its family and plan: an
    // Unlimited RPC's region, or the address a gRPC or Shreds line lets
    // in. A UDP Forwarding start names neither: where the line sends from
    // and to is set once it is started, so a start sent again for another
    // port or region is still the same purchase.
    let (family, chosen_id, fields, region, let_in) = match kind {
        LineKind::Udp => match udp_start(api, target, asked_plan, record, say).await? {
            UdpStart::TakenUp(id) => return Ok(Got::TakenUp(id)),
            // The start route takes no body: the product's one plan is
            // what is started, so the plan chosen names the family.
            UdpStart::Buy(family, product) => (family.family, product, json!({}), None, None),
        },
        LineKind::Unlimited => {
            let region = target.region.as_deref().ok_or_else(|| {
                failed(t!("worker_vps.line.no_region")).hint(t!("worker_vps.line.no_region_hint"))
            })?;
            let chosen = plan(api, product.family, asked_plan).await?;
            say_buying(kind, &chosen, asked_plan, ip, say);
            (
                product.family,
                chosen.id.clone(),
                json!({ "region": region, "productId": chosen.id }),
                Some(region.to_owned()),
                None,
            )
        }
        LineKind::Grpc | LineKind::Shreds => {
            let chosen = plan(api, product.family, asked_plan).await?;
            say_buying(kind, &chosen, asked_plan, ip, say);
            (
                product.family,
                chosen.id.clone(),
                json!({ "ip": ip.to_string(), "productId": chosen.id }),
                None,
                Some(ip.to_string()),
            )
        }
    };
    let confirm = api.confirm_start()?;
    let wanted = Start {
        key: String::new(),
        family: family.to_owned(),
        product: chosen_id,
        region,
        ip: let_in,
    };
    let input = json!({ "family": family, "fields": fields });
    let sent = start_on_record(&wanted, product.id_field, record, say, async |key| {
        erpc_ai::actions::start_hourly_product_with_key(
            &api.client,
            &api.token,
            &input,
            Some(confirm),
            key,
        )
        .await
    })
    .await?;
    let (id, started) = match sent {
        Sent::Made { id, started } => (id, started),
        // Refused, and its request is off the record but for `stays`
        // (`start_on_record`). A line user-api names all the same goes on
        // record (`named`), so that the next deploy finds it rather than
        // buy another.
        Sent::Refused { started, stays } => {
            let error = failed(t!(
                "worker_vps.line.not_started",
                kind = kind.label(),
                status = started["httpStatus"],
                reason = reason(&started)
            ));
            let hint = if let Some(id) = named_id(&started, product.id_field) {
                record.named(&id)?;
                Some(t!("worker_vps.line.made_anyway", id, scope))
            } else {
                refused_hint(&started, stays.as_deref(), None)
            };
            return Err(match hint {
                Some(hint) => error.hint(hint),
                None => error,
            });
        }
    };
    record.named(&id)?;
    if let Some(warning) = started["registerWarning"].as_str() {
        say.line(&t!("worker_vps.line.warned", warning));
    }
    say.line(&t!("worker_vps.line.started", kind = kind.label(), id));
    Ok(Got::Bought(id))
}

/// Says what line is about to be bought, for the kinds that let `ip` in.
pub(super) fn say_buying(
    kind: LineKind,
    chosen: &Plan,
    asked_plan: Option<&str>,
    ip: Ipv4Addr,
    say: &Say,
) {
    say.line(&t!(
        "worker_vps.line.buying",
        kind = kind.label(),
        name = chosen.name,
        product = chosen.id,
        how = how_chosen(asked_plan),
        price = format!("{:.4}", chosen.cents / 100.0),
        ip,
    ));
}

/// Line `id` of `kind` as erpc.toml keeps it, once its status lists it
/// with an endpoint: right after a start, before it is active, so that it
/// is on record however the wait ends. A UDP Forwarding line has no
/// endpoint of user-api's: it is pending once listed, and [`wait_line`]
/// fills in the port it is pointed at and the addresses it sends from.
pub(crate) async fn first_sight(
    api: &Api,
    kind: LineKind,
    id: &str,
    hourly: bool,
    scope: &str,
) -> Result<Line, CliError> {
    first_sight_within(api, kind, id, hourly, scope, (20, Duration::from_secs(3))).await
}

/// [`first_sight`], looking `tries` times with `pause` between
/// (`patience`): a minute as deploy asks, less in a test.
pub(super) async fn first_sight_within(
    api: &Api,
    kind: LineKind,
    id: &str,
    hourly: bool,
    scope: &str,
    patience: (u32, Duration),
) -> Result<Line, CliError> {
    let (tries, pause) = patience;
    for _ in 0..tries {
        let row = line_row(api, kind, id).await?;
        if kind == LineKind::Udp && row.is_some() {
            return Ok(Line {
                kind,
                id: id.to_owned(),
                endpoint: String::new(),
                hourly,
                sources: Vec::new(),
            });
        }
        if let Some(endpoint) = row.and_then(|row| {
            row["endpoint"]
                .as_str()
                .and_then(|e| line_endpoint(kind, e))
        }) {
            return Ok(Line {
                kind,
                id: id.to_owned(),
                endpoint,
                hourly,
                sources: Vec::new(),
            });
        }
        tokio::time::sleep(pause).await;
    }
    Err(
        failed(t!("worker_vps.line.no_endpoint", kind = kind.label(), id))
            .hint(t!("worker_vps.line.no_endpoint_hint", scope)),
    )
}

/// Lets `ip` in to Unlimited RPC `id`, keeping the addresses it lets in
/// already (`allowed`; user-api replaces the whole list). `Ok(false)` when
/// user-api kept the whitelist but could not apply it to the line's server
/// yet, which it says while the server is still being set up.
pub(super) async fn let_in(
    api: &Api,
    id: &str,
    ip: Ipv4Addr,
    allowed: &[&str],
) -> Result<bool, CliError> {
    let number = id
        .parse()
        .map_err(|_| failed(t!("worker_vps.line.bad_id", id)))?;
    let list = whitelist(ip, allowed);
    match account::set_unlimited_whitelist(&api.client, &api.token, number, &list).await {
        Ok(_) => Ok(true),
        Err(erpc_api::ApiError::Refused {
            status: 502,
            message,
        }) if message.to_ascii_lowercase().contains("saved") => Ok(false),
        Err(e) => Err(
            failed(t!("worker_vps.line.let_in_failed", ip, id, error = e))
                .hint(t!("worker_vps.line.let_in_hint")),
        ),
    }
}

/// `ip` and the addresses in `allowed`, once each: the whitelist erpc sets.
/// user-api's whitelist takes single IPv4 addresses only, so nothing else
/// can be in `allowed` to keep.
pub(super) fn whitelist(ip: Ipv4Addr, allowed: &[&str]) -> Vec<Ipv4Addr> {
    let mut list: Vec<Ipv4Addr> = allowed.iter().filter_map(|a| a.parse().ok()).collect();
    if !list.contains(&ip) {
        list.push(ip);
    }
    list
}

/// Waits for data line `id` of `kind` to be active and to let in the
/// server `target` names, and returns it as erpc.toml keeps it. An
/// Unlimited RPC's whitelist is set to the server's address while it is
/// set up, and again once it is active, which is when user-api can apply
/// it to the line's server for certain. A UDP Forwarding line is pointed
/// at the server's address and port ([`wait_udp_line`]).
pub(crate) async fn wait_line(
    api: &Api,
    kind: LineKind,
    id: &str,
    target: &LineTarget,
    hourly: bool,
    say: &Say,
) -> Result<Line, CliError> {
    // A person at a terminal sees a spinner while the line is set up, which
    // can take a while with nothing else to show; its message carries what
    // would otherwise be said in lines, which a spinner's redraws would
    // break. The caller says what came of the wait.
    let spinner = (!say.quiet && crate::cli::ui::stderr_drawn()).then(|| {
        crate::cli::prompt::Spinner::start(&t!(
            "worker_vps.line.waiting_for",
            kind = kind.label(),
            id
        ))
    });
    let tell = |text: String| match &spinner {
        Some(spinner) => spinner.set_message(&text),
        None => say.line(&text),
    };
    let waited = if kind == LineKind::Udp {
        wait_udp_line(
            api,
            id,
            target,
            hourly,
            Pace::of(&line_product(kind)),
            &tell,
        )
        .await
    } else {
        wait_line_saying(api, kind, id, target.ip, hourly, &tell).await
    };
    if let Some(spinner) = spinner {
        spinner.done();
    }
    waited
}

/// Whether a refusal to point a UDP Forwarding line is one to try again
/// next round: user-api is still applying the last change (409
/// `UDP_FORWARDING_PREMIUM_APPLY_IN_PROGRESS`), or a change came within a
/// minute of the one before (429 `UDP_FORWARDING_PREMIUM_CHANGE_TOO_SOON`).
pub(super) fn point_again_later(error: &erpc_api::ApiError) -> bool {
    match error {
        erpc_api::ApiError::Refused { status: 429, .. } => true,
        erpc_api::ApiError::Refused {
            status: 409,
            message,
        } => message.contains("APPLY_IN_PROGRESS"),
        _ => false,
    }
}

/// How long an active UDP Forwarding line is given to name the addresses
/// it sends from before it is taken as it is, naming none: its port then
/// stays closed unless the operator opens it to any address.
pub(super) const UDP_SOURCES_GRACE: Duration = Duration::from_secs(60);

/// How long a UDP Forwarding line is waited for: in all, between two
/// looks, and for its addresses once it is active.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pace {
    pub(super) wait: Duration,
    pub(super) poll: Duration,
    pub(super) grace: Duration,
}

impl Pace {
    pub(super) const fn of(product: &LineProduct) -> Self {
        Self {
            wait: product.wait,
            poll: product.poll,
            grace: UDP_SOURCES_GRACE,
        }
    }
}
