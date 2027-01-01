// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_presence::{charged, line_product, line_row, udp_row};
use super::api_client::Api;
use super::confirm::{LineTarget, failed};
use super::line_provision::{Pace, let_in, point_again_later};
use super::udp_query::{line_endpoint, line_ips, udp_sources_of, udp_target};
use super::{
    CliError, Instant, Ipv4Addr, Line, LineKind, Say, UDP_FAMILIES, UdpFamily, Value, json,
};

/// Points UDP Forwarding line `id` (`number` to user-api) at `destination`
/// from `region`, and tells so: `Ok(false)` when user-api is still applying
/// the last change, to try again next round ([`point_again_later`]); any
/// other refusal is the error.
pub(super) async fn point_udp_line(
    api: &Api,
    family: &UdpFamily,
    id: &str,
    number: i64,
    region: &str,
    destination: &str,
    tell: &dyn Fn(String),
) -> Result<bool, CliError> {
    match api
        .set_udp_destination(family.destination_url, number, region, destination)
        .await
    {
        Ok(_) => {
            tell(t!("worker_vps.line.udp_pointed", id, destination, region));
            Ok(true)
        }
        Err(e) if point_again_later(&e) => Ok(false),
        Err(e) => {
            let hint = if erpc_api::udp::pointing_may_pass_later(&e) {
                t!("worker_vps.line.udp_point_hint")
            } else {
                t!("worker_vps.line.udp_point_hint_end")
            };
            Err(failed(t!(
                "worker_vps.line.udp_point_failed",
                id,
                destination,
                region,
                error = e
            ))
            .hint(hint))
        }
    }
}

/// Whether `e` is a refused pointing that comes back the same however often
/// it is tried ([`erpc_api::udp::pointing_may_pass_later`]): the line is
/// then better ended than waited for again.
pub(crate) fn is_refused_for_good(e: &CliError) -> bool {
    e.hint.as_deref() == Some(t!("worker_vps.line.udp_point_hint_end").as_str())
}

/// Whether `e` is [`wait_line`]'s refusal of UDP Forwarding line `id` for
/// being cancelled: it is charged no more, and waiting cannot bring it
/// back, so nothing is said of waiting for it again.
pub(crate) fn is_udp_cancelled(e: &CliError, id: &str) -> bool {
    e.message == t!("worker_vps.line.udp_cancelled", id)
}

/// What is wrong with a UDP Forwarding line, as its row says it, to tell
/// once per text while waiting.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum UdpTrouble {
    /// A Standard line found no node with a free slot in its region: it
    /// keeps its destination and waits for one, in `provisioning` or
    /// `error`, with the reason in `lastError`.
    Capacity(String),
    /// Any other `lastError`, or `error` with no reason given.
    Error(String),
}

/// The trouble `row` reports, if any. `lastError` is read whatever the
/// status: user-api writes the reason a line waits into it without
/// changing the status, and clears it once the line is placed.
pub(super) fn udp_trouble(row: &Value) -> Option<UdpTrouble> {
    // user-api's free text, as a terminal may be given it: one line, with
    // nothing it acts on, and no longer than a line should be.
    let error = row["lastError"]
        .as_str()
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|e| {
            crate::storage::clean(e)
                .chars()
                .take(300)
                .collect::<String>()
        });
    let error = error.as_deref();
    let capacity = row["lastAllocationOutcome"].as_str() == Some("region_unavailable");
    match (error, row["status"].as_str()) {
        (Some(e), _) if capacity => Some(UdpTrouble::Capacity(e.to_owned())),
        (Some(e), _) => Some(UdpTrouble::Error(e.to_owned())),
        (None, Some("error")) => Some(UdpTrouble::Error(t!("worker_vps.no_reason"))),
        _ => None,
    }
}

/// Waits for UDP Forwarding line `id` to be active and pointed at the
/// server `target` names, pointing it there when it is not, and returns it
/// with the port the app binds and the addresses the line sends from: none
/// when user-api names none within `pace.grace` of the line being active.
pub(super) async fn wait_udp_line(
    api: &Api,
    id: &str,
    target: &LineTarget,
    hourly: bool,
    pace: Pace,
    tell: &dyn Fn(String),
) -> Result<Line, CliError> {
    let label = LineKind::Udp.label();
    let (port, region) = udp_target(target)?;
    let number: i64 = id
        .parse()
        .map_err(|_| failed(t!("worker_vps.line.bad_id", id)))?;
    let destination = format!("{}:{port}", target.ip);
    let line = |sources: Vec<Ipv4Addr>| Line {
        kind: LineKind::Udp,
        id: id.to_owned(),
        endpoint: format!("0.0.0.0:{port}"),
        hourly,
        sources,
    };
    let mut last = t!("worker_vps.line.not_listed");
    let started = Instant::now();
    // Pointed once per wait: user-api's row shows the change a little
    // later, and a second change within a minute is refused.
    let mut pointed = false;
    let mut active_since: Option<Instant> = None;
    let mut errors_told: Vec<String> = Vec::new();
    while started.elapsed() < pace.wait {
        if let Some((family, row)) = udp_row(api, id).await? {
            let status = row["status"].as_str().unwrap_or("unknown");
            match status {
                "cancelled" => {
                    return Err(failed(t!("worker_vps.line.udp_cancelled", id))
                        .hint(t!("worker_vps.line.udp_cancelled_hint", id)));
                }
                "suspended" => {
                    return Err(failed(t!("worker_vps.line.suspended", kind = label, id))
                        .hint(t!("worker_vps.line.suspended_hint")));
                }
                _ => {}
            }
            let as_wanted = row["destination"].as_str() == Some(destination.as_str())
                && row["region"].as_str() == Some(region);
            if !as_wanted && !pointed {
                pointed =
                    point_udp_line(api, family, id, number, region, &destination, tell).await?;
            }
            if status == "active" && as_wanted {
                let sources = udp_sources_of(id, &row)?;
                if !sources.is_empty() {
                    return Ok(line(sources));
                }
                // Active and pointed right, with no address named: given a
                // minute, then taken as it is. What its port is opened to
                // is the caller's to decide, and to say.
                let since = *active_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= pace.grace {
                    return Ok(line(Vec::new()));
                }
            } else {
                active_since = None;
            }
            if status != last {
                tell(t!(
                    "worker_vps.line.waiting",
                    id,
                    status,
                    minutes = started.elapsed().as_secs() / 60
                ));
                status.clone_into(&mut last);
            }
            // Said once per text, whatever the status: a Standard line with
            // no free node in its region stays `provisioning` with the
            // reason in `lastError`, and would otherwise wait in silence.
            if let Some(trouble) = udp_trouble(&row) {
                let said = match trouble {
                    UdpTrouble::Capacity(error) => {
                        t!("worker_vps.line.udp_waiting_capacity", id, error)
                    }
                    UdpTrouble::Error(error) => t!("worker_vps.line.udp_error", id, error),
                };
                if !errors_told.contains(&said) {
                    tell(said.clone());
                    errors_told.push(said);
                }
            }
        }
        tokio::time::sleep(pace.poll).await;
    }
    Err(failed(tn!(
        "worker_vps.line.not_active",
        pace.wait.as_secs() / 60,
        kind = label,
        id,
        last
    )))
}

pub(super) async fn wait_line_saying(
    api: &Api,
    kind: LineKind,
    id: &str,
    ip: Ipv4Addr,
    hourly: bool,
    tell: &dyn Fn(String),
) -> Result<Line, CliError> {
    let product = line_product(kind);
    let mut last = t!("worker_vps.line.not_listed");
    let started = Instant::now();
    let mut kept = false;
    let mut applied = false;
    while started.elapsed() < product.wait {
        if let Some(row) = line_row(api, kind, id).await? {
            let status = row["status"].as_str().unwrap_or("unknown");
            let allowed = line_ips(&row);
            if !allowed.is_empty() && !allowed.contains(&ip.to_string().as_str()) {
                return Err(failed(t!(
                    "worker_vps.line.wrong_ip",
                    kind = kind.label(),
                    id,
                    allowed = allowed.join(", "),
                    ip
                )));
            }
            if kind == LineKind::Unlimited
                && !applied
                && ((allowed.is_empty() && !kept) || status == "active")
            {
                applied = let_in(api, id, ip, &allowed).await?;
                if !kept {
                    tell(if applied {
                        t!("worker_vps.line.lets_in", id, ip)
                    } else {
                        t!("worker_vps.line.lets_in_later", id, ip)
                    });
                }
                kept = true;
            }
            let endpoint = row["endpoint"]
                .as_str()
                .and_then(|e| line_endpoint(kind, e));
            let let_in_now = if kind == LineKind::Unlimited {
                applied
            } else {
                !allowed.is_empty()
            };
            match (status, endpoint) {
                ("active", Some(endpoint)) if let_in_now => {
                    return Ok(Line {
                        kind,
                        id: id.to_owned(),
                        endpoint,
                        hourly,
                        sources: Vec::new(),
                    });
                }
                ("suspended", _) => {
                    return Err(
                        failed(t!("worker_vps.line.suspended", kind = kind.label(), id))
                            .hint(t!("worker_vps.line.suspended_hint")),
                    );
                }
                (status, _) => {
                    if status != last {
                        if kind == LineKind::Unlimited {
                            tell(t!(
                                "worker_vps.line.waiting",
                                id,
                                status,
                                minutes = started.elapsed().as_secs() / 60
                            ));
                        }
                        status.clone_into(&mut last);
                    }
                }
            }
        }
        tokio::time::sleep(product.poll).await;
    }
    Err(failed(tn!(
        "worker_vps.line.not_active",
        product.wait.as_secs() / 60,
        kind = kind.label(),
        id,
        last
    )))
}

/// Which UDP Forwarding product line `id` is, for ending it: the one the
/// credit snapshot charges the id as, else the one whose list has it, else
/// Standard.
pub(super) async fn udp_product_type(api: &Api, id: i64) -> &'static str {
    let charged_as = charged(api).await.ok().and_then(|charged| {
        charged
            .into_iter()
            .filter(|(_, n)| *n == id)
            .find_map(|(t, _)| UDP_FAMILIES.iter().find(|f| f.product_type == t))
    });
    match charged_as {
        Some(family) => family.product_type,
        None => udp_row(api, &id.to_string())
            .await
            .ok()
            .flatten()
            .map_or(UDP_FAMILIES[0].product_type, |(family, _)| {
                family.product_type
            }),
    }
}

/// Ends hourly data line `line`, after the yes `api` gives for an end
/// ([`Api::confirm`]): `--yes`, in a session [`Api::releasing`] made with
/// it; else the person's.
pub(crate) async fn end_line(api: &Api, line: &Line, say: &Say) -> Result<Value, CliError> {
    let id: i64 = line
        .id
        .parse()
        .map_err(|_| failed(t!("worker_vps.line.bad_id", id = line.id)))?;
    let product_type = match line.kind {
        LineKind::Udp => udp_product_type(api, id).await,
        kind => line_product(kind).product_type,
    };
    say.line(&t!("worker_vps.line.ending", kind = line.kind.label(), id));
    let ended = erpc_ai::actions::end_hourly_product(
        &api.client,
        &api.token,
        &json!({ "productType": product_type, "userProductId": id }),
        api.confirm(),
    )
    .await
    .map_err(failed)?;
    if ended["done"] != json!(true) {
        return Err(failed(t!(
            "worker_vps.line.end_failed",
            kind = line.kind.label(),
            id,
            answer = ended
        )));
    }
    Ok(ended)
}
