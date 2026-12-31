// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_presence::{line_product, udp_row, udp_rows};
use super::api_client::Api;
use super::confirm::{LineTarget, failed};
use super::{
    CliError, Code, Ipv4Addr, Line, LineKind, SocketAddrV4, UDP_FAMILIES, UDP_FAMILY_NAMES,
    UdpFamily, Value, account, hourly,
};

/// A UDP Forwarding list that could not be read, as the operator is told:
/// a refusal in user-api's own words (it answers one for a route it does
/// not open to erpc's sign-in), anything else as a call that got no
/// answer.
pub(super) fn udp_unread(family: &UdpFamily, error: &erpc_api::ApiError) -> CliError {
    match error {
        erpc_api::ApiError::Refused { .. } | erpc_api::ApiError::Status(_) => {
            failed(t!("worker_vps.line.udp_refused", name = family.name, error))
        }
        _ => CliError::new(Code::Network, t!("worker_vps.api_silent", error)),
    }
}

/// The addresses a UDP Forwarding line sends from, as its row names them:
/// Standard's one `sourceIp`, Premium's `sourceIps`. Nothing until a node
/// is allocated (null, or an empty string). Sorted, each once, so that the
/// record reads the same however user-api orders them, and the same list
/// is never taken for a change.
///
/// A source that is not an IPv4 address is the error, as user-api gave it
/// (cut to what can be printed): left out, the list would be shorter than
/// what the line sends from, or empty, and an empty list is what "no
/// address named" looks like.
pub(super) fn udp_sources(row: &Value) -> Result<Vec<Ipv4Addr>, String> {
    let named = |value: &Value| match value {
        Value::Null => None,
        Value::String(s) => udp_source(s),
        other => Some(Err(other.to_string().chars().take(64).collect())),
    };
    let many = row["sourceIps"].as_array().into_iter().flatten();
    std::iter::once(&row["sourceIp"])
        .chain(many)
        .filter_map(named)
        .collect::<Result<Vec<Ipv4Addr>, String>>()
        .map(sorted_once)
}

/// One address a UDP Forwarding line sends from, as text: `None` for an
/// empty one (no address named); else the IPv4 address, or the error, the
/// text as given cut to what can be printed.
pub(super) fn udp_source(text: &str) -> Option<Result<Ipv4Addr, String>> {
    if text.trim().is_empty() {
        return None;
    }
    Some(text.trim().parse::<Ipv4Addr>().map_err(|_| {
        text.chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect::<String>()
    }))
}

/// `sources` sorted, each once: the same list however it was ordered.
pub(super) fn sorted_once(mut sources: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    sources.sort_unstable();
    sources.dedup();
    sources
}

/// The addresses a UDP Forwarding line sends from, as the ERPC account's
/// record gives them, as text: read as [`udp_sources`] reads user-api's,
/// each an IPv4 address, an empty one left out, sorted, each once. The
/// error is the first that is not an IPv4 address, cut to what can be
/// printed: left out, the list would be shorter than what the line sends
/// from.
pub(crate) fn udp_sources_given(texts: &[String]) -> Result<Vec<Ipv4Addr>, String> {
    texts
        .iter()
        .filter_map(|text| udp_source(text))
        .collect::<Result<Vec<Ipv4Addr>, String>>()
        .map(sorted_once)
}

/// [`udp_sources`] of line `id`, its error as the operator is told.
pub(super) fn udp_sources_of(id: &str, row: &Value) -> Result<Vec<Ipv4Addr>, CliError> {
    udp_sources(row).map_err(|source| failed(t!("worker_vps.line.udp_bad_source", id, source)))
}

/// The UDP port a UDP Forwarding line on record sends to, from its
/// endpoint (`0.0.0.0:<port>`); `None` while it is pending.
pub(crate) fn udp_port(line: &Line) -> Option<u16> {
    line.endpoint
        .parse::<SocketAddrV4>()
        .ok()
        .map(|address| address.port())
}

/// The addresses UDP Forwarding line `id` sends from now, or `None` when
/// neither list has it: what a deploy reads again, since ERPC may move the
/// line. One that is not an IPv4 address is an error, and the record stays
/// as it was.
pub(crate) async fn udp_sources_now(
    api: &Api,
    id: &str,
) -> Result<Option<Vec<Ipv4Addr>>, CliError> {
    udp_row(api, id)
        .await?
        .map(|(_, row)| udp_sources_of(id, &row))
        .transpose()
}

/// The id of the account's active data line of `kind` that lets in `ip`,
/// if it has one: what `erpc worker run` takes up rather than buy another.
pub(crate) async fn line_letting_in(
    api: &Api,
    kind: LineKind,
    ip: Ipv4Addr,
) -> Result<Option<String>, CliError> {
    let ip = ip.to_string();
    Ok(line_rows(api, kind).await?.iter().find_map(|row| {
        (row["status"] == "active" && line_ips(row).contains(&ip.as_str())).then(|| {
            row["id"]
                .as_i64()
                .map(|n| n.to_string())
                .or_else(|| row["id"].as_str().map(ToOwned::to_owned))
        })?
    }))
}

/// The account's data lines of `kind`, as their status lists them; for UDP
/// Forwarding, both products' lists together.
pub(super) async fn line_rows(api: &Api, kind: LineKind) -> Result<Vec<Value>, CliError> {
    if kind == LineKind::Udp {
        let mut rows = Vec::new();
        for family in &UDP_FAMILIES {
            rows.extend(udp_rows(api, family).await?);
        }
        return Ok(rows);
    }
    let product = line_product(kind);
    let url = account::SERVICE_STATUS_URLS
        .iter()
        .find(|(k, _)| *k == product.status_key)
        .map(|(_, url)| *url)
        .ok_or_else(|| failed(t!("worker_vps.line.no_status", kind = kind.label())))?;
    let reply = api.read(url).await?;
    // A reply with no list says nothing about the line: not taken as
    // "the account has none", which would let a deploy buy another.
    let rows = [reply.get("data"), reply.get("message")]
        .into_iter()
        .flatten()
        .find_map(Value::as_array)
        .ok_or_else(|| failed(t!("worker_vps.line.no_list", kind = kind.label())))?;
    Ok(rows.clone())
}

/// The addresses a line's status row lets in: one for gRPC and Shreds, a
/// list for Unlimited RPC.
pub(super) fn line_ips(row: &Value) -> Vec<&str> {
    match &row["whitelistIps"] {
        Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
        _ => row["whiteListIp"].as_str().into_iter().collect(),
    }
}

/// A line's endpoint as the app dials it. user-api gives gRPC and Shreds
/// as `http://<host>`, served over TLS on 443 too, which is what the app
/// gets; an Unlimited RPC is `http://<address>:<port>`, served without
/// TLS, and kept as it is.
pub(crate) fn line_endpoint(kind: LineKind, given: &str) -> Option<String> {
    if kind == LineKind::Unlimited {
        let given = given.trim_end_matches('/');
        return kind.endpoint_ok(given).then(|| given.to_owned());
    }
    let host = ["https://", "http://"]
        .iter()
        .find_map(|scheme| given.strip_prefix(scheme))?
        .trim_end_matches('/');
    erpc_worker::net::is_host(host).then(|| ["https", host].join("://"))
}

/// A UDP Forwarding plan the catalogue offers: its product, id and price.
#[derive(Debug)]
pub(super) struct UdpPlan {
    pub(super) family: &'static UdpFamily,
    pub(super) id: String,
    pub(super) cents: f64,
}

/// The UDP Forwarding plans the hourly catalogue offers, both products.
pub(super) fn udp_plans(catalog: &Value) -> Vec<UdpPlan> {
    UDP_FAMILIES
        .iter()
        .flat_map(|family| {
            catalog["families"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|f| f["family"].as_str() == Some(family.family))
                .flat_map(|f| f["plans"].as_array().cloned().unwrap_or_default())
                .filter_map(move |p| {
                    Some(UdpPlan {
                        family,
                        id: p["productId"].as_str()?.to_owned(),
                        cents: p["hourlyCents"].as_f64()?,
                    })
                })
        })
        .collect()
}

/// The UDP Forwarding plan to start: the one `asked` names, in either
/// product, else the cheapest of both. The product chosen decides the
/// regions the line can send from.
pub(super) fn choose_udp_plan<'a>(
    offered: &'a [UdpPlan],
    asked: Option<&str>,
) -> Result<&'a UdpPlan, CliError> {
    match asked {
        Some(id) => offered.iter().find(|p| p.id == id).ok_or_else(|| {
            failed(t!(
                "worker_vps.plan.not_offered",
                id,
                family = UDP_FAMILY_NAMES
            ))
        }),
        None => offered
            .iter()
            .min_by(|a, b| a.cents.total_cmp(&b.cents))
            .ok_or_else(|| failed(t!("worker_vps.plan.none", family = UDP_FAMILY_NAMES))),
    }
}

/// Refuses `region` when the product of `chosen` does not send from it,
/// saying which regions it does; when the other product in `offered`
/// does, the hint names its plan.
pub(super) fn udp_region_ok(
    chosen: &UdpPlan,
    region: &str,
    offered: &[UdpPlan],
) -> Result<(), CliError> {
    if chosen.family.regions.contains(&region) {
        return Ok(());
    }
    let error = udp_bad_region(chosen.family, region);
    let elsewhere = offered
        .iter()
        .find(|p| p.family.family != chosen.family.family && p.family.regions.contains(&region));
    Err(match elsewhere {
        Some(other) => error.hint(t!(
            "worker_vps.line.udp_region_elsewhere",
            name = other.family.name,
            region,
            product = other.id
        )),
        None => error,
    })
}

/// The refusal of `region` for UDP Forwarding product `family`, naming the
/// regions it sends from.
pub(super) fn udp_bad_region(family: &UdpFamily, region: &str) -> CliError {
    CliError::new(
        Code::Usage,
        t!(
            "worker_vps.line.udp_bad_region",
            region,
            name = family.name,
            regions = family.regions.join(", ")
        ),
    )
}

/// Refuses `region` for the plan a UDP Forwarding start would take
/// (`plan`, else the cheapest): asked before a new VPS is bought there.
pub(crate) async fn udp_region_ready(
    api: &Api,
    plan: Option<&str>,
    region: &str,
) -> Result<(), CliError> {
    let offered = udp_plans(&api.read(hourly::CATALOG_URL).await?);
    udp_region_ok(choose_udp_plan(&offered, plan)?, region, &offered)
}

/// The port and region a UDP Forwarding line is started for, which
/// `target` must name.
pub(crate) fn udp_target(target: &LineTarget) -> Result<(u16, &str), CliError> {
    let port = target
        .udp_port
        .ok_or_else(|| failed(t!("worker_vps.line.udp_no_port")))?;
    let region = target.region.as_deref().ok_or_else(udp_no_region)?;
    Ok((port, region))
}

/// The refusal of a UDP Forwarding line for a server whose region erpc
/// does not know (one of the user's own): it needs `--udp-region`.
pub(crate) fn udp_no_region() -> CliError {
    failed(t!("worker_vps.line.udp_no_region")).hint(t!("worker_vps.line.udp_no_region_hint"))
}
