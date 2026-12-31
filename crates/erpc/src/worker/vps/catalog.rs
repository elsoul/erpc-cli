// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_presence::line_product;
use super::api_client::Api;
use super::confirm::{failed, family_said};
use super::{CliError, Code, LineKind, REGIONS, Spec, Value, account, hourly};

/// A plan's id, price per hour in cents, and name.
pub(super) struct Plan {
    pub(super) id: String,
    pub(super) cents: f64,
    pub(super) name: String,
}

/// The plan of the hourly catalogue a data line of `kind` starts at:
/// `asked`, or the cheapest; its product id, price by the hour in cents of
/// a euro and name.
pub(crate) async fn line_plan(
    api: &Api,
    kind: LineKind,
    asked: Option<&str>,
) -> Result<crate::worker::line_start::Plan, CliError> {
    let chosen = plan(api, line_product(kind).family, asked).await?;
    Ok(crate::worker::line_start::Plan {
        id: chosen.id,
        cents: chosen.cents,
        name: chosen.name,
    })
}

/// The plan `id` of the hourly catalogue for a data line of `kind`, when
/// the catalogue offers it; `None` only when the catalogue lists the line's
/// family of plans without it. A catalogue that cannot be read, a reply
/// that is not one listing that family, or the plan listed with no price by
/// the hour that reads, is an error, never `None`.
pub(crate) async fn offered_line_plan(
    api: &Api,
    kind: LineKind,
    id: &str,
) -> Result<Option<crate::worker::line_start::Plan>, CliError> {
    let family = line_product(kind).family;
    let catalog = api.read(hourly::CATALOG_URL).await?;
    let plans = catalog["families"]
        .as_array()
        .and_then(|families| {
            families
                .iter()
                .find(|f| f["family"].as_str() == Some(family))
        })
        .and_then(|f| f["plans"].as_array())
        .ok_or_else(|| {
            CliError::new(
                Code::Network,
                t!("worker_first_deploy.catalog_unread", kind = kind.label()),
            )
        })?;
    let Some(row) = plans.iter().find(|p| p["productId"].as_str() == Some(id)) else {
        return Ok(None);
    };
    // The plan listed with no price by the hour that reads: unread, never
    // "not offered", and said as listed.
    let cents = row["hourlyCents"].as_f64().ok_or_else(|| {
        CliError::new(
            Code::Network,
            t!(
                "worker_first_deploy.catalog_price_unread",
                kind = kind.label(),
                plan = crate::storage::clean(id)
            ),
        )
    })?;
    let id = id.to_owned();
    let name = product_name(api, &id).await.unwrap_or_else(|| id.clone());
    Ok(Some(crate::worker::line_start::Plan { id, cents, name }))
}

/// The name of the hourly ERPC Worker plan `id` (a `--plan`), and the
/// cores it says in the known form ([`Spec::of_title`]); none when it does
/// not. Refused when the hourly catalogue does not offer the plan.
pub(crate) async fn plan_cores(api: &Api, id: &str) -> Result<(String, Option<u16>), CliError> {
    let chosen = plan(api, "vps", Some(id)).await?;
    let cores = Spec::of_title(&chosen.name).cores;
    Ok((chosen.name, cores))
}

/// What is free to be rented now of the standard ERPC Worker, as
/// user-api's stock read lists it, every page: each box's cores and region.
/// The read is of the standard tier, so a box that names no type is one, and
/// a box of another type is left out; a row whose type (not text), cores
/// (digits) or region erpc does not read, or a list that does not end within
/// [`STOCK_PAGES`] pages, makes the whole read unread: an error, never a
/// shorter list. It is free now, not held: a start may still find it gone.
pub(crate) async fn stock(api: &Api) -> Result<Vec<(u16, &'static str)>, CliError> {
    let unread = || CliError::new(Code::Network, t!("worker_first_deploy.stock_unread"));
    let mut free = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..STOCK_PAGES {
        let url = match &cursor {
            Some(c) => format!("{}?cursor={c}", account::Server::Vps.stock_url()),
            None => account::Server::Vps.stock_url().to_owned(),
        };
        let reply = api.read(&url).await?;
        free.extend(stock_rows(&reply).ok_or_else(unread)?);
        if reply.get("hasMore").and_then(Value::as_bool) != Some(true) {
            return Ok(free);
        }
        cursor = match reply.get("nextCursor") {
            Some(Value::String(c))
                if !c.is_empty()
                    && c.chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || "-_.~".contains(ch)) =>
            {
                Some(c.clone())
            }
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => return Err(unread()),
        };
    }
    Err(unread())
}

/// The most pages of the stock read [`stock`] reads.
pub(super) const STOCK_PAGES: u32 = 10;

/// [`stock`]'s rows of one page, `reply`: none when a row is not one erpc
/// reads.
pub(crate) fn stock_rows(reply: &Value) -> Option<Vec<(u16, &'static str)>> {
    let rows = reply
        .get("message")
        .or_else(|| reply.get("data"))
        .and_then(Value::as_array)?;
    let mut free = Vec::new();
    for row in rows {
        // The route lists the standard tier: a row that names no type is
        // one; a row of another type is left out.
        let kind = match &row["vpsType"] {
            Value::Null => None,
            Value::String(kind) => Some(kind.as_str()),
            _ => return None,
        };
        let cores = match &row["cpu"] {
            Value::String(s)
                if (1..=3).contains(&s.len()) && s.chars().all(|c| c.is_ascii_digit()) =>
            {
                s.parse::<u16>().ok()
            }
            Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
            _ => None,
        }
        .filter(|cores| *cores > 0)?;
        let region = row["region"].as_str()?;
        let region = REGIONS.into_iter().find(|r| *r == region)?;
        if kind.is_none_or(|kind| kind == "standard") {
            free.push((cores, region));
        }
    }
    Some(free)
}

/// Where each region's city is, in degrees of latitude and longitude.
pub(super) const REGION_PLACES: [(&str, f64, f64); 7] = [
    ("amsterdam", 52.37, 4.90),
    ("frankfurt", 50.11, 8.68),
    ("london", 51.51, -0.13),
    ("ny", 40.71, -74.01),
    ("tokyo", 35.68, 139.69),
    ("singapore", 1.35, 103.82),
    ("sydney", -33.87, 151.21),
];

/// The regions other than `from`, nearest it first, by the great-circle
/// distance between their cities.
pub(crate) fn regions_by_nearness(from: &str) -> Vec<&'static str> {
    let place = |r: &str| {
        REGION_PLACES
            .iter()
            .find(|(n, ..)| *n == r)
            .map(|(_, a, b)| (*a, *b))
    };
    let Some(here) = place(from) else {
        return REGIONS.into_iter().filter(|r| *r != from).collect();
    };
    let apart = |(la1, lo1): (f64, f64), (la2, lo2): (f64, f64)| {
        let (la1, lo1, la2, lo2) = (
            la1.to_radians(),
            lo1.to_radians(),
            la2.to_radians(),
            lo2.to_radians(),
        );
        let h = ((la2 - la1) / 2.0).sin().powi(2)
            + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
        2.0 * h.sqrt().asin()
    };
    let mut others: Vec<&'static str> = REGIONS.into_iter().filter(|r| *r != from).collect();
    others.sort_by(|a, b| {
        let da = place(a).map_or(f64::MAX, |p| apart(here, p));
        let db = place(b).map_or(f64::MAX, |p| apart(here, p));
        da.total_cmp(&db)
    });
    others
}

/// The name of product `id`, as user-api gives it.
pub(super) async fn product_name(api: &Api, id: &str) -> Option<String> {
    let url = account::product_url(id).ok()?;
    let product = api.read(&url).await.ok()?;
    product
        .get("message")
        .unwrap_or(&product)
        .get("name")
        .and_then(Value::as_str)
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
}

/// The plans of hourly `family` the catalogue offers, by product id with
/// their price by the hour in cents of a euro. A catalogue that cannot be
/// read is an error.
pub(super) async fn catalog_plans(api: &Api, family: &str) -> Result<Vec<(String, f64)>, CliError> {
    let catalog = api.read(hourly::CATALOG_URL).await?;
    Ok(catalog["families"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["family"].as_str() == Some(family))
        .flat_map(|f| f["plans"].as_array().cloned().unwrap_or_default())
        .filter_map(|p| {
            Some((
                p["productId"].as_str()?.to_owned(),
                p["hourlyCents"].as_f64()?,
            ))
        })
        .collect())
}

/// The cheapest plan of hourly `family` the catalogue offers (for a VPS,
/// one to run an app on), or the one asked for.
pub(super) async fn plan(api: &Api, family: &str, asked: Option<&str>) -> Result<Plan, CliError> {
    let plans = catalog_plans(api, family).await?;
    if let Some(id) = asked {
        let (id, cents) = plans.into_iter().find(|(p, _)| p == id).ok_or_else(|| {
            failed(t!(
                "worker_vps.plan.not_offered",
                id,
                family = family_said(family)
            ))
        })?;
        let name = product_name(api, &id).await.unwrap_or_else(|| id.clone());
        return Ok(Plan { id, cents, name });
    }
    let mut offered = Vec::new();
    for (id, cents) in plans {
        let name = product_name(api, &id).await;
        // The VPS family also sells add-ons, such as the monitoring VPS,
        // which are not servers to run an app on: they are known by their
        // names.
        if family == "vps" && name.as_deref().is_none_or(is_add_on) {
            continue;
        }
        let name = name.unwrap_or_else(|| id.clone());
        offered.push(Plan { id, cents, name });
    }
    offered
        .into_iter()
        .min_by(|a, b| a.cents.total_cmp(&b.cents))
        .ok_or_else(|| failed(t!("worker_vps.plan.none", family = family_said(family))))
}

/// How a plan was chosen, as the line about buying it says.
pub(super) fn how_chosen(asked_plan: Option<&str>) -> String {
    if asked_plan.is_some() {
        t!("worker_vps.plan.as_asked")
    } else {
        t!("worker_vps.plan.cheapest")
    }
}

/// Why user-api did not start a product, as its reply says.
pub(super) fn reason(started: &Value) -> String {
    started["message"]
        .as_str()
        .or_else(|| started["error"].as_str())
        .map_or_else(|| t!("worker_vps.no_reason"), ToOwned::to_owned)
}

/// Whether a product of the VPS family is an add-on rather than a server.
pub(super) fn is_add_on(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("monitoring") || lower.contains("grafana")
}
