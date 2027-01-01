// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The tools about what ERPC sells and what the account runs: the server
//! catalogue, the servers in stock by region, plan prices, the account's
//! own services, and how each region has been answering.
//!
//! As everywhere in [`crate::tools`], each passes on only the fields it
//! names. The service replies hold root passwords, IP whitelists,
//! endpoints with keys in them and Stripe ids; none of those is named.
//! The addresses that are named: a VPS's own (`ip`, where the person logs
//! in), and a UDP Forwarding line's `destination` (the user's server and
//! port it sends to) and `sourceIp`/`sourceIps` (ERPC's addresses it sends
//! from, which that server's firewall has to let in).

use erpc_api::ApiError;

use erpc_api::account::{self, Server};

use erpc_auth::AuthClient;

use secrecy::SecretString;

use serde_json::{Map, Value, json};

use crate::tools::{pick, read};

/// The regions a stock search may be narrowed to.
pub(crate) const REGIONS: &[&str] = &[
    "amsterdam",
    "frankfurt",
    "london",
    "dublin",
    "stockholm",
    "ny",
    "chicago",
    "saltlakecity",
    "losangeles",
    "tokyo",
    "singapore",
    "hongkong",
    "sydney",
];

/// The most pages of stock read: enough for every server in stock today,
/// and a bound if that grows.
const STOCK_PAGES: usize = 10;

/// The most products named in one answer about plan prices; each name is
/// one more request.
const PLAN_NAMES: usize = 12;

/// The longest spec text passed on for a product.
const SPEC_CHARS: usize = 500;

/// The string `field` of the tool's input.
fn arg<'a>(input: &'a Value, field: &str) -> Option<&'a str> {
    input.get(field).and_then(Value::as_str)
}

/// The server kind the input names.
fn server(input: &Value) -> Result<Server, String> {
    let kind = arg(input, "kind").unwrap_or_default();
    Server::parse(kind).ok_or_else(|| {
        format!("kind must be one of vps, super_vps, premium_vps, bare_metal, not {kind:?}")
    })
}

/// `text`, cut to `max` characters.
fn cut(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

/// The catalogue of one kind of server: names, monthly prices, specs.
pub(crate) async fn server_catalog(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let kind = server(input)?;
    let mut url = kind.catalog_url().to_owned();
    if kind == Server::BareMetal {
        let category = arg(input, "bare_metal_type").unwrap_or("all");
        if !account::BARE_METAL_TYPES.contains(&category) {
            return Err(format!(
                "bare_metal_type must be one of {}",
                account::BARE_METAL_TYPES.join(", ")
            ));
        }
        url = format!("{url}/{category}");
    }
    let reply = read(client, token, &url).await?;
    let products: Vec<Value> = reply
        .get("message")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "name": item.get("product").and_then(Value::as_str).unwrap_or_default().trim(),
                        "monthlyEur": item.get("price"),
                        "spec": cut(item.get("description").and_then(Value::as_str).unwrap_or_default(), SPEC_CHARS),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "kind": kind.name(),
        "prices": "euros per month; paid a year at once, 12 x monthly x 0.7",
        "products": products,
    }))
}

/// The servers of one kind free to be rented now, counted by region and
/// spec.
pub(crate) async fn server_stock(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let kind = server(input)?;
    let region = arg(input, "region");
    if let Some(region) = region
        && !REGIONS.contains(&region)
    {
        return Err(format!("region must be one of {}", REGIONS.join(", ")));
    }
    let fields: &[&str] = if kind == Server::BareMetal {
        &["region", "productId", "cpu", "ram", "disk", "network"]
    } else {
        &["region", "cpu", "ram", "disk", "vpsVersion"]
    };
    // Each spec once, in the order first seen, with how many there are.
    let mut groups: Vec<(Value, u64)> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut complete = false;
    let mut total = None;
    for _ in 0..STOCK_PAGES {
        let mut query: Vec<(&str, &str)> = Vec::new();
        if let Some(region) = region {
            query.push(("region", region));
        }
        if kind == Server::BareMetal {
            query.push(("limit", "100"));
        }
        if let Some(cursor) = cursor.as_deref() {
            query.push(("cursor", cursor));
        }
        let reply = account::read_query(client, token, kind.stock_url(), &query)
            .await
            .map_err(|e| format!("user-api did not answer: {e}"))?;
        total = total.or_else(|| reply.get("totalCount").and_then(Value::as_u64));
        for row in reply
            .get("message")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let mut group = pick(row, fields);
            // VPS memory comes in megabytes, as a string.
            if let Some(mb) = row
                .get("ram")
                .and_then(Value::as_str)
                .and_then(|r| r.parse::<u64>().ok())
                .filter(|_| kind != Server::BareMetal)
            {
                group["ram"] = json!(format!("{} GB", mb / 1024));
            }
            if let Some((_, n)) = groups.iter_mut().find(|(g, _)| *g == group) {
                *n += 1;
            } else {
                groups.push((group, 1));
            }
        }
        cursor = reply.get("nextCursor").and_then(|c| match c {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        });
        let more = reply.get("hasMore").and_then(Value::as_bool) == Some(true);
        if !more || cursor.is_none() {
            complete = true;
            break;
        }
    }
    let mut groups = with_product_names(client, token, groups).await;
    groups.sort_by_key(|g| g["region"].to_string());
    let mut out = json!({
        "kind": kind.name(),
        "region": region,
        "inStock": groups,
        "complete": complete,
    });
    if let Some(total) = total {
        out["totalAvailable"] = json!(total);
    }
    Ok(out)
}

/// Stock groups with their counts, each bare metal one with its product's
/// name in place of its id.
///
/// Bare metal stock names its product by id only: the name is looked up,
/// once per product, so the model does not have to guess it from the spec.
/// The id itself is not passed on.
async fn with_product_names(
    client: &AuthClient,
    token: &SecretString,
    groups: Vec<(Value, u64)>,
) -> Vec<Value> {
    let mut names: Vec<(String, Value)> = Vec::new();
    for (group, _) in &groups {
        if let Some(id) = group.get("productId").and_then(Value::as_str)
            && !names.iter().any(|(known, _)| known == id)
        {
            let name =
                account::read_query(client, token, account::PRODUCT_URL, &[("productId", id)])
                    .await
                    .ok()
                    .and_then(|p| p.get("message").unwrap_or(&p).get("name").cloned())
                    .unwrap_or(Value::Null);
            names.push((id.to_owned(), name));
        }
    }
    groups
        .into_iter()
        .map(|(mut group, n)| {
            if let Some(Value::String(id)) =
                group.as_object_mut().and_then(|g| g.remove("productId"))
            {
                group["product"] = names
                    .iter()
                    .find(|(known, _)| *known == id)
                    .map_or(Value::Null, |(_, name)| name.clone());
            }
            group["available"] = json!(n);
            group
        })
        .collect()
}

mod operations;
mod setup;

pub(crate) use operations::service_health;
pub(crate) use setup::{PLAN_FAMILIES, my_services, plan_prices};
#[cfg(test)]
use setup::{SERVICE_FIELDS, public_endpoint, service_rows, udp_services};

#[cfg(test)]
mod tests {
    use serde_json::json;

    /// What `my_services` makes of each UDP Forwarding list: a line with
    /// what pointing it takes and nothing of Stripe's; a refusal in
    /// user-api's words, never as a session to sign in again; silence as
    /// a list it could not read.
    #[test]
    fn udp_forwarding_lines_are_listed_by_product_and_a_refusal_is_user_apis_word() {
        use erpc_api::ApiError;
        use erpc_api::udp::FAMILIES;
        let standard = json!({ "success": true, "data": [{
            "id": 42, "productKey": "one_hop_direct", "productName": "UDP Forwarding Standard",
            "status": "active", "billingCycle": "hourly", "region": "tokyo",
            "destination": "203.0.113.10:10001", "sourceIp": "198.51.100.20",
            "priceId": "price_x", "subscriptionItemId": "si_x", "revision": 3,
        }] });
        let refusal = erpc_api::account::udp_forwarding_reply(
            403,
            r#"{"message":"this route is not open to erpc-cli","code":"ROUTE_NOT_ALLOWED"}"#,
        )
        .expect_err("refused");
        let mut services = serde_json::Map::new();
        let mut unreadable = vec!["grpc".to_owned()];
        let refused = super::udp_services(
            vec![(&FAMILIES[0], Ok(standard)), (&FAMILIES[1], Err(refusal))],
            &mut services,
            &mut unreadable,
        );
        let line = &services["udp_forwarding"][0];
        assert_eq!(line["id"], json!(42));
        assert_eq!(line["destination"], json!("203.0.113.10:10001"));
        assert_eq!(line["sourceIp"], json!("198.51.100.20"));
        for stripe in ["priceId", "subscriptionItemId", "revision", "productKey"] {
            assert!(line.get(stripe).is_none(), "{stripe}");
        }
        let said = refused["udp_forwarding_premium"].as_str().expect("words");
        assert!(
            said.contains("not open to erpc-cli") && !said.contains("erpc login"),
            "{said}"
        );
        assert_eq!(unreadable, ["grpc"]);
        // An empty list is no service; no answer is a list not read.
        let mut services = serde_json::Map::new();
        let none = super::udp_services(
            vec![
                (&FAMILIES[0], Ok(json!({ "data": [] }))),
                (
                    &FAMILIES[1],
                    Err(ApiError::Malformed("not JSON".to_owned())),
                ),
            ],
            &mut services,
            &mut unreadable,
        );
        assert!(services.is_empty() && none.is_empty());
        assert_eq!(unreadable, ["grpc", "udp_forwarding_premium"]);
    }

    #[test]
    fn only_an_erpc_host_with_nothing_after_the_path_is_passed_on() {
        // Built, not written out: the endpoint gate reads literals, and
        // most of these are the kind it is there to refuse.
        let url = |scheme: &str, rest: &str| format!("{scheme}://{rest}");
        for endpoint in [
            url("https", "edge.erpc.global"),
            url("http", "edge.erpc.global:10000"),
            url("wss", "edge.erpc.global/ws"),
        ] {
            assert_eq!(super::public_endpoint(&endpoint), Some(endpoint.as_str()));
        }
        for endpoint in [
            url("https", "edge.erpc.global?api-key=k"),
            url("http", "203.0.113.5:7211"),
            url("https", "user:pw@edge.erpc.global"),
            url("https", "edge.erpc.global.evil.example/x"),
            url("https", "edge.erpc.global#k"),
            "edge.erpc.global".to_owned(),
            url("https", ".erpc.global"),
        ] {
            assert_eq!(super::public_endpoint(&endpoint), None, "{endpoint}");
        }
    }

    #[test]
    fn a_gpu_is_listed_while_it_is_the_accounts_and_without_the_machine_under_it() {
        let reply = json!({ "success": true, "totalCount": 2, "data": [
            { "userGpuInstanceId": 100, "status": "terminated", "tier": "l4_24gb" },
            { "userGpuInstanceId": 101, "status": "active", "tier": "l4_24gb",
              "region": "europe", "provisioningModel": "spot", "priceId": "price_1",
              "hourlyCents": 78, "spentEurCents": 78, "maxBudgetEurCents": 156,
              "expiresAt": "2026-12-11T12:00:00.000Z", "machineName": "vm-1",
              "remainingSeconds": 3000, "publicIp": "203.0.113.20", "sshUser": "erpc",
              "sshHost": "erpc@203.0.113.20" },
        ]});
        let rows = super::service_rows("gpu", &reply);
        // One that has ended is no longer a service the account runs.
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["userGpuInstanceId"], 101,
            "the id the GPU tools take"
        );
        assert_eq!(rows[0]["sshHost"], "erpc@203.0.113.20");
        assert_eq!(rows[0]["expiresAt"], "2026-12-11T12:00:00.000Z");
        assert_eq!(rows[0]["maxBudgetEurCents"], 156);
        let text = serde_json::to_string(&rows).expect("json");
        for hidden in ["price_1", "machineName", "vm-1"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }

    #[test]
    fn a_server_passes_on_its_terms_and_address_and_never_its_password() {
        let reply = json!({ "success": true, "data": [{
            "userVpsId": 7, "subscriptionItemId": "si_1", "priceId": "price_1",
            "product": "EPYC VPS+", "price": 78, "status": "on", "region": "tokyo",
            "ip": "203.0.113.9", "username": "solv", "password": "hunter2",
        }]});
        let rows = super::service_rows("vps", &reply);
        let text = serde_json::to_string(&rows).expect("json");
        assert_eq!(rows[0]["product"], "EPYC VPS+");
        assert_eq!(rows[0]["region"], "tokyo");
        assert_eq!(rows[0]["userVpsId"], 7, "the id the server tools take");
        assert_eq!(rows[0]["ip"], "203.0.113.9", "the person asks where it is");
        assert_eq!(rows[0]["username"], "solv");
        for hidden in ["hunter2", "si_1", "price_1"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }

    #[test]
    fn an_unlimited_endpoint_with_its_key_is_left_out() {
        let reply = json!({ "data": [{
            "productName": "UserUnlimited Pro", "status": "active", "region": "frankfurt",
            "endpoint": "https://edge.erpc.global?api-key=secret", "whitelistIps": ["198.51.100.1"],
        }]});
        let rows = super::service_rows("unlimited_rpc", &reply);
        let text = serde_json::to_string(&rows).expect("json");
        assert!(
            !text.contains("secret") && !text.contains("198.51.100.1"),
            "{text}"
        );
        assert_eq!(rows[0]["productName"], "UserUnlimited Pro");
    }

    #[test]
    fn every_service_kind_has_its_fields() {
        for (kind, _) in erpc_api::account::SERVICE_STATUS_URLS {
            assert!(
                super::SERVICE_FIELDS.iter().any(|(k, _)| k == kind),
                "{kind}"
            );
        }
    }
}
