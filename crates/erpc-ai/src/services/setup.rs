// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, AuthClient, Map, PLAN_NAMES, SPEC_CHARS, SecretString, Value, account, arg, cut,
    json, pick, read,
};

/// The plan families whose prices `plan_prices` gives.
pub(crate) const PLAN_FAMILIES: &[&str] = &[
    "erpc_plan",
    "unlimited_rpc",
    "dedicated_rpc",
    "grpc",
    "dedicated_grpc",
    "shreds",
    "bundle",
    "storage",
    "slv_ai_plan",
    "vps",
    "bare_metal",
];

/// The prices of one family of plans, with their names.
pub(crate) async fn plan_prices(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let family = arg(input, "family").unwrap_or_default();
    if !PLAN_FAMILIES.contains(&family) {
        return Err(format!(
            "family must be one of {}",
            PLAN_FAMILIES.join(", ")
        ));
    }
    let catalog = read(client, token, account::PLAN_CATALOG_URL).await?;
    let plans: Vec<&Value> = catalog
        .get("plans")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| p.get("productFamily").and_then(Value::as_str) == Some(family))
        .collect();
    let mut out = Vec::new();
    for plan in plans.iter().take(PLAN_NAMES) {
        let euros = |field: &str| {
            plan.get(field)
                .and_then(Value::as_f64)
                .map(|cents| cents / 100.0)
        };
        let mut entry = json!({
            "monthlyEur": euros("monthlyPeriodCents"),
            "annualEur": euros("annualPeriodCents"),
        });
        if let Some(id) = plan.get("productId").and_then(Value::as_str) {
            // A name not found is left out, not a reason to give no prices.
            if let Ok(product) =
                account::read_query(client, token, account::PRODUCT_URL, &[("productId", id)]).await
            {
                let product = product.get("message").unwrap_or(&product);
                entry["name"] = product.get("name").cloned().unwrap_or(Value::Null);
                entry["description"] = json!(cut(
                    product
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    SPEC_CHARS
                ));
            }
        }
        out.push(entry);
    }
    Ok(json!({
        "family": family,
        "plans": out,
        "more": plans.len().saturating_sub(PLAN_NAMES),
    }))
}

/// The fields passed on for each kind of service the account runs. An
/// endpoint is passed on only when [`public_endpoint`] allows it.
pub(super) const SERVICE_FIELDS: &[(&str, &[&str])] = &[
    (
        "vps",
        &[
            // What wait_until_ready, secure_vps and restrict_ssh take, and
            // where the person reaches it: the address and login user. The
            // password never.
            "userVpsId",
            "ip",
            "username",
            "product",
            "price",
            "status",
            "region",
            "startedAt",
            "nextPaymentDue",
            "trialEnd",
        ],
    ),
    (
        "bare_metal",
        &[
            "productName",
            "tags",
            "status",
            "region",
            "cpu",
            "ram",
            "disk",
            "network",
            "startDate",
            "nextPaymentDate",
            "isCanceled",
        ],
    ),
    // What wait_until_ready, extend_gpu and end_hourly_product take, and
    // where the person logs in to it.
    ("gpu", crate::gpu::INSTANCE_FIELDS),
    ("unlimited_rpc", &["productName", "region", "status"]),
    (
        "dedicated_rpc",
        &["productName", "plan", "region", "status", "createdAt"],
    ),
    (
        "grpc",
        &["grpcPlan", "region", "status", "distance", "createdAt"],
    ),
    (
        "dedicated_grpc",
        &[
            "productName",
            "plan",
            "version",
            "region",
            "status",
            "createdAt",
        ],
    ),
    (
        "shreds",
        &["shredsPlan", "region", "status", "distance", "createdAt"],
    ),
    (
        "dedicated_shreds",
        &[
            "name",
            "serverType",
            "blockEngineRegion",
            "status",
            "billingCycle",
            "hourlyCents",
            "assigned",
            "assignedRegion",
        ],
    ),
    (
        "epic_shreds_direct",
        &["status", "billingCycle", "hourlyCents", "createdAt"],
    ),
    ("udp_forwarding", UDP_FIELDS),
    ("udp_forwarding_premium", UDP_FIELDS),
];

/// What is passed on of a UDP Forwarding line: its id (which pointing it
/// takes), where it sends to and the addresses it sends from, and its
/// state. Its Stripe ids and the node's bookkeeping stay out.
pub(super) const UDP_FIELDS: &[&str] = &[
    "id",
    "productName",
    "status",
    "billingCycle",
    "region",
    "destination",
    "sourceIp",
    "sourceIps",
    "lastError",
    "activatedAt",
    "createdAt",
    "suspendedAt",
    "cancelledAt",
];

/// The kind a UDP Forwarding product's lines are listed under:
/// `udp_forwarding`, `udp_forwarding_premium`.
pub(super) fn udp_kind(family: &erpc_api::udp::Family) -> String {
    family.family.replace('-', "_")
}

/// `endpoint`, when it is an ERPC host with nothing after the path that
/// could be a key: no query, no fragment, no user. A dedicated service's
/// endpoint is a bare IP and an Unlimited one can carry its key; neither
/// is passed on.
pub(super) fn public_endpoint(endpoint: &str) -> Option<&str> {
    let rest = ["https://", "wss://", "http://", "ws://"]
        .iter()
        .find_map(|scheme| endpoint.strip_prefix(scheme))?;
    if rest.contains(['?', '#', '@']) {
        return None;
    }
    let host = rest.split(['/', ':']).next()?;
    (host.ends_with(".erpc.global") && !host.starts_with('.')).then_some(endpoint)
}

/// One kind's rows, with the fields it names.
pub(super) fn service_rows(kind: &str, reply: &Value) -> Vec<Value> {
    let fields = SERVICE_FIELDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(&[][..], |(_, f)| *f);
    let rows = [reply.get("data"), reply.get("message")]
        .into_iter()
        .flatten()
        .find_map(Value::as_array);
    rows.into_iter()
        .flatten()
        // user-api lists every GPU the account has had; only one that is
        // being set up, running or stopping is a service it runs.
        .filter(|row| kind != "gpu" || crate::gpu::is_live(row))
        .map(|row| {
            let mut out = pick(row, fields);
            if let Some(endpoint) = row
                .get("endpoint")
                .and_then(Value::as_str)
                .and_then(public_endpoint)
            {
                out["endpoint"] = json!(endpoint);
            }
            if let Some(penalty) = row.get("penalty").filter(|p| !p.is_null()) {
                out["penalty"] = pick(
                    penalty,
                    &["paused", "code", "reason", "stage", "endsAt", "faqUrl"],
                );
            }
            out
        })
        .collect()
}

/// Every service the account runs, by kind. The UDP Forwarding lines come
/// from their products' own lists, whose refusal is user-api's word on the
/// route (it may not open them to erpc's sign-in) and is passed on as such
/// in `refused`, never as a session to sign in again.
pub(crate) async fn my_services(
    client: &AuthClient,
    token: &SecretString,
) -> Result<Value, String> {
    let reads = account::SERVICE_STATUS_URLS
        .iter()
        .map(|(kind, url)| async move { (*kind, read(client, token, url).await) });
    let udp_reads = erpc_api::udp::FAMILIES.iter().map(|family| async move {
        let reply = account::read_udp_forwarding(client, token, family.my_url).await;
        (family, reply)
    });
    let (replies, udp_replies) = futures_util::future::join(
        futures_util::future::join_all(reads),
        futures_util::future::join_all(udp_reads),
    )
    .await;
    let mut services = Map::new();
    let mut unreadable: Vec<String> = Vec::new();
    for (kind, reply) in replies {
        match reply {
            Ok(reply) => {
                let rows = service_rows(kind, &reply);
                if !rows.is_empty() {
                    services.insert(kind.to_owned(), Value::Array(rows));
                }
            }
            Err(_) => unreadable.push(kind.to_owned()),
        }
    }
    if services.is_empty() && unreadable.len() == account::SERVICE_STATUS_URLS.len() {
        return Err("user-api did not answer for any service".to_owned());
    }
    let refused = udp_services(udp_replies, &mut services, &mut unreadable);
    Ok(json!({
        "services": services,
        "none": services.is_empty(),
        "unreadable": unreadable,
        "refused": refused,
    }))
}

/// The UDP Forwarding lines in `replies`, one product's each, into
/// `services`; a list user-api would not give into what is returned, in
/// its words, and one that got no answer into `unreadable`.
pub(super) fn udp_services(
    replies: Vec<(&erpc_api::udp::Family, Result<Value, ApiError>)>,
    services: &mut Map<String, Value>,
    unreadable: &mut Vec<String>,
) -> Map<String, Value> {
    let mut refused = Map::new();
    for (family, reply) in replies {
        let kind = udp_kind(family);
        match reply {
            Ok(reply) => {
                let rows = service_rows(&kind, &reply);
                if !rows.is_empty() {
                    services.insert(kind, Value::Array(rows));
                }
            }
            Err(e @ (ApiError::Refused { .. } | ApiError::Status(_))) => {
                refused.insert(kind, json!(e.to_string()));
            }
            Err(_) => unreadable.push(kind),
        }
    }
    refused
}
