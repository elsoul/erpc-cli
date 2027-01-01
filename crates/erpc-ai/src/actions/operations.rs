// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, Confirm, Confirmation, NO_ONE_TO_ASK, SecretString, Value, account, credit,
    end_question, hourly, json, outcome, pick, t,
};

/// `end_hourly_product`: ends one of the account's hourly products, after
/// the person says yes.
///
/// # Errors
///
/// A message saying what user-api or the person refused, for the caller to show.
pub async fn end_hourly_product(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
) -> Result<Value, String> {
    let product_type = input
        .get("productType")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let user_product_id = input
        .get("userProductId")
        .and_then(Value::as_i64)
        .ok_or("userProductId is the number credit_balance gives for the product")?;
    let family = hourly::for_product_type(product_type)
        .ok_or_else(|| format!("erpc cannot end a product of type {product_type:?}"))?;
    let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;

    // The product as the account has it now, not as the model remembers it.
    let credit = credit(client, token).await?;
    let row = credit
        .hourly
        .iter()
        .find(|r| {
            r.get("productType").and_then(Value::as_str) == Some(product_type)
                && r.get("userProductId").and_then(Value::as_i64) == Some(user_product_id)
        })
        .ok_or_else(|| format!("the account has no hourly {product_type} {user_product_id}"))?;
    if row.get("endHourlyEligible").and_then(Value::as_bool) == Some(false) {
        let why = row
            .get("endHourlyBlockedReason")
            .and_then(Value::as_str)
            .unwrap_or("not endable now");
        return Err(format!("it cannot be ended now: {why}"));
    }
    let product = row
        .get("productName")
        .and_then(Value::as_str)
        .unwrap_or(product_type)
        .to_owned();
    let cents = row
        .get("hourlyCents")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let ask = end_question(family.name, &product, product_type, user_product_id, cents);
    if !confirm.confirm(&ask).await {
        return Err("the user said no; nothing was ended".to_owned());
    }
    let reply = hourly::end(client, token, family, &json!(user_product_id))
        .await
        .map_err(|e| format!("the end was not sent: {e}"))?;
    let mut out = outcome(&reply, &format!("end {product}"));
    if family.name == "gpu" && out["done"] == json!(true) {
        out["next"] = json!(
            "Tell the user the end has begun and that the GPU's disk is deleted with it. Do not \
             suggest buying more Credit unless the user asks."
        );
    }
    Ok(out)
}

/// Where a UDP Forwarding line is to send: the server's public IPv4
/// address and a UDP port of its own.
pub(super) fn udp_destination(given: &str) -> Result<std::net::SocketAddrV4, String> {
    given
        .trim()
        .parse::<std::net::SocketAddrV4>()
        .ok()
        .filter(|address| {
            address.port() != 0 && erpc_api::udp::is_public_destination(*address.ip())
        })
        .ok_or_else(|| {
            "destination is the server's public IPv4 address and a UDP port, written \
             address:port (10001 unless the app says otherwise); an address of a private, shared, \
             documentation or other special-purpose range is refused"
                .to_owned()
        })
}

/// A UDP Forwarding list user-api did not give, as the model is told: its
/// refusal in its own words (it refuses a route it does not open to erpc's
/// sign-in, and signing in again changes nothing), or that it did not
/// answer.
pub(super) fn udp_unread(family: &erpc_api::udp::Family, error: &erpc_api::ApiError) -> String {
    use erpc_api::ApiError;
    match error {
        ApiError::Refused { .. } | ApiError::Status(_) => format!(
            "user-api refused to list the account's {} lines: {error}. Signing in again does \
             not change this; the dashboard points the line",
            family.name
        ),
        other => format!("user-api did not answer: {other}"),
    }
}

/// Line `id` and its product, from the account's lists: Standard's first,
/// then Premium's.
pub(super) async fn udp_line(
    client: &AuthClient,
    token: &SecretString,
    id: i64,
) -> Result<(&'static erpc_api::udp::Family, Value), String> {
    let wanted = id.to_string();
    for family in &erpc_api::udp::FAMILIES {
        let reply = account::read_udp_forwarding(client, token, family.my_url)
            .await
            .map_err(|e| udp_unread(family, &e))?;
        let rows = erpc_api::udp::rows(&reply)
            .ok_or_else(|| format!("user-api gave no list of the {} lines", family.name))?;
        if let Some(row) = rows
            .iter()
            .find(|row| erpc_api::udp::is_row_of(row, &wanted))
        {
            let of = erpc_api::udp::family_of(row).unwrap_or(family);
            return Ok((of, row.clone()));
        }
    }
    Err(format!(
        "the account has no UDP Forwarding line {id}; my_services lists them"
    ))
}

/// What the person is asked before line `id` of `family`, as `row` has it
/// now, is pointed at `destination` from `region`.
pub(super) fn udp_question(
    family: &erpc_api::udp::Family,
    row: &Value,
    id: i64,
    destination: std::net::SocketAddrV4,
    region: &str,
) -> Confirmation {
    let now = match (
        row.get("destination").and_then(Value::as_str),
        row.get("region").and_then(Value::as_str),
    ) {
        (Some(to), Some(from)) if !to.is_empty() => {
            t!("confirm.udp.to", destination = to, region = from)
        }
        (Some(to), None) if !to.is_empty() => to.to_owned(),
        _ => t!("confirm.udp.nowhere"),
    };
    let destination = destination.to_string();
    Confirmation {
        title: t!("confirm.udp.title", name = family.name, id, destination),
        lines: vec![
            (
                t!("confirm.label.sends_to"),
                t!("confirm.udp.to", destination, region),
            ),
            (t!("confirm.label.points_now"), now),
            // The account bills a UDP Forwarding line, of either product,
            // from its purchase: pointing it changes where it sends, not
            // what it costs.
            (
                t!("confirm.label.charged"),
                t!("confirm.udp.charged_already"),
            ),
            (
                t!("confirm.label.note"),
                t!(
                    "confirm.udp.firewall",
                    port = destination.rsplit(':').next().unwrap_or_default()
                ),
            ),
        ],
    }
}

/// What `end_hourly_product` takes, as (properties, required).
pub(crate) fn end_hourly_product_schema() -> (Value, Value) {
    (
        json!({
            "productType": { "type": "string", "description": "hourlyResources[].productType from credit_balance." },
            "userProductId": { "type": "integer", "description": "hourlyResources[].userProductId from credit_balance." },
        }),
        json!(["productType", "userProductId"]),
    )
}

/// What the model is told when user-api did not point a line: the refusal,
/// and whether trying again can help ([`erpc_api::udp::pointing_may_pass_later`]).
pub(super) fn pointing_refused(e: &erpc_api::ApiError, id: i64, to: &str, region: &str) -> String {
    let then = if matches!(e, erpc_api::ApiError::Unauthorized) {
        "The user signs in again (`erpc login`); then it can be tried again"
    } else if erpc_api::udp::pointing_may_pass_later(e) {
        "A change within a minute of the last one, or while user-api applies it, is refused, \
         and a region or user-api itself can be down for a while; try again in a minute"
    } else {
        "This refusal comes back the same however often it is tried: tell the user, and do \
         not try again"
    };
    format!("user-api did not point line {id} at {to} from {region}: {e}. {then}")
}

/// What `point_udp_line` takes, as (properties, required).
pub(crate) fn point_udp_line_schema() -> (Value, Value) {
    (
        json!({
            "subscriptionId": { "type": "integer", "description": "The line's id, from my_services (udp_forwarding or udp_forwarding_premium) or the start's subscriptionId." },
            "destination": { "type": "string", "description": "The server's public IPv4 address and the UDP port the shreds go to, written address:port (10001 unless the app says otherwise). An address of a private, shared, documentation or other special-purpose range is refused." },
            "region": { "type": "string", "enum": erpc_api::udp::regions(), "description": "The region the line sends from: the server's, or the nearest one its product serves (dublin is Premium's only)." },
        }),
        json!(["subscriptionId", "destination", "region"]),
    )
}

/// `point_udp_line`: points one of the account's UDP Forwarding lines at
/// `destination` (a server's public IPv4 address and UDP port), sending
/// from `region`, after the person says yes. It changes no firewall and no
/// erpc.toml: `erpc worker deploy --udp` does both for an app of erpc's.
///
/// # Errors
///
/// A message saying what is wrong with the input, what user-api or the
/// person refused, for the caller to show.
pub(crate) async fn point_udp_line(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
) -> Result<Value, String> {
    let id = input
        .get("subscriptionId")
        .and_then(Value::as_i64)
        .ok_or("subscriptionId is the line's id, as my_services gives it")?;
    let destination = udp_destination(
        input
            .get("destination")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )?;
    let region = input
        .get("region")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;

    // The line as the account has it now, not as the model remembers it.
    let (family, row) = udp_line(client, token, id).await?;
    if let Some(status @ ("cancelled" | "suspended")) = row.get("status").and_then(Value::as_str) {
        return Err(format!(
            "line {id} is {status}: it sends nothing, wherever it points"
        ));
    }
    if !family.regions.contains(&region) {
        return Err(format!(
            "{} sends from {}; not from {region:?}",
            family.name,
            family.regions.join(", ")
        ));
    }
    if !confirm
        .confirm(&udp_question(family, &row, id, destination, region))
        .await
    {
        return Err("the user said no; nothing was changed".to_owned());
    }
    let to = destination.to_string();
    let reply =
        account::set_udp_destination(client, token, family.destination_url, id, region, &to)
            .await
            .map_err(|e| pointing_refused(&e, id, &to, region))?;
    let line = reply.get("subscription").unwrap_or(&reply);
    let mut out = pick(
        line,
        &[
            "status",
            "region",
            "destination",
            "sourceIp",
            "sourceIps",
            "lastError",
        ],
    );
    out["done"] = json!(true);
    out["what"] = json!(format!(
        "point {} line {id} at {to} from {region}",
        family.name
    ));
    out["subscriptionId"] = json!(id);
    out["next"] = json!(format!(
        "Tell the user the line now sends to {to}, and that the server has to let in the \
         addresses it sends from on UDP port {port} (sourceIp or sourceIps in my_services, once \
         ERPC names them); erpc changed no firewall. For an app deployed with erpc worker, \
         `erpc worker deploy --udp` keeps the line and the firewall in step.",
        port = destination.port()
    ));
    Ok(out)
}
