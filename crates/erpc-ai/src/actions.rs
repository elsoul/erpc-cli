// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The tools that change the account: starting an hourly product paid from
//! ERPC Credit, and ending one. Each asks the person first through
//! [`Confirm`], with the price and the balance as user-api gives them, and
//! sends nothing without a yes. The read that goes with them, the hourly
//! catalogue, is here too.

use erpc_api::{account, hourly};
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::{Map, Value, json};

use crate::confirm::{Confirm, Confirmation};
use crate::i18n::{t, tn};
use crate::starts::OpenStarts;
use crate::tools::{pick, read};

/// Euros from cents, as a person reads them: `€0.14`.
fn euros(cents: f64) -> String {
    format!("€{:.2}", cents / 100.0)
}

/// A product's name, by its id; `None` when user-api does not say.
async fn product_name(client: &AuthClient, token: &SecretString, id: &str) -> Option<String> {
    let product = account::read_query(client, token, account::PRODUCT_URL, &[("productId", id)])
        .await
        .ok()?;
    product
        .get("message")
        .unwrap_or(&product)
        .get("name")
        .and_then(Value::as_str)
        .map(|n| n.trim().to_owned())
}

/// The catalogue's entry for `family`.
fn catalog_family<'a>(catalog: &'a Value, family: &str) -> Option<&'a Value> {
    catalog
        .get("families")
        .and_then(Value::as_array)?
        .iter()
        .find(|f| f.get("family").and_then(Value::as_str) == Some(family))
}

fn plans(entry: &Value) -> &[Value] {
    entry
        .get("plans")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// `hourly_catalog`: what can be started hourly, with its price per hour
/// and the fields each family's start takes. With a family, its products'
/// names too.
pub(crate) async fn hourly_catalog(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let catalog = read(client, token, hourly::CATALOG_URL).await?;
    let only = input.get("family").and_then(Value::as_str);
    if let Some(name) = only
        && hourly::find(name).is_none()
    {
        return Err(format!("there is no hourly family {name}"));
    }
    let mut families = Vec::new();
    for entry in catalog
        .get("families")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = entry.get("family").and_then(Value::as_str) else {
            continue;
        };
        if only.is_some_and(|o| o != name) {
            continue;
        }
        let Some(family) = hourly::find(name) else {
            // A family this version does not know how to start.
            continue;
        };
        let gpu = family.name == "gpu";
        let mut out_plans = Vec::new();
        for plan in plans(entry) {
            if gpu {
                out_plans.push(crate::gpu::catalog_plan(plan));
                continue;
            }
            let mut p = pick(plan, &["productId", "tier"]);
            if let Some(cents) = plan.get("hourlyCents").and_then(Value::as_f64) {
                p["eurPerHour"] = json!(cents / 100.0);
            }
            if only.is_some()
                && let Some(id) = plan.get("productId").and_then(Value::as_str)
            {
                p["name"] = json!(product_name(client, token, id).await);
            }
            out_plans.push(p);
        }
        let mut out = json!({
            "family": name,
            "requiredFields": family.required,
            "optionalFields": family.optional,
            "plans": out_plans,
        });
        if gpu {
            out["note"] = json!(crate::gpu::START_NOTE);
        } else if family.name == "geyser-grpc" {
            out["note"] = json!(DEDICATED_GRPC_NOTE);
        }
        families.push(out);
    }
    Ok(json!({ "families": families }))
}

/// What a Dedicated gRPC start takes besides its plan and region. One way to
/// write the address: the same start is known by its fields as they are
/// written ([`crate::starts`]), so a second way would be another purchase.
const DEDICATED_GRPC_NOTE: &str = "whitelistIp is the one IPv4 address allowed to reach the server \
     at first, written without a prefix length: the public address the user's application connects \
     from, which only the user knows. More addresses are added in the ERPC dashboard once it runs. \
     Billing starts once the address is in place, not at the start";

/// The balance and what is drawing on it now, from the credit snapshot.
struct Credit {
    balance_cents: f64,
    burn_cents_per_hour: f64,
    hourly: Vec<Value>,
}

async fn credit(client: &AuthClient, token: &SecretString) -> Result<Credit, String> {
    let snapshot = read(client, token, account::CREDIT_SNAPSHOT_URL).await?;
    let m = snapshot.get("message").unwrap_or(&Value::Null);
    let number = |v: Option<&Value>| v.and_then(Value::as_f64).unwrap_or(0.0);
    Ok(Credit {
        balance_cents: number(m.get("balance").and_then(|b| b.get("balanceCents"))),
        burn_cents_per_hour: number(m.get("burnRateCentsPerHour")),
        hourly: m
            .get("hourlyResources")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    })
}

/// A random purchase key: the `idempotency-key` of one start. user-api
/// takes the same key sent again as the same purchase, so a start that got
/// no answer is retried with its key and never with a new one.
///
/// # Errors
///
/// A message when the system gives no randomness.
pub fn purchase_key() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("no randomness for the purchase key: {e}"))?;
    Ok(bytes.iter().fold(String::with_capacity(32), |mut out, b| {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    }))
}

/// Why a start came back with no reply from user-api to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// Nothing was started: refused here or by the person, never sent, or
    /// refused by user-api before it did anything.
    NotStarted(String),
    /// The request left, or may have, and no answer came back: the product
    /// may or may not have been started. Only the same key sent again is
    /// safe; a new one could buy a second.
    Unanswered(String),
}

impl core::fmt::Display for StartError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotStarted(why) => f.write_str(why),
            Self::Unanswered(why) => write!(
                f,
                "the start may or may not have gone through: {why}. See what the account is \
                 charged for by the hour before starting it again: a second start could buy a \
                 second one"
            ),
        }
    }
}

impl From<String> for StartError {
    fn from(why: String) -> Self {
        Self::NotStarted(why)
    }
}

impl From<&str> for StartError {
    fn from(why: &str) -> Self {
        Self::NotStarted(why.to_owned())
    }
}

/// What a start that returned no reply says of the purchase. A refused
/// session and a request that was never sent started nothing; anything
/// else (a timeout, a connection that broke) may have reached user-api.
fn unanswered(e: &erpc_api::ApiError) -> StartError {
    use erpc_api::ApiError;
    match e {
        ApiError::Unauthorized => StartError::NotStarted(format!("the start was refused: {e}")),
        ApiError::Http(erpc_auth::HttpError::Allowlist(_)) | ApiError::Malformed(_) => {
            StartError::NotStarted(format!("the start was not sent: {e}"))
        }
        _ => StartError::Unanswered(format!("no answer came back ({e})")),
    }
}

pub(crate) const NO_ONE_TO_ASK: &str = "this changes what the account pays for, and only the person at the \
     terminal can say yes to that; erpc ai without a terminal (-m in a script, --json) cannot. \
     Tell the user to ask in `erpc ai` at a terminal";

/// What user-api answered, for the model: whether it worked, its words and
/// the id of what it started, without Stripe's ids.
fn outcome(reply: &hourly::Reply, done: &str) -> Value {
    let body = &reply.body;
    let mut out = pick(
        body,
        &[
            "success",
            "message",
            "code",
            "replayed",
            "alreadyRunning",
            "provisioningPending",
            "registerWarning",
            "assignWarning",
            "partialWarning",
        ],
    );
    if let Some(fields) = body.as_object() {
        for (key, value) in fields {
            // `userGrpcIds`, `userShredsIds`: a bundle of several rows.
            if (key.ends_with("Id") || key.ends_with("Ids"))
                && !key.starts_with("stripe")
                && !key.contains("Subscription")
                && key != "workflowId"
            {
                out[key] = value.clone();
            }
        }
    }
    // A GPU's start and end answer with the GPU as `instance`, whose
    // `userGpuInstanceId` is what waiting for it, adding to its time and
    // ending it take.
    if let Some(instance) = crate::gpu::instance_of(body) {
        if let Some(id) = instance.get("userGpuInstanceId") {
            out["userGpuInstanceId"] = id.clone();
        }
        out["gpu"] = instance;
    }
    // A UDP Forwarding start answers with the line as `subscription`, whose
    // `id` is what its end route and its `my` list know it by.
    if let Some(id) = body.get("subscription").and_then(|s| s.get("id"))
        && !id.is_null()
    {
        out["subscriptionId"] = id.clone();
    }
    out["httpStatus"] = json!(reply.status);
    out["done"] = json!(
        (200..300).contains(&reply.status)
            && body.get("success").and_then(Value::as_bool) != Some(false)
    );
    out["what"] = json!(done);
    out
}

/// `start_hourly_product`: starts one, after the person says yes, with the
/// purchase key `starts` gives: a new one, or that of an earlier request for
/// the same whose outcome is not known. The key never comes from `input`,
/// which a model writes.
///
/// # Errors
///
/// A message saying what user-api or the person refused, or that the
/// start got no answer and may have gone through, for the caller to show.
pub async fn start_hourly_product(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
    starts: &OpenStarts,
) -> Result<Value, String> {
    starts
        .start(input, async |key| {
            start_hourly_product_with_key(client, token, input, confirm, key).await
        })
        .await
}

/// [`start_hourly_product`] with the purchase key its caller gives: `key`
/// is called once, after the person's yes and right before the request, so
/// a caller that keeps a record puts the key on it then and sends the same
/// one when it carries on with a start that got no answer.
///
/// # Errors
///
/// [`StartError::NotStarted`] with what user-api, the person or `key`
/// refused; [`StartError::Unanswered`] when the request may have reached
/// user-api and no answer came back.
pub async fn start_hourly_product_with_key(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
    key: impl FnOnce() -> Result<String, String>,
) -> Result<Value, StartError> {
    let name = input
        .get("family")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let family = hourly::find(name).ok_or_else(|| format!("there is no hourly family {name:?}"))?;
    let empty = Map::new();
    let fields = input
        .get("fields")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let body = family.start_body(fields)?;
    let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;

    // The price is the catalogue's, never the model's.
    let catalog = read(client, token, hourly::CATALOG_URL).await?;
    let entry = catalog_family(&catalog, family.name)
        .ok_or_else(|| format!("{} is not offered hourly now", family.name))?;
    // A GPU is priced by its tier, region and Spot or on demand, and has a
    // question of its own: how long it runs and the most it may cost.
    let gpu = (family.name == "gpu")
        .then(|| crate::gpu::Start::read(plans(entry), fields))
        .transpose()?;
    let plan = match &gpu {
        Some(start) => start.plan,
        None => plan_of(family, entry, fields)?,
    };
    let hourly_cents = plan
        .get("hourlyCents")
        .and_then(Value::as_f64)
        .ok_or("the catalogue gives no price for it")?;
    let id = plan
        .get("productId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let product = match &gpu {
        Some(start) => start.product(),
        None => product_name(client, token, id)
            .await
            .unwrap_or_else(|| id.to_owned()),
    };
    let credit = credit(client, token).await?;
    let ask = start_question(&product, gpu.as_ref(), fields, hourly_cents, &credit);
    if !confirm.confirm(&ask).await {
        return Err("the user said no; nothing was started".into());
    }
    // A GPU is sent the budget the person was just shown.
    let body = match &gpu {
        Some(start) => start.body(body),
        None => body,
    };
    let key = key()?;
    let reply = hourly::start(client, token, family, &body, &key)
        .await
        .map_err(|e| unanswered(&e))?;
    let mut out = outcome(&reply, &format!("start {product}"));
    if let Some(next) = after_start(family.name, &out) {
        out["next"] = json!(next);
    }
    Ok(out)
}

/// What the model does after a start that went through. An answer that is
/// what an earlier request started is told as that: nothing new was.
fn after_start(family: &str, out: &Value) -> Option<&'static str> {
    if out["done"] != json!(true) {
        return None;
    }
    let vps = family == "vps" && out.get("userVpsId").is_some();
    let gpu = family == "gpu" && out.get("userGpuInstanceId").is_some();
    if out["alreadyRunning"] == json!(true) {
        return Some(
            "The plan was running already: nothing was started or charged now. Tell the user so.",
        );
    }
    if out["replayed"] == json!(true) {
        return Some(if vps || gpu {
            "Nothing new was started now: an earlier request for this start had gone through, and \
             this is what it started. Tell the user so, and call wait_until_ready with its id to \
             see whether it is ready. If they want one more besides it, call start_hourly_product \
             again: that is a new purchase."
        } else {
            "Nothing new was started now: an earlier request for this start had gone through, and \
             this is what it started. Tell the user so. If they want one more besides it, call \
             start_hourly_product again: that is a new purchase."
        });
    }
    if vps {
        return Some(
            "Tell the user it was started and that you are waiting for it to be ready, \
             then call wait_until_ready with family vps and this userVpsId.",
        );
    }
    gpu.then_some(
        "Tell the user it was started and that you are waiting for it to be ready (it \
         is not charged until it is), then call wait_until_ready with family gpu and \
         this userGpuInstanceId.",
    )
}

/// The catalogue's plan for a start: the one `fields` name by `productId`,
/// or the family's only one.
fn plan_of<'a>(
    family: &hourly::Family,
    entry: &'a Value,
    fields: &Map<String, Value>,
) -> Result<&'a Value, String> {
    match fields.get("productId").and_then(Value::as_str) {
        Some(id) => plans(entry)
            .iter()
            .find(|p| p.get("productId").and_then(Value::as_str) == Some(id))
            .ok_or_else(|| {
                format!(
                    "{id} is not a {} product open for sale; see hourly_catalog",
                    family.name
                )
            }),
        None => match plans(entry) {
            [only] => Ok(only),
            _ => Err(format!("{} needs productId", family.name)),
        },
    }
}

/// What the person is asked before a start: the product, what it costs and
/// what it was asked with, then the balance and how long it lasts with
/// this product running too.
fn start_question(
    product: &str,
    gpu: Option<&crate::gpu::Start<'_>>,
    fields: &Map<String, Value>,
    hourly_cents: f64,
    credit: &Credit,
) -> Confirmation {
    let burn_after = credit.burn_cents_per_hour + hourly_cents;
    let hours = if burn_after > 0.0 {
        credit.balance_cents / burn_after
    } else {
        0.0
    };
    let mut lines = vec![(t!("confirm.label.product"), product.to_owned())];
    if let Some(start) = gpu {
        lines.extend(start.lines());
    } else {
        lines.push((
            t!("confirm.label.price"),
            t!(
                "confirm.start.price",
                hourly = euros(hourly_cents),
                daily = euros(hourly_cents * 24.0)
            ),
        ));
        for (key, value) in fields {
            if key != "productId" {
                let shown = value
                    .as_str()
                    .map_or_else(|| value.to_string(), ToOwned::to_owned);
                lines.push((t!("confirm.label.setting"), format!("{key} = {shown}")));
            }
        }
    }
    lines.push((t!("confirm.label.credit"), euros(credit.balance_cents)));
    lines.push((
        t!("confirm.label.lasts"),
        t!(
            "confirm.start.lasts",
            hours = format!("{hours:.0}"),
            rate = euros(burn_after)
        ),
    ));
    Confirmation {
        title: match gpu {
            Some(start) => start.title(product),
            None => t!("confirm.start.title", product),
        },
        lines,
    }
}

/// What the person is asked before an hourly product is ended.
fn end_question(
    family: &str,
    product: &str,
    product_type: &str,
    user_product_id: i64,
    cents: f64,
) -> Confirmation {
    let mut lines = vec![
        (
            t!("confirm.label.product"),
            format!("{product} ({product_type} {user_product_id})"),
        ),
        (
            t!("confirm.label.price_now"),
            t!("confirm.end.price", hourly = euros(cents)),
        ),
    ];
    if family == "gpu" {
        // What is on a GPU's disk goes with it.
        lines.push((t!("confirm.label.note"), t!("confirm.gpu.disk")));
        // An hour is taken at its start, and the first one when the GPU is
        // ready. The row can be a minute old, so the line is true of a GPU
        // that runs and of one still being set up.
        lines.push((t!("confirm.label.note"), t!("confirm.gpu.end_hour")));
    }
    Confirmation {
        title: t!("confirm.end.title", product),
        lines,
    }
}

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
fn udp_destination(given: &str) -> Result<std::net::SocketAddrV4, String> {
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
fn udp_unread(family: &erpc_api::udp::Family, error: &erpc_api::ApiError) -> String {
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
async fn udp_line(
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
fn udp_question(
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
fn pointing_refused(e: &erpc_api::ApiError, id: i64, to: &str, region: &str) -> String {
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

/// A random version 4 UUID, for a session's client request id.
fn uuid_v4() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("no randomness for the request id: {e}"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = erpc_wallet::evm::hex(&b);
    let h = &h[2..];
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The transfer a ready session asks to be signed, refused unless it is
/// EURC on Base with the domain erpc knows.
fn transfer_of(
    session: &Value,
) -> Result<(erpc_wallet::eurc::TransferAuthorization, u128), String> {
    use erpc_wallet::eurc::{self, TransferAuthorization, parse_bytes32, parse_decimal};
    use erpc_wallet::evm::Address;
    let s = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_owned();
    let typed = session
        .get("typedData")
        .ok_or("the session has no transfer to sign")?;
    let domain = typed.get("domain").unwrap_or(&Value::Null);
    let contract = s(domain.get("verifyingContract")).to_lowercase();
    if s(domain.get("name")) != eurc::DOMAIN_NAME
        || s(domain.get("version")) != eurc::DOMAIN_VERSION
        || domain.get("chainId").and_then(Value::as_u64) != Some(eurc::CHAIN_ID)
        || contract != eurc::EURC_CONTRACT
        || s(typed.get("primaryType")) != "TransferWithAuthorization"
    {
        return Err(
            "the session asks for something other than a EURC transfer on Base; nothing was signed"
                .to_owned(),
        );
    }
    let m = typed.get("message").unwrap_or(&Value::Null);
    let err = |e: erpc_wallet::evm::WalletError| e.to_string();
    let transfer = TransferAuthorization {
        from: Address::parse(&s(m.get("from"))).map_err(err)?,
        to: Address::parse(&s(m.get("to"))).map_err(err)?,
        value: parse_decimal(&s(m.get("value"))).map_err(err)?,
        valid_after: u64::try_from(parse_decimal(&s(m.get("validAfter"))).map_err(err)?)
            .map_err(|_| "validAfter is out of range")?,
        valid_before: u64::try_from(parse_decimal(&s(m.get("validBefore"))).map_err(err)?)
            .map_err(|_| "validBefore is out of range")?,
        nonce: parse_bytes32(&s(m.get("nonce"))).map_err(err)?,
    };
    let quoted = parse_decimal(&s(session
        .get("quote")
        .and_then(|q| q.get("totalEurcAtomic"))))
    .map_err(err)?;
    Ok((transfer, quoted))
}

/// `create_credit_wallet`: sets up the one wallet top-ups pay from. The
/// configured one stays; else the one erpc made before is found in
/// 1Password and used; only when there is none is a new one made, its key
/// going only to 1Password. Each step that sets one up asks the person
/// first; the model gets the address.
pub(crate) async fn create_credit_wallet(
    input: &Value,
    confirm: Option<&dyn Confirm>,
    wallet: Option<&dyn crate::confirm::CreditWallet>,
) -> Result<Value, String> {
    let wallet = wallet.ok_or("this erpc cannot make a wallet")?;
    if let Ok(address) = wallet.address() {
        return Ok(json!({
            "done": true,
            "already": true,
            "address": address.to_string(),
            "network": "Base",
            "note": "This is the user's wallet for buying credit; erpc keeps one, never more.",
        }));
    }
    if let Some(why) = wallet.existing() {
        return Err(why);
    }
    let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;
    let allow_ai = input
        .get("allowAi")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let ai_line = if allow_ai {
        t!("confirm.wallet.ai_may_pay")
    } else {
        t!("confirm.wallet.ai_may_not")
    };
    if let Some(found) = wallet.find().await? {
        let ask = Confirmation {
            title: t!("confirm.wallet.found_title"),
            lines: vec![
                (t!("confirm.label.address"), found.address.to_string()),
                (
                    t!("confirm.label.vault"),
                    t!("confirm.wallet.vault", vault = found.vault),
                ),
                ("erpc ai".to_owned(), ai_line),
                (t!("confirm.label.why"), t!("confirm.wallet.one_wallet")),
            ],
        };
        if !confirm.confirm(&ask).await {
            return Err("the user said no; nothing was set up".to_owned());
        }
        let address = wallet.adopt(&found, allow_ai).await?;
        return Ok(json!({
            "done": true,
            "found": true,
            "address": address.to_string(),
            "network": "Base",
            "otherWalletItems": found.others,
            "next": "send EURC on Base to this address if it holds too little; buying credit needs no ETH (ERPC pays the gas)",
            "erpcAiMayPay": allow_ai,
        }));
    }
    let vault = input
        .get("vault")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| wallet.vault())
        .ok_or("no ERPC wallet is in 1Password yet; ask the user which 1Password vault to make it in (its id or name; a personal one, such as Private)")?;
    let ask = Confirmation {
        title: t!("confirm.wallet.new_title"),
        lines: vec![
            (t!("confirm.label.key"), t!("confirm.wallet.key")),
            (t!("confirm.label.vault"), t!("confirm.wallet.vault", vault)),
            ("erpc ai".to_owned(), ai_line),
        ],
    };
    if !confirm.confirm(&ask).await {
        return Err("the user said no; no wallet was made".to_owned());
    }
    let address = wallet.create(&vault, allow_ai).await?;
    Ok(json!({
        "done": true,
        "address": address.to_string(),
        "network": "Base",
        "next": "send EURC on Base to this address; buying credit needs no ETH (ERPC pays the gas)",
        "erpcAiMayPay": allow_ai,
    }))
}

/// What the person is asked before a top-up is signed.
fn top_up_question(
    credits: u32,
    session: &Value,
    quoted: u128,
    payer: &erpc_wallet::evm::Address,
    to: &erpc_wallet::evm::Address,
) -> Confirmation {
    let q = session.get("quote").unwrap_or(&Value::Null);
    let text = |k: &str| q.get(k).and_then(Value::as_str).unwrap_or("?").to_owned();
    Confirmation {
        title: tn!("confirm.top_up.title", credits, total = text("totalEurc")),
        lines: vec![
            (
                t!("confirm.label.credits"),
                format!("{credits} (€{:.2})", f64::from(credits) / 100.0),
            ),
            (
                t!("confirm.label.subtotal"),
                format!("{} EURC", text("subtotalEurc")),
            ),
            (
                t!("confirm.label.vat"),
                t!(
                    "confirm.top_up.vat",
                    amount = text("vatAmountEurc"),
                    rate = text("vatRate")
                ),
            ),
            (
                t!("confirm.label.total"),
                format!("{} EURC", erpc_wallet::eurc::format_eurc(quoted)),
            ),
            (t!("confirm.label.from"), payer.to_string()),
            (t!("confirm.label.to"), t!("confirm.top_up.to", to)),
            (t!("confirm.label.network"), t!("confirm.top_up.network")),
            (t!("confirm.label.valid_until"), text("quoteExpiresAt")),
        ],
    }
}

/// Follows a submitted session for about a minute, until it is granted or
/// settled otherwise.
async fn follow(
    client: &AuthClient,
    token: &SecretString,
    id: &str,
    submitted: erpc_api::gasless::Reply,
) -> erpc_api::gasless::Reply {
    let mut last = submitted;
    // The relay and the grant take a little while: follow it for a minute.
    for _ in 0..20 {
        if is_settled(state_of(&last.body)) || !(200..300).contains(&last.status) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        match erpc_api::gasless::status(client, token, id).await {
            Ok(reply) => last = reply,
            Err(_) => break,
        }
    }
    last
}

/// `top_up_credit`: buys ERPC Credit with EURC on Base from the configured
/// wallet, after the person says yes to the quote.
pub(crate) async fn top_up_credit(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
    wallet: Option<&dyn crate::confirm::CreditWallet>,
) -> Result<Value, String> {
    use erpc_api::gasless;
    let credits = input
        .get("amountCredits")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=10_000).contains(n))
        .ok_or("amountCredits is a whole number from 1 to 10,000 (1 Credit = €0.01)")?;
    let wallet = wallet.ok_or("this erpc has no wallet support")?;
    let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;
    let payer = wallet.address()?;

    let request_id = uuid_v4()?;
    let prepared = gasless::prepare(
        client,
        token,
        &request_id,
        credits,
        &payer.to_string().to_lowercase(),
    )
    .await
    .map_err(|e| format!("the top-up was not prepared: {e}"))?;
    let session = prepared.body;
    let state = session
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !(200..300).contains(&prepared.status) || state != "ready" {
        let mut out = pick(&session, &["code", "message", "state"]);
        out["httpStatus"] = json!(prepared.status);
        out["done"] = json!(false);
        return Ok(out);
    }
    let id = session
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cancel = || async {
        let _ = gasless::cancel(client, token, &id).await;
    };
    let (transfer, quoted) = match transfer_of(&session) {
        Ok(t) => t,
        Err(e) => {
            cancel().await;
            return Err(e);
        }
    };
    if let Err(e) = transfer.check(&payer, quoted, now_unix()) {
        cancel().await;
        return Err(format!("{e}; nothing was signed"));
    }
    let ask = top_up_question(credits, &session, quoted, &payer, &transfer.to);
    if !confirm.confirm(&ask).await {
        cancel().await;
        return Err("the user said no; nothing was signed or paid".to_owned());
    }
    let signature = {
        let key = match wallet.key() {
            Ok(key) => key,
            Err(e) => {
                cancel().await;
                return Err(e);
            }
        };
        match transfer.sign(&key, quoted, now_unix()) {
            Ok(sig) => erpc_wallet::evm::hex(&sig),
            Err(e) => {
                cancel().await;
                return Err(format!("{e}; nothing was signed"));
            }
        }
    };
    let what = format!("buy {credits} credits");
    // Once the signature has left this machine, nothing short of a definite
    // answer may be reported as definite: user-api may have taken it before
    // the connection broke or the gateway answered 502. So the submit's
    // answer is sorted into three: accepted, refused outright, or unclear.
    let (submitted, unclear) =
        match classify_submit(gasless::submit(client, token, &id, &signature).await) {
            Submitted::Accepted(reply) => (reply, false),
            Submitted::Refused(reply) => return Ok(refusal(&reply, &id, &what)),
            Submitted::Unclear(why) => {
                // Ask the session before saying anything; and when it cannot be
                // asked, the outcome is unknown, never "not sent": a second
                // top-up on that word would be a second purchase.
                match erpc_api::gasless::status(client, token, &id).await {
                    Ok(reply) => (reply, true),
                    Err(_) => {
                        return Ok(unknown(&id, &what, &format!("no answer came back: {why}")));
                    }
                }
            }
        };
    let mut last = follow(client, token, &id, submitted).await;
    if unclear && cancels_after_unclear_submit(state_of(&last.body)) {
        // `ready` is the state before user-api has a signature: the one
        // this machine sent never arrived. Closing the session makes that
        // final, so a late arrival is refused rather than paid after the
        // person was told nothing happened. In any later state user-api
        // holds the authorisation, and a cancel is not this client's to
        // send: `report` says "unknown" for those instead.
        let _ = gasless::cancel(client, token, &id).await;
        if let Ok(reply) = erpc_api::gasless::status(client, token, &id).await {
            last = reply;
        }
    }
    Ok(report(unclear, &last, &id, &what))
}

/// What user-api's answer to a submit amounts to.
#[derive(Debug)]
enum Submitted {
    /// 2xx with a session state: user-api has the signature.
    Accepted(erpc_api::gasless::Reply),
    /// A definite 4xx with user-api's own words (`code` or `message`): the
    /// signature was refused and nothing was paid.
    Refused(erpc_api::gasless::Reply),
    /// Anything else -- no answer, a 5xx, a timeout, a body that cannot be
    /// read, a 2xx without a state -- after which the signature is out of
    /// this machine's hands and its fate is not known.
    Unclear(String),
}

/// Sorts a submit's answer. `erpc_api::gasless` returns every HTTP status
/// but 401 as `Ok`, with `Null` for an unreadable body, so an `Ok` is not
/// an acceptance until it is read.
fn classify_submit(result: Result<erpc_api::gasless::Reply, erpc_api::ApiError>) -> Submitted {
    let reply = match result {
        Ok(reply) => reply,
        Err(e) => return Submitted::Unclear(e.to_string()),
    };
    let has_words = reply.body.get("code").is_some() || reply.body.get("message").is_some();
    let state = state_of(&reply.body);
    // A refusal is one only while the session itself says nothing was taken:
    // no state, or still `ready`, or over without a payment. A 4xx carrying
    // `submitted`, `relayed` or `granted` contradicts its own status and is
    // not a word to buy again on.
    let nothing_taken = matches!(state, "" | "ready" | "expired" | "cancelled");
    match reply.status {
        // `ready` is the state before a signature: a 2xx that still says so
        // has not accepted anything.
        200..=299 if !state.is_empty() && state != "ready" => Submitted::Accepted(reply),
        // 408 and 429 say nothing about what happened to the request itself.
        400..=499 if reply.status != 408 && reply.status != 429 && has_words && nothing_taken => {
            Submitted::Refused(reply)
        }
        status => Submitted::Unclear(format!("HTTP {status} with the session state {state:?}")),
    }
}

/// Whether, after an unclear submit, the session is cancelled: only while
/// it is still `ready`, the state before a signature arrived. In any later
/// state user-api holds the authorisation and may have relayed it, and a
/// cancel could leave the EURC moved with no credit granted.
fn cancels_after_unclear_submit(state: &str) -> bool {
    state == "ready"
}

/// The report of a submit user-api refused outright: its words, and that
/// nothing was paid.
fn refusal(reply: &erpc_api::gasless::Reply, id: &str, what: &str) -> Value {
    let mut out = pick(&reply.body, &["state", "code", "message"]);
    if out.get("state").is_none() {
        out["state"] = json!("refused");
    }
    out["httpStatus"] = json!(reply.status);
    out["done"] = json!(false);
    out["paid"] = json!(false);
    out["sessionId"] = json!(id);
    out["what"] = json!(what);
    out
}

/// What the person and the model are told once the session has been
/// followed. A settled state is reported as it is, done when granted. An
/// unsettled one is never left bare, since "done: false" reads as "nothing
/// happened" and that is what makes a person buy twice: after an accepted
/// submit it is reported with its state and a message that it is still
/// being processed; after an unclear submit, or whenever the session's
/// state cannot be read, it is "unknown".
fn report(unclear: bool, last: &erpc_api::gasless::Reply, id: &str, what: &str) -> Value {
    let state = state_of(&last.body);
    if is_settled(state) {
        let mut out = pick(&last.body, &["state", "code", "message", "transaction"]);
        out["httpStatus"] = json!(last.status);
        out["done"] = json!(state == "granted");
        out["sessionId"] = json!(id);
        out["what"] = json!(what);
        if state == "stuck" {
            // Settled, but not well: user-api could not finish. The EURC
            // may have moved without the credit, which is ERPC's to put
            // right, not a reason to buy again.
            out["message"] = json!(
                "the session is stuck: the transfer may have been taken without the credit \
                 being granted. Do not buy again; give ERPC support this session id."
            );
        }
        return out;
    }
    if state.is_empty() {
        return unknown(
            id,
            what,
            &format!("no readable state (HTTP {})", last.status),
        );
    }
    if unclear {
        return unknown(
            id,
            what,
            &format!("the session's last known state is {state:?}"),
        );
    }
    json!({
        "state": state,
        "done": false,
        "sessionId": id,
        "what": what,
        "httpStatus": last.status,
        "message": format!(
            "user-api has the signed transfer and the session is still {state}: the \
             credit is not granted yet. Do not buy again; the balance or this session \
             shows when it is."
        ),
    })
}

/// The report for an outcome this machine cannot know.
fn unknown(id: &str, what: &str, why: &str) -> Value {
    json!({
        "state": "unknown",
        "done": false,
        "sessionId": id,
        "what": what,
        "message": format!(
            "the signed transfer was sent, and whether it was taken is not known ({why}). \
             Do not buy again until the credit balance or this session shows what happened."
        ),
    })
}

/// The session's `state`, or `""`.
fn state_of(body: &Value) -> &str {
    body.get("state")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A state the session will not leave on its own.
fn is_settled(state: &str) -> bool {
    matches!(state, "granted" | "stuck" | "expired" | "cancelled")
}

#[cfg(test)]
mod tests {
    use super::{
        cancels_after_unclear_submit, classify_submit, end_question, euros, is_settled, outcome,
        refusal, report,
    };
    use crate::starts::OpenStarts;
    use erpc_api::hourly::Reply;
    use serde_json::json;

    fn reply(status: u16, body: serde_json::Value) -> erpc_api::gasless::Reply {
        erpc_api::gasless::Reply { status, body }
    }

    #[test]
    fn a_submit_is_accepted_refused_or_unclear_and_nothing_else() {
        use super::Submitted;
        // Accepted: 2xx with a state.
        assert!(matches!(
            classify_submit(Ok(reply(200, json!({ "state": "submitted" })))),
            Submitted::Accepted(_)
        ));
        // Refused outright: a definite 4xx in user-api's own words.
        assert!(matches!(
            classify_submit(Ok(reply(
                400,
                json!({ "code": "bad_signature", "message": "no" })
            ))),
            Submitted::Refused(_)
        ));
        assert!(matches!(
            classify_submit(Ok(reply(409, json!({ "message": "the session expired" })))),
            Submitted::Refused(_)
        ));
        // Not a refusal: a 4xx whose own state says the session moved on.
        for live in ["submitted", "relayed", "granted", "stuck"] {
            let sorted = classify_submit(Ok(reply(
                409,
                json!({ "code": "already_submitted", "state": live }),
            )));
            assert!(
                matches!(sorted, Submitted::Unclear(_)),
                "{live}: {sorted:?}"
            );
        }
        // ...while one that says nothing was taken is.
        assert!(matches!(
            classify_submit(Ok(reply(
                409,
                json!({ "message": "expired", "state": "expired" })
            ))),
            Submitted::Refused(_)
        ));
        // Unclear: no answer, a 5xx, a timeout, a rate limit, a 2xx with no
        // state or still `ready`, or a 4xx with no words. The signature may
        // have been taken.
        for unclear in [
            classify_submit(Ok(reply(200, json!({ "state": "ready" })))),
            classify_submit(Err(erpc_api::ApiError::Status(502))),
            classify_submit(Ok(reply(502, json!(null)))),
            classify_submit(Ok(reply(500, json!({ "message": "internal" })))),
            classify_submit(Ok(reply(503, json!({ "state": "ready" })))),
            classify_submit(Ok(reply(408, json!({ "message": "timeout" })))),
            classify_submit(Ok(reply(429, json!({ "code": "slow_down" })))),
            classify_submit(Ok(reply(200, json!({ "ok": true })))),
            classify_submit(Ok(reply(404, json!(null)))),
        ] {
            assert!(matches!(unclear, Submitted::Unclear(_)), "{unclear:?}");
        }
    }

    #[test]
    fn a_refusal_says_nothing_was_paid() {
        let out = refusal(
            &reply(400, json!({ "code": "bad_signature", "message": "no" })),
            "s",
            "buy 5 credits",
        );
        assert_eq!(out["state"], "refused");
        assert_eq!(out["code"], "bad_signature");
        assert_eq!(out["done"], false);
        assert_eq!(out["paid"], false);
        assert_eq!(out["httpStatus"], 400);
        assert_eq!(out["sessionId"], "s");
    }

    #[test]
    fn only_a_session_still_waiting_for_its_signature_is_cancelled() {
        assert!(cancels_after_unclear_submit("ready"));
        for state in [
            "submitted",
            "relayed",
            "",
            "granted",
            "stuck",
            "expired",
            "cancelled",
        ] {
            assert!(!cancels_after_unclear_submit(state), "{state}");
        }
    }

    #[test]
    fn an_unsettled_session_is_never_reported_bare() {
        let unsettled = |out: &serde_json::Value| {
            assert_eq!(out["done"], false);
            assert_eq!(out["sessionId"], "s");
            let message = out["message"].as_str().expect("a message");
            assert!(message.contains("Do not buy again"), "{message}");
            assert!(!message.contains("not sent"), "{message}");
        };
        // Settled, whichever way the submit went: the state, done when granted.
        for unclear in [false, true] {
            let granted = report(
                unclear,
                &reply(200, json!({ "state": "granted" })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(granted["state"], "granted");
            assert_eq!(granted["done"], true);
            let cancelled = report(
                unclear,
                &reply(200, json!({ "state": "cancelled" })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(cancelled["state"], "cancelled");
            assert_eq!(cancelled["done"], false);
            // Stuck is settled, and said in words that keep a person from
            // buying again.
            let stuck = report(
                unclear,
                &reply(200, json!({ "state": "stuck" })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(stuck["state"], "stuck");
            unsettled(&stuck);
        }
        // Accepted submit, still in flight after the follow: its state, and
        // the words that keep a person from buying again.
        for state in ["submitted", "relayed"] {
            let out = report(
                false,
                &reply(200, json!({ "state": state })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(out["state"], state);
            unsettled(&out);
        }
        // Accepted submit, then a poll that could not be read: unknown.
        let out = report(false, &reply(503, json!(null)), "s", "buy 5 credits");
        assert_eq!(out["state"], "unknown");
        assert!(
            out["message"]
                .as_str()
                .expect("a message")
                .contains("HTTP 503")
        );
        unsettled(&out);
        // Unclear submit and anything but a settled state: unknown.
        for last in [
            reply(200, json!({ "state": "ready" })),
            reply(200, json!({ "state": "submitted" })),
            reply(200, json!({ "state": "relayed" })),
            reply(502, json!(null)),
        ] {
            let out = report(true, &last, "s", "buy 5 credits");
            assert_eq!(out["state"], "unknown", "{last:?}");
            unsettled(&out);
        }
    }

    #[test]
    fn only_a_settled_session_is_left_alone() {
        for state in ["granted", "stuck", "expired", "cancelled"] {
            assert!(is_settled(state), "{state}");
        }
        for state in ["ready", "submitted", "relayed", ""] {
            assert!(!is_settled(state), "{state}");
        }
    }

    #[tokio::test]
    async fn nothing_is_started_or_ended_without_someone_to_ask() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let start =
            json!({ "family": "vps", "fields": { "productId": "prod_x", "region": "tokyo" } });
        let starts = OpenStarts::new();
        let refused = super::start_hourly_product(&client, &token, &start, None, &starts).await;
        assert_eq!(refused, Err(super::NO_ONE_TO_ASK.to_owned()));
        let end = json!({ "productType": "vps", "userProductId": 7 });
        let refused = super::end_hourly_product(&client, &token, &end, None).await;
        assert_eq!(refused, Err(super::NO_ONE_TO_ASK.to_owned()));
        // A wrong family or a field the route does not take is refused first.
        let bad = json!({ "family": "vps", "fields": { "productId": "prod_x", "region": "tokyo", "price": 0 } });
        assert!(
            super::start_hourly_product(&client, &token, &bad, None, &starts)
                .await
                .unwrap_err()
                .contains("does not take price")
        );
    }

    #[test]
    fn a_start_answered_with_an_earlier_one_is_not_told_as_a_new_one() {
        let told = |family: &str, body: serde_json::Value| {
            let out = super::outcome(&Reply { status: 200, body }, "start it");
            let next = super::after_start(family, &out);
            (out, next)
        };
        let (_, next) = told("vps", json!({ "success": true, "userVpsId": 7 }));
        assert!(
            next.is_some_and(|n| n.contains("it was started")),
            "{next:?}"
        );
        for (family, body) in [
            (
                "vps",
                json!({ "success": true, "replayed": true, "userVpsId": 7 }),
            ),
            (
                "gpu",
                json!({ "success": true, "replayed": true, "userGpuInstanceId": 7 }),
            ),
            (
                "grpc-bundle",
                json!({ "success": true, "replayed": true, "userGrpcIds": [7, 8] }),
            ),
            (
                "erpc",
                json!({ "success": true, "alreadyRunning": true, "userErpcPlanHourlyId": 7 }),
            ),
        ] {
            let (_, next) = told(family, body);
            assert!(
                next.is_some_and(|n| n.contains("othing new was") || n.contains("nothing was")),
                "{family}: {next:?}"
            );
        }
        // What user-api warns of, and the rows of a bundle, are passed on.
        let (out, _) = told(
            "grpc-bundle",
            json!({ "success": true, "assignWarning": "no server yet", "userGrpcIds": [7, 8] }),
        );
        assert_eq!(out["assignWarning"], json!("no server yet"));
        assert_eq!(out["userGrpcIds"], json!([7, 8]));
    }

    #[tokio::test]
    async fn a_udp_line_is_pointed_only_at_an_address_and_port_and_only_with_someone_to_ask() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let point = |destination: &str| json!({ "subscriptionId": 42, "destination": destination, "region": "tokyo" });
        // What is wrong with the input is said before anything is asked.
        for bad in [
            "203.0.113.10",
            "203.0.113.10:0",
            "0.0.0.0:10001",
            "[2001:db8::1]:10001",
            "127.0.0.1:10001",
            "10.0.0.5:10001",
            "192.168.1.2:10001",
            "172.16.0.1:10001",
            "100.64.0.1:10001",
            "169.254.1.1:10001",
            "224.0.0.1:10001",
            "255.255.255.255:10001",
            "203.0.113.10:10001",
        ] {
            let refused = super::point_udp_line(&client, &token, &point(bad), Some(&Yes))
                .await
                .expect_err(bad);
            assert!(
                refused.contains("public IPv4 address and a UDP port"),
                "{refused}"
            );
        }
        let no_id = json!({ "destination": "203.0.113.10:10001", "region": "tokyo" });
        assert!(
            super::point_udp_line(&client, &token, &no_id, Some(&Yes))
                .await
                .expect_err("no id")
                .contains("subscriptionId")
        );
        // Nobody to ask: refused before user-api is asked anything, since
        // where a line sends is the person's to say.
        assert_eq!(
            super::point_udp_line(&client, &token, &point("8.8.8.8:10001"), None).await,
            Err(super::NO_ONE_TO_ASK.to_owned())
        );
    }

    #[test]
    fn the_person_is_told_where_a_udp_line_will_send_and_what_it_is_charged() {
        use erpc_api::udp::FAMILIES;
        let to: std::net::SocketAddrV4 = "203.0.113.10:10001".parse().expect("address");
        let said = |family, row: &serde_json::Value| {
            super::udp_question(family, row, 42, to, "tokyo").text()
        };
        let unpointed = json!({ "status": "provisioning", "destination": null });
        // Standard: charged already, wherever it points.
        let standard = said(&FAMILIES[0], &unpointed);
        assert!(
            standard.contains("UDP Forwarding Standard line 42 at 203.0.113.10:10001")
                && standard.contains("203.0.113.10:10001 from tokyo")
                && standard.contains("no server yet")
                && standard.contains("by the hour already")
                && standard.contains("UDP port 10001"),
            "{standard}"
        );
        // Premium: charged already too, pointed or not. The account bills
        // a line of either product from its purchase.
        let premium = said(&FAMILIES[1], &unpointed);
        assert!(
            premium.contains("UDP Forwarding Premium line 42")
                && premium.contains("no server yet")
                && premium.contains("by the hour already, pointed or not"),
            "{premium}"
        );
        assert!(!premium.contains("from when it is pointed"), "{premium}");
        let moved = json!({
            "status": "active", "destination": "203.0.113.9:10001", "region": "frankfurt",
        });
        let premium = said(&FAMILIES[1], &moved);
        assert!(
            premium.contains("by the hour already")
                && premium.contains("203.0.113.9:10001 from frankfurt"),
            "{premium}"
        );
        // A refused list is user-api's word, not a session to sign in again.
        let refusal = erpc_api::account::udp_forwarding_reply(
            403,
            r#"{"message":"this route is not open to erpc-cli"}"#,
        )
        .expect_err("refused");
        let unread = super::udp_unread(&FAMILIES[0], &refusal);
        assert!(
            unread.contains("not open to erpc-cli") && !unread.contains("erpc login"),
            "{unread}"
        );
    }

    #[tokio::test]
    async fn a_purchase_key_is_asked_for_only_once_the_start_is_about_to_leave() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let start =
            json!({ "family": "vps", "fields": { "productId": "prod_x", "region": "tokyo" } });
        // Nobody to ask: refused before a key is made or put on record.
        let asked = std::cell::Cell::new(false);
        let refused = super::start_hourly_product_with_key(&client, &token, &start, None, || {
            asked.set(true);
            Ok("0".repeat(32))
        })
        .await;
        assert_eq!(
            refused,
            Err(super::StartError::NotStarted(
                super::NO_ONE_TO_ASK.to_owned()
            ))
        );
        assert!(!asked.get());
        // A key is 32 hex digits, and no two are the same.
        let (a, b) = (
            super::purchase_key().expect("key"),
            super::purchase_key().expect("key"),
        );
        assert!(a.len() == 32 && a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn a_start_with_no_answer_is_not_said_to_be_unsent() {
        use super::{StartError, unanswered};
        use erpc_api::ApiError;
        // A timeout or a broken connection: the request may have arrived.
        let lost = ApiError::Http(erpc_auth::HttpError::Transport {
            host: "user-api.erpc.global",
            reason: "operation timed out".to_owned(),
        });
        let said = unanswered(&lost);
        assert!(matches!(said, StartError::Unanswered(_)), "{said:?}");
        let said = said.to_string();
        assert!(said.contains("may or may not have gone through"), "{said}");
        assert!(!said.contains("not sent"), "{said}");
        // A refused session started nothing, and neither did a request
        // that never left.
        for definite in [
            ApiError::Unauthorized,
            ApiError::Malformed("no body".to_owned()),
        ] {
            let said = unanswered(&definite);
            assert!(matches!(said, StartError::NotStarted(_)), "{said:?}");
        }
    }

    #[tokio::test]
    async fn a_top_up_without_a_wallet_or_a_person_sends_nothing() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let ask = json!({ "amountCredits": 500 });
        let refused = super::top_up_credit(&client, &token, &ask, None, None).await;
        assert!(refused.unwrap_err().contains("no wallet support"));
        for bad in [
            json!({}),
            json!({ "amountCredits": 0 }),
            json!({ "amountCredits": 10_001 }),
        ] {
            let refused = super::top_up_credit(&client, &token, &bad, None, None).await;
            assert!(refused.unwrap_err().contains("1 to 10,000"), "{bad}");
        }
    }

    /// A wallet that is set up already, and makes none.
    struct SetUp;

    impl crate::confirm::CreditWallet for SetUp {
        fn address(&self) -> Result<erpc_wallet::evm::Address, String> {
            erpc_wallet::evm::Address::parse("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826")
                .map_err(|e| e.to_string())
        }
        fn key(&self) -> Result<erpc_wallet::evm::EvmKey, String> {
            Err("not in tests".to_owned())
        }
        fn vault(&self) -> Option<String> {
            None
        }
        fn create<'a>(
            &'a self,
            _: &'a str,
            _: bool,
        ) -> core::pin::Pin<Box<dyn Future<Output = Result<erpc_wallet::evm::Address, String>> + 'a>>
        {
            panic!("a wallet that exists is never replaced")
        }
    }

    /// No wallet configured here; one erpc made before is in 1Password.
    struct InOnePassword(std::cell::Cell<bool>);

    impl crate::confirm::CreditWallet for InOnePassword {
        fn address(&self) -> Result<erpc_wallet::evm::Address, String> {
            Err("none here".to_owned())
        }
        fn existing(&self) -> Option<String> {
            None
        }
        fn key(&self) -> Result<erpc_wallet::evm::EvmKey, String> {
            Err("not in tests".to_owned())
        }
        fn vault(&self) -> Option<String> {
            None
        }
        fn find(
            &self,
        ) -> core::pin::Pin<
            Box<dyn Future<Output = Result<Option<crate::confirm::FoundWallet>, String>> + '_>,
        > {
            Box::pin(async {
                Ok(Some(crate::confirm::FoundWallet {
                    address: SetUp.address()?,
                    reference: "op://v/i/private_key".to_owned(),
                    vault: "Private".to_owned(),
                    others: 0,
                }))
            })
        }
        fn adopt<'a>(
            &'a self,
            found: &'a crate::confirm::FoundWallet,
            _: bool,
        ) -> core::pin::Pin<Box<dyn Future<Output = Result<erpc_wallet::evm::Address, String>> + 'a>>
        {
            self.0.set(true);
            Box::pin(async move { Ok(found.address) })
        }
        fn create<'a>(
            &'a self,
            _: &'a str,
            _: bool,
        ) -> core::pin::Pin<Box<dyn Future<Output = Result<erpc_wallet::evm::Address, String>> + 'a>>
        {
            panic!("a wallet in 1Password is used, not a second one made")
        }
    }

    struct Yes;

    impl crate::confirm::Confirm for Yes {
        fn confirm<'a>(
            &'a self,
            _: &'a crate::confirm::Confirmation,
        ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
            Box::pin(async { true })
        }
    }

    #[tokio::test]
    async fn the_wallet_in_1password_is_used_rather_than_a_second_made() {
        let wallet = InOnePassword(std::cell::Cell::new(false));
        let out = super::create_credit_wallet(&json!({}), Some(&Yes), Some(&wallet))
            .await
            .expect("set up");
        assert_eq!(out["found"], json!(true));
        assert!(wallet.0.get(), "adopted");
        let configured = super::create_credit_wallet(&json!({}), None, Some(&SetUp))
            .await
            .expect("the configured one");
        assert_eq!(configured["already"], json!(true));
    }

    #[tokio::test]
    async fn an_existing_wallet_is_kept_and_none_is_made_without_a_person() {
        // SetUp's create panics: the configured wallet is answered with.
        let kept = super::create_credit_wallet(&json!({}), None, Some(&SetUp)).await;
        assert_eq!(kept.expect("kept")["already"], json!(true));
        let none = super::create_credit_wallet(&json!({}), None, None).await;
        assert!(none.is_err());
    }

    #[test]
    fn a_top_up_asks_in_the_language_of_the_run() {
        use erpc_core::i18n::Lang;
        let session = json!({ "quote": {
            "totalEurc": "5.05", "subtotalEurc": "5.00", "vatAmountEurc": "0.05",
            "vatRate": "1%", "quoteExpiresAt": "2026-11-02T10:00:00Z",
        }});
        let payer = erpc_wallet::evm::Address::parse("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826")
            .expect("an address");
        let to = erpc_wallet::evm::Address::parse(erpc_wallet::eurc::TREASURY).expect("treasury");
        let ask = |lang, credits| {
            crate::i18n::speaking(lang, || {
                super::top_up_question(credits, &session, 5_050_000, &payer, &to).text()
            })
        };
        let english = ask(Lang::En, 500);
        assert!(
            english.starts_with("Buy 500 ERPC Credits for 5.05 EURC from your wallet?"),
            "{english}"
        );
        assert!(ask(Lang::En, 1).starts_with("Buy 1 ERPC Credit for"));
        let chinese = ask(Lang::Zh, 500);
        assert!(
            chinese.starts_with("从你的钱包支付 5.05 EURC，购买 500 ERPC 积分？"),
            "{chinese}"
        );
        assert!(chinese.contains("增值税") && chinese.contains("0.05 EURC（税率 1%）"));
        let russian = ask(Lang::Ru, 500);
        assert!(
            russian.starts_with("Купить 500 кредитов ERPC за 5.05 EURC"),
            "{russian}"
        );
        assert!(ask(Lang::Ru, 3).starts_with("Купить 3 кредита ERPC"));
        assert!(ask(Lang::Ru, 21).starts_with("Купить 21 кредит ERPC"));
        assert!(russian.contains("Итого") && russian.contains(&payer.to_string()));
        // The money and both ends are in every language, as they are.
        for text in [&english, &chinese, &russian] {
            assert!(text.contains("5.05 EURC") && text.contains("2026-11-02T10:00:00Z"));
        }
    }

    #[test]
    fn a_session_that_is_not_eurc_on_base_is_not_signed() {
        let ready = |contract: &str| {
            json!({
                "quote": { "totalEurcAtomic": "5050000" },
                "typedData": {
                    "domain": { "name": "EURC", "version": "2", "chainId": 8453, "verifyingContract": contract },
                    "primaryType": "TransferWithAuthorization",
                    "message": {
                        "from": "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826",
                        "to": erpc_wallet::eurc::TREASURY,
                        "value": "5050000", "validAfter": "0", "validBefore": "1792900000",
                        "nonce": format!("0x{}", "11".repeat(32)),
                    },
                },
            })
        };
        let (transfer, quoted) =
            super::transfer_of(&ready(erpc_wallet::eurc::EURC_CONTRACT)).expect("eurc");
        assert_eq!((transfer.value, quoted), (5_050_000, 5_050_000));
        assert!(super::transfer_of(&ready("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")).is_err());
    }

    #[test]
    fn money_reads_as_euros() {
        assert_eq!(euros(14.0), "€0.14");
        assert_eq!(euros(729.0 * 24.0), "€174.96");
    }

    #[test]
    fn an_outcome_keeps_the_product_ids_and_drops_stripes() {
        let reply = Reply {
            status: 200,
            body: json!({
                "success": true, "userVpsId": 7, "stripeSubscriptionId": "sub_x",
                "stripeSubscriptionItemId": "si_x", "provisioningPending": true
            }),
        };
        let out = outcome(&reply, "start VPS");
        assert_eq!(out["done"], json!(true));
        assert_eq!(out["userVpsId"], json!(7));
        assert!(out.get("stripeSubscriptionId").is_none());
        assert!(out.get("stripeSubscriptionItemId").is_none());
        let refused = Reply {
            status: 400,
            body: json!({ "success": false, "message": "no stock", "code": "OUT_OF_STOCK" }),
        };
        let out = outcome(&refused, "start VPS");
        assert_eq!(out["done"], json!(false));
        assert_eq!(out["code"], json!("OUT_OF_STOCK"));
        assert!(out.get("subscriptionId").is_none());
    }

    #[test]
    fn an_outcome_surfaces_a_gpu_by_its_id_and_drops_what_runs_it() {
        // A GPU start: the GPU comes back as `instance`.
        let reply = Reply {
            status: 202,
            body: json!({
                "success": true, "replayed": false, "workflowId": "wf-101",
                "instance": {
                    "userGpuInstanceId": 101, "status": "provisioning", "priceId": "p1",
                    "maxBudgetEurCents": 156, "expiresAt": "2026-12-11T12:00:00.000Z",
                    "machineName": "vm-1"
                }
            }),
        };
        let out = outcome(&reply, "start ERPC GPU");
        assert_eq!(out["done"], json!(true));
        assert_eq!(out["userGpuInstanceId"], json!(101));
        assert_eq!(out["gpu"]["status"], json!("provisioning"));
        assert_eq!(out["gpu"]["maxBudgetEurCents"], json!(156));
        assert!(out.get("workflowId").is_none());
        assert!(out.get("instance").is_none());
        assert!(out["gpu"].get("priceId").is_none());
        assert!(out["gpu"].get("machineName").is_none());
    }

    #[test]
    fn ending_a_gpu_says_the_hour_begun_is_paid_and_no_other_product_does() {
        use crate::i18n::t;
        let hour = t!("confirm.gpu.end_hour");
        assert!(!hour.contains("confirm."), "the line has its words: {hour}");
        let lines = |family: &str| -> Vec<String> {
            end_question(family, "ERPC GPU", family, 101, 78.0)
                .lines
                .into_iter()
                .map(|(_, value)| value)
                .collect()
        };
        let gpu = lines("gpu");
        assert!(gpu.contains(&hour), "{gpu:?}");
        // One still being set up is asked about with the same line, and it
        // has not been charged.
        let en = crate::i18n::speaking(erpc_core::i18n::Lang::En, || t!("confirm.gpu.end_hour"));
        assert!(
            en.contains("still being set up has not been charged"),
            "{en}"
        );
        // Its disk goes too, and that is still said.
        assert!(gpu.contains(&t!("confirm.gpu.disk")), "{gpu:?}");
        assert!(!lines("vps").contains(&hour));
    }

    #[test]
    fn an_outcome_surfaces_the_id_of_a_nested_subscription() {
        // A UDP Forwarding start: the line comes back as `subscription`.
        let reply = Reply {
            status: 200,
            body: json!({
                "success": true,
                "subscription": {
                    "id": 42, "productKey": "one_hop_direct", "status": "provisioning",
                    "stripeSubscriptionId": "sub_x"
                },
                "receipt": { "stripeInvoiceId": "in_x" },
                "replayed": false
            }),
        };
        let out = outcome(&reply, "start UDP Forwarding Standard");
        assert_eq!(out["done"], json!(true));
        assert_eq!(out["subscriptionId"], json!(42));
        assert!(out.get("subscription").is_none());
        assert!(out.get("receipt").is_none());
        // A subscription without an id names none.
        let unnamed = Reply {
            status: 200,
            body: json!({ "success": true, "subscription": { "status": "provisioning" } }),
        };
        assert!(outcome(&unnamed, "start").get("subscriptionId").is_none());
    }

    #[test]
    fn a_refused_pointing_tells_the_model_whether_to_try_again() {
        use erpc_api::ApiError;
        let said = |e: &ApiError| super::pointing_refused(e, 7, "8.8.8.8:10001", "frankfurt");
        let later = said(&ApiError::Refused {
            status: 409,
            message: "UDP_FORWARDING_PREMIUM_APPLY_IN_PROGRESS".to_owned(),
        });
        assert!(later.contains("try again in a minute"), "{later}");
        let never = said(&ApiError::Refused {
            status: 400,
            message: "INVALID_DESTINATION: not a public address".to_owned(),
        });
        assert!(
            never.contains("do not try again") && !never.contains("in a minute"),
            "{never}"
        );
        let signed_out = said(&ApiError::Unauthorized);
        assert!(
            signed_out.contains("signs in again") && !signed_out.contains("in a minute"),
            "{signed_out}"
        );
    }
}
