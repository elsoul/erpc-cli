// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, Confirm, Confirmation, Credit, Map, NO_ONE_TO_ASK, OpenStarts, SecretString,
    StartError, Value, catalog_family, credit, euros, hourly, json, pick, plans, product_name,
    read, t, unanswered,
};

/// What user-api answered, for the model: whether it worked, its words and
/// the id of what it started, without Stripe's ids.
pub(super) fn outcome(reply: &hourly::Reply, done: &str) -> Value {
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
pub(super) fn after_start(family: &str, out: &Value) -> Option<&'static str> {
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
pub(super) fn plan_of<'a>(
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
pub(super) fn start_question(
    product: &str,
    gpu: Option<&crate::gpu::Start<'_>>,
    fields: &Map<String, Value>,
    hourly_cents: f64,
    credit: &Credit,
) -> Confirmation {
    let burn_after = credit.burn_cents_per_hour + hourly_cents;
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
        crate::confirm::lasts(credit.balance_cents, burn_after),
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
pub(super) fn end_question(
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
