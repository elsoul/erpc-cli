// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, AuthClient, Confirm, Confirmation, INSTANCE_FIELDS, MAX_MINUTES, MIN_MINUTES, Map,
    PLAN_FIELDS, SecretString, Start, Value, duration, euros, gpu, hourly, json, pick,
    product_name, read, region_name, t, text,
};

impl<'a> Start<'a> {
    /// The start `fields` ask for, priced by the catalogue's `plans`. With
    /// no budget named, the budget is the price of the time asked, as
    /// user-api would set it: the person is shown the number that is sent.
    ///
    /// # Errors
    ///
    /// Says what is not on sale, which field is not a whole number, or what
    /// user-api would refuse: a time outside 30 to 1440 minutes, or a budget
    /// below one hour of the GPU.
    pub(crate) fn read(plans: &'a [Value], fields: &Map<String, Value>) -> Result<Self, String> {
        let asked = |field: &str| {
            fields
                .get(field)
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        let plan = plans
            .iter()
            .find(|plan| {
                PLAN_FIELDS
                    .iter()
                    .all(|f| !asked(f).is_empty() && text(plan, f) == asked(f))
            })
            .ok_or_else(|| {
                format!(
                    "no GPU is on sale as {} in {}, {} now; see hourly_catalog with family gpu",
                    asked("tier"),
                    asked("region"),
                    asked("provisioningModel")
                )
            })?;
        let hourly_cents = plan
            .get("hourlyCents")
            .and_then(Value::as_u64)
            .ok_or("the catalogue gives no price for it")?;
        let minutes = fields
            .get("maxRunDurationMinutes")
            .and_then(Value::as_u64)
            .ok_or("maxRunDurationMinutes is a whole number of minutes")?;
        if !(MIN_MINUTES..=MAX_MINUTES).contains(&minutes) {
            return Err(format!(
                "maxRunDurationMinutes is {minutes}: a GPU runs for {MIN_MINUTES} to \
                 {MAX_MINUTES} minutes"
            ));
        }
        let budget_cents = match fields.get("maxBudgetEurCents").filter(|v| !v.is_null()) {
            None => minutes.div_ceil(60).saturating_mul(hourly_cents),
            Some(cents) => cents
                .as_u64()
                .ok_or("maxBudgetEurCents is a whole number of euro cents")?,
        };
        // user-api refuses a budget below one hour; so it is here, before
        // the person is asked.
        if budget_cents < hourly_cents {
            return Err(format!(
                "maxBudgetEurCents is {budget_cents} euro cents ({}), less than one hour of \
                 this GPU, {hourly_cents} euro cents ({}): the most it may cost is at least that",
                euros(budget_cents),
                euros(hourly_cents)
            ));
        }
        Ok(Self {
            plan,
            hourly_cents,
            minutes,
            budget_cents,
        })
    }

    /// What is started, as the person is told it.
    pub(crate) fn product(&self) -> String {
        product_name(self.plan)
    }

    /// The question the person answers.
    pub(crate) fn title(&self, product: &str) -> String {
        t!(
            "confirm.gpu.start_title",
            product,
            time = duration(self.minutes)
        )
    }

    /// What the person is told before the balance: where it runs, the
    /// price, how long it runs, the most it may cost, and what is lost
    /// when it ends.
    pub(crate) fn lines(&self) -> Vec<(String, String)> {
        let mut lines = vec![
            (
                t!("confirm.label.region"),
                region_name(text(self.plan, "region")).to_owned(),
            ),
            (
                t!("confirm.label.price"),
                t!("confirm.gpu.price", hourly = euros(self.hourly_cents)),
            ),
            (
                t!("confirm.label.runs_for"),
                t!("confirm.gpu.runs_for", time = duration(self.minutes)),
            ),
            (
                t!("confirm.label.at_most"),
                t!("confirm.gpu.at_most", budget = euros(self.budget_cents)),
            ),
        ];
        if text(self.plan, "provisioningModel") == "spot" {
            lines.push((t!("confirm.label.note"), t!("confirm.gpu.spot")));
        }
        lines.push((t!("confirm.label.note"), t!("confirm.gpu.disk")));
        lines
    }

    /// `body` with the budget the person was shown.
    pub(crate) fn body(&self, mut body: Value) -> Value {
        body["maxBudgetEurCents"] = json!(self.budget_cents);
        body
    }
}

/// What user-api said of the GPU in the reply to a start, an end or more
/// time: the fields of `instance` that are passed on.
pub(crate) fn instance_of(body: &Value) -> Option<Value> {
    body.get("instance")
        .filter(|instance| instance.is_object())
        .map(|instance| pick(instance, INSTANCE_FIELDS))
}

/// What `extend_gpu` takes, as (properties, required).
pub(crate) fn extend_gpu_schema() -> (Value, Value) {
    (
        json!({
            "userGpuInstanceId": { "type": "integer", "description": "userGpuInstanceId from my_services or the start's result." },
            "additionalMinutes": { "type": "integer", "minimum": 1, "description": "Minutes to add to the time it runs." },
            "maxBudgetEurCents": { "type": "integer", "minimum": 1, "description": "The most it may cost from now on, in euro cents: only to raise it, when the user agreed to the amount or user-api refused the time with GPU_BUDGET_CAP_EXCEEDED and said how much it takes." },
        }),
        json!(["userGpuInstanceId", "additionalMinutes"]),
    )
}

/// What the person is asked before time is added to GPU `row`.
pub(super) fn extend_question(
    row: &Value,
    id: i64,
    minutes: u32,
    budget: Option<u64>,
) -> Confirmation {
    let product = product_name(row);
    let cents = |field: &str| row.get(field).and_then(Value::as_u64).unwrap_or(0);
    let mut lines = vec![
        (t!("confirm.label.product"), format!("{product} (gpu {id})")),
        (
            t!("confirm.label.region"),
            region_name(text(row, "region")).to_owned(),
        ),
        (
            t!("confirm.label.price"),
            t!("confirm.gpu.price", hourly = euros(cents("hourlyCents"))),
        ),
        (
            t!("confirm.label.ends_at"),
            t!("confirm.gpu.ends_now", at = text(row, "expiresAt")),
        ),
    ];
    let now = euros(cents("maxBudgetEurCents"));
    lines.push((
        t!("confirm.label.at_most"),
        match budget {
            Some(to) => t!("confirm.gpu.budget_raised", from = now, to = euros(to)),
            None => t!("confirm.gpu.at_most", budget = now),
        },
    ));
    Confirmation {
        title: t!(
            "confirm.gpu.extend_title",
            product,
            time = duration(u64::from(minutes))
        ),
        lines,
    }
}

/// What user-api answered to more time, for the model: whether it was
/// added, how much of it, and the GPU as it is now.
pub(super) fn extended(reply: &hourly::Reply) -> Value {
    let body = &reply.body;
    let mut out = pick(
        body,
        &["success", "message", "code", "clampedAdditionalMinutes"],
    );
    if let Some(instance) = instance_of(body) {
        out["gpu"] = instance;
    }
    out["httpStatus"] = json!(reply.status);
    out["done"] = json!(
        (200..300).contains(&reply.status)
            && body.get("success").and_then(Value::as_bool) != Some(false)
    );
    out
}

/// `extend_gpu`: adds time to a GPU that is being set up or running, after
/// the person says yes.
///
/// # Errors
///
/// A message saying what user-api or the person refused, or that the
/// request got no answer and may have gone through, for the caller to show.
pub(crate) async fn extend_gpu(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
) -> Result<Value, String> {
    let id = input
        .get("userGpuInstanceId")
        .and_then(Value::as_i64)
        .ok_or("userGpuInstanceId is needed: my_services or the start's result gives it")?;
    let minutes = input
        .get("additionalMinutes")
        .and_then(Value::as_u64)
        .and_then(|m| u32::try_from(m).ok())
        .filter(|m| *m > 0)
        .ok_or("additionalMinutes is a whole number of minutes, 1 or more")?;
    let budget = match input.get("maxBudgetEurCents").filter(|v| !v.is_null()) {
        None => None,
        Some(cents) => Some(
            cents
                .as_u64()
                .ok_or("maxBudgetEurCents is a whole number of euro cents")?,
        ),
    };
    let confirm = confirm.ok_or(crate::actions::NO_ONE_TO_ASK)?;

    // The GPU as the account has it now, not as the model remembers it.
    let reply = read(client, token, gpu::STATUS_URL).await?;
    let row = gpu::instance(&reply, id)
        .ok_or_else(|| format!("the account has no GPU {id}; check my_services"))?;
    if !matches!(text(row, "status"), "provisioning" | "active") {
        return Err(format!(
            "GPU {id} is {}: only one being set up or running can be given more time",
            text(row, "status")
        ));
    }
    if !confirm
        .confirm(&extend_question(row, id, minutes, budget))
        .await
    {
        return Err("the user said no; nothing was changed".to_owned());
    }
    let reply = gpu::extend(client, token, id, minutes, budget)
        .await
        .map_err(|e| match e {
            ApiError::Unauthorized => {
                "the session was refused; the user should run `erpc login`".to_owned()
            }
            other => format!(
                "no answer came back ({other}): the time may or may not have been added. Read \
                 the GPU's expiresAt in my_services before asking again"
            ),
        })?;
    Ok(extended(&reply))
}
