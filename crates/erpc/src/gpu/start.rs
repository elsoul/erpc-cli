// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, CliError, Code, GpuBackend, Outcome, StartPlan, Value, api, classify_read_error,
    clean, dashboard_url, euros, fields, format_minutes, is_deliberate_api_error, json,
    model_display_name, poll_until_ready, refusal_from_reply, region_display_name,
    sanitize_instance_json, status_display_name, text, tier_display_name, usage,
};

pub(super) struct ResolvedStartPlan {
    gpu_name: String,
    hourly_cents: u64,
    effective_budget_cents: u64,
}

pub(super) fn resolve_catalog_start_plan(
    catalog: &Value,
    plan: &StartPlan,
) -> Result<ResolvedStartPlan, CliError> {
    let plans = catalog
        .get("plans")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let matched = plans.iter().find(|p| {
        text(p, "tier") == plan.tier
            && text(p, "region") == plan.region
            && text(p, "provisioningModel") == plan.provisioning_model
    });
    let available_plan = match matched {
        Some(p)
            if p.get("launchAvailable")
                .and_then(Value::as_bool)
                .unwrap_or(false) =>
        {
            p
        }
        _ => {
            let gpu_name = matched
                .and_then(|p| p.get("displayName").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .map_or_else(|| tier_display_name(&plan.tier), clean);
            let alternatives: Vec<String> = plans
                .iter()
                .filter(|p| {
                    text(p, "tier") == plan.tier
                        && p.get("launchAvailable")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                })
                .map(|p| {
                    format!(
                        "{} {}",
                        region_display_name(text(p, "region")),
                        model_display_name(text(p, "provisioningModel"))
                    )
                })
                .collect();
            let msg = t!(
                "gpu.start.unavailable",
                gpu = gpu_name,
                model = model_display_name(plan.provisioning_model),
                region = region_display_name(&plan.region)
            );
            let hint = if alternatives.is_empty() {
                t!("gpu.start.unavailable_hint")
            } else {
                t!(
                    "gpu.start.unavailable_try",
                    tier = plan.tier,
                    options = alternatives.join(", ")
                )
            };
            return Err(CliError::new(Code::Failed, msg).hint(hint));
        }
    };

    let hourly_cents = available_plan
        .get("hourlyCents")
        .and_then(Value::as_u64)
        .filter(|&c| c > 0)
        .ok_or_else(|| CliError::new(Code::Failed, t!("gpu.error.missing_price")))?;
    let gpu_name = available_plan
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(|| tier_display_name(&plan.tier), clean);

    let default_budget = u64::from(plan.minutes)
        .div_ceil(60)
        .saturating_mul(hourly_cents);
    let effective_budget_cents = plan.budget_cents.unwrap_or(default_budget);
    if effective_budget_cents < hourly_cents {
        return Err(usage(t!(
            "gpu.start.budget_below_hour",
            budget = euros(effective_budget_cents),
            gpu = gpu_name,
            hourly = euros(hourly_cents)
        )));
    }
    Ok(ResolvedStartPlan {
        gpu_name,
        hourly_cents,
        effective_budget_cents,
    })
}

pub(super) async fn ensure_account_ssh_key<B: GpuBackend>(backend: &B) -> Result<(), CliError> {
    match backend.ssh_keys().await {
        Ok(ssh_reply) if ssh_reply.status == 200 => {
            if let Some((registered, compatible)) = api::count_compatible_ssh_keys(&ssh_reply.body)
                && compatible == 0
            {
                let msg = if registered == 0 {
                    t!("gpu.start.ssh_none")
                } else {
                    t!("gpu.start.ssh_incompatible")
                };
                return Err(CliError::new(Code::Failed, msg).hint(t!(
                    "gpu.start.ssh_hint",
                    url = dashboard_url("/user/settings/ssh")
                )));
            }
        }
        Err(ApiError::Unauthorized) => {
            return Err(CliError::new(
                Code::NotSignedIn,
                t!("gpu.error.session_refused"),
            ));
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn format_start_summary(
    plan: &StartPlan,
    resolved: &ResolvedStartPlan,
    credit_balance_cents: Option<u64>,
) -> String {
    let mut rows = vec![
        (t!("gpu.label.gpu"), resolved.gpu_name.clone()),
        (t!("gpu.label.region"), region_display_name(&plan.region)),
        (
            t!("gpu.label.model"),
            model_display_name(plan.provisioning_model),
        ),
        (
            t!("gpu.label.price"),
            t!(
                "gpu.start.price_line",
                hourly = euros(resolved.hourly_cents)
            ),
        ),
        (
            t!("gpu.label.auto_end"),
            t!(
                "gpu.start.auto_end_line",
                time = format_minutes(plan.minutes)
            ),
        ),
        (
            t!("gpu.label.budget_cap"),
            t!(
                "gpu.start.budget_line",
                budget = euros(resolved.effective_budget_cents)
            ),
        ),
    ];
    if let Some(balance) = credit_balance_cents {
        rows.push((t!("gpu.label.credit_balance"), euros(balance)));
    }
    if plan.provisioning_model == "spot" {
        rows.push((t!("gpu.label.note"), t!("gpu.start.spot_note")));
    }
    rows.push((t!("gpu.label.note"), t!("gpu.start.disk_note")));
    format!("{}\n{}", t!("gpu.start.heading"), fields(&rows))
}

pub(super) async fn run_start<B, ConfirmFn>(
    backend: &B,
    json: bool,
    plan: StartPlan,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: GpuBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    let catalog = backend.catalog().await.map_err(classify_read_error)?;
    let resolved = resolve_catalog_start_plan(&catalog, &plan)?;
    ensure_account_ssh_key(backend).await?;

    let credit_balance_cents = backend.credit_snapshot().await.ok().and_then(|snap| {
        let val = snap
            .get("message")
            .and_then(|m| m.get("balance"))
            .and_then(|b| b.get("balanceCents"))?;
        val.as_u64()
            .or_else(|| val.as_i64().and_then(|n| u64::try_from(n.max(0)).ok()))
    });

    if !json || !plan.yes {
        crate::cli::interrupt::say(&format_start_summary(
            &plan,
            &resolved,
            credit_balance_cents,
        ));
    }
    confirm(plan.yes, &t!("gpu.start.not_started"))?;

    let key = match plan.idempotency_key {
        Some(k) => k,
        None => erpc_ai::actions::purchase_key().map_err(|e| CliError::new(Code::Failed, e))?,
    };
    let body = api::start_body(
        &plan.tier,
        &plan.region,
        plan.provisioning_model,
        plan.minutes,
        Some(resolved.effective_budget_cents),
    );
    let reply = match backend.start(&body, &key).await {
        Ok(reply) => reply,
        Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
        Err(e) => {
            return Err(CliError::new(
                Code::Network,
                t!("gpu.start.maybe_started", reason = clean(&e.to_string())),
            )
            .hint(t!("gpu.start.maybe_started_hint", key)));
        }
    };

    if !(200..300).contains(&reply.status)
        || reply.body.get("success").and_then(Value::as_bool) == Some(false)
    {
        if (400..500).contains(&reply.status) {
            return Err(refusal_from_reply(&reply, None));
        }
        let reason = text(&reply.body, "message");
        let reason = if reason.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            clean(reason)
        };
        return Err(
            CliError::new(Code::Failed, t!("gpu.start.maybe_started", reason))
                .hint(t!("gpu.start.maybe_started_hint", key)),
        );
    }

    let instance = reply.body.get("instance").unwrap_or(&Value::Null);
    let id = instance
        .get("userGpuInstanceId")
        .and_then(Value::as_i64)
        .unwrap_or(0);

    if plan.wait && id > 0 {
        return poll_until_ready(backend, json, id, plan.wait_timeout_secs, Some(instance)).await;
    }

    if json {
        let out = json!({
            "replayed": reply.body.get("replayed").and_then(Value::as_bool).unwrap_or(false),
            "idempotencyKey": key,
            "instance": sanitize_instance_json(instance),
        });
        crate::print_json(&out);
        return Ok(Outcome::Done(String::new()));
    }

    Ok(Outcome::Done(t!(
        "gpu.start.started",
        id,
        gpu = resolved.gpu_name,
        model = model_display_name(plan.provisioning_model),
        region = region_display_name(&plan.region),
        status = status_display_name(text(instance, "status")),
        expires_at = clean(text(instance, "expiresAt")),
        budget = euros(
            instance
                .get("maxBudgetEurCents")
                .and_then(Value::as_u64)
                .unwrap_or(resolved.effective_budget_cents)
        ),
    )))
}
