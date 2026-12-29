// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Code, ExtendPlan, GpuBackend, Outcome, Value, api, classify_read_error, clean,
    compute_extension, euros, euros_plain, fields, format_minutes, is_deliberate_api_error,
    is_live_status, json, refusal_from_reply, region_display_name, sanitize_instance_json,
    status_display_name, text, tier_display_name, usage, was_charged,
};

pub(super) fn decide_extend_budget(
    row: &Value,
    plan: &ExtendPlan,
) -> Result<(u64, u32, Option<u64>), CliError> {
    let status = text(row, "status");
    if !matches!(status, "provisioning" | "active") {
        return Err(CliError::new(
            Code::Failed,
            t!(
                "gpu.extend.not_extendable",
                id = plan.id,
                status = status_display_name(status)
            ),
        ));
    }

    let current_budget = row
        .get("maxBudgetEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if let Some(asked_budget) = plan.budget_cents
        && asked_budget < current_budget
    {
        return Err(usage(t!(
            "gpu.extend.budget_lowered",
            to = euros(asked_budget),
            from = euros(current_budget)
        )));
    }

    let calc = compute_extension(row, plan.additional_minutes);
    if let Some(c) = calc
        && c.ceiling_reached
    {
        return Err(CliError::new(
            Code::Failed,
            t!("gpu.extend.ceiling_reached", id = plan.id),
        ));
    }

    let effective_minutes = calc.map_or(plan.additional_minutes, |c| c.clamped_minutes);
    let required_budget = calc.map_or(current_budget, |c| c.required_budget_cents);

    let budget_to_send = match plan.budget_cents {
        Some(explicit) => {
            if explicit < required_budget {
                return Err(usage(t!(
                    "gpu.extend.budget_needed_with_yes",
                    id = plan.id,
                    time = format_minutes(effective_minutes),
                    from = euros(explicit),
                    needed = euros(required_budget),
                ))
                .hint(t!(
                    "gpu.extend.budget_needed_hint",
                    needed_plain = euros_plain(required_budget)
                )));
            }
            Some(explicit)
        }
        None if required_budget > current_budget => {
            if plan.yes {
                return Err(CliError::new(
                    Code::Failed,
                    t!(
                        "gpu.extend.budget_needed_with_yes",
                        id = plan.id,
                        time = format_minutes(effective_minutes),
                        from = euros(current_budget),
                        needed = euros(required_budget),
                    ),
                )
                .hint(t!(
                    "gpu.extend.budget_needed_hint",
                    needed_plain = euros_plain(required_budget)
                )));
            }
            Some(required_budget)
        }
        None => None,
    };
    Ok((current_budget, effective_minutes, budget_to_send))
}

pub(super) fn format_extend_summary(
    row: &Value,
    plan: &ExtendPlan,
    current_budget: u64,
    effective_minutes: u32,
    budget_to_send: Option<u64>,
) -> String {
    let hourly = row.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
    let add_text = if effective_minutes < plan.additional_minutes {
        t!(
            "gpu.extend.clamped_add_line",
            clamped = format_minutes(effective_minutes),
            asked = format_minutes(plan.additional_minutes),
        )
    } else {
        t!(
            "gpu.extend.add_line",
            time = format_minutes(plan.additional_minutes)
        )
    };
    let budget_text = match budget_to_send {
        Some(new_cap) if new_cap > current_budget => t!(
            "gpu.extend.budget_raise",
            from = euros(current_budget),
            to = euros(new_cap)
        ),
        Some(same) => t!("gpu.extend.budget_keep", budget = euros(same)),
        None => t!("gpu.extend.budget_keep", budget = euros(current_budget)),
    };
    let rows = vec![
        (t!("gpu.label.gpu"), tier_display_name(text(row, "tier"))),
        (
            t!("gpu.label.region"),
            region_display_name(text(row, "region")),
        ),
        (
            t!("gpu.label.price"),
            t!("gpu.catalog.per_hour", rate = euros(hourly)),
        ),
        (
            t!("gpu.label.auto_end"),
            format!(
                "{} ({add_text})",
                t!(
                    "gpu.extend.ends_now_line",
                    expires_at = clean(text(row, "expiresAt"))
                )
            ),
        ),
        (t!("gpu.label.budget_cap"), budget_text),
    ];
    format!(
        "{}\n{}",
        t!("gpu.extend.heading", id = plan.id),
        fields(&rows)
    )
}

pub(super) async fn run_extend<B, ConfirmFn>(
    backend: &B,
    json: bool,
    plan: ExtendPlan,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: GpuBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    let status_reply = backend.status().await.map_err(classify_read_error)?;
    let Some(row) = api::instance(&status_reply, plan.id) else {
        return Err(
            CliError::new(Code::Failed, t!("gpu.show.not_found", id = plan.id))
                .hint(t!("gpu.show.hint_list")),
        );
    };
    let (current_budget, effective_minutes, budget_to_send) = decide_extend_budget(row, &plan)?;

    if !json || !plan.yes {
        crate::cli::interrupt::say(&format_extend_summary(
            row,
            &plan,
            current_budget,
            effective_minutes,
            budget_to_send,
        ));
    }
    confirm(plan.yes, &t!("gpu.extend.not_extended", id = plan.id))?;

    let reply = match backend
        .extend(plan.id, plan.additional_minutes, budget_to_send)
        .await
    {
        Ok(reply) => reply,
        Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
        Err(e) => {
            return Err(CliError::new(
                Code::Network,
                t!("gpu.extend.maybe_extended", reason = clean(&e.to_string())),
            )
            .hint(t!("gpu.extend.maybe_extended_hint", id = plan.id)));
        }
    };

    if !(200..300).contains(&reply.status)
        || reply.body.get("success").and_then(Value::as_bool) == Some(false)
    {
        if (400..500).contains(&reply.status) {
            return Err(refusal_from_reply(&reply, Some(plan.id)));
        }
        let reason = text(&reply.body, "message");
        let reason = if reason.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            clean(reason)
        };
        return Err(
            CliError::new(Code::Failed, t!("gpu.extend.maybe_extended", reason))
                .hint(t!("gpu.extend.maybe_extended_hint", id = plan.id)),
        );
    }

    let updated = reply.body.get("instance").unwrap_or(row);
    let clamped = reply
        .body
        .get("clampedAdditionalMinutes")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(effective_minutes);
    let signal_delivered = reply
        .body
        .get("workflowSignalDelivered")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    if json {
        crate::print_json(&json!({
            "clampedAdditionalMinutes": clamped,
            "workflowSignalDelivered": signal_delivered,
            "instance": sanitize_instance_json(updated),
        }));
        return Ok(Outcome::Done(String::new()));
    }

    let new_cap = updated
        .get("maxBudgetEurCents")
        .and_then(Value::as_u64)
        .or(budget_to_send)
        .unwrap_or(current_budget);
    let mut out = t!(
        "gpu.extend.done",
        id = plan.id,
        added = format_minutes(clamped),
        expires_at = clean(text(updated, "expiresAt")),
        budget = euros(new_cap),
    );
    if !signal_delivered {
        out.push('\n');
        out.push_str(&t!("gpu.extend.signal_deferred"));
    }
    Ok(Outcome::Done(out))
}

pub(super) fn format_end_summary(id: i64, row: &Value) -> String {
    let status = text(row, "status");
    let gpu_name = tier_display_name(text(row, "tier"));
    let region_name = region_display_name(text(row, "region"));
    let charge_note = if status != "active" && !was_charged(row) {
        t!("gpu.end.charged_provisioning")
    } else {
        t!("gpu.end.charged_active")
    };
    let rows = vec![
        (t!("gpu.label.gpu"), gpu_name),
        (t!("gpu.label.region"), region_name),
        (t!("gpu.label.status"), status_display_name(status)),
        (t!("gpu.label.note"), charge_note),
        (t!("gpu.label.note"), t!("gpu.end.disk_note")),
    ];
    format!("{}\n{}", t!("gpu.end.heading", id), fields(&rows))
}

pub(super) async fn run_end<B, ConfirmFn>(
    backend: &B,
    json: bool,
    id: i64,
    yes: bool,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: GpuBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    let status_reply = backend.status().await.map_err(classify_read_error)?;
    let Some(row) = api::instance(&status_reply, id) else {
        return Err(CliError::new(Code::Failed, t!("gpu.show.not_found", id))
            .hint(t!("gpu.show.hint_list")));
    };
    let status = text(row, "status");
    if matches!(status, "terminated" | "preempted" | "failed") {
        return Err(CliError::new(
            Code::Failed,
            t!(
                "gpu.end.already_ended",
                id,
                status = status_display_name(status)
            ),
        ));
    }
    let eligible = row
        .get("endHourlyEligible")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| is_live_status(status));
    if !eligible {
        return Err(CliError::new(
            Code::Failed,
            t!(
                "gpu.end.not_endable",
                id,
                status = status_display_name(status)
            ),
        ));
    }

    let gpu_name = tier_display_name(text(row, "tier"));
    let region_name = region_display_name(text(row, "region"));
    if !json || !yes {
        crate::cli::interrupt::say(&format_end_summary(id, row));
    }

    confirm(yes, &t!("gpu.end.not_ended", id))?;

    let reply = match backend.end(id).await {
        Ok(reply) => reply,
        Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
        Err(e) => {
            return Err(CliError::new(
                Code::Network,
                t!("gpu.end.maybe_ended", reason = clean(&e.to_string())),
            )
            .hint(t!("gpu.end.maybe_ended_hint", id)));
        }
    };

    if !(200..300).contains(&reply.status)
        || reply.body.get("success").and_then(Value::as_bool) == Some(false)
    {
        if (400..500).contains(&reply.status) {
            return Err(refusal_from_reply(&reply, Some(id)));
        }
        let reason = text(&reply.body, "message");
        let reason = if reason.is_empty() {
            format!("HTTP {}", reply.status)
        } else {
            clean(reason)
        };
        return Err(
            CliError::new(Code::Failed, t!("gpu.end.maybe_ended", reason))
                .hint(t!("gpu.end.maybe_ended_hint", id)),
        );
    }

    let updated = reply.body.get("instance").unwrap_or(row);
    if json {
        crate::print_json(&json!({
            "alreadyTerminated": reply.body.get("alreadyTerminated").and_then(Value::as_bool).unwrap_or(false),
            "instance": sanitize_instance_json(updated),
        }));
        return Ok(Outcome::Done(String::new()));
    }

    Ok(Outcome::Done(t!(
        "gpu.end.done",
        id,
        gpu = gpu_name,
        region = region_name,
    )))
}
