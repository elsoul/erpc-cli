// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Code, GpuBackend, MAX_MINUTES, MIN_MINUTES, Outcome, Value, api, classify_read_error,
    clean, euros, fields, format_minutes, format_remaining_seconds, is_live_status,
    model_display_name, region_display_name, sanitize_catalog_json, sanitize_instance_json,
    status_display_name, table, text, tier_display_name, was_charged,
};

pub(super) async fn run_catalog<B: GpuBackend>(
    backend: &B,
    json: bool,
) -> Result<Outcome, CliError> {
    let raw = backend.catalog().await.map_err(classify_read_error)?;
    let clean_json = sanitize_catalog_json(&raw);
    if json {
        crate::print_json(&clean_json);
        return Ok(Outcome::Done(String::new()));
    }
    let plans = clean_json
        .get("plans")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if plans.is_empty() {
        return Ok(Outcome::Done(t!("gpu.catalog.empty")));
    }
    let mut rows = vec![vec![
        t!("gpu.table.tier"),
        t!("gpu.table.gpu"),
        t!("gpu.table.region"),
        t!("gpu.table.model"),
        t!("gpu.table.price"),
        t!("gpu.table.availability"),
    ]];
    for plan in &plans {
        let available = plan
            .get("launchAvailable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let cents = plan.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
        let price_cell = if available {
            t!("gpu.catalog.per_hour", rate = euros(cents))
        } else {
            "-".to_owned()
        };
        let avail_cell = if available {
            t!("gpu.table.available")
        } else {
            t!("gpu.table.coming_soon")
        };
        rows.push(vec![
            clean(text(plan, "tier")),
            clean(text(plan, "displayName")),
            region_display_name(text(plan, "region")),
            model_display_name(text(plan, "provisioningModel")),
            price_cell,
            avail_cell,
        ]);
    }
    let mut out = table(&rows);
    let min = clean_json
        .get("ttlMinutes")
        .and_then(|v| v.get("min"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(MIN_MINUTES);
    let max = clean_json
        .get("ttlMinutes")
        .and_then(|v| v.get("max"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(MAX_MINUTES);
    let preset = clean_json
        .get("presets")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|p| p.get("default").and_then(Value::as_bool) == Some(true))
                .or_else(|| arr.first())
        })
        .map(|p| clean(text(p, "name")))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ERPC ML Ubuntu 24.04 (CUDA 12.8, PyTorch, uv)".to_owned());
    out.push_str("\n\n");
    out.push_str(&t!(
        "gpu.catalog.footer",
        min = format_minutes(min),
        max = format_minutes(max),
        preset
    ));
    Ok(Outcome::Done(out))
}

pub(super) async fn run_list<B: GpuBackend>(
    backend: &B,
    json: bool,
    all: bool,
) -> Result<Outcome, CliError> {
    let reply = backend.status().await.map_err(classify_read_error)?;
    let every: Vec<&Value> = reply
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect();
    let selected: Vec<&Value> = if all {
        every.clone()
    } else {
        every
            .iter()
            .copied()
            .filter(|row| is_live_status(text(row, "status")))
            .collect()
    };
    if json {
        let items: Vec<Value> = selected.into_iter().map(sanitize_instance_json).collect();
        crate::print_json(&Value::Array(items));
        return Ok(Outcome::Done(String::new()));
    }
    if selected.is_empty() {
        if all {
            return Ok(Outcome::Done(t!("gpu.list.empty_all")));
        }
        let ended = every.len();
        if ended > 0 {
            return Ok(Outcome::Done(t!("gpu.list.empty_live_with_ended", ended)));
        }
        return Ok(Outcome::Done(t!("gpu.list.empty_live")));
    }
    let mut rows = vec![vec![
        t!("gpu.table.id"),
        t!("gpu.table.gpu"),
        t!("gpu.table.region"),
        t!("gpu.table.model"),
        t!("gpu.table.status"),
        t!("gpu.table.remaining"),
        t!("gpu.table.spent_cap"),
        t!("gpu.table.ssh"),
    ]];
    for row in selected {
        let id = row
            .get("userGpuInstanceId")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let remaining = row
            .get("remainingSeconds")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let spent = row
            .get("spentEurCents")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cap = row
            .get("maxBudgetEurCents")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ssh = row
            .get("sshHost")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| "-".to_owned(), |h| format!("ssh {}", clean(h)));
        rows.push(vec![
            id.to_string(),
            tier_display_name(text(row, "tier")),
            region_display_name(text(row, "region")),
            model_display_name(text(row, "provisioningModel")),
            status_display_name(text(row, "status")),
            format_remaining_seconds(remaining),
            format!("{} / {}", euros(spent), euros(cap)),
            ssh,
        ]);
    }
    Ok(Outcome::Done(table(&rows)))
}

pub(super) fn show_status_note(status: &str, row: &Value) -> Option<String> {
    if status == "provisioning"
        && let Some(wait_until) = row
            .get("capacityWaitUntil")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        return Some(t!("gpu.show.capacity_wait", until = clean(wait_until)));
    }
    if status == "failed" {
        let note = if text(row, "terminalReason") == "capacity_unavailable" {
            t!("gpu.show.no_capacity")
        } else if was_charged(row) {
            t!("gpu.show.failed_charged")
        } else {
            t!("gpu.show.failed_uncharged")
        };
        return Some(note);
    }
    None
}

pub(super) async fn run_show<B: GpuBackend>(
    backend: &B,
    json: bool,
    id: i64,
) -> Result<Outcome, CliError> {
    let reply = backend.status().await.map_err(classify_read_error)?;
    let Some(row) = api::instance(&reply, id) else {
        return Err(CliError::new(Code::Failed, t!("gpu.show.not_found", id))
            .hint(t!("gpu.show.hint_list")));
    };
    if json {
        crate::print_json(&sanitize_instance_json(row));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(show_text(row)))
}

pub(super) fn show_text(row: &Value) -> String {
    let id = row
        .get("userGpuInstanceId")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let status = text(row, "status");
    let hourly = row.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
    let spent = row
        .get("spentEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cap = row
        .get("maxBudgetEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let remaining = row
        .get("remainingSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut rows = vec![
        (t!("gpu.label.id"), id.to_string()),
        (t!("gpu.label.gpu"), tier_display_name(text(row, "tier"))),
        (t!("gpu.label.tier"), clean(text(row, "tier"))),
        (
            t!("gpu.label.region"),
            region_display_name(text(row, "region")),
        ),
        (
            t!("gpu.label.model"),
            model_display_name(text(row, "provisioningModel")),
        ),
        (t!("gpu.label.status"), status_display_name(status)),
        (
            t!("gpu.label.price"),
            t!("gpu.catalog.per_hour", rate = euros(hourly)),
        ),
        (
            t!("gpu.label.spent_cap"),
            format!("{} / {}", euros(spent), euros(cap)),
        ),
        (t!("gpu.label.auto_end"), clean(text(row, "expiresAt"))),
    ];
    if is_live_status(status) {
        rows.push((
            t!("gpu.label.remaining"),
            format_remaining_seconds(remaining),
        ));
        let ceiling = text(row, "hardCeilingAt");
        if !ceiling.is_empty() {
            rows.push((t!("gpu.label.extendable_until"), clean(ceiling)));
        }
    }
    if let Some(ssh) = row
        .get("sshHost")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("gpu.label.ssh"), format!("ssh {}", clean(ssh))));
        rows.push((
            t!("gpu.label.python"),
            "/opt/erpc-ml/.venv/bin/python".to_owned(),
        ));
    }
    if let Some(note) = show_status_note(status, row) {
        rows.push((t!("gpu.label.note"), note));
    }
    let created = text(row, "createdAt");
    if !created.is_empty() {
        rows.push((t!("gpu.label.created_at"), clean(created)));
    }
    if let Some(activated) = row
        .get("activatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("gpu.label.activated_at"), clean(activated)));
    }
    if let Some(terminated) = row
        .get("terminatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("gpu.label.terminated_at"), clean(terminated)));
    }
    fields(&rows)
}
