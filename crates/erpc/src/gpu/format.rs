// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

#[cfg(doc)]
use super::GpuBackend;
use super::{
    ApiError, CliError, Code, MAX_MINUTES, MIN_MINUTES, Map, PUBLIC_INSTANCE_FIELDS, Reply, Value,
    clean, json,
};

// ------------------------------------------------- formatting & projection

pub(super) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

pub(super) fn euros(cents: u64) -> String {
    format!("€{}.{:02}", cents / 100, cents % 100)
}

pub(super) fn euros_plain(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

pub(super) fn tier_display_name(tier: &str) -> String {
    if tier.is_empty() {
        "ERPC GPU".to_owned()
    } else {
        format!("NVIDIA {}", clean(tier).replace('_', " ").to_uppercase())
    }
}

pub(super) fn region_display_name(region: &str) -> String {
    match region {
        "europe" => t!("gpu.region.europe"),
        "us" => t!("gpu.region.us"),
        "tokyo" => t!("gpu.region.tokyo"),
        other => clean(other),
    }
}

pub(super) fn region_english_name(region: &str) -> String {
    match region {
        "europe" => "Europe (Netherlands)".to_owned(),
        "us" => "US (Iowa)".to_owned(),
        "tokyo" => "Asia (Tokyo)".to_owned(),
        other => other.to_owned(),
    }
}

pub(super) fn model_display_name(model: &str) -> String {
    match model {
        "spot" => t!("gpu.model.spot"),
        "on_demand" => t!("gpu.model.on_demand"),
        other => clean(other),
    }
}

pub(super) fn status_display_name(status: &str) -> String {
    match status {
        "provisioning" => t!("gpu.status.provisioning"),
        "active" => t!("gpu.status.active"),
        "stopping" => t!("gpu.status.stopping"),
        "terminated" => t!("gpu.status.terminated"),
        "preempted" => t!("gpu.status.preempted"),
        "failed" => t!("gpu.status.failed"),
        other => clean(other),
    }
}

pub(super) fn format_minutes(minutes: u32) -> String {
    match (minutes / 60, minutes % 60) {
        (0, m) => t!("gpu.duration.minutes", m),
        (h, 0) => t!("gpu.duration.hours", h),
        (h, m) => t!("gpu.duration.hours_minutes", h, m),
    }
}

pub(super) fn format_remaining_seconds(seconds: u64) -> String {
    if seconds == 0 {
        return "-".to_owned();
    }
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    if hours > 0 {
        format!("{hours}h {minutes:02}m")
    } else if minutes > 0 {
        format!("{minutes}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

pub(super) fn is_live_status(status: &str) -> bool {
    matches!(status, "provisioning" | "active" | "stopping")
}

pub(super) fn was_charged(row: &Value) -> bool {
    match row.get("spentEurCents").and_then(Value::as_i64) {
        Some(cents) => cents > 0,
        None => row
            .get("activatedAt")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
    }
}

pub(super) fn sanitize_instance_json(row: &Value) -> Value {
    let mut out = Map::new();
    for field in PUBLIC_INSTANCE_FIELDS {
        if let Some(value) = row.get(*field) {
            out.insert((*field).to_owned(), value.clone());
        }
    }
    let tier = text(row, "tier");
    if !tier.is_empty() {
        out.insert("gpu".to_owned(), json!(tier_display_name(tier)));
    }
    let region = text(row, "region");
    if !region.is_empty() {
        out.insert("regionName".to_owned(), json!(region_english_name(region)));
    }
    Value::Object(out)
}

pub(super) fn sanitize_catalog_json(raw: &Value) -> Value {
    let plans: Vec<Value> = raw
        .get("plans")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|plan| {
            let tier = text(plan, "tier");
            let region = text(plan, "region");
            let available = plan
                .get("launchAvailable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cents = plan.get("hourlyCents").and_then(Value::as_u64).unwrap_or(0);
            let (hourly_val, eur_val) = if available {
                let eur = u32::try_from(cents).map_or(0.0, |c| f64::from(c) / 100.0);
                (json!(cents), json!(eur))
            } else {
                (Value::Null, Value::Null)
            };
            let display = plan
                .get("displayName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or_else(|| tier_display_name(tier), str::to_owned);
            json!({
                "tier": tier,
                "displayName": display,
                "region": region,
                "regionName": region_english_name(region),
                "provisioningModel": text(plan, "provisioningModel"),
                "hourlyCents": hourly_val,
                "eurPerHour": eur_val,
                "launchAvailable": available,
            })
        })
        .collect();
    let presets: Vec<Value> = raw
        .get("presets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|preset| {
            json!({
                "id": text(preset, "id"),
                "name": text(preset, "name"),
                "default": preset.get("default").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect();
    let min = raw
        .get("ttlMinutes")
        .and_then(|t| t.get("min"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(MIN_MINUTES));
    let max = raw
        .get("ttlMinutes")
        .and_then(|t| t.get("max"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(MAX_MINUTES));
    json!({
        "currency": "eur",
        "ttlMinutes": { "min": min, "max": max },
        "presets": presets,
        "plans": plans,
    })
}

pub(super) fn fields(rows: &[(String, String)]) -> String {
    let width = rows
        .iter()
        .map(|(k, _)| console::measure_text_width(k))
        .max()
        .unwrap_or(0);
    rows.iter()
        .map(|(k, v)| {
            let pad = width.saturating_sub(console::measure_text_width(k)) + 2;
            format!("  {k}{}{v}", " ".repeat(pad))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn table(rows: &[Vec<String>]) -> String {
    let columns = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..columns)
        .map(|c| {
            rows.iter()
                .map(|r| console::measure_text_width(&r[c]))
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (c, cell) in row.iter().enumerate() {
                line.push_str(cell);
                if c + 1 < row.len() {
                    let pad = widths[c].saturating_sub(console::measure_text_width(cell)) + 2;
                    line.push_str(&" ".repeat(pad));
                }
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn dashboard_url(path: &str) -> String {
    let code = crate::cli::i18n::lang().code();
    format!("https://dashboard.erpc.global/{code}{path}")
}

pub(super) fn classify_read_error(error: ApiError) -> CliError {
    match error {
        ApiError::Unauthorized => CliError::new(Code::NotSignedIn, t!("gpu.error.session_refused")),
        ApiError::Http(http) => crate::cli::error::classify(&http),
        other => CliError::new(Code::Failed, clean(&other.to_string())),
    }
}

pub(super) fn is_deliberate_api_error(error: &ApiError) -> bool {
    match error {
        ApiError::Unauthorized | ApiError::NoAccount => true,
        ApiError::Http(http) => crate::cli::error::classify(http).code != Code::Network,
        ApiError::Status(status) | ApiError::Refused { status, .. } => (400..500).contains(status),
        _ => false,
    }
}

pub(super) fn refusal_from_reply(reply: &Reply, id: Option<i64>) -> CliError {
    let code = text(&reply.body, "code");
    let raw_msg = text(&reply.body, "message");
    let base_msg = if raw_msg.is_empty() {
        t!("gpu.error.http_refused", status = reply.status)
    } else if code.is_empty() {
        clean(raw_msg)
    } else {
        format!("{} ({})", clean(raw_msg), clean(code))
    };
    let err = CliError::new(Code::Failed, base_msg);
    match code {
        "SSH_KEY_REQUIRED" | "SSH_KEY_INCOMPATIBLE" => err.hint(t!(
            "gpu.start.ssh_hint",
            url = dashboard_url("/user/settings/ssh")
        )),
        "PAYMENT_AUTH_REQUIRED" => err.hint(t!(
            "gpu.error.payment_auth_hint",
            url = dashboard_url("/user/gpu")
        )),
        "INSUFFICIENT_HEADROOM" => err.hint(t!(
            "gpu.error.credit_hint",
            url = dashboard_url("/user/billing")
        )),
        "GPU_SKU_LAUNCH_UNAVAILABLE" | "UNKNOWN_GPU_SKU" => {
            err.hint(t!("gpu.start.unavailable_hint"))
        }
        "GPU_NOT_FOUND" => err.hint(t!("gpu.show.hint_list")),
        "GPU_TTL_CEILING_REACHED" => {
            if let Some(id) = id {
                CliError::new(Code::Failed, t!("gpu.extend.ceiling_reached", id))
            } else {
                err
            }
        }
        "GPU_BUDGET_CAP_EXCEEDED" => err.hint(t!("gpu.error.budget_cap_exceeded_hint")),
        _ if reply.status == 400 && raw_msg.to_ascii_lowercase().contains("payment") => {
            err.hint(t!(
                "gpu.error.payment_auth_hint",
                url = dashboard_url("/user/gpu")
            ))
        }
        _ if reply.status >= 500 => err.hint(t!(
            "gpu.error.support_hint",
            url = dashboard_url("/user/support")
        )),
        _ => err,
    }
}
