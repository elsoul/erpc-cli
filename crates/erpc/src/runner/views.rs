// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, CliError, Code, DEFAULT_GITHUB_APP_INSTALL_URL, Map, Outcome, PUBLIC_RUN_FIELDS,
    Reply, RunnerBackend, Value, checked_public_url, clean, euros, euros_signed, fields,
    format_ram_mib, json, table, text, trust_tier_display,
};

pub(super) fn dashboard_url(path: &str) -> String {
    let code = crate::cli::i18n::lang().code();
    format!("https://dashboard.erpc.global/{code}{path}")
}

pub(super) fn classify_read_error(error: ApiError) -> CliError {
    match error {
        ApiError::Unauthorized => {
            CliError::new(Code::NotSignedIn, t!("runner.error.session_refused"))
                .hint(t!("runner.error.login_hint"))
        }
        ApiError::NoAccount => CliError::new(Code::NotSignedIn, t!("runner.error.no_account")),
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

pub(super) fn refusal_from_reply(reply: &Reply, install_url: &str) -> CliError {
    let code = text(&reply.body, "code");
    let raw_msg = text(&reply.body, "message");
    let base_msg = if raw_msg.is_empty() {
        t!("runner.error.http_refused", status = reply.status)
    } else if code.is_empty() {
        clean(raw_msg)
    } else {
        format!("{} ({})", clean(raw_msg), clean(code))
    };
    let err = CliError::new(Code::Failed, base_msg);
    match code {
        "device_flow_disabled" => err.hint(t!(
            "runner.error.device_flow_disabled_hint",
            url = dashboard_url("/user/runner")
        )),
        "github_unavailable" => err.hint(t!("runner.error.github_unavailable_hint")),
        "device_session_expired" | "verification_ticket_expired" | "invalid_device_session" => {
            err.hint(t!("runner.link.retry_hint"))
        }
        "installation_not_verified" | "invalid_verification_ticket" => {
            err.hint(t!("runner.link.install_app_hint", url = install_url))
        }
        "installation_already_linked" => err.hint(t!(
            "runner.error.already_linked_other_hint",
            url = dashboard_url("/user/support")
        )),
        "installation_not_linked" => err.hint(t!("runner.installations.hint_list")),
        _ if reply.status >= 500 => err.hint(t!(
            "runner.error.support_hint",
            url = dashboard_url("/user/support")
        )),
        _ => err,
    }
}

pub(super) fn sanitize_catalog_entry(entry: &Value) -> Value {
    let rate_cents = entry
        .get("rateCentsPerMinute")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let eur_per_min = u32::try_from(rate_cents).map_or(0.0, |c| f64::from(c) / 100.0);
    let price_id = text(entry, "priceId");
    json!({
        "size": entry.get("size").and_then(Value::as_u64).unwrap_or(0),
        "priceId": price_id,
        "vcpu": entry.get("vcpu").and_then(Value::as_u64).unwrap_or(0),
        "ramMib": entry.get("ramMib").and_then(Value::as_u64).unwrap_or(0),
        "diskGib": entry.get("diskGib").and_then(Value::as_u64).unwrap_or(0),
        "rateCentsPerMinute": rate_cents,
        "eurPerMinute": eur_per_min,
        "runsOn": ["self-hosted", price_id],
    })
}

pub(super) fn sanitize_installation_entry(entry: &Value) -> Value {
    json!({
        "installationId": entry.get("installationId").and_then(Value::as_u64).unwrap_or(0),
        "createdAt": text(entry, "createdAt"),
        "updatedAt": text(entry, "updatedAt"),
    })
}

pub(super) fn sanitize_overview_json(raw: &Value) -> Value {
    let data = raw.get("data").unwrap_or(raw);
    let limits = data.get("limits").unwrap_or(&Value::Null);
    let usage = data.get("usage").unwrap_or(&Value::Null);
    let installations: Vec<Value> = data
        .get("installations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(sanitize_installation_entry)
        .collect();
    let catalog: Vec<Value> = data
        .get("catalog")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(sanitize_catalog_entry)
        .collect();
    let install_url = checked_public_url(
        text(data, "githubAppInstallUrl"),
        DEFAULT_GITHUB_APP_INSTALL_URL,
    );
    json!({
        "currency": "eur",
        "trustTier": text(data, "trustTier"),
        "balanceCents": data.get("balanceCents").and_then(Value::as_i64).unwrap_or(0),
        "availableBalanceCents": data.get("availableBalanceCents").and_then(Value::as_u64).unwrap_or(0),
        "limits": {
            "concurrentRunners": limits.get("concurrentRunners").and_then(Value::as_u64).unwrap_or(0),
            "maxRunMinutes": limits.get("maxRunMinutes").and_then(Value::as_u64).unwrap_or(0),
            "minutesPer24h": limits.get("minutesPer24h").and_then(Value::as_u64).unwrap_or(0),
        },
        "usage": {
            "activeRunners": usage.get("activeRunners").and_then(Value::as_u64).unwrap_or(0),
            "minutesInWindow": usage.get("minutesInWindow").and_then(Value::as_u64).unwrap_or(0),
            "unbilledCents": usage.get("unbilledCents").and_then(Value::as_u64).unwrap_or(0),
        },
        "installations": installations,
        "catalog": catalog,
        "githubAppInstallUrl": install_url,
    })
}

pub(super) fn sanitize_run_json(row: &Value) -> Value {
    let mut out = Map::new();
    for field in PUBLIC_RUN_FIELDS {
        if let Some(value) = row.get(*field) {
            out.insert((*field).to_owned(), value.clone());
        }
    }
    Value::Object(out)
}

// ------------------------------------------------- subcommand handlers

pub(super) async fn run_overview<B: RunnerBackend>(
    backend: &B,
    json: bool,
) -> Result<Outcome, CliError> {
    let raw = backend.overview().await.map_err(classify_read_error)?;
    let clean_json = sanitize_overview_json(&raw);
    if json {
        crate::print_json(&clean_json);
        return Ok(Outcome::Done(String::new()));
    }

    let available = clean_json["availableBalanceCents"].as_u64().unwrap_or(0);
    let balance = clean_json["balanceCents"].as_i64().unwrap_or(0);
    let reserved = clean_json["usage"]["unbilledCents"].as_u64().unwrap_or(0);
    let active_runners = clean_json["usage"]["activeRunners"].as_u64().unwrap_or(0);
    let concurrent_limit = clean_json["limits"]["concurrentRunners"]
        .as_u64()
        .unwrap_or(0);
    let minutes_used = clean_json["usage"]["minutesInWindow"].as_u64().unwrap_or(0);
    let minutes_limit = clean_json["limits"]["minutesPer24h"].as_u64().unwrap_or(0);
    let max_run_min = clean_json["limits"]["maxRunMinutes"].as_u64().unwrap_or(0);
    let installations = clean_json["installations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let install_summary = if installations.is_empty() {
        t!("runner.overview.no_installations")
    } else {
        let ids: Vec<String> = installations
            .iter()
            .filter_map(|i| i.get("installationId").and_then(Value::as_u64))
            .map(|id| format!("#{id}"))
            .collect();
        format!("{} ({})", installations.len(), ids.join(", "))
    };

    let rows = vec![
        (
            t!("runner.label.available_credit"),
            t!(
                "runner.overview.credit_line",
                available = euros(available),
                total = euros_signed(balance),
                reserved = euros(reserved)
            ),
        ),
        (
            t!("runner.label.trust_tier"),
            trust_tier_display(text(&clean_json, "trustTier")),
        ),
        (
            t!("runner.label.active_runners"),
            format!("{active_runners} / {concurrent_limit}"),
        ),
        (
            t!("runner.label.minutes_24h"),
            t!(
                "runner.overview.minutes_line",
                used = minutes_used,
                limit = minutes_limit
            ),
        ),
        (
            t!("runner.label.max_run"),
            t!("runner.overview.max_run_line", minutes = max_run_min),
        ),
        (t!("runner.label.installations"), install_summary),
    ];

    let mut out = fields(&rows);
    if installations.is_empty() {
        let install_url = text(&clean_json, "githubAppInstallUrl");
        out.push_str("\n\n");
        out.push_str(&t!("runner.overview.setup_hint", url = clean(install_url)));
    }
    Ok(Outcome::Done(out))
}

pub(super) async fn run_catalog<B: RunnerBackend>(
    backend: &B,
    json: bool,
) -> Result<Outcome, CliError> {
    let raw = backend.overview().await.map_err(classify_read_error)?;
    let clean_overview = sanitize_overview_json(&raw);
    let catalog = clean_overview["catalog"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let limits = clean_overview["limits"].clone();
    if json {
        crate::print_json(&json!({
            "currency": "eur",
            "limits": limits,
            "catalog": catalog,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if catalog.is_empty() {
        return Ok(Outcome::Done(t!("runner.catalog.empty")));
    }
    let mut rows = vec![vec![
        t!("runner.table.label"),
        t!("runner.table.vcpu"),
        t!("runner.table.ram"),
        t!("runner.table.ssd"),
        t!("runner.table.rate"),
        t!("runner.table.workflow"),
    ]];
    for entry in &catalog {
        let label = clean(text(entry, "priceId"));
        let vcpu = entry.get("vcpu").and_then(Value::as_u64).unwrap_or(0);
        let ram = entry.get("ramMib").and_then(Value::as_u64).unwrap_or(0);
        let disk = entry.get("diskGib").and_then(Value::as_u64).unwrap_or(0);
        let cents = entry
            .get("rateCentsPerMinute")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        rows.push(vec![
            label.clone(),
            format!("{vcpu} vCPU"),
            format_ram_mib(ram),
            format!("{disk} GiB"),
            t!("runner.catalog.per_minute", rate = euros(cents)),
            format!("runs-on: [self-hosted, {label}]"),
        ]);
    }
    let max_run = limits
        .get("maxRunMinutes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut out = table(&rows);
    out.push_str("\n\n");
    out.push_str(&t!("runner.catalog.footer", max_minutes = max_run));
    Ok(Outcome::Done(out))
}

pub(super) async fn run_installations<B: RunnerBackend>(
    backend: &B,
    json: bool,
) -> Result<Outcome, CliError> {
    let raw = backend.overview().await.map_err(classify_read_error)?;
    let clean_overview = sanitize_overview_json(&raw);
    let installations = clean_overview["installations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let install_url = clean_overview["githubAppInstallUrl"]
        .as_str()
        .unwrap_or(DEFAULT_GITHUB_APP_INSTALL_URL)
        .to_owned();
    if json {
        crate::print_json(&json!({
            "githubAppInstallUrl": install_url,
            "installations": installations,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if installations.is_empty() {
        return Ok(Outcome::Done(t!(
            "runner.installations.empty",
            url = clean(&install_url)
        )));
    }
    let mut rows = vec![vec![
        t!("runner.table.installation_id"),
        t!("runner.table.linked_at"),
        t!("runner.table.updated_at"),
    ]];
    for item in &installations {
        let id = item
            .get("installationId")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        rows.push(vec![
            id.to_string(),
            clean(text(item, "createdAt")),
            clean(text(item, "updatedAt")),
        ]);
    }
    Ok(Outcome::Done(table(&rows)))
}
