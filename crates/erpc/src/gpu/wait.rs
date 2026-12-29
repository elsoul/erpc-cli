// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Code, Duration, FAST_POLL_INTERVAL, FAST_POLL_WINDOW, GpuBackend,
    MAX_TRANSIENT_POLL_FAILURES, Outcome, SETTLED_POLL_INTERVAL, Value, api, classify_read_error,
    clean, dashboard_url, euros, is_deliberate_api_error, model_display_name, region_display_name,
    sanitize_instance_json, status_display_name, text, tier_display_name, was_charged,
};

pub(super) async fn run_wait<B: GpuBackend>(
    backend: &B,
    json: bool,
    id: i64,
    timeout_secs: u64,
) -> Result<Outcome, CliError> {
    poll_until_ready(backend, json, id, timeout_secs, None).await
}

pub(super) fn has_ssh_target(row: &Value) -> bool {
    !text(row, "sshHost").is_empty() || !text(row, "publicIp").is_empty()
}

pub(super) fn wait_timeout_error(
    id: i64,
    status: &str,
    timeout_secs: u64,
    row: Option<&Value>,
) -> CliError {
    let err = if status == "active" {
        CliError::new(
            Code::Failed,
            t!("gpu.wait.timeout_ssh", id, seconds = timeout_secs),
        )
        .hint(t!("gpu.wait.timeout_ssh_hint", id))
    } else {
        CliError::new(
            Code::Failed,
            t!(
                "gpu.wait.timeout",
                id,
                status = status_display_name(status),
                seconds = timeout_secs
            ),
        )
        .hint(t!("gpu.wait.timeout_hint", id))
    };
    if let Some(row) = row {
        err.details(sanitize_instance_json(row))
    } else {
        err
    }
}

pub(super) fn announce_poll_progress(
    json: bool,
    id: i64,
    status: &str,
    row: &Value,
    announced: &mut bool,
    announced_capacity: &mut bool,
) {
    if json {
        return;
    }
    if status == "provisioning"
        && let Some(until) = row
            .get("capacityWaitUntil")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        if !*announced_capacity {
            *announced_capacity = true;
            crate::cli::interrupt::say(&t!(
                "gpu.wait.waiting_capacity",
                id,
                region = region_display_name(text(row, "region")),
                until = clean(until),
            ));
        }
    } else if !*announced {
        *announced = true;
        crate::cli::interrupt::say(&t!(
            "gpu.wait.waiting",
            id,
            gpu = tier_display_name(text(row, "tier")),
            region = region_display_name(text(row, "region")),
        ));
    }
}

pub(super) async fn poll_until_ready<B: GpuBackend>(
    backend: &B,
    json: bool,
    id: i64,
    timeout_secs: u64,
    initial_instance: Option<&Value>,
) -> Result<Outcome, CliError> {
    let mut waited = Duration::ZERO;
    let max_wait = Duration::from_secs(timeout_secs);
    let mut transient_failures = 0u32;
    let mut announced = false;
    let mut announced_capacity = false;
    let mut last_status = "provisioning".to_owned();

    if let Some(row) = initial_instance
        && text(row, "status") == "active"
        && has_ssh_target(row)
    {
        return Ok(ready_outcome(json, row));
    }

    loop {
        match backend.status().await {
            Ok(reply) => {
                transient_failures = 0;
                if let Some(row) = api::instance(&reply, id) {
                    let status = text(row, "status");
                    if !status.is_empty() {
                        last_status.clear();
                        last_status.push_str(status);
                    }
                    match status {
                        "active" if has_ssh_target(row) => return Ok(ready_outcome(json, row)),
                        "active" | "provisioning" => announce_poll_progress(
                            json,
                            id,
                            status,
                            row,
                            &mut announced,
                            &mut announced_capacity,
                        ),
                        "failed" => return Err(failed_wait_error(row, id)),
                        "preempted" => {
                            return Err(CliError::new(Code::Failed, t!("gpu.wait.preempted", id))
                                .details(sanitize_instance_json(row)));
                        }
                        "terminated" | "stopping" => {
                            return Err(CliError::new(Code::Failed, t!("gpu.wait.terminated", id))
                                .details(sanitize_instance_json(row)));
                        }
                        _ => {}
                    }
                    if waited >= max_wait {
                        return Err(wait_timeout_error(id, status, timeout_secs, Some(row)));
                    }
                } else if initial_instance.is_none() || waited >= Duration::from_secs(60) {
                    return Err(CliError::new(Code::Failed, t!("gpu.show.not_found", id))
                        .hint(t!("gpu.show.hint_list")));
                }
            }
            Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
            Err(e) => {
                transient_failures += 1;
                if transient_failures >= MAX_TRANSIENT_POLL_FAILURES {
                    return Err(classify_read_error(e));
                }
            }
        }

        let step = if waited < FAST_POLL_WINDOW && !announced_capacity {
            FAST_POLL_INTERVAL
        } else {
            SETTLED_POLL_INTERVAL
        };
        let pause = step.min(max_wait.saturating_sub(waited));
        if pause.is_zero() {
            return Err(wait_timeout_error(id, &last_status, timeout_secs, None));
        }
        backend.sleep(pause).await;
        waited += pause;
    }
}

pub(super) fn ready_outcome(json: bool, row: &Value) -> Outcome {
    if json {
        crate::print_json(&sanitize_instance_json(row));
        return Outcome::Done(String::new());
    }
    let id = row
        .get("userGpuInstanceId")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let ssh = row
        .get("sshHost")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || {
                let ip = text(row, "publicIp");
                let user = row
                    .get("sshUser")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("erpc");
                if ip.is_empty() {
                    "-".to_owned()
                } else {
                    format!("ssh {}@{}", clean(user), clean(ip))
                }
            },
            |h| format!("ssh {}", clean(h)),
        );
    let budget = euros(
        row.get("maxBudgetEurCents")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    );
    Outcome::Done(t!(
        "gpu.wait.ready",
        id,
        ssh,
        expires_at = clean(text(row, "expiresAt")),
        budget,
    ))
}

pub(super) fn failed_wait_error(row: &Value, id: i64) -> CliError {
    let details = sanitize_instance_json(row);
    if text(row, "terminalReason") == "capacity_unavailable" {
        let model = text(row, "provisioningModel");
        let hint = if model == "spot" {
            t!("gpu.wait.no_capacity_spot_hint")
        } else {
            t!("gpu.wait.no_capacity_od_hint")
        };
        return CliError::new(
            Code::Failed,
            t!(
                "gpu.wait.no_capacity",
                id,
                gpu = tier_display_name(text(row, "tier")),
                model = model_display_name(model),
                region = region_display_name(text(row, "region")),
            ),
        )
        .hint(hint)
        .details(details);
    }
    if was_charged(row) {
        CliError::new(Code::Failed, t!("gpu.wait.failed_charged", id))
            .hint(t!(
                "gpu.error.support_hint",
                url = dashboard_url("/user/support")
            ))
            .details(details)
    } else {
        CliError::new(Code::Failed, t!("gpu.wait.failed_uncharged", id))
            .hint(t!(
                "gpu.error.support_hint",
                url = dashboard_url("/user/support")
            ))
            .details(details)
    }
}
