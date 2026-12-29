// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::sync::Mutex;

use clap::Parser;
use erpc_core::i18n::Lang;
use serde_json::json;

use super::*;

fn parse_gpu(args: &[&str]) -> Action {
    let mut full = vec!["erpc", "gpu"];
    full.extend_from_slice(args);
    let cli = crate::Cli::try_parse_from(full).expect("valid gpu command");
    let Some(crate::Command::Gpu { action }) = cli.command else {
        panic!("expected Command::Gpu");
    };
    action
}

#[derive(Default)]
struct MockBackend {
    catalog: Mutex<VecDeque<Result<Value, ApiError>>>,
    status: Mutex<VecDeque<Result<Value, ApiError>>>,
    ssh: Mutex<VecDeque<Result<Reply, ApiError>>>,
    credit: Mutex<VecDeque<Result<Value, ApiError>>>,
    starts: Mutex<Vec<(Value, String)>>,
    start_replies: Mutex<VecDeque<Result<Reply, ApiError>>>,
    extends: Mutex<Vec<(i64, u32, Option<u64>)>>,
    extend_replies: Mutex<VecDeque<Result<Reply, ApiError>>>,
    ends: Mutex<Vec<i64>>,
    end_replies: Mutex<VecDeque<Result<Reply, ApiError>>>,
    slept: Mutex<Vec<Duration>>,
}

impl GpuBackend for MockBackend {
    fn catalog(&self) -> impl core::future::Future<Output = Result<Value, ApiError>> {
        core::future::ready(
            self.catalog
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(sample_catalog())),
        )
    }

    fn status(&self) -> impl core::future::Future<Output = Result<Value, ApiError>> {
        core::future::ready(
            self.status
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(json!({ "success": true, "totalCount": 0, "data": [] }))),
        )
    }

    fn ssh_keys(&self) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
        core::future::ready(self.ssh.lock().unwrap().pop_front().unwrap_or_else(|| {
                Ok(Reply {
                    status: 200,
                    body: json!({
                        "success": true,
                        "message": [{
                            "name": "mac",
                            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dev@mac"
                        }]
                    }),
                })
            }))
    }

    fn credit_snapshot(&self) -> impl core::future::Future<Output = Result<Value, ApiError>> {
        core::future::ready(self.credit.lock().unwrap().pop_front().unwrap_or_else(|| {
            Ok(json!({
                "success": true,
                "message": { "balance": { "balanceCents": 2500 }, "burnRateCentsPerHour": 0 }
            }))
        }))
    }

    fn start(
        &self,
        body: &Value,
        idempotency_key: &str,
    ) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
        self.starts
            .lock()
            .unwrap()
            .push((body.clone(), idempotency_key.to_owned()));
        core::future::ready(
            self.start_replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("a queued start reply"),
        )
    }

    fn extend(
        &self,
        id: i64,
        additional_minutes: u32,
        max_budget_eur_cents: Option<u64>,
    ) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
        self.extends
            .lock()
            .unwrap()
            .push((id, additional_minutes, max_budget_eur_cents));
        core::future::ready(
            self.extend_replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("a queued extend reply"),
        )
    }

    fn end(&self, id: i64) -> impl core::future::Future<Output = Result<Reply, ApiError>> {
        self.ends.lock().unwrap().push(id);
        core::future::ready(
            self.end_replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("a queued end reply"),
        )
    }

    fn sleep(&self, duration: Duration) -> impl core::future::Future<Output = ()> {
        self.slept.lock().unwrap().push(duration);
        core::future::ready(())
    }
}

fn sample_catalog() -> Value {
    json!({
        "success": true,
        "currency": "eur",
        "ttlMinutes": { "min": 30, "max": 1440 },
        "presets": [{
            "id": "erpc-ml-ubuntu2404-cuda128-py312",
            "name": "ERPC ML Ubuntu 24.04 (CUDA 12.8, PyTorch, uv)",
            "default": true
        }],
        "plans": [
            {
                "tier": "l4_24gb",
                "region": "europe",
                "provisioningModel": "spot",
                "productId": "internal_prod",
                "hourlyCents": 78,
                "displayName": "NVIDIA L4 24GB",
                "launchAvailable": true
            },
            {
                "tier": "l4_24gb",
                "region": "europe",
                "provisioningModel": "on_demand",
                "productId": "internal_prod",
                "hourlyCents": 128,
                "displayName": "NVIDIA L4 24GB",
                "launchAvailable": true
            },
            {
                "tier": "h100_80gb",
                "region": "europe",
                "provisioningModel": "on_demand",
                "productId": "internal_prod",
                "hourlyCents": 1800,
                "displayName": "NVIDIA H100 80GB",
                "launchAvailable": false
            }
        ]
    })
}

fn sample_instance(status: &str) -> Value {
    json!({
        "userGpuInstanceId": 101,
        "status": status,
        "tier": "l4_24gb",
        "region": "europe",
        "provisioningModel": "spot",
        "hourlyCents": 78,
        "spentEurCents": if status == "active" { 78 } else { 0 },
        "maxBudgetEurCents": 156,
        "maxRunDurationMinutes": 120,
        "createdAt": "2026-12-18T10:00:00.000Z",
        "activatedAt": if status == "active" { Value::String("2026-12-18T10:02:00.000Z".into()) } else { Value::Null },
        "expiresAt": "2026-12-18T12:02:00.000Z",
        "hardCeilingAt": "2026-12-18T14:02:00.000Z",
        "terminatedAt": null,
        "updatedAt": "2026-12-18T10:02:00.000Z",
        "publicIp": if status == "active" { Value::String("203.0.113.42".into()) } else { Value::Null },
        "sshUser": "erpc",
        "sshHost": if status == "active" { Value::String("erpc@203.0.113.42".into()) } else { Value::Null },
        "remainingSeconds": if status == "active" { 7000 } else { 7100 },
        "endHourlyEligible": true,
        "endHourlyBlockedReason": null,
        "terminalReason": null,
        "capacityWaitUntil": null,
        "internalSecretField": "never-leaked"
    })
}

#[test]
fn catalog_json_hides_placeholder_prices_for_unavailable_skus() {
    let out = sanitize_catalog_json(&sample_catalog());
    let plans = out["plans"].as_array().unwrap();
    assert_eq!(plans[0]["hourlyCents"], json!(78));
    assert_eq!(plans[2]["launchAvailable"], json!(false));
    assert_eq!(plans[2]["hourlyCents"], Value::Null);
    assert_eq!(plans[2]["eurPerHour"], Value::Null);
}

#[test]
fn durations_and_eur_budgets_parse_and_reject_invalid_inputs() {
    assert_eq!(parse_duration_minutes("30").unwrap(), 30);
    assert_eq!(parse_duration_minutes("30m").unwrap(), 30);
    assert_eq!(parse_duration_minutes("+45min").unwrap(), 45);
    assert_eq!(parse_duration_minutes("2h").unwrap(), 120);
    assert_eq!(parse_duration_minutes("1h30m").unwrap(), 90);
    assert_eq!(parse_duration_minutes("24h").unwrap(), 1440);
    for bad in ["", "2h10", "30s", "abc", "1h2h", "-10m"] {
        assert!(parse_duration_minutes(bad).is_err(), "{bad}");
    }

    assert_eq!(parse_eur_cents("5").unwrap(), 500);
    assert_eq!(parse_eur_cents("1.56").unwrap(), 156);
    assert_eq!(parse_eur_cents("€2.5").unwrap(), 250);
    assert_eq!(parse_eur_cents("2,50").unwrap(), 250);
    for bad in ["", "0", "0.00", "-1", "1.234", "abc"] {
        assert!(parse_eur_cents(bad).is_err(), "{bad}");
    }
}

#[test]
fn prepare_rejects_bad_arguments_and_headless_mutations_before_touching_session() {
    // Out-of-range duration (below 30m or above 24h).
    let below = prepare(
        parse_gpu(&[
            "start",
            "--tier",
            "l4",
            "--region",
            "europe",
            "--duration",
            "20m",
            "-y",
        ]),
        false,
    )
    .unwrap_err();
    assert_eq!(below.code, Code::Usage);

    // Missing --yes without a terminal is NeedsTerminal before reading credentials.
    let headless = prepare(
        parse_gpu(&[
            "start",
            "--tier",
            "l4",
            "--region",
            "europe",
            "--duration",
            "1h",
        ]),
        false,
    )
    .unwrap_err();
    assert_eq!(headless.code, Code::NeedsTerminal);

    // Non-positive instance id is Usage.
    let bad_id = prepare(parse_gpu(&["show", "0"]), false).unwrap_err();
    assert_eq!(bad_id.code, Code::Usage);
}

#[test]
fn rfc3339_extension_clamping_matches_user_api_formula() {
    let row = sample_instance("active");
    // Activated 10:02, expires 12:02 (2h), hardCeiling 14:02 (+2h ceiling).
    // Asking +180m clamps to +120m (total 4h * 78c = 312c required).
    let calc = compute_extension(&row, 180).expect("valid timestamps");
    assert!(!calc.ceiling_reached);
    assert_eq!(calc.clamped_minutes, 120);
    assert_eq!(calc.required_budget_cents, 312);

    // Already at hardCeiling -> ceiling_reached.
    let mut at_ceiling = row;
    at_ceiling["expiresAt"] = json!("2026-12-18T14:02:00.000Z");
    let done = compute_extension(&at_ceiling, 30).expect("valid timestamps");
    assert!(done.ceiling_reached);
    assert_eq!(done.clamped_minutes, 0);
}

#[tokio::test]
async fn start_blocks_missing_ssh_key_and_unavailable_sku_before_asking_or_sending() {
    // Unavailable SKU (H100 On-Demand).
    let backend = MockBackend::default();
    let plan = prepare(
        parse_gpu(&[
            "start",
            "--tier",
            "h100",
            "--region",
            "europe",
            "--on-demand",
            "--duration",
            "1h",
            "-y",
        ]),
        false,
    )
    .unwrap();
    let err = execute(&backend, false, plan, |_, _| Ok(()))
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::Failed);
    assert!(backend.starts.lock().unwrap().is_empty());

    // 0 registered SSH keys.
    let backend = MockBackend::default();
    backend.ssh.lock().unwrap().push_back(Ok(Reply {
        status: 200,
        body: json!({ "success": true, "message": [] }),
    }));
    let mut asked_confirm = false;
    let plan = prepare(
        parse_gpu(&[
            "start",
            "--tier",
            "l4",
            "--region",
            "europe",
            "--duration",
            "1h",
        ]),
        true,
    )
    .unwrap();
    let err = execute(&backend, false, plan, |_, _| {
        asked_confirm = true;
        Ok(())
    })
    .await
    .unwrap_err();
    assert!(!asked_confirm, "must refuse before asking confirmation");
    assert!(
        err.hint
            .as_deref()
            .unwrap_or_default()
            .contains("/user/settings/ssh")
    );
    assert!(backend.starts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn start_with_wait_polls_until_active_and_strips_internal_fields() {
    let backend = MockBackend::default();
    backend.start_replies.lock().unwrap().push_back(Ok(Reply {
        status: 202,
        body: json!({
            "success": true,
            "replayed": false,
            "workflowId": "wf-101",
            "instance": sample_instance("provisioning"),
        }),
    }));
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [sample_instance("provisioning")],
    })));
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [sample_instance("active")],
    })));

    let plan = prepare(
        parse_gpu(&[
            "start",
            "--tier",
            "l4",
            "--region",
            "europe",
            "--spot",
            "--duration",
            "2h",
            "--idempotency-key",
            "retry-key-1",
            "--wait",
            "-y",
        ]),
        false,
    )
    .unwrap();
    let Outcome::Done(text) = execute(&backend, false, plan, |_, _| Ok(())).await.unwrap() else {
        panic!("expected Done");
    };
    assert!(text.contains("ssh erpc@203.0.113.42"), "{text}");
    assert!(text.contains("/opt/erpc-ml/.venv/bin/python"), "{text}");
    assert!(!text.contains("never-leaked"), "{text}");

    let sent = backend.starts.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1, "retry-key-1");
    assert_eq!(
        sent[0].0,
        json!({
            "tier": "l4_24gb",
            "region": "europe",
            "provisioningModel": "spot",
            "maxRunDurationMinutes": 120,
            "maxBudgetEurCents": 156,
        })
    );
}

#[tokio::test]
async fn ambiguous_start_error_never_claims_nothing_started_and_prints_retry_key() {
    let backend = MockBackend::default();
    backend.start_replies.lock().unwrap().push_back(Ok(Reply {
        status: 502,
        body: json!({ "success": false, "message": "upstream timeout" }),
    }));
    let plan = prepare(
        parse_gpu(&[
            "start",
            "--tier",
            "l4",
            "--region",
            "europe",
            "--duration",
            "1h",
            "--idempotency-key",
            "ambiguous-key-9",
            "-y",
        ]),
        false,
    )
    .unwrap();
    let err = execute(&backend, false, plan, |_, _| Ok(()))
        .await
        .unwrap_err();
    assert!(
        err.message.contains("may have been started"),
        "{}",
        err.message
    );
    assert!(
        err.hint
            .as_deref()
            .unwrap_or_default()
            .contains("ambiguous-key-9"),
        "{:?}",
        err.hint
    );
}

#[tokio::test]
async fn extend_never_silently_raises_budget_under_yes_but_raises_interactively() {
    // Under --yes without --budget, extending 2h -> 3h requires €2.34 > €1.56: refused!
    let backend = MockBackend::default();
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [sample_instance("active")],
    })));
    let plan_yes = prepare(
        parse_gpu(&["extend", "101", "--duration", "1h", "-y"]),
        false,
    )
    .unwrap();
    let err = execute(&backend, false, plan_yes, |_, _| Ok(()))
        .await
        .unwrap_err();
    assert!(err.message.contains("€2.34"), "{}", err.message);
    assert!(
        err.hint
            .as_deref()
            .unwrap_or_default()
            .contains("--budget 2.34"),
        "{:?}",
        err.hint
    );
    assert!(backend.extends.lock().unwrap().is_empty());

    // Interactive (without --yes): raises cap to 234 cents and sends after confirm!
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [sample_instance("active")],
    })));
    let mut updated = sample_instance("active");
    updated["expiresAt"] = json!("2026-12-18T13:02:00.000Z");
    updated["maxBudgetEurCents"] = json!(234);
    backend.extend_replies.lock().unwrap().push_back(Ok(Reply {
        status: 200,
        body: json!({
            "success": true,
            "workflowId": "wf-101",
            "workflowSignalDelivered": true,
            "clampedAdditionalMinutes": 60,
            "instance": updated,
        }),
    }));
    let mut confirmed = false;
    let plan_interactive =
        prepare(parse_gpu(&["extend", "101", "--duration", "1h"]), true).unwrap();
    let Outcome::Done(out) = execute(&backend, false, plan_interactive, |yes, _| {
        assert!(!yes);
        confirmed = true;
        Ok(())
    })
    .await
    .unwrap() else {
        panic!("expected Done");
    };
    assert!(confirmed);
    assert!(out.contains("€2.34"), "{out}");
    assert_eq!(
        backend.extends.lock().unwrap().as_slice(),
        &[(101, 60, Some(234))]
    );
}

#[tokio::test]
async fn wait_reports_capacity_unavailable_without_charge() {
    let backend = MockBackend::default();
    let mut failed_row = sample_instance("failed");
    failed_row["terminalReason"] = json!("capacity_unavailable");
    failed_row["spentEurCents"] = json!(0);
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [failed_row],
    })));
    let plan = prepare(parse_gpu(&["wait", "101"]), false).unwrap();
    let err = execute(&backend, false, plan, |_, _| Ok(()))
        .await
        .unwrap_err();
    assert!(
        err.message.contains("Nothing was charged"),
        "{}",
        err.message
    );
    assert!(
        err.hint
            .as_deref()
            .unwrap_or_default()
            .contains("--on-demand"),
        "{:?}",
        err.hint
    );
}

#[test]
fn end_stops_active_instance_and_speaks_japanese() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let backend = MockBackend::default();
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [sample_instance("active")],
    })));
    let mut stopping = sample_instance("stopping");
    stopping["sshHost"] = Value::Null;
    backend.end_replies.lock().unwrap().push_back(Ok(Reply {
        status: 200,
        body: json!({
            "success": true,
            "workflowId": "wf-101",
            "alreadyTerminated": false,
            "instance": stopping,
        }),
    }));
    let ja_out = crate::cli::i18n::speaking(Lang::Ja, || {
        let plan = prepare(parse_gpu(&["end", "101", "-y"]), false).unwrap();
        match rt
            .block_on(execute(&backend, false, plan, |_, _| Ok(())))
            .unwrap()
        {
            Outcome::Done(text) => text,
            other => panic!("expected Done, got {other:?}"),
        }
    });
    assert!(
        ja_out.contains("101") && ja_out.contains("終了"),
        "{ja_out}"
    );
    assert_eq!(backend.ends.lock().unwrap().as_slice(), &[101]);
}

#[test]
fn show_reports_failure_reasons_when_capacity_wait_until_remains_and_sanitizes_escapes() {
    let mut prov = sample_instance("provisioning");
    prov["capacityWaitUntil"] = json!("2026-12-18T11:30:00.000Z");
    let prov_text = show_text(&prov);
    assert!(
        prov_text.contains("looking for free GPU capacity"),
        "{prov_text}"
    );

    let mut no_cap = sample_instance("failed");
    no_cap["spentEurCents"] = json!(0);
    no_cap["terminalReason"] = json!("capacity_unavailable");
    no_cap["capacityWaitUntil"] = json!("2026-12-18T11:30:00.000Z");
    let no_cap_text = show_text(&no_cap);
    assert!(
        no_cap_text.contains("no GPU capacity was available in this region"),
        "{no_cap_text}"
    );
    assert!(
        !no_cap_text.contains("looking for free GPU capacity"),
        "{no_cap_text}"
    );

    let mut uncharged = sample_instance("failed");
    uncharged["spentEurCents"] = json!(0);
    uncharged["activatedAt"] = Value::Null;
    let uncharged_text = show_text(&uncharged);
    assert!(
        uncharged_text.contains("ended before becoming ready; nothing was charged"),
        "{uncharged_text}"
    );

    let mut charged = sample_instance("failed");
    charged["spentEurCents"] = json!(78);
    let charged_text = show_text(&charged);
    assert!(
        charged_text.contains("failed after becoming ready; the hour that had begun was charged"),
        "{charged_text}"
    );

    let mut hostile = sample_instance("active");
    hostile["sshHost"] = json!("erpc@\x1b[31m203.0.113.10\u{202e}");
    let hostile_text = show_text(&hostile);
    assert!(!hostile_text.contains('\x1b'), "{hostile_text:?}");
    assert!(!hostile_text.contains('\u{202e}'), "{hostile_text:?}");
}

#[tokio::test]
async fn wait_keeps_polling_when_active_lacks_ssh_target_until_login_arrives() {
    let backend = MockBackend::default();
    let mut active_no_ip = sample_instance("active");
    active_no_ip["sshHost"] = Value::Null;
    active_no_ip["publicIp"] = Value::Null;
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [active_no_ip.clone()],
    })));
    backend.status.lock().unwrap().push_back(Ok(json!({
        "success": true,
        "totalCount": 1,
        "data": [sample_instance("active")],
    })));
    let plan = prepare(parse_gpu(&["wait", "101", "--timeout", "30"]), false).unwrap();
    let out = match execute(&backend, false, plan, |_, _| Ok(())).await.unwrap() {
        Outcome::Done(text) => text,
        other => panic!("expected Done, got {other:?}"),
    };
    assert!(out.contains("ssh erpc@203.0.113.42"), "{out}");
    assert!(!out.contains("ssh        -"), "{out}");
    assert!(!backend.slept.lock().unwrap().is_empty());

    for _ in 0..15 {
        backend.status.lock().unwrap().push_back(Ok(json!({
            "success": true,
            "totalCount": 1,
            "data": [active_no_ip.clone()],
        })));
    }
    let timeout_plan = prepare(parse_gpu(&["wait", "101", "--timeout", "30"]), false).unwrap();
    let err = execute(&backend, false, timeout_plan, |_, _| Ok(()))
        .await
        .unwrap_err();
    assert!(
        err.message.contains("SSH address is still being assigned"),
        "{}",
        err.message
    );
    assert!(
        !err.message.contains("not charged until active"),
        "{}",
        err.message
    );
}

#[test]
fn end_summary_distinguishes_uncharged_from_charged_and_h200_normalizes() {
    assert_eq!(normalize_tier("h200").unwrap(), "h200_141gb");
    assert_eq!(normalize_tier("H200-141GB").unwrap(), "h200_141gb");

    let mut prov = sample_instance("provisioning");
    prov["spentEurCents"] = json!(0);
    prov["activatedAt"] = Value::Null;
    let prov_summary = format_end_summary(101, &prov);
    assert!(prov_summary.contains("not active yet"), "{prov_summary}");

    let mut stopping = sample_instance("stopping");
    stopping["spentEurCents"] = json!(0);
    stopping["activatedAt"] = Value::Null;
    let stopping_summary = format_end_summary(101, &stopping);
    assert!(
        stopping_summary.contains("not active yet"),
        "{stopping_summary}"
    );

    let active = sample_instance("active");
    let active_summary = format_end_summary(101, &active);
    assert!(
        active_summary.contains("the current hour is already paid and is not refunded"),
        "{active_summary}"
    );
}
