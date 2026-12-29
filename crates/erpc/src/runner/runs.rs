// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Code, Duration, FAST_POLL_INTERVAL, FAST_POLL_WINDOW, MAX_RUN_ID,
    MAX_TRANSIENT_POLL_FAILURES, Outcome, RunnerBackend, RunsPlan, SETTLED_POLL_INTERVAL, Value,
    classify_read_error, clean, fields, format_run_charge, is_deliberate_api_error,
    is_terminal_run_status, json, sanitize_run_json, status_display, table, text,
};

pub(super) async fn run_runs<B: RunnerBackend>(
    backend: &B,
    json: bool,
    plan: &RunsPlan,
) -> Result<Outcome, CliError> {
    let raw = backend
        .runs(Some(plan.limit), plan.cursor)
        .await
        .map_err(classify_read_error)?;
    let data = raw.get("data").unwrap_or(&raw);
    let items: Vec<Value> = data
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|row| {
            plan.status
                .is_none_or(|wanted| text(row, "status") == wanted)
        })
        .map(sanitize_run_json)
        .collect();
    let next_cursor: Option<u32> = data
        .get("nextCursor")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=MAX_RUN_ID).contains(n));

    if json {
        crate::print_json(&json!({
            "items": items,
            "nextCursor": next_cursor,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if items.is_empty() {
        let mut empty = t!("runner.runs.empty");
        if let Some(cursor) = next_cursor {
            empty.push_str("\n\n");
            empty.push_str(&t!("runner.runs.next_page_hint", cursor));
        }
        return Ok(Outcome::Done(empty));
    }

    let mut rows = vec![vec![
        t!("runner.table.id"),
        t!("runner.table.repository"),
        t!("runner.table.label"),
        t!("runner.table.status"),
        t!("runner.table.minutes"),
        t!("runner.table.charge"),
        t!("runner.table.created_at"),
    ]];
    for row in &items {
        let id = row.get("id").and_then(Value::as_u64).unwrap_or(0);
        let minutes = row
            .get("jobMinutes")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |m| format!("{m}m"));
        rows.push(vec![
            id.to_string(),
            clean(text(row, "repositoryFullName")),
            clean(text(row, "priceId")),
            status_display(text(row, "status")),
            minutes,
            format_run_charge(row),
            clean(text(row, "createdAt")),
        ]);
    }
    let mut out = table(&rows);
    if let Some(cursor) = next_cursor {
        out.push_str("\n\n");
        out.push_str(&t!("runner.runs.next_page_hint", cursor));
    }
    Ok(Outcome::Done(out))
}

pub(super) fn show_run_text(row: &Value) -> String {
    let id = row.get("id").and_then(Value::as_u64).unwrap_or(0);
    let install_id = row
        .get("installationId")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let trigger_job = row.get("triggerJobId").and_then(Value::as_u64).unwrap_or(0);
    let attempt = row.get("attempt").and_then(Value::as_u64).unwrap_or(1);
    let status = text(row, "status");

    let mut rows = vec![
        (t!("runner.label.id"), id.to_string()),
        (
            t!("runner.label.repository"),
            clean(text(row, "repositoryFullName")),
        ),
        (t!("runner.label.installation_id"), install_id.to_string()),
        (t!("runner.label.size"), clean(text(row, "priceId"))),
        (t!("runner.label.status"), status_display(status)),
        (t!("runner.label.github_job"), trigger_job.to_string()),
        (t!("runner.label.attempt"), attempt.to_string()),
    ];
    if let Some(exec_job) = row.get("executedJobId").and_then(Value::as_u64) {
        rows.push((t!("runner.label.executed_job"), exec_job.to_string()));
    }
    if let Some(wait_reason) = row
        .get("waitReason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.wait_reason"), clean(wait_reason)));
    }
    if let Some(fail_reason) = row
        .get("failureReason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.failure_reason"), clean(fail_reason)));
    }
    if let Some(minutes) = row.get("jobMinutes").and_then(Value::as_u64) {
        rows.push((
            t!("runner.label.billable_minutes"),
            t!("runner.show.minutes_value", minutes),
        ));
    }
    rows.push((t!("runner.label.charge"), format_run_charge(row)));
    let created = text(row, "createdAt");
    if !created.is_empty() {
        rows.push((t!("runner.label.created_at"), clean(created)));
    }
    if let Some(started) = row
        .get("inProgressReceivedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.started_at"), clean(started)));
    }
    if let Some(completed) = row
        .get("completedReceivedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        rows.push((t!("runner.label.completed_at"), clean(completed)));
    }
    fields(&rows)
}

pub(super) async fn run_show<B: RunnerBackend>(
    backend: &B,
    json: bool,
    id: u32,
) -> Result<Outcome, CliError> {
    let Some(row) = backend.run_by_id(id).await.map_err(classify_read_error)? else {
        return Err(CliError::new(Code::Failed, t!("runner.show.not_found", id))
            .hint(t!("runner.show.hint_runs")));
    };
    if json {
        crate::print_json(&sanitize_run_json(&row));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(show_run_text(&row)))
}

pub(super) fn terminal_run_outcome(
    json: bool,
    id: u32,
    status: &str,
    row: &Value,
) -> Option<Result<Outcome, CliError>> {
    match status {
        "done" => {
            if json {
                crate::print_json(&sanitize_run_json(row));
                return Some(Ok(Outcome::Done(String::new())));
            }
            let minutes = row.get("jobMinutes").and_then(Value::as_u64).unwrap_or(0);
            let charge = format_run_charge(row);
            Some(Ok(Outcome::Done(t!(
                "runner.wait.done",
                id,
                repo = clean(text(row, "repositoryFullName")),
                size = clean(text(row, "priceId")),
                minutes,
                charge
            ))))
        }
        "failed" | "reaped" => {
            let reason = row
                .get("failureReason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or_else(|| status_display(status), clean);
            Some(Err(CliError::new(
                Code::Failed,
                t!(
                    "runner.wait.ended_unsuccessfully",
                    id,
                    status = status_display(status),
                    reason
                ),
            )
            .details(sanitize_run_json(row))))
        }
        _ => None,
    }
}

pub(super) async fn run_wait<B: RunnerBackend>(
    backend: &B,
    json: bool,
    id: u32,
    timeout_secs: u64,
) -> Result<Outcome, CliError> {
    let max_wait = Duration::from_secs(timeout_secs);
    let mut waited = Duration::ZERO;
    let mut transient_failures: u32 = 0;
    let mut last_status = String::new();
    let mut last_row: Option<Value> = None;

    loop {
        match backend.run_by_id(id).await {
            Ok(Some(row)) => {
                transient_failures = 0;
                let status = text(&row, "status").to_owned();
                if !json && status != last_status && !is_terminal_run_status(&status) {
                    eprintln!(
                        "{}",
                        t!(
                            "runner.wait.progress",
                            id,
                            repo = clean(text(&row, "repositoryFullName")),
                            status = status_display(&status)
                        )
                    );
                }
                last_status.clone_from(&status);
                if let Some(outcome) = terminal_run_outcome(json, id, &status, &row) {
                    return outcome;
                }
                last_row = Some(row);
                if waited >= max_wait {
                    return Err(wait_timeout_error(
                        id,
                        &last_status,
                        timeout_secs,
                        last_row.as_ref(),
                    ));
                }
            }
            Ok(None) => {
                if last_row.is_none() || waited >= Duration::from_secs(30) {
                    return Err(CliError::new(Code::Failed, t!("runner.show.not_found", id))
                        .hint(t!("runner.show.hint_runs")));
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

        let step = if waited < FAST_POLL_WINDOW {
            FAST_POLL_INTERVAL
        } else {
            SETTLED_POLL_INTERVAL
        };
        let pause = step.min(max_wait.saturating_sub(waited));
        if pause.is_zero() {
            return Err(wait_timeout_error(
                id,
                &last_status,
                timeout_secs,
                last_row.as_ref(),
            ));
        }
        backend.sleep(pause).await;
        waited += pause;
    }
}

pub(super) fn wait_timeout_error(
    id: u32,
    status: &str,
    timeout_secs: u64,
    row: Option<&Value>,
) -> CliError {
    let err = CliError::new(
        Code::Failed,
        t!(
            "runner.wait.timeout",
            id,
            seconds = timeout_secs,
            status = status_display(status)
        ),
    )
    .hint(t!("runner.wait.timeout_hint", id));
    if let Some(row) = row {
        err.details(sanitize_run_json(row))
    } else {
        err
    }
}
