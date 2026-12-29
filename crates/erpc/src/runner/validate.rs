// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, CliError, Code, LinkPlan, MAX_INSTALLATION_ID, MAX_RUN_ID, Plan, RunStatusArg,
    RunsPlan, Value, clean,
};

pub(super) fn usage(message: impl Into<String>) -> CliError {
    CliError::new(Code::Usage, message)
}

pub(super) fn checked_run_id(raw: i64) -> Result<u32, CliError> {
    if let Ok(id) = u32::try_from(raw)
        && (1..=MAX_RUN_ID).contains(&id)
    {
        return Ok(id);
    }
    Err(usage(t!("runner.error.bad_run_id", id = raw)).hint(t!("runner.show.hint_runs")))
}

pub(super) fn checked_cursor(raw: i64) -> Result<u32, CliError> {
    if let Ok(cursor) = u32::try_from(raw)
        && (1..=MAX_RUN_ID).contains(&cursor)
    {
        return Ok(cursor);
    }
    Err(usage(t!("runner.error.bad_cursor", cursor = raw)))
}

pub(super) fn checked_installation_id(raw: i64) -> Result<u64, CliError> {
    if let Ok(id) = u64::try_from(raw)
        && (1..=MAX_INSTALLATION_ID).contains(&id)
    {
        return Ok(id);
    }
    Err(usage(t!("runner.error.bad_installation_id", id = raw))
        .hint(t!("runner.installations.hint_list")))
}

pub(super) fn can_ask(yes: bool, has_terminal: bool, refused: &str) -> Result<(), CliError> {
    if yes || has_terminal {
        return Ok(());
    }
    Err(
        CliError::new(Code::NeedsTerminal, t!("tui.picker.no_terminal", refused))
            .hint(t!("tui.picker.pass_yes")),
    )
}

pub(super) fn prepare(action: Action, has_terminal: bool) -> Result<Plan, CliError> {
    match action {
        Action::Overview => Ok(Plan::Overview),
        Action::Catalog => Ok(Plan::Catalog),
        Action::Installations => Ok(Plan::Installations),
        Action::Link(args) => {
            let installation_id = args.installation.map(checked_installation_id).transpose()?;
            can_ask(args.yes, has_terminal, &t!("runner.link.not_linked"))?;
            Ok(Plan::Link(LinkPlan {
                installation_id,
                no_browser: args.no_browser,
                yes: args.yes,
                has_terminal,
            }))
        }
        Action::Unlink {
            installation_id,
            yes,
        } => {
            let installation_id = checked_installation_id(installation_id)?;
            can_ask(
                yes,
                has_terminal,
                &t!("runner.unlink.not_unlinked", id = installation_id),
            )?;
            Ok(Plan::Unlink {
                installation_id,
                yes,
            })
        }
        Action::Runs(args) => {
            let cursor = args.cursor.map(checked_cursor).transpose()?;
            Ok(Plan::Runs(RunsPlan {
                limit: args.limit,
                cursor,
                status: args.status.map(RunStatusArg::as_str),
            }))
        }
        Action::Show { id } => Ok(Plan::Show {
            id: checked_run_id(id)?,
        }),
        Action::Wait { id, timeout } => Ok(Plan::Wait {
            id: checked_run_id(id)?,
            timeout_secs: timeout,
        }),
    }
}

// ------------------------------------------------- formatting & projection

pub(super) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

pub(super) fn euros_signed(cents: i64) -> String {
    if cents < 0 {
        let abs = cents.unsigned_abs();
        format!("-€{}.{:02}", abs / 100, abs % 100)
    } else {
        euros(cents.unsigned_abs())
    }
}

pub(super) fn euros(cents: u64) -> String {
    format!("€{}.{:02}", cents / 100, cents % 100)
}

pub(super) fn format_ram_mib(ram_mib: u64) -> String {
    if ram_mib >= 1024 && ram_mib.is_multiple_of(1024) {
        format!("{} GiB", ram_mib / 1024)
    } else {
        format!("{ram_mib} MiB")
    }
}

pub(super) fn is_valid_github_url(url: &str) -> bool {
    erpc_auth::device_flow::is_verification_url(url, "github.com")
        && erpc_core::endpoints::ensure_service_url(url).is_ok()
}

pub(super) fn is_valid_user_code(code: &str) -> bool {
    (1..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(super) fn checked_public_url(candidate: &str, fallback: &'static str) -> String {
    let trimmed = candidate.trim();
    if is_valid_github_url(trimmed) {
        trimmed.to_owned()
    } else {
        fallback.to_owned()
    }
}

pub(super) fn trust_tier_display(tier: &str) -> String {
    match tier {
        "new" => t!("runner.tier.new"),
        "established" => t!("runner.tier.established"),
        other => clean(other),
    }
}

pub(super) fn status_display(status: &str) -> String {
    match status {
        "queued" => t!("runner.status.queued"),
        "provisioning" => t!("runner.status.provisioning"),
        "registering" => t!("runner.status.registering"),
        "running" => t!("runner.status.running"),
        "cleaning" => t!("runner.status.cleaning"),
        "done" => t!("runner.status.done"),
        "failed" => t!("runner.status.failed"),
        "reaped" => t!("runner.status.reaped"),
        other => clean(other),
    }
}

pub(super) fn is_terminal_run_status(status: &str) -> bool {
    matches!(status, "done" | "failed" | "reaped")
}

pub(super) fn format_run_charge(row: &Value) -> String {
    if let Some(billed) = row.get("billedCents").and_then(Value::as_u64) {
        return euros(billed);
    }
    let estimated = row
        .get("estimatedChargeCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if estimated > 0 {
        t!("runner.runs.estimated_charge", amount = euros(estimated))
    } else {
        "-".to_owned()
    }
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
