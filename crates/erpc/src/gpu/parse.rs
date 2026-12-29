// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::gpu::MAX_BUDGET_EUR_CENTS;

use super::{
    Action, CliError, Code, ExtendArgs, ExtendPlan, MAX_MINUTES, MIN_MINUTES, ModelArg, Plan,
    StartArgs, StartPlan, clean,
};

pub(super) fn usage(message: impl Into<String>) -> CliError {
    CliError::new(Code::Usage, message)
}

pub(super) fn checked_id(id: i64) -> Result<i64, CliError> {
    if id > 0 {
        Ok(id)
    } else {
        Err(usage(t!("gpu.error.bad_id", id)).hint(t!("gpu.show.hint_list")))
    }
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

pub(super) fn normalize_tier(raw: &str) -> Result<String, CliError> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    let mapped = match normalized.as_str() {
        "l4" | "l4_24gb" => "l4_24gb",
        "a100" | "a100_40gb" => "a100_40gb",
        "h100" | "h100_80gb" => "h100_80gb",
        "h200" | "h200_141gb" => "h200_141gb",
        other
            if !other.is_empty()
                && other.len() <= 40
                && other
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') =>
        {
            other
        }
        _ => return Err(usage(t!("gpu.error.bad_tier", tier = clean(raw)))),
    };
    Ok(mapped.to_owned())
}

pub(super) fn normalize_region(raw: &str) -> Result<String, CliError> {
    let normalized = raw.trim().to_ascii_lowercase();
    let mapped = match normalized.as_str() {
        "europe" | "eu" | "nl" | "netherlands" => "europe",
        "us" | "usa" | "iowa" => "us",
        "tokyo" | "jp" | "japan" | "asia-tokyo" | "asia_tokyo" => "tokyo",
        other
            if !other.is_empty()
                && other.len() <= 32
                && other
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            other
        }
        _ => return Err(usage(t!("gpu.error.bad_region", region = clean(raw)))),
    };
    Ok(mapped.to_owned())
}

/// Parses a duration such as `60`, `30m`, `+30m`, `2h`, or `1h30m` into whole
/// minutes.
pub(super) fn parse_duration_minutes(raw: &str) -> Result<u32, CliError> {
    let bad = || usage(t!("gpu.error.bad_duration", input = clean(raw)));
    let trimmed = raw.trim().strip_prefix('+').unwrap_or_else(|| raw.trim());
    if trimmed.is_empty() {
        return Err(bad());
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u32>().map_err(|_| bad());
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut total_minutes: u32 = 0;
    let mut current_digits = String::new();
    let mut saw_hours = false;
    let mut saw_minutes = false;
    let mut chars = lower.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_digit() {
            current_digits.push(ch);
            continue;
        }
        if ch.is_ascii_whitespace() {
            continue;
        }
        if current_digits.is_empty() {
            return Err(bad());
        }
        let amount = current_digits.parse::<u32>().map_err(|_| bad())?;
        current_digits.clear();
        match ch {
            'h' if !saw_hours && !saw_minutes => {
                if chars.peek().is_some_and(char::is_ascii_alphabetic) {
                    // Reject unknown suffixes like `hr` unless `h` alone.
                    return Err(bad());
                }
                saw_hours = true;
                total_minutes = total_minutes
                    .checked_add(amount.checked_mul(60).ok_or_else(bad)?)
                    .ok_or_else(bad)?;
            }
            'm' if !saw_minutes => {
                // Accept `m` or `min`.
                if chars.peek() == Some(&'i') {
                    let _ = chars.next();
                    if chars.next() != Some('n') {
                        return Err(bad());
                    }
                }
                if chars.peek().is_some_and(char::is_ascii_alphabetic) {
                    return Err(bad());
                }
                saw_minutes = true;
                total_minutes = total_minutes.checked_add(amount).ok_or_else(bad)?;
            }
            _ => return Err(bad()),
        }
    }
    if !current_digits.is_empty() || (!saw_hours && !saw_minutes) {
        return Err(bad());
    }
    Ok(total_minutes)
}

/// Parses a positive EUR amount (`5`, `5.00`, `€1.56`, `2,50`) into integer
/// euro cents (`1..=MAX_BUDGET_EUR_CENTS`).
pub(super) fn parse_eur_cents(raw: &str) -> Result<u64, CliError> {
    let bad = || usage(t!("gpu.error.bad_budget", input = clean(raw)));
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('€')
        .or_else(|| trimmed.strip_prefix("EUR"))
        .or_else(|| trimmed.strip_prefix("eur"))
        .unwrap_or(trimmed)
        .trim()
        .replace(',', ".");
    if stripped.is_empty() {
        return Err(bad());
    }
    let (whole_str, frac_str) = match stripped.split_once('.') {
        Some((w, f)) => (w, f),
        None => (stripped.as_str(), ""),
    };
    if whole_str.is_empty()
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || frac_str.len() > 2
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    let whole = whole_str.parse::<u64>().map_err(|_| bad())?;
    let frac = match frac_str.len() {
        0 => 0,
        1 => frac_str.parse::<u64>().map_err(|_| bad())? * 10,
        2 => frac_str.parse::<u64>().map_err(|_| bad())?,
        _ => return Err(bad()),
    };
    let cents = whole
        .checked_mul(100)
        .and_then(|c| c.checked_add(frac))
        .ok_or_else(bad)?;
    if cents == 0 || cents > MAX_BUDGET_EUR_CENTS {
        return Err(bad());
    }
    Ok(cents)
}

pub(super) fn check_idempotency_key(raw: String) -> Result<String, CliError> {
    if !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Ok(raw)
    } else {
        Err(usage(t!("gpu.error.bad_idempotency_key")))
    }
}

pub(super) fn prepare(action: Action, has_terminal: bool) -> Result<Plan, CliError> {
    match action {
        Action::Catalog => Ok(Plan::Catalog),
        Action::List { all } => Ok(Plan::List { all }),
        Action::Show { id } => Ok(Plan::Show {
            id: checked_id(id)?,
        }),
        Action::Start(args) => prepare_start(*args, has_terminal),
        Action::Wait { id, timeout } => Ok(Plan::Wait {
            id: checked_id(id)?,
            timeout_secs: timeout,
        }),
        Action::Extend(args) => prepare_extend(&args, has_terminal),
        Action::End { id, yes } => {
            let id = checked_id(id)?;
            can_ask(yes, has_terminal, &t!("gpu.end.not_ended", id))?;
            Ok(Plan::End { id, yes })
        }
    }
}

pub(super) fn prepare_start(args: StartArgs, has_terminal: bool) -> Result<Plan, CliError> {
    let tier = normalize_tier(&args.tier)?;
    let region = normalize_region(&args.region)?;
    let provisioning_model = if args.on_demand {
        "on_demand"
    } else if args.spot {
        "spot"
    } else {
        args.model.unwrap_or(ModelArg::Spot).as_str()
    };
    let minutes = parse_duration_minutes(&args.duration)?;
    if !(MIN_MINUTES..=MAX_MINUTES).contains(&minutes) {
        return Err(usage(t!(
            "gpu.error.duration_range",
            minutes,
            min = MIN_MINUTES,
            max = MAX_MINUTES
        )));
    }
    let budget_cents = args.budget.as_deref().map(parse_eur_cents).transpose()?;
    let idempotency_key = args
        .idempotency_key
        .map(check_idempotency_key)
        .transpose()?;
    can_ask(args.yes, has_terminal, &t!("gpu.start.not_started"))?;
    Ok(Plan::Start(StartPlan {
        tier,
        region,
        provisioning_model,
        minutes,
        budget_cents,
        idempotency_key,
        wait: args.wait,
        wait_timeout_secs: args.wait_timeout,
        yes: args.yes,
    }))
}

pub(super) fn prepare_extend(args: &ExtendArgs, has_terminal: bool) -> Result<Plan, CliError> {
    let id = checked_id(args.id)?;
    let additional_minutes = parse_duration_minutes(&args.duration)?;
    if additional_minutes == 0 || additional_minutes > MAX_MINUTES {
        return Err(usage(t!(
            "gpu.error.extend_range",
            minutes = additional_minutes,
            max = MAX_MINUTES
        )));
    }
    let budget_cents = args.budget.as_deref().map(parse_eur_cents).transpose()?;
    can_ask(args.yes, has_terminal, &t!("gpu.extend.not_extended", id))?;
    Ok(Plan::Extend(ExtendPlan {
        id,
        additional_minutes,
        budget_cents,
        yes: args.yes,
    }))
}
