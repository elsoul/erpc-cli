// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::gpu::MAX_MINUTES;
use serde_json::Value;

use super::text;

// ------------------------------------------------- RFC 3339 timestamp math

/// Parses an ISO-8601 / RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.sss]Z` or
/// `±HH:MM`) into Unix milliseconds, for clamping TTL extensions client-side
/// with the same formula as user-api.
pub(super) fn parse_rfc3339_ms(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let rest = &s[19..];
    let (frac_ms, tz_part) = if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len];
        let ms: i64 = match frac.len() {
            1 => frac.parse::<i64>().ok()? * 100,
            2 => frac.parse::<i64>().ok()? * 10,
            _ => frac[..3].parse::<i64>().ok()?,
        };
        (ms, &after_dot[digits_len..])
    } else {
        (0, rest)
    };
    let offset_ms: i64 = if tz_part == "Z" || tz_part == "z" {
        0
    } else if tz_part.len() == 6
        && (tz_part.starts_with('+') || tz_part.starts_with('-'))
        && tz_part.as_bytes()[3] == b':'
    {
        let sign = if tz_part.starts_with('+') { 1 } else { -1 };
        let oh: i64 = tz_part[1..3].parse().ok()?;
        let om: i64 = tz_part[4..6].parse().ok()?;
        sign * (oh * 3600 + om * 60) * 1000
    } else {
        return None;
    };
    // Howard Hinnant's civil-from-days inverse.
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    Some(secs * 1000 + frac_ms - offset_ms)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExtensionCalc {
    pub(super) clamped_minutes: u32,
    pub(super) required_budget_cents: u64,
    pub(super) ceiling_reached: bool,
}

pub(super) fn compute_extension(row: &Value, requested_minutes: u32) -> Option<ExtensionCalc> {
    const MS_PER_MIN: i64 = 60_000;
    let anchor_str = row
        .get("activatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| row.get("createdAt").and_then(Value::as_str))?;
    let anchor_ms = parse_rfc3339_ms(anchor_str)?;
    let expires_ms = parse_rfc3339_ms(text(row, "expiresAt"))?;
    let ceiling_ms = parse_rfc3339_ms(text(row, "hardCeilingAt"))?;
    let hourly_cents = row.get("hourlyCents").and_then(Value::as_u64)?;
    let spent_cents = row
        .get("spentEurCents")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let max_24h_ms = anchor_ms + i64::from(MAX_MINUTES) * MS_PER_MIN;
    let effective_ceiling_ms = max_24h_ms.min(ceiling_ms);
    let max_additional = ((effective_ceiling_ms - expires_ms) / MS_PER_MIN).max(0);
    if max_additional == 0 {
        return Some(ExtensionCalc {
            clamped_minutes: 0,
            required_budget_cents: hourly_cents.max(spent_cents),
            ceiling_reached: true,
        });
    }
    let max_additional_u32 = u32::try_from(max_additional).unwrap_or(MAX_MINUTES);
    let clamped = requested_minutes.min(max_additional_u32);
    let new_expires_ms = expires_ms + i64::from(clamped) * MS_PER_MIN;
    let elapsed_ms = (new_expires_ms - anchor_ms).max(1);
    let hour_ms = 60 * MS_PER_MIN;
    let planned_hours = u64::try_from((elapsed_ms + hour_ms - 1) / hour_ms)
        .unwrap_or(1)
        .max(1);
    let required_budget_cents = planned_hours.saturating_mul(hourly_cents).max(spent_cents);
    Some(ExtensionCalc {
        clamped_minutes: clamped,
        required_budget_cents,
        ceiling_reached: false,
    })
}

// ------------------------------------------------- subcommand handlers
