// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Code, Refusal, Value};

impl Refusal {
    pub(super) fn line(&self) -> String {
        let code = self.code.as_ref().map(Code::as_str);
        match (code, &self.message) {
            (Some(code), Some(message)) => {
                format!(
                    "user-api refused the request ({}, {code}): {message}",
                    self.status
                )
            }
            (Some(code), None) => format!("user-api refused the request ({}, {code})", self.status),
            (None, Some(message)) => {
                format!("user-api refused the request ({}): {message}", self.status)
            }
            (None, None) => format!("user-api refused the request ({})", self.status),
        }
    }

    /// The revision the record is at, on [`Code::RevisionConflict`].
    #[must_use]
    pub fn current_revision(&self) -> Option<u64> {
        self.data.get("currentRevision").and_then(Value::as_u64)
    }

    /// The field the refusal points at, from the root of the request body
    /// (`facts.backup`, `id`, …), on [`Code::InvalidRequest`] and
    /// [`Code::ResourceNotFound`]. Cleaned like the message: safe to print.
    #[must_use]
    pub fn field(&self) -> Option<String> {
        self.data
            .get("field")
            .and_then(Value::as_str)
            .and_then(|f| one_line(f, DETAIL_MAX))
    }

    /// Which limit was reached, on [`Code::LimitExceeded`] (`line` for an
    /// environment's data lines). Cleaned like the message: safe to print.
    #[must_use]
    pub fn limit(&self) -> Option<String> {
        self.data
            .get("limit")
            .and_then(Value::as_str)
            .and_then(|l| one_line(l, DETAIL_MAX))
    }

    /// The environments the refusal is about: those holding a start not yet
    /// settled, on [`Code::StartPending`], and those with servers or lines
    /// on record, when an app's delete is [`Code::ServersAttached`].
    /// Cleaned like the message: safe to print.
    #[must_use]
    pub fn envs(&self) -> Vec<String> {
        self.data
            .get("envs")
            .and_then(Value::as_array)
            .map(|envs| {
                envs.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|e| one_line(e, DETAIL_MAX))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// How many servers are on record, on [`Code::ServersAttached`].
    #[must_use]
    pub fn servers(&self) -> Option<u64> {
        self.data.get("servers").and_then(Value::as_u64)
    }

    /// How many lines are on record, on [`Code::ServersAttached`].
    #[must_use]
    pub fn lines(&self) -> Option<u64> {
        self.data.get("lines").and_then(Value::as_u64)
    }
}

/// The longest message a [`Refusal`] keeps, in characters.
pub(super) const MESSAGE_MAX: usize = 300;

/// The longest detail a [`Refusal`] hands out, in characters.
pub(super) const DETAIL_MAX: usize = 128;

/// The longest unknown value an open enum keeps, in characters.
pub(super) const OTHER_MAX: usize = 64;

/// The first line of `text` without control or reordering characters, at
/// most `max` characters; `None` when nothing is left.
pub(crate) fn one_line(text: &str, max: usize) -> Option<String> {
    let line: String = text
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control() && !crate::reorders(*c))
        .take(max)
        .collect();
    (!line.is_empty()).then_some(line)
}

/// An unknown value as an open enum keeps it: ASCII letters, digits, `_`,
/// `-` and `.`, anything else as `?`, at most [`OTHER_MAX`] characters. The
/// values the account uses are all of that shape, and one that is not is
/// not printed as sent.
pub(super) fn token(text: &str) -> String {
    text.chars()
        .take(OTHER_MAX)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '?'
            }
        })
        .collect()
}
