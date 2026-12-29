// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Runtime counters and RFC 3339 timestamp validation for the worker WAF.

use serde::{Deserialize, Serialize};

use super::WAF_FORMAT;

/// Whether `text` is an RFC 3339 time as the proxy writes one, or as
/// another writer of the format might: `2026-11-11T09:00:00Z`, with or
/// without a fraction of a second, in UTC (`Z`) or with an offset
/// (`+09:00`). Digits and those marks only, each number within its range,
/// so that a `since` that passes can be shown as it is.
#[must_use]
pub fn is_timestamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    let number = |at: usize, low: u8, high: u8| {
        bytes.get(at..at + 2).is_some_and(|pair| {
            pair.iter().all(u8::is_ascii_digit)
                && (low..=high).contains(&((pair[0] - b'0') * 10 + (pair[1] - b'0')))
        })
    };
    let mark = |at: usize, is: u8| bytes.get(at) == Some(&is);
    let date = bytes
        .get(..4)
        .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        && mark(4, b'-')
        && number(5, 1, 12)
        && mark(7, b'-')
        && number(8, 1, 31);
    let time = mark(10, b'T')
        && number(11, 0, 23)
        && mark(13, b':')
        && number(14, 0, 59)
        && mark(16, b':')
        && number(17, 0, 60);
    if !(date && time) {
        return false;
    }
    let mut at = 19;
    if mark(at, b'.') {
        let digits = bytes.get(at + 1..).map_or(0, |rest| {
            rest.iter().take_while(|b| b.is_ascii_digit()).count()
        });
        if !(1..=9).contains(&digits) {
            return false;
        }
        at += 1 + digits;
    }
    match bytes.get(at) {
        Some(b'Z') => bytes.len() == at + 1,
        Some(b'+' | b'-') => {
            number(at + 1, 0, 23)
                && mark(at + 3, b':')
                && number(at + 4, 0, 59)
                && bytes.len() == at + 6
        }
        _ => false,
    }
}

/// `stats.json`: what the proxy has done since it started. Written every
/// few seconds and when it stops, whole, so a reader never sees half of
/// one. Counts only: no address, path or header is in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WafStats {
    /// [`WAF_FORMAT`].
    pub format: u32,
    /// When the proxy started, RFC 3339 UTC. Every count is since then.
    pub since: String,
    /// Requests received: every one whose head arrived, or began to and
    /// was refused. Each is then counted once more, as forwarded, blocked
    /// (under a rule that counts requests) or an upstream error, unless
    /// its client left before it was answered. A head that arrives on a
    /// connection whose address was banned after the connection was taken
    /// is not counted here: the connection is closed unanswered, and
    /// counted under `blocked.banned`.
    pub requests: u64,
    /// Requests the app answered.
    pub forwarded: u64,
    /// What was refused, by rule.
    pub blocked: Blocked,
    /// Addresses whose connections are refused right now.
    pub banned_now: u64,
    /// Requests that passed every rule and that the app did not answer:
    /// it was not listening (502) or took too long (504).
    pub upstream_errors: u64,
}

/// What the proxy refused, by the rule that refused it. Each is a count of
/// requests, except `banned` and `connections`, which count connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    /// A method not in `methods` (405).
    pub method: u64,
    /// A path that is not in normal form: a dot segment, an encoded slash,
    /// a control byte, bad percent-encoding (400).
    pub path: u64,
    /// A path in `deny_paths` (403).
    pub denied: u64,
    /// A path not in `allow_paths` (404).
    pub not_allowed: u64,
    /// A scanner's probe (403).
    pub probe: u64,
    /// Over the address's rate (429).
    pub rate: u64,
    /// A body over `max_body_bytes` (413).
    pub body: u64,
    /// A head that could not be read as one unambiguous request, was too
    /// large, or took too long (400, 431, 408).
    pub malformed: u64,
    /// Connections closed unanswered because their address is banned: new
    /// ones, and open ones on which another request arrived.
    pub banned: u64,
    /// Connections refused because their address, or the proxy, held too
    /// many.
    pub connections: u64,
    /// Requests asking to change protocol (`Upgrade`, as a WebSocket
    /// does), which the proxy does not pass on (501).
    #[serde(default)]
    pub upgrade: u64,
    /// A body still coming once its time, `body_timeout_secs`, was used up
    /// (408).
    #[serde(default)]
    pub body_timeout: u64,
}

impl WafStats {
    /// Parses a stats file, refusing another format and a `since` that is
    /// not a time ([`is_timestamp`]). A field this version does not know
    /// is ignored, so a newer proxy's file still reads, and is not in what
    /// is returned.
    ///
    /// What is returned is safe to show: `since` is a time, and everything
    /// else is a number under a name this type gives it. The file is the
    /// proxy's to write, and the proxy is the one program that faces the
    /// network, so its reader takes nothing else from it.
    ///
    /// # Errors
    ///
    /// A message when the text is not a stats file this version reads.
    pub fn parse(text: &str) -> Result<Self, String> {
        let stats: Self =
            serde_json::from_str(text).map_err(|e| format!("the WAF stats are not valid: {e}"))?;
        stats.validate()?;
        Ok(stats)
    }

    /// Refuses another format, and a `since` that is not a time.
    ///
    /// # Errors
    ///
    /// Which of the two it is, without a word of what `since` held.
    pub fn validate(&self) -> Result<(), String> {
        if self.format != WAF_FORMAT {
            return Err(format!(
                "the WAF stats are format {}, and this version reads {WAF_FORMAT}",
                self.format
            ));
        }
        if !is_timestamp(&self.since) {
            return Err("the WAF stats are not valid: `since` is not a time".to_owned());
        }
        Ok(())
    }
}
