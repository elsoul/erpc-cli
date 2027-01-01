// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{CommandError, KeyFilePath};

impl KeyFilePath {
    /// Checks `path`.
    ///
    /// # Errors
    ///
    /// Returns [`CommandError::Path`] for a relative path, `..`, empty or `.`
    /// parts, characters that would need quoting, or another extension.
    pub fn new(path: &str) -> Result<Self, CommandError> {
        let plain = path.len() <= 255
            && path.starts_with('/')
            && std::path::Path::new(path)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
            && path[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..");
        if plain {
            Ok(Self(path.to_owned()))
        } else {
            Err(CommandError::Path(path.to_owned()))
        }
    }

    /// The path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The prefix of each line `Ping` prints: the host, then `ping`'s summary.
pub const PING_PREFIX: &str = "erpc-ping";

/// The line `FollowRun` prints between the run's log and its result.
pub const RESULT_MARKER: &str = "@@erpc-result@@";
