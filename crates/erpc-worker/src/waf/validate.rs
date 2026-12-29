// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Validation and path-pattern checks for [`WafConfig`].

use super::{
    HEADER_BYTES, MAX_BAN_AFTER, MAX_BAN_FOR_SECS, MAX_BAN_WINDOW_SECS, MAX_BODY_BYTES,
    MAX_BODY_TIMEOUT_SECS, MAX_CONNECTIONS, MAX_HEADER_TIMEOUT_SECS, MAX_METHODS, MAX_PATH_BYTES,
    MAX_PATHS, MAX_RATE_BURST, MAX_RATE_PER_SECOND, MAX_UPSTREAM_TIMEOUT_SECS, MIN_LISTEN_PORT,
    WAF_FORMAT, WafConfig,
};

impl WafConfig {
    /// Parses a config file, refusing another format, an unknown field,
    /// and any value [`Self::validate`] refuses.
    ///
    /// # Errors
    ///
    /// A message naming the field that is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self =
            serde_json::from_str(text).map_err(|e| format!("the WAF config is not valid: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    /// Checks every field against its bounds. The proxy refuses to start
    /// on a config that fails, and erpc checks before it writes one.
    ///
    /// # Errors
    ///
    /// A message naming the first field that is wrong.
    pub fn validate(&self) -> Result<(), String> {
        self.problems().into_iter().next().map_or(Ok(()), Err)
    }

    /// Everything that is wrong with the config, each problem naming its
    /// field; nothing when it is valid.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.format != WAF_FORMAT {
            out.push(format!(
                "the WAF config is format {}, and this version reads {WAF_FORMAT}",
                self.format
            ));
        }
        self.address_problems(&mut out);
        out.extend(self.rule_problems());
        let stats = &self.stats_path;
        let plain = stats.starts_with('/')
            && !stats.ends_with('/')
            && stats.len() <= 4096
            && !stats.bytes().any(|b| b.is_ascii_control())
            && !stats.split('/').any(|part| part == "." || part == "..");
        if !plain {
            out.push(format!(
                "stats_path `{}` is not an absolute path to a file",
                stats.escape_debug()
            ));
        }
        out
    }

    /// What is wrong with what the proxy forwards and refuses, whatever it
    /// listens on and forwards to: the methods, the paths and the numbers.
    /// `[waf]` in `erpc.toml` has these fields as its keys and is checked
    /// with this, so each bound is written once, here.
    #[must_use]
    pub fn rule_problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.method_problems(&mut out);
        for (field, patterns) in [
            ("allow_paths", &self.allow_paths),
            ("deny_paths", &self.deny_paths),
        ] {
            if patterns.len() > MAX_PATHS {
                out.push(format!("{field} has more than {MAX_PATHS} patterns"));
            }
            for pattern in patterns {
                if let Err(why) = path_pattern(pattern) {
                    out.push(format!("{field}: `{}` {why}", pattern.escape_debug()));
                }
            }
        }
        self.number_problems(&mut out);
        out
    }

    fn address_problems(&self, out: &mut Vec<String>) {
        if self.listen.port() < MIN_LISTEN_PORT {
            out.push(format!(
                "listen port {} is below {MIN_LISTEN_PORT}; the proxy runs without the \
                 capability to bind it",
                self.listen.port()
            ));
        }
        if !self.upstream.ip().is_loopback() {
            out.push(format!(
                "upstream {} is not a loopback address; the proxy forwards to the app on this \
                 server only",
                self.upstream
            ));
        }
        if self.upstream.port() == 0 {
            out.push("upstream has no port".to_owned());
        }
        let same_host = self.listen.ip().is_unspecified() || self.listen.ip().is_loopback();
        if same_host && self.listen.port() == self.upstream.port() {
            out.push(format!(
                "listen and upstream are both port {}; the proxy would forward to itself",
                self.listen.port()
            ));
        }
    }

    fn method_problems(&self, out: &mut Vec<String>) {
        if self.methods.is_empty() || self.methods.len() > MAX_METHODS {
            out.push(format!("methods lists 1 to {MAX_METHODS} methods"));
        }
        for (i, method) in self.methods.iter().enumerate() {
            let letters = !method.is_empty()
                && method.len() <= MAX_METHODS
                && method.bytes().all(|b| b.is_ascii_uppercase());
            if !letters {
                out.push(format!(
                    "methods: `{}` is not a method in upper-case letters",
                    method.escape_debug()
                ));
            } else if method == "CONNECT" {
                out.push(
                    "methods: CONNECT asks for a tunnel, which the proxy does not make".to_owned(),
                );
            } else if self.methods.iter().take(i).any(|m| m == method) {
                out.push(format!("methods: {method} is listed twice"));
            }
        }
    }

    fn number_problems(&self, out: &mut Vec<String>) {
        let mut within = |field: &str, value: u64, low: u64, high: u64| {
            if !(low..=high).contains(&value) {
                out.push(format!("{field} is {value}; it is {low} to {high}"));
            }
        };
        within("max_body_bytes", self.max_body_bytes, 0, MAX_BODY_BYTES);
        within(
            "max_header_bytes",
            self.max_header_bytes.into(),
            HEADER_BYTES.0.into(),
            HEADER_BYTES.1.into(),
        );
        if let Some(rate) = self.rate {
            within(
                "rate.per_second",
                rate.per_second.into(),
                1,
                MAX_RATE_PER_SECOND.into(),
            );
            within(
                "rate.burst",
                rate.burst.into(),
                rate.per_second.into(),
                MAX_RATE_BURST.into(),
            );
        }
        if let Some(connections) = self.max_connections_per_address {
            within(
                "max_connections_per_address",
                connections.into(),
                1,
                MAX_CONNECTIONS.into(),
            );
        }
        if let Some(ban) = self.ban {
            within("ban.after", ban.after.into(), 1, MAX_BAN_AFTER.into());
            within(
                "ban.window_secs",
                ban.window_secs.into(),
                1,
                MAX_BAN_WINDOW_SECS.into(),
            );
            within(
                "ban.for_secs",
                ban.for_secs.into(),
                1,
                MAX_BAN_FOR_SECS.into(),
            );
        }
        within(
            "header_timeout_secs",
            self.header_timeout_secs.into(),
            1,
            MAX_HEADER_TIMEOUT_SECS.into(),
        );
        within(
            "body_timeout_secs",
            self.body_timeout_secs.into(),
            1,
            MAX_BODY_TIMEOUT_SECS.into(),
        );
        within(
            "upstream_timeout_secs",
            self.upstream_timeout_secs.into(),
            1,
            MAX_UPSTREAM_TIMEOUT_SECS.into(),
        );
    }
}

/// Whether `pattern` is a path pattern, and why not when it is not.
///
/// It starts with `/`, is written as the path reads after percent-decoding
/// (so it has no `%`), and has no `?`, `#`, backslash, space or control
/// character, no empty or dot segment, and no `*` except as its last
/// character. Nor has it a character that reorders the text around it (a
/// bidirectional mark or override): a pattern is shown, in `check`, in the
/// proxy's journal and in the config a server reports back, and reads
/// there as what it is.
///
/// # Errors
///
/// What is wrong with it, to follow the pattern in a message.
pub fn path_pattern(pattern: &str) -> Result<(), &'static str> {
    if !pattern.starts_with('/') {
        return Err("does not start with `/`");
    }
    if pattern.len() > MAX_PATH_BYTES {
        return Err("is too long");
    }
    let body = pattern.strip_suffix('*').unwrap_or(pattern);
    if body.contains('*') {
        return Err("has a `*` that is not its last character; only a trailing `*` is a wildcard");
    }
    if body.contains('%') {
        return Err("has a `%`; write the path as it reads after percent-decoding");
    }
    if body
        .chars()
        .any(|c| c.is_control() || matches!(c, ' ' | '?' | '#' | '\\'))
    {
        return Err("has a space, a control character, `?`, `#` or a backslash");
    }
    if body.chars().any(reorders) {
        return Err("has a character that reorders the text around it");
    }
    // The first part is what precedes the leading slash, and the last what
    // follows a trailing one or is still to come after a `*`.
    let parts: Vec<&str> = body.split('/').collect();
    let inner = parts.get(1..parts.len().saturating_sub(1)).unwrap_or(&[]);
    if inner.iter().any(|part| part.is_empty()) {
        return Err("has an empty segment (`//`), which no request is forwarded with");
    }
    if parts.iter().any(|part| *part == "." || *part == "..") {
        return Err("has a `.` or `..` segment, which no request is forwarded with");
    }
    Ok(())
}

/// Whether `c` changes the order the text around it is shown in: the
/// Arabic letter mark, the left-to-right and right-to-left marks, and the
/// bidirectional embeddings, overrides and isolates.
const fn reorders(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}
