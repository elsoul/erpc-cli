// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{MASK, masked};

/// Where a value that takes the rest of the line ends: before the line
/// break, the spaces at its end and a comma after it.
pub(super) fn line_end(text: &str, from: usize) -> usize {
    let end = text[from..]
        .find(['\n', '\r'])
        .map_or(text.len(), |n| from + n);
    from + text[from..end].trim_end().trim_end_matches(',').len()
}

/// Where a bare value inside a line ends: at a space or a separator.
pub(super) fn value_end(bytes: &[u8], from: usize) -> usize {
    bytes[from..]
        .iter()
        .position(|b| b.is_ascii_whitespace() || b"&\"'<>()[]{},;".contains(b))
        .map_or(bytes.len(), |n| from + n)
}

/// A `Bearer` credential with no name before it, as a log line or a
/// command prints it: twelve or more token characters after the word.
pub(super) fn bearer_credentials(text: &str) -> Vec<(usize, usize)> {
    const WORD: &str = "bearer";
    // Lowercasing ASCII keeps every byte where it was.
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(found) = lower[from..].find(WORD) {
        let word_at = from + found;
        let mut v = word_at + WORD.len();
        from = v;
        if word_at > 0 && bytes[word_at - 1].is_ascii_alphanumeric() {
            continue;
        }
        let spaces = bytes[v..].iter().take_while(|&&b| b == b' ').count();
        if spaces == 0 {
            continue;
        }
        v += spaces;
        let len = bytes[v..]
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b"._~+/=-_".contains(&b))
            .count();
        if len < 12 {
            continue;
        }
        // `from` stays just past this `bearer`, so another one inside the
        // credential is read too.
        spans.push((v, v + len));
    }
    spans
}

/// The password in a URL: `scheme://user:password@host`.
pub(super) fn url_passwords(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(found) = text[from..].find("://") {
        let host_at = from + found + 3;
        let len = text[host_at..]
            .find(|c: char| c.is_whitespace() || "/?#\"'<>".contains(c))
            .unwrap_or(text.len() - host_at);
        let authority = &text[host_at..host_at + len];
        // The next `://` may start inside this authority.
        from = host_at;
        let Some(user_end) = authority.rfind('@') else {
            continue;
        };
        let Some(colon) = authority[..user_end].find(':') else {
            continue;
        };
        let (start, end) = (host_at + colon + 1, host_at + user_end);
        if start == end || &text[start..end] == MASK {
            continue;
        }
        spans.push((start, end));
    }
    spans
}

/// Tokens with a known prefix, as whole words.
pub(super) fn known_token_spans(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let in_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut spans = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !in_word(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && in_word(bytes[i]) {
            i += 1;
        }
        if prefixed_token(&text[start..i]) {
            spans.push((start, i));
        }
    }
    spans
}

/// UUIDs, which is what ERPC API keys are, wherever they stand: alone, in a
/// path, or joined to a word by a hyphen.
pub(super) fn uuid_spans(text: &str) -> Vec<(usize, usize)> {
    const LEN: usize = 36;
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i + LEN <= bytes.len() {
        if (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && uuid_shaped(&bytes[i..i + LEN])
            && bytes
                .get(i + LEN)
                .is_none_or(|b| !b.is_ascii_alphanumeric())
        {
            spans.push((i, i + LEN));
            i += LEN;
        } else {
            i += 1;
        }
    }
    spans
}

/// Prefixes that well-known services put on their secret tokens.
pub(super) const TOKEN_PREFIXES: [&str; 14] = [
    "erpcat_",
    "erpcwif_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "rk_live_",
    "xoxb-",
    "xoxp-",
    "AKIA",
];

/// Whether `word` starts with a known secret prefix and has enough
/// characters after it to be a token.
pub(super) fn prefixed_token(word: &str) -> bool {
    TOKEN_PREFIXES
        .iter()
        .any(|p| word.starts_with(p) && word.len() >= p.len() + 16)
}

/// Whether `bytes` are a UUID: 8-4-4-4-12 hex digits.
pub(super) fn uuid_shaped(bytes: &[u8]) -> bool {
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Whether `word` looks like a token: a known secret prefix followed by
/// enough characters, or a UUID (as ERPC API keys are).
pub(crate) fn token_shaped(word: &str) -> bool {
    prefixed_token(word) || uuid_shaped(word.as_bytes())
}

/// Whether `text` holds anything the text rules of this module mask.
pub(crate) fn masks_text(text: &str) -> bool {
    masked(text) != text
}
