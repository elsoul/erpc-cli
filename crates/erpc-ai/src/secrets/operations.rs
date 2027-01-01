// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{MASK, closing_quote, line_end, spanning_value, value_end};

/// The span of the value after the separator at `sep`, when the name
/// before it is a secret's and the value is not empty, nothing, or a yes
/// or a no; whether a stop character ends the value (it is not quoted, a
/// whole bracketed value, a block under its name or the rest of its
/// line); and whether the earlier article test made the name prose. The
/// scheme of an authorization (`Bearer`, `Basic`) is kept.
pub(super) fn named_value(text: &str, sep: usize) -> Option<(usize, usize, bool, bool)> {
    let bytes = text.as_bytes();
    let next = bytes.get(sep + 1).copied();
    let arrow = bytes[sep] == b'=' && next == Some(b'>');
    // `::`, `==`, `!=`, `<=`, `:=` and the like separate nothing here.
    if (!arrow && (next == Some(b'=') || (bytes[sep] == b':' && next == Some(b':'))))
        || (sep > 0 && matches!(bytes[sep - 1], b':' | b'=' | b'!' | b'<' | b'>'))
    {
        return None;
    }
    let mut j = sep;
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    // A quote, or `\"` in JSON held in a string, closes a quoted name.
    let quoted = j > 0 && matches!(bytes[j - 1], b'"' | b'\'');
    if quoted {
        j -= if j > 1 && bytes[j - 2] == b'\\' { 2 } else { 1 };
    }
    let name_end = j;
    while j > 0
        && (bytes[j - 1].is_ascii_alphanumeric() || matches!(bytes[j - 1], b'_' | b'-' | b'.'))
    {
        j -= 1;
    }
    let name = &text[j..name_end];
    if name.is_empty() || !secret_name(name) {
        return None;
    }
    // A quoted name is the whole of what is quoted: `"api_key":`, not the
    // last word of a quoted phrase (`"a different storage key":`).
    if quoted {
        if !(j > 0 && matches!(bytes[j - 1], b'"' | b'\'')) {
            return None;
        }
        j -= if j > 1 && bytes[j - 2] == b'\\' { 2 } else { 1 };
    }
    // A name inside a quoted string (`Environment="PASSWORD=a b"`) takes
    // the rest of that string.
    let opened = match (
        j.checked_sub(2).map(|k| bytes[k]),
        j.checked_sub(1).map(|k| bytes[k]),
    ) {
        _ if quoted => None,
        (Some(b'\\'), Some(b'"')) => Some("\\\""),
        (_, Some(b'"')) => Some("\""),
        (_, Some(b'\'')) => Some("'"),
        _ => None,
    };
    let line_at = text[..j].rfind('\n').map_or(0, |n| n + 1);
    let before = text[line_at..j].trim();
    let whole_line = matches!(before, "" | "export" | "-");
    // Inside a line, a bare name before a colon is one where a structure
    // puts it: after `{`, `,`, `(`, `[` or a quote (`{token: x}`,
    // `-H 'Authorization: Bearer x'`), after `grep -n`'s `file:12:` or
    // after `curl -v`'s `>` and `<`. Elsewhere it is a label
    // (`Admin password: x`, `GENERATED ROOT PASSWORD: x`), unless it is
    // prose: a plural ("API keys are secrets: never ask") or a name after
    // an article ("everything but the key: once").
    let label = bytes[sep] == b':'
        && !quoted
        && !whole_line
        && !before.ends_with(['{', ',', '(', '[', '"', '\'', ':', '>', '<']);
    if label && (plural(name) || after_an_article(before)) {
        return None;
    }
    // A label that the letters at the end of a word (`node-a`) once made
    // prose was read inside, value and all: it stays open, so nothing read
    // then is skipped now.
    let once_prose = label && ends_in_article_letters(before);

    let mut v = sep + if arrow { 2 } else { 1 };
    while v < bytes.len() && matches!(bytes[v], b' ' | b'\t') {
        v += 1;
    }
    if let Some(end) = spanning_value(text, v, line_at, bytes[sep]) {
        return Some((v, end, false, once_prose));
    }
    let quote = match (bytes.get(v), bytes.get(v + 1)) {
        (Some(b'\\'), Some(b'"')) => Some("\\\""),
        (Some(b'"'), _) => Some("\""),
        (Some(b'\''), _) => Some("'"),
        (None, _) => return None,
        (Some(_), _) => None,
    };
    v += quote.map_or(0, str::len);
    if authorization(name) {
        v = past_scheme(text, v);
    }
    let (end, stopped) = match (quote, opened) {
        (Some(q), _) => (closing_quote(text, v, q, true), false),
        (None, Some(q)) => (closing_quote(text, v, q, false), false),
        (None, None) if whole_line => (line_end(text, v), false),
        // A value that starts with a bracket and goes on after it: a space
        // ends it, so it is open.
        (None, None) if matches!(bytes.get(v), Some(b'{' | b'[')) => (
            bytes[v..]
                .iter()
                .position(u8::is_ascii_whitespace)
                .map_or(bytes.len(), |n| v + n),
            true,
        ),
        (None, None) => (value_end(bytes, v), true),
    };
    let value = &text[v..end];
    let nothing = ["true", "false", "null", "yes", "no", "none", "~"];
    // Unquoted, a value with no letter or digit (`**`, `********`) is
    // markup or a value already hidden.
    if value.is_empty()
        || value == MASK
        || (quote.is_none()
            && (nothing.iter().any(|w| value.eq_ignore_ascii_case(w))
                || !value.chars().any(char::is_alphanumeric)))
    {
        return None;
    }
    Some((v, end, stopped, once_prose))
}

/// Whether `before` ends in the word the, a, an, this, that, its, their or
/// our, standing on its own after whitespace or at the start: the `a` of
/// `node-a` or `4a` is not one.
pub(super) fn after_an_article(before: &str) -> bool {
    const ARTICLES: [&str; 8] = ["the", "a", "an", "this", "that", "its", "their", "our"];
    before
        .split_ascii_whitespace()
        .next_back()
        .is_some_and(|w| ARTICLES.iter().any(|a| w.eq_ignore_ascii_case(a)))
}

/// Whether the last run of letters in `before` is the, a, an, this, that,
/// its, their or our, wherever it stands: the article test before the
/// article had to be a word of its own, kept only so that what it left to
/// be read is still read.
pub(super) fn ends_in_article_letters(before: &str) -> bool {
    const ARTICLES: [&str; 8] = ["the", "a", "an", "this", "that", "its", "their", "our"];
    before
        .rsplit(|c: char| !c.is_ascii_alphabetic())
        .find(|w| !w.is_empty())
        .is_some_and(|w| ARTICLES.iter().any(|a| w.eq_ignore_ascii_case(a)))
}

/// Rule 10: a password a line says was made, as MySQL prints the temporary
/// password it made (`A temporary password is generated for
/// root@localhost: <value>`): one word that ends the line after its last
/// `: `, when the clause right before that `: ` holds the word `password`,
/// `passwd` or `passphrase` and the word `generated`, `temporary` or
/// `random`.
pub(super) fn generated_passwords(text: &str) -> Vec<(usize, usize)> {
    const NOTHING: [&str; 7] = ["true", "false", "null", "yes", "no", "none", "~"];
    let mut spans = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let start = at;
        at += line.len();
        let body = line.trim_end();
        let Some(colon) = body.rfind(": ") else {
            continue;
        };
        let value = body[colon + 2..].trim_start();
        // A made password may start with any character, a bracket too.
        if value.is_empty()
            || value == MASK
            || value.contains(char::is_whitespace)
            || !value.chars().any(char::is_alphanumeric)
            || NOTHING.iter().any(|w| value.eq_ignore_ascii_case(w))
        {
            continue;
        }
        // Only the clause right before the `: ` counts: not words earlier
        // in the line that a quote, bracket or separator closes.
        let clause_at = body[..colon]
            .rfind(|c: char| ",;{}[]()\"'=:|".contains(c))
            .map_or(0, |n| n + 1);
        let clause = body[clause_at..colon].to_ascii_lowercase();
        let words: Vec<&str> = clause
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect();
        let password = words
            .iter()
            .any(|w| matches!(*w, "password" | "passwd" | "passphrase"));
        let made = words
            .iter()
            .any(|w| matches!(*w, "generated" | "temporary" | "random"));
        if password && made {
            spans.push((start + body.len() - value.len(), start + body.len()));
        }
    }
    spans
}

/// Whether `name` ends in a plural `s` (not `ss`, as in `pass`).
pub(super) fn plural(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with('s') && !name.ends_with("ss")
}

/// Whether `name` names a secret, by the name rule of the module doc
/// (rule 4): a password (`DB_PASS` too), a secret, a key or a keypair, a
/// token, a credential, an authorization, a seed or a recovery phrase, and
/// not a public, host, product or lookup key, nor a path, a file, a name, a
/// state or a kind of one (`PRIVATE_KEY_PATH`, `passwordLogin`,
/// `token_type`), nor a count of tokens (`max_tokens`).
pub(super) fn secret_name(name: &str) -> bool {
    const PARTS: [&str; 18] = [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "privatekey",
        "privkey",
        "apikey",
        "accesskey",
        "signingkey",
        "credential",
        "mnemonic",
        "seedphrase",
        "recoveryphrase",
        "recoverywords",
        "seedwords",
        "keydata",
        "keypair",
        "authorization",
    ];
    const NOT_SECRET_KEYS: [&str; 5] =
        ["pubkey", "publickey", "hostkey", "productkey", "lookupkey"];
    const NOT: [&str; 11] = [
        "path",
        "file",
        "dir",
        "name",
        "login",
        "logins",
        "status",
        "authentication",
        "enabled",
        "required",
        "type",
    ];
    let name: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    !NOT.iter().any(|end| name.ends_with(end))
        && (PARTS.iter().any(|part| name.contains(part))
            || name.ends_with("token")
            || name.ends_with("auth")
            || name.ends_with("seed")
            || (name.ends_with("pass") && !name.ends_with("bypass"))
            || (name.ends_with("key") && !NOT_SECRET_KEYS.iter().any(|kind| name.ends_with(kind))))
}

/// Whether `name` is an authorization's, whose value may start with a
/// scheme.
pub(super) fn authorization(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("authorization") || name.ends_with("auth")
}

/// Past the scheme at `at` and the spaces after it, if there is one there.
pub(super) fn past_scheme(text: &str, at: usize) -> usize {
    const SCHEMES: [&str; 4] = ["Bearer", "Basic", "Token", "Digest"];
    for scheme in SCHEMES {
        let end = at + scheme.len();
        if text
            .get(at..end)
            .is_some_and(|word| word.eq_ignore_ascii_case(scheme))
            && text.as_bytes().get(end) == Some(&b' ')
        {
            return end + text[end..].len() - text[end..].trim_start_matches(' ').len();
        }
    }
    at
}
