// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{MASK, secret_name};

/// Where a value under a secret's name ends when it does not end on its
/// line: a bracketed value (`{…}`, `[…]`), a triple-quoted one (`"""…"""`,
/// `'''…'''`), a YAML block (`key: |` or `key: >` and the lines indented
/// under it) or, after a name with nothing on its line (`key:`), the lines
/// indented under it. It runs to where the value ends or, when it never
/// does, to the end of the text. `None` when the value ends on its line or
/// is empty.
pub(super) fn spanning_value(text: &str, v: usize, line_at: usize, sep: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    for triple in ["\"\"\"", "'''"] {
        if text[v..].starts_with(triple) {
            let from = v + triple.len();
            return Some(
                text[from..]
                    .find(triple)
                    .map_or(text.len(), |n| from + n + triple.len()),
            );
        }
    }
    if matches!(bytes.get(v), Some(b'{' | b'[')) {
        let (end, closed) = bracket_end(bytes, v);
        let inner = &text[v + 1..if closed { end - 1 } else { end }];
        // The bracket is the value only when nothing but a space, a line
        // end or `, ; ) ] } " '` follows it; `{noop}secret` goes on.
        let whole = !closed
            || bytes
                .get(end)
                .is_none_or(|b| b.is_ascii_whitespace() || b",;)]}\"'".contains(b));
        return (whole && !inner.trim().is_empty()).then_some(end);
    }
    let line_end = text[v..].find(['\n', '\r']).map_or(text.len(), |n| v + n);
    let rest = without_comment(&text[v..line_end]);
    // A YAML tag before the header: `key: !!binary |`.
    let rest = match rest.strip_prefix('!') {
        Some(tagged) => tagged
            .split_once([' ', '\t'])
            .map_or("", |(_, after)| after.trim_start()),
        None => rest,
    };
    let block = (rest.is_empty() && sep == b':')
        || (rest.starts_with(['|', '>'])
            && rest[1..]
                .bytes()
                .all(|b| matches!(b, b'-' | b'+' | b'0'..=b'9')));
    if block {
        indented_block_end(text, line_at, line_end)
    } else {
        None
    }
}

/// The end of the bracket opened at `start`, and whether it closes: the
/// brackets inside strings (`"…"`, `'…'`, `\"…\"`) do not count.
pub(super) fn bracket_end(bytes: &[u8], start: usize) -> (usize, bool) {
    // The quote a string is in: `"`, `'`, or `\"` in JSON held in a string.
    let mut quote: Option<&[u8]> = None;
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        let here = &bytes[i..];
        match quote {
            Some(q) if here.starts_with(q) => {
                quote = None;
                i += q.len();
                continue;
            }
            Some(b"\"") if here.starts_with(b"\\") => i += 1,
            Some(br#"\""#) if here.starts_with(br#"\\\""#) => i += 3,
            Some(_) => {}
            None if here.starts_with(br#"\""#) => {
                quote = Some(br#"\""#);
                i += 2;
                continue;
            }
            None => match bytes[i] {
                b'"' => quote = Some(b"\""),
                b'\'' => quote = Some(b"'"),
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return (i + 1, true);
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    (bytes.len(), false)
}

/// The end of the lines under the line at `line_at`, which ends at
/// `line_end`: the lines indented further, the blank lines among them, and
/// YAML list items at its own indent. `None` when there are none.
pub(super) fn indented_block_end(text: &str, line_at: usize, line_end: usize) -> Option<usize> {
    let indent = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
    let own = indent(&text[line_at..line_end]);
    let mut end = None;
    let mut at = line_end;
    while at < text.len() {
        let start = at + if text[at..].starts_with("\r\n") { 2 } else { 1 };
        let stop = text[start..].find('\n').map_or(text.len(), |n| start + n);
        let line = text[start..stop].trim_end_matches('\r');
        at = stop;
        if line.trim().is_empty() {
            continue;
        }
        let under =
            indent(line) > own || (indent(line) == own && line.trim_start().starts_with("- "));
        if !under {
            break;
        }
        end = Some(start + line.len());
    }
    end
}

/// The parameters masked before this filter, as they were then: after
/// `api-key=`, `api_key=`, `apikey=` or `token=` anywhere, in any case, the
/// value up to a space, a line break or one of `& " ' < > ( ) [ ] , ;`,
/// whatever it holds (`token==x`, `token=a}b`, `token=***`). Left: an
/// empty value, one already masked, a lone `\`, and `true`, `false`,
/// `null`, `yes`, `no`, `none`, `~`; apart from those, nothing the earlier
/// filter masked goes out now.
pub(super) fn old_parameters(text: &str) -> Vec<(usize, usize)> {
    const KEYS: [&str; 4] = ["api-key=", "api_key=", "apikey=", "token="];
    const NOTHING: [&str; 7] = ["true", "false", "null", "yes", "no", "none", "~"];
    // Lowercasing ASCII keeps every byte where it was.
    let lower = text.to_ascii_lowercase();
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(start) = KEYS
        .iter()
        .filter_map(|key| lower[from..].find(key).map(|i| from + i + key.len()))
        .min()
    {
        let end = text[start..]
            .find(|c: char| c.is_whitespace() || "&\"'<>()[],;".contains(c))
            .map_or(text.len(), |n| start + n);
        let value = &text[start..end];
        // `start` is past the key, so the next search moves on; `end` is
        // on a character's edge, which `start + 1` need not be.
        from = end;
        if value.is_empty()
            || value == MASK
            || value == "\\"
            || NOTHING.iter().any(|w| value.eq_ignore_ascii_case(w))
        {
            continue;
        }
        spans.push((start, end));
    }
    spans
}

/// A secret given as a long flag and its value, `--token abc`, in a command
/// or its output. A placeholder (`<token>`), a variable (`$TOKEN`) or a
/// path is not the secret, and a flag that follows (`--token --other`) is
/// not a value.
pub(super) fn long_flags(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while let Some(found) = text[i..].find("--") {
        let start = i + found;
        i = start + 2;
        if start > 0 && !bytes[start - 1].is_ascii_whitespace() {
            continue;
        }
        let mut name_end = i;
        while name_end < bytes.len()
            && (bytes[name_end].is_ascii_alphanumeric()
                || matches!(bytes[name_end], b'_' | b'-' | b'.'))
        {
            name_end += 1;
        }
        if name_end == i || bytes.get(name_end) != Some(&b' ') || !secret_name(&text[i..name_end]) {
            continue;
        }
        let v = name_end + 1;
        let end = match bytes.get(v) {
            Some(b'"') => closing_quote(text, v + 1, "\"", true) + 1,
            Some(b'\'') => closing_quote(text, v + 1, "'", true) + 1,
            _ => bytes[v..]
                .iter()
                .position(u8::is_ascii_whitespace)
                .map_or(bytes.len(), |n| v + n),
        }
        .min(bytes.len());
        let value = &text[v..end];
        // A path names where a key is, and is not one (`--ssh-key ~/.ssh/a.pub`).
        let path = value.starts_with("~/")
            || value.starts_with("./")
            || value.starts_with("../")
            || (value.starts_with('/') && value[1..].contains('/'));
        if value.is_empty() || value == MASK || path || value.starts_with(['-', '<', '$']) {
            continue;
        }
        spans.push((v, end));
        i = end;
    }
    spans
}

/// A recovery phrase with no name beside it, as `solana-keygen new` prints
/// it: a line of 12, 15, 18, 21 or 24 short lowercase words and nothing
/// else. Prose runs on into words of other lengths, capitals and
/// punctuation.
pub(super) fn recovery_phrases(text: &str) -> String {
    let seedy = |w: &str| (3..=8).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase());
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.trim();
        let words: Vec<&str> = body.split_ascii_whitespace().collect();
        if [12, 15, 18, 21, 24].contains(&words.len()) && words.iter().all(|w| seedy(w)) {
            let start = line.find(body).unwrap_or(0);
            out.push_str(&line[..start]);
            out.push_str(MASK);
            out.push_str(&line[start + body.len()..]);
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Whether `text` holds a `\n` escape: an `n` after an odd run of
/// backslashes (`\\n` is an escaped backslash and an `n`).
pub(super) fn escaped_line_break(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut run = 0;
    for &b in bytes {
        if b == b'n' && run % 2 == 1 {
            return true;
        }
        run = if b == b'\\' { run + 1 } else { 0 };
    }
    false
}

/// `text` with the escapes of a JSON string read: a result cut short is no
/// longer JSON, and its line breaks are still `\n`.
pub(super) fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(e @ ('"' | '\\' | '/')) => out.push(e),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// `line` without a trailing `# comment`: a `#` at its start or after a
/// space.
pub(super) fn without_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    (0..bytes.len())
        .find(|&i| bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()))
        .map_or(line, |i| line[..i].trim_end())
}

/// Where the value in quotes from `from` ends: at the closing `quote`
/// (`"` or `'` with no `\` before it, or `\"` in JSON held in a string
/// with no `\\` before it). With `across_lines`, a later line closes it
/// too, and with none the end of the text ends it; without, the end of the
/// line ends it.
pub(super) fn closing_quote(text: &str, from: usize, quote: &str, across_lines: bool) -> usize {
    let line = if across_lines {
        text.len()
    } else {
        text[from..].find('\n').map_or(text.len(), |n| from + n)
    };
    let mut i = from;
    while let Some(found) = text[i..line].find(quote) {
        let at = i + found;
        let escaped = if quote.len() == 2 {
            at >= 2 && text.as_bytes()[at - 2..at] == *b"\\\\"
        } else {
            text.as_bytes()[at - 1] == b'\\'
        };
        if !escaped {
            return at;
        }
        i = at + 1;
    }
    line
}
