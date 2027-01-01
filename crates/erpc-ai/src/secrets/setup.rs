// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    MASK, bearer_credentials, generated_passwords, known_token_spans, long_flags, named_value,
    old_parameters, recovery_phrases, url_passwords, uuid_spans,
};

/// `text` with every secret in it masked.
pub(super) fn masked(text: &str) -> String {
    let text = private_key_blocks(text);
    let text = keypair_arrays(&text);
    // Rules 4 to 10 (apart from 3) and `--name value` read the same text and
    // the union of what they find is masked: run one after another, an
    // earlier one would hide from a later one what it needs
    // (`password=token=a}b`, `token={a b}`, `authToken=Bearer x`, a token
    // right after a quoted value that ends in its quote).
    let text = {
        let mut spans = named_values(&text);
        spans.extend(old_parameters(&text));
        spans.extend(long_flags(&text));
        spans.extend(bearer_credentials(&text));
        spans.extend(url_passwords(&text));
        spans.extend(known_token_spans(&text));
        spans.extend(uuid_spans(&text));
        spans.extend(generated_passwords(&text));
        spans_masked(&text, spans)
    };
    let text = spans_masked(&text, known_token_spans(&text));
    let text = recovery_phrases(&text);
    spans_masked(&text, uuid_spans(&text))
}

/// Private key blocks: what is between `-----BEGIN … PRIVATE KEY-----` and
/// its END line, or the rest of the text when the output was cut off
/// before it. The two lines are kept, so the model knows a key was there.
pub(super) fn private_key_blocks(text: &str) -> String {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(found) = text[at..].find(BEGIN) {
        let label_at = at + found + BEGIN.len();
        let label = text[label_at..]
            .find(DASHES)
            .map(|len| &text[label_at..label_at + len])
            .filter(|label| {
                label.len() <= 40 && label.bytes().all(|b| b.is_ascii_uppercase() || b == b' ')
            });
        let Some(label) = label else {
            out.push_str(&text[at..label_at]);
            at = label_at;
            continue;
        };
        let body_at = label_at + label.len() + DASHES.len();
        out.push_str(&text[at..body_at]);
        at = body_at;
        if label.contains("PRIVATE KEY") {
            out.push('\n');
            out.push_str(MASK);
            out.push('\n');
            at = text[body_at..]
                .find(&format!("-----END {label}-----"))
                .map_or(text.len(), |end| body_at + end);
        }
    }
    out.push_str(&text[at..]);
    out
}

/// Keypair byte arrays, as `solana-keygen` writes `id.json`: a bracketed
/// list of 32 or more numbers from 0 to 255, on one line or many, or cut
/// off before its `]`.
pub(super) fn keypair_arrays(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut from = 0;
    while let Some(found) = text[from..].find('[') {
        let start = from + found;
        match byte_array(&text.as_bytes()[start..]) {
            Some((len, count)) if count >= 32 => {
                out.push_str(&text[at..start]);
                out.push('[');
                out.push_str(MASK);
                out.push(']');
                at = start + len;
                from = at;
            }
            _ => from = start + 1,
        }
    }
    out.push_str(&text[at..]);
    out
}

/// The length of the array of numbers from 0 to 255 at the start of
/// `bytes`, which starts with `[`, and how many numbers it holds. An array
/// the text ends inside runs to the end.
pub(super) fn byte_array(bytes: &[u8]) -> Option<(usize, usize)> {
    let skip = |mut i: usize| {
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    let mut i = 1;
    let mut count = 0;
    loop {
        i = skip(i);
        let digits = bytes
            .get(i..)
            .unwrap_or_default()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            // A trailing comma: `[1, 2,\n]`.
            if count > 0 && bytes.get(i) == Some(&b']') {
                return Some((i + 1, count));
            }
            return (i >= bytes.len()).then_some((i, count));
        }
        if digits > 3 {
            return None;
        }
        let number: u16 = core::str::from_utf8(&bytes[i..i + digits])
            .ok()?
            .parse()
            .ok()?;
        if number > 255 {
            return None;
        }
        count += 1;
        i = skip(i + digits);
        match bytes.get(i) {
            Some(b',') => i += 1,
            Some(b']') => return Some((i + 1, count)),
            None => return Some((i, count)),
            Some(_) => return None,
        }
    }
}

/// Values under a secret's name, written `name=value`, `name: value` or
/// `name => value`, the name and the value bare or in quotes: `.env` and
/// shell lines, JSON, YAML and TOML, URL parameters and headers. A name at
/// the start of a line takes the rest of the line (`PASSWORD=two words`);
/// one inside a line takes the value up to the next space or separator.
pub(super) fn named_values(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    // The end of the furthest value found so far: a separator before it is
    // inside a value.
    let mut covered = 0;
    // Where the reading before values were read inside would be: it went
    // on past each value it found, and found none under a label the
    // earlier article test made prose.
    let mut read_before = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'=' | b':')
            && let Some((start, end, stopped, once_prose)) = named_value(text, i)
        {
            let read_then = i >= read_before;
            // A value found where that reading never went (inside another
            // value, `password=secret="a b"`) ends at its line: the stop
            // character before it may be the closing quote of a string
            // around the value, which would open a value running on past it.
            let end = if read_then {
                end
            } else {
                end.min(text[i..].find('\n').map_or(text.len(), |n| i + n))
            };
            if start < end {
                spans.push((start, end));
            }
            if read_then && !once_prose {
                read_before = end;
            }
            // A closed value (quoted, a whole bracket, a block under its
            // name or the rest of its line) that is inside no other is
            // skipped; other values are read inside.
            let skip = !stopped && !once_prose && i >= covered;
            covered = covered.max(end);
            i = if skip { end } else { i + 1 };
        } else {
            i += 1;
        }
    }
    spans
}

/// `text` with each of `spans` masked, the ones that overlap or touch
/// masked as one.
pub(super) fn spans_masked(text: &str, mut spans: Vec<(usize, usize)>) -> String {
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut spans = spans.into_iter().peekable();
    while let Some((start, mut end)) = spans.next() {
        while let Some(&(next, next_end)) = spans.peek()
            && next <= end
        {
            end = end.max(next_end);
            spans.next();
        }
        let start = start.max(at);
        out.push_str(&text[at..start]);
        out.push_str(MASK);
        at = end;
    }
    out.push_str(&text[at..]);
    out
}
