// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Secrets are masked in what a tool returns before it enters the
//! conversation. Whatever a tool returns (a command's output, a file it
//! printed, an error quoting a URL) is sent to the AI service with the rest
//! of the conversation. The person said yes to running a command, not to
//! sending what it printed, and does not see the output before it goes.
//!
//! [`tool_result`] is the one pass every result and every error goes
//! through, and this list is the whole of what it masks. A secret in any
//! other form goes as it is. Each one masked becomes REDACTED, for the
//! model and in what the person is shown.
//!
//! It is a best effort in front of an outside service. The rules are what
//! it is built and tested for, a test row each
//! (`each_rule_of_the_module_doc_masks_and_keeps_what_it_says`). An edge
//! form a rule's words seem to reach (an unusual separator or escape, a
//! value shaped unlike the examples) may be masked less than described.
//!
//! Rules 1 and 2 run first. Rules 4, 5, 6, 7, 8, 9 and 10 then read the same
//! text, and what any of them finds is masked, so none hides from another
//! what it needs. Rules 7, 3 and 8 then read the masked text, in that
//! order.
//!
//! A result that is JSON is walked first. A field whose name is a secret's
//! (rule 4) and that holds a value (not null, a boolean, `""`, `[]` or
//! `{}`) is masked whole. An array of 32 or more whole numbers from 0 to
//! 255 is masked. A UUID that is the whole value of a field named `id`, or
//! ending in `Id` or `_id`, is kept. Every other string value is read as
//! text; object keys are not read. A result that starts with `{` or `[`
//! but is not JSON (one cut short) is read as text. When it holds a `\n`
//! escape (an `n` after an odd run of backslashes) and no real line break,
//! its `\n`, `\r`, `\t`, `\"`, `\\` and `\/` escapes are first turned into
//! the characters. In text:
//!
//! 1. **A private key block.** `-----BEGIN <label>-----`, where the label
//!    is 40 or fewer capital letters and spaces and holds `PRIVATE KEY`:
//!    what follows, up to `-----END <label>-----` or the end of the text.
//! 2. **A keypair array.** `[`, then 32 or more numbers from 0 to 255
//!    separated by commas (spaces and line breaks around them, and a comma
//!    before the `]`, allowed), up to the `]` or the end of the text.
//! 3. **A recovery phrase.** A line of exactly 12, 15, 18, 21 or 24 words
//!    of 3 to 8 lowercase ASCII letters, and nothing else.
//! 4. **A value under a secret's name.** A name is a run of ASCII letters,
//!    digits, `_`, `-` and `.`. Lowercased, with all but letters and digits
//!    taken out, it is a secret's when:
//!    - it does not end in `path`, `file`, `dir`, `name`, `login`,
//!      `logins`, `status`, `authentication`, `enabled`, `required` or
//!      `type`;
//!    - and it either contains `password`, `passwd`, `passphrase`,
//!      `secret`, `privatekey`, `privkey`, `apikey`, `accesskey`,
//!      `signingkey`, `credential`, `mnemonic`, `seedphrase`,
//!      `recoveryphrase`, `recoverywords`, `seedwords`, `keydata`,
//!      `keypair` or `authorization`, or ends in `token`, `auth`, `seed`,
//!      `pass` (not `bypass`) or `key` (not `pubkey`, `publickey`,
//!      `hostkey`, `productkey` or `lookupkey`).
//!
//!    **Where the name counts.**
//!    - Before `=`, `=>` or `:`, with spaces between allowed. A `=` or `:`
//!      separates nothing when it follows `:`, `=`, `!`, `<` or `>`, when
//!      it comes before `=` (except `=>`), or, for `:`, before `:`.
//!    - A quoted name (`"…"`, `'…'`, `\"…\"`) is the whole quoted text.
//!    - Before `:`, an unquoted name inside a line counts after one of
//!      `{ , ( [ " ' : > <`. Anywhere else in a line it counts as a label,
//!      unless it is a plural (ending in `s`, but not `ss`) or comes after
//!      the word the, a, an, this, that, its, their or our, standing on its
//!      own after whitespace or at the start of the line.
//!    - A name and separator inside another name's value are read too,
//!      except inside a value that is inside no other and is quoted, a
//!      whole `{…}` or `[…]`, the lines under its name, or the rest of its
//!      line. A value found inside another stops at the end of its line at
//!      the latest. Under a label right after letters that end in an
//!      article (`[node-a] password: …`, `4a token: …`), which
//!      0.1.0-rc.11 read as prose, both exceptions are dropped: its value
//!      is read inside even when closed, and what is found there is not cut
//!      at its line.
//!
//!    **Values that are left.** An empty value is left, and so is one
//!    already `REDACTED`. So is an unquoted value that is `true`, `false`,
//!    `null`, `yes`, `no`, `none` or `~`, or that has no letter or digit.
//!    After a name containing `authorization` or ending in `auth`, a
//!    `Bearer`, `Basic`, `Token` or `Digest` scheme is kept and the rest is
//!    the value.
//!
//!    **Where the value ends.**
//!    - `"""…"""` or `'''…'''`: at the closing triple quote, or the end of
//!      the text.
//!    - `{…}` or `[…]`, not empty, that is the whole value (nothing but a
//!      space, a line end or `, ; ) ] } " '` follows its closing bracket):
//!      at that bracket, or the end of the text when it never closes.
//!      Brackets inside `"…"`, `'…'` and `\"…\"` strings do not count. A
//!      value that starts with a bracket and goes on after it
//!      (`{noop}secret`) runs to the end of its line when the name starts
//!      the line, and otherwise to the next space.
//!    - `|` or `>` after `:` (with `-`, `+` or digits after it, and maybe a
//!      YAML tag such as `!!binary` before it), or nothing after `:`, either
//!      one followed or not by a `# comment`: over the lines under it that
//!      are indented further. Blank lines among them, and `- ` items at the
//!      name's own indent, count too.
//!    - `"…"`, `'…'` or `\"…\"`: at the same closing quote, on a later line
//!      too, or the end of the text. A `"` or `'` right after a `\` does
//!      not close it, nor a `\"` right after `\\`.
//!    - When the name comes right after an opening quote
//!      (`Environment="PASSWORD=…"`): at that quote on the same line, or
//!      the end of the line.
//!    - When the name starts its line (after nothing, `export` or `-`): at
//!      the end of the line, without trailing spaces and commas.
//!    - Otherwise: at a space, a line break or one of
//!      `& " ' < > ( ) [ ] { } , ;`.
//!
//!    **`--name value`.** The name (letters, digits, `_`, `-` and `.`)
//!    comes after `--` that starts the text or follows a space, then one
//!    space and the value. A value in `"…"` or
//!    `'…'` runs to the same closing quote, on a later line too, or the end
//!    of the text. Any other value runs to the next space or line break. A
//!    value is left when it starts with `-`, `<` or `$`, or when it is a
//!    path (starting with `~/`, `./` or `../`, or with `/` and holding
//!    another `/`).
//! 5. **A `Bearer` credential.** `bearer` in any case, not inside a word,
//!    then one or more spaces, then 12 or more of `A–Z a–z 0–9 . _ ~ + / =
//!    -`.
//! 6. **The password in a URL.** In `scheme://user:password@host`, what is
//!    between the first `:` and the last `@` of the authority. The
//!    authority ends at a space, `/`, `?`, `#`, a quote, `<` or `>`.
//! 7. **A token with a known prefix.** A run of `A–Z a–z 0–9 _ -` that
//!    starts with `erpcat_`, `erpcwif_`, `ghp_`, `gho_`, `ghu_`, `ghs_`,
//!    `github_pat_`, `glpat-`, `sk-`, `sk_live_`, `rk_live_`, `xoxb-`,
//!    `xoxp-` or `AKIA`, with 16 or more characters after the prefix.
//! 8. **A UUID.** 8-4-4-4-12 hex digits, with no letter or digit right
//!    before or after. This is what ERPC API keys are.
//! 9. **The parameters masked before this filter.** After `api-key=`,
//!    `api_key=`, `apikey=` or `token=`, anywhere and in any case, the
//!    value up to a space, a line break or one of `& " ' < > ( ) [ ] , ;`,
//!    whatever it holds (`token==x`, `token=a}b`, `token=***`), unless it is
//!    empty, already REDACTED, a lone `\`, or `true`, `false`, `null`,
//!    `yes`, `no`, `none` or `~`. Apart from those, nothing the earlier
//!    filter masked goes out now.
//! 10. **A password a line says was made.** One word that ends a line
//!     after its last `: ` is masked when the clause right before that
//!     `: ` (after the last of `, ; { } [ ] ( ) " ' = : |`) holds the
//!     word `password`, `passwd` or `passphrase` and the word `generated`,
//!     `temporary` or `random`, in any case, as MySQL prints the temporary
//!     password it made (`A temporary password is generated for
//!     root@localhost: <value>`). The word is left when it has no letter or digit, is
//!     already REDACTED, or is `true`, `false`, `null`, `yes`, `no`, `none`
//!     or `~`.

use serde_json::Value;

/// What a secret is replaced with.
pub(crate) const MASK: &str = "REDACTED";

/// `content`, a tool's result or the error it gave, with every secret in it
/// masked. A JSON result is walked: a value under a secret's name is masked
/// whole, and every other string is read as text, so a command's output is
/// read with its own line breaks. A UUID is let through only as the whole
/// value of an id field the tool itself named (`sessionId`), which the
/// person may need to give ERPC support; never inside output or an error.
pub(crate) fn tool_result(content: &str) -> String {
    match serde_json::from_str::<Value>(content) {
        Ok(mut value @ (Value::Object(_) | Value::Array(_))) => {
            walk(&mut value, "");
            serde_json::to_string(&value).unwrap_or_else(|_| masked(content))
        }
        // Cut short, its line breaks still escaped. Read with its escapes
        // only while it has no real line break, which a first pass usually
        // gives it.
        Err(_)
            if content.trim_start().starts_with(['{', '['])
                && escaped_line_break(content)
                && !content.contains('\n') =>
        {
            masked(&unescaped(content))
        }
        _ => masked(content),
    }
}

/// Masks the secrets in `value`, found under the field `name`.
fn walk(value: &mut Value, name: &str) {
    if let Value::Array(items) = value
        && byte_values(items)
    {
        *value = Value::String(MASK.to_owned());
        return;
    }
    match value {
        Value::Object(fields) => {
            for (field, inner) in fields {
                if secret_name(field) && holds_a_value(inner) {
                    *inner = Value::String(MASK.to_owned());
                } else {
                    walk(inner, field);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                walk(item, "");
            }
        }
        Value::String(text) if !(id_field(name) && uuid_shaped(text.as_bytes())) => {
            *text = masked(text);
        }
        _ => {}
    }
}

/// Whether `value` holds something to mask: not nothing, a yes or a no, or
/// an empty string.
fn holds_a_value(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
        Value::Number(_) => true,
    }
}

/// Whether `items` are a keypair's bytes as JSON numbers: 32 or more whole
/// numbers from 0 to 255.
fn byte_values(items: &[Value]) -> bool {
    items.len() >= 32
        && items
            .iter()
            .all(|item| item.as_u64().is_some_and(|n| n <= 255))
}

/// Whether `name` is an id field a tool names: `id`, `sessionId`,
/// `request_id`.
fn id_field(name: &str) -> bool {
    name == "id" || name.ends_with("Id") || name.ends_with("_id")
}

/// `text` with every secret in it masked.
fn masked(text: &str) -> String {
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
fn private_key_blocks(text: &str) -> String {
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
fn keypair_arrays(text: &str) -> String {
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
fn byte_array(bytes: &[u8]) -> Option<(usize, usize)> {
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
fn named_values(text: &str) -> Vec<(usize, usize)> {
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
fn spans_masked(text: &str, mut spans: Vec<(usize, usize)>) -> String {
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

/// The span of the value after the separator at `sep`, when the name
/// before it is a secret's and the value is not empty, nothing, or a yes
/// or a no; whether a stop character ends the value (it is not quoted, a
/// whole bracketed value, a block under its name or the rest of its
/// line); and whether the earlier article test made the name prose. The
/// scheme of an authorization (`Bearer`, `Basic`) is kept.
fn named_value(text: &str, sep: usize) -> Option<(usize, usize, bool, bool)> {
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
fn after_an_article(before: &str) -> bool {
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
fn ends_in_article_letters(before: &str) -> bool {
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
fn generated_passwords(text: &str) -> Vec<(usize, usize)> {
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
fn plural(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with('s') && !name.ends_with("ss")
}

/// Whether `name` names a secret, by the name rule of the module doc
/// (rule 4): a password (`DB_PASS` too), a secret, a key or a keypair, a
/// token, a credential, an authorization, a seed or a recovery phrase, and
/// not a public, host, product or lookup key, nor a path, a file, a name, a
/// state or a kind of one (`PRIVATE_KEY_PATH`, `passwordLogin`,
/// `token_type`), nor a count of tokens (`max_tokens`).
fn secret_name(name: &str) -> bool {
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
fn authorization(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("authorization") || name.ends_with("auth")
}

/// Past the scheme at `at` and the spaces after it, if there is one there.
fn past_scheme(text: &str, at: usize) -> usize {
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

/// Where a value under a secret's name ends when it does not end on its
/// line: a bracketed value (`{…}`, `[…]`), a triple-quoted one (`"""…"""`,
/// `'''…'''`), a YAML block (`key: |` or `key: >` and the lines indented
/// under it) or, after a name with nothing on its line (`key:`), the lines
/// indented under it. It runs to where the value ends or, when it never
/// does, to the end of the text. `None` when the value ends on its line or
/// is empty.
fn spanning_value(text: &str, v: usize, line_at: usize, sep: u8) -> Option<usize> {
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
fn bracket_end(bytes: &[u8], start: usize) -> (usize, bool) {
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
fn indented_block_end(text: &str, line_at: usize, line_end: usize) -> Option<usize> {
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
fn old_parameters(text: &str) -> Vec<(usize, usize)> {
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
fn long_flags(text: &str) -> Vec<(usize, usize)> {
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
fn recovery_phrases(text: &str) -> String {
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
fn escaped_line_break(text: &str) -> bool {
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
fn unescaped(text: &str) -> String {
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
fn without_comment(line: &str) -> &str {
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
fn closing_quote(text: &str, from: usize, quote: &str, across_lines: bool) -> usize {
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

/// Where a value that takes the rest of the line ends: before the line
/// break, the spaces at its end and a comma after it.
fn line_end(text: &str, from: usize) -> usize {
    let end = text[from..]
        .find(['\n', '\r'])
        .map_or(text.len(), |n| from + n);
    from + text[from..end].trim_end().trim_end_matches(',').len()
}

/// Where a bare value inside a line ends: at a space or a separator.
fn value_end(bytes: &[u8], from: usize) -> usize {
    bytes[from..]
        .iter()
        .position(|b| b.is_ascii_whitespace() || b"&\"'<>()[]{},;".contains(b))
        .map_or(bytes.len(), |n| from + n)
}

/// A `Bearer` credential with no name before it, as a log line or a
/// command prints it: twelve or more token characters after the word.
fn bearer_credentials(text: &str) -> Vec<(usize, usize)> {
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
fn url_passwords(text: &str) -> Vec<(usize, usize)> {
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
fn known_token_spans(text: &str) -> Vec<(usize, usize)> {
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
fn uuid_spans(text: &str) -> Vec<(usize, usize)> {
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
const TOKEN_PREFIXES: [&str; 14] = [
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
fn prefixed_token(word: &str) -> bool {
    TOKEN_PREFIXES
        .iter()
        .any(|p| word.starts_with(p) && word.len() >= p.len() + 16)
}

/// Whether `bytes` are a UUID: 8-4-4-4-12 hex digits.
fn uuid_shaped(bytes: &[u8]) -> bool {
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

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{MASK, tool_result};

    /// What the model is given of a command that printed `stdout`.
    fn printed(stdout: &str) -> String {
        let result = json!({ "command": "cat x", "exitCode": 0, "stdout": stdout, "stderr": "" });
        let masked: Value = serde_json::from_str(&tool_result(&result.to_string())).expect("json");
        masked["stdout"].as_str().expect("stdout").to_owned()
    }

    /// The numbers of a keypair, as `id.json` holds them, joined by `sep`.
    fn keypair(sep: &str) -> String {
        let numbers: Vec<String> = (0..64)
            .map(|n: u32| ((n * 37 + 11) % 256).to_string())
            .collect();
        numbers.join(sep)
    }

    /// A private key block's BEGIN or END line, put together here so no
    /// scanner takes the test for a real key.
    fn pem(line: &str, kind: &str) -> String {
        format!("-----{line} {kind} PRIVATE KEY-----")
    }

    #[test]
    fn a_private_key_block_is_masked_to_its_end_or_the_end_of_the_text() {
        let body = "b3BlbnNzaC1rZXktdjEAAAAA\nQUJDREVGR0hJSktMTU5P\n";
        let (begin, end) = (pem("BEGIN", "OPENSSH"), pem("END", "OPENSSH"));
        assert_eq!(
            printed(&format!("key:\n{begin}\n{body}{end}\nafter")),
            format!("key:\n{begin}\n{MASK}\n{end}\nafter")
        );
        let begin = pem("BEGIN", "RSA");
        assert_eq!(
            printed(&format!("{begin}\n{body}")),
            format!("{begin}\n{MASK}\n"),
            "cut off before its END line"
        );
        let public = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n";
        assert_eq!(printed(public), public);
    }

    #[test]
    fn a_keypair_array_is_masked() {
        let line = format!("[{}]", keypair(","));
        assert_eq!(printed(&format!("{line}\n")), format!("[{MASK}]\n"));
        let lines = format!("[\n  {}\n]", keypair(",\n  "));
        assert_eq!(printed(&lines), format!("[{MASK}]"));
        let cut = format!("[{}", keypair(", "));
        assert_eq!(printed(&cut), format!("[{MASK}]"));
        for kept in ["[1, 2, 3]", "[256, 1000]", "[]"] {
            assert_eq!(printed(kept), kept);
        }
        // A tool's own JSON holding the bytes as numbers, whole or in a
        // field with no secret's name.
        let bytes = format!("[{}]", keypair(","));
        assert_eq!(tool_result(&bytes), format!("\"{MASK}\""));
        assert_eq!(
            tool_result(&format!("{{\"bytes\":{bytes},\"slots\":[1,2,3]}}")),
            format!("{{\"bytes\":\"{MASK}\",\"slots\":[1,2,3]}}")
        );
    }

    #[test]
    fn a_value_under_a_secret_name_is_masked_whole_when_it_spans_lines() {
        let cases = [
            // A YAML block, literal or folded.
            (
                "private_key: |\n  5Kd3abc\n  def\nport: 80\n",
                format!("private_key: {MASK}\nport: 80\n"),
            ),
            (
                "password: >-\n  hunter2\n\nport: 80",
                format!("password: {MASK}\n\nport: 80"),
            ),
            // What a name with nothing after it holds: the lines under it.
            (
                "secret:\n  value: hunter2\nport: 80",
                format!("secret:{MASK}\nport: 80"),
            ),
            (
                "mnemonic:\n- abandon\n- ability\nport: 80",
                format!("mnemonic:{MASK}\nport: 80"),
            ),
            // A bracketed value, on one line or many, or cut off.
            (
                "{\"mnemonic\": [\"abandon\", \"ability\"], \"n\": 1}",
                format!("{{\"mnemonic\": {MASK}, \"n\": 1}}"),
            ),
            (
                "{\n  \"privateKey\": {\n    \"kty\": \"OKP\",\n    \"d\": \"x]y\"\n  },\n  \"n\": 1\n}",
                format!("{{\n  \"privateKey\": {MASK},\n  \"n\": 1\n}}"),
            ),
            ("{\"secretKey\": [1, 2", format!("{{\"secretKey\": {MASK}")),
            // A triple-quoted TOML string.
            (
                "password = \"\"\"hunter2\"\"\"\nport = 80",
                format!("password = {MASK}\nport = 80"),
            ),
            (
                "password = '''a\nb'''\nport = 80",
                format!("password = {MASK}\nport = 80"),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(printed(text), want, "{text}");
        }
        // Nothing under the name, or an empty value: nothing to mask.
        for kept in [
            "token:\nport: 80",
            "{\"password\": [], \"n\": 1}",
            "API keys are secrets:\n  never ask",
        ] {
            assert_eq!(printed(kept), kept);
        }
    }

    #[test]
    fn a_bracket_inside_a_quoted_string_does_not_end_the_value() {
        let cases = [
            (
                "credentials = { user = 'u', pass = 'ab}cd' }\nport = 80",
                format!("credentials = {MASK}\nport = 80"),
            ),
            (
                "{'mnemonic': ['abandon', 'ab]ility', 'able']}",
                format!("{{'mnemonic': {MASK}}}"),
            ),
            (
                "{\\\"secretKey\\\": [\\\"a]\\\", \\\"b\\\"]}",
                format!("{{\\\"secretKey\\\": {MASK}}}"),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(printed(text), want, "{text}");
        }
    }

    #[test]
    fn a_comment_after_a_yaml_block_header_does_not_end_the_block() {
        let cases = [
            (
                "private_key: |  # the key\n  5Kd3abc\nport: 80",
                format!("private_key: {MASK}\nport: 80"),
            ),
            (
                "secret: # the value\n  value: hunter2\nport: 80",
                format!("secret: {MASK}\nport: 80"),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(printed(text), want, "{text}");
        }
    }

    #[test]
    fn a_quoted_value_runs_to_its_closing_quote_or_the_end_of_the_text() {
        let cases = [
            (
                "SECRET=\"line1\nline2\"\nport=80",
                format!("SECRET=\"{MASK}\"\nport=80"),
            ),
            ("token: \"abc\nport: 80", format!("token: \"{MASK}")),
        ];
        for (text, want) in cases {
            assert_eq!(printed(text), want, "{text}");
        }
    }

    #[test]
    fn a_recovery_phrase_printed_on_its_own_is_masked() {
        // Put together here, so no scanner takes the test for a real phrase.
        let words = [
            "pupil", "stove", "brick", "orbit", "salad", "crane", "vivid", "mango", "tiger",
            "plate", "ocean", "lemon",
        ];
        let said = "Save this seed phrase to recover your new keypair:";
        assert_eq!(
            printed(&format!("{said}\n{}\n", words.join(" "))),
            format!("{said}\n{MASK}\n")
        );
        for kept in [
            "please wait while the validator catches up with the cluster",
            "the node is up to date and all ten peers answer quickly and well today",
        ] {
            assert_eq!(printed(kept), kept);
        }
    }

    #[test]
    fn a_secret_given_as_a_long_flag_is_masked() {
        let cases = [
            (
                "erpc login --token abc123 --profile x",
                format!("erpc login --token {MASK} --profile x"),
            ),
            (
                "tool --private-key 0xabc",
                format!("tool --private-key {MASK}"),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(printed(text), want, "{text}");
        }
        for kept in [
            "solana-keygen new --keypair-path ./id.json",
            "x --key-file f --verbose",
            "erpc login --token <token>",
            "x --password $PASSWORD",
        ] {
            assert_eq!(printed(kept), kept);
        }
    }

    #[test]
    fn a_name_inside_a_quoted_string_takes_the_rest_of_the_string() {
        let cases = [
            (
                "Environment=\"PASSWORD=two words\" x",
                format!("Environment=\"PASSWORD={MASK}\" x"),
            ),
            (
                "[\"PASSWORD=hunter2 two\", \"PORT=80\"]",
                format!("[\"PASSWORD={MASK}\", \"PORT=80\"]"),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(printed(text), want, "{text}");
        }
    }

    #[test]
    fn a_result_cut_short_is_read_with_its_line_breaks() {
        // A conversation an earlier version compacted may hold a result cut
        // short, so no longer JSON, its line breaks still escaped.
        let masked = tool_result("{\"stdout\":\"PASSWORD=two words\\nPORT=1");
        assert!(
            !masked.contains("two") && !masked.contains("words"),
            "the value went out"
        );
        assert!(masked.contains("PORT=1"), "the next line was masked too");
    }

    /// One row per rule in the module doc, in its order: what is masked
    /// and, beside it, what the rule's boundary keeps.
    #[test]
    // One row per rule of the module doc, in its order: split, the rows
    // would no longer read against the doc.
    #[allow(clippy::too_many_lines)]
    fn each_rule_of_the_module_doc_masks_and_keeps_what_it_says() {
        let block = |kind| format!("{}\nMIIB\n{}", pem("BEGIN", kind), pem("END", kind));
        let words = [
            "pupil", "stove", "brick", "orbit", "salad", "crane", "vivid", "mango", "tiger",
            "plate", "ocean", "lemon",
        ]
        .join(" ");
        let masked: Vec<(String, String)> = vec![
            // 1. A private key block.
            (
                block("RSA"),
                format!("{}\n{MASK}\n{}", pem("BEGIN", "RSA"), pem("END", "RSA")),
            ),
            // 2. A keypair array, a trailing comma and line breaks allowed.
            (
                format!("[\n  {},\n]", keypair(",\n  ")),
                format!("[{MASK}]"),
            ),
            // 3. A line holding only a recovery phrase.
            (format!("{words}\n"), format!("{MASK}\n")),
            // 4. A value under a secret's name: the names.
            (
                "PRODUCTION_ENCRYPTION_KEY=v".into(),
                format!("PRODUCTION_ENCRYPTION_KEY={MASK}"),
            ),
            (
                "GHOST_ADMIN_KEY=v".into(),
                format!("GHOST_ADMIN_KEY={MASK}"),
            ),
            ("PUBLISHER_KEY=v".into(), format!("PUBLISHER_KEY={MASK}")),
            ("DB_PASS=v".into(), format!("DB_PASS={MASK}")),
            ("WALLET_SEED=v".into(), format!("WALLET_SEED={MASK}")),
            ("GITHUB_TOKEN=v".into(), format!("GITHUB_TOKEN={MASK}")),
            // 4. The places a name counts, a label in a line among them.
            (
                "Admin password: hunter2 ok".into(),
                format!("Admin password: {MASK} ok"),
            ),
            (
                "[Entrypoint] GENERATED ROOT PASSWORD: Zq8w7 x".into(),
                format!("[Entrypoint] GENERATED ROOT PASSWORD: {MASK} x"),
            ),
            (
                "INFO api_key: v1 x".into(),
                format!("INFO api_key: {MASK} x"),
            ),
            ("x --token v1 y".into(), format!("x --token {MASK} y")),
            // A Bearer credential as a named value or a flag's value.
            (
                "x authToken=Bearer abcdefghijklmnop y".into(),
                format!("x authToken={MASK} {MASK} y"),
            ),
            (
                "{token: Bearer abcdefghijklmnop}".into(),
                format!("{{token: {MASK} {MASK}}}"),
            ),
            (
                "x --token Bearer abcdefghijklmnop y".into(),
                format!("x --token {MASK} {MASK} y"),
            ),
            (
                "run --db.password Hx9q7 x".into(),
                format!("run --db.password {MASK} x"),
            ),
            ("PASSWORD=:Hx9q7".into(), format!("PASSWORD={MASK}")),
            (
                "spring.security.user.password={noop}Hx9q7".into(),
                format!("spring.security.user.password={MASK}"),
            ),
            (
                "run password={noop}Hx9q7 y".into(),
                format!("run password={MASK} y"),
            ),
            (
                "{\\\"token\\\":\\\"ab\\\\\\\"cd34 ef56\\\"}".into(),
                format!("{{\\\"token\\\":\\\"{MASK}\\\"}}"),
            ),
            // A character of three or four bytes right before the closing quote.
            (
                "{\\\"token\\\":\\\"日本\\\"}".into(),
                format!("{{\\\"token\\\":\\\"{MASK}\\\"}}"),
            ),
            (
                "x=\\\"PASSWORD=pw🔑\\\" y".into(),
                format!("x=\\\"PASSWORD={MASK}\\\" y"),
            ),
            // A value written in letters other than ASCII ones.
            (
                "PASSWORD=パスワード\nsecret: 秘密".into(),
                format!("PASSWORD={MASK}\nsecret: {MASK}"),
            ),
            (
                "INFO mnemonic: あいこくしん x".into(),
                format!("INFO mnemonic: {MASK} x"),
            ),
            (
                "x=\\\"PASSWORD=пароль\\\" y".into(),
                format!("x=\\\"PASSWORD={MASK}\\\" y"),
            ),
            (
                "x --password \"a b c\" y".into(),
                format!("x --password {MASK} y"),
            ),
            (
                "private_key: !!binary |\n  QUJD\nport: 80".into(),
                format!("private_key: {MASK}\nport: 80"),
            ),
            (
                "'password' => 'pw'".into(),
                format!("'password' => '{MASK}'"),
            ),
            // 4. Where a value ends: a stop character inside a line.
            (
                "run PASSWORD=ab12,cd34".into(),
                format!("run PASSWORD={MASK},cd34"),
            ),
            // 9. The parameters masked before this filter, apart from the words it leaves.
            ("x ?TOKEN=9}Q7xK y".into(), format!("x ?TOKEN={MASK} y")),
            ("x token=!@#%^* y".into(), format!("x token={MASK} y")),
            ("x api_key=**** y".into(), format!("x api_key={MASK} y")),
            ("token==Q7xK".into(), format!("token={MASK}")),
            (
                "x password=token=a}Q7xK y".into(),
                format!("x password={MASK} y"),
            ),
            (
                "x token=\\\"abc def\\\" y".into(),
                format!("x token=\\\"{MASK}\\\" y"),
            ),
            ("x api_key={a b} y".into(), format!("x api_key={MASK} y")),
            (
                "x TOKEN={\"value\":\"abc123\"} y".into(),
                format!("x TOKEN={MASK} y"),
            ),
            // 5. to 8.
            (
                "sent Bearer abcdefghijkl".into(),
                format!("sent Bearer {MASK}"),
            ),
            (
                format!("{}://u:pw@h/db", "postgres"),
                format!("postgres://u:{MASK}@h/db"),
            ),
            (
                format!("t {}{} x", "ghp_", "a1".repeat(18)),
                format!("t {MASK} x"),
            ),
            (
                format!("t {}{} x", "erpcat_", "a1".repeat(22)),
                format!("t {MASK} x"),
            ),
            (
                format!("t {}{} x", "erpcwif_", "b2".repeat(22)),
                format!("t {MASK} x"),
            ),
            (
                format!(
                    "k {} x",
                    ["3f2a9c1e", "7b4d", "4e8a", "9f10", "2c3d4e5f6a7b"].join("-")
                ),
                format!("k {MASK} x"),
            ),
            // 5. A second `Bearer` inside the first credential.
            (
                "sent Bearer abcdefghijklmn-Bearer Zq8LongCredential77 y".into(),
                format!("sent Bearer {MASK} {MASK} y"),
            ),
            // 6. A second `://` inside the first authority.
            (
                format!("x {}://u:{{://u:Pw9sEcReT@h y", "a"),
                format!("x a://u:{{://u:{MASK}@h y"),
            ),
            // 7. and 8. Right after a quoted value that ends in its quote,
            // with something before the value and with nothing.
            (
                format!("x --token \"a b\"{}{} y", "ghp_", "a1".repeat(18)),
                format!("x --token {MASK} y"),
            ),
            (
                format!(
                    "Bearer password=\"\"\"a b\"\"\"{} y",
                    ["3f2a9c1e", "7b4d", "4e8a", "9f10", "2c3d4e5f6a7b"].join("-")
                ),
                format!("Bearer password={MASK} y"),
            ),
            (
                format!(
                    "x api-key=\"\"\"a b\"\"\"{} y",
                    ["3f2a9c1e", "7b4d", "4e8a", "9f10", "2c3d4e5f6a7b"].join("-")
                ),
                format!("x api-key={MASK} y"),
            ),
            // 4. A label after a word that ends in a letter of an article.
            (
                "[node-a] password: hunter2 ok".into(),
                format!("[node-a] password: {MASK} ok"),
            ),
            (
                "build 4a1 password: hunter2 ok".into(),
                format!("build 4a1 password: {MASK} ok"),
            ),
            // 4. A second name and value that start inside the first value.
            (
                "x password=secret=\"a b\" y".into(),
                format!("x password={MASK}\"{MASK}\" y"),
            ),
            (
                "x password=secret={a b} y".into(),
                format!("x password={MASK} y"),
            ),
            // 10. A password a line says was made, as MySQL prints its
            // temporary password.
            (
                "2026-12-08T10:00:00.000Z 1 [Note] A temporary password is generated for root@localhost: Zq9#tmpPw\n".into(),
                format!("2026-12-08T10:00:00.000Z 1 [Note] A temporary password is generated for root@localhost: {MASK}\n"),
            ),
            (
                "2026-12-08T10:00:00.000000Z 6 [Note] [MY-010454] [Server] A temporary password is generated for root@localhost: k;Lp3#xQ".into(),
                format!("2026-12-08T10:00:00.000000Z 6 [Note] [MY-010454] [Server] A temporary password is generated for root@localhost: {MASK}"),
            ),
            (
                "[Note] A temporary password is generated for root@localhost: (8l&4qTDT,w5".into(),
                format!("[Note] A temporary password is generated for root@localhost: {MASK}"),
            ),
            // 4. A value under a secret's name in JSON; a count of tokens is
            // left.
            (
                "{\"api_key\": \"x\", \"max_tokens\": 4096}".into(),
                format!("{{\"api_key\": \"{MASK}\", \"max_tokens\": 4096}}"),
            ),
        ];
        for (text, want) in masked {
            assert_eq!(printed(&text), want, "{text}");
        }
        // 4. A closed value: a name and separator inside it are not read,
        // so what follows its closing quote is kept, on a second pass too.
        let closed: Vec<(String, String)> = vec![
            (
                "password_prompt: 'Password:'\nretries: 3\n".into(),
                format!("password_prompt: '{MASK}'\nretries: 3\n"),
            ),
            (
                "x password=\"key={\" rest\nmore\n".into(),
                format!("x password=\"{MASK}\" rest\nmore\n"),
            ),
            (
                "SECRET=\"one\ntoken=abc\" && echo done\nnext\n".into(),
                format!("SECRET=\"{MASK}\" && echo done\nnext\n"),
            ),
            (
                "x --token \"a --password \" then \"z\" end".into(),
                format!("x --token {MASK} then \"z\" end"),
            ),
            // Inside a value a stop character ends, what is found ends at
            // its line.
            (
                "echo \"x password=secret=\"\nretries: 3\nok\n".into(),
                format!("echo \"x password={MASK}\"\nretries: 3\nok\n"),
            ),
            (
                "log: \"x password=key={\" then\nmore\n".into(),
                format!("log: \"x password={MASK}\nmore\n"),
            ),
        ];
        for (text, want) in closed {
            assert_eq!(printed(&text), want, "{text}");
            assert_eq!(printed(&printed(&text)), want, "twice: {text}");
        }
        // 4. Nothing that 0.1.0-rc.11 masked goes out: a label the earlier
        // article test made prose, with a triple-quoted value or a block
        // under it, and a second value inside a bracket-led one.
        for text in [
            "[node-a] password: \"\"\"abc key='x\"\"\" Zq9tail' more",
            "[node-a] password:\n  abc key='x\nZq9tail' more\nnext",
            "[node-a] password: |\n  abc key='x\nZq9tail' more\nnext",
            "x password={a}secret=\"b Zq9tail\" more",
            "x password=[a]token={b Zq9tail} more",
            "[node-a] password: 'x token=\"a' Zq9tail\" y",
            "[node-a] password: \"a token=\"Zq9tail c\" d\nmore\n",
            "x password=secret='a token=\"b' Zq9tail\" y",
            "[node-a] key:[a]secret=\"b \n  Zq9tail more",
            "x passwordLabel= password: token={b \"\n  Zq9tail\"\"\"\n  x\nnext",
        ] {
            assert!(!printed(text).contains("Zq9tail"), "{text}");
        }
        let kept = [
            // 10. More than one word, nothing, no word saying it was made,
            // a key that is public.
            "Set the password: see below",
            "Enter your password: ",
            "the password: <your password>",
            "Passwords: none",
            "Password expires : never",
            "best password manager: bitwarden",
            "Keypair Path: /home/u/.config/solana/id.json",
            "Token type: Bearer",
            "Public Key Algorithm: rsaEncryption",
            "Trading key made for bot: 11111111111111111111111111111111",
            // 10. Only the clause right before the `: ` counts.
            "A temporary password was generated, ask admin: bob",
            // 10. A word with no letter or digit, or one that means nothing.
            "A temporary password is generated for root@localhost: ***",
            "Generated password: none",
            // 2. Fewer than 32 numbers, or one above 255.
            "[1, 2, 3,\n]",
            // 3. A phrase sharing its line, and 11 words.
            "words: pupil stove brick orbit salad crane vivid mango tiger plate ocean lemon",
            "pupil stove brick orbit salad crane vivid mango tiger plate ocean",
            // 4. A public, host, product or lookup key, and the names that end in what is not a secret.
            "PUBLIC_KEY=v HOST_KEY=v pubkey=v productKey=v lookup_key=v",
            "PRIVATE_KEY_PATH=/x TOKEN_TYPE=bearer keyId=1 max_tokens=4096",
            // 4. A name the rule does not reach: a qualifier after it.
            "API_TOKEN_V2=v KEY_PEM=v",
            // 4. A plural before a colon in a line is prose, and `:=` separates nothing.
            "API keys are secrets: never ask",
            "everything but the key: once, and not a secret: here",
            "token := v",
            // 4. An unquoted value with no letter or digit.
            "**The repository password:** run it\npassword: ********",
            // 5. A Bearer under 12 characters.
            "use a Bearer token",
            // 9. An empty value or a word that is nothing.
            "x token=, api-key=none",
            // 9. A space of more than one byte right after the `=`.
            "x token=\u{3000} y api_key=\u{a0} z",
            // 7. A prefix with fewer than 16 characters after it.
            "ghp_short sk-x",
            // 8. A UUID inside a word.
            "x3f2a9c1e-7b4d-4e8a-9f10-2c3d4e5f6a7b",
        ];
        for text in kept {
            assert_eq!(printed(text), text);
        }
        // The JSON walk: a UUID is kept only as the whole value of an id
        // field, not as an item of an array under one.
        let key = ["3f2a9c1e", "7b4d", "4e8a", "9f10", "2c3d4e5f6a7b"].join("-");
        let walked: Value = serde_json::from_str(&tool_result(
            &json!({ "sessionId": &key, "userId": [&key] }).to_string(),
        ))
        .expect("json");
        assert_eq!(walked, json!({ "sessionId": &key, "userId": [MASK] }));
        // These results cut short come out of a second pass as they went in.
        for cut in [
            "{\"stdout\":\"a\\\\nPASSWORD=x y\\nZ",
            "{\"stdout\":\"dir C:\\\\new and more",
            "{\"stdout\":\"{\\\"token\\\": \\\"日本\\\"} more",
        ] {
            assert_eq!(tool_result(&tool_result(cut)), tool_result(cut), "{cut}");
        }
    }

    #[test]
    fn a_key_a_keypair_or_a_recovery_phrase_under_its_name_is_masked() {
        let text = "KEY=abc\nENCRYPTION_KEY=abc\nKEYPAIR=abc\nRECOVERY_PHRASE=abandon ability able\n\
                    {\"keyId\": \"k1\", \"key\": \"abc\", \"keypair\": \"abc\", \"resticKey\": \"abc\"}\n\
                    {\"pubkey\": \"p1\", \"publicKey\": \"p2\", \"hostKey\": \"p3\", \"productKey\": \"p4\", \"key_file\": \"f\"}\n\
                    DB_PASS=abc\nWALLET_SEED=abc\nBYPASS=on\n{\"lookup_key\": \"ai_monthly\"}\n\
                    client-key-data: abc\nSEED_WORDS=abc\nrecovery_words: abc\n";
        assert_eq!(
            printed(text),
            format!(
                "KEY={MASK}\nENCRYPTION_KEY={MASK}\nKEYPAIR={MASK}\nRECOVERY_PHRASE={MASK}\n\
                 {{\"keyId\": \"k1\", \"key\": \"{MASK}\", \"keypair\": \"{MASK}\", \"resticKey\": \"{MASK}\"}}\n\
                 {{\"pubkey\": \"p1\", \"publicKey\": \"p2\", \"hostKey\": \"p3\", \"productKey\": \"p4\", \"key_file\": \"f\"}}\n\
                 DB_PASS={MASK}\nWALLET_SEED={MASK}\nBYPASS=on\n{{\"lookup_key\": \"ai_monthly\"}}\n\
                 client-key-data: {MASK}\nSEED_WORDS={MASK}\nrecovery_words: {MASK}\n"
            )
        );
    }

    #[test]
    fn an_env_line_naming_a_secret_is_masked_to_the_end_of_the_line() {
        let env = "PORT=8080\nPASSWORD=two words\nexport PRIVATE_KEY=\"0xabc\"\nDB_SECRET='x y'\n\
                   APP_PASSWORD=hunter2 # old\nPRIVATE_KEY_PATH=/home/me/id.json\n\
                   PasswordAuthentication=no\nPWD=/home/me\n";
        assert_eq!(
            printed(env),
            format!(
                "PORT=8080\nPASSWORD={MASK}\nexport PRIVATE_KEY=\"{MASK}\"\nDB_SECRET='{MASK}'\n\
                 APP_PASSWORD={MASK}\nPRIVATE_KEY_PATH=/home/me/id.json\n\
                 PasswordAuthentication=no\nPWD=/home/me\n"
            )
        );
    }

    #[test]
    fn a_json_yaml_or_toml_value_named_as_a_secret_is_masked() {
        let text = "{\"api_key\": \"abc\", \"tokenMint\": \"So11111111111111111111111111111111111111112\", \"max_tokens\": 4096}\n\
                    token: abc def\n  client_secret: \"x\"\napi_key = \"abc\"\n{\"accessToken\":\"t\",\"n\":1}\n\
                    'password' => 'pw'\n.env:3:  token: abc\n{\\\"token\\\":\\\"abc\\\"}\n";
        assert_eq!(
            printed(text),
            format!(
                "{{\"api_key\": \"{MASK}\", \"tokenMint\": \"So11111111111111111111111111111111111111112\", \"max_tokens\": 4096}}\n\
                 token: {MASK}\n  client_secret: \"{MASK}\"\napi_key = \"{MASK}\"\n{{\"accessToken\":\"{MASK}\",\"n\":1}}\n\
                 'password' => '{MASK}'\n.env:3:  token: {MASK}\n{{\\\"token\\\":\\\"{MASK}\\\"}}\n"
            )
        );
    }

    #[test]
    fn an_authorization_keeps_its_scheme_and_loses_its_credential() {
        // The command's name put in apart, so no scanner takes the test for
        // a real header.
        let text = format!(
            "Authorization: Bearer abc123\n{} -H 'Authorization: Basic dXNlcjpwYXNz' x\n\
             {{\"Authorization\": \"Bearer abc\"}}\nsent Bearer eyJhbGciOiJIUzI1NiJ9.e30.x\n\
             sent Bearer aaaaaaaaaaaa_bbbbbbbb\n> Authorization: Basic dXNlcjpw\n> x-api-key: k1\n\
             use a Bearer token\n",
            "curl"
        );
        assert_eq!(
            printed(&text),
            format!(
                "Authorization: Bearer {MASK}\ncurl -H 'Authorization: Basic {MASK}' x\n\
                 {{\"Authorization\": \"Bearer {MASK}\"}}\nsent Bearer {MASK}\n\
                 sent Bearer {MASK}\n> Authorization: Basic {MASK}\n> x-api-key: {MASK}\n\
                 use a Bearer token\n"
            )
        );
    }

    #[test]
    fn an_api_key_in_a_url_parameter_is_masked() {
        for (text, out) in [
            (
                "RPC URL: https://edge.erpc.global?api-key=SECRET-1 (x)\n",
                format!("RPC URL: https://edge.erpc.global?api-key={MASK} (x)\n"),
            ),
            (
                "u?a=1&API_KEY=k2&b=2 apikey=k3",
                format!("u?a=1&API_KEY={MASK}&b=2 apikey={MASK}"),
            ),
            (
                "x/?x-token=t1&access_token=t2",
                format!("x/?x-token={MASK}&access_token={MASK}"),
            ),
            ("no key here, 日本語", "no key here, 日本語".to_owned()),
        ] {
            assert_eq!(printed(text), out);
        }
    }

    #[test]
    fn the_password_in_a_url_is_masked() {
        // Built, not written out: the endpoint gate reads URL literals.
        let url = |rest: &str| format!("{}://{rest}", "postgres");
        assert_eq!(
            printed(&format!("DATABASE_URL={}", url("app:pw@db:5432/x"))),
            format!("DATABASE_URL={}", url(&format!("app:{MASK}@db:5432/x")))
        );
        let plain = url("app@db/x");
        assert_eq!(printed(&plain), plain);
    }

    #[test]
    fn a_token_with_a_known_prefix_is_masked() {
        // Put together here, so no scanner takes the test for a real token.
        let github = format!("{}_{}", "ghp", "x".repeat(36));
        let openai = format!("{}-{}", "sk", "y".repeat(40));
        assert_eq!(
            printed(&format!("GH={github} other {openai}.")),
            format!("GH={MASK} other {MASK}.")
        );
    }

    #[test]
    fn a_uuid_is_masked_except_as_an_id_the_tool_named() {
        // Put together here, so no scanner takes the test for a real key.
        let key = ["3f2a9c1e", "7b4d", "4e8a", "9f10", "2c3d4e5f6a7b"].join("-");
        assert_eq!(
            printed(&format!(
                "key {key}\n\"id\": \"{key}\"\n/v1/{key}/x key-{key}"
            )),
            format!("key {MASK}\n\"id\": \"{MASK}\"\n/v1/{MASK}/x key-{MASK}")
        );
        let report = json!({ "sessionId": &key, "message": format!("give support {key}") });
        let masked: Value = serde_json::from_str(&tool_result(&report.to_string())).expect("json");
        assert_eq!(masked["sessionId"], key);
        assert_eq!(masked["message"], format!("give support {MASK}"));
    }

    #[test]
    fn a_field_named_as_a_secret_is_masked_whole_and_counters_pass() {
        let result = json!({
            "password": "hunter2", "apiKey": 12345, "credentials": { "user": "u" },
            "passwordLogins": false, "max_tokens": 4096, "remaining_tokens": 10,
            "secretName": "kept", "rows": [{ "token": "t" }],
            "passwordLogin": "off", "passwordStatus": "set", "token_type": "Bearer",
        });
        let masked: Value = serde_json::from_str(&tool_result(&result.to_string())).expect("json");
        assert_eq!(
            masked,
            json!({
                "password": MASK, "apiKey": MASK, "credentials": MASK,
                "passwordLogins": false, "max_tokens": 4096, "remaining_tokens": 10,
                "secretName": "kept", "rows": [{ "token": MASK }],
                "passwordLogin": "off", "passwordStatus": "set", "token_type": "Bearer",
            })
        );
    }

    #[test]
    fn an_error_sentence_is_masked_as_text() {
        let error = "could not reach https://edge.erpc.global?api-key=k1 (PASSWORD=hunter2)";
        assert_eq!(
            tool_result(error),
            format!("could not reach https://edge.erpc.global?api-key={MASK} (PASSWORD={MASK})")
        );
    }

    #[test]
    fn a_made_password_is_masked_whatever_it_starts_with() {
        // The characters MySQL draws a temporary password from.
        const DRAWN: &str = ",.-+*;:_!#%&/()=?><qQ1";
        for first in DRAWN.chars() {
            let pw = format!("{first}aB3xY7kLm9Q");
            let line = format!("[Note] A temporary password is generated for root@localhost: {pw}");
            assert_eq!(
                printed(&line),
                format!("[Note] A temporary password is generated for root@localhost: {MASK}"),
                "a password starting with {first:?}"
            );
        }
    }

    #[test]
    fn what_the_model_needs_passes_unchanged() {
        for skill in erpc_skills::all() {
            assert_eq!(tool_result(skill.body), skill.body, "{}", skill.name);
        }
        let dashboard = crate::dashboard::open_dashboard(None).to_string();
        assert_eq!(tool_result(&dashboard), dashboard);
        assert!(crate::dashboard::unopened(&tool_result(&dashboard)).is_some());
        let text = "identity 7Np41oeYqPefeNQEHSv1UDhYrehxin3NStELsSKCT4K2\n\
                    wallet 0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42\n\
                    tx 0x5c504ed432cb51138bcf09aa5e8a410dd4a1e204ef84bfed1be16dfba1b22060\n\
                    signature 5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW\n\
                    sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
                    time 12:30:45 on fe80::1, a == b, x != y, 起動しました: 正常\n\
                    PasswordAuthentication no\n\
                    Passwords and API keys are secrets: never ask for them\n";
        assert_eq!(printed(text), text);
    }

    /// For the shapes below; not every input comes out of a second pass
    /// unchanged.
    #[test]
    fn masking_twice_changes_nothing() {
        let text = format!(
            "{}\nabc\n{}\n[{}]\nPASSWORD=a b\nAuthorization: Bearer x\n\
             Bearer abcdefghijklmnop\n{}://u:p@h k 3f2a9c1e-7b4d-4e8a-9f10-2c3d4e5f6a7b",
            pem("BEGIN", "EC"),
            pem("END", "EC"),
            keypair(","),
            "redis"
        );
        let once = tool_result(&text);
        assert_ne!(once, text);
        assert_eq!(tool_result(&once), once);
    }
}
