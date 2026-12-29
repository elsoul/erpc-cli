// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Parameter-name tokenization and `name=value` credential heuristics.

use super::value_scan::before;

/// What a `token` is called when it is one to trade, or to page by, and
/// not a credential: `inputToken`, `quote_token`, `pageToken`.
const NOT_SECRET_TOKENS: [&str; 28] = [
    "input",
    "output",
    "in",
    "out",
    "base",
    "quote",
    "from",
    "to",
    "src",
    "dst",
    "source",
    "target",
    "sell",
    "buy",
    "pay",
    "fee",
    "reward",
    "stake",
    "lp",
    "pool",
    "native",
    "wrapped",
    "vs",
    "page",
    "next",
    "prev",
    "continuation",
    "cursor",
];

/// What a `key` is called when it is one to look up or to order by, and
/// not a credential: `sort_key`, `cache.key`, `public_key`.
const NOT_SECRET_KEYS: [&str; 23] = [
    "sort",
    "cache",
    "public",
    "pub",
    "primary",
    "foreign",
    "partition",
    "group",
    "order",
    "index",
    "idx",
    "map",
    "hash",
    "row",
    "object",
    "lookup",
    "routing",
    "shard",
    "range",
    "start",
    "end",
    "min",
    "max",
];

/// Names in one lowercase word that end in `key` and are a credential's.
/// Most words that end so are not (`monkey`), so these are listed.
const JOINED_KEYS: [&str; 8] = [
    "secretkey",
    "privatekey",
    "accesskey",
    "authkey",
    "masterkey",
    "signingkey",
    "licensekey",
    "passkey",
];

/// The endings that make a name a credential's whatever stands before
/// them, in the name taken whole and in lowercase: `sslpassword`,
/// `passWord`, `client_secret`, `X-Amz-Signature`, `myapikey`.
const SECRET_ENDINGS: [&str; 6] = ["password", "passwd", "pwd", "secret", "signature", "apikey"];

/// The words of a parameter's name, in lowercase: parted at `-`, `_` and
/// `.`; where a capital follows a small letter or a digit
/// (`trustStorePassword`, `oauth2Token`); and, with `acronyms`, before the
/// last of a run of capitals when a small letter follows it, so that an
/// acronym is a word of its own (`RPCKey` is `rpc`, `key`).
fn name_words(name: &str, acronyms: bool) -> Vec<String> {
    let letters: Vec<char> = name.chars().collect();
    let mut words = vec![String::new()];
    for (at, &c) in letters.iter().enumerate() {
        if matches!(c, '-' | '_' | '.') {
            words.push(String::new());
            continue;
        }
        let earlier = at.checked_sub(1).and_then(|at| letters.get(at));
        let after_small = earlier.is_some_and(|e| e.is_ascii_lowercase() || e.is_ascii_digit());
        let ends_capitals = acronyms
            && earlier.is_some_and(char::is_ascii_uppercase)
            && letters.get(at + 1).is_some_and(char::is_ascii_lowercase);
        if c.is_ascii_uppercase() && (after_small || ends_capitals) {
            words.push(String::new());
        }
        if let Some(word) = words.last_mut() {
            word.push(c.to_ascii_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// The endings of [`SECRET_ENDINGS`] that name a password: its value is
/// one whatever it looks like.
const PASSWORD_ENDINGS: [&str; 3] = ["password", "passwd", "pwd"];

/// A parameter's name without what may follow its last word: a number or
/// a separator (`password2`, `api_key_1`, `pwd-`).
fn bare_name(name: &str) -> &str {
    name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

/// Whether a parameter's name is a password's: its value is a credential
/// even when it is a short word or a number.
fn names_password(name: &str) -> bool {
    let whole = bare_name(name).to_ascii_lowercase();
    PASSWORD_ENDINGS.iter().any(|end| whole.ends_with(end))
}

/// Whether a parameter's name says its value is a credential. The name is
/// read without what follows its last word ([`bare_name`]):
///
/// - the name, whole and in lowercase, ends in one of [`SECRET_ENDINGS`];
/// - its last word ([`name_words`]) ends in `token`, unless what stands
///   before that, in the word or as the word before, is one of
///   [`NOT_SECRET_TOKENS`] (`access_token`, `userToken`; not `inputToken`);
/// - its last word is `key`, alone or after a word that is not one of
///   [`NOT_SECRET_KEYS`] (`api-key`, `service_key`, `RPCKey`; not
///   `sort_key`);
/// - its last word is one of [`JOINED_KEYS`]. `monkey` is none of these.
///
/// The words are taken three ways, and the name is a credential's by any
/// of them, so that no way of writing a name hides it:
///
/// - parted at capitals, an acronym being a word of its own
///   ([`name_words`]): `RPCKey`;
/// - parted at capitals where one follows a small letter or a digit, and
///   nowhere else, for capitals that start no word after an owner
///   (`myTOKen`, `userKEy`);
/// - parted at `-`, `_` and `.` alone, for a name whose capitals start no
///   word at all (`TOKen`, `SECRETkey`). This way reads a last word only
///   as it stands, not by what it ends in: `myInputToken` is one word that
///   way, and is left to the others.
///
/// A word that is no credential's is so by the way that parts it: after an
/// acronym it is told by the first way and missed by the second, so
/// `DBSortKey` is held though `sort_key` is not.
///
/// It errs towards a credential: a name wrongly taken for one costs a
/// line to move in `erpc.toml`, one missed puts a key in a file that is
/// committed.
pub(super) fn names_credential(name: &str) -> bool {
    let name = bare_name(name);
    let whole = name.to_ascii_lowercase();
    if SECRET_ENDINGS.iter().any(|end| whole.ends_with(end)) {
        return true;
    }
    let plainly: Vec<String> = whole
        .split(['-', '_', '.'])
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect();
    last_word_says(&name_words(name, true), true)
        || last_word_says(&name_words(name, false), true)
        || last_word_says(&plainly, false)
}

/// Whether the last of a name's `words` says a credential, with the word
/// before it. `inside` is whether a last word that only ends in `token`
/// is read for what stands before that in it (`usertoken`).
fn last_word_says(words: &[String], inside: bool) -> bool {
    let Some((last, earlier)) = words.split_last() else {
        return false;
    };
    let earlier = earlier.last().map(String::as_str);
    match last.strip_suffix("token") {
        Some("") => return !NOT_SECRET_TOKENS.contains(&earlier.unwrap_or_default()),
        Some(lead) if inside => return !NOT_SECRET_TOKENS.contains(&lead),
        _ => {}
    }
    if last == "key" {
        return earlier.is_none_or(|owner| !NOT_SECRET_KEYS.contains(&owner));
    }
    JOINED_KEYS.contains(&last.as_str())
}

/// Text too short and plain to be a credential: a word or a number under
/// 16 characters (`value`, `true`, `1`, `git`), or nothing.
fn plain(value: &str) -> bool {
    value.len() < 16
        && (value.bytes().all(|b| b.is_ascii_alphabetic())
            || value.bytes().all(|b| b.is_ascii_digit()))
}

/// How many characters of what a parameter is given are read.
const GIVEN_READ: usize = 64;

/// What a parameter is given, by its start, for a name that is no
/// password's. Spaces after the `=` are passed over. In quotes it is what
/// stands between them, whatever that holds; else it runs to what ends a
/// parameter (`&`, `;`, `,`, `#`, a quote, a space). No more than
/// [`GIVEN_READ`] characters are read.
fn given(after: &str) -> String {
    let after = after.trim_start_matches([' ', '\t']);
    match after.chars().next() {
        Some(quote @ ('"' | '\'')) => after[1..]
            .chars()
            .take(GIVEN_READ)
            .take_while(|c| *c != quote)
            .collect(),
        _ => after
            .chars()
            .take(GIVEN_READ)
            .take_while(|c| !(matches!(c, '&' | ';' | ',' | '#' | '"' | '\'') || c.is_whitespace()))
            .collect(),
    }
}

/// Whether a parameter's value ends where `rest` starts, having given
/// nothing: only white space is left of the text, with at most one `;`
/// in it that closes the parameter; or, `in_query`, an `&` stands there
/// after any white space, which in a URL's query is the next parameter.
/// Anywhere else a `;` or an `&` is the first character of what is
/// given: a `;` parts parameters in some formats only, and nothing tells
/// here which one a text is in.
fn ends_empty(rest: &str, in_query: bool) -> bool {
    let rest = rest.trim_start();
    match rest.chars().next() {
        None => true,
        Some(';') => rest[1..].trim_start().is_empty(),
        Some('&') => in_query,
        Some(_) => false,
    }
}

/// Whether a password's parameter is given anything. A password can be
/// any text, so this does not read what it is, only that it is there.
/// `in_query` is whether the name stands after a `?` or an `&`.
///
/// Nothing is given when, after the `=`, the value ends empty
/// ([`ends_empty`]), or quotes close as they open (`''`, `""`) and it ends
/// empty after them. Anything else is a password: one that starts with
/// `#`, a comma, a brace, a `;` or an `&`, or with its own quote written
/// twice (`"""…"`), in quotes or not; and so is an empty one with another
/// parameter after it (`Password=;Database=app`), which is held rather
/// than read for where it ends.
fn password_given(after: &str, in_query: bool) -> bool {
    if ends_empty(after, in_query) {
        return false;
    }
    let after = after.trim_start();
    let closed = ['"', '\'']
        .into_iter()
        .find_map(|quote| after.strip_prefix(quote)?.strip_prefix(quote));
    closed.is_none_or(|rest| !ends_empty(rest, in_query))
}

/// A `name=value` pair whose name is a credential's; spaces about the `=`
/// are not part of either side (`Password = …`).
///
/// - A password's name (`password`, `passwd`, `pwd`): a credential
///   whenever it is given anything ([`password_given`]), wherever it
///   stands and whatever the value is (`password=swordfish`,
///   `password='#…'`).
/// - Any other name, in a URL's query (after `?` or `&`): a credential
///   whenever it is given anything ([`given`]). That is where a key goes,
///   and an example's placeholder stands for one.
/// - Any other name elsewhere: only when what it is given is more than a
///   plain word ([`plain`]), so that `key=value` and `token=true` are left
///   alone.
pub(super) fn credential_parameter(value: &str) -> bool {
    let in_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    value.match_indices('=').any(|(at, _)| {
        let head = value[..at].trim_end_matches([' ', '\t']);
        let start = head.trim_end_matches(in_name).len();
        let name = &head[start..];
        let after = &value[at + 1..];
        if !names_credential(name) {
            return false;
        }
        let in_query = before(value, start).is_some_and(|b| matches!(b, b'?' | b'&'));
        if names_password(name) {
            return password_given(after, in_query);
        }
        let given = given(after);
        !given.is_empty() && (in_query || !plain(&given))
    })
}
