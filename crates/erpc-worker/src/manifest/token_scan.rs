// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Service token prefixes, wallet keys, recovery phrases, and URL path keys.

use super::value_scan::{base64url_run, before};

/// The prefixes services give their tokens: ERPC's access and federated
/// credentials, Stripe's secret and restricted keys, GitHub's tokens, Slack's.
const TOKEN_PREFIXES: [&str; 17] = [
    "erpcat_",
    "erpcwif_",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxa-",
    "xoxb-",
    "xoxp-",
    "xoxr-",
    "xoxs-",
];

/// Prefixes that are also the start of plain words (`sk-learn`), each with
/// how many token characters must follow it: `sk-…` keys (`sk-proj-…`
/// among them), GitLab's `glpat-…`, Google's `AIza…`.
const LONG_TOKEN_PREFIXES: [(&str, usize); 3] = [("sk-", 20), ("glpat-", 20), ("AIza", 30)];

/// How many bytes at the start of `text` are a token's: letters, digits,
/// `-` and `_`.
fn token_run(text: &str) -> usize {
    base64url_run(text)
}

/// A Telegram bot's token: 8 to 12 digits, a colon, and 30 or more token
/// characters. A host and its port have neither.
fn telegram_token(value: &str) -> bool {
    value.match_indices(':').any(|(at, _)| {
        let id = value[..at]
            .bytes()
            .rev()
            .take(13)
            .take_while(u8::is_ascii_digit)
            .count();
        (8..=12).contains(&id) && token_run(&value[at + 1..]) >= 30
    })
}

/// A token by the shape its service gives it: one of [`TOKEN_PREFIXES`]
/// at the start of a word, one of [`LONG_TOKEN_PREFIXES`] before enough
/// of a token, an AWS access key id (`AKIA` or `ASIA` and 16 capitals or
/// digits), a Telegram bot's token, or the address of a Slack or Discord
/// webhook.
pub(super) fn service_token(value: &str) -> bool {
    let starts_word =
        |at: usize| !before(value, at).is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
    let long = LONG_TOKEN_PREFIXES.iter().any(|(prefix, least)| {
        value
            .match_indices(prefix)
            .any(|(at, _)| starts_word(at) && token_run(&value[at + prefix.len()..]) >= *least)
    });
    let lower = value.to_ascii_lowercase();
    let webhook = [
        "hooks.slack.com/services/",
        "discord.com/api/webhooks/",
        "discordapp.com/api/webhooks/",
    ]
    .iter()
    .any(|address| lower.contains(address));
    let prefixed = TOKEN_PREFIXES.iter().any(|prefix| {
        value.match_indices(prefix).any(|(at, _)| {
            starts_word(at)
                && value[at + prefix.len()..]
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
        })
    });
    let aws = ["AKIA", "ASIA"].iter().any(|prefix| {
        value.match_indices(prefix).any(|(at, _)| {
            let id = &value.as_bytes()[at + prefix.len()..];
            starts_word(at)
                && id.len() >= 16
                && id[..16]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
    });
    prefixed || long || aws || webhook || telegram_token(value)
}

/// Whether `b` is one of base58's characters: letters and digits without
/// `0`, `O`, `I` and `l`.
const fn is_base58(b: u8) -> bool {
    b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l')
}

/// The characters a URL in a list ends at, besides a space: what stands
/// between the entries of a list, or closes it.
pub(super) const fn ends_entry(c: char) -> bool {
    matches!(c, ',' | ';' | '"' | '\'' | ')' | ']' | '}' | '>' | '|')
}

/// A wallet's key as Solana tools write one:
///
/// - 64 bytes in base58, as a wallet exports a secret key: a run of 86 to
///   88 base58 characters, no longer. A transaction's signature has the
///   same shape. In a URL, right after a `/`, the run is taken for one (an
///   explorer's address for it) and left alone; anywhere else it is taken
///   for a key.
/// - a keypair file's content: 64 numbers from 0 to 255 between brackets.
///
/// An address is 32 bytes (43 or 44 characters) and is neither. A key in
/// hexadecimal is not told from a hash or another chain's address, and is
/// not looked for.
pub(super) fn wallet_key(value: &str) -> bool {
    // Whether the run that starts at `start` is a part of a URL's path:
    // right after a `/`, in an entry that has a `://` before it.
    let in_path = |start: usize| {
        let head = &value[..start];
        // Parted by characters, never by a byte count: a space can be
        // two or three bytes wide.
        let entry = head
            .rsplit(|c: char| c.is_whitespace() || ends_entry(c))
            .next()
            .unwrap_or(head);
        head.ends_with('/') && entry.contains("://")
    };
    let mut start = 0;
    let mut base58 = false;
    for (at, c) in value.char_indices().chain([(value.len(), ' ')]) {
        if c.is_ascii_alphanumeric() {
            continue;
        }
        let run = &value[start..at];
        base58 |= (86..=88).contains(&run.len()) && run.bytes().all(is_base58) && !in_path(start);
        start = at + c.len_utf8();
    }
    let keypair = value.split('[').skip(1).any(|after| {
        after.split_once(']').is_some_and(|(inside, _)| {
            let mut numbers = 0;
            inside.split(',').all(|number| {
                numbers += 1;
                number.trim().parse::<u8>().is_ok()
            }) && numbers == 64
        })
    });
    base58 || keypair
}

/// A value shaped as a recovery phrase is written: 12, 15, 18, 21 or 24
/// words of 3 to 8 lowercase letters, and nothing else. The words are not
/// held against the list phrases are drawn from, so any such list of
/// words has the shape.
pub(super) fn recovery_phrase(value: &str) -> bool {
    let words: Vec<&str> = value.split_whitespace().collect();
    matches!(words.len(), 12 | 15 | 18 | 21 | 24)
        && words.iter().all(|word| {
            (3..=8).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase())
        })
}

/// A key as a part of a URL's path, where RPC providers and bots' APIs
/// put theirs. A URL runs to the next space, and its path from the host to
/// the query. A part of the path (between `/`; and between `.`, a comma
/// and the other characters of [`ends_entry`], so that `<key>.json` and
/// the URLs of a list are each read) is a key when it is 32 or more
/// letters, digits, `-` and `_`, with a letter and a digit in it.
///
/// Left alone, being what a URL names more often than a key: a part
/// shaped like an address on Solana (43 or 44 base58 characters) or like
/// a transaction's signature (86 to 88), and hexadecimal after `0x`.
pub(super) fn url_path_key(value: &str) -> bool {
    let key = |part: &str| {
        let base58 = part.bytes().all(is_base58);
        let named = base58 && matches!(part.len(), 43 | 44 | 86..=88);
        let hex = part
            .strip_prefix("0x")
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
        part.len() >= 32
            && !named
            && !hex
            && token_run(part) == part.len()
            && part.bytes().any(|b| b.is_ascii_digit())
            && part.bytes().any(|b| b.is_ascii_alphabetic())
    };
    value.match_indices("://").any(|(at, mark)| {
        value[at + mark.len()..]
            .split(char::is_whitespace)
            .next()
            .unwrap_or_default()
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .split('/')
            .skip(1)
            .any(|part| part.split(|c| c == '.' || ends_entry(c)).any(key))
    })
}
