// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Credential shape detection for plain `[vars]` values and imported `.env` examples.

#[cfg(doc)]
use super::MAX_VAR_VALUE;
use super::param_scan::credential_parameter;
use super::token_scan::{ends_entry, recovery_phrase, service_token, url_path_key, wallet_key};

/// What in a value is a credential: what `import` does not copy out of an
/// example file, and, for the kinds that are [`Credential::sure`], what
/// `check` warns of under `[vars]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// A URL with a password, or a token, before its host:
    /// `scheme://user:password@host`, `scheme://token@host`. A short name
    /// alone there (`git`, `deploy-bot`) is a user's, and is not one.
    UrlUserinfo,
    /// A private key, by its PEM header.
    PrivateKey,
    /// What an `Authorization` header carries: `Bearer <token>`,
    /// `Basic <base64>`.
    Authorization,
    /// A JSON Web Token.
    Jwt,
    /// A token of a service's own shape: Stripe's, AWS's, GitHub's and
    /// Slack's, GitLab's personal access tokens (`glpat-…`), Google's API
    /// keys (`AIza…`), `sk-…` keys, a Telegram bot's token, or the address
    /// of a Slack or Discord webhook.
    Token,
    /// A `name=value` pair, as in a URL's query, whose name says the value
    /// is a key, a token, a password or a signature.
    Parameter,
    /// A wallet's key as Solana tools write one: 64 bytes in base58, or a
    /// keypair file's 64 numbers.
    WalletKey,
    /// 12, 15, 18, 21 or 24 short lowercase words and nothing else, as a
    /// recovery phrase is written. Any such list of words has the shape.
    Phrase,
    /// A long part of a URL's path, where RPC providers put a key. An id
    /// or a hash in a path has the shape too.
    UrlPath,
}

impl Credential {
    /// Whether the shape is seldom anything but a credential.
    ///
    /// `import` holds back a value of any kind: a wrong hold there costs
    /// one line to move in `erpc.toml`, which names what was held. `check`
    /// runs before every deploy, so it warns only of these: a warning on
    /// every run for an id in a URL's path, or for a list of words, would
    /// teach to pass the others over.
    #[must_use]
    pub const fn sure(self) -> bool {
        !matches!(self, Self::Phrase | Self::UrlPath)
    }
}

/// Whether a value carries a credential in it, as a URL with a key in its
/// query does.
#[must_use]
pub fn carries_credential(value: &str) -> bool {
    credential_in(value).is_some()
}

/// The credential `value` carries, the first kind found. It reads shapes,
/// not meanings: a secret that looks like none of these is not found, and
/// a value shaped like one is taken for one.
///
/// The time it takes grows faster than the value: a caller that reads
/// values of any length bounds them first ([`MAX_VAR_VALUE`], which every
/// value under `[vars]` is within).
#[must_use]
pub fn credential_in(value: &str) -> Option<Credential> {
    let found = [
        (url_userinfo(value), Credential::UrlUserinfo),
        (private_key(value), Credential::PrivateKey),
        (authorization(value), Credential::Authorization),
        (json_web_token(value), Credential::Jwt),
        (service_token(value), Credential::Token),
        (credential_parameter(value), Credential::Parameter),
        (wallet_key(value), Credential::WalletKey),
        // The two that are not sure come last: a value that also has a
        // sure kind is told by that one.
        (recovery_phrase(value), Credential::Phrase),
        (url_path_key(value), Credential::UrlPath),
    ];
    found.into_iter().find_map(|(is, kind)| is.then_some(kind))
}

/// The byte before `at` in `text`, when there is one.
pub(super) fn before(text: &str, at: usize) -> Option<u8> {
    at.checked_sub(1)
        .and_then(|i| text.as_bytes().get(i).copied())
}

/// A URL with a password, or a token, before its host. A URL runs to the
/// next space, and its authority to the first `/`, `?` or `#`.
///
/// What stands before the last `@` of the authority is judged: what
/// follows a colon there is a password, whatever it is; with none, or an
/// empty one, a short name is a user's (`ssh://git@…`,
/// `postgres://app_user@…`), which is no secret, and anything else is a
/// token.
///
/// A password may itself hold a `/`, a `?` or a `#`, written as it is and
/// not as a URL wants it. So when the authority has no `@`, and what
/// follows its colon is not a port, the last `@` of the whole URL is taken
/// to end a password. An `@` after a host, or after a host and its port,
/// is an address or a path (a handle after the host, `…/@handle`), and is
/// left alone.
///
/// A port is read up to what ends an entry of a list, and is one of:
///
/// - one to five digits;
/// - nothing, when nothing follows the colon either (`host:` before a
///   path); nothing before what ends an entry is no port;
/// - a placeholder for one: `${…}` with a name in it, at the end or before
///   what ends an entry, or `$` and a name of capitals, digits and `_`
///   (`$PORT`, `$1`).
fn url_userinfo(value: &str) -> bool {
    value.match_indices("://").any(|(at, mark)| {
        let url = value[at + mark.len()..]
            .split(char::is_whitespace)
            .next()
            .unwrap_or_default();
        let authority = url.split(['/', '?', '#']).next().unwrap_or_default();
        // What follows a host's colon is its port when it is at most five
        // digits, read up to what ends an entry of a list: after
        // `host:5672,` the next address begins.
        let port = |text: &str| {
            // A placeholder for one stands for one: `${…}`, or `$` and a
            // name in capitals (`$PORT`). Any other text after a `$` is
            // not: a password may well start with one.
            if let Some(braced) = text.strip_prefix("${") {
                return braced.split_once('}').is_some_and(|(name, after)| {
                    !name.is_empty() && (after.is_empty() || after.starts_with(ends_entry))
                });
            }
            let digits = text.split(ends_entry).next().unwrap_or_default();
            let named = digits.strip_prefix('$').is_some_and(|name| {
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            });
            // No digits at all is a port only when nothing follows the
            // colon: `host:` before a path. Before what ends an entry it
            // is the start of something else, a password among them.
            let number = if digits.is_empty() {
                text.is_empty()
            } else {
                digits.len() <= 5 && digits.bytes().all(|b| b.is_ascii_digit())
            };
            named || number
        };
        let userinfo = match authority.rsplit_once('@') {
            Some((userinfo, _)) => Some(userinfo),
            None => authority
                .split_once(':')
                .filter(|(host, after)| !host.starts_with('[') && !port(after))
                .and_then(|_| url.rsplit_once('@'))
                .map(|(userinfo, _)| userinfo),
        };
        before(value, at).is_some_and(|b| b.is_ascii_alphanumeric())
            && userinfo.is_some_and(|userinfo| {
                let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
                !password.is_empty() || !user_name(user)
            })
    })
}

/// Whether what stands alone before a URL's host is a user's name and not
/// a token: nothing, or under 16 letters with `-`, `_` or `.` between
/// them, starting with a letter. A digit in it, a number alone, or 16
/// characters and more is a token's: `deploy-bot` is a name; `tok3n`,
/// `8675309` and a long run of letters are not.
fn user_name(text: &str) -> bool {
    text.is_empty()
        || (text.len() < 16
            && text.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || matches!(b, b'-' | b'_' | b'.')))
}

/// A PEM header that names a private key. A certificate or a public key
/// under the same kind of header is not a secret.
fn private_key(value: &str) -> bool {
    value.match_indices("-----BEGIN ").any(|(at, begin)| {
        value[at + begin.len()..]
            .split("-----")
            .next()
            .is_some_and(|label| label.contains("PRIVATE KEY"))
    })
}

/// Whether `token` is long and mixed enough to be a credential and not a
/// word: `Bearer` before `tokens`, or `Basic` before `settings`,
/// `Calculator` or `realm=example`, is prose. A word is letters with no
/// capital past the first.
fn opaque(token: &str) -> bool {
    let word = token.bytes().all(|b| b.is_ascii_alphabetic())
        && token.bytes().skip(1).all(|b| b.is_ascii_lowercase());
    token.len() >= 8
        && !word
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        && token
            .bytes()
            .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

/// `Bearer` or `Basic`, in any case, before a token.
fn authorization(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    ["bearer ", "basic "].iter().any(|scheme| {
        lower.match_indices(scheme).any(|(at, _)| {
            let token = value[at + scheme.len()..]
                .split_whitespace()
                .next()
                .unwrap_or_default();
            !before(value, at).is_some_and(|b| b.is_ascii_alphanumeric()) && opaque(token)
        })
    })
}

/// How many bytes at the start of `text` are base64url's.
pub(super) fn base64url_run(text: &str) -> usize {
    text.bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        .count()
}

/// Three base64url parts joined by dots, the first starting `eyJ`: a JSON
/// object, which is what a token's header is.
fn json_web_token(value: &str) -> bool {
    value.match_indices("eyJ").any(|(at, _)| {
        let inside = before(value, at)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        let rest = &value[at..];
        let head = base64url_run(rest);
        let Some(rest) = rest[head..].strip_prefix('.') else {
            return false;
        };
        let body = base64url_run(rest);
        let Some(rest) = rest[body..].strip_prefix('.') else {
            return false;
        };
        !inside && head > 3 && body > 0 && base64url_run(rest) > 0
    })
}
