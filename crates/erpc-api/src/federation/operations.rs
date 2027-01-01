// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    BRANCH_PREFIX, Deserialize, FederationError, MAX_CAP_TOKENS, MAX_CURSOR, MAX_LABEL, MAX_PATH,
    MAX_REPOSITORY_DISPLAY, MAX_TTL_SECONDS, MIN_TTL_SECONDS, RULES_URL, Serialize, WORKFLOW_DIR,
};

/// A rule, as the account reads it back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[non_exhaustive]
pub struct Rule {
    /// `erpcfr_` and 26 characters.
    pub id: String,
    /// The account's user number.
    pub user_id: u64,
    /// The account's id in decimal: what a workflow gives as its
    /// organization id. Not a secret.
    pub organization_id: String,
    /// The label, if any.
    pub label: Option<String>,
    /// The identity provider (`github_actions`).
    pub provider: String,
    /// What a credential the rule issues may reach.
    pub scopes: Vec<String>,
    /// The repository's GitHub id.
    pub repository_id: String,
    /// The repository owner's GitHub id.
    pub repository_owner_id: String,
    /// `owner/repo` as it was when the rule was made.
    pub repository_display: String,
    /// The branch refs a run may be on.
    pub refs: Vec<String>,
    /// The workflow files a run may come from.
    pub workflow_paths: Vec<String>,
    /// The events a run may come from.
    pub events: Vec<String>,
    /// The environment a run must be in, if any.
    pub environment: Option<String>,
    /// Where a run may run (`github_hosted`, `erpc_runner` or `any`).
    pub runner_environment: String,
    /// How long a credential lasts, in seconds.
    pub credential_ttl_seconds: u64,
    /// The weighted tokens one run may use (`None` for `worker.deploy` rules).
    pub per_run_cap_tokens: Option<u64>,
    /// The weighted tokens the rule may use in a UTC calendar month (`None`
    /// for `worker.deploy` rules).
    pub monthly_cap_tokens: Option<u64>,
    /// Target worker app name for `worker.deploy` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_app_name: Option<String>,
    /// Target worker environment name for `worker.deploy` rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_env_name: Option<String>,
    /// `active` or `revoked`.
    pub status: String,
    /// When it was made.
    pub created_at: String,
    /// When it last changed.
    pub updated_at: String,
    /// When it was revoked, if it was.
    pub revoked_at: Option<String>,
    /// When a workflow last asked for a credential with it, if one has.
    pub last_exchange_at: Option<String>,
}

/// One exchange of a workflow's identity token for a credential, issued
/// or refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[non_exhaustive]
pub struct Exchange {
    /// The exchange's id.
    pub id: String,
    /// The rule it was made under.
    pub rule_id: String,
    /// The account's user number.
    pub user_id: u64,
    /// `issued` or `refused`.
    pub outcome: String,
    /// Why it was refused, as a code.
    pub reason: Option<String>,
    /// What the credential may reach.
    pub scopes: Option<Vec<String>>,
    /// The repository id the token named.
    pub repository_id: Option<String>,
    /// The repository owner id the token named.
    pub repository_owner_id: Option<String>,
    /// The repository the token named, `owner/repo`.
    pub repository: Option<String>,
    /// The workflow run.
    pub run_id: Option<String>,
    /// The run's attempt.
    pub run_attempt: Option<u64>,
    /// The commit.
    pub sha: Option<String>,
    /// The ref the run was on.
    #[serde(rename = "ref")]
    pub git_ref: Option<String>,
    /// The workflow, `owner/repo/.github/workflows/<file>@<ref>`.
    pub workflow_ref: Option<String>,
    /// The event that started the run.
    pub event_name: Option<String>,
    /// The token's id.
    pub jti: Option<String>,
    /// When the credential expires.
    pub expires_at: Option<String>,
    /// The address the exchange came from.
    pub client_ip: Option<String>,
    /// When it happened.
    pub created_at: String,
}

/// A page of exchanges, newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[non_exhaustive]
pub struct ExchangePage {
    /// The exchanges on this page.
    pub items: Vec<Exchange>,
    /// The cursor of the next page; `None` on the last.
    pub next_cursor: Option<String>,
}

pub(super) fn invalid(message: String) -> FederationError {
    FederationError::Invalid(message)
}

/// The length of `text` as the account counts it: UTF-16 code units.
pub(super) fn utf16(text: &str) -> usize {
    text.encode_utf16().count()
}

pub(super) fn check_label(label: &str) -> Result<(), FederationError> {
    if (1..=MAX_LABEL).contains(&utf16(label)) {
        Ok(())
    } else {
        Err(invalid(format!("a label is 1 to {MAX_LABEL} characters")))
    }
}

pub(super) fn check_cap(what: &str, cap: u64) -> Result<(), FederationError> {
    if (1..=MAX_CAP_TOKENS).contains(&cap) {
        Ok(())
    } else {
        Err(invalid(format!(
            "the {what} is a whole number of tokens from 1 to {MAX_CAP_TOKENS}"
        )))
    }
}

pub(super) fn check_ttl(ttl: u32) -> Result<(), FederationError> {
    if (MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl) {
        Ok(())
    } else {
        Err(invalid(format!(
            "a credential lifetime is {MIN_TTL_SECONDS} to {MAX_TTL_SECONDS} seconds"
        )))
    }
}

pub(super) fn has_repeat<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, a)| items[..i].contains(a))
}

pub(super) fn check_list(
    what: &str,
    items: &[String],
    max: usize,
    valid: impl Fn(&str) -> bool,
) -> Result<(), FederationError> {
    if items.is_empty() || items.len() > max {
        return Err(invalid(format!("give 1 to {max} of --{what}")));
    }
    if let Some(bad) = items.iter().find(|i| !valid(i)) {
        return Err(invalid(format!("{bad:?} is not a {what} a rule can name")));
    }
    if has_repeat(items) {
        return Err(invalid(format!("a {what} is given twice")));
    }
    Ok(())
}

/// Whether `id` is a rule id: `erpcfr_` and 26 characters of lowercase
/// base32 (`a`–`z`, `2`–`7`).
#[must_use]
pub fn is_rule_id(id: &str) -> bool {
    id.strip_prefix("erpcfr_").is_some_and(|rest| {
        rest.len() == 26
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    })
}

/// Whether `id` is a GitHub id in decimal: 1 to 20 digits, not starting
/// with 0.
#[must_use]
pub fn is_github_id(id: &str) -> bool {
    (1..=20).contains(&id.len()) && !id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `name` is `owner/repo` as GitHub spells one: letters, digits,
/// `_`, `.` and `-` on each side of one `/`, at most
/// [`MAX_REPOSITORY_DISPLAY`] characters.
#[must_use]
pub fn is_repository_display(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    name.len() <= MAX_REPOSITORY_DISPLAY
        && name
            .split_once('/')
            .is_some_and(|(owner, repo)| part(owner) && part(repo))
}

/// Whether `name` can follow `refs/heads/` in a rule: not empty, with no
/// `*`, no whitespace and no control character.
pub(super) fn is_branch_name(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c == '*' || c.is_whitespace() || c.is_control())
}

/// The ref a rule names for `branch`: `refs/heads/<branch>`. A value that
/// already starts `refs/heads/` is taken as it is; any other ref (a tag,
/// a pull request) is refused, because a rule matches branches only.
///
/// # Errors
///
/// A message saying what is wrong with it.
pub fn branch_ref(branch: &str) -> Result<String, String> {
    let name = match branch.strip_prefix(BRANCH_PREFIX) {
        Some(name) => name,
        None if branch.starts_with("refs/") => {
            return Err(format!(
                "{branch:?} is not a branch: a rule matches branches (refs/heads/…) only, not tags \
                 or other refs"
            ));
        }
        None => branch,
    };
    if !is_branch_name(name) {
        return Err(format!(
            "{branch:?} is not a branch a rule can name: no `*`, whitespace or control characters"
        ));
    }
    let full = format!("{BRANCH_PREFIX}{name}");
    if utf16(&full) > MAX_PATH {
        return Err(format!("{branch:?} is longer than a ref can be"));
    }
    Ok(full)
}

/// Whether `path` names a workflow file: `.github/workflows/<file>.yml` or
/// `.yaml`, directly in that directory.
#[must_use]
pub fn is_workflow_path(path: &str) -> bool {
    utf16(path) <= MAX_PATH
        && path.strip_prefix(WORKFLOW_DIR).is_some_and(|file| {
            !file.contains('/')
                && [".yml", ".yaml"]
                    .iter()
                    .any(|ext| file.strip_suffix(ext).is_some_and(|stem| !stem.is_empty()))
        })
}

/// Whether `cursor` is one the account gives: 1 to [`MAX_CURSOR`] of
/// letters, digits, `-` and `_`.
#[must_use]
pub fn is_cursor(cursor: &str) -> bool {
    (1..=MAX_CURSOR).contains(&cursor.len())
        && cursor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The URL of the rule `id`, which is checked first.
///
/// # Errors
///
/// [`FederationError::Invalid`] when `id` is not a rule id.
pub fn rule_url(id: &str) -> Result<String, FederationError> {
    if !is_rule_id(id) {
        return Err(invalid(format!(
            "{id:?} is not a federation rule id: erpcfr_ and 26 of a-z and 2-7"
        )));
    }
    Ok(format!("{RULES_URL}/{id}"))
}

/// The URL that revokes the rule `id`.
///
/// # Errors
///
/// As [`rule_url`].
pub fn revoke_url(id: &str) -> Result<String, FederationError> {
    Ok(format!("{}/revoke", rule_url(id)?))
}
