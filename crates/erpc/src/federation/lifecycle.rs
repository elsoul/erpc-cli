// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, Change, CliError, Code, FederationError, LOST_REVOKE, LookupError, NewRule,
    Outcome, Rule, Scope, SecretString, api, clean, deliberate, github, or_dash, refused,
};

/// A failed change as the operator should read it: what the account said,
/// and what that left. A deliberate refusal ([`deliberate`]) left everything
/// as it was; anything else may have come after the change was made, so
/// the operator is told it may have happened and where to look, never that
/// it did not.
pub(super) fn failed_change(e: FederationError, change: Change<'_>) -> CliError {
    if let (Change::Revoke(id), FederationError::RuleRevoked) = (change, &e) {
        return CliError::new(
            Code::Failed,
            format!("federation rule {id} is already revoked; nothing was changed"),
        );
    }
    let id = match change {
        Change::Create => None,
        Change::Update(id) | Change::Revoke(id) => Some(id),
    };
    let deliberate = deliberate(&e);
    let mut error = refused(e, id);
    let (unchanged, maybe, hint) = match change {
        Change::Create => (
            "no federation rule was created",
            "a federation rule may have been made",
            "check `erpc federation list`, which shows the account's rules, before running create \
             again"
                .to_owned(),
        ),
        Change::Update(id) => (
            "nothing was changed",
            "the change may have been applied",
            format!("`erpc federation show {id}` shows the rule as it is"),
        ),
        Change::Revoke(_) => (
            "the rule was not revoked",
            "the rule may have been revoked",
            LOST_REVOKE.to_owned(),
        ),
    };
    if deliberate {
        error.message = format!("{}; {unchanged}", error.message);
        error
    } else {
        error.message = format!("{}; {maybe}", error.message);
        error.hint(hint)
    }
}

/// A failed create as the operator should read it.
pub(crate) fn create_failed(e: FederationError) -> CliError {
    failed_change(e, Change::Create)
}

/// A failed GitHub lookup as the operator should read it.
pub(crate) fn lookup_failed(e: &LookupError, owner: &str, repo: &str) -> CliError {
    let read_ids = format!(
        "read them with `gh api repos/{owner}/{repo} --jq '.id, .owner.id'` and pass them with \
         --repository-id and --repository-owner-id"
    );
    match e {
        LookupError::NotFound(_) => CliError::new(Code::Failed, e.to_string()).hint(format!(
            "erpc asks GitHub without a credential, so a private repository's ids are given by \
             hand: {read_ids}"
        )),
        LookupError::Refused {
            status: 403 | 429, ..
        } => CliError::new(Code::Failed, e.to_string()).hint(format!(
            "GitHub takes 60 anonymous requests an hour from one address; try again later, \
                 or {read_ids}"
        )),
        LookupError::Transport(_) => CliError::new(Code::Network, e.to_string()),
        _ => CliError::new(Code::Failed, clean(&e.to_string())).hint(read_ids),
    }
}

pub(super) fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Lines of `label  value`, the labels padded to one width.
pub(super) fn fields(rows: &[(&str, String)]) -> String {
    let width = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    rows.iter()
        .map(|(k, v)| format!("  {k:<width$}  {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What `create` is about to ask the account for, from the very rule it
/// sends.
///
/// `typed` is the repository as given on the command line when its ids
/// were read from GitHub, `None` when the ids were given. When GitHub
/// answers that name with another (a renamed or moved repository), the
/// summary says so, and warns when the owner is another one.
pub(crate) fn summary(rule: &NewRule, typed: Option<&str>) -> String {
    let ids = format!(
        "id {}, owner id {}, {}",
        rule.repository_id,
        rule.repository_owner_id,
        if typed.is_some() {
            "read from GitHub"
        } else {
            "as given"
        }
    );
    let mut rows = vec![
        (
            "repository",
            format!("{} ({ids})", clean(&rule.repository_display)),
        ),
        ("branches", clean(&rule.refs.join(", "))),
        ("workflows", clean(&rule.workflow_paths.join(", "))),
        (
            "events",
            rule.events
                .iter()
                .map(|e| e.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        (
            "environment",
            rule.environment
                .as_deref()
                .map_or_else(|| "any (none required)".to_owned(), clean),
        ),
        ("runner", rule.runner_environment.as_str().to_owned()),
        (
            "credential",
            format!("lasts {} seconds", rule.credential_ttl_seconds),
        ),
    ];
    match rule.scope {
        Scope::AiMessages => {
            if let Some(per_run) = rule.per_run_cap_tokens {
                rows.push(("per-run cap", format!("{} tokens", thousands(per_run))));
            }
            if let Some(monthly) = rule.monthly_cap_tokens {
                rows.push(("monthly cap", format!("{} tokens", thousands(monthly))));
            }
        }
        Scope::WorkerDeploy => {
            rows.push(("scope", rule.scope.as_str().to_owned()));
            rows.push((
                "worker",
                format!(
                    "{} (env {})",
                    or_dash(rule.worker_app_name.as_deref()),
                    or_dash(rule.worker_env_name.as_deref())
                ),
            ));
        }
    }
    rows.push((
        "label",
        rule.label
            .as_deref()
            .map_or_else(|| "(none)".to_owned(), clean),
    ));
    let mut out = format!("Create a federation rule:\n{}", fields(&rows));
    if let Some(note) = typed.and_then(|t| renamed(t, &rule.repository_display)) {
        out.push('\n');
        out.push_str(&note);
    }
    out
}

/// What to say when GitHub answered `typed` with the repository `found`:
/// nothing when it is the same name (in any case), a note when only the
/// repository's name differs, a warning when the owner does.
pub(super) fn renamed(typed: &str, found: &str) -> Option<String> {
    if typed.eq_ignore_ascii_case(found) {
        return None;
    }
    let (typed, found) = (clean(typed), clean(found));
    if other_owner(&typed, &found) {
        Some(format!(
            "warning: GitHub answers {typed} as {found}, a repository under another owner ({}). \
             The rule would match runs of {found} only: check it is the repository you mean \
             before you say yes",
            owner(&found)
        ))
    } else {
        Some(format!(
            "note: GitHub answers {typed} as {found}, its name now (renamed or moved); the rule is \
             made for {found}"
        ))
    }
}

/// The owner part of `owner/repo`.
pub(super) fn owner(name: &str) -> &str {
    name.split_once('/').map_or(name, |(o, _)| o)
}

/// Whether GitHub answered `typed` with a repository under another owner.
pub(super) fn other_owner(typed: &str, found: &str) -> bool {
    !owner(typed).eq_ignore_ascii_case(owner(found))
}

/// Refuses a create with `--yes` that GitHub answered with a repository
/// under another owner than the one named: nobody would see the warning
/// and say yes to it. `typed` is the name given, when the ids were looked
/// up. A run that asks shows the warning and asks instead.
pub(super) fn refuse_moved(typed: Option<&str>, found: &str, yes: bool) -> Result<(), CliError> {
    match typed {
        Some(typed) if yes && other_owner(typed, found) => Err(CliError::new(
            Code::Failed,
            format!(
                "GitHub answers {} as {}, a repository under another owner; no federation rule \
                 was created",
                clean(typed),
                clean(found)
            ),
        )
        .hint(format!(
            "if {} is the repository you mean, run it again with --repo {}",
            clean(found),
            clean(found)
        ))),
        _ => Ok(()),
    }
}

pub(super) async fn create(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    mut rule: NewRule,
    look_up: Option<(String, String)>,
    yes: bool,
) -> Result<Outcome, CliError> {
    let typed = look_up.is_some().then(|| rule.repository_display.clone());
    if let Some((owner, repo)) = look_up {
        let found = github::lookup(&owner, &repo)
            .await
            .map_err(|e| lookup_failed(&e, &owner, &repo))?;
        rule.repository_id = found.id;
        rule.repository_owner_id = found.owner_id;
        rule.repository_display = found.full_name;
    }
    rule.check().map_err(|e| refused(e, None))?;
    refuse_moved(typed.as_deref(), &rule.repository_display, yes)?;
    if !json || !yes {
        crate::cli::interrupt::say(&summary(&rule, typed.as_deref()));
    }
    crate::node::common::go_ahead(yes, "no federation rule was created")?;
    let made = send(client, token, &rule).await?;
    if json {
        crate::print_json(&serde_json::to_value(&made).unwrap_or_default());
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(created_text(&made)))
}

/// Asks the account to make `rule`, and says what a failure left.
pub(crate) async fn send(
    client: &AuthClient,
    token: &SecretString,
    rule: &NewRule,
) -> Result<Rule, CliError> {
    api::create(client, token, rule)
        .await
        .map_err(|e| failed_change(e, Change::Create))
}

pub(super) fn created_text(rule: &Rule) -> String {
    let id = clean(&rule.id);
    let organization = clean(&rule.organization_id);
    format!(
        "Created federation rule {id} for {}.\n  rule id          {id}\n  organization id  \
         {organization}\n\nNeither is a secret. A workflow sends the two together with its GitHub \
         identity token when it exchanges that token for an ERPC credential.",
        clean(&rule.repository_display)
    )
}

/// `text` cut to `max` characters, with `…` when it was longer.
pub(super) fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}
