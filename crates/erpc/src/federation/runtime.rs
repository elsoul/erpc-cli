// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, Change, CliError, Outcome, Rule, RuleChange, SecretString, api, clean, cut,
    failed_change, fields, refused, thousands,
};

/// Rows of cells as columns, each padded to its widest cell.
pub(super) fn table(rows: &[Vec<String>]) -> String {
    let columns = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..columns)
        .map(|c| {
            rows.iter()
                .map(|r| console::measure_text_width(&r[c]))
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (c, cell) in row.iter().enumerate() {
                line.push_str(cell);
                if c + 1 < row.len() {
                    let pad = widths[c] - console::measure_text_width(cell) + 2;
                    line.push_str(&" ".repeat(pad));
                }
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn or_dash(value: Option<&str>) -> String {
    value.map_or_else(|| "-".to_owned(), clean)
}

pub(super) fn list_text(rules: &[Rule]) -> String {
    if rules.is_empty() {
        return "No federation rules in this account.\n  Create one with `erpc federation create`."
            .to_owned();
    }
    let mut rows = vec![
        [
            "ID",
            "LABEL",
            "REPOSITORY",
            "SCOPE",
            "STATUS",
            "PER RUN",
            "MONTHLY",
            "LAST EXCHANGE",
        ]
        .map(str::to_owned)
        .to_vec(),
    ];
    for rule in rules {
        let scope_cell = match (&rule.worker_app_name, &rule.worker_env_name) {
            (Some(app), Some(env)) => {
                format!("{} ({}/{})", joined(&rule.scopes), clean(app), clean(env))
            }
            _ => joined(&rule.scopes),
        };
        rows.push(vec![
            clean(&rule.id),
            cut(&or_dash(rule.label.as_deref()), 24),
            clean(&rule.repository_display),
            scope_cell,
            clean(&rule.status),
            rule.per_run_cap_tokens
                .map_or_else(|| "-".to_owned(), thousands),
            rule.monthly_cap_tokens
                .map_or_else(|| "-".to_owned(), thousands),
            rule.last_exchange_at
                .as_deref()
                .map_or_else(|| "never".to_owned(), clean),
        ]);
    }
    table(&rows)
}

pub(super) async fn list(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
) -> Result<Outcome, CliError> {
    let rules = api::list(client, token)
        .await
        .map_err(|e| refused(e, None))?;
    if json {
        crate::print_json(&serde_json::to_value(&rules).unwrap_or_default());
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(list_text(&rules)))
}

pub(super) fn joined(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_owned()
    } else {
        clean(&items.join(", "))
    }
}

pub(super) fn show_text(rule: &Rule) -> String {
    let mut rows = vec![
        ("id", clean(&rule.id)),
        ("status", clean(&rule.status)),
        ("label", or_dash(rule.label.as_deref())),
        (
            "repository",
            format!(
                "{} (id {}, owner id {})",
                clean(&rule.repository_display),
                clean(&rule.repository_id),
                clean(&rule.repository_owner_id)
            ),
        ),
        ("branches", joined(&rule.refs)),
        ("workflows", joined(&rule.workflow_paths)),
        ("events", joined(&rule.events)),
        (
            "environment",
            rule.environment
                .as_deref()
                .map_or_else(|| "any (none required)".to_owned(), clean),
        ),
        ("runner", clean(&rule.runner_environment)),
        (
            "credential",
            format!("lasts {} seconds", rule.credential_ttl_seconds),
        ),
    ];
    if rule.worker_app_name.is_some() || rule.worker_env_name.is_some() {
        rows.push(("worker app", or_dash(rule.worker_app_name.as_deref())));
        rows.push(("worker env", or_dash(rule.worker_env_name.as_deref())));
    }
    if let Some(per_run) = rule.per_run_cap_tokens {
        rows.push(("per-run cap", format!("{} tokens", thousands(per_run))));
    }
    if let Some(monthly) = rule.monthly_cap_tokens {
        rows.push(("monthly cap", format!("{} tokens", thousands(monthly))));
    }
    rows.extend([
        ("organization id", clean(&rule.organization_id)),
        ("provider", clean(&rule.provider)),
        ("scopes", joined(&rule.scopes)),
        ("created", clean(&rule.created_at)),
        ("updated", clean(&rule.updated_at)),
        ("revoked", or_dash(rule.revoked_at.as_deref())),
        (
            "last exchange",
            rule.last_exchange_at
                .as_deref()
                .map_or_else(|| "never".to_owned(), clean),
        ),
    ]);
    fields(&rows)
}

pub(super) fn rule_outcome(json: bool, rule: &Rule, text: String) -> Outcome {
    if json {
        crate::print_json(&serde_json::to_value(rule).unwrap_or_default());
        return Outcome::Done(String::new());
    }
    Outcome::Done(text)
}

pub(super) async fn show(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
) -> Result<Outcome, CliError> {
    let rule = api::get(client, token, id)
        .await
        .map_err(|e| refused(e, Some(id)))?;
    Ok(rule_outcome(json, &rule, show_text(&rule)))
}

pub(super) async fn update(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
    change: &RuleChange,
) -> Result<Outcome, CliError> {
    let rule = api::update(client, token, id, change)
        .await
        .map_err(|e| failed_change(e, Change::Update(id)))?;
    let text = format!("Changed federation rule {id}.\n{}", show_text(&rule));
    Ok(rule_outcome(json, &rule, text))
}

pub(super) async fn revoke(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
    yes: bool,
) -> Result<Outcome, CliError> {
    if !yes {
        let rule = api::get(client, token, id)
            .await
            .map_err(|e| refused(e, Some(id)))?;
        crate::cli::interrupt::say(&format!(
            "Revoke federation rule {id} ({}{}), now {}. No new credential is issued under it, \
             and it cannot be undone.",
            clean(&rule.repository_display),
            rule.label
                .as_deref()
                .map_or_else(String::new, |l| format!(", {}", clean(l))),
            clean(&rule.status)
        ));
    }
    crate::node::common::go_ahead(yes, "the rule was not revoked")?;
    let rule = api::revoke(client, token, id)
        .await
        .map_err(|e| failed_change(e, Change::Revoke(id)))?;
    let text = format!("Revoked federation rule {id}.");
    Ok(rule_outcome(json, &rule, text))
}

pub(super) fn events_text(id: &str, page: &api::ExchangePage, after_cursor: bool) -> String {
    if page.items.is_empty() {
        return if after_cursor {
            "No more exchanges.".to_owned()
        } else {
            "No exchanges under this rule yet.".to_owned()
        };
    }
    let mut rows = vec![
        ["CREATED", "OUTCOME", "REASON", "EVENT", "REF", "RUN", "SHA"]
            .map(str::to_owned)
            .to_vec(),
    ];
    for x in &page.items {
        let run = match (&x.run_id, x.run_attempt) {
            (Some(run), Some(attempt)) => format!("{}#{attempt}", clean(run)),
            (Some(run), None) => clean(run),
            (None, _) => "-".to_owned(),
        };
        rows.push(vec![
            clean(&x.created_at),
            clean(&x.outcome),
            or_dash(x.reason.as_deref()),
            or_dash(x.event_name.as_deref()),
            or_dash(x.git_ref.as_deref()),
            run,
            x.sha
                .as_deref()
                .map_or_else(|| "-".to_owned(), |s| cut(&clean(s), 12)),
        ]);
    }
    let mut out = table(&rows);
    if let Some(next) = &page.next_cursor {
        out.push_str("\n\nMore: erpc federation events ");
        out.push_str(id);
        out.push_str(" --cursor ");
        out.push_str(&clean(next));
    }
    out
}

pub(super) async fn events(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: &str,
    limit: u32,
    cursor: Option<&str>,
) -> Result<Outcome, CliError> {
    let page = api::exchanges(client, token, id, Some(limit), cursor)
        .await
        .map_err(|e| refused(e, Some(id)))?;
    if json {
        crate::print_json(&serde_json::to_value(&page).unwrap_or_default());
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(events_text(id, &page, cursor.is_some())))
}
