// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::storage::{self as api, Permission, StorageError};
use erpc_auth::AuthClient;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};

use super::{KeysAction, bytes, clean, percent, thousands};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};

pub(super) async fn keys_action(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    action: KeysAction,
) -> Result<Outcome, StorageError> {
    match action {
        KeysAction::List => keys_list(client, token, json).await,
        KeysAction::Create {
            label,
            permission,
            show,
        } => {
            keys_create(
                client,
                token,
                json,
                label.as_deref(),
                permission.into(),
                show,
            )
            .await
        }
        KeysAction::Revoke { id, yes } => keys_revoke(client, token, json, id, yes).await,
    }
}

pub(super) async fn usage(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
) -> Result<Outcome, StorageError> {
    let usage = api::usage(client, token).await?;
    if json {
        crate::print_json(&json!({
            "usedBytes": usage.used_bytes,
            "fileCount": usage.file_count,
            "limitBytes": usage.storage_limit_bytes,
            "region": usage.region,
            "regions": usage.region_usage.iter().map(|(name, r)| {
                json!({ "region": name, "usedBytes": r.used_bytes, "fileCount": r.file_count })
            }).collect::<Vec<_>>(),
            "operationBudget": usage.operation_budget.as_ref().map(|b| json!({
                "period": b.period,
                "resetsAt": b.resets_at,
                "units": b.units,
                "write": { "used": b.write.used, "limit": b.write.limit },
                "read": { "used": b.read.used, "limit": b.read.limit },
            })),
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if usage.storage_limit_bytes == 0 && usage.used_bytes == 0 {
        return Ok(Outcome::Done(
            "No storage plan on this account.\n  Buy one with `erpc storage buy 5` (5 GB, paid from ERPC Credit)."
                .to_owned(),
        ));
    }
    let mut out = Vec::new();
    out.push(format!(
        "Used        {} of {} ({}), {} file{}",
        bytes(usage.used_bytes),
        bytes(usage.storage_limit_bytes),
        percent(usage.used_bytes, usage.storage_limit_bytes),
        usage.file_count,
        if usage.file_count == 1 { "" } else { "s" }
    ));
    if usage.storage_limit_bytes == 0 {
        out.push(
            "            Capacity is 0: files can be read and downloaded, not written.".to_owned(),
        );
    }
    if !usage.region.is_empty() {
        out.push(format!("Region      {}", clean(&usage.region)));
    }
    if let Some(budget) = &usage.operation_budget {
        out.push(format!(
            "Writes      {} of {} this month",
            thousands(budget.write.used),
            thousands(budget.write.limit)
        ));
        out.push(format!(
            "Reads       {} of {} this month",
            thousands(budget.read.used),
            thousands(budget.read.limit)
        ));
        out.push(format!(
            "            both reset at {}",
            clean(&budget.resets_at)
        ));
    }
    if usage.region_usage.len() > 1 {
        out.push("By region".to_owned());
        for (name, r) in &usage.region_usage {
            out.push(format!(
                "  {:<9} {:>10}  {} files",
                clean(name),
                bytes(r.used_bytes),
                r.file_count
            ));
        }
    }
    Ok(Outcome::Done(out.join("\n")))
}

pub(super) async fn plan(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
) -> Result<Outcome, StorageError> {
    let reply = api::subscription(client, token).await?;
    let held = reply.get("subscription").filter(|s| !s.is_null());
    if json {
        crate::print_json(&json!({
            "plan": held.cloned(),
            "heldCount": reply.get("heldCount").cloned().unwrap_or(Value::Null),
        }));
        return Ok(Outcome::Done(String::new()));
    }
    let Some(plan) = held else {
        return Ok(Outcome::Done(
            "No storage plan on this account.\n  Buy one with `erpc storage buy 5` (5 GB, paid from ERPC Credit)."
                .to_owned(),
        ));
    };
    let text = |key: &str| plan.get(key).and_then(Value::as_str).map(clean);
    let mut out = Vec::new();
    if let Some(gb) = plan.get("capacityGB").and_then(Value::as_u64) {
        out.push(format!("Capacity    {gb} GB"));
    }
    if let Some(status) = text("status") {
        out.push(format!("Status      {status}"));
    }
    let paid_by = match text("billing").as_deref() {
        Some("credit") => "ERPC Credit".to_owned(),
        Some("card") => "card".to_owned(),
        Some(other) => other.to_owned(),
        None => String::new(),
    };
    let cadence = text("cadence").unwrap_or_default();
    let price = plan
        .get("unitAmountCents")
        .and_then(Value::as_f64)
        .zip(plan.get("quantityUnits").and_then(Value::as_f64))
        .map(|(cents, units)| format!("€{:.2} ", cents * units / 100.0))
        .unwrap_or_default();
    out.push(format!("Paid        {price}{cadence}, by {paid_by}"));
    if let Some(end) = text("currentPeriodEnd") {
        out.push(format!("Renews      {end}"));
    }
    out.push(String::new());
    out.push(
        "To end the plan, use https://dashboard.erpc.global. It ends at once: files can be read but not added, and they may be deleted 30 days after a notice."
            .to_owned(),
    );
    Ok(Outcome::Done(out.join("\n")))
}

pub(super) async fn list(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    prefix: Option<&str>,
    region: Option<&str>,
    limit: Option<u32>,
) -> Result<Outcome, StorageError> {
    let mut files = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page_size = limit.map(|l| {
            l.saturating_sub(u32::try_from(files.len()).unwrap_or(u32::MAX))
                .clamp(1, 1000)
        });
        let page = api::list(client, token, prefix, region, page_size, cursor.as_deref()).await?;
        files.extend(page.files);
        let full = limit.is_some_and(|l| files.len() >= l as usize);
        match page.cursor {
            Some(next) if page.truncated && !full => cursor = Some(next),
            _ => break,
        }
    }
    if let Some(l) = limit {
        files.truncate(l as usize);
    }
    if json {
        crate::print_json(&json!({
            "files": files.iter().map(|f| json!({
                "path": f.path,
                "size": f.size,
                "lastModified": f.last_modified,
                "region": f.region,
            })).collect::<Vec<_>>(),
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if files.is_empty() {
        return Ok(Outcome::Done("No files.".to_owned()));
    }
    let width = files
        .iter()
        .map(|f| clean(&f.path).chars().count())
        .max()
        .unwrap_or(4)
        .max(4);
    let mut out = vec![format!(
        "{:<width$}  {:>10}  {:<7}  MODIFIED",
        "PATH", "SIZE", "REGION"
    )];
    for f in &files {
        out.push(format!(
            "{:<width$}  {:>10}  {:<7}  {}",
            clean(&f.path),
            bytes(f.size),
            clean(f.region.as_deref().unwrap_or("")),
            clean(&f.last_modified)
        ));
    }
    Ok(Outcome::Done(out.join("\n")))
}

pub(super) async fn delete(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    path: &str,
    region: Option<&str>,
    yes: bool,
) -> Result<Outcome, StorageError> {
    if !yes {
        crate::cli::interrupt::say(&format!(
            "Delete {} from storage. This cannot be undone.",
            clean(path)
        ));
    }
    if let Err(e) = crate::node::common::go_ahead(yes, "nothing was deleted") {
        return Ok(e.into());
    }
    api::delete(client, token, path, region).await?;
    if json {
        crate::print_json(&json!({ "deleted": path }));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(format!("Deleted {}", clean(path))))
}

pub(super) async fn sync(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    region: Option<&str>,
) -> Result<Outcome, StorageError> {
    let reply = api::sync(client, token, region).await?;
    if json {
        crate::print_json(&reply);
        return Ok(Outcome::Done(String::new()));
    }
    let n = |key: &str| reply.get(key).and_then(Value::as_u64).unwrap_or_default();
    let corrected = reply
        .get("corrected")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(Outcome::Done(format!(
        "Stored      {} in {} files\nCounted     {} in {} files before\n{}",
        bytes(n("r2UsedBytes")),
        n("r2FileCount"),
        bytes(n("dbUsedBytes")),
        n("dbFileCount"),
        if corrected {
            "The count was corrected."
        } else {
            "The count was already right."
        }
    )))
}

pub(super) async fn keys_list(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
) -> Result<Outcome, StorageError> {
    let keys = api::access_keys(client, token).await?;
    if json {
        crate::print_json(&json!({
            "keys": keys.iter().map(|k| json!({
                "id": k.id,
                "accessKeyId": k.access_key_id,
                "permission": k.permission,
                "label": k.label,
                "createdAt": k.created_at,
            })).collect::<Vec<_>>(),
        }));
        return Ok(Outcome::Done(String::new()));
    }
    if keys.is_empty() {
        return Ok(Outcome::Done("No storage access keys.".to_owned()));
    }
    let mut out = vec![format!(
        "{:>4}  {:<23}  {:<11}  {:<20}  CREATED",
        "ID", "ACCESS KEY", "PERMISSION", "LABEL"
    )];
    for k in &keys {
        out.push(format!(
            "{:>4}  {:<23}  {:<11}  {:<20}  {}",
            k.id,
            clean(&k.access_key_id),
            clean(&k.permission),
            clean(k.label.as_deref().unwrap_or("")),
            clean(&k.created_at)
        ));
    }
    Ok(Outcome::Done(out.join("\n")))
}

pub(super) async fn keys_create(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    label: Option<&str>,
    permission: Permission,
    show: bool,
) -> Result<Outcome, StorageError> {
    if !show {
        return Ok(CliError::new(
            Code::Usage,
            "a new key's secret is shown once, and only with --show",
        )
        .hint("`erpc backup init` makes and keeps the keys a backup needs; pass --show to make one by hand")
        .into());
    }
    if let Some(label) = label
        && (label.is_empty() || label.chars().count() > 64)
    {
        return Ok(CliError::new(Code::Usage, "a label is 1 to 64 characters").into());
    }
    let made = api::create_access_key(client, token, label, permission).await?;
    if json {
        crate::print_json(&json!({
            "id": made.key.id,
            "accessKeyId": made.key.access_key_id,
            "secret": made.secret.expose_secret(),
            "permission": made.key.permission,
            "label": made.key.label,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(format!(
        "Key {}  ({}, id {})\nSecret      {}\n\nThe secret is shown this once. Keep it somewhere safe; it cannot be read again.\nrestic signs in with RESTIC_REST_USERNAME={} and RESTIC_REST_PASSWORD=<the secret>.",
        clean(&made.key.access_key_id),
        clean(&made.key.permission),
        made.key.id,
        made.secret.expose_secret(),
        clean(&made.key.access_key_id),
    )))
}

pub(super) async fn keys_revoke(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    id: u64,
    yes: bool,
) -> Result<Outcome, StorageError> {
    if !yes {
        crate::cli::interrupt::say(&format!(
            "Revoke storage access key {id}. Anything signing in with it stops working."
        ));
    }
    if let Err(e) = crate::node::common::go_ahead(yes, "the key was not revoked") {
        return Ok(e.into());
    }
    api::revoke_access_key(client, token, id).await?;
    if json {
        crate::print_json(&json!({ "revoked": id }));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(format!("Revoked storage access key {id}")))
}
