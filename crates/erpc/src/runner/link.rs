// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    BTreeSet, CliError, Code, DEFAULT_GITHUB_APP_INSTALL_URL, LinkPlan, Outcome, Reply,
    RunnerBackend, Value, VerifiedInstallation, choose_installation, classify_read_error, clean,
    fields, is_valid_github_url, is_valid_user_code, json, poll_until_authorized,
    refusal_from_reply, sanitize_overview_json, text,
};

pub(super) struct StartedDevice {
    token: String,
    uri: String,
    code: String,
    expires_in: u64,
    interval: u64,
}

pub(super) fn parse_started_device(
    reply: &Reply,
    install_url: &str,
) -> Result<StartedDevice, CliError> {
    if reply.status != 200 {
        return Err(refusal_from_reply(reply, install_url));
    }
    let data = reply.body.get("data").unwrap_or(&reply.body);
    let token = text(data, "deviceSessionToken");
    let uri = text(data, "verificationUri");
    let code = text(data, "userCode");
    let expires_in = data
        .get("expiresInSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(900);
    let interval = data
        .get("intervalSeconds")
        .and_then(Value::as_u64)
        .unwrap_or(5);
    if token.is_empty() || !is_valid_user_code(code) || !is_valid_github_url(uri) {
        return Err(CliError::new(
            Code::Failed,
            t!("runner.error.malformed_device_reply"),
        ));
    }
    Ok(StartedDevice {
        token: token.to_owned(),
        uri: uri.to_owned(),
        code: code.to_owned(),
        expires_in,
        interval,
    })
}

pub(super) fn print_link_confirmation(chosen: &VerifiedInstallation) {
    let mut summary_rows = vec![
        (
            t!("runner.label.github_account"),
            format!(
                "{} ({})",
                clean(&chosen.account_login),
                clean(&chosen.account_type)
            ),
        ),
        (
            t!("runner.label.installation_id"),
            chosen.installation_id.to_string(),
        ),
        (
            t!("runner.label.repositories"),
            clean(&chosen.repository_selection),
        ),
    ];
    if chosen.suspended {
        summary_rows.push((t!("runner.label.note"), t!("runner.link.suspended_note")));
    }
    eprintln!(
        "{}\n{}",
        t!("runner.link.confirm_heading"),
        fields(&summary_rows)
    );
}

pub(super) fn finish_link_outcome(
    json: bool,
    chosen: &VerifiedInstallation,
    reply: &Reply,
) -> Outcome {
    let link_data = reply.body.get("data").unwrap_or(&reply.body);
    let outcome = text(link_data, "outcome");
    let linked_id = link_data
        .get("installationId")
        .and_then(Value::as_u64)
        .unwrap_or(chosen.installation_id);

    if json {
        crate::print_json(&json!({
            "outcome": if outcome.is_empty() { "linked" } else { outcome },
            "installationId": linked_id,
            "accountLogin": chosen.account_login,
            "accountType": chosen.account_type,
            "repositorySelection": chosen.repository_selection,
            "suspended": chosen.suspended,
        }));
        return Outcome::Done(String::new());
    }

    let msg = if outcome == "unchanged" {
        t!(
            "runner.link.already_linked_same",
            id = linked_id,
            account = clean(&chosen.account_login)
        )
    } else {
        t!(
            "runner.link.done",
            id = linked_id,
            account = clean(&chosen.account_login)
        )
    };
    Outcome::Done(msg)
}

pub(super) async fn run_link<B, ConfirmFn, PickFn>(
    backend: &B,
    json: bool,
    plan: LinkPlan,
    confirm: &mut ConfirmFn,
    pick: &mut PickFn,
) -> Result<Outcome, CliError>
where
    B: RunnerBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
    PickFn: FnMut(&str, &[String], usize) -> Result<usize, CliError>,
{
    let overview_raw = backend.overview().await.map_err(classify_read_error)?;
    let overview_clean = sanitize_overview_json(&overview_raw);
    let install_url = overview_clean["githubAppInstallUrl"]
        .as_str()
        .unwrap_or(DEFAULT_GITHUB_APP_INSTALL_URL)
        .to_owned();
    let already_linked: BTreeSet<u64> = overview_clean["installations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("installationId").and_then(Value::as_u64))
        .collect();

    let start_reply = backend.start_device().await.map_err(classify_read_error)?;
    let started = parse_started_device(&start_reply, &install_url)?;
    backend.present_device(json, plan.no_browser, &started.uri, &started.code);

    let (verification_ticket, verified) = poll_until_authorized(
        backend,
        &started.token,
        started.expires_in,
        started.interval,
        &install_url,
    )
    .await?;

    let chosen = choose_installation(&verified, &already_linked, &plan, json, &install_url, pick)?;
    if !plan.yes && !json {
        print_link_confirmation(&chosen);
    }
    confirm(plan.yes, &t!("runner.link.not_linked"))?;

    let link_reply = backend
        .link(chosen.installation_id, &verification_ticket)
        .await
        .map_err(classify_read_error)?;
    if link_reply.status != 200 {
        return Err(refusal_from_reply(&link_reply, &install_url));
    }
    Ok(finish_link_outcome(json, &chosen, &link_reply))
}

pub(super) async fn run_unlink<B, ConfirmFn>(
    backend: &B,
    json: bool,
    installation_id: u64,
    yes: bool,
    confirm: &mut ConfirmFn,
) -> Result<Outcome, CliError>
where
    B: RunnerBackend,
    ConfirmFn: FnMut(bool, &str) -> Result<(), CliError>,
{
    if !yes && !json {
        eprintln!(
            "{}",
            t!("runner.unlink.confirm_heading", id = installation_id)
        );
    }
    confirm(yes, &t!("runner.unlink.not_unlinked", id = installation_id))?;

    let reply = backend
        .unlink(installation_id)
        .await
        .map_err(classify_read_error)?;
    if reply.status != 200 {
        return Err(refusal_from_reply(&reply, DEFAULT_GITHUB_APP_INSTALL_URL));
    }
    let data = reply.body.get("data").unwrap_or(&reply.body);
    let unlinked_id = data
        .get("installationId")
        .and_then(Value::as_u64)
        .unwrap_or(installation_id);
    if json {
        crate::print_json(&json!({
            "outcome": "unlinked",
            "installationId": unlinked_id,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(t!("runner.unlink.done", id = unlinked_id)))
}
