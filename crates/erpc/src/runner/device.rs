// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    BTreeSet, CliError, Code, Duration, LinkPlan, MAX_INSTALLATION_ID, MAX_TRANSIENT_POLL_FAILURES,
    RunnerBackend, Value, VerifiedInstallation, classify_read_error, clean,
    is_deliberate_api_error, refusal_from_reply, text, usage,
};

pub(super) fn parse_verified_installations(data: &Value) -> Vec<VerifiedInstallation> {
    data.get("installations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let installation_id = item.get("installationId").and_then(Value::as_u64)?;
            if !(1..=MAX_INSTALLATION_ID).contains(&installation_id) {
                return None;
            }
            Some(VerifiedInstallation {
                installation_id,
                account_login: text(item, "accountLogin").to_owned(),
                account_type: text(item, "accountType").to_owned(),
                repository_selection: text(item, "repositorySelection").to_owned(),
                suspended: item
                    .get("suspended")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

pub(super) fn format_verified_options(items: &[VerifiedInstallation]) -> String {
    items
        .iter()
        .map(|v| {
            format!(
                "{} (--installation {})",
                clean(&v.account_login),
                v.installation_id
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) async fn poll_until_authorized<B: RunnerBackend>(
    backend: &B,
    device_session_token: &str,
    expires_in_secs: u64,
    initial_interval_secs: u64,
    install_url: &str,
) -> Result<(String, Vec<VerifiedInstallation>), CliError> {
    const MIN_DEVICE_POLL_SECS: u64 = 5;
    const MAX_DEVICE_POLL_SECS: u64 = 60;
    let max_wait = Duration::from_secs(expires_in_secs.clamp(10, 1800));
    let mut interval_secs = initial_interval_secs.clamp(MIN_DEVICE_POLL_SECS, MAX_DEVICE_POLL_SECS);
    let mut waited = Duration::ZERO;
    let mut transient_failures: u32 = 0;

    loop {
        let pause = Duration::from_secs(interval_secs).min(max_wait.saturating_sub(waited));
        if pause.is_zero() {
            return Err(CliError::new(Code::Failed, t!("runner.link.expired"))
                .hint(t!("runner.link.retry_hint")));
        }
        backend.sleep(pause).await;
        waited += pause;

        match backend.poll_device(device_session_token).await {
            Ok(reply) if reply.status == 200 => {
                transient_failures = 0;
                let data = reply.body.get("data").unwrap_or(&reply.body);
                match text(data, "status") {
                    "pending" => {
                        if let Some(next) = data.get("intervalSeconds").and_then(Value::as_u64) {
                            interval_secs = next.clamp(MIN_DEVICE_POLL_SECS, MAX_DEVICE_POLL_SECS);
                        }
                    }
                    "slow_down" => {
                        let bumped = interval_secs.saturating_add(5);
                        let next = data
                            .get("intervalSeconds")
                            .and_then(Value::as_u64)
                            .unwrap_or(bumped)
                            .max(bumped);
                        interval_secs = next.clamp(MIN_DEVICE_POLL_SECS, MAX_DEVICE_POLL_SECS);
                    }
                    "denied" => {
                        return Err(CliError::new(Code::Failed, t!("runner.link.denied")));
                    }
                    "authorized" => {
                        let ticket = text(data, "verificationTicket").to_owned();
                        if ticket.is_empty() {
                            return Err(CliError::new(
                                Code::Failed,
                                t!("runner.error.malformed_device_reply"),
                            ));
                        }
                        let installations = parse_verified_installations(data);
                        return Ok((ticket, installations));
                    }
                    _ => {
                        return Err(CliError::new(
                            Code::Failed,
                            t!("runner.error.malformed_device_reply"),
                        ));
                    }
                }
            }
            Ok(reply) => return Err(refusal_from_reply(&reply, install_url)),
            Err(e) if is_deliberate_api_error(&e) => return Err(classify_read_error(e)),
            Err(e) => {
                transient_failures += 1;
                if transient_failures >= MAX_TRANSIENT_POLL_FAILURES {
                    return Err(classify_read_error(e));
                }
            }
        }
    }
}

pub(super) fn choose_installation<PickFn>(
    verified: &[VerifiedInstallation],
    already_linked: &BTreeSet<u64>,
    plan: &LinkPlan,
    json: bool,
    install_url: &str,
    pick: &mut PickFn,
) -> Result<VerifiedInstallation, CliError>
where
    PickFn: FnMut(&str, &[String], usize) -> Result<usize, CliError>,
{
    if verified.is_empty() {
        return Err(
            CliError::new(Code::Failed, t!("runner.link.no_installations"))
                .hint(t!("runner.link.install_app_hint", url = clean(install_url))),
        );
    }
    if let Some(wanted) = plan.installation_id {
        return verified
            .iter()
            .find(|v| v.installation_id == wanted)
            .cloned()
            .ok_or_else(|| {
                CliError::new(Code::Failed, t!("runner.link.not_in_verified", id = wanted)).hint(
                    t!(
                        "runner.link.verified_options_hint",
                        options = format_verified_options(verified)
                    ),
                )
            });
    }
    if verified.len() == 1 {
        return Ok(verified[0].clone());
    }

    let unlinked_active: Vec<&VerifiedInstallation> = verified
        .iter()
        .filter(|v| !already_linked.contains(&v.installation_id) && !v.suspended)
        .collect();
    if plan.yes || json || !plan.has_terminal {
        if unlinked_active.len() == 1 {
            return Ok(unlinked_active[0].clone());
        }
        return Err(usage(t!("runner.link.ambiguous")).hint(t!(
            "runner.link.verified_options_hint",
            options = format_verified_options(verified)
        )));
    }

    let default_idx = verified
        .iter()
        .position(|v| !already_linked.contains(&v.installation_id) && !v.suspended)
        .unwrap_or(0);
    let options: Vec<String> = verified
        .iter()
        .map(|v| {
            let mut tags = Vec::new();
            if already_linked.contains(&v.installation_id) {
                tags.push(t!("runner.link.tag_linked"));
            }
            if v.suspended {
                tags.push(t!("runner.link.tag_suspended"));
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            format!(
                "{} ({}, #{}, {}){}",
                clean(&v.account_login),
                clean(&v.account_type),
                v.installation_id,
                clean(&v.repository_selection),
                suffix
            )
        })
        .collect();
    let idx = pick(&t!("runner.link.pick_prompt"), &options, default_idx)?;
    verified
        .get(idx)
        .cloned()
        .ok_or_else(|| CliError::new(Code::Failed, t!("runner.link.not_linked")))
}
