// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::env_view::{Kept, for_ssh, for_ssh_with_fingerprint};
use super::oidc_url::federation_configured;
use super::signed_account::worker_error;
use super::signed_client::Signed;
use super::trait_def::Account;
use super::*;

/// [`reachable`], of the record alone.
pub(super) fn unreachable(app: &App, record: &EnvDetail) -> Result<(), CliError> {
    if let Some(server) = record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active)
    {
        // Only a server the account has in use, active, is reached: one
        // gone, given back or held for maintenance may be someone else's.
        match &server.state {
            account::State::Active => {}
            account::State::Gone => return Err(gone(app)),
            other => {
                // A suspended server is said the same whatever its `hourly`
                // says: which way brings it back is the account's to decide.
                // Every way it may come back is said, none as sure, and none
                // is said to be ended.
                let hint = if other.as_str() == "suspended" {
                    t!("worker_account.server_suspended_hint", scope = app.scope())
                } else {
                    t!("worker_account.server_not_active_hint", scope = app.scope())
                };
                return Err(CliError::new(
                    Code::Failed,
                    t!(
                        "worker_account.server_not_active",
                        env = app.env.as_str(),
                        id = shown(&server.id),
                        state = shown(other.as_str())
                    ),
                )
                .hint(hint));
            }
        }
    }
    if record.facts.host.is_none() || record.facts.host_key.is_none() {
        return Err(CliError::new(
            Code::Failed,
            t!("worker_account.unreachable", env = app.env.as_str()),
        )
        .hint(t!("worker_account.unreachable_hint", scope = app.scope())));
    }
    Ok(())
}

/// The refusal of a server in use that is gone, or that the record no
/// longer names.
pub(super) fn gone(app: &App) -> CliError {
    CliError::new(
        Code::Failed,
        t!("worker_account.server_gone", env = app.env.as_str()),
    )
    .hint(t!("worker_account.server_gone_hint", scope = app.scope()))
}

/// A signed-in session and environment `app.env` as the account keeps it,
/// when it is kept there; `None` when `erpc.toml` keeps it.
pub(crate) async fn held(json: bool, app: &App) -> Result<Option<(Signed, Kept)>, CliError> {
    let (_, m) = crate::worker::load(&app.dir)?;
    if !kept_there(&m, &app.env) {
        return Ok(None);
    }
    let signed = Signed::open().await?;
    let pins = pins_path().map_err(|e| CliError::new(Code::Failed, e))?;
    let kept = for_ssh(
        &signed,
        app,
        &m,
        &pins,
        crate::account::session::has_terminal() && !json,
        crate::node::common::confirm,
    )
    .await?;
    Ok(Some((signed, kept)))
}

/// [`held`] for `erpc worker deploy`, supporting in-memory CI WIF credentials
/// (`ERPC_WORKER_DEPLOY_TOKEN` or direct GitHub Actions OIDC exchange) and
/// explicit SSH host key fingerprint pinning (`--fingerprint` or
/// `ERPC_WORKER_HOST_FINGERPRINT`).
pub(crate) async fn held_for_deploy(
    json: bool,
    app: &App,
    expected_fingerprint: Option<&str>,
) -> Result<Option<(Signed, Kept)>, CliError> {
    let (_, m) = crate::worker::load(&app.dir)?;
    let is_federation = federation_configured();
    if !kept_there(&m, &app.env) {
        if is_federation {
            return Err(CliError::new(
                Code::Usage,
                format!(
                    "federated CI deploy requires environment {} to be kept in the ERPC account (`account = true` under [env.{}])",
                    app.env, app.env
                ),
            ));
        }
        return Ok(None);
    }
    let signed = Signed::open_for_deploy().await?;
    let pins = if signed.is_federation() {
        std::path::PathBuf::new()
    } else {
        pins_path().map_err(|e| CliError::new(Code::Failed, e))?
    };
    let kept = for_ssh_with_fingerprint(
        &signed,
        app,
        &m,
        &pins,
        expected_fingerprint,
        crate::account::session::has_terminal() && !json,
        crate::node::common::confirm,
    )
    .await?;
    Ok(Some((signed, kept)))
}

/// How many times a write the account answered "too many at once" is sent
/// again, after the wait it asks for.
pub(super) const BUSY_TRIES: u32 = 3;

/// The longest wait taken for one, in seconds.
pub(super) const BUSY_WAIT_MAX: u64 = 30;

/// Why the account did not record whether the app runs: what it answered,
/// and whether the same request sent later may be recorded (it was busy or
/// out of reach, and may even have taken it), as against a refusal that
/// sending it again does not change, or a sign-in to renew first.
#[derive(Debug)]
pub(crate) struct Unrecorded {
    /// What the account answered, said.
    pub(crate) error: CliError,
    /// Whether sending it again later may record it.
    pub(crate) again: bool,
    /// Whether its outcome is not known: the account may have taken it.
    pub(crate) unknown: bool,
    /// Whether the sign-in must be renewed first.
    pub(crate) sign_in: bool,
}

/// Records in the account whether the app runs on the server in use of
/// environment `app.env` of the app named `name`. A write the account
/// answers "too many at once" is sent again after the wait it asks for.
pub(crate) async fn record_running(
    api: &impl Account,
    app: &App,
    name: &str,
    running: bool,
) -> Result<EnvDetail, Unrecorded> {
    let refused = |message: String| Unrecorded {
        error: CliError::new(Code::Failed, message),
        again: false,
        unknown: false,
        sign_in: false,
    };
    let mut tries = 0;
    loop {
        tries += 1;
        match api
            .set_app_running(name, &app.env, &account::Slot::Active, running)
            .await
        {
            Ok(record) => return Ok(record),
            Err(WorkerError::Refused(r)) if r.code == Some(account::Code::RateLimited) => {
                if tries >= BUSY_TRIES {
                    // Answered before the account tried the write: not taken.
                    return Err(Unrecorded {
                        error: CliError::new(Code::Failed, WorkerError::Refused(r).to_string()),
                        again: true,
                        unknown: false,
                        sign_in: false,
                    });
                }
                let wait = r.retry_after().unwrap_or(6).min(BUSY_WAIT_MAX);
                tokio::time::sleep(core::time::Duration::from_secs(wait)).await;
            }
            Err(WorkerError::Refused(r)) if r.code == Some(account::Code::AppRunningElsewhere) => {
                return Err(refused(t!(
                    "worker_account.running_elsewhere",
                    env = app.env.as_str()
                )));
            }
            Err(WorkerError::Refused(r)) if r.code == Some(account::Code::ServerNotFound) => {
                return Err(refused(t!(
                    "worker_account.no_server_in_use",
                    env = app.env.as_str()
                )));
            }
            Err(e) => {
                // Busy, out of reach or failing: later may record it. A
                // sign-in to renew is not fixed by sending it again.
                let sign_in = matches!(
                    e,
                    WorkerError::Api(erpc_api::ApiError::Unauthorized) | WorkerError::Session(_)
                );
                // Out of reach, failing, or answered in a form this erpc
                // does not read after the write: the account may have taken
                // it, and sending it again may record it.
                let unknown = !sign_in
                    && match &e {
                        WorkerError::Api(_) => true,
                        WorkerError::Refused(r) => r.status >= 500,
                        WorkerError::NewerFormat { after_write, .. } => *after_write,
                        _ => false,
                    };
                return Err(Unrecorded {
                    error: worker_error(name, app, &e),
                    again: unknown,
                    unknown,
                    sign_in,
                });
            }
        }
    }
}
