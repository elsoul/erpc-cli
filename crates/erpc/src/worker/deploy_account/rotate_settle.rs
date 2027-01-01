// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::worker::access::{AccessTarget, IssuedAccess};
use zeroize::Zeroizing;

use super::deploying::Deploying;
use super::rotate_prep::{
    PayloadCtx, abandon_issued, build_hand_over_payload, choose_hand_over_mode,
    restart_agent_for_rotation,
};
use super::{
    AccessPolicy, Account, App, CliError, CtlCallResult, LocalSecrets, Manifest, PolicySync,
    ReleaseId, ResolvedAccess, Value, Verb, access_target, issue_access_waiting, json,
};

struct SyncedLease {
    previous_access: Option<AccessPolicy>,
    drops_access: bool,
    target: AccessTarget,
    issued: Option<IssuedAccess>,
}

async fn sync_policy_and_mint_lease<A: Account>(
    account: &mut Deploying<'_, A>,
    app: &App,
    effective_access: Option<&ResolvedAccess>,
) -> Result<SyncedLease, CliError> {
    let policy_sync = if account.api.is_federation() {
        PolicySync::Federation
    } else {
        PolicySync::Human(effective_access.cloned())
    };
    let previous_access = account.record_runs_for(app, policy_sync).await?;
    let new_ai = effective_access.is_some_and(|a| a.ai);
    let new_rpc = effective_access.is_some_and(|a| a.rpc);
    let drops_access = previous_access
        .as_ref()
        .is_some_and(|p| (p.ai && !new_ai) || (p.rpc && !new_rpc));
    let target = access_target(&account.record);
    let issued = if effective_access.is_some() {
        match issue_access_waiting(account.api, app, account.name, &target).await {
            Ok(iss) => Some(iss),
            Err(e) => {
                account
                    .restore_access_best_effort(app, previous_access)
                    .await;
                return Err(e);
            }
        }
    } else {
        None
    };
    Ok(SyncedLease {
        previous_access,
        drops_access,
        target,
        issued,
    })
}

async fn send_hand_over_payload<A: Account>(
    account: &mut Deploying<'_, A>,
    ctx: &PayloadCtx<'_>,
    (inject_verb, payload): (Verb, Zeroizing<Vec<u8>>),
    ctl_fn: &mut impl FnMut(Verb, Option<&[u8]>) -> CtlCallResult,
    wrap_step8_err: &impl Fn(CliError) -> CliError,
) -> Result<(), CliError> {
    match ctl_fn(inject_verb, Some(&payload)) {
        CtlCallResult::Answered(ans) if ans["ok"].as_bool() == Some(false) => {
            abandon_issued(account, ctx.app, ctx.target, ctx.issued, true).await;
            account
                .restore_access_best_effort(ctx.app, ctx.previous_access.cloned())
                .await;
            Err(wrap_step8_err(crate::worker::remote::refusal(&ans)))
        }
        CtlCallResult::Transport(e) => {
            abandon_issued(account, ctx.app, ctx.target, ctx.issued, false).await;
            account
                .restore_access_best_effort(ctx.app, ctx.previous_access.cloned())
                .await;
            Err(wrap_step8_err(e))
        }
        CtlCallResult::Answered(_) => Ok(()),
    }
}

async fn settle_activated_lease<A: Account>(
    account: &mut Deploying<'_, A>,
    app: &App,
    target: &AccessTarget,
    issued: Option<&IssuedAccess>,
    deferred_unlock: Option<Zeroizing<Vec<u8>>>,
    ctl_fn: &mut impl FnMut(Verb, Option<&[u8]>) -> CtlCallResult,
) {
    if let Some(unlock_bytes) = deferred_unlock {
        match ctl_fn(Verb::Unlock, Some(&unlock_bytes)) {
            CtlCallResult::Answered(ans) if ans["ok"].as_bool() == Some(false) => {
                account.warnings.push(format!(
                    "release activated, but pruning retired secrets from agent memory failed ({})",
                    crate::worker::remote::refusal(&ans).message
                ));
            }
            CtlCallResult::Transport(e) => {
                account.warnings.push(format!(
                    "release activated, but pruning retired secrets from agent memory failed ({})",
                    e.message
                ));
            }
            CtlCallResult::Answered(_) => {}
        }
    }
    if let Some(issued) = issued
        && let Err(e) = account
            .api
            .commit_access(
                account.name,
                &app.env,
                target,
                issued.generation,
                &issued.lease_id,
            )
            .await
    {
        account.warnings.push(format!(
            "minted [access] credentials are live, but committing generation {} failed ({e}); superseded credentials remain active until the next deploy",
            issued.generation
        ));
    }
}

async fn settle_failed_activation<A: Account>(
    account: &mut Deploying<'_, A>,
    app: &App,
    target: &AccessTarget,
    issued: Option<&IssuedAccess>,
    previous_access: Option<AccessPolicy>,
    drops_access: bool,
    answer: &Value,
) {
    if let Some(issued) = issued {
        let rollback_healthy = !drops_access
            && answer["rolled_back"] == json!(true)
            && answer["running_healthy"] == json!(true);
        if rollback_healthy {
            if let Err(e) = account
                .api
                .commit_access(
                    account.name,
                    &app.env,
                    target,
                    issued.generation,
                    &issued.lease_id,
                )
                .await
            {
                account.warnings.push(format!(
                    "rolled back to previous release on minted [access] credentials, but committing generation {} failed ({e})",
                    issued.generation
                ));
            }
        } else {
            abandon_issued(account, app, target, Some(issued), false).await;
        }
    }
    account
        .restore_access_best_effort(app, previous_access)
        .await;
}

/// Steps 8 & 9 of a deploy to an environment kept in the ERPC account,
/// implementing the full `[access]` credential mint, injection (`unlock` or
/// `patch-secrets`), activation, and lease settlement (`commit` / `abandon`)
/// lifecycle.
#[allow(
    clippy::too_many_arguments,
    reason = "single atomic rotation and lease settlement state machine"
)]
pub(crate) async fn rotate_and_activate<A: Account>(
    account: &mut Deploying<'_, A>,
    m: &Manifest,
    app: &App,
    effective_access: Option<&ResolvedAccess>,
    prepares: bool,
    restart_agent: bool,
    release: &ReleaseId,
    scope: &str,
    read_local: impl FnOnce(&Manifest) -> Result<LocalSecrets, CliError>,
    on_restarting: impl FnOnce(),
    on_activating: impl FnOnce(bool),
    mut ctl_fn: impl FnMut(Verb, Option<&[u8]>) -> CtlCallResult,
    after_restart_err: impl Fn(CliError) -> CliError,
    agent_restarted_err: impl Fn(CliError) -> CliError,
    activation_err: impl Fn(&Value) -> CliError,
) -> Result<Option<(bool, Value)>, CliError> {
    if prepares {
        return Ok(None);
    }

    let mode = choose_hand_over_mode(
        account.api.is_federation(),
        m,
        app,
        restart_agent,
        scope,
        read_local,
        &mut ctl_fn,
    )?;
    let lease = sync_policy_and_mint_lease(account, app, effective_access).await?;
    let pctx = PayloadCtx {
        m,
        app,
        target: &lease.target,
        issued: lease.issued.as_ref(),
        previous_access: lease.previous_access.as_ref(),
        restart_agent,
        drops_access: lease.drops_access,
    };
    if restart_agent {
        restart_agent_for_rotation(
            account,
            &pctx,
            on_restarting,
            &mut ctl_fn,
            &after_restart_err,
        )
        .await?;
    }
    let wrap_step8_err = |e: CliError| {
        if restart_agent {
            after_restart_err(e)
        } else {
            e
        }
    };
    let (inject_call, deferred_unlock) =
        build_hand_over_payload(account, &pctx, mode, &mut ctl_fn, &wrap_step8_err).await?;
    if let Some(call) = inject_call {
        send_hand_over_payload(account, &pctx, call, &mut ctl_fn, &wrap_step8_err).await?;
    }

    let wrap_step9_err = |e: CliError| {
        if restart_agent {
            agent_restarted_err(e)
        } else {
            e
        }
    };
    on_activating(restart_agent);
    match ctl_fn(Verb::Activate(release.clone()), None) {
        CtlCallResult::Answered(answer) if answer["ok"].as_bool() == Some(true) => {
            settle_activated_lease(
                account,
                app,
                &lease.target,
                lease.issued.as_ref(),
                deferred_unlock,
                &mut ctl_fn,
            )
            .await;
            Ok(Some((restart_agent, answer)))
        }
        CtlCallResult::Answered(answer) => {
            settle_failed_activation(
                account,
                app,
                &lease.target,
                lease.issued.as_ref(),
                lease.previous_access,
                lease.drops_access,
                &answer,
            )
            .await;
            Err(wrap_step9_err(activation_err(&answer)))
        }
        CtlCallResult::Transport(e) => {
            abandon_issued(account, app, &lease.target, lease.issued.as_ref(), false).await;
            Err(wrap_step9_err(e))
        }
    }
}
