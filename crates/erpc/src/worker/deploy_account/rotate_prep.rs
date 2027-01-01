// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::worker::access::{AccessTarget, IssuedAccess};
use zeroize::Zeroizing;

use super::deploying::Deploying;
use super::{
    AccessPolicy, Account, App, CliError, CtlCallResult, LocalSecrets, Manifest, RunningAgent,
    Value, Verb, agent_holds_user_secrets, encode_patch_with_local, encode_unlock_request, failed,
    issued_access_secrets, patch_secrets_request,
};

pub(super) enum HandOverMode {
    Unlock(LocalSecrets),
    Patch,
}

pub(super) fn choose_hand_over_mode(
    is_federation: bool,
    m: &Manifest,
    app: &App,
    restart_agent: bool,
    scope: &str,
    read_local: impl FnOnce(&Manifest) -> Result<LocalSecrets, CliError>,
    ctl_fn: &mut impl FnMut(Verb, Option<&[u8]>) -> CtlCallResult,
) -> Result<HandOverMode, CliError> {
    let has_user_values = m.wallet.is_some() || !m.secrets.is_empty();
    if is_federation {
        if restart_agent && has_user_values {
            return Err(failed(format!(
                "the worker agent on environment {} needs a restart for a newer binary, which clears in-memory secrets; run `erpc worker deploy{scope}` once from an operator terminal",
                app.env
            )));
        }
        if restart_agent {
            Ok(HandOverMode::Unlock(read_local(m)?))
        } else {
            match ctl_fn(Verb::Status, None) {
                CtlCallResult::Transport(e) => Err(e),
                CtlCallResult::Answered(st)
                    if st.get("ok").and_then(Value::as_bool) == Some(false)
                        || !st["agent"].is_object() =>
                {
                    Err(crate::worker::remote::refusal(&st))
                }
                CtlCallResult::Answered(st) if !agent_holds_user_secrets(m, &st) => {
                    Err(failed(format!(
                        "worker on environment {} is locked (missing its trading key or [secrets]); unlock it once from an operator terminal with `erpc worker start{scope}` or `erpc worker deploy{scope}` before deploying from CI",
                        app.env
                    )))
                }
                CtlCallResult::Answered(_) => Ok(HandOverMode::Patch),
            }
        }
    } else {
        Ok(HandOverMode::Unlock(read_local(m)?))
    }
}

pub(super) async fn abandon_issued<A: Account>(
    account: &Deploying<'_, A>,
    app: &App,
    target: &AccessTarget,
    issued: Option<&IssuedAccess>,
    revoke: bool,
) {
    if let Some(issued) = issued {
        let _ = account
            .api
            .abandon_access(
                account.name,
                &app.env,
                target,
                issued.generation,
                &issued.lease_id,
                revoke,
            )
            .await;
    }
}

pub(super) struct PayloadCtx<'a> {
    pub(super) m: &'a Manifest,
    pub(super) app: &'a App,
    pub(super) target: &'a AccessTarget,
    pub(super) issued: Option<&'a IssuedAccess>,
    pub(super) previous_access: Option<&'a AccessPolicy>,
    pub(super) restart_agent: bool,
    pub(super) drops_access: bool,
}

pub(super) async fn restart_agent_for_rotation<A: Account>(
    account: &mut Deploying<'_, A>,
    ctx: &PayloadCtx<'_>,
    on_restarting: impl FnOnce(),
    ctl_fn: &mut impl FnMut(Verb, Option<&[u8]>) -> CtlCallResult,
    after_restart_err: &impl Fn(CliError) -> CliError,
) -> Result<(), CliError> {
    on_restarting();
    match ctl_fn(Verb::Setup(RunningAgent::Restart), None) {
        CtlCallResult::Answered(ans) if ans["ok"].as_bool() != Some(false) => Ok(()),
        CtlCallResult::Answered(ans) => {
            abandon_issued(account, ctx.app, ctx.target, ctx.issued, true).await;
            account
                .restore_access_best_effort(ctx.app, ctx.previous_access.cloned())
                .await;
            Err(after_restart_err(crate::worker::remote::refusal(&ans)))
        }
        CtlCallResult::Transport(e) => {
            abandon_issued(account, ctx.app, ctx.target, ctx.issued, true).await;
            account
                .restore_access_best_effort(ctx.app, ctx.previous_access.cloned())
                .await;
            Err(after_restart_err(e))
        }
    }
}

async fn build_unlock_payload<A: Account>(
    account: &mut Deploying<'_, A>,
    ctx: &PayloadCtx<'_>,
    local: LocalSecrets,
    ctl_fn: &mut impl FnMut(Verb, Option<&[u8]>) -> CtlCallResult,
    wrap_step8_err: &impl Fn(CliError) -> CliError,
) -> Result<
    (
        Option<(Verb, Zeroizing<Vec<u8>>)>,
        Option<Zeroizing<Vec<u8>>>,
    ),
    CliError,
> {
    let (extra, _) = issued_access_secrets(ctx.m, ctx.issued);
    let unlock_bytes = match encode_unlock_request(&local, &extra) {
        Ok(b) => b,
        Err(e) => {
            abandon_issued(account, ctx.app, ctx.target, ctx.issued, true).await;
            account
                .restore_access_best_effort(ctx.app, ctx.previous_access.cloned())
                .await;
            return Err(wrap_step8_err(e));
        }
    };
    let can_preserve_for_rollback = !ctx.restart_agent
        && ctx.drops_access
        && matches!(
            ctl_fn(Verb::Status, None),
            CtlCallResult::Answered(st)
                if st.get("ok").and_then(Value::as_bool) != Some(false)
                    && st["agent"].is_object()
        );
    if can_preserve_for_rollback {
        let patch_opt = match encode_patch_with_local(&local, &extra) {
            Ok(p) => p,
            Err(e) => {
                abandon_issued(account, ctx.app, ctx.target, ctx.issued, true).await;
                account
                    .restore_access_best_effort(ctx.app, ctx.previous_access.cloned())
                    .await;
                return Err(wrap_step8_err(e));
            }
        };
        Ok((
            patch_opt.map(|b| (Verb::PatchSecrets, b)),
            Some(unlock_bytes),
        ))
    } else {
        Ok((Some((Verb::Unlock, unlock_bytes)), None))
    }
}

pub(super) async fn build_hand_over_payload<A: Account>(
    account: &mut Deploying<'_, A>,
    ctx: &PayloadCtx<'_>,
    mode: HandOverMode,
    ctl_fn: &mut impl FnMut(Verb, Option<&[u8]>) -> CtlCallResult,
    wrap_step8_err: &impl Fn(CliError) -> CliError,
) -> Result<
    (
        Option<(Verb, Zeroizing<Vec<u8>>)>,
        Option<Zeroizing<Vec<u8>>>,
    ),
    CliError,
> {
    match mode {
        HandOverMode::Unlock(local) => {
            build_unlock_payload(account, ctx, local, ctl_fn, wrap_step8_err).await
        }
        HandOverMode::Patch => match ctx.issued {
            None => Ok((None, None)),
            Some(iss) => {
                let (set, unset) = issued_access_secrets(ctx.m, Some(iss));
                if set.is_empty() && unset.is_empty() {
                    Ok((None, None))
                } else {
                    match patch_secrets_request(&set, &unset) {
                        Ok(b) => Ok((Some((Verb::PatchSecrets, b)), None)),
                        Err(e) => {
                            abandon_issued(account, ctx.app, ctx.target, Some(iss), true).await;
                            Err(wrap_step8_err(e))
                        }
                    }
                }
            }
        },
    }
}
