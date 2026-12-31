// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::pipeline::run;
use super::*;

/// Whether a person can be asked (`can_ask`), and how (`ask`).
pub(super) struct Asking<A> {
    pub(super) can_ask: bool,
    pub(super) ask: A,
}

/// [`drop_ended_vps`] once the account was asked (`seen`): the record
/// without the VPS is saved (`save`) and becomes `env` when it leaves
/// ([`without_missing_vps`]); otherwise nothing is written.
pub(super) fn record_without_missing(
    env: &mut Env,
    seen: &vps::OnAccount,
    scope: &str,
    asking: Asking<impl FnOnce(&str) -> Result<bool, CliError>>,
    save: impl FnOnce(&Env) -> Result<(), String>,
    say: &Say,
) -> Result<(), CliError> {
    let id = pending_vps(Some(env))
        .map(|r| r.id.clone())
        .unwrap_or_default();
    let Some(without) = without_missing_vps(env, seen, scope, asking.can_ask, asking.ask)? else {
        return Ok(());
    };
    save(&without).map_err(|e| failed(t!("worker_deploy.vps.not_dropped", id, error = e)))?;
    *env = without;
    say.line(&t!("worker_deploy.vps.dropped", id));
    Ok(())
}

/// The record to write in place of `env`, without the VPS bought and never
/// reached that is on it, when it leaves ([`forget_missing`]); `None` when
/// the record stays as it is.
pub(super) fn without_missing_vps(
    env: &Env,
    seen: &vps::OnAccount,
    scope: &str,
    can_ask: bool,
    ask: impl FnOnce(&str) -> Result<bool, CliError>,
) -> Result<Option<Env>, CliError> {
    let Some(resource) = pending_vps(Some(env)) else {
        return Ok(None);
    };
    Ok(
        forget_missing(seen, &resource.id, scope, can_ask, ask)?.then(|| Env {
            resource: None,
            ..env.clone()
        }),
    )
}

/// Whether VPS `id`, bought and never reached, leaves the record, from
/// what the account signed in to says of it (`seen`): only when it is
/// missing from it and the person says so (`ask`, when `can_ask`). With
/// nobody to ask, or a no, the deploy stops with the way to take it off
/// the record by hand.
pub(super) fn forget_missing(
    seen: &vps::OnAccount,
    id: &str,
    scope: &str,
    can_ask: bool,
    ask: impl FnOnce(&str) -> Result<bool, CliError>,
) -> Result<bool, CliError> {
    let Some(account) = seen.missing_from() else {
        return Ok(false);
    };
    let hint = t!(
        "worker_deploy.vps.missing_hint",
        delete = format!("erpc worker delete --release-server{scope}")
    );
    if !can_ask {
        return Err(CliError::new(
            Code::NeedsTerminal,
            t!("worker_deploy.vps.missing", id, account),
        )
        .hint(hint));
    }
    if ask(&t!("worker_deploy.vps.missing_ask", id, account))? {
        Ok(true)
    } else {
        Err(CliError::new(Code::Declined, t!("worker_deploy.vps.missing_kept", id)).hint(hint))
    }
}

/// Stops a deploy while a UDP Forwarding line billed by the hour is on
/// record (`env`) and no server it reached is (`host`): the server the line
/// was pointed at has left the record (a VPS that ended outside erpc, which
/// [`drop_ended_vps`] or `delete` took off, a VPS bought and never reached,
/// or a `delete --release-server` that ended the server and not the line),
/// so the server this deploy reaches is another one. A line on
/// record that is not asked for again (`--udp`) nor forgotten
/// (`--forget-line`) keeps sending where it was pointed, never at that
/// server, and is charged all the same. Judged on the record, not on what
/// this run took off it, so a deploy run again stops the same way. Nothing
/// is bought; the error names the line and how to point it at the server
/// or end it.
pub(super) fn udp_left_unpointed(env: &Env, at: &Where, scope: &str) -> Result<(), CliError> {
    if env.host.is_some() || at.lines.iter().any(|(kind, _)| *kind == LineKind::Udp) {
        return Ok(());
    }
    let Some(line) = env
        .lines
        .iter()
        .find(|l| l.kind == LineKind::Udp && l.hourly && !at.forget_lines.contains(&l.id))
    else {
        return Ok(());
    };
    Err(CliError::new(
        Code::Usage,
        t!("worker_deploy.vps.udp_left", line = line.id),
    )
    .hint(t!("worker_deploy.vps.udp_left_hint", scope, line = line.id)))
}

/// The VPS `env` has on record without a server to reach yet: one a deploy
/// bought and stopped before it was ready.
pub(super) fn pending_vps(env: Option<&Env>) -> Option<&Resource> {
    let env = env?;
    env.resource
        .as_ref()
        .filter(|r| env.host.is_none() && r.kind == ResourceKind::Vps && !r.id.is_empty())
}

/// What became of the account's two writes of a deploy: the firewall
/// step's (`saved`) and the deploy record (`deployed`), which is sent
/// whatever became of the first. Each failure is said.
pub(super) fn both_written(
    saved: Result<(), String>,
    deployed: Result<(), String>,
) -> Result<(), String> {
    match (saved, deployed) {
        (Ok(()), deployed) => deployed,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(also)) => Err(format!("{error}{}{also}", t!("worker_account.hint_sep"))),
    }
}

/// `erpc worker deploy`.
pub(crate) async fn deploy<A: Account>(
    json: bool,
    app: &App,
    at: &Where,
    yes: bool,
    held: Option<(&A, &Kept)>,
) -> Outcome {
    let say = Say { quiet: json };
    let on_record = RefCell::new(Vec::new());
    // The summary is English in `--json` output, which scripts read.
    let lang = if json {
        Lang::En
    } else {
        crate::cli::i18n::lang()
    };
    let result = run(&say, lang, app, at, yes, &on_record, held).await;
    let scope = app.scope();
    // A failure once a server is on record says what is charged, and how
    // the next command carries on with it.
    let result = result.map_err(|e| match on_record.take() {
        what if !what.is_empty() => {
            let names = what.join(&t!("worker_deploy.and"));
            let next = tn!("worker_deploy.still_charged", what.len(), names, scope);
            let hint = match e.hint.clone() {
                Some(hint) => t!("worker_deploy.and_then", hint, next),
                None => next,
            };
            e.hint(hint)
        }
        _ => e,
    });
    match result {
        Ok(report) => {
            if json {
                crate::print_json(&report);
                Outcome::Done(String::new())
            } else {
                Outcome::Done(crate::cli::ui::decorate(
                    report["text"].as_str().unwrap_or_default(),
                    "🚀",
                ))
            }
        }
        Err(e) => e.into(),
    }
}

/// A deploy's answer for `--json`, with where its record was kept said by
/// the key for that place: `account_updated` for an environment kept in
/// the ERPC account, `erpc_toml_updated` for one kept in `erpc.toml`.
pub(crate) fn kept_where(mut report: Value, in_account: bool) -> Value {
    if in_account
        && let Some(object) = report.as_object_mut()
        && let Some(updated) = object.remove("erpc_toml_updated")
    {
        object.insert("account_updated".to_owned(), updated);
    }
    report
}

/// The start of step 1: the app's `erpc.toml`, read, with everything
/// about the app's settings, its key and its secrets that refuses a deploy
/// before this machine's tools are looked for, a server is chosen or
/// anything is bought.
///
#[derive(Clone, Copy)]
pub(super) enum EffectiveAccess<'a> {
    FromManifest,
    Override(Option<&'a erpc_worker::manifest::ResolvedAccess>),
}

/// What the app keeps in the keystore is where a `--prepare` and a deploy
/// part. A deploy hands the key and the secrets over, so it opens the
/// keystore now: a passphrase nobody can type must not be found out after
/// a server is bought. A `--prepare` reads neither, so it only looks that
/// the entries are there, asks for no passphrase, and is not stopped by a
/// keystore that is locked.
#[cfg(test)]
pub(super) fn app_ready(app: &App, at: &Where) -> Result<(PathBuf, Manifest), CliError> {
    app_ready_in(crate::worker::secrets::context(), app, at)
}

/// [`app_ready`], for a process in `context` as the secret gate reads it:
/// this process's, except in a test, which says who is there.
#[cfg(test)]
pub(super) fn app_ready_in(
    context: erpc_secret::gate::Context,
    app: &App,
    at: &Where,
) -> Result<(PathBuf, Manifest), CliError> {
    app_ready_for(
        context,
        app,
        at,
        EffectiveAccess::FromManifest,
        false,
        false,
    )
}

pub(crate) fn check_effective_access_conflicts(
    m: &Manifest,
    app: &App,
    access: &erpc_worker::manifest::ResolvedAccess,
) -> Result<(), CliError> {
    let scope = app.scope();
    if access.ai {
        for key in ["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "ERPC_AI_TOKEN"] {
            if m.vars.contains_key(key) || m.secrets.contains_key(key) {
                return Err(CliError::new(
                    Code::Usage,
                    format!(
                        "stored [access] ai = true on environment {} conflicts with `{key}` in erpc.toml; remove `{key}` or update the stored [access] policy from an operator terminal with `erpc worker deploy{scope}`",
                        app.env
                    ),
                ));
            }
        }
        if m.secrets.contains_key("ANTHROPIC_BASE_URL") {
            return Err(CliError::new(
                Code::Usage,
                format!(
                    "stored [access] ai = true on environment {} conflicts with `secrets.ANTHROPIC_BASE_URL` in erpc.toml; override ANTHROPIC_BASE_URL in `[vars]` or update the stored [access] policy from an operator terminal with `erpc worker deploy{scope}`",
                    app.env
                ),
            ));
        }
    }
    if access.rpc {
        if m.vars.contains_key("ERPC_API_KEY") || m.secrets.contains_key("ERPC_API_KEY") {
            return Err(CliError::new(
                Code::Usage,
                format!(
                    "stored [access] rpc = true on environment {} conflicts with `ERPC_API_KEY` in erpc.toml; remove `ERPC_API_KEY` or update the stored [access] policy from an operator terminal with `erpc worker deploy{scope}`",
                    app.env
                ),
            ));
        }
        if m.secrets.contains_key("SOLANA_RPC_ENDPOINT") {
            return Err(CliError::new(
                Code::Usage,
                format!(
                    "stored [access] rpc = true on environment {} conflicts with `secrets.SOLANA_RPC_ENDPOINT` in erpc.toml; override SOLANA_RPC_ENDPOINT in `[vars]` or update the stored [access] policy from an operator terminal with `erpc worker deploy{scope}`",
                    app.env
                ),
            ));
        }
    }
    Ok(())
}
