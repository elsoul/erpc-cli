// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::lines_udp::take_lines;
use super::missing_vps::{EffectiveAccess, check_effective_access_conflicts, udp_left_unpointed};
use super::udp_preflight::{new_inventory, udp_before_buying};
use super::*;

pub(super) fn app_ready_for(
    context: erpc_secret::gate::Context,
    app: &App,
    at: &Where,
    access_override: EffectiveAccess<'_>,
    federation: bool,
    assuming_account: bool,
) -> Result<(PathBuf, Manifest), CliError> {
    let (path, m) = if let Some(kept) = &at.kept {
        (crate::worker::load(&app.dir)?.0, kept.clone())
    } else {
        let raw = crate::worker::load(&app.dir)?;
        if raw.1.effective_access(&app.env).is_some()
            && !assuming_account
            && !crate::worker::account::kept_there(&raw.1, &app.env)
        {
            return Err(CliError::new(
                Code::Usage,
                format!(
                    "[access] is enabled for environment {}, which requires the environment to be kept in the ERPC account (`account = true` under [env.{}])",
                    app.env, app.env
                ),
            ));
        }
        load_env(app)?
    };
    let manifest_access = m.effective_access(&app.env);
    let effective_access = match access_override {
        EffectiveAccess::Override(overridden) => overridden,
        EffectiveAccess::FromManifest => manifest_access.as_ref(),
    };
    if effective_access.is_some()
        && !assuming_account
        && at.kept.is_none()
        && !crate::worker::account::kept_there(&m, &app.env)
    {
        return Err(CliError::new(
            Code::Usage,
            format!(
                "[access] is enabled for environment {}, which requires the environment to be kept in the ERPC account (`account = true` under [env.{}])",
                app.env, app.env
            ),
        ));
    }
    let asked_lines = at.lines();
    let mut provided: Vec<&str> = asked_lines.iter().map(|(k, _)| k.setting()).collect();
    if let Some(env) = m.env.get(&app.env) {
        provided.extend(env.line_vars().map(|(setting, _)| setting));
    }
    if let Some(access) = effective_access {
        check_effective_access_conflicts(&m, app, access)?;
        if access.ai {
            provided.extend([
                "ANTHROPIC_AUTH_TOKEN",
                "ERPC_AI_TOKEN",
                "ANTHROPIC_BASE_URL",
            ]);
        }
        if access.rpc {
            provided.extend(["ERPC_API_KEY", "SOLANA_RPC_ENDPOINT"]);
        }
    }
    let missing = m.missing_besides(&provided);
    if !missing.is_empty() {
        let (scope, first) = (app.dir.scope(), missing[0].first());
        let settings = missing
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        // A line's setting comes from the line's flag, not from a secret.
        let hint = match LineKind::ALL.into_iter().find(|k| k.setting() == first) {
            // A deploy to an environment kept in the account starts no UDP
            // Forwarding line yet (it hands the app one the account's
            // record holds, pointed at the server), and takes another
            // line's flag only before its first deploy there: its lines
            // are the account's.
            Some(LineKind::Udp) if at.kept.is_some() => {
                t!("worker_deploy_account.missing_udp_line_hint", first)
            }
            Some(kind) if at.kept.is_some() => t!(
                "worker_deploy_account.missing_line_hint",
                first,
                flag = kind.flag(),
                scope = app.scope()
            ),
            Some(kind) => t!(
                "worker_deploy.missing_line_hint",
                first,
                flag = kind.flag(),
                scope = app.scope()
            ),
            // A secret is kept with the flag that gives its value, when
            // nobody has to type it: as `init`'s next steps name it.
            None => t!(
                "worker_deploy.missing_hint",
                first,
                how = crate::worker::secret_flag(&m, first),
                dir_scope = scope
            ),
        };
        return Err(failed(t!("worker_deploy.missing", name = m.name, settings)).hint(hint));
    }
    Launch::for_app_with_access(&m, &Env::default(), effective_access).map_err(failed)?;
    // On a federated CI runner, `[wallet]` and `[secrets]` remain in locked
    // RAM on the server and are preserved via `patch-secrets` (checked against
    // `ctl status` at step 8 before anything is minted).
    if !federation {
        // The key is read at step 8, which a --prepare never reaches: asked
        // for here, before anything is bought, only when it will be.
        if m.wallet.is_some() && !at.upto.prepares() {
            crate::worker::secrets::gate(context).map_err(failed)?;
        }
        if at.upto.prepares() {
            crate::worker::secrets::kept_for(&m).map_err(failed)?;
        } else {
            crate::worker::secrets::ready_for(&m).map_err(failed)?;
        }
    }
    Ok((path, m))
}

/// Where erpc's index of apps finds the app whose erpc.toml is at `path`:
/// its directory, absolute, as the index keeps it (`.` for an erpc.toml
/// named with no directory, whose parent is the empty path).
pub(super) fn index_root(path: &Path) -> PathBuf {
    let root = crate::worker::build::app_root(path);
    std::fs::canonicalize(&root).unwrap_or(root)
}

/// What a deploy has once nothing refuses it before anything is bought:
/// the app's erpc.toml and where it is, the worker's name, and the
/// environment's record as it is before this run.
#[derive(Debug)]
pub(super) struct Ready {
    pub(super) path: PathBuf,
    pub(super) m: Manifest,
    pub(super) id: UnitId,
    pub(super) env_before: Env,
}

/// Step 1 of a deploy, and what refuses one before anything is bought, in
/// this order: the app and its settings, key and secrets (`app_ready_for`);
/// what the build needs on this machine, the Rust that would build the app
/// asked in its directory (`rustc`, `rustup`), and the key to log in with
/// (`login`); the lines to forget; a VPS on record that has ended outside
/// erpc (`ended`, [`drop_ended_vps`] in a deploy); and what a UDP Forwarding
/// line would be refused for ([`udp_before_buying`], through the session
/// `open` gives):
/// refused after the server or another line is bought, they would be left
/// charged. A new environment's record starts as where it is kept, so that
/// a VPS bought next goes on record at once.
#[cfg(test)]
pub(super) async fn before_buying<O, F>(
    app: &App,
    at: &Where,
    scope: &str,
    login: impl FnOnce() -> Result<(), String>,
    ended: impl AsyncFnOnce(&mut Env, &EnvRecord<'_>) -> Result<(), CliError>,
    open: O,
) -> Result<Ready, CliError>
where
    O: FnOnce() -> F,
    F: core::future::Future<Output = Result<Api, CliError>>,
{
    before_buying_for(
        app,
        at,
        scope,
        (EffectiveAccess::FromManifest, false),
        login,
        ended,
        open,
    )
    .await
}

pub(super) async fn before_buying_for<O, F>(
    app: &App,
    at: &Where,
    scope: &str,
    (access_override, federation): (EffectiveAccess<'_>, bool),
    login: impl FnOnce() -> Result<(), String>,
    ended: impl AsyncFnOnce(&mut Env, &EnvRecord<'_>) -> Result<(), CliError>,
    open: O,
) -> Result<Ready, CliError>
where
    O: FnOnce() -> F,
    F: core::future::Future<Output = Result<Api, CliError>>,
{
    let (path, m) = ready_here(app, at, access_override, federation, false, login)?;
    let id = UnitId::new(&m.unit_id(&app.env)).map_err(failed)?;
    // Lines to forget are checked now, before anything is built or bought.
    take_lines(
        &mut m.env.get(&app.env).cloned().unwrap_or_default(),
        &at.forget_lines,
    )?;
    let mut env_before = match m.env.get(&app.env) {
        Some(env) => env.clone(),
        None => Env {
            inventory: new_inventory(at)?,
            ..Env::default()
        },
    };
    // A VPS on record that has ended outside erpc leaves the record first,
    // so that the UDP checks below judge the server this deploy will have.
    let kept = EnvRecord {
        path: &path,
        app: &m.name,
        env: &app.env,
    };
    ended(&mut env_before, &kept).await?;
    udp_left_unpointed(&env_before, at, scope)?;
    // Its port and, where the server is known, its region are decided here
    // as the lines step decides them.
    udp_before_buying(at, &env_before, m.run.port, scope, open).await?;
    Ok(Ready {
        path,
        m,
        id,
        env_before,
    })
}

/// What refuses a deploy on this machine whatever server it goes to, the
/// first part of [`before_buying`]: the app and its settings, key and
/// secrets ([`app_ready`]), what the build needs here, the Rust that would
/// build the app asked in its directory (`rustc`, `rustup`), and the key to
/// log in with (`login`).
pub(super) fn ready_here(
    app: &App,
    at: &Where,
    access_override: EffectiveAccess<'_>,
    federation: bool,
    assuming_account: bool,
    login: impl FnOnce() -> Result<(), String>,
) -> Result<(PathBuf, Manifest), CliError> {
    let (path, m) = app_ready_for(
        crate::worker::secrets::context(),
        app,
        at,
        access_override,
        federation,
        assuming_account,
    )?;
    // A build that fails after a VPS was bought leaves it charged; so does
    // a Rust too old for the app, which only a probe that asks `rustc`
    // finds.
    let root = crate::worker::build::app_root(&path);
    let mut lacking =
        crate::worker::build::missing_tools(&m, &root, crate::worker::build::Probe::Toolchain);
    if let Err(no_key) = login() {
        lacking.push((no_key, String::new()));
    }
    if !lacking.is_empty() {
        let what: Vec<&str> = lacking.iter().map(|(what, _)| what.as_str()).collect();
        let hints: Vec<&str> = lacking
            .iter()
            .map(|(_, hint)| hint.as_str())
            .filter(|h| !h.is_empty())
            .collect();
        let e = failed(t!("worker_deploy.not_ready", what = what.join("; ")));
        return Err(if hints.is_empty() {
            e
        } else {
            e.hint(hints.join("; "))
        });
    }
    Ok((path, m))
}

/// [`ready_here`] with this machine's key to log in with: what the first
/// deploy that starts a new server checks before it is started
/// ([`crate::worker::first_deploy`]). `at.kept` is erpc.toml as read when
/// it keeps the environment in the account already.
pub(crate) fn ready_to_start(app: &App, at: &Where) -> Result<(PathBuf, Manifest), CliError> {
    ready_here(app, at, EffectiveAccess::FromManifest, false, true, || {
        crate::ai::vps_access::login_key().map(drop)
    })
}
