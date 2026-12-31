// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::deploy_args::DeployArgs;
use super::locate::load;
use super::sub_actions::FirewallAction;
use super::{Action, App, CliError, Code, Outcome, Path, PathBuf, account, deploy, firewall};

/// `command`, with `erpc worker deploy --udp-any-source` not requiring
/// `--udp`: how a command line refused for want of `--udp` is read again,
/// and taken only when [`any_source_for_account`] says so.
pub(crate) fn any_source_alone(command: clap::Command) -> clap::Command {
    command.mut_subcommand("worker", |worker| {
        worker.mut_subcommand("deploy", |deploy| {
            deploy.mut_arg("udp_any_source", |a| {
                a.requires(clap::builder::Resettable::Reset)
            })
        })
    })
}

/// Whether `action` is `erpc worker deploy --udp-any-source` without
/// `--udp` for an environment `erpc.toml` keeps in the ERPC account: there
/// it applies to the UDP Forwarding line the account's record holds, which
/// a deploy there takes in place of `--udp` ([`deploy_account::ready`]
/// refuses it when the record holds none in use). Anywhere else, and when
/// `erpc.toml` cannot be read, it is not.
pub(crate) fn any_source_for_account(action: &Action) -> bool {
    let Action::Deploy(DeployArgs {
        app,
        udp: false,
        udp_any_source: true,
        ..
    }) = action
    else {
        return false;
    };
    load(&app.dir).is_ok_and(|(_, m)| account::kept_there(&m, &app.env))
}

/// Runs `Action::Deploy`, boxed out of [`run`] so [`run`]'s future stays small
/// across platforms.
pub(super) async fn run_deploy(json: bool, app: App, mut at: deploy::Where, yes: bool) -> Outcome {
    let is_federation = crate::worker::account::federation_configured();
    if let Err(e) = validate_non_account_deploy(&app, &at, is_federation) {
        return e.into();
    }
    // The first deploy that starts a new server makes the app an
    // ERPC Worker in the account, and its server is started there:
    // the deploy then goes on as one to an environment kept there.
    // The data lines a first deploy starts in the account, once its
    // server is logged in to: what the first step says of them.
    let next_lines = if is_federation {
        None
    } else {
        let next = match Box::pin(crate::worker::first_deploy::first(json, &app, &at, yes)).await {
            Ok(next) => next,
            Err(e) => return e.into(),
        };
        if let crate::worker::first_deploy::First::Picked(id) = next.first {
            at.vps = Some(id);
        }
        next.lines
    };
    let started = next_lines.is_some();
    if started {
        let _ = crate::worker::first_deploy::after_started(&mut at);
    }
    let then = |e: CliError| {
        if started {
            crate::worker::first_deploy::after_start(e, &app)
        } else {
            e
        }
    };
    if let Ok((_, m)) = crate::worker::load(&app.dir)
        && crate::worker::account::kept_there(&m, &app.env)
    {
        if let Err(e) = crate::worker::deploy_account::refuse_options_for(&at, &app, is_federation)
        {
            return then(e).into();
        }
        if !is_federation
            && let Err(e) = Box::pin(crate::worker::first_login::before_deploy(
                json, &app, &m.name,
            ))
            .await
        {
            return then(e).into();
        }
    }
    if let Some(lines) = &next_lines
        && let Err(e) = Box::pin(crate::worker::line_start::for_deploy(&app, lines)).await
    {
        return then(e).into();
    }
    let held = Box::pin(crate::worker::account::held_for_deploy(
        json,
        &app,
        at.fingerprint.as_deref(),
    ))
    .await
    .and_then(|held| crate::worker::first_deploy::held_after(started, held, &app));
    match held {
        Ok(None) => {
            Box::pin(deploy::deploy(
                json,
                &app,
                &at,
                yes,
                None::<(&crate::worker::account::Signed, _)>,
            ))
            .await
        }
        Ok(Some((signed, kept))) => {
            let pins = if signed.is_federation() {
                None
            } else {
                match crate::worker::account::pins_path() {
                    Ok(p) => Some(p),
                    Err(e) => return then(CliError::new(Code::Failed, e)).into(),
                }
            };
            match Box::pin(deploy_kept(
                json,
                &app,
                at,
                yes,
                (&signed, &kept),
                pins.as_deref(),
            ))
            .await
            {
                done @ (Outcome::Done(_) | Outcome::Problems(_)) => done,
                failed => failed
                    .error()
                    .map_or(Outcome::Done(String::new()), |e| then(e).into()),
            }
        }
        Err(e) => then(e).into(),
    }
}

pub(super) fn validate_non_account_deploy(
    app: &App,
    at: &deploy::Where,
    is_federation: bool,
) -> Result<(), CliError> {
    if let Ok((_, m)) = crate::worker::load(&app.dir)
        && !crate::worker::account::kept_there(&m, &app.env)
    {
        if is_federation {
            return Err(CliError::new(
                Code::Usage,
                format!(
                    "federated CI deploy requires environment {} to be kept in the ERPC account (`account = true` under [env.{}])",
                    app.env, app.env
                ),
            ));
        }
        if at.host.is_none() && at.fingerprint.is_some() {
            return Err(CliError::new(
                Code::Usage,
                "--fingerprint requires --host (or a federated CI deploy on an environment with account = true)"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// `erpc worker deploy` of an environment kept in the account, through
/// `api`, with this machine's pins at `pins` (absent on stateless federated
/// CI runs): refused, or what changed in its app's list said and agreed to
/// ([`crate::worker::deploy_account::ready_shown`]), before the deploy acts.
pub(super) async fn deploy_kept<A: crate::worker::account::Account>(
    json: bool,
    app: &App,
    at: deploy::Where,
    yes: bool,
    (api, kept): (&A, &crate::worker::account::Kept),
    pins: Option<&Path>,
) -> Outcome {
    let ready = match pins {
        Some(pins) if !api.is_federation() => {
            crate::worker::deploy_account::ready_shown(app, kept, pins, (yes, at.udp_any_source))
        }
        _ => crate::worker::deploy_account::ready(app, kept, at.udp_any_source),
    };
    match ready {
        Ok(m) => {
            let at = deploy::Where {
                kept: Some(m),
                ..at
            };
            Box::pin(deploy::deploy(json, app, &at, yes, Some((api, kept)))).await
        }
        Err(e) => e.into(),
    }
}

/// The app, and what `erpc worker firewall` was asked to do of it.
pub(super) fn firewall_ask(action: FirewallAction) -> (App, firewall::FirewallAsk) {
    use firewall::FirewallAsk;
    match action {
        FirewallAction::List { app } => (app, FirewallAsk::List),
        FirewallAction::Sync { app, yes } => (app, FirewallAsk::Sync { yes }),
        FirewallAction::Allow {
            app,
            to,
            addresses,
            yes,
        } => (
            app.into(),
            FirewallAsk::Change {
                to,
                addresses,
                allow: true,
                yes,
            },
        ),
        FirewallAction::Deny {
            app,
            to,
            addresses,
            yes,
        } => (
            app.into(),
            FirewallAsk::Change {
                to,
                addresses,
                allow: false,
                yes,
            },
        ),
    }
}

/// `erpc worker firewall`: for an environment kept in the ERPC account,
/// through the account's lists; else through erpc.toml's.
pub(super) async fn firewall(json: bool, action: FirewallAction) -> Outcome {
    let (app, ask) = firewall_ask(action);
    let held = match crate::worker::account::held(json, &app).await {
        Ok(held) => held,
        Err(e) => return e.into(),
    };
    let pins = match &held {
        Some(_) => match crate::worker::account::pins_path() {
            Ok(pins) => pins,
            Err(e) => return CliError::new(Code::Failed, e).into(),
        },
        None => PathBuf::new(),
    };
    let held = held.as_ref().map(|(signed, kept)| (signed, kept));
    firewall_held(json, &app, ask, held, pins).await
}

/// `erpc worker firewall` of `app`, by what `held` found of it: an
/// environment kept in the account (through `api`, with this machine's
/// pins at `pins`) through the account's lists, else through erpc.toml's.
pub(super) async fn firewall_held<A: crate::worker::account::Account>(
    json: bool,
    app: &App,
    ask: firewall::FirewallAsk,
    held: Option<(&A, &crate::worker::account::Kept)>,
    pins: PathBuf,
) -> Outcome {
    use firewall::FirewallAsk;
    let app = app.clone();
    match held {
        Some(account) => firewall::account_kept(json, &app, ask, account, pins).await,
        None => match ask {
            FirewallAsk::List => firewall::list(json, &app),
            FirewallAsk::Sync { yes } => firewall::sync_verb(json, &app, yes),
            FirewallAsk::Change {
                to,
                addresses,
                allow,
                yes,
            } => firewall::change(json, &app, to, &addresses, allow, yes),
        },
    }
}
