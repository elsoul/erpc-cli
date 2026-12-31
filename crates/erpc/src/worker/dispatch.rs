// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_worker::manifest::LineKind;

use super::action_slot::Asking;
use super::check_cmd::check;
use super::dispatch_deploy::{firewall, run_deploy};
use super::init_cmd::{InitRequest, init};
use super::list_cmd::list;
use super::locate::{at_a_terminal, settle_app};
use super::sub_actions::{
    BackupAction, KeyAction, MovePlace, SealAction, SecretAction, ServerAction,
};
use super::{Action, App, Outcome, backup, bench, build, import, keys, remote};

async fn run_key(json: bool, action: KeyAction) -> Outcome {
    match action {
        KeyAction::New { dir, store } => keys::new(json, &dir, store.store, store.vault.as_deref()),
        KeyAction::Import {
            dir,
            file,
            store,
            wipe,
        } => keys::import(
            json,
            &dir.into(),
            &file,
            store.store,
            store.vault.as_deref(),
            wipe,
        ),
        KeyAction::Show { dir } => keys::show(json, &dir),
        KeyAction::Balance { dir, rpc } => keys::balance(json, &dir, rpc.as_deref()).await,
        KeyAction::Send {
            dir,
            to,
            sol,
            all,
            rpc,
        } => keys::send(json, &dir, &to, sol, all, rpc.as_deref()).await,
    }
}

async fn run_seal(json: bool, action: SealAction) -> Outcome {
    match action {
        SealAction::Show { store } => {
            crate::worker::seal_keys::show(json, store.store, store.vault).await
        }
        SealAction::List => crate::worker::seal_keys::list(json).await,
        SealAction::Trust { fingerprint } => {
            crate::worker::seal_keys::trust(json, &fingerprint).await
        }
        SealAction::Untrust { key } => crate::worker::seal_keys::untrust(json, &key).await,
        SealAction::Revoke { key, yes } => crate::worker::seal_keys::revoke(json, &key, yes).await,
    }
}

async fn run_server(json: bool, action: ServerAction) -> Outcome {
    match action {
        ServerAction::Start {
            app,
            cores,
            region,
            yes,
        } => crate::worker::server::start(json, &app, cores, &region, yes).await,
        ServerAction::End { app, yes } => {
            crate::worker::server_end::end_server(json, &app, yes).await
        }
    }
}

async fn run_stored_values(json: bool, action: SecretAction) -> Outcome {
    match action {
        SecretAction::Put {
            dir,
            name,
            store,
            replace,
            value,
        } => {
            keys::put(
                json,
                &dir.into(),
                &name,
                store.store,
                store.vault.as_deref(),
                replace,
                value.value(),
            )
            .await
        }
        SecretAction::List { dir } => keys::list(json, &dir),
        SecretAction::Rm { dir, name } => keys::remove(json, &dir.into(), &name),
        SecretAction::Unlock => crate::worker::keystore::unlock_command(json),
        SecretAction::Lock => crate::worker::keystore::lock_command(json),
    }
}

async fn run_backup(json: bool, action: BackupAction) -> Outcome {
    match action {
        BackupAction::On { app, at, yes } => backup::on(json, &app, &at, yes).await,
        BackupAction::Off { app, yes } => backup::off(json, &app, yes).await,
        BackupAction::Status { app } => backup::status(json, &app),
        BackupAction::Now { app } => backup::now(json, &app),
    }
}

async fn run_delete(json: bool, app: App, ask: remote::DeleteAsk) -> Outcome {
    match crate::worker::load(&app.dir) {
        Ok((_, m)) if crate::worker::account::kept_there(&m, &app.env) => {
            crate::worker::delete_account::delete(json, &app, &ask).await
        }
        _ => remote::delete(json, &app, &ask).await,
    }
}

async fn run_local_verb(json: bool, action: Action) -> Outcome {
    match action {
        Action::Init {
            chain,
            template,
            name,
            into,
            no_git,
            yes,
        } => init(
            json,
            &InitRequest {
                chain,
                template: template.as_deref(),
                name: name.as_deref(),
                into: into.as_deref(),
                git: !no_git,
                ask: !yes && !json && crate::account::session::has_terminal(),
            },
        ),
        Action::Import {
            dir,
            name,
            binary,
            bin,
            port,
            health,
            chain,
        } => import::import(
            json,
            &import::Request {
                dir: dir.as_deref(),
                name: name.as_deref(),
                binary: binary.as_deref(),
                bin: bin.as_deref(),
                port,
                health: health.as_deref(),
                chain,
            },
        ),
        Action::Check { dir, env } => check(json, &dir, env.as_deref()),
        Action::Run {
            dir,
            check,
            grpc,
            grpc_plan,
            shreds,
            shreds_plan,
            ip,
            keep_lines,
        } => {
            let kinds = [
                (LineKind::Grpc, grpc, grpc_plan),
                (LineKind::Shreds, shreds, shreds_plan),
            ]
            .into_iter()
            .filter_map(|(kind, asked, plan)| asked.then_some((kind, plan)))
            .collect();
            let lines = super::run::Lines {
                kinds,
                ip,
                keep: keep_lines,
            };
            super::run::run(json, &dir, check, &lines).await
        }
        Action::Build { dir } => build::build(json, &dir),
        Action::List { prune } => list(json, prune),
        _ => unreachable!("non-local action routed to run_local_verb"),
    }
}

async fn run_held_verb(json: bool, action: Action) -> Outcome {
    match action {
        Action::Status { app } => remote::status(json, &app).await,
        Action::Logs {
            app,
            follow,
            lines,
            waf,
        } => match crate::worker::account::held(json, &app).await {
            Ok(held) => remote::logs(&app, (lines, follow), waf, held.as_ref().map(|(_, k)| k)),
            Err(e) => e.into(),
        },
        Action::Api {
            path,
            app,
            method,
            data,
        } => {
            let app = app.into();
            match crate::worker::account::held(json, &app).await {
                Ok(held) => remote::api(
                    &app,
                    held.as_ref().map(|(_, k)| k),
                    &method,
                    &path,
                    data.as_deref(),
                ),
                Err(e) => e.into(),
            }
        }
        Action::Trades { app, profit } => match crate::worker::account::held(json, &app).await {
            Ok(held) => remote::trades(&app, held.as_ref().map(|(_, k)| k), profit),
            Err(e) => e.into(),
        },
        Action::Start { app, yes } => match crate::worker::account::held(json, &app).await {
            Ok(held) => {
                let held = held.as_ref().map(|(signed, kept)| (signed, kept));
                remote::start(json, &app, (yes, false), held).await
            }
            Err(e) => e.into(),
        },
        Action::Stop { app, lock, yes } => match crate::worker::account::held(json, &app).await {
            Ok(held) => {
                let held = held.as_ref().map(|(signed, kept)| (signed, kept));
                remote::stop(json, &app, (lock, yes), held).await
            }
            Err(e) => e.into(),
        },
        Action::Restart { app, yes } => match crate::worker::account::held(json, &app).await {
            Ok(held) => {
                let held = held.as_ref().map(|(signed, kept)| (signed, kept));
                remote::start(json, &app, (yes, true), held).await
            }
            Err(e) => e.into(),
        },
        Action::Rollback { app, to, yes } => remote::rollback(json, &app, to.as_deref(), yes),
        Action::Releases { app } => match crate::worker::account::held(json, &app).await {
            Ok(held) => remote::releases(json, &app, held.as_ref().map(|(_, k)| k)),
            Err(e) => e.into(),
        },
        _ => unreachable!("non-held action routed to run_held_verb"),
    }
}

/// Runs one `erpc worker` verb.
pub(crate) async fn run(json: bool, mut action: Action, asking: Asking) -> Outcome {
    // No app named and none here: at a terminal, the person picks one of
    // the apps this machine knows, and the verb goes on with its directory.
    if let Err(e) = settle_app(&mut action, json, at_a_terminal(asking.tty), asking.pick) {
        return e.into();
    }
    match action {
        Action::Init { .. }
        | Action::Import { .. }
        | Action::Check { .. }
        | Action::Run { .. }
        | Action::Build { .. }
        | Action::List { .. } => run_local_verb(json, action).await,
        Action::Key { action } => run_key(json, action).await,
        Action::Seal { action } => run_seal(json, action).await,
        Action::Server { action } => run_server(json, action).await,
        Action::Secret { action } => run_stored_values(json, action).await,
        Action::Deploy(args) => {
            let (app, at, yes) = args.into_where();
            Box::pin(run_deploy(json, app, at, yes)).await
        }
        Action::Bench {
            app,
            method,
            rounds,
            interval,
            urls,
            no_shared,
        } => {
            let asked = bench::Asked {
                method,
                rounds,
                interval_ms: interval,
                urls,
                shared: !no_shared,
            };
            bench::bench(json, &app, &asked).await
        }
        Action::Delete {
            app,
            release_server,
            forget,
            forget_line,
            yes,
        } => {
            run_delete(
                json,
                app,
                remote::DeleteAsk {
                    release_server,
                    forget,
                    forget_lines: forget_line,
                    yes,
                },
            )
            .await
        }
        Action::Firewall { action } => Box::pin(firewall(json, action)).await,
        Action::Backup { action } => run_backup(json, action).await,
        Action::Move {
            app,
            to: MovePlace::Account,
            yes,
        } => match Box::pin(crate::worker::move_account::run(json, &app, yes)).await {
            Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
            Err(e) => e.into(),
        },
        other => run_held_verb(json, other).await,
    }
}
