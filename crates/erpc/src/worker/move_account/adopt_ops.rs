// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::pricing::{PriceAsk, euros, price_once_of, price_said, say_applied, server_named};
use super::run_flow::{Read, ask, run_with};
use super::{
    Account, AccountCode, AdoptLine, AdoptServer, AdoptSlot, App, CliError, EnvDetail, Plan,
    PutEnv, ServerKind, Value, Verb, WorkerError, Written, account, account_failed, app_as_planned,
    failed, holding, json, kept, plan, runs, udp_port_free, unpointed_said, unpointed_udp,
};

/// Takes server `id` of `kind` into the environment (`body`), at the
/// price the account says it takes it in at, shown first and asked when it
/// changes the price ([`price_said`]); on `price_changed` it stops, nothing
/// sent again, saying the price the refusal gives. Sent as before, at no
/// price, when the account says nothing of it.
pub(super) async fn adopt_priced(
    api: &impl Account,
    plan: &Plan,
    (kind, id): (ServerKind, u64),
    body: AdoptServer,
    asking: &mut PriceAsk<'_>,
) -> Result<Written<EnvDetail>, CliError> {
    let env = plan.env.as_str();
    let named = server_named(kind, id);
    let say = crate::node::common::Say { quiet: false };
    let Some((currency, price)) = api
        .adopt_price(&plan.name, env, kind, id)
        .await
        .map_err(|e| account_failed(&e))?
    else {
        let written = api
            .adopt_server(&plan.name, env, &body)
            .await
            .map_err(|e| taken_elsewhere(&e, env))?;
        say_applied(&named, &written.record);
        return Ok(written);
    };
    // Prices erpc does not show in euros: nothing said, nothing sent.
    if currency != "eur" {
        return Err(failed(t!(
            "worker_move.currency",
            server = named.as_str(),
            currency = crate::storage::clean(&currency)
        )));
    }
    // No price once taken in but on a contract (its own price kept), or a
    // price of nought: nothing to show, so nothing is sent.
    let Some(first) = price_once_of(&price) else {
        return Err(failed(t!(
            "worker_move.price_unsaid",
            server = named.as_str()
        )));
    };
    let (ask, said) = price_said(&named, &price, first);
    match ask {
        Some(ask) => asking.ask((&ask.0, &ask.1))?,
        None => say.line(&said),
    }
    let e = match api
        .adopt_server(&plan.name, env, &body.expecting(first))
        .await
    {
        Ok(written) => {
            // The price it is now charged at, as the account applied it.
            say_applied(&named, &written.record);
            return Ok(written);
        }
        Err(e) => e,
    };
    let WorkerError::Refused(r) = &e else {
        return Err(taken_elsewhere(&e, env));
    };
    if r.code != Some(AccountCode::PriceChanged) {
        return Err(taken_elsewhere(&e, env));
    }
    // Nothing was taken in, and nothing is sent again in this run: said as
    // the refusal says the price now (a number, null for a contract's kept,
    // anything else no price said); a run again reads it and says or asks
    // it, as any move does.
    let server = named.as_str();
    let message = match r.data.get("hourlyCents") {
        // The contract's price, which the account itself said: refused,
        // and no other given.
        Some(Value::Null) if first.is_none() => {
            t!("worker_move.price_refused_contract", server)
        }
        Some(Value::Null) => t!("worker_move.price_changed_contract", server),
        Some(_) => r.hourly_cents().map_or_else(
            || t!("worker_move.price_changed_unsaid", server),
            |now| t!("worker_move.price_changed", server, price = euros(now)),
        ),
        None => t!("worker_move.price_changed_unsaid", server),
    };
    Err(failed(message).hint(t!("worker_move.price_changed_hint")))
}

/// The server in the slot in use as a take-in sends it: with whether the
/// app runs as the account records it, else as the agent said.
pub(super) fn send_server(
    env: &EnvDetail,
    kind: ServerKind,
    id: u64,
    app_running: bool,
) -> AdoptServer {
    let running = env
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active)
        .map_or(app_running, |s| s.app_running);
    AdoptServer::new(kind, id, AdoptSlot::Active, Some(running))
}

/// [`take_in`] from its first write on. An error is its cause alone:
/// [`take_in`] says what became of the move.
pub(super) async fn written(
    api: &impl Account,
    plan: &Plan,
    app_running: bool,
    (app, found, confirmed): (Option<account::App>, Option<EnvDetail>, Option<EnvDetail>),
    asking: &mut PriceAsk<'_>,
) -> Result<(String, EnvDetail), CliError> {
    let failed_ = |e: WorkerError| account_failed(&e);
    // The app's record: made, or brought to what erpc.toml says.
    let app = match app {
        Some(app) if app_as_planned(&app, &plan.app) => app,
        Some(app) => {
            let mut body = plan.app.clone();
            body.expected_revision = app.revision;
            api.put_app(&plan.name, &body)
                .await
                .map_err(failed_)?
                .record
        }
        None => {
            api.put_app(&plan.name, &plan.app)
                .await
                .map_err(failed_)?
                .record
        }
    };
    let mut env = match (confirmed, found) {
        (Some(env), _) | (None, Some(env)) => env,
        (None, None) => {
            api.put_env(&plan.name, &plan.env, &PutEnv::new(0, plan.facts.clone()))
                .await
                .map_err(failed_)?
                .record
        }
    };
    // The server, into the slot in use, when it is not there yet.
    if let Some((kind, id)) = plan.server
        && !env.servers.iter().any(|s| s.slot == account::Slot::Active)
    {
        let body = send_server(&env, kind, id, app_running);
        env = adopt_priced(api, plan, (kind, id), body, asking)
            .await?
            .record;
    }
    // The facts: brought to this machine's record, once what the
    // environment holds is known to be this move's.
    if env.facts != plan.facts {
        let body = PutEnv::new(env.revision, plan.facts.clone()).keeping_deploy(&env);
        env = api
            .put_env(&plan.name, &plan.env, &body)
            .await
            .map_err(failed_)?
            .record;
    }
    // The lines: one sent again is taken in once. The account names them by
    // its own ids only, so they are confirmed as they are sent.
    for (kind, id) in &plan.lines {
        env = api
            .adopt_line(&plan.name, &plan.env, &AdoptLine::new(kind.clone(), *id))
            .await
            .map_err(|e| line_refused(&e, plan, *id))?
            .record;
    }
    // What the environment holds is now this move's, and nothing else.
    let (_, servers, lines) = holding(&env);
    if servers != usize::from(plan.server.is_some()) || lines != plan.lines.len() {
        return Err(
            failed(t!("worker_move.env_differs_why", env = plan.env.as_str()))
                .hint(t!("worker_move.env_differs_hint")),
        );
    }
    // A record taken in again keeps the state it had: brought to whether
    // the app runs now, as the agent said.
    if plan.server.is_some()
        && env
            .servers
            .iter()
            .any(|s| s.slot == account::Slot::Active && s.app_running != app_running)
    {
        env = api
            .set_app_running(&plan.name, &plan.env, &account::Slot::Active, app_running)
            .await
            .map_err(failed_)?;
    }
    Ok((app.id, env))
}

/// Why a take-in was refused: another environment of the account has the
/// server or the line, or this one has another server in use; any other
/// refusal as it came. The cause alone: the caller says what became of the
/// move.
pub(super) fn taken_elsewhere(e: &WorkerError, env: &str) -> CliError {
    match e {
        WorkerError::Refused(r) if r.code == Some(AccountCode::AlreadyAttached) => {
            failed(t!("worker_move.attached_elsewhere_why"))
                .hint(t!("worker_move.attached_elsewhere_hint"))
        }
        WorkerError::Refused(r) if r.code == Some(AccountCode::SlotOccupied) => {
            failed(t!("worker_move.env_differs_why", env)).hint(t!("worker_move.env_differs_hint"))
        }
        other => account_failed(other),
    }
}

/// A line the account does not take into an environment (a Bundle's part)
/// said so, with its product id; any other refusal as [`taken_elsewhere`]
/// says it.
pub(super) fn line_refused(e: &WorkerError, plan: &Plan, id: u64) -> CliError {
    let env = plan.env.as_str();
    match e {
        // Not this account's, or no longer: most often ended, as a line run
        // out of credit is. Taken off erpc.toml's record, the rest moves.
        WorkerError::Refused(r) if r.code == Some(AccountCode::ResourceNotFound) => {
            failed(t!("worker_move.line_not_found", env, id)).hint(t!(
                "worker_move.line_not_found_hint",
                id,
                scope = plan.scope.as_str()
            ))
        }
        WorkerError::Refused(r) if r.code == Some(AccountCode::NotAdoptable) => {
            let reason = r.reason().unwrap_or_default();
            let message = if reason == "bundle_part" {
                t!("worker_move.bundle_part", env, id)
            } else if reason.is_empty() {
                t!("worker_move.not_adoptable_unsaid", env, id)
            } else {
                t!(
                    "worker_move.not_adoptable",
                    env,
                    id,
                    reason = crate::storage::clean(&reason)
                )
            };
            failed(message).hint(t!("worker_move.not_adoptable_hint", id))
        }
        other => taken_elsewhere(other, env),
    }
}

/// `erpc worker move --to account`.
pub(crate) async fn run(json: bool, app: &App, yes: bool) -> Result<(Value, String), CliError> {
    let (path, file) = crate::worker::load(&app.dir)?;
    let in_file = crate::worker::env_of(&file, app)?.clone();
    if in_file.account {
        let text = t!("worker_move.already", env = app.env.as_str());
        return Ok((json!({ "moved": false, "already": true }), text));
    }
    // An environment whose facts a 1Password item keeps is read by every
    // checkout that reads the item; moving it would need the item to say so
    // to all of them, which it does not yet.
    if in_file.inventory.is_some() {
        return Err(failed(t!("worker_move.in_item", env = app.env.as_str())));
    }
    // No server at all: deployed first, then moved.
    if in_file.resource.is_none() && in_file.host.is_none() {
        return Err(failed(t!("worker_move.no_server", env = app.env.as_str()))
            .hint(t!("worker_move.not_ready_hint", scope = app.scope())));
    }
    // A server not set up yet (no address or no host key in erpc.toml):
    // once moved, nothing could finish it, since a deploy there takes no
    // address. Deployed first, then moved.
    if (in_file.resource.is_some() || in_file.host.is_some())
        && (in_file.host.is_none() || in_file.host_key.is_none())
    {
        return Err(failed(t!("worker_move.not_ready", env = app.env.as_str()))
            .hint(t!("worker_move.not_ready_hint", scope = app.scope())));
    }
    // More settings or secret settings than the account keeps the names of:
    // once moved, no deploy could go through.
    let max = crate::worker::deploy_account::NAMES_MAX;
    if file.vars.len() > max || file.secrets.len() > max {
        return Err(failed(t!(
            "worker_move.too_many",
            env = app.env.as_str(),
            max
        )));
    }
    // A backup's keys would go into the account's record, and the account's
    // delete would drop them without revoking them: not moved yet.
    if in_file.backup.is_some() {
        return Err(failed(t!("worker_move.backup", env = app.env.as_str()))
            .hint(t!("worker_move.backup_hint", scope = app.scope())));
    }
    // A UDP Forwarding line pointed at no server: a deploy here points it
    // first.
    if let Some(line) = unpointed_udp(&in_file) {
        return Err(failed(unpointed_said(&app.env, line))
            .hint(t!("worker_move.udp_hint", scope = app.scope())));
    }
    // One whose port is SSH's or the app's own: once moved, every deploy
    // would be refused for it, and erpc could not change its port there.
    udp_port_free(app, &file, &in_file)?;
    let mut plan = plan(&file, &app.env, &in_file)?;
    plan.scope = app.scope();
    ask(app, &plan, yes, json)?;
    let signed = kept::Signed::open().await?;
    let pins = kept::pins_path().map_err(failed)?;
    // Whether the app runs on the server now, from its agent: read once the
    // account is known to let this sign-in end what it will run on.
    let running = || {
        if plan.server.is_some() && in_file.host.is_some() {
            let (_, id, session) = crate::worker::remote::reach(app, None)?;
            let answer = crate::worker::remote::ctl_ok(&session, &id, Verb::Status, None)
                .map_err(|e| failed(t!("worker_move.state_unread", error = e.message)))?;
            Ok(runs(answer["agent"]["state"].as_str()))
        } else {
            Ok(false)
        }
    };
    let file = Read {
        path: &path,
        read: &file,
    };
    let mut asking = PriceAsk {
        yes,
        confirm: Box::new(crate::node::common::confirm),
    };
    run_with(app, &plan, file, (&signed, &pins), (running, &mut asking)).await
}
