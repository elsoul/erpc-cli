// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_guards::{
    Removal, delete_prompt, refuse_delete, refuse_unconfirmed, shared_server_stop,
};
use super::delete_prompts::{
    PinLeft, agreed, ended_pins, failure_details, forget_prompt, ids, json_fields,
    server_left_running, unreached_hint, what_was_released, with_pin_left,
};
use super::host_sharing::{app_dir, listed_on_this_machine, must_keep, say_still_charged};
use super::release_exec::{Again, backup_forgotten, left_over, partly_released, release};
use super::release_types::{
    Released, account_view, ends_server, gone_sentence, gone_server, say_released, server_end,
};
use super::status_cmd::{done, positions_warning};
use super::{
    App, CliError, Env, HostKey, Line, Manifest, Outcome, Path, PathBuf, Say, UnitId, Value, Verb,
    ctl_ok, failed, go_ahead, json, load_env, open, target,
};

pub(crate) struct DeleteAsk {
    /// Also end the hourly server and the lines.
    pub(crate) release_server: bool,
    /// Do not reach the server: the operator says the worker no longer
    /// runs there.
    pub(crate) forget: bool,
    /// Lines to take off the record without ending them.
    pub(crate) forget_lines: Vec<String>,
    /// Go ahead without asking.
    pub(crate) yes: bool,
}

pub(super) fn remove_worker_on_host_with(
    env: &Env,
    id: &UnitId,
    ask: &DeleteAsk,
    forgotten: &[Line],
    scope: &str,
    say: &Say,
    remove_remote: impl FnOnce() -> Result<Value, CliError>,
) -> Result<Removal, CliError> {
    match &env.host {
        None => Ok(Removal::NoHost),
        Some(_) if ask.forget => Ok(Removal::Skipped),
        Some(_) => match remove_remote() {
            Ok(answer) => {
                if let Some(error) = answer["waf_error"].as_str() {
                    let unit = erpc_worker::server::waf_unit_name(id.as_str());
                    say.line(&t!("worker_remote.delete.waf_left", error, unit));
                }
                Ok(Removal::Done)
            }
            Err(e) if ask.release_server => {
                say.line(&if ends_server(env) {
                    t!("worker_remote.delete.not_removed_ending", error = e.message)
                } else {
                    t!("worker_remote.delete.not_removed", error = e.message)
                });
                Ok(Removal::Failed(e.message))
            }
            Err(e) => {
                let more = t!(
                    "worker_remote.delete.nothing_removed",
                    hint = unreached_hint(env, forgotten, scope)
                );
                let hint = match e.hint.clone() {
                    Some(h) => format!("{h}; {more}"),
                    None => more,
                };
                Err(e.hint(hint))
            }
        },
    }
}

fn announce_delete_plan(
    m: &Manifest,
    app: &App,
    env: &Env,
    id: &UnitId,
    flags: (bool, bool, Option<&str>),
    forgotten: &[Line],
    say: &Say,
) {
    let (release_server, forget, missing) = flags;
    if env.host.is_some() {
        positions_warning(m, app, say);
    }
    say.line(&delete_prompt(
        env,
        id,
        &app.env,
        release_server,
        (forget, missing),
    ));
    if let Some(asked) = forget_prompt(forgotten) {
        say.line(&asked);
    }
    for start in env.starting.values() {
        let what = crate::worker::vps::purchase_name(start);
        say.line(&t!("worker_remote.delete.start_unanswered", what));
    }
}

/// `erpc worker delete`: the worker off its server, and its environment
/// out of erpc.toml; with `--release-server`, the hourly VPS ended too.
pub(crate) async fn delete(json: bool, app: &App, ask: &DeleteAsk) -> Outcome {
    let release_server = ask.release_server;
    let say = Say { quiet: json };
    let (path, m) = match load_env(app) {
        Ok(found) => found,
        Err(e) => return e.into(),
    };
    let mut env = match m.env(&app.env) {
        Ok(env) => env.clone(),
        Err(e) => return failed(e).into(),
    };
    let id = match UnitId::new(&m.unit_id(&app.env)) {
        Ok(id) => id,
        Err(e) => return failed(e).into(),
    };
    let forgotten = match crate::worker::deploy::take_lines(&mut env, &ask.forget_lines) {
        Ok(lines) => lines,
        Err(e) => return e.into(),
    };
    let scope = app.scope();
    if let Some(e) = refuse_delete(&env, (release_server, ask.forget), &scope) {
        return e.into();
    }
    if let Some(e) = shared_server_stop(
        (release_server, ask.yes),
        &env,
        || listed_on_this_machine(&app_dir(&path), &m, &app.env),
        &scope,
    ) {
        return e.into();
    }
    let seen = account_view(&env, release_server, ask.forget, &say).await;
    if let Some(e) = refuse_unconfirmed(&env, (release_server, ask.forget), &seen, &scope) {
        return e.into();
    }
    let missing = seen.missing_from();
    announce_delete_plan(
        &m,
        app,
        &env,
        &id,
        (release_server, ask.forget, missing),
        &forgotten,
        &say,
    );
    let asking = crate::worker::vps::can_ask(json, crate::account::session::has_terminal());
    let agreed_missing = match agreed(
        missing.zip(env.resource.as_ref()),
        asking,
        |question| crate::node::common::confirm(question).map_err(failed),
        || go_ahead(ask.yes, &t!("worker_remote.delete.refused")),
    ) {
        Ok(account) => account,
        Err(e) => return e.into(),
    };
    let removal = match remove_worker_on_host_with(&env, &id, ask, &forgotten, &scope, &say, || {
        target(app, &env)
            .and_then(|t| open(&t))
            .and_then(|s| ctl_ok(&s, &id, Verb::Remove, None))
    }) {
        Ok(r) => r,
        Err(e) => return e.into(),
    };
    let host_key = env.host_key.as_deref().and_then(|k| HostKey::parse(k).ok());
    let (backup, backup_problem) = if env.backup.is_some() || host_key.is_some() {
        let keys = env.backup.clone();
        let forgotten = crate::worker::backup::forget(&id, host_key.as_ref(), keys.as_ref()).await;
        backup_forgotten(&mut env, forgotten)
    } else {
        (Vec::new(), None)
    };
    for line in &backup {
        say.line(line);
    }
    let released = if release_server {
        release(&env, &say, server_end(agreed_missing, &removal), ask.yes).await
    } else {
        Released {
            server_gone: gone_server(&env, &server_end(agreed_missing, &removal)),
            ..Released::default()
        }
    };
    let settling = Settling {
        app,
        path: &path,
        name: &m.name,
        id: &id,
        env,
        forgotten,
        removal,
        backup: (backup, backup_problem),
        release_server,
        hosts: crate::ai::vps_access::pins_path(),
    };
    match settle(settling, &released, &say).await {
        Ok((answer, text)) => done(json, &answer, text),
        Err(e) => e.into(),
    }
}

/// What a delete has done by the time its release is over, for the rest
/// of it ([`settle`]).
pub(super) struct Settling<'a> {
    pub(super) app: &'a App,
    pub(super) path: &'a Path,
    pub(super) name: &'a str,
    pub(super) id: &'a UnitId,
    pub(super) env: Env,
    pub(super) forgotten: Vec<Line>,
    pub(super) removal: Removal,
    pub(super) backup: (Vec<String>, Option<String>),
    pub(super) release_server: bool,
    pub(super) hosts: Result<PathBuf, String>,
}

async fn format_settled_text(
    target_ctx: (&App, &UnitId, &Env),
    rel_ctx: (&Removal, &Released, bool),
    rewritten: Result<(), String>,
    forgotten: &[Line],
    stayed: Option<&PinLeft>,
) -> String {
    let (app, id, env) = target_ctx;
    let (removal, released, release_server) = rel_ctx;
    let mut text = match (removal, &env.host) {
        (Removal::Done, _) => t!("worker_remote.delete.removed", id = id.as_str()),
        (Removal::Skipped, Some(host)) => {
            t!("worker_remote.delete.skipped", env = app.env, host)
        }
        _ => t!("worker_remote.delete.forgotten", env = app.env),
    };
    if release_server {
        say_released(&mut text, released, ends_server(env));
    } else {
        let env = match &released.server_gone {
            Some(gone) => {
                text.push_str(&gone_sentence(gone));
                Env {
                    resource: None,
                    ..env.clone()
                }
            }
            None => env.clone(),
        };
        let hourly =
            server_left_running(&env, false).is_some() || env.lines.iter().any(|l| l.hourly);
        let charged = if hourly {
            match crate::worker::vps::Api::open().await {
                Ok(api) => crate::worker::vps::charged(&api).await.ok(),
                Err(_) => None,
            }
        } else {
            None
        };
        say_still_charged(&mut text, &env, charged.as_deref());
    }
    match rewritten {
        Ok(()) => {
            if let Some(said) = crate::worker::deploy::say_forgotten(forgotten) {
                text.push('\n');
                text.push_str(&said);
            }
        }
        Err(e) => {
            use core::fmt::Write as _;
            let _ = write!(
                text,
                "\nwarning: {}",
                t!(
                    "worker_remote.delete.still_in_toml",
                    env = app.env,
                    error = e
                )
            );
        }
    }
    if let Some(stayed) = stayed {
        text.push('\n');
        text.push_str(&stayed.said());
    }
    text
}

pub(super) async fn settle(
    s: Settling<'_>,
    released: &Released,
    say: &Say,
) -> Result<(Value, String), CliError> {
    let Settling {
        app,
        path,
        name,
        id,
        env,
        forgotten,
        removal,
        backup: (backup, backup_problem),
        release_server,
        hosts,
    } = s;
    let scope = app.scope();
    let stayed = ended_pins(&env, released)
        .and_then(|e| {
            hosts
                .and_then(|hosts| crate::ai::vps_access::forget_ended_at(&hosts, &e))
                .err()
        })
        .map(|error| PinLeft {
            error,
            host: env.host.clone(),
        });
    let record = crate::worker::EnvRecord {
        path,
        app: name,
        env: &app.env,
    };
    let mut problems = released.failed.clone();
    if let Some(why) = must_keep(&removal, released, env.host.as_deref()) {
        problems.insert(0, why);
    }
    problems.extend(backup_problem);
    if !problems.is_empty() {
        let again = Again {
            release_server,
            scope: &scope,
            env: &app.env,
        };
        let (e, kept) = partly_released(&record, &env, released, &removal, &problems, &again);
        if kept && let Some(said) = crate::worker::deploy::say_forgotten(&forgotten) {
            say.line(&said);
        }
        let left = kept.then(|| left_over(&env, released, &removal));
        let mut details = failure_details(&removal, released, &forgotten, left.as_ref());
        details["hosts_error"] = json!(PinLeft::error(stayed.as_ref()));
        return Err(with_pin_left(e.details(details), stayed.as_ref(), say));
    }
    let rewritten = record.forget(&env);
    let left_running: Vec<&Line> = env
        .lines
        .iter()
        .filter(|l| !release_server || released.kept_ids.contains(&l.id))
        .collect();
    let mut answer = what_was_released(released);
    answer.extend(json_fields(json!({
        "removed": matches!(removal, Removal::Done).then_some(id.as_str()),
        "removal": removal.as_str(),
        "lines_kept": released.kept,
        "lines_forgotten": ids(&forgotten),
        "lines_left_running": left_running,
        "server_left_running": server_left_running(&env, release_server)
            .filter(|_| released.server_gone.is_none()),
        "starts_forgotten": env.starting,
        "backup": backup,
        "erpc_toml": rewritten.is_ok(),
        "hosts_error": PinLeft::error(stayed.as_ref()),
    })));
    let answer = Value::Object(answer);
    let text = format_settled_text(
        (app, id, &env),
        (&removal, released, release_server),
        rewritten,
        &forgotten,
        stayed.as_ref(),
    )
    .await;
    Ok((answer, text))
}
