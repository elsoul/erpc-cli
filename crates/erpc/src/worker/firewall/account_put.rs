// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::account_lists::{Stops, Unread, account_lists_usable, once_each, port_arg};
use super::account_write::{
    Change, app_changes_of, apply_account, raw_left, still_as_read, write_lists,
};
use super::decide::udp_line;
use super::sync_ops::Synced;
use super::toml_view::{listed, plan};
use super::{
    App, CliError, Env, IpAddr, Manifest, Outcome, Port, Say, Server, UnitId, Value, failed, json,
    kept,
};

/// The account's lists as it keeps them, each entry shown safe, and what
/// erpc does not read of them.
pub(super) fn account_lists_json(record: &erpc_api::worker::EnvDetail) -> Value {
    let shown = |list: &[String]| -> Vec<String> { list.iter().map(|e| kept::shown(e)).collect() };
    json!({
        "ssh_allow": shown(&record.facts.firewall.ssh_allow),
        "app_allow": shown(&record.facts.firewall.app_allow),
    })
}

/// What `erpc worker firewall list --json` answers for an environment kept
/// in the account, `shown` what the server has.
pub(super) fn list_json(
    (m, app, held, pins): (&Manifest, &App, &kept::Kept, &std::path::Path),
    shown: &Value,
) -> Value {
    let record = &held.record;
    let unread = Unread::of(record);
    let clean = |list: &[String]| -> Vec<String> { list.iter().map(|e| kept::shown(e)).collect() };
    let env = crate::worker::env_of(m, app).ok();
    let stopped = env
        .and_then(|env| account_lists_usable(m, env, &unread, &app.scope()).err())
        .map(|e| e.message);
    json!({
        "account": account_lists_json(record),
        "unread": { "ssh_allow": clean(&unread.ssh), "app_allow": clean(&unread.app) },
        "app_allow_changed": app_changes_of(held, pins, app),
        "stopped": stopped,
        "run_port": m.run.port,
        "waf_port": m.waf.as_ref().map(|waf| waf.port),
        // The UDP Forwarding line's port and who sends to it, as the
        // account's record has them ([`with_udp_line`]).
        "udp": env.and_then(udp_line).map(|(line, port)| {
            json!({ "port": port, "sources": line.sources })
        }),
        "waf_rules": crate::worker::waf::rules_named(m, &app.env, &shown["waf"]),
        "server": shown,
    })
}

/// `erpc worker firewall list` of an environment kept in the account, with
/// the server reached through `reach`: the account's lists as it keeps
/// them, what erpc does not read of them, what the server has, what
/// changed in the app's list since this machine put it there, and, as a
/// warning, what would stop a change.
pub(super) fn list_in<S: Server>(
    json: bool,
    app: &App,
    held: &kept::Kept,
    pins: &std::path::Path,
    reach: impl FnOnce(&Env) -> Result<(S, Option<IpAddr>), CliError>,
) -> Result<Outcome, CliError> {
    let m = &held.manifest;
    let env = crate::worker::env_of(m, app)?.clone();
    let unread = Unread::of(&held.record);
    let (server, _) = reach(&env)?;
    let shown = server.shown()?;
    if json {
        crate::print_json(&list_json((m, app, held, pins), &shown));
        return Ok(Outcome::Done(String::new()));
    }
    let host = env.host.clone().unwrap_or_default();
    let mut lines = vec![listed(m, &app.env, &host, &shown, &app.scope())];
    lines.extend(app_changes_of(held, pins, app));
    let (_, twice) = once_each(&env);
    lines.extend(twice);
    if let Err(e) = account_lists_usable(m, &env, &unread, &app.scope()) {
        lines.push(format!("warning: {}", e.message));
        if let Some(hint) = e.hint {
            lines.push(format!("hint: {hint}"));
        }
    }
    Ok(Outcome::Done(crate::cli::ui::decorate(
        &lines.join("\n"),
        "🛡️",
    )))
}

/// How `allow`, `deny` and `sync` of an environment kept in the account go
/// on: `--json`, the yes, the server, and this machine's pins.
pub(crate) struct Going<'a, S, F, R> {
    /// `--json`.
    pub(crate) json: bool,
    /// Asks to go ahead (`go_ahead`, which `--yes` answers).
    pub(crate) go_ahead: F,
    /// Reaches the server the lists are put on.
    pub(crate) reach: R,
    /// This machine's pins.
    pub(crate) pins: std::path::PathBuf,
    /// Where progress is said.
    pub(crate) say: &'a Say,
    pub(super) _server: core::marker::PhantomData<S>,
}

impl<'a, S, F, R> Going<'a, S, F, R>
where
    S: Server,
    F: FnOnce() -> Result<(), CliError>,
    R: FnOnce(&Env) -> Result<(S, Option<IpAddr>), CliError>,
{
    pub(crate) const fn new(
        json: bool,
        go_ahead: F,
        reach: R,
        pins: std::path::PathBuf,
        say: &'a Say,
    ) -> Self {
        Self {
            json,
            go_ahead,
            reach,
            pins,
            say,
            _server: core::marker::PhantomData,
        }
    }
}

/// Says what changed in the app's list since this machine put it on the
/// server: on stderr, under `--json` too, before anything is asked or
/// done.
pub(super) fn say_app_changes(held: &kept::Kept, pins: &std::path::Path, app: &App) {
    if let Some(line) = app_changes_of(held, pins, app) {
        Say { quiet: false }.line(&line);
    }
}

/// The lists of `env` as erpc puts them for an environment kept in the
/// account, checked, said and agreed to; then the record read again, the
/// server, and the account's record.
pub(super) async fn put_account<S, F, R>(
    api: &impl kept::Account,
    held: &kept::Kept,
    app: &App,
    env: &Env,
    unread: &Unread,
    going: Going<'_, S, F, R>,
) -> Result<(UnitId, Synced), CliError>
where
    S: Server,
    F: FnOnce() -> Result<(), CliError>,
    R: FnOnce(&Env) -> Result<(S, Option<IpAddr>), CliError>,
{
    let m = &held.manifest;
    let id = UnitId::new(&m.unit_id(&app.env)).map_err(failed)?;
    let scope = app.scope();
    let (env, twice) = once_each(env);
    account_lists_usable(m, &env, unread, &scope)?;
    say_app_changes(held, &going.pins, app);
    for line in twice {
        going.say.line(&line);
    }
    going.say.line(&t!("worker_firewall.will_be"));
    for line in plan(&env, m) {
        going.say.line(&line);
    }
    (going.go_ahead)()?;
    still_as_read(api, held, app).await?;
    let (server, me) = (going.reach)(&env)?;
    let synced = apply_account(&server, me, api, (held, &going.pins), app, &env, going.say).await?;
    Ok((id, synced))
}

/// A `deny` that only takes entries off while something still stops the
/// lists (`stopped`): written to the account's record alone, each entry
/// left as the account had it, the server's firewall not changed. It ends
/// with a failure that says so and what still stops them, as a held port
/// does, for a script to tell.
#[allow(
    clippy::too_many_arguments,
    reason = "the change, what is left of it, and how it goes on"
)]
pub(super) async fn repair_account<S, F, R>(
    api: &impl kept::Account,
    held: &kept::Kept,
    app: &App,
    change: Change<'_>,
    (env, left): (&Env, &Unread),
    stopped: &Stops,
    going: Going<'_, S, F, R>,
) -> Result<Outcome, CliError>
where
    S: Server,
    F: FnOnce() -> Result<(), CliError>,
    R: FnOnce(&Env) -> Result<(S, Option<IpAddr>), CliError>,
{
    let scope = app.scope();
    let raw = &held.record.facts.firewall;
    let (ssh, app_allow) = match change.to {
        Port::Ssh => (
            raw_left(&raw.ssh_allow, &left.ssh, &env.firewall.ssh_allow),
            raw.app_allow.clone(),
        ),
        Port::App => (
            raw.ssh_allow.clone(),
            raw_left(&raw.app_allow, &left.app, &env.firewall.app_allow),
        ),
    };
    let (before, after) = match change.to {
        Port::Ssh => (&raw.ssh_allow, &ssh),
        Port::App => (&raw.app_allow, &app_allow),
    };
    let removed: Vec<String> = before
        .iter()
        .filter(|e| !after.contains(e))
        .map(|e| kept::shown(e))
        .collect();
    let problems = stopped.said.join(&t!("worker_firewall.stop_sep"));
    let what = match change.to {
        Port::Ssh => t!("worker_firewall.list_ssh"),
        Port::App => t!("worker_firewall.list_app"),
    };
    say_app_changes(held, &going.pins, app);
    going.say.line(&t!(
        "worker_firewall.repair_plan",
        what = what.as_str(),
        removed = removed.join(", "),
        problems = problems.as_str()
    ));
    (going.go_ahead)()?;
    still_as_read(api, held, app).await?;
    let again = format!(
        "erpc worker firewall deny --to {} {}{scope}",
        port_arg(change.to),
        change
            .addresses
            .iter()
            .map(|a| crate::worker::shell_word(a.trim()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    write_lists(
        api,
        (held, &going.pins),
        app,
        (&ssh, &app_allow),
        Some(&again),
    )
    .await?;
    Err(failed(t!(
        "worker_firewall.repaired",
        what = what.as_str(),
        removed = removed.join(", "),
        problems,
        scope = scope.as_str()
    ))
    .hint(stopped.hint(&scope))
    .details(json!({
        "changed": true,
        "account_only": true,
        "removed": removed,
        "stopped_by": { "ssh_allow": stopped.ssh, "app_allow": stopped.app },
    })))
}
