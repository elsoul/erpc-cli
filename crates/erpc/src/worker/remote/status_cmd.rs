// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_prompts::unreached;
use super::{
    App, CliError, Env, Kept, Manifest, Outcome, RemoteCommand, Say, Session, UnitId, Value, Verb,
    ctl, failed, json, load_env, open, target,
};

/// The app and environment, the worker's id, and a session to its server.
pub(crate) fn reach(
    app: &App,
    kept: Option<&Kept>,
) -> Result<(Manifest, UnitId, Session), CliError> {
    reach_with(app, kept, |app, env| open(&target(app, env)?))
}

/// [`reach`], with `connect` opening the session to the server of the
/// environment it is given. An environment kept in the account (`kept`)
/// is the account's, and `erpc.toml` is not read for it.
pub(super) fn reach_with<S>(
    app: &App,
    kept: Option<&Kept>,
    connect: impl FnOnce(&App, &Env) -> Result<S, CliError>,
) -> Result<(Manifest, UnitId, S), CliError> {
    let m = match kept {
        Some(kept) => kept.manifest.clone(),
        None => load_env(app)?.1,
    };
    let env = crate::worker::env_of(&m, app)?;
    let id = UnitId::new(&m.unit_id(&app.env)).map_err(failed)?;
    let session = connect(app, env)?;
    Ok((m, id, session))
}

/// One command run on a server, given what it reads on its standard
/// input, and what it printed: through an SSH session there, or a test's
/// stand-in.
pub(super) trait Runs {
    fn run_given(&self, command: &RemoteCommand, input: &[u8]) -> Result<Vec<u8>, CliError>;
}

impl Runs for Session {
    fn run_given(&self, command: &RemoteCommand, input: &[u8]) -> Result<Vec<u8>, CliError> {
        self.run(command, Some(input))
            .map(|out| out.stdout)
            .map_err(|e| failed(e.to_string()))
    }
}

pub(crate) fn done(json: bool, answer: &Value, text: String) -> Outcome {
    if json {
        crate::print_json(answer);
        Outcome::Done(String::new())
    } else {
        // At a terminal: the worker's state as a mark when the answer
        // carries one, else ✅.
        let state = answer["status"]["state"]
            .as_str()
            .or_else(|| answer["agent"]["state"].as_str());
        let mark = state.map_or("✅", crate::cli::ui::state_mark);
        Outcome::Done(if crate::cli::ui::stdout_drawn() {
            crate::cli::ui::decorate(&text, mark)
        } else {
            text
        })
    }
}

/// Seconds as a person reads a duration: `3d 4h`, `2h 05m`, `12m 05s`, `45s`.
pub(super) fn humane(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86_400,
        secs % 86_400 / 3_600,
        secs % 3_600 / 60,
        secs % 60,
    );
    match (d, h, m) {
        (d, h, _) if d > 0 => format!("{d}d {h}h"),
        (_, h, m) if h > 0 => format!("{h}h {m:02}m"),
        (_, _, m) if m > 0 => format!("{m}m {s:02}s"),
        _ => format!("{s}s"),
    }
}

/// A one-line summary of the agent's status.
pub(super) fn describe(agent: &Value) -> String {
    let state = agent["state"]
        .as_str()
        .map_or_else(|| t!("worker_remote.describe.unknown"), str::to_owned);
    let mut parts = vec![state];
    if let Some(r) = agent["release"].as_str() {
        parts.push(t!("worker_remote.describe.release", release = r));
    }
    if let Some(pid) = agent["pid"].as_u64() {
        parts.push(t!("worker_remote.describe.pid", pid));
    }
    if let Some(up) = agent["up_secs"].as_u64() {
        parts.push(t!("worker_remote.describe.up", time = humane(up)));
    }
    if let Some(n) = agent["restarts"].as_u64().filter(|n| *n > 0) {
        parts.push(tn!("worker_remote.describe.restarts", n));
    }
    if let Some(e) = agent["last_exit"].as_str() {
        parts.push(t!("worker_remote.describe.last_exit", exit = e));
    }
    if let Some(r) = agent["reason"].as_str() {
        parts.push(format!("({r})"));
    }
    parts.join(", ")
}

/// What the environment pays for by the hour, each in words: its server,
/// then its lines. Empty when nothing on record is hourly.
pub(super) fn hourly_items(env: &Env) -> Vec<String> {
    let mut items = Vec::new();
    if let Some(r) = env
        .resource
        .as_ref()
        .filter(|r| r.hourly && !r.id.is_empty())
    {
        items.push(t!(
            "worker_remote.hourly.server",
            kind = r.kind.as_str(),
            id = r.id
        ));
    }
    for line in env.lines.iter().filter(|l| l.hourly) {
        items.push(t!(
            "worker_remote.hourly.line",
            kind = line.kind.label(),
            id = line.id
        ));
    }
    items
}

/// What keeps being charged after a command that does not end it, and how
/// to end it; none when nothing on record is hourly.
pub(super) fn still_charged_line(env: &Env, scope: &str) -> Option<String> {
    let items = hourly_items(env);
    (!items.is_empty()).then(|| {
        t!(
            "worker_remote.hourly.still_charged",
            items = items.join(", "),
            scope
        )
    })
}

/// What the status says of what the environment pays for by the hour: the
/// account's own list when it could be read, with a price for each item,
/// else what is on record, which is all erpc knows then.
pub(super) fn hourly_said(
    env: Option<&Env>,
    priced: Option<&crate::worker::charges::Charges>,
    scope: &str,
) -> Option<String> {
    match priced {
        Some(priced) => Some(priced.lines(scope).join("\n  ")),
        None => env.and_then(|e| still_charged_line(e, scope)),
    }
}

/// Before the app is stopped, restarted, rolled back, redeployed or
/// removed: an app that trades with a key may hold positions, which wait
/// while it is down.
pub(crate) fn positions_warning(m: &Manifest, app: &App, say: &Say) {
    if m.wallet.is_some() {
        say.line(&t!("worker_remote.positions.warning", scope = app.scope()));
    }
}

/// `erpc worker status`.
pub(crate) async fn status(json: bool, app: &App) -> Outcome {
    let run = async || -> Result<Outcome, CliError> {
        let (_, m) = crate::worker::load(&app.dir)?;
        if crate::worker::account::kept_there(&m, &app.env) {
            let (answer, text) = crate::worker::account::status(json, app, &m).await?;
            return Ok(done(json, &answer, text));
        }
        let (m, id, session) = reach(app, None)?;
        let (answer, text) = status_from(&m, app, |verb| ctl(&session, &id, verb, None)).await?;
        Ok(done(json, &answer, text))
    };
    run()
        .await
        .map_err(|e| unreached(app, e))
        .unwrap_or_else(Into::into)
}

/// What `status` does once the worker's server is reached: `ask` runs the
/// agent's `ctl` there and gives its answer. The agent is asked its
/// status; the answer gets what the environment pays for by the hour, and
/// is said ([`status_said`]). Returns the answer, as `--json` prints it,
/// and the text.
pub(super) async fn status_from(
    m: &Manifest,
    app: &App,
    ask: impl FnOnce(Verb) -> Result<Value, CliError>,
) -> Result<(Value, String), CliError> {
    let mut answer = ask(Verb::Status)?;
    let env = m.env.get(&app.env);
    let host = env.and_then(|e| e.host.clone()).unwrap_or_default();
    // What the environment pays for by the hour, beside what the agent
    // says: the server and the lines on record.
    if let Some(env) = env {
        answer["hourly"] = json!({
            "server": env.resource.as_ref().filter(|r| r.hourly),
            "lines": env.lines.iter().filter(|l| l.hourly).collect::<Vec<_>>(),
        });
    }
    // What each of them costs now is the account's to say; without
    // it (not signed in, user-api away), what is on record.
    let priced = match env {
        Some(env) => crate::worker::charges::read(env).await,
        None => None,
    };
    if let Some(priced) = &priced {
        answer["hourly"]["charged"] = priced.json();
    }
    let charged = hourly_said(env, priced.as_ref(), &app.scope());
    let text = status_said(m, &app.env, &host, &mut answer, charged, &app.scope());
    Ok((answer, text))
}

/// What `erpc worker status` says of `m`'s environment `env_name` on
/// `host`, from the agent's `answer`: how the worker is and which
/// releases it has; then its WAF, as the agent reports it (`waf` in the
/// answer, which `--json` carries as it is), where it listens, since when
/// and what it has counted, and whether the rules it runs are erpc.toml's
/// ([`crate::worker::waf::status_lines`]); then `charged`, what it is
/// charged for by the hour. The answer gets `waf_rules` for `--json`
/// ([`crate::worker::waf::rules_named`]).
pub(crate) fn status_said(
    m: &Manifest,
    env_name: &str,
    host: &str,
    answer: &mut Value,
    charged: Option<String>,
    scope: &str,
) -> String {
    let none = || t!("worker_remote.status.none");
    let mut text = format!(
        "{}\n  {}",
        t!(
            "worker_remote.status.title",
            worker = m.unit_id(env_name),
            host,
            agent = answer["agent"].as_object().map_or_else(
                || t!(
                    "worker_remote.status.no_answer",
                    error = answer["error"].as_str().unwrap_or("")
                ),
                |_| describe(&answer["agent"])
            )
        ),
        tn!(
            "worker_remote.status.releases",
            answer["releases"].as_u64().unwrap_or(0),
            current = answer["current"].as_str().map_or_else(none, str::to_owned),
            previous = answer["previous"].as_str().map_or_else(none, str::to_owned)
        ),
    );
    for line in crate::worker::waf::status_lines(m, env_name, &answer["waf"], scope) {
        text.push_str("\n  ");
        text.push_str(&line);
    }
    answer["waf_rules"] = crate::worker::waf::rules_named(m, env_name, &answer["waf"]);
    if let Some(charged) = charged {
        text.push_str("\n  ");
        text.push_str(&charged);
    }
    text
}
