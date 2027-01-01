// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::pricing::{PriceAsk, take_in};
use super::{
    Account, Anchor, App, CliError, Code, Env, EnvDetail, Manifest, Plan, Value, failed, json,
    kept, probe,
};

/// erpc.toml as the move read it, and where it is.
pub(super) struct Read<'a> {
    pub(super) path: &'a std::path::Path,
    pub(super) read: &'a Manifest,
}

/// The move once agreed to, through the signed-in `api` and this machine's
/// pins at `pins`: the account is asked first whether it lets this sign-in
/// end what the environment will run on, then `running` says whether the
/// app runs on the server, then the account is written, its record checked
/// as the commands after the move read it, erpc.toml changed, and then this
/// machine's own record pinned. A stop after the account was written to is
/// said as a move that stopped part way; a pin that could not be written,
/// on stderr, under `--json` too.
pub(super) async fn run_with(
    app: &App,
    plan: &Plan,
    file: Read<'_>,
    (api, pins): (&impl Account, &std::path::Path),
    (running, asking): (impl FnOnce() -> Result<bool, CliError>, &mut PriceAsk<'_>),
) -> Result<(Value, String), CliError> {
    // Nothing is reached before the account is known to let this sign-in
    // end what the environment will run on there.
    probe(api, plan).await?;
    let app_running = running().map_err(|e| not_moved(&plan.env, e))?;
    let (app_id, detail) = take_in(api, plan, app_running, asking).await?;
    let after = |e: CliError| part_way(&plan.env, e, true);
    // The record is read as the commands that work on a moved environment
    // read it: what they would refuse is not moved into. Their hints are
    // for a moved environment, which this is not.
    works_once_moved(app, &detail, file.read.run.port)
        .map_err(|e| part_way(&plan.env, e, false))?;
    let own = trusted(&app_id, plan, &detail).map_err(after)?;
    let uid = api.uid().await.map_err(after)?;
    // erpc.toml first, then what this machine trusts: a stop at erpc.toml
    // leaves nothing pinned, and a pin that could not be written leaves
    // nothing trusted unasked: the next command asks, or stops while the
    // record cannot be read.
    finish(file.path, app, file.read).map_err(after)?;
    let key = kept::pin_key(&uid, &plan.name, &app.env);
    // Said on stderr under `--json` too, as the note before the yes is: a
    // script is told that nothing is trusted here yet.
    let say = crate::node::common::Say { quiet: false };
    if let Err(error) = kept::pin(pins, &key, &own) {
        say.line(&format!(
            "warning: {}",
            t!("worker_move.not_pinned", env = app.env.as_str(), error)
        ));
    } else if let Err(error) = kept::see_app(pins, &key, &plan.facts.firewall.app_allow) {
        // The app's list on the server is the one this machine moved, not
        // what the account answered: the next deploy says any change made
        // meanwhile.
        say.line(&format!(
            "warning: {}",
            t!("worker_deploy_account.seen_not_updated", error)
        ));
    }
    let answer = json!({
        "moved": true,
        "env": app.env,
        "server": plan.server.is_some(),
        "lines": plan.lines.len(),
        "appRunning": app_running,
        "account": kept::account_json(&detail),
    });
    let mut text = vec![moved_said(plan)];
    text.extend(kept::account_said(&detail));
    Ok((answer, text.join("\n")))
}

/// Whether the commands that work on a moved environment take `detail` as
/// it is: its server reached, its record carried by a deploy, its lines
/// handed to the app as a deploy hands them, `run_port` being `run.port`
/// of erpc.toml ([`crate::worker::deploy_account::handed_lines`]).
pub(super) fn works_once_moved(
    app: &App,
    detail: &EnvDetail,
    run_port: Option<u16>,
) -> Result<(), CliError> {
    crate::worker::account::reachable(app, detail, None)?;
    crate::worker::deploy_account::refuse_record(app, detail)?;
    crate::worker::deploy_account::handed_lines(app, detail, run_port)?;
    Ok(())
}

/// `e`, the cause of a stop after the account was written to, said as a
/// move that stopped part way: erpc.toml is as it was. `keep_hint`: whether
/// `e`'s own hint holds for an environment that is not moved; else the
/// move's own is said.
pub(super) fn part_way(env: &str, e: CliError, keep_hint: bool) -> CliError {
    let message = t!("worker_move.part_way", env, why = e.message);
    let hint = match e.hint {
        Some(hint) if keep_hint => hint,
        _ => t!("worker_move.part_way_hint"),
    };
    CliError::new(e.code, message).hint(hint)
}

/// `e`, the cause of a stop before anything was written, said as a move
/// that did not happen.
pub(super) fn not_moved(env: &str, e: CliError) -> CliError {
    let message = t!("worker_move.not_moved", env, why = e.message);
    match e.hint {
        Some(hint) => CliError::new(e.code, message).hint(hint),
        None => CliError::new(e.code, message),
    }
}

/// What this machine trusts of the environment once it is moved: its own
/// record, not what the account answered. The two must reach the server
/// the same way, or nothing is trusted and erpc.toml is left as it was.
pub(super) fn trusted(app_id: &str, plan: &Plan, detail: &EnvDetail) -> Result<Anchor, CliError> {
    // The server in use is the one this move took in, by the id the
    // account answered with for it.
    let own = Anchor::of_facts(app_id, &plan.facts, Anchor::of(app_id, detail).server);
    if Anchor::of(app_id, detail) == own {
        Ok(own)
    } else {
        Err(failed(t!(
            "worker_move.changed_meanwhile",
            env = plan.env.as_str()
        )))
    }
}

/// What the move took in: its server, if it had one, and its lines.
pub(super) fn taken_said(plan: &Plan) -> String {
    let lines = plan.lines.len();
    if plan.server.is_some() {
        tn!("worker_move.with_server", lines)
    } else {
        tn!("worker_move.without_server", lines)
    }
}

pub(super) fn moved_said(plan: &Plan) -> String {
    t!(
        "worker_move.moved",
        env = plan.env.as_str(),
        taken = taken_said(plan)
    )
}

/// The question asked before the move: what it takes in, then what does
/// not work on the environment once moved.
pub(super) fn question(app: &App, plan: &Plan) -> String {
    format!(
        "{} {}",
        t!(
            "worker_move.question",
            env = app.env.as_str(),
            taken = taken_said(plan)
        ),
        loses()
    )
}

/// What changes once the environment is moved, by part: what the person
/// is told before the one-way yes, at a terminal after the question and
/// under `--yes` on stderr. The first says it is one way; each of the
/// others is one of the groups of docs/worker.md's "What changes once
/// moved", which lists more.
pub(super) fn loses() -> String {
    loses_parts().map(|(_, text)| text).join(" ")
}

/// The parts of [`loses`], each by its catalog key.
pub(super) fn loses_parts() -> [(&'static str, String); 8] {
    [
        ("worker_move.loses_oneway", t!("worker_move.loses_oneway")),
        ("worker_move.loses_access", t!("worker_move.loses_access")),
        (
            "worker_move.loses_commands",
            t!("worker_move.loses_commands"),
        ),
        ("worker_move.loses_deploy", t!("worker_move.loses_deploy")),
        ("worker_move.loses_delete", t!("worker_move.loses_delete")),
        ("worker_move.loses_bundle", t!("worker_move.loses_bundle")),
        ("worker_move.loses_others", t!("worker_move.loses_others")),
        ("worker_move.loses_more", t!("worker_move.loses_more")),
    ]
}

/// Asks before the move, which cannot be undone: at a terminal, unless
/// `yes`; with nobody to ask and no `yes`, refused.
pub(super) fn ask(app: &App, plan: &Plan, yes: bool, json: bool) -> Result<(), CliError> {
    // What stops working once moved is said before the move, under --yes
    // too: on stderr, as the move starts.
    if yes {
        crate::node::common::Say { quiet: false }.line(&format!("note: {}", loses()));
        return Ok(());
    }
    if !crate::account::session::has_terminal() || json {
        return Err(CliError::new(
            Code::NeedsTerminal,
            t!("worker_move.needs_yes", env = app.env.as_str()),
        )
        .hint(t!("worker_move.needs_yes_hint", scope = app.scope())));
    }
    if crate::node::common::confirm(&question(app, plan)).map_err(failed)? {
        Ok(())
    } else {
        Err(CliError::new(Code::Declined, t!("worker_move.declined")))
    }
}

/// The last step: `erpc.toml` keeps only `account = true` for the
/// environment (plus any per-environment `[env.<name>.access]` override,
/// which is saved to the account record at the next operator `deploy`).
/// Read again first: changed in any way since the move read it as `read`
/// (a deploy, a firewall rule, the wallet), it is left as it is, and the
/// move is run again.
pub(super) fn finish(path: &std::path::Path, app: &App, read: &Manifest) -> Result<(), CliError> {
    let now = Manifest::load(path).map_err(|e| failed(e.to_string()))?;
    if now != *read {
        return Err(failed(t!(
            "worker_move.file_changed",
            env = app.env.as_str()
        )));
    }
    let record = crate::worker::EnvRecord {
        path,
        app: &now.name,
        env: &app.env,
    };
    let access = now.env.get(&app.env).and_then(|e| e.access.clone());
    record
        .save(
            &Env {
                account: true,
                access,
                ..Env::default()
            },
            None,
        )
        .map_err(failed)
}
