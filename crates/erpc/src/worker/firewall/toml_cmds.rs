// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::decide::Ask;
use super::report::{report, report_as, reported_change};
use super::sync_ops::sync;
use super::toml_view::{edited, plan, reach};
use super::{
    App, CliError, Env, Manifest, Outcome, Port, Remote, Said, Say, UnitId, controller, failed,
    go_ahead, json, load_env, open, target,
};

/// What `allow` and `deny` say when the list is as asked already: nothing
/// was changed, in erpc.toml or on the server, which is not asked. `env`
/// is the environment as erpc.toml has it.
///
/// Under `--json` the answer is JSON, as every other answer of the two
/// is: `changed` is false, where the answer to a change has it true
/// ([`reported_change`]). What is in force on the server is not in it,
/// since the server was not asked; `erpc_toml` has the lists erpc.toml
/// asks for, as `firewall list` names them, and for an environment kept in
/// the account `account` has the account's lists as it keeps them (put in
/// by the caller, from the record).
pub(super) fn unchanged(
    json: bool,
    worker: &str,
    env: &Env,
    addresses: &[String],
    allow: bool,
    scope: &str,
) -> Said {
    if json {
        let kept_in = if env.account { "account" } else { "erpc_toml" };
        return Said::Json(json!({
            "worker": worker,
            "changed": false,
            kept_in: env.firewall,
        }));
    }
    let (addresses, command) = (
        addresses.join(", "),
        format!("erpc worker firewall sync{scope}"),
    );
    let text = match (allow, env.account) {
        (true, false) => t!("worker_firewall.unchanged.allowed", addresses, command),
        (false, false) => t!("worker_firewall.unchanged.denied", addresses, command),
        (true, true) => t!(
            "worker_firewall.unchanged.allowed_account",
            addresses,
            command
        ),
        (false, true) => t!(
            "worker_firewall.unchanged.denied_account",
            addresses,
            command
        ),
    };
    Said::Text(crate::cli::ui::decorate(&text, "👌"))
}

/// `erpc worker firewall allow|deny`: changes erpc.toml's list, then the server.
///
/// The addresses are looked at before the server is: what is not an
/// address is refused, and a list that is as asked already is answered
/// ([`unchanged`]), without the server's address, its host key or this
/// machine's SSH key, none of which that needs.
pub(crate) fn change(
    json: bool,
    app: &App,
    to: Port,
    addresses: &[String],
    allow: bool,
    yes: bool,
) -> Outcome {
    let say = Say { quiet: json };
    let run = || -> Result<Outcome, CliError> {
        let (path, on_file) = load_env(app)?;
        let env = crate::worker::env_of(&on_file, app)?.clone();
        let id = UnitId::new(&on_file.unit_id(&app.env)).map_err(failed)?;
        let Some(env) = edited(on_file.waf.is_some(), &env, to, addresses, allow)? else {
            let scope = app.scope();
            return Ok(unchanged(json, id.as_str(), &env, addresses, allow, &scope).done());
        };
        let target = target(app, &env)?;
        // Checked as erpc.toml would be with the change written inline,
        // wherever it is kept.
        let text = std::fs::read_to_string(&path).map_err(|e| failed(e.to_string()))?;
        let inline = Env {
            inventory: None,
            ..env.clone()
        };
        let changed = erpc_worker::edit::set_env(&text, &app.env, &inline).map_err(failed)?;
        let m = Manifest::parse(&changed).map_err(|e| failed(e.to_string()))?;
        say.line(&t!("worker_firewall.will_be"));
        for line in plan(&env, &m) {
            say.line(&line);
        }
        go_ahead(yes, &t!("worker_firewall.nothing_changed"))?;
        let session = open(&target)?;
        let me = controller(&session);
        let server = Remote {
            session: &session,
            target: &target,
            id: &id,
        };
        let scope = app.scope();
        let synced = sync(
            &server,
            &m,
            &app.env,
            &env,
            me,
            Ask::from_record(&scope),
            &say,
        )?;
        // erpc.toml has the change whether or not all of it is in force
        // yet: what is held is what the next deploy applies.
        crate::worker::EnvRecord {
            path: &path,
            app: &m.name,
            env: &app.env,
        }
        .save(&env, None)
        .map_err(failed)?;
        let body = reported_change(id.as_str(), &synced);
        report_as(json, &id, &m, &synced, &app.scope(), body)
    };
    run().unwrap_or_else(Into::into)
}

/// `erpc worker firewall sync`: makes the server's firewall what erpc.toml says.
pub(crate) fn sync_verb(json: bool, app: &App, yes: bool) -> Outcome {
    let say = Say { quiet: json };
    let run = || -> Result<Outcome, CliError> {
        let (_, m, env, target, id) = reach(app)?;
        say.line(&t!("worker_firewall.will_be"));
        for line in plan(&env, &m) {
            say.line(&line);
        }
        go_ahead(yes, &t!("worker_firewall.nothing_changed"))?;
        let session = open(&target)?;
        let me = controller(&session);
        let server = Remote {
            session: &session,
            target: &target,
            id: &id,
        };
        let scope = app.scope();
        let synced = sync(
            &server,
            &m,
            &app.env,
            &env,
            me,
            Ask::from_record(&scope),
            &say,
        )?;
        report(json, &id, &m, &synced, &scope)
    };
    run().unwrap_or_else(Into::into)
}

// ------------------------------------------ kept in the ERPC account
