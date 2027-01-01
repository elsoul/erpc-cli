// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::env_view::{account_json, account_said, kind_label, reachable};
use super::pins::{pin_key, pinned, trust};
use super::signed_account::{facts_env, read};
use super::signed_client::Signed;
use super::trait_def::Account;
use super::*;

/// Whether the account names a server in use for the environment: one it
/// records the app's state for. A server of the person's own, which the
/// account knows only by its address, has none.
pub(crate) fn has_server_in_use(record: &EnvDetail) -> bool {
    record
        .servers
        .iter()
        .any(|s| s.slot == account::Slot::Active)
}

/// Whether the account's record says the app runs on the server in use.
pub(crate) fn says_running(record: &EnvDetail) -> bool {
    record
        .servers
        .iter()
        .any(|s| s.slot == account::Slot::Active && s.app_running)
}

/// What the environment kept in the account pays for by the hour, said
/// when the app is stopped: stopping ends none of it.
pub(crate) fn still_charged(record: &EnvDetail, scope: &str) -> Option<String> {
    // What is gone from the account, or cancelled, is ended, and charges
    // nothing more.
    let live =
        |state: &account::State| *state != account::State::Gone && state.as_str() != "cancelled";
    let mut items: Vec<String> = Vec::new();
    // A server is billed while it is active (or suspended for credit).
    let billed =
        |state: &account::State| *state == account::State::Active || state.as_str() == "suspended";
    if record.servers.iter().any(|s| s.hourly && billed(&s.state)) {
        items.push(t!("worker_account.charged_server"));
    }
    for line in record.lines.iter().filter(|l| l.hourly && live(&l.state)) {
        items.push(t!(
            "worker_account.charged_line",
            kind = kind_label(&line.kind)
        ));
    }
    (!items.is_empty()).then(|| {
        let items = items.join(&t!("worker_account.list_sep"));
        // With no server of the account's in use, the delete asks at a
        // terminal only (it may be a server of the person's own): the
        // dashboard ends a line there too.
        if has_server_in_use(record) {
            t!("worker_account.still_charged", items, scope)
        } else {
            t!("worker_account.still_charged_lines", items, scope)
        }
    })
}

/// What `status` does with an environment kept in the account, once the
/// account's record is read.
pub(crate) enum StatusPlan {
    /// The record alone, with why the server is not reached.
    Alone {
        /// The answer for `--json`.
        answer: Value,
        /// The text.
        text: String,
    },
    /// Reach the server, trusted as pinned, and say the record after it.
    Reach {
        /// The answer for `--json`, the record in it.
        answer: Value,
        /// The record, said.
        kept: Vec<String>,
        /// The server's address.
        host: String,
        /// The server facts to reach it with.
        env: Box<Env>,
    },
}

/// [`status`]'s decision: the record read, then [`reachable`] (the same
/// decision every command that reaches the server makes), and the server
/// trusted only when it is to be reached. A record not reached is shown
/// alone, nobody is asked, and the pin is left as it is.
pub(crate) async fn status_plan(
    api: &impl Account,
    app: &App,
    m: &Manifest,
    pins: &Path,
    terminal: bool,
    ask: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<StatusPlan, CliError> {
    let uid = api.uid().await?;
    let (app_id, env) = read(api, app, &m.name).await?;
    let kept = account_said(&env);
    let answer = json!({ "account": account_json(&env) });
    let key = pin_key(&uid, &m.name, &app.env);
    let before = pinned(pins, &key).map_err(|e| CliError::new(Code::Failed, e))?;
    if let Err(why) = reachable(app, &env, before.as_ref()) {
        let text = format!("{}\n{}", why.message, kept.join("\n"));
        return Ok(StatusPlan::Alone { answer, text });
    }
    let Some(host) = env.facts.host.clone() else {
        return Ok(StatusPlan::Alone {
            answer,
            text: kept.join("\n"),
        });
    };
    trust(
        pins,
        &key,
        (&m.name, app),
        &Anchor::of(&app_id, &env),
        terminal,
        ask,
    )?;
    Ok(StatusPlan::Reach {
        answer,
        kept,
        host,
        env: Box::new(facts_env(&env)),
    })
}

/// `erpc worker status` of an environment kept in the account: the
/// account's record, trusted as pinned, and the worker's own state from its
/// server when it has one.
pub(crate) async fn status(
    json: bool,
    app: &App,
    m: &Manifest,
) -> Result<(Value, String), CliError> {
    let signed = Signed::open().await?;
    let pins = pins_path().map_err(|e| CliError::new(Code::Failed, e))?;
    let plan = status_plan(
        &signed,
        app,
        m,
        &pins,
        crate::account::session::has_terminal() && !json,
        crate::node::common::confirm,
    )
    .await?;
    let (mut answer, kept, host, facts) = match plan {
        StatusPlan::Alone { answer, text } => return Ok((answer, text)),
        StatusPlan::Reach {
            answer,
            kept,
            host,
            env,
        } => (answer, kept, host, env),
    };
    let id = UnitId::new(&m.unit_id(&app.env)).map_err(|e| CliError::new(Code::Failed, e))?;
    let target = crate::worker::remote::target(app, facts.as_ref())?;
    let session = crate::worker::remote::open(&target)?;
    let mut agent = crate::worker::remote::ctl(&session, &id, Verb::Status, None)?;
    let text =
        crate::worker::remote::status_said(m, &app.env, &host, &mut agent, None, &app.scope());
    // The agent's answer, then the account's record over it: an agent
    // that answered with an `account` of its own does not replace it.
    if let (Some(into), Some(from)) = (answer.as_object_mut(), agent.as_object()) {
        for (k, v) in from {
            into.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    Ok((answer, format!("{text}\n{}", kept.join("\n"))))
}
