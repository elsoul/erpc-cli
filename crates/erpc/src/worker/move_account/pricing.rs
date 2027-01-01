// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::adopt_ops::{send_server, taken_elsewhere, written};
use super::run_flow::{not_moved, part_way};
use super::{
    Account, AccountCode, AdoptPrice, Billing, CliError, Code, EnvDetail, Plan, ServerKind,
    WorkerError, account, account_failed, app_is_another, failed, holding, live,
};

/// Whether `env`, as the account keeps it, can be this move's: what it
/// holds is at most the server in use and the lines the move takes in.
/// With other facts than erpc.toml's, it can be one only when it holds
/// nothing yet, or the server in use, which the account is then asked to
/// say is this one.
pub(super) fn can_be_ours(env: &EnvDetail, plan: &Plan) -> bool {
    let (active, servers, lines) = holding(env);
    let holds = active == servers
        && active <= usize::from(plan.server.is_some())
        && lines <= plan.lines.len();
    let empty = servers == 0 && lines == 0;
    // A record a deploy was made to is in use from another checkout: its
    // facts are not written over from this erpc.toml.
    let in_use = env.deployed.is_some() && env.facts != plan.facts;
    holds && !in_use && (env.facts == plan.facts || empty || active == 1)
}

/// Whether `env` holds a server the account reads as gone. [`can_be_ours`]
/// counts the others: those, in any slot, the move would not take in. A
/// gone one is read by the commands that work on a moved environment all
/// the same, so it is not moved into.
pub(super) fn holds_a_gone_server(env: &EnvDetail) -> bool {
    env.servers.iter().any(|s| !live(&s.state))
}

/// What the account has of `plan`'s app and environment, read and decided
/// on before anything is written: refused when it is another app, an
/// environment in an older form, or one that holds what is not this
/// move's.
pub(super) async fn what_is_there(
    api: &impl Account,
    plan: &Plan,
) -> Result<(Option<account::App>, Option<EnvDetail>), CliError> {
    let app = match api.app(&plan.name).await {
        Ok(app) => Some(app),
        Err(WorkerError::Refused(r)) if r.code == Some(AccountCode::WorkerNotFound) => None,
        Err(e) => return Err(not_moved(&plan.env, account_failed(&e))),
    };
    if app.as_ref().is_some_and(|a| app_is_another(a, &plan.app)) {
        return Err(failed(t!(
            "worker_move.app_differs",
            app = plan.name.as_str()
        )));
    }
    let found = match &app {
        None => None,
        Some(_) => match api.env(&plan.name, &plan.env).await {
            Ok(env) => Some(env),
            Err(WorkerError::Refused(r)) if r.code == Some(AccountCode::EnvNotFound) => None,
            Err(e) => return Err(not_moved(&plan.env, account_failed(&e))),
        },
    };
    if let Some(env) = &found {
        // An older form keeps its server and lines where this erpc does
        // not read them: it would look as if it held none.
        if env.facts_format < account::FACTS_FORMAT {
            return Err(failed(t!(
                "worker_account.older_format",
                env = plan.env.as_str()
            )));
        }
        // Every server the record holds that this move does not take in,
        // in any slot and any state, is refused: the commands that work on
        // a moved environment read them all, gone ones included.
        if holds_a_gone_server(env) || !can_be_ours(env, plan) {
            return Err(
                failed(t!("worker_move.env_differs", env = plan.env.as_str()))
                    .hint(t!("worker_move.env_differs_hint")),
            );
        }
    }
    Ok((app, found))
}

/// Writes `plan` to the account, each step one the account answers the
/// same way when it is sent again, so a move stopped half way goes on.
/// Everything is read and decided before anything is written. `app_running`
/// is whether the app runs on the server now. Returns the app's id and the
/// environment as the account then keeps it.
pub(crate) async fn take_in(
    api: &impl Account,
    plan: &Plan,
    app_running: bool,
    asking: &mut PriceAsk<'_>,
) -> Result<(String, EnvDetail), CliError> {
    let (app, found) = what_is_there(api, plan).await?;
    // A server already in the slot in use is sent again first, as the
    // account keeps it, so that the account says whether it is this one
    // (the same answer) or another (a refusal) before anything is written.
    let mut confirmed = None;
    if let (Some(env), Some((kind, id))) = (&found, plan.server)
        && env.servers.iter().any(|s| s.slot == account::Slot::Active)
    {
        // Sent as before, at no price: a server already taken in keeps
        // the price it was taken in at, and another is refused. The price
        // it is charged at is said, as after a take-in.
        let record = api
            .adopt_server(
                &plan.name,
                &plan.env,
                &send_server(env, kind, id, app_running),
            )
            .await
            .map_err(|e| not_moved(&plan.env, taken_elsewhere(&e, &plan.env)))?
            .record;
        say_applied(&server_named(kind, id), &record);
        confirmed = Some(record);
    }
    // From the first write on, whatever stops the move is said, here and
    // only here, as a move that stopped part way.
    written(api, plan, app_running, (app, found, confirmed), asking)
        .await
        .map_err(|e| part_way(&plan.env, e, true))
}

/// What asks the person at the terminal a question, and says their answer.
pub(crate) type Confirming<'a> = Box<dyn FnMut(&str) -> Result<bool, String> + 'a>;

/// Who answers a change in the price of the server a move takes in: the
/// person at the terminal, or `--yes`, which says it on stderr instead.
pub(crate) struct PriceAsk<'a> {
    /// `--yes`.
    pub(crate) yes: bool,
    /// Asks the person at the terminal.
    pub(crate) confirm: Confirming<'a>,
}

impl PriceAsk<'_> {
    /// `--yes`: what is asked is said, and taken as a yes.
    #[cfg(test)]
    pub(crate) fn yes() -> Self {
        Self {
            yes: true,
            confirm: Box::new(|question| panic!("asked under --yes: {question}")),
        }
    }

    /// Asks `question` (or says `note`, under `--yes`): refused on a no.
    pub(super) fn ask(&mut self, (question, note): (&str, &str)) -> Result<(), CliError> {
        if self.yes {
            crate::node::common::Say { quiet: false }.line(note);
            return Ok(());
        }
        if (self.confirm)(question).map_err(failed)? {
            Ok(())
        } else {
            Err(CliError::new(
                Code::Declined,
                t!("worker_move.price_declined"),
            ))
        }
    }
}

/// Server `id` of `kind` as a person reads it: an ERPC Worker, or a
/// bare-metal server, by its id.
pub(super) fn server_named(kind: ServerKind, id: u64) -> String {
    match kind {
        ServerKind::BareMetal => format!(
            "{} {id}",
            erpc_worker::manifest::ResourceKind::BareMetal.as_str()
        ),
        _ => crate::worker::vps::worker_id(id, &crate::worker::vps::Spec::default()),
    }
}

/// `cents` of a euro, as a price is said: `0.07`.
pub(super) fn euros(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// What taking server `named` in does to its price, `price` as the account
/// says it, `after` the price it is to be taken in at (none: a contract's,
/// kept): said and not asked for a contract's kept, and for a price by the
/// hour that stays; shown and asked otherwise: now and once taken in with
/// the difference, or once taken in alone (when the account does not say
/// the price now, or says the same now and once taken in for a server not
/// billed by the hour).
pub(super) fn price_said(
    named: &str,
    price: &AdoptPrice,
    after: Option<u64>,
) -> (Option<(String, String)>, String) {
    let now = price.current_hourly_cents.filter(|cents| *cents > 0);
    let hourly = price.billing == Some(Billing::Hourly);
    let Some(after) = after else {
        return (None, t!("worker_move.price_contract", server = named));
    };
    let change = match now {
        Some(now) if now < after => t!(
            "worker_move.price_more",
            server = named,
            now = euros(now),
            after = euros(after),
            diff = euros(after - now)
        ),
        Some(now) if now > after => t!(
            "worker_move.price_less",
            server = named,
            now = euros(now),
            after = euros(after),
            diff = euros(now - after)
        ),
        // The same: it stays, said so, never as a difference of nought.
        Some(now) if hourly => {
            return (
                None,
                t!("worker_move.price_same", server = named, price = euros(now)),
            );
        }
        _ => t!(
            "worker_move.price_after",
            server = named,
            after = euros(after)
        ),
    };
    let question = format!("{change} {}", t!("worker_move.price_go_on"));
    (Some((question, change.clone())), change)
}

/// Says the price by the hour the account applies to the server in use
/// that `record` names, `named`, when it gives one above nought.
pub(super) fn say_applied(named: &str, record: &EnvDetail) {
    if let Some(cents) = record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active)
        .and_then(|s| s.hourly_cents)
        .filter(|cents| *cents > 0)
    {
        crate::node::common::Say { quiet: false }.line(&t!(
            "worker_move.price_applied",
            server = named,
            price = euros(cents)
        ));
    }
}

/// The price once taken in that `price` says, as a take-in is sent at it:
/// a number, or none for a server on a contract its price kept; not one
/// erpc shows (none for a server not on a contract, or nought): none.
#[allow(
    clippy::option_option,
    reason = "a price erpc shows or none, and the price a contract's is shown at, none"
)]
pub(super) fn price_once_of(price: &AdoptPrice) -> Option<Option<u64>> {
    match price.hourly_cents {
        Some(0) => None,
        Some(cents) => Some(Some(cents)),
        None if price.billing == Some(Billing::Contract) => Some(None),
        None => None,
    }
}
