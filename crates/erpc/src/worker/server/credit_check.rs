// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::pricing::{Asked, By, euros, part_euros, worker_of};
use super::questions::to_send_again;
use super::{
    AccountCode, App, Buying, CliError, Credit, EnvDetail, Kept, Open, Priced, PutWallet,
    ServerPrice, Value, WorkerError, failed, json, kept,
};

/// What erpc.toml says of the app, which its record is made from when the
/// account has none.
pub(crate) struct Making<'a> {
    /// Its chain.
    pub(crate) chain: &'a str,
    /// The template it was made from.
    pub(crate) template: Option<&'a str>,
    /// Its wallet's public side, as the app's record takes it: `None` for
    /// an app without a wallet, or one whose `erpc.toml` gives no public key
    /// (as the move makes it).
    pub(crate) wallet: Option<PutWallet>,
}

/// The failure `e` of a read or write the start makes before it is sent,
/// with the exit status of its kind; a refusal said in erpc's words, by its
/// status and code (`what` says of what): its message may send the person
/// where the request cannot be made.
pub(super) fn read_failed(name: &str, app: &App, e: &WorkerError, what: &str) -> CliError {
    let mut error = kept::worker_error(name, app, e);
    if let WorkerError::Refused(r) = e
        && !matches!(
            r.code,
            Some(AccountCode::WorkerNotFound | AccountCode::EnvNotFound)
        )
    {
        let why = r.code.as_ref().map_or_else(
            || format!("HTTP {}", r.status),
            |code| format!("HTTP {}, {code}", r.status),
        );
        error.message = t!("worker_server.read_refused", what, why);
    }
    error
}

/// The refusal of a start of `price`'s size, and of the data `lines` asked
/// with it, that the account's `credit` does not cover: the balance, what is
/// needed and how to add to it. One the account refused though the credit as
/// read covers it (it can be a minute old), or with the credit unread, is
/// said with the server's price alone.
pub(super) fn short_of_credit(
    app: &App,
    (price, lines): (&ServerPrice, &[Priced]),
    credit: Option<&Credit>,
) -> CliError {
    let env = app.env.as_str();
    let mut details = json!({ "accountCode": AccountCode::InsufficientCredit.as_str() });
    // Without the rate the account spends at, only what is started counts.
    let short = credit.and_then(|c| {
        let all = hour_of_all(c, price, lines);
        let needed = all.unwrap_or_else(|| first_hour(price, lines));
        (c.balance_cents < needed).then_some((c.balance_cents, needed, all.is_some()))
    });
    let message = if let Some((balance, needed, all)) = short {
        details["balanceCents"] = json!(balance);
        details["neededCents"] = json!(needed);
        let mut worker = worker_of(price);
        if let Some(kinds) = kinds_said(lines, false) {
            worker = t!("worker_server.with_lines", worker, kinds);
        }
        if let Some(kinds) = kinds_said(lines, true) {
            worker = t!("worker_server.with_left", worker, kinds);
        }
        let (balance, needed) = (part_euros(balance), part_euros(needed));
        if all {
            t!("worker_server.short", env, worker, balance, needed)
        } else {
            t!("worker_server.short_alone", env, worker, balance, needed)
        }
    } else {
        t!(
            "worker_server.short_unread",
            env,
            worker = worker_of(price),
            price = euros(price.hourly_cents)
        )
    };
    let mut error = failed(message).hint(t!("worker_server.short_hint", add = add_credit()));
    error.details = Some(details);
    error
}

/// The kinds of the `lines` an earlier run left (`left`), or of those this
/// one asks for; `None` when there is none.
pub(crate) fn kinds_said(lines: &[Priced], left: bool) -> Option<String> {
    let kinds: Vec<&str> = lines
        .iter()
        .filter(|line| line.left == left)
        .map(|line| line.kind.label())
        .collect();
    (!kinds.is_empty()).then(|| kinds.join(", "))
}

/// What a start stopped with `e` needed of the ERPC Credit, in cents, when
/// it was refused for that ([`short_of_credit`]): infinite when that is not
/// known.
pub(crate) fn needed_credit(e: &CliError) -> Option<f64> {
    let details = e.details.as_ref()?;
    (details["accountCode"] == AccountCode::InsufficientCredit.as_str())
        .then(|| details["neededCents"].as_f64().unwrap_or(f64::INFINITY))
}

/// Whether the start stopped with `e` would not have been refused here
/// without the lines an earlier run left.
pub(crate) fn covered_without_left(e: &CliError) -> bool {
    e.details
        .as_ref()
        .is_some_and(|d| d[WITHOUT_LEFT] == Value::Bool(true))
}

/// The field [`covered_without_left`] reads.
pub(super) const WITHOUT_LEFT: &str = "coveredWithoutLinesLeft";

/// How ERPC Credit is added.
pub(crate) fn add_credit() -> String {
    let lang = crate::cli::i18n::lang().code();
    let url = format!("https://dashboard.erpc.global/{lang}/user/billing");
    t!("worker_server.add_credit", url)
}

/// What one hour of `price`'s size and of the data `lines` costs, in cents.
#[allow(clippy::cast_precision_loss, reason = "a price by the hour, in cents")]
pub(super) fn first_hour(price: &ServerPrice, lines: &[Priced]) -> f64 {
    lines
        .iter()
        .fold(price.hourly_cents as f64, |sum, line| sum + line.cents)
}

/// The same with all the account runs by the hour already; `None` when the
/// account does not say what that costs.
pub(super) fn hour_of_all(credit: &Credit, price: &ServerPrice, lines: &[Priced]) -> Option<f64> {
    credit
        .burn_cents
        .map(|burn| burn + first_hour(price, lines))
}

/// How long `balance` lasts at `rate` an hour, both in cents.
pub(super) fn lasts(balance: f64, rate: f64) -> String {
    let hours = erpc_ai::confirm::whole_hours(balance, rate);
    let rate = part_euros(rate);
    match hours {
        Some(hours) => tn!("worker_server.ask.lasts_hours", hours, rate),
        None => t!("worker_server.ask.lasts_short", rate),
    }
}

/// Whether `e` is the account's refusal with `code`.
pub(super) fn code_is(e: &WorkerError, code: &AccountCode) -> bool {
    matches!(e, WorkerError::Refused(r) if r.code.as_ref() == Some(code))
}

/// Whether `e` is the account's answer that it has no such record.
pub(super) fn not_found(e: &WorkerError, code: &AccountCode) -> bool {
    matches!(e, WorkerError::Refused(r) if r.code.as_ref() == Some(code))
}

/// Whether the account has the record of the app named `name`. An app of
/// that name for another chain is refused, and so is one with another
/// wallet: one whose public key is not `erpc.toml`'s, or one where
/// `erpc.toml` gives none.
pub(super) async fn app_record(
    api: &impl Buying,
    app: &App,
    name: &str,
    making: &Making<'_>,
) -> Result<bool, CliError> {
    let found = match api.app(name).await {
        Ok(found) => found,
        Err(e) if not_found(&e, &AccountCode::WorkerNotFound) => return Ok(false),
        Err(e) => {
            return Err(read_failed(
                name,
                app,
                &e,
                &t!("worker_server.what_app", app = name),
            ));
        }
    };
    if found.chain != making.chain {
        return Err(failed(t!(
            "worker_server.other_chain",
            app = name,
            chain = crate::storage::clean(&found.chain)
        )));
    }
    let ours = making.wallet.as_ref().map(PutWallet::pubkey);
    if found
        .wallet
        .as_ref()
        .is_some_and(|w| Some(w.pubkey.as_str()) != ours)
    {
        return Err(failed(t!("worker_server.other_wallet", app = name)));
    }
    Ok(true)
}

/// The environment's open starts, then its record (none when the account
/// has none), read in that order: a start that closes between the two
/// reads has put its server on the record by the second.
pub(super) async fn read_state(
    api: &impl Buying,
    app: &App,
    name: &str,
) -> Result<(Vec<Open>, Option<EnvDetail>), CliError> {
    let env = app.env.as_str();
    let open = match api.starts(name, env).await {
        Ok(open) => open,
        Err(e) if not_found(&e, &AccountCode::EnvNotFound) => return Ok((Vec::new(), None)),
        Err(e) => {
            return Err(read_failed(
                name,
                app,
                &e,
                &t!("worker_server.what_starts", env),
            ));
        }
    };
    match api.env(name, env).await {
        Ok(record) => Ok((open, Some(record))),
        Err(e) if not_found(&e, &AccountCode::EnvNotFound) => Ok((open, None)),
        Err(e) => Err(read_failed(
            name,
            app,
            &e,
            &t!("worker_server.what_env", env),
        )),
    }
}

/// What a run does, from what the account has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Plan {
    /// The record names a server and a start is kept here: it is done.
    Done,
    /// A new start, under a new key.
    New,
    /// The start kept here, sent again under its key.
    Again(Kept),
}

/// [`Plan`] from the environment's `record` and `open` starts and the start
/// kept here, `saved`; refused when the record names a server (and no start
/// is kept here) or an address, or a start is open that is not the one to
/// send again.
pub(super) fn decide(
    record: Option<&EnvDetail>,
    open: &[Open],
    saved: Option<Kept>,
    asked: &Asked<'_>,
    app: &App,
) -> Result<Plan, CliError> {
    let env = app.env.as_str();
    if let Some(record) = record {
        kept::current_format(app, record)?;
        if !record.servers.is_empty() {
            // The start kept here went through, or the record has a server
            // another way: there is nothing left to send either way.
            return if saved.is_some() {
                match open.first() {
                    // A start still open: the kept one stays until the
                    // account settles it, and nothing is sent.
                    Some(first) => {
                        let start = crate::storage::clean(&first.id);
                        Err(
                            failed(t!("worker_server.holds_open", env, start = start.as_str()))
                                .hint(t!("worker_server.support_hint", start = start.as_str())),
                        )
                    }
                    None => Ok(Plan::Done),
                }
            } else {
                let holds = failed(t!("worker_server.holds", env));
                Err(match asked.by {
                    By::ServerStart => holds,
                    // erpc.toml may not say yet that the account keeps it.
                    By::Deploy => holds.hint(t!(
                        "worker_first_deploy.holds_hint",
                        env,
                        scope = app.scope()
                    )),
                })
            };
        }
        // An address and no server: a server of the person's own, or one
        // ended, which commands that reach the server would still take for
        // this environment's.
        if record.facts.host.is_some() {
            return Err(failed(t!("worker_server.holds_address", env)));
        }
    }
    Ok(match to_send_again(open, saved, asked, app)? {
        Some(again) => Plan::Again(again),
        None => Plan::New,
    })
}
