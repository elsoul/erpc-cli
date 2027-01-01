// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::credit_check::{first_hour, hour_of_all, lasts};
use super::pricing::{Asked, By, KeyFate, euros, part_euros, worker_cored, worker_of};
use super::{
    AccountCode, App, CliError, Code, Credit, EnvDetail, Kept, Open, Path, ServerPrice, Value,
    WorkerError, account, failed, json, kept, let_go,
};

/// Whether `e`, a start's stop, is the account's answer that nothing of
/// the size is free in the region now ([`refused`] marks it).
pub(crate) fn out_of_stock(e: &CliError) -> bool {
    e.details
        .as_ref()
        .is_some_and(|d| d["accountCode"] == "OUT_OF_STOCK")
}

/// The refusal of a start while one of the environment's is open; `kept`
/// says whether a start is kept here, and whether it is one the account
/// said to send again.
pub(super) fn open_refused(env: &str, open: &Open, kept: Option<bool>) -> CliError {
    let start = crate::storage::clean(&open.id);
    let what = match (open.server, open.cores, open.region.as_deref()) {
        (true, Some(cores), Some(region)) => t!(
            "worker_server.open_server",
            worker = worker_cored(cores),
            region = crate::storage::clean(region)
        ),
        (true, _, _) => t!("worker_server.open_server_unsaid"),
        (false, _, _) => t!("worker_server.open_other"),
    };
    let message = t!("worker_server.open", env, start = start.as_str(), what);
    let message = match kept {
        None => message,
        Some(false) => format!("{message}\n{}", t!("worker_server.open_kept")),
        Some(true) => format!("{message}\n{}", t!("worker_server.open_kept_beside")),
    };
    failed(message).hint(t!("worker_server.support_hint", start = start.as_str()))
}

/// What the record says after a start that is done, with the start kept
/// here under `key` let go: `again` whether this run sent it, `None` when
/// the record named a server before anything was sent.
pub(super) fn done(
    (store, file_key, key): (&Path, &str, &str),
    env: &str,
    record: &EnvDetail,
    (again, shown): (Option<bool>, Option<u64>),
) -> (Value, String) {
    let mut text = vec![match again {
        Some(_) => t!("worker_server.started", env),
        None => t!("worker_server.done_before", env),
    }];
    let unkept = let_go(store, file_key, key)
        .err()
        .map(|error| t!("worker_server.unkept", error));
    if let Some(unkept) = &unkept {
        text.push(format!("warning: {unkept}"));
    }
    text.extend(kept::account_said(record));
    // `shown` is given only for a start sent again under its key in this
    // run, which alone can be answered as an earlier send at another
    // price; a new one, or one found done (whose server may have come
    // another way), is said at the price applied alone.
    text.extend(applied(record, shown));
    let answer = json!({
        "started": true,
        "already": again.is_none(),
        "sentAgain": again.unwrap_or(false),
        "env": env,
        "recordError": unkept,
        "account": kept::account_json(record),
    });
    (answer, text.join("\n"))
}

/// The price by the hour the account applies to the server `record`
/// names in use, said when it gives one (above nought): plainly, and as a
/// start taken earlier when it is not the price `shown` for a start sent
/// again (an earlier send had arrived, and its answer came back whatever
/// this one said).
pub(super) fn applied(record: &EnvDetail, shown: Option<u64>) -> Option<String> {
    let cents = record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active)
        .and_then(|s| s.hourly_cents)
        .filter(|cents| *cents > 0)?;
    Some(match shown {
        Some(shown) if shown != cents => t!(
            "worker_server.price_earlier",
            price = euros(cents),
            shown = euros(shown)
        ),
        _ => t!("worker_server.price_applied", price = euros(cents)),
    })
}

/// The start kept here that is to be sent again, while the environment
/// has starts `open`: only that one, only when the account said to, and
/// only as it was asked for before. Any other open start refuses the run.
pub(super) fn to_send_again(
    open: &[Open],
    saved: Option<Kept>,
    asked: &Asked<'_>,
    app: &App,
) -> Result<Option<Kept>, CliError> {
    let again = match (open, saved) {
        ([], _) => return Ok(None),
        (starts, Some(saved))
            if saved.resend
                && starts.iter().all(|s| {
                    s.server
                        && s.cores == Some(saved.cores)
                        && s.region.as_ref() == Some(&saved.region)
                }) =>
        {
            saved
        }
        ([first, ..], saved) => {
            return Err(open_refused(
                app.env.as_str(),
                first,
                saved.map(|s| s.resend),
            ));
        }
    };
    // What was not asked for is taken as the kept start has it.
    let cores = asked.cores.unwrap_or(again.cores);
    let region = asked.region.asked().unwrap_or(again.region.as_str());
    if (again.cores, again.region.as_str()) != (cores, region) {
        let scope = app.scope();
        let hint = match asked.by {
            By::ServerStart => t!(
                "worker_server.differs_hint",
                cores = again.cores,
                region = again.region.as_str(),
                scope = scope.as_str()
            ),
            By::Deploy => t!(
                "worker_first_deploy.differs_hint",
                region = again.region.as_str(),
                scope = scope.as_str()
            ),
        };
        return Err(CliError::new(
            Code::Usage,
            t!(
                "worker_server.differs",
                kept = worker_cored(again.cores),
                kept_region = again.region.as_str(),
                asked = worker_cored(cores),
                region
            ),
        )
        .hint(hint));
    }
    Ok(Some(again))
}

/// The question asked before the start of `price`'s size in `region`, and
/// the note said in its place under `--yes`; `name` is the app's. One line
/// asks; under it the server, its price, the data lines asked with it, what
/// all of that costs and the `credit` that pays for it (when it was read)
/// are lined up, then what follows.
pub(super) fn asking(
    (app, name): (&App, &str),
    asked: &Asked<'_>,
    (price, region, credit): (&ServerPrice, &str, Option<&Credit>),
    (again, was): (bool, Option<u64>),
) -> (String, String) {
    let (env, scope) = (app.env.as_str(), app.scope());
    let from_credit = |cents: f64| {
        t!(
            "worker_server.ask.price_from",
            price = part_euros(cents),
            daily = part_euros(cents * 24.0)
        )
    };
    let mut rows = vec![
        (
            t!("worker_server.ask.server"),
            t!(
                "worker_server.ask.server_in",
                worker = worker_of(price),
                region
            ),
        ),
        (
            t!("worker_server.ask.price"),
            from_credit(first_hour(price, &[])),
        ),
    ];
    for line in asked.lines {
        let price = if line.left {
            t!(
                "worker_server.ask.price_left",
                price = part_euros(line.cents),
                daily = part_euros(line.cents * 24.0)
            )
        } else {
            from_credit(line.cents)
        };
        rows.push((
            t!("worker_server.ask.line", kind = line.kind.label()),
            price,
        ));
    }
    if !asked.lines.is_empty() {
        rows.push((
            t!("worker_server.ask.total"),
            from_credit(first_hour(price, asked.lines)),
        ));
    }
    if let Some(credit) = credit {
        rows.push((
            t!("worker_server.ask.credit"),
            format!("€{}", part_euros(credit.balance_cents)),
        ));
        if let Some(rate) = hour_of_all(credit, price, asked.lines) {
            rows.push((
                t!("worker_server.ask.lasts"),
                lasts(credit.balance_cents, rate),
            ));
        }
    }
    let scope = scope.as_str();
    let (question, note, then) = match asked.by {
        By::ServerStart => (
            t!("worker_server.question", env),
            t!("worker_server.note", env),
            t!("worker_server.ask.then", scope),
        ),
        By::Deploy => (
            t!("worker_first_deploy.question", app = name, env),
            t!("worker_first_deploy.note", app = name, env),
            t!("worker_first_deploy.then", env),
        ),
    };
    let hourly = t!("worker_server.ask.hourly");
    let end = t!("worker_server.ask.end", scope);
    let under = |title: String| {
        let table = erpc_ai::confirm::Confirmation {
            title,
            lines: rows.clone(),
        };
        format!("{}\n\n{hourly}\n{then}\n{end}", table.text())
    };
    let (question, note) = (under(question), under(note));
    let price = euros(price.hourly_cents);
    let price = price.as_str();
    let (question, note) = if again {
        let same = t!("worker_server.same_start");
        (format!("{same}\n{question}"), format!("{same}\n{note}"))
    } else {
        (question, note)
    };
    // The price said before, when the account said it changed.
    match was {
        Some(was) => {
            let changed = t!("worker_server.price_now", price, was = euros(was));
            (
                format!("{changed}\n{question}"),
                format!("{changed}\n{note}"),
            )
        }
        None => (question, note),
    }
}

/// How many times a start is asked about again when the account says its
/// price changed meanwhile.
pub(super) const PRICE_TRIES: u32 = 3;

/// The price of one hour the account says it starts at now, when it
/// refused `e` for the price asked about ([`AccountCode::PriceChanged`]):
/// `Some(None)` when it does not say what the price is.
#[allow(
    clippy::option_option,
    reason = "not refused for its price, and refused without the price now, are two answers"
)]
pub(super) fn price_changed(e: &WorkerError) -> Option<Option<u64>> {
    match e {
        WorkerError::Refused(r) if r.code == Some(AccountCode::PriceChanged) => {
            Some(r.hourly_cents())
        }
        _ => None,
    }
}

/// The refusal of a start the account would make only at another price
/// (`now`, in cents, when it says), than `price`'s: nothing was bought, and
/// nobody is asked again here (under `--yes`, with nobody at a terminal,
/// or the price unsaid); `fate` says what became of the start kept here.
pub(super) fn price_refused(
    app: &App,
    price: &ServerPrice,
    now: Option<u64>,
    fate: &KeyFate,
) -> CliError {
    let env = app.env.as_str();
    let message = match now {
        Some(now) => t!(
            "worker_server.price_changed",
            env,
            worker = worker_of(price),
            price = euros(now),
            was = euros(price.hourly_cents)
        ),
        None => t!("worker_server.price_changed_unsaid", env),
    };
    failed(format!("{message}\n{}", fate.said())).hint(t!("worker_server.price_changed_hint"))
}
