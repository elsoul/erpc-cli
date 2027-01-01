// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::credit_check::code_is;
use super::records::nobody;
use super::{
    AccountCode, App, CliError, Code, Priced, Say, ServerPrice, ServerPrices, WorkerError, failed,
    json, kept,
};

/// What was asked, and who can answer.
pub(crate) struct Asked<'a> {
    /// The cores asked for; `None`: those of the start kept here when it is
    /// sent again, else the cheapest size the account offers.
    pub(crate) cores: Option<u16>,
    /// The `--plan` asked for, when its product's name gives no size erpc
    /// reads: the start is refused with the sizes the account offers, once
    /// they are read, before anything is bought.
    pub(crate) unread: Option<&'a str>,
    /// The region.
    pub(crate) region: Region<'a>,
    /// `--yes`.
    pub(crate) yes: bool,
    /// `--json`.
    pub(crate) json: bool,
    /// Whether a person is at a terminal.
    pub(crate) terminal: bool,
    /// The command that starts it.
    pub(crate) by: By,
    /// The data lines started after it: asked with it, and paid from the
    /// same credit.
    pub(crate) lines: &'a [Priced],
}

/// The size a first deploy's start asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Size<'a> {
    /// The cheapest the account offers.
    Cheapest,
    /// These cores (`--plan`'s, read from its product's name, or another
    /// size offered for it).
    Cores(u16),
    /// `--plan`, whose product's name gives no size erpc reads.
    Unread(&'a str),
}

/// The region of a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Region<'a> {
    /// Asked for (`--region`).
    Asked(&'a str),
    /// Not asked for: that of the start kept here when it is sent again,
    /// else this one (the nearest by this machine's time zone).
    Else(&'a str),
}

impl<'a> Region<'a> {
    /// The region asked for, if one was.
    pub(super) const fn asked(self) -> Option<&'a str> {
        match self {
            Self::Asked(region) => Some(region),
            Self::Else(_) => None,
        }
    }
}

/// The command that starts the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    /// `erpc worker server start`.
    ServerStart,
    /// The first `erpc worker deploy` that starts a new server.
    Deploy,
}

/// `cents` of a euro, as a price is said: `0.07`.
pub(super) fn euros(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// The same for an amount that is not always whole cents: credit, or the
/// price of a line.
pub(super) fn part_euros(cents: f64) -> String {
    crate::worker::charges::euros(cents)
}

/// The server of `price`'s size, as a person reads it: "ERPC Worker" and
/// its spec ([`crate::worker::vps::worker`]).
pub(super) fn worker_of(price: &ServerPrice) -> String {
    use crate::worker::vps::{Spec, worker};
    worker(&Spec::sized(Some(price.cores), Some(price.memory_gb)))
}

/// A server of `cores` cores, as a person reads it.
pub(super) fn worker_cored(cores: u16) -> String {
    use crate::worker::vps::{Spec, worker};
    worker(&Spec::sized(Some(cores), None))
}

/// One size and its price, as the refusal of another lists it.
pub(super) fn size_said(price: &ServerPrice) -> String {
    t!(
        "worker_server.size",
        worker = worker_of(price),
        price = euros(price.hourly_cents)
    )
}

/// The size asked for, from `prices` (`None`: the cheapest): refused when
/// the account prices it in a currency erpc does not show, starts none, or
/// does not offer it.
pub(super) fn priced(
    prices: &ServerPrices,
    env: &str,
    cores: Option<u16>,
    unread: Option<&str>,
) -> Result<ServerPrice, CliError> {
    if prices.currency != "eur" {
        return Err(failed(t!(
            "worker_server.currency",
            currency = crate::storage::clean(&prices.currency)
        )));
    }
    if prices.options.is_empty() {
        return Err(failed(t!("worker_server.no_sizes", env)));
    }
    // `--plan`, whose name gives no size: refused with the sizes offered.
    if let Some(plan) = unread {
        let offered: Vec<String> = prices.options.iter().map(size_said).collect();
        return Err(CliError::new(
            Code::Usage,
            t!(
                "worker_server.plan_unread",
                plan = crate::storage::clean(plan),
                offered = offered.join(", ")
            ),
        ));
    }
    let found = match cores {
        Some(cores) => prices.options.iter().find(|o| o.cores == cores),
        None => prices
            .options
            .iter()
            .min_by_key(|o| (o.hourly_cents, o.cores)),
    };
    match (found, cores) {
        // A size priced at nought is no price shown: nothing is sent.
        (Some(found), _) if found.hourly_cents == 0 => Err(failed(t!(
            "worker_server.price_unsaid",
            env,
            worker = worker_of(found)
        ))),
        (Some(found), _) => Ok(found.clone()),
        (None, Some(cores)) => {
            let offered: Vec<String> = prices.options.iter().map(size_said).collect();
            Err(CliError::new(
                Code::Usage,
                t!(
                    "worker_server.not_offered",
                    worker = worker_cored(cores),
                    offered = offered.join(", ")
                ),
            ))
        }
        // Offered sizes, so the cheapest is one of them.
        (None, None) => Err(failed(t!("worker_server.no_sizes", env))),
    }
}

/// Asks `question` before the start: at a terminal, unless `--yes`, which
/// says `note` on stderr instead; with nobody to ask, refused.
pub(super) fn ask(
    asked: &Asked<'_>,
    (question, note): (&str, &str),
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(), CliError> {
    if asked.yes {
        Say { quiet: false }.line(note);
        return Ok(());
    }
    if asked.json || !asked.terminal {
        return Err(nobody());
    }
    if confirm(question).map_err(failed)? {
        Ok(())
    } else {
        Err(CliError::new(Code::Declined, t!("worker_server.declined")))
    }
}

/// What becomes of the start kept here after the account answered `e`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum After {
    /// The account settled it without a server: it goes.
    Gone,
    /// The account said to send it again under the same key.
    Again,
    /// Whether it bought a server is not known: it stays, not to be sent
    /// again.
    Held,
    /// The account did not take the request: it stays as it was.
    AsItWas,
}

/// What became of the start kept here after the answer, from what this
/// machine could write: said in a sentence of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum KeyFate {
    /// Let go.
    LetGo,
    /// Kept, to be sent again under the same key.
    KeptAgain,
    /// Kept, not to be sent again.
    KeptHeld,
    /// This machine's record of it could not be updated, for this reason.
    Unkept(String),
}

impl KeyFate {
    /// The sentence that says it.
    pub(super) fn said(&self) -> String {
        match self {
            Self::LetGo => t!("worker_server.key_let_go"),
            Self::KeptAgain => t!("worker_server.key_again"),
            Self::KeptHeld => t!("worker_server.key_held"),
            Self::Unkept(error) => t!("worker_server.unkept", error = error.as_str()),
        }
    }
}

/// The answers the account gives before anything is bought.
pub(super) const NOTHING_BOUGHT: [AccountCode; 12] = [
    AccountCode::InvalidRequest,
    AccountCode::SlotOccupied,
    AccountCode::InsufficientCredit,
    AccountCode::PaymentAuthRequired,
    AccountCode::BillingAddressRequired,
    AccountCode::PurchaseRefused,
    AccountCode::OutOfStock,
    AccountCode::RegionDown,
    AccountCode::UnsupportedForAccount,
    AccountCode::WorkerNotFound,
    AccountCode::EnvNotFound,
    AccountCode::RevisionConflict,
];

/// [`After`] for the answer `e` to a start.
pub(super) fn after(e: &WorkerError) -> After {
    let WorkerError::Refused(r) = e else {
        return After::Held;
    };
    match &r.code {
        Some(AccountCode::StartPending) if r.retry() => After::Again,
        Some(AccountCode::PurchaseUnavailable) => After::Again,
        // Another start is open: this key bought nothing.
        Some(AccountCode::StartPending | AccountCode::StartEnded) => After::Gone,
        Some(AccountCode::RateLimited) => After::AsItWas,
        Some(code) if NOTHING_BOUGHT.contains(code) => After::Gone,
        _ => After::Held,
    }
}

/// The refusal of a start the account answered `e`: the answer's own
/// sentence, then `fate`, what became of the start kept here, in a sentence
/// of its own.
pub(super) fn refused(
    e: &WorkerError,
    then: After,
    name: &str,
    app: &App,
    fate: &KeyFate,
) -> CliError {
    let env = app.env.as_str();
    let scope = app.scope();
    let mut error = kept::worker_error(name, app, e);
    // The account's answer by its status and code alone: its message may
    // name steps erpc does not take.
    let (why, start, code, reason) = match e {
        WorkerError::Refused(r) => (
            r.code.as_ref().map_or_else(
                || format!("HTTP {}", r.status),
                |code| format!("HTTP {}, {code}", r.status),
            ),
            r.start_id(),
            r.code.clone(),
            r.reason(),
        ),
        _ => (error.message.clone(), None, None, None),
    };
    let start_said = start.clone().unwrap_or_default();
    error.message = match (then, code) {
        (After::Gone, Some(AccountCode::StartEnded)) => t!("worker_server.ended", env, why),
        (After::Gone, Some(AccountCode::StartPending)) => t!(
            "worker_server.other_open",
            env,
            start = start_said.as_str(),
            why
        ),
        (After::Gone, Some(AccountCode::RevisionConflict)) => {
            t!("worker_server.changed_before", env, why)
        }
        (After::Gone, _) => t!("worker_server.not_started", env, why),
        (After::Again, _) => t!("worker_server.again", env, why),
        (After::Held, Some(AccountCode::StartUnsettled))
            if reason.as_deref() == Some("start_mismatch") =>
        {
            t!(
                "worker_server.mismatch",
                env,
                start = start_said.as_str(),
                why
            )
        }
        (After::Held, Some(AccountCode::StartUnsettled)) => t!(
            "worker_server.unsettled",
            env,
            reason = reason.unwrap_or_default(),
            start = start_said.as_str(),
            why
        ),
        (After::Held, _) => t!("worker_server.held", env, why),
        (After::AsItWas, _) => t!("worker_server.busy", env, why),
    };
    let hint = match then {
        After::Gone if code_is(e, &AccountCode::RevisionConflict) => {
            Some(t!("worker_server.changed_hint"))
        }
        After::Gone => None,
        // The mark to send it again could not be kept: the next run does
        // not send it again.
        After::Again if matches!(fate, KeyFate::Unkept(_)) => Some(t!(
            "worker_server.again_unkept_hint",
            start = start_said.as_str()
        )),
        After::Again => Some(t!("worker_server.again_hint", scope)),
        After::Held => Some(match start {
            Some(start) => t!("worker_server.support_hint", start),
            None => t!("worker_server.held_hint", scope),
        }),
        After::AsItWas => Some(t!("worker_server.busy_hint", scope)),
    };
    // Signed out, signing in again comes first.
    if error.code != Code::NotSignedIn {
        error.hint = hint.or(error.hint);
    }
    error.message = format!("{}\n{}", error.message, fate.said());
    // What a first deploy offers another size or region for: in the
    // details, as the account's code.
    if code_is(e, &AccountCode::OutOfStock) {
        error.details = Some(json!({ "accountCode": "OUT_OF_STOCK" }));
    }
    error
}
