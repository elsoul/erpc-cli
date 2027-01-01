// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::reach::{Agreed, OpenLine};
use super::{
    AccountCode, App, CliError, Code, Duration, EnvDetail, Ipv4Addr, Kept, LineKind, Path,
    WorkerError, account, account_kind, clean, failed, place,
};

/// Where a line of the environment is for: the server's address, which a
/// gRPC or Shreds line lets in, and its region, where an Unlimited RPC is
/// started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target<'a> {
    pub(crate) ip: Ipv4Addr,
    pub(crate) region: Option<&'a str>,
}

/// How long the line is waited for once started, and how often its record
/// is read: three minutes, every five seconds.
pub(super) const WAIT: (u32, Duration) = (36, Duration::from_secs(5));

/// The line of `kind` the record names that is not ended, as the deploy
/// that follows reads it ([`crate::worker::deploy_account::ended`]).
pub(super) fn on_record(record: &EnvDetail, kind: LineKind) -> Option<&account::Line> {
    record
        .lines
        .iter()
        .find(|l| l.kind == account_kind(kind) && !crate::worker::deploy_account::ended(&l.state))
}

/// Whether the line of `kind` on `record` is active, with its endpoint.
pub(super) fn ready(record: &EnvDetail, kind: LineKind) -> bool {
    on_record(record, kind).is_some_and(|l| {
        l.state == account::State::Active
            && !l.pending
            && l.endpoint.as_deref().is_some_and(|e| !e.trim().is_empty())
    })
}

/// What a run asks of a line's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Asked {
    /// This plan, by product id, on the command line.
    Plan(String),
    /// The line on the command line, without a plan: the one kept here, or
    /// the cheapest.
    Cheapest,
    /// Not on the command line: the line kept here, at its plan.
    Kept,
}

/// The lines to start: those `lines` asks for, then those `kept` here
/// that it does not.
pub(super) fn to_start(
    lines: &[(LineKind, Option<String>)],
    kept: &[LineKind],
) -> Vec<(LineKind, Asked)> {
    let mut all: Vec<(LineKind, Asked)> = lines
        .iter()
        .map(|(kind, plan)| (*kind, plan.clone().map_or(Asked::Cheapest, Asked::Plan)))
        .collect();
    for kind in kept {
        if !all.iter().any(|(k, _)| k == kind) {
            all.push((*kind, Asked::Kept));
        }
    }
    all
}

/// What a run does of a line, from what the account has and what is kept
/// here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Decided {
    /// A new start, under a new key.
    New,
    /// The start kept here, sent again under its key with the same body.
    Again(Kept),
    /// A start kept here that is not sent again, with nothing of the kind
    /// open or on record: let go only after a yes at a terminal.
    Stranded(Kept),
    /// A start kept here that the account said bought a line it did not
    /// put on the record: never let go, nor another made for it.
    Mismatch(Kept),
}

/// [`Decided`] for a line of `kind` (`asked`: the plan the command line
/// names) for `here` (the address or region this run sends), from the
/// environment's `open` starts and the line kept here, `kept`, with no line
/// of the kind on the record. Refused when a start of a kind erpc cannot
/// tell is open, two of the kind are, or one that is not the start kept
/// here to send again.
pub(super) fn decide(
    open: &[OpenLine],
    kept: Option<&Kept>,
    (kind, asked): (LineKind, Option<&str>),
    here: (Option<&str>, Option<&str>),
    app: &App,
) -> Result<Decided, CliError> {
    let env = app.env.as_str();
    let refuse = |message: String, start: &str| {
        failed(message).hint(t!("worker_server.support_hint", start))
    };
    if let Some(unknown) = open.iter().find(|s| s.kind.is_none()) {
        let start = clean(&unknown.id);
        return Err(refuse(
            t!(
                "worker_first_deploy.line_open_unknown",
                env,
                start = start.as_str()
            ),
            &start,
        ));
    }
    let mine: Vec<&OpenLine> = open
        .iter()
        .filter(|s| s.kind == Some(account_kind(kind)))
        .collect();
    let sent = kept.filter(|k| k.key.is_some());
    let for_here = |k: &Kept| (k.ip.as_deref(), k.region.as_deref()) == here;
    let same_plan = |k: &Kept| asked.is_none_or(|p| p == k.product_id);
    match (mine.as_slice(), sent) {
        ([], None) => Ok(Decided::New),
        ([], Some(k)) if k.resend && for_here(k) && same_plan(k) => Ok(Decided::Again(k.clone())),
        // The account said it bought a line it did not put on the record:
        // never let go here, and no other start made for it.
        ([], Some(k)) if k.mismatched() => Ok(Decided::Mismatch(k.clone())),
        ([], Some(k)) => Ok(Decided::Stranded(k.clone())),
        ([one], Some(k))
            if k.resend && one.product_id.as_deref() == Some(k.product_id.as_str()) =>
        {
            let start = clean(&one.id);
            if !same_plan(k) {
                let plan_flag = format!("--{}-plan", kind.flag());
                return Err(CliError::new(
                    Code::Usage,
                    t!(
                        "worker_first_deploy.line_differs",
                        kind = kind.label(),
                        env,
                        kept = clean(&k.product_id),
                        asked = clean(asked.unwrap_or_default())
                    ),
                )
                .hint(t!(
                    "worker_first_deploy.line_differs_hint",
                    kept = clean(&k.product_id),
                    flag = plan_flag.as_str(),
                    scope = app.scope()
                )));
            }
            if !for_here(k) {
                return Err(refuse(
                    t!(
                        "worker_first_deploy.line_open_elsewhere",
                        kind = kind.label(),
                        env,
                        start = start.as_str(),
                        kept = place(kind, (k.ip.as_deref(), k.region.as_deref())),
                        now = place(kind, here)
                    ),
                    &start,
                ));
            }
            Ok(Decided::Again(k.clone()))
        }
        ([first, rest @ ..], k) => {
            let start = clean(&first.id);
            let message = if rest.is_empty() {
                t!(
                    "worker_first_deploy.line_open",
                    kind = kind.label(),
                    env,
                    start = start.as_str()
                )
            } else {
                t!(
                    "worker_first_deploy.line_open_many",
                    kind = kind.label(),
                    env,
                    count = mine.len(),
                    start = start.as_str()
                )
            };
            let note = match k {
                None => t!("worker_first_deploy.line_open_none_kept"),
                Some(k) if !k.resend => t!("worker_first_deploy.line_open_kept"),
                Some(_) => t!("worker_first_deploy.line_open_kept_beside"),
            };
            Err(refuse(format!("{message}\n{note}"), &start))
        }
    }
}

/// The stop of a run for a line of `kind` whose start kept here, `k`, the
/// account said bought a line it did not put on the record.
pub(super) fn mismatch_kept(kind: LineKind, k: &Kept, app: &App) -> CliError {
    let start = k.start.as_deref().map(clean);
    failed(t!(
        "worker_first_deploy.line_mismatch_kept",
        kind = kind.label(),
        env = app.env.as_str(),
        start = start_named(start.as_deref())
    ))
    .hint(mismatch_hint(start.as_deref(), app))
}

/// ` (start <id>)`, or nothing when no id is known.
pub(super) fn start_named(start: Option<&str>) -> String {
    start.map_or_else(String::new, |start| {
        t!("worker_first_deploy.line_start_named", start)
    })
}

/// Who can say how to go on with start `start`: ERPC support, given it
/// when its id is known.
pub(super) fn support(start: Option<&str>) -> String {
    start.map_or_else(
        || t!("worker_first_deploy.line_support"),
        |start| t!("worker_server.support_hint", start),
    )
}

/// The hint of a stop for a start that bought a line not on the record.
pub(super) fn mismatch_hint(start: Option<&str>, app: &App) -> String {
    t!(
        "worker_first_deploy.line_mismatch_hint",
        scope = app.scope(),
        support = support(start)
    )
}

/// What becomes of the start kept here after the account answered `e`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum After {
    /// Settled without a line: its key goes, and the line stays asked.
    Gone,
    /// Kept, to be sent again under the same key: the account said to, or
    /// gave no answer.
    Again,
    /// The account took no start just now: kept, to be sent again under
    /// the same key.
    Busy,
    /// Kept, never sent again: whether it bought a line is not known.
    Held,
}

/// The answers the account gives to a line start before anything is
/// bought.
pub(super) const NOTHING_BOUGHT: [AccountCode; 12] = [
    AccountCode::InvalidRequest,
    AccountCode::OutOfStock,
    AccountCode::RegionDown,
    AccountCode::InsufficientCredit,
    AccountCode::PaymentAuthRequired,
    AccountCode::BillingAddressRequired,
    AccountCode::PurchaseRefused,
    AccountCode::LimitExceeded,
    AccountCode::UdpPremiumNotOnSale,
    AccountCode::UnsupportedForAccount,
    AccountCode::WorkerNotFound,
    AccountCode::EnvNotFound,
];

/// [`After`] for the answer `e` to a line start, as
/// [`erpc_api::worker::money`] says: no answer, a start pending with a
/// retry and an unavailable purchase send the same key again; a start
/// pending without one (another is open, and this key bought nothing), one
/// ended meanwhile, and an answer that buys nothing let it go; any other
/// (unsettled, whatever its reason, an idempotency conflict, a code this
/// version does not know) is never sent again.
pub(super) fn after(e: &WorkerError) -> After {
    let WorkerError::Refused(r) = e else {
        return After::Again;
    };
    match &r.code {
        Some(AccountCode::StartPending) if r.retry() => After::Again,
        Some(AccountCode::PurchaseUnavailable) => After::Again,
        Some(AccountCode::StartPending | AccountCode::StartEnded) => After::Gone,
        Some(AccountCode::RateLimited) => After::Busy,
        Some(code) if NOTHING_BOUGHT.contains(code) => After::Gone,
        _ => After::Held,
    }
}

/// How a run starts its lines: where what is kept here is (`store`),
/// whether `--yes` says the prices (`yes`), what its own yes agreed to
/// (`agreed`), and whether the app needs a line of a kind beside those of
/// the kinds given (`needs`).
pub(crate) struct Run<'a> {
    pub(crate) store: &'a Path,
    pub(crate) yes: bool,
    pub(crate) agreed: Agreed,
    pub(crate) needs: &'a dyn Fn(LineKind, &[LineKind]) -> bool,
}
