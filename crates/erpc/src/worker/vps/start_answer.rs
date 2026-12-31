// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{CliError, Start, Value};

/// Where a start's request is kept from before it leaves until its outcome
/// is on record. A start that got no answer (a timeout, a connection that
/// broke, erpc stopped) is then sent again with the same key, never with a
/// new one. `erpc worker run` has no such record: what it implements keeps
/// nothing, and its hints say so.
pub(crate) trait StartRecord {
    /// The request on record for what is being started: one a run left
    /// without learning its outcome.
    fn pending(&self) -> Option<Start>;

    /// Puts `start` on record. Called before its request leaves.
    fn begin(&mut self, start: &Start) -> Result<(), String>;

    /// Takes the request off the record: user-api answered for it, and
    /// nothing was started under it, or what was has been ended and its key
    /// is refused from then on.
    fn settle(&mut self) -> Result<(), String>;

    /// What to do after an answer that did not settle the start, in the
    /// words of whoever keeps the record: what becomes of the request, and
    /// the way on.
    fn stays_hint(&self, why: Stays) -> String;

    /// What to do about a request on record that is for another purchase
    /// than the one asked for now. Only a record that keeps requests is
    /// asked.
    fn other_hint(&self) -> String {
        String::new()
    }
}

/// A line's [`StartRecord`], which also takes the line user-api names.
pub(crate) trait LineRecord: StartRecord {
    /// Puts line `id` on record the moment user-api names it, started or
    /// not; its request leaves the record with that.
    fn named(&mut self, id: &str) -> Result<(), CliError>;
}

/// The key a start's request carries, from the request on record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum KeyFor {
    /// None on record: a new key, put on record before the request leaves.
    New,
    /// One on record for the same purchase, which got no answer: its key
    /// again, and no new one.
    Again(String),
    /// One on record for another purchase (another plan, region or
    /// address). Its key is not this purchase's, and it may have gone
    /// through: nothing is sent, since starting this one could buy both.
    Other,
}

impl KeyFor {
    pub(super) fn of(on_record: Option<&Start>, wanted: &Start) -> Self {
        match on_record {
            None => Self::New,
            Some(start) if start.same_purchase(wanted) => Self::Again(start.key.clone()),
            Some(_) => Self::Other,
        }
    }
}

/// Why a start is not settled after a run, and its request stays where it
/// is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stays {
    /// No answer to go by: the same command sends it again.
    Unanswered,
    /// The purchase is still being made: the same command again, shortly.
    InProgress,
    /// user-api answered, and not for this request: whether it went
    /// through is to be looked up, and the request cleared by hand once
    /// nothing was started.
    NotKnown,
    /// A purchase exists under the request, most likely the earlier
    /// request's own, and user-api does not give it to this command. It is
    /// to be looked up, taken up or ended, and the request then cleared by
    /// hand; nothing is sent again.
    Exists,
    /// user-api says it started the product and did not name it: the same,
    /// for a purchase that was made for certain.
    Unnamed,
}

/// What an answer to a start says of its request on record.
///
/// The rule: **a request sent again leaves the record only when the answer
/// is the purchase itself**, a 2xx that names it, **or says that what was
/// bought under its key was ended** (`START_ENDED`, [`failure_code`]): that
/// key is refused for good, so sending it again buys nothing. No other
/// refusal of a request sent again says what became of the first, and the
/// one that names the key (`IDEMPOTENCY_CONFLICT`) says a row made under it
/// exists. A first request, whose key this run made and nobody sent
/// before, also leaves on a certain refusal. A request dropped on a guess
/// is bought again, with a new key, by the next run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    /// 2xx with its id: user-api made the purchase, or answers with the
    /// one made under this key. The request leaves the record with the
    /// product put there.
    Made,
    /// 2xx that says it started the product and does not name it: a
    /// purchase exists that erpc cannot put on record. The request stays.
    Unnamed,
    /// A first request refused for certain: its key had never been sent,
    /// so nothing was made under it. The request leaves the record.
    Refused,
    /// A first request answered 409 `IDEMPOTENCY_CONFLICT`: the key, made
    /// by this run, is another purchase's, which cannot be an earlier
    /// request of erpc's. The request leaves the record, and nothing is
    /// sent again by itself.
    OtherPurchase,
    /// A request sent again and answered 409 `IDEMPOTENCY_CONFLICT`: a
    /// purchase exists under its key, and user-api does not give it to
    /// this command. The key is random and was sent for this purchase
    /// only, so that purchase may well be the earlier request's own. The
    /// request stays, nothing is started and nothing sent again.
    Unmatched,
    /// 409 `START_ENDED`, first request or not: what was bought under this
    /// key has been ended (while it was being started, or later, after it
    /// ran), and user-api refuses the key from then on. The key is never
    /// sent again, so the request leaves the record; buying it again is a
    /// new purchase, with a new key.
    Ended,
    /// 409 `PURCHASE_IN_PROGRESS`: the account's hourly lock is held, by
    /// the first request of this very key perhaps, or the row it made is
    /// not linked yet. The request stays, and the same command sends it
    /// again shortly.
    InProgress,
    /// A request sent again and refused by any other answer: an edge's
    /// 403, a 400, no credit, no stock. It says nothing about the first
    /// request, which may have gone through or be in flight still. The
    /// request stays.
    Unrelated,
    /// A 409 with a code erpc does not know or with none, or a 2xx that
    /// says it started nothing: what became of the request is not known.
    /// It stays.
    NotKnown,
    /// No answer, or one that says only that user-api did not get to it
    /// (a timeout, too many requests, a fault of its own). The request
    /// stays, and the same command sends it again.
    Unanswered,
}

impl Answer {
    /// From the HTTP status of user-api's answer (`None` when none came),
    /// the reply's failure code ([`failure_code`]), whether it says the
    /// product was started (`done`) and names it (`named`), and whether
    /// the request had been sent before (`again`: it was on record when
    /// this run began).
    pub(super) fn of(
        status: Option<u16>,
        code: Option<&str>,
        done: bool,
        named: bool,
        again: bool,
    ) -> Self {
        let Some(status) = status else {
            return Self::Unanswered;
        };
        if (200..=299).contains(&status) {
            return match (done, named) {
                (true, true) => Self::Made,
                (true, false) => Self::Unnamed,
                (false, _) => Self::NotKnown,
            };
        }
        if status == 409 && code == Some("PURCHASE_IN_PROGRESS") {
            return Self::InProgress;
        }
        if status == 409 && code == Some("START_ENDED") {
            return Self::Ended;
        }
        // A timeout, too many requests, a fault of user-api's, or nothing
        // it answers a start with: it did not get to the request.
        if matches!(status, 408 | 429) || !(400..=499).contains(&status) {
            return Self::Unanswered;
        }
        let conflict = status == 409 && code == Some("IDEMPOTENCY_CONFLICT");
        // A refusal. A request sent again stays whatever it is refused
        // with: only the purchase itself, or what was bought under its key
        // ended (both above), takes it off the record.
        if again {
            return if conflict {
                Self::Unmatched
            } else {
                Self::Unrelated
            };
        }
        // A first request: its key was made by this run, so no answer to
        // it is about an earlier one. A refusal is certain, but for a 409
        // erpc cannot read: the routes refuse for want of stock, or a
        // region that is down, before they write anything.
        if conflict {
            Self::OtherPurchase
        } else if status != 409 || matches!(code, Some("OUT_OF_STOCK" | "REGION_DOWN")) {
            Self::Refused
        } else {
            Self::NotKnown
        }
    }

    /// What is said of an answer that leaves the request where it is, and
    /// why it stays; `None` for one that takes it off the record, with the
    /// product put there ([`Self::Made`]), because nothing was made under
    /// it, or because what was has been ended and its key is refused
    /// ([`Self::Ended`]). `status` and `reason` are user-api's own.
    pub(super) fn stays(self, status: &Value, reason: &str) -> Option<(String, Stays)> {
        Some(match self {
            Self::Made | Self::Refused | Self::OtherPurchase | Self::Ended => return None,
            Self::Unnamed => (t!("worker_vps.start.unnamed", status), Stays::Unnamed),
            // Without user-api's own sentence for it, which tells a client
            // to start a new purchase with a new key: here that would buy
            // a second.
            Self::Unmatched => (t!("worker_vps.start.unmatched", status), Stays::Exists),
            Self::InProgress => (
                t!("worker_vps.start.in_progress", status, reason),
                Stays::InProgress,
            ),
            Self::Unrelated => (
                t!("worker_vps.start.unrelated", status, reason),
                Stays::NotKnown,
            ),
            Self::NotKnown => (
                t!("worker_vps.start.not_known", status, reason),
                Stays::NotKnown,
            ),
            Self::Unanswered => {
                let why = t!("worker_vps.start.answered", status, reason);
                (t!("worker_vps.start.unanswered", why), Stays::Unanswered)
            }
        })
    }
}

/// The failure code of user-api's answer to a start. The VPS and UDP
/// Forwarding routes give it as `code` (a UDP Forwarding start's own are
/// `UDP_FORWARDING_CONFLICT` and `UDP_FORWARDING_UPSTREAM_UNAVAILABLE`,
/// which erpc does not tell apart from any other 409 and 502). The gRPC,
/// Shreds and Unlimited routes give a key's conflict, and a duplicate
/// insert's "in progress", as the whole `message`, with no `code`. The
/// gRPC and Shreds routes say that what was bought under a start's key has
/// been ended, and the key is refused from then on, in one sentence
/// ([`FIRST_HOUR_ENDED`]), with no `code`: read as `START_ENDED`, as the
/// ERPC account reads it.
pub(super) fn failure_code(started: &Value) -> Option<&str> {
    started["code"]
        .as_str()
        .or_else(|| match started["message"].as_str() {
            Some(message @ ("IDEMPOTENCY_CONFLICT" | "PURCHASE_IN_PROGRESS")) => Some(message),
            Some(FIRST_HOUR_ENDED) => Some("START_ENDED"),
            _ => None,
        })
}

/// user-api's whole answer, with no `code`, when what was bought under a
/// start's key has been ended: while it was being started, or, to a
/// request sent again, at any time after (its words say only the first).
/// The start's key is refused for good from then on.
pub(super) const FIRST_HOUR_ENDED: &str =
    "This purchase was ended while it was starting. Nothing more was granted.";

/// A purchase as a refusal names it: `vps prod_… (amsterdam)`.
pub(crate) fn purchase_name(start: &Start) -> String {
    let at = start.region.as_deref().or(start.ip.as_deref());
    match at {
        Some(at) => format!("{} {} ({at})", start.family, start.product),
        None => format!("{} {}", start.family, start.product),
    }
}

/// What a start's request made the caller ask for the key with.
pub(crate) type Key<'a> = &'a mut dyn FnMut() -> Result<String, String>;
