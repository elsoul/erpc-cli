// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::catalog::reason;
use super::confirm::failed;
use super::start_answer::{Answer, Key, KeyFor, StartRecord, Stays, failure_code, purchase_name};
use super::{CliError, Duration, Say, Start, StartError, Value, json};

/// What user-api's answer leaves the caller of [`start_on_record`] to do.
#[derive(Debug)]
pub(crate) enum Sent {
    /// The purchase, by the id user-api names it with. The caller puts it
    /// on record, and its request leaves with it.
    Made {
        /// Its id in the account.
        id: String,
        /// user-api's reply.
        started: Value,
    },
    /// Refused: user-api's reply, for the caller to say. Its request is off
    /// the record, but for `stays`: why the record could not be written,
    /// for an answer that should have taken it off ([`Answer::Ended`]), so
    /// that the error says the next run sends its key once more.
    Refused {
        /// user-api's reply.
        started: Value,
        /// Why the request is still on record, when it should not be.
        stays: Option<String>,
    },
}

/// The id user-api names what it started by, under `field` of its reply.
pub(super) fn named_id(started: &Value, field: &str) -> Option<String> {
    started[field]
        .as_i64()
        .map(|n| n.to_string())
        .or_else(|| started[field].as_str().map(ToOwned::to_owned))
}

/// One start, by way of its record. `wanted` is the purchase, its key not
/// chosen yet; `id_field` is where user-api's reply names what it started;
/// `send` makes the request, asking for the key once the start has been
/// agreed to and is about to leave.
///
/// The request on record for the same purchase is sent again with its key.
/// With none on record a new key goes on record first. One on record for
/// another purchase refuses the start. What comes back decides what
/// becomes of the request ([`Answer`]), here and nowhere else:
///
/// - The purchase itself: returned with its id. The caller puts what was
///   started on record, and the request leaves with it.
/// - A first request refused for certain: the request is taken off the
///   record, and the reply returned for the caller to say.
/// - What was bought under its key has been ended, first request or not
///   ([`Answer::Ended`]): the same; when the record cannot be written, the
///   reply comes back with why, for the error to say that the next run
///   sends the key once more.
/// - Anything else leaves the request where it is, and is an error that
///   says what user-api answered; the record's hint says what becomes of
///   the request and the way on.
pub(crate) async fn start_on_record(
    wanted: &Start,
    id_field: &str,
    record: &mut dyn StartRecord,
    say: &Say,
    send: impl AsyncFnOnce(Key<'_>) -> Result<Value, StartError>,
) -> Result<Sent, CliError> {
    let again = match KeyFor::of(record.pending().as_ref(), wanted) {
        KeyFor::New => None,
        KeyFor::Again(key) => {
            say.line(&t!("worker_vps.start.again"));
            Some(key)
        }
        KeyFor::Other => {
            let was = record.pending().as_ref().map(purchase_name);
            return Err(failed(t!(
                "worker_vps.start.other",
                was = was.unwrap_or_default(),
                now = purchase_name(wanted)
            ))
            .hint(record.other_hint()));
        }
    };
    // Whether this run put a request on record.
    let mut begun = false;
    let outcome = {
        let mut key = || {
            if let Some(key) = &again {
                return Ok(key.clone());
            }
            let key = erpc_ai::actions::purchase_key()?;
            let start = Start {
                key: key.clone(),
                ..wanted.clone()
            };
            record
                .begin(&start)
                .map_err(|error| t!("worker_vps.start.not_on_record", error))?;
            begun = true;
            Ok(key)
        };
        send(&mut key).await
    };
    let started = match outcome {
        Ok(started) => started,
        // Refused before it left, or by user-api before it did anything. A
        // request this run put on record goes; one an earlier run left is
        // as unanswered as it was.
        Err(StartError::NotStarted(why)) => {
            if begun {
                let _ = record.settle();
            }
            return Err(failed(why));
        }
        Err(StartError::Unanswered(why)) => {
            return Err(failed(t!("worker_vps.start.unanswered", why))
                .hint(record.stays_hint(Stays::Unanswered)));
        }
    };
    let http = started["httpStatus"]
        .as_u64()
        .and_then(|status| u16::try_from(status).ok());
    let done = started["done"] == json!(true);
    let id = named_id(&started, id_field);
    let code = failure_code(&started);
    let answer = Answer::of(http, code, done, id.is_some(), again.is_some());
    let (status, reason) = (started["httpStatus"].clone(), reason(&started));
    let Some((message, why)) = answer.stays(&status, &reason) else {
        // It leaves the record: with the purchase, which the caller puts
        // there in the same write, or here, as nothing was made under it or
        // what was has been ended.
        return Ok(match id {
            Some(id) if answer == Answer::Made => Sent::Made { id, started },
            _ => {
                let stays = match record.settle() {
                    Err(error) if answer == Answer::Ended => Some(error),
                    _ => None,
                };
                Sent::Refused { started, stays }
            }
        });
    };
    Err(failed(message).hint(record.stays_hint(why)))
}

/// What is said of a start user-api refused: that its key was another
/// purchase's, or that what was bought under it has been ended (and, by
/// `stays`, that its request could not be taken off the record), when that
/// is what user-api says; else the caller's own hint.
pub(super) fn refused_hint(
    started: &Value,
    stays: Option<&str>,
    own: Option<String>,
) -> Option<String> {
    match failure_code(started) {
        Some("IDEMPOTENCY_CONFLICT") => Some(t!("worker_vps.start.other_purchase")),
        Some("START_ENDED") => Some(match stays {
            Some(error) => t!("worker_vps.start.ended_stays", error),
            None => t!("worker_vps.start.ended"),
        }),
        _ => own,
    }
}

/// Whether user-api refused a start for want of stock, or because the
/// region is down: what another region may not lack.
pub(super) fn elsewhere_may_do(started: &Value) -> bool {
    matches!(
        started["code"].as_str(),
        Some("OUT_OF_STOCK" | "REGION_DOWN")
    )
}

/// The account's API keys for the shared RPC as its dashboard gives them:
/// the primary one first, then its other active keys, each once.
pub(super) fn account_keys(message: &Value) -> Vec<zeroize::Zeroizing<String>> {
    let others = message["activeApiKeys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let mut keys: Vec<zeroize::Zeroizing<String>> = Vec::new();
    for key in message["apiKey"].as_str().into_iter().chain(others) {
        if !key.is_empty() && !keys.iter().any(|kept| kept.as_str() == key) {
            keys.push(zeroize::Zeroizing::new(key.to_owned()));
        }
    }
    keys
}

/// What the shared RPC makes of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accepted,
    /// 401 or 403: the key has ended, was revoked, has no plan, or is
    /// limited to other addresses than the one it was tried from.
    Refused,
    /// The RPC could not be asked, or answered something else.
    Unknown,
}

/// What the shared RPC makes of a key, from how it answered the call made
/// with it: the HTTP status, or `None` when no answer came (the RPC was
/// not reached, the connection broke, or nothing came in time).
///
/// Only 401 and 403 are the key's refusal. A rate limit (429), a failure
/// of the RPC's own (5xx), a redirect, any other status and silence say
/// nothing of the key, for it or against it: what becomes of such a key is
/// [`usable`]'s to say.
pub(super) fn verdict(answered: Option<reqwest::StatusCode>) -> Verdict {
    match answered {
        Some(status) if status.is_success() => Verdict::Accepted,
        Some(reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN) => {
            Verdict::Refused
        }
        _ => Verdict::Unknown,
    }
}

/// Where a key is asked about, and how long the answer is waited for: the
/// shared Solana RPC, which is given 8 seconds for one key. One pair, so
/// that a test reads what [`asked`] is handed.
pub(super) const QUESTION: (&str, Duration) =
    (erpc_core::endpoints::SHARED_RPC_URL, Duration::from_secs(8));

/// Asks the shared RPC whether it takes `key`, with a call that costs
/// next to nothing. Nothing of the answer is kept or shown: an error of
/// the HTTP client carries the URL, and the URL carries the key.
pub(super) async fn asked(key: zeroize::Zeroizing<String>) -> Verdict {
    let (base, wait) = QUESTION;
    asked_at(base, wait, key).await
}

/// [`asked`], of the RPC at `base` and waiting `wait` at most: the pair
/// [`QUESTION`], except in a test, which names a double of its own on
/// loopback.
pub(super) async fn asked_at(
    base: &str,
    wait: Duration,
    key: zeroize::Zeroizing<String>,
) -> Verdict {
    let Ok(mut url) = reqwest::Url::parse(base) else {
        return verdict(None);
    };
    url.query_pairs_mut().append_pair("api-key", &key);
    let Ok(client) = crate::rpc::call::client() else {
        return verdict(None);
    };
    let sent = client
        .post(url)
        .timeout(wait)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "getHealth" }))
        .send()
        .await;
    verdict(sent.ok().map(|answer| answer.status()))
}

/// The key to use, of the account's keys in order, and whether the shared
/// RPC accepted it.
///
/// The first it accepts is the one, and no key after it is asked about.
/// A key it could not be asked about is passed over for one it accepts:
/// the RPC being away says nothing for the key either. Only when it
/// accepts none is the first of those it could not be asked about the one
/// (not known to be a bad one), and by then every key was asked about.
/// `None` when it refuses every one.
pub(super) async fn usable<F, Asking>(
    keys: &[zeroize::Zeroizing<String>],
    ask: F,
) -> Option<(zeroize::Zeroizing<String>, bool)>
where
    F: Fn(zeroize::Zeroizing<String>) -> Asking,
    Asking: Future<Output = Verdict>,
{
    let mut unasked = None;
    for key in keys {
        match ask(key.clone()).await {
            Verdict::Accepted => return Some((key.clone(), true)),
            Verdict::Unknown => {
                unasked.get_or_insert_with(|| key.clone());
            }
            Verdict::Refused => {}
        }
    }
    unasked.map(|key| (key, false))
}
