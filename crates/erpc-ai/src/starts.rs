// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The hourly starts whose outcome erpc does not know, each with its
//! purchase key.
//!
//! user-api takes the same key sent again as the same purchase, and another
//! key as another purchase. So a start that got no answer, or one that does
//! not say what became of it, is kept here by what was asked for. When the
//! same is asked for again, it is sent with its key: user-api answers with
//! what the first request started, or starts it now, and sells no second one.
//!
//! A session keeps them until the console ends, a new conversation in it
//! included, and they are saved with the conversation, so that one picked up
//! again still has them. A conversation begun in another erpc knows nothing
//! of them.

use core::cell::RefCell;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::actions::{StartError, purchase_key};

/// A start whose outcome is not known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OpenStart {
    /// What was asked for: the family and its fields.
    asked: Value,
    /// The key it was sent with. It names a purchase and opens nothing: a
    /// request with it needs the account's session all the same.
    key: String,
}

/// The starts of a session whose outcome is not known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OpenStarts(RefCell<Vec<OpenStart>>);

/// What `start_hourly_product` was asked for, by which its key is kept: two
/// inputs that send the same start are the same here. A GPU's budget is
/// the one given, not the one erpc works out, which follows the price.
fn asked(input: &Value) -> Value {
    let mut fields = input["fields"].as_object().cloned().unwrap_or_default();
    fields.retain(|_, value| !value.is_null());
    json!({ "family": input["family"], "fields": fields })
}

impl OpenStarts {
    /// None yet.
    #[must_use]
    pub const fn new() -> Self {
        Self(RefCell::new(Vec::new()))
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.borrow().is_empty()
    }

    fn has(&self, asked: &Value) -> bool {
        self.0.borrow().iter().any(|open| open.asked == *asked)
    }

    /// The key to send `asked` with: that of the request already sent for
    /// it, else a new one, kept from here on.
    fn key_for(&self, asked: &Value) -> Result<String, String> {
        let mut open = self.0.borrow_mut();
        if let Some(sent) = open.iter().find(|open| open.asked == *asked) {
            return Ok(sent.key.clone());
        }
        let key = purchase_key()?;
        open.push(OpenStart {
            asked: asked.clone(),
            key: key.clone(),
        });
        Ok(key)
    }

    fn forget(&self, asked: &Value) {
        self.0.borrow_mut().retain(|open| open.asked != *asked);
    }

    /// One start of what `input` asks for. `send` makes the request, asking
    /// for its key once the person has said yes and it is about to leave;
    /// what comes back is what the model is given.
    ///
    /// # Errors
    ///
    /// Why nothing was started, or that it is not known whether it was.
    pub(crate) async fn start(
        &self,
        input: &Value,
        send: impl AsyncFnOnce(&dyn Fn() -> Result<String, String>) -> Result<Value, StartError>,
    ) -> Result<Value, String> {
        let asked = asked(input);
        // Whether a request had been sent for it before this one.
        let again = self.has(&asked);
        match send(&|| self.key_for(&asked)).await {
            // Refused by the person, or before user-api did anything. That
            // says nothing about a request sent before this one.
            Err(StartError::NotStarted(why)) => {
                if !again {
                    self.forget(&asked);
                }
                Err(why)
            }
            Err(StartError::Unanswered(why)) => Err(format!(
                "the start may or may not have gone through: {why}. {SEND_AGAIN}"
            )),
            Ok(mut answer) => {
                match outcome(&answer, again) {
                    Outcome::Settled => self.forget(&asked),
                    Outcome::Unknown => answer["next"] = json!(SEND_AGAIN),
                    Outcome::Refused => answer["next"] = json!(REFUSED),
                    Outcome::Ended => {
                        self.forget(&asked);
                        answer["next"] = json!(ENDED);
                    }
                    Outcome::Changed => {
                        self.forget(&asked);
                        answer["next"] = json!(CHANGED);
                    }
                }
                Ok(answer)
            }
        }
    }
}

/// Where the model finds what the account runs by the hour. The ERPC and AI
/// plans have no list of their own in `my_services`.
macro_rules! look {
    () => {
        "in my_services and in credit_balance's hourlyResources (an ERPC or AI plan is only in the \
         second)"
    };
}

/// What the model does about a start whose outcome is not known.
const SEND_AGAIN: &str = concat!(
    "Do not take it as started or as not started: it may be running and charged. If the user still \
     wants it, call start_hourly_product again with the same family and the same fields (after two \
     minutes when the code is PURCHASE_IN_PROGRESS). In this conversation, also when it is \
     continued later, erpc sends that as the same purchase, so it is answered with what the first \
     request started, or started now, and a second one is not bought. With any other field, or in \
     another conversation, it is another purchase. If the user no longer wants it, see whether it \
     is running, ",
    look!(),
    ", and end it"
);

/// What the model does when a start sent again is refused. Sending it once
/// more would only be refused again, so what the account has comes first.
const REFUSED: &str = concat!(
    "This request was refused, and that does not say what became of the one sent before it, which \
     may be running and charged. Look for that one first, ",
    look!(),
    ". One the user had before it is another one: compare the dates where there are any, and ask \
     the user when you cannot tell. If it is there, the start had gone through: tell the user. A \
     list under unreadable or refused was not read, so it does not say that nothing runs. If it is \
     not there after two minutes either, tell the user what this refusal says and what you could \
     not read. Once the refusal is settled and they still want it, call start_hourly_product again \
     with the same family and the same fields: erpc sends that as the same purchase. With any \
     other field it is another purchase"
);

/// What the model does when what was bought under the key is over. That can
/// be this very request: one ended while it was starting. user-api's own
/// message asks for a new key, which only erpc can choose.
const ENDED: &str = "This start is over. What was bought with it, by this request or by an earlier \
     one for the same, has ended or is ending, or it failed and was taken back; an hour of it may \
     have been charged. Tell the user. Call start_hourly_product again only if the user, told of \
     that, asks for a new one: erpc then sends it as a new purchase";

/// What the model does when what was bought under the key is no longer what
/// was asked for.
const CHANGED: &str = concat!(
    "Nothing was started now. An earlier request for this start had gone through, and what it \
     started is no longer as it was asked for: its plan, region, address, time or budget was \
     changed, or it has ended since. Find it ",
    look!(),
    " and tell the user. Start another one only if the user, told of that one, asks for one more: \
     it is a new purchase"
);

/// What an answer says of the start it was given for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Started, or certain to have started nothing. The next start of the
    /// same is a new purchase.
    Settled,
    /// Not known. The same key again.
    Unknown,
    /// Not known: the request sent again was refused, for a reason of its
    /// own.
    Refused,
    /// Started, by this request or an earlier one, and over: its key starts
    /// nothing more.
    Ended,
    /// Started by an earlier request, and not as it was asked for any more.
    Changed,
}

/// What `answer`, from [`crate::actions`], says of its start.
///
/// A request sent again is settled only by the purchase itself, named, or
/// by a code that says its key starts nothing more: no other refusal of it
/// says what became of the first request. A first request, whose key nobody
/// sent before, is also settled by a refusal that is certain. `erpc worker
/// deploy` reads an answer much alike for its record, but keeps a request
/// whose purchase was changed since: it has no one to tell of it.
fn outcome(answer: &Value, again: bool) -> Outcome {
    let status = answer["httpStatus"].as_u64().unwrap_or_default();
    // Some routes give the code as the whole message.
    let code = answer["code"].as_str().or(answer["message"].as_str());
    match (status, code) {
        (200..=299, _) if answer["done"] == json!(true) && names_one(answer) => Outcome::Settled,
        (200..=299, _) => Outcome::Unknown,
        // What was bought under the key has ended, or its start failed.
        (_, Some("START_ENDED" | "IDEMPOTENCY_KEY_CONSUMED" | "GPU_START_IDEMPOTENCY_FAILED")) => {
            Outcome::Ended
        }
        // The ERPC plan asked for is running.
        (_, Some("PAID_HOUR_TOKENS_USED_UP")) => Outcome::Settled,
        (409, Some("IDEMPOTENCY_CONFLICT")) if again => Outcome::Changed,
        // Refused before anything is written.
        (
            409,
            Some(
                "OUT_OF_STOCK"
                | "REGION_DOWN"
                | "UDP_FORWARDING_NO_REGION_AVAILABLE"
                | "UDP_FORWARDING_PREMIUM_NOT_ON_SALE"
                | "GPU_NOT_ON_SALE"
                | "GPU_SKU_LAUNCH_UNAVAILABLE",
            ),
        ) => refused(again),
        (408 | 409 | 429, _) => Outcome::Unknown,
        (400..=499, _) => refused(again),
        _ => Outcome::Unknown,
    }
}

/// What a refusal that is certain says of the start: all of it when nobody
/// sent its key before, and nothing of the request that did.
const fn refused(again: bool) -> Outcome {
    if again {
        Outcome::Refused
    } else {
        Outcome::Settled
    }
}

/// Whether an answer names what it started, by its id or, for a bundle of
/// several rows, their ids. A 2xx erpc could not read names nothing.
fn names_one(answer: &Value) -> bool {
    answer.as_object().is_some_and(|fields| {
        fields.iter().any(|(name, value)| {
            (name.ends_with("Id") && !value.is_null())
                || (name.ends_with("Ids") && value.as_array().is_some_and(|ids| !ids.is_empty()))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{CHANGED, ENDED, OpenStarts, REFUSED, SEND_AGAIN};
    use crate::actions::StartError;
    use serde_json::{Value, json};

    fn vps(region: &str) -> Value {
        json!({ "family": "vps", "fields": { "productId": "prod_x", "region": region } })
    }

    fn answer(status: u16, code: &str) -> Value {
        json!({ "httpStatus": status, "done": false, "code": code })
    }

    fn lost() -> Result<Value, StartError> {
        Err(StartError::Unanswered("timed out".to_owned()))
    }

    /// One start answered with `back`: the key it was sent with, and what
    /// the model is given.
    async fn start(
        starts: &OpenStarts,
        input: &Value,
        back: Result<Value, StartError>,
    ) -> (String, Result<Value, String>) {
        let mut sent = String::new();
        let said = starts
            .start(input, async |key| {
                sent = key().expect("a key");
                back
            })
            .await;
        (sent, said)
    }

    #[tokio::test]
    async fn a_start_with_no_answer_is_sent_again_with_its_key_until_it_is_answered() {
        let starts = OpenStarts::new();
        let (first, said) = start(&starts, &vps("frankfurt"), lost()).await;
        let said = said.expect_err("no answer");
        assert!(
            said.contains("may or may not") && said.contains(SEND_AGAIN),
            "{said}"
        );
        // Another region is another purchase.
        let (other, _) = start(&starts, &vps("tokyo"), lost()).await;
        assert_ne!(first, other);
        // The same again: its key, whatever it is refused with, and also
        // when the person says no in between or the answer cannot be read.
        // A refusal sends the model to what the account has, not back here.
        for (back, next) in [
            (answer(402, "INSUFFICIENT_CREDIT"), REFUSED),
            (answer(400, ""), REFUSED),
            (answer(409, "OUT_OF_STOCK"), REFUSED),
            (answer(429, ""), SEND_AGAIN),
            (json!({ "httpStatus": 200, "done": true }), SEND_AGAIN),
        ] {
            let (key, said) = start(&starts, &vps("frankfurt"), Ok(back)).await;
            assert_eq!(key, first);
            assert_eq!(said.expect("an answer")["next"], json!(next));
        }
        let no = || Err(StartError::NotStarted("the user said no".to_owned()));
        assert_eq!(start(&starts, &vps("frankfurt"), no()).await.0, first);
        let made = json!({ "httpStatus": 200, "done": true, "replayed": true, "userVpsId": 7 });
        let (key, said) = start(&starts, &vps("frankfurt"), Ok(made.clone())).await;
        assert_eq!((key, said), (first.clone(), Ok(made)));
        // Answered: the next one is a new purchase, and the other start is
        // still open.
        assert_ne!(start(&starts, &vps("frankfurt"), lost()).await.0, first);
        assert_eq!(start(&starts, &vps("tokyo"), lost()).await.0, other);
        // Refused before it left: nothing to remember.
        let (key, _) = start(&starts, &vps("ny"), no()).await;
        assert_ne!(start(&starts, &vps("ny"), lost()).await.0, key);
    }

    #[tokio::test]
    async fn a_start_is_known_by_what_it_sends() {
        for (one, same) in [
            (
                json!({ "family": "udp-forwarding" }),
                json!({ "family": "udp-forwarding", "fields": {} }),
            ),
            (
                json!({ "family": "gpu", "fields": { "tier": "l4", "maxBudgetEurCents": null } }),
                json!({ "family": "gpu", "fields": { "tier": "l4" } }),
            ),
        ] {
            let starts = OpenStarts::new();
            let (key, _) = start(&starts, &one, lost()).await;
            assert_eq!(start(&starts, &same, lost()).await.0, key, "{same}");
        }
    }

    #[tokio::test]
    async fn a_first_start_keeps_its_key_only_when_its_outcome_is_not_known() {
        // A first start can be over too: ended while it was starting.
        let starts = OpenStarts::new();
        let (_, said) = start(&starts, &vps("ny"), Ok(answer(409, "START_ENDED"))).await;
        assert_eq!(said.expect("an answer")["next"], json!(ENDED));
        assert!(starts.is_empty());
        for (status, code, kept) in [
            (502, "", true),
            (500, "", true),
            (429, "", true),
            (408, "", true),
            (409, "PURCHASE_IN_PROGRESS", true),
            (409, "SOMETHING_NEW", true),
            (200, "", true),
            (409, "OUT_OF_STOCK", false),
            (409, "REGION_DOWN", false),
            (409, "UDP_FORWARDING_NO_REGION_AVAILABLE", false),
            (409, "GPU_NOT_ON_SALE", false),
            (409, "PAID_HOUR_TOKENS_USED_UP", false),
            (402, "", false),
            (400, "PAYMENT_AUTH_REQUIRED", false),
        ] {
            let starts = OpenStarts::new();
            let (_, said) = start(&starts, &vps("ny"), Ok(answer(status, code))).await;
            assert_eq!(!starts.is_empty(), kept, "{status} {code}");
            let next = said.expect("an answer").get("next").cloned();
            assert_eq!(next, kept.then(|| json!(SEND_AGAIN)), "{status} {code}");
        }
        // A bundle of several rows is named by their ids.
        for (ids, kept) in [(json!([7, 8]), false), (json!([]), true)] {
            let starts = OpenStarts::new();
            let made = json!({ "httpStatus": 200, "done": true, "userGrpcIds": ids });
            let _ = start(&starts, &vps("ny"), Ok(made)).await;
            assert_eq!(!starts.is_empty(), kept, "{ids}");
        }
    }

    #[tokio::test]
    async fn a_key_that_starts_nothing_more_is_given_up_and_a_changed_service_is_told_of() {
        let open = async || {
            let starts = OpenStarts::new();
            let _ = start(&starts, &vps("ny"), Ok(answer(502, ""))).await;
            assert!(!starts.is_empty());
            starts
        };
        for code in [
            "START_ENDED",
            "IDEMPOTENCY_KEY_CONSUMED",
            "GPU_START_IDEMPOTENCY_FAILED",
        ] {
            let starts = open().await;
            let (_, said) = start(&starts, &vps("ny"), Ok(answer(409, code))).await;
            assert_eq!(said.expect("an answer")["next"], json!(ENDED), "{code}");
            assert!(starts.is_empty(), "{code}");
        }
        // The gRPC, Shreds and Unlimited routes name the conflict in the
        // message.
        for changed in [
            answer(409, "IDEMPOTENCY_CONFLICT"),
            json!({ "httpStatus": 409, "done": false, "message": "IDEMPOTENCY_CONFLICT" }),
        ] {
            let starts = open().await;
            let (_, said) = start(&starts, &vps("ny"), Ok(changed)).await;
            assert_eq!(said.expect("an answer")["next"], json!(CHANGED));
            assert!(starts.is_empty());
        }
    }
}
