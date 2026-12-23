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
//! They are kept until the console ends, a new conversation in it included,
//! and nowhere else: an erpc started afterwards knows nothing of them.

use core::cell::RefCell;

use serde_json::{Value, json};

use crate::actions::{StartError, purchase_key};

/// A start whose outcome is not known.
#[derive(Debug)]
struct OpenStart {
    /// What was asked for: the family and its fields.
    asked: Value,
    /// The key it was sent with.
    key: String,
}

/// The starts of a console whose outcome is not known.
#[derive(Debug, Default)]
pub struct OpenStarts(RefCell<Vec<OpenStart>>);

/// What `start_hourly_product` was asked for, by which its key is kept.
pub(crate) fn asked(input: &Value) -> Value {
    json!({ "family": input["family"], "fields": input["fields"] })
}

impl OpenStarts {
    /// None yet.
    #[must_use]
    pub const fn new() -> Self {
        Self(RefCell::new(Vec::new()))
    }

    /// Whether a request for `asked` was sent whose outcome is not known.
    pub(crate) fn has(&self, asked: &Value) -> bool {
        self.0.borrow().iter().any(|open| open.asked == *asked)
    }

    /// The key to send `asked` with: that of the request already sent for
    /// it, else a new one, kept from here on.
    ///
    /// # Errors
    ///
    /// As [`purchase_key`].
    pub(crate) fn key_for(&self, asked: &Value) -> Result<String, String> {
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

    /// What the model is given of the start of `asked`, and what becomes of
    /// its key. `again` is whether a request had been sent for it before.
    ///
    /// # Errors
    ///
    /// Why nothing was started, or that it is not known whether it was.
    pub(crate) fn learn(
        &self,
        asked: &Value,
        again: bool,
        sent: Result<Value, StartError>,
    ) -> Result<Value, String> {
        match sent {
            // Refused by the person, or before user-api did anything. That
            // says nothing about a request sent before this one.
            Err(StartError::NotStarted(why)) => {
                if !again {
                    self.forget(asked);
                }
                Err(why)
            }
            Err(StartError::Unanswered(why)) => Err(format!(
                "the start may or may not have gone through: {why}. {SEND_AGAIN}"
            )),
            Ok(mut answer) => {
                match outcome(&answer, again) {
                    Outcome::Settled => self.forget(asked),
                    Outcome::Unknown => answer["next"] = json!(SEND_AGAIN),
                    Outcome::Changed => answer["next"] = json!(CHANGED),
                }
                Ok(answer)
            }
        }
    }
}

/// What the model does about a start whose outcome is not known.
const SEND_AGAIN: &str = "Do not take it as started or as not started. If the user still wants \
     it, call start_hourly_product again with the same family and the same fields (after two \
     minutes when the code is PURCHASE_IN_PROGRESS): erpc sends it with the same purchase key, so \
     it is answered with what the first request started, or started now, and a second one is not \
     bought. With any other field it is another purchase. If the user no longer wants it, see in \
     my_services whether it is running, and end it there";

/// What the model does when what was bought under the key is no longer what
/// was asked for.
const CHANGED: &str = "An earlier request for this start went through, and what it started is no \
     longer as it was asked for (its plan, region or address was changed). It may be running and \
     charged: find it in my_services and tell the user. Do not start it again";

/// What an answer says of the start it was given for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Started, or certain to have started nothing, or its key starts
    /// nothing more. The next start of the same is a new purchase.
    Settled,
    /// Not known. The same key again.
    Unknown,
    /// Started by an earlier request, and not as it was asked for any more.
    Changed,
}

/// The rule `erpc worker deploy` keeps its record by: a request sent again
/// is settled only by the purchase itself, or by a code that says its key
/// starts nothing more. No other refusal of it says what became of the
/// first request. A first request, whose key nobody sent before, is also
/// settled by a certain refusal.
fn outcome(answer: &Value, again: bool) -> Outcome {
    let status = answer["httpStatus"].as_u64().unwrap_or_default();
    // Some routes give the code as the whole message.
    let code = answer["code"].as_str().or(answer["message"].as_str());
    let settled = match (status, code) {
        (200..=299, _) => answer["done"] == json!(true),
        // What was bought under the key has ended, or its start failed.
        (_, Some("START_ENDED" | "IDEMPOTENCY_KEY_CONSUMED" | "GPU_START_IDEMPOTENCY_FAILED")) => {
            true
        }
        (409, Some("IDEMPOTENCY_CONFLICT")) if again => return Outcome::Changed,
        // Refused before anything is written.
        (409, Some("OUT_OF_STOCK" | "REGION_DOWN")) => !again,
        (408 | 409 | 429, _) => false,
        (400..=499, _) => !again,
        _ => false,
    };
    if settled {
        Outcome::Settled
    } else {
        Outcome::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::{CHANGED, OpenStarts, SEND_AGAIN, asked};
    use crate::actions::StartError;
    use serde_json::{Value, json};

    fn vps(region: &str) -> Value {
        asked(&json!({ "family": "vps", "fields": { "productId": "prod_x", "region": region } }))
    }

    fn answer(status: u16, code: &str) -> Value {
        json!({ "httpStatus": status, "done": false, "code": code })
    }

    /// One start as the tool makes it: the key it is sent with, and what
    /// the model is given.
    fn start(
        starts: &OpenStarts,
        asked: &Value,
        sent: Result<Value, StartError>,
    ) -> (String, Result<Value, String>) {
        let again = starts.has(asked);
        let key = starts.key_for(asked).expect("a key");
        (key, starts.learn(asked, again, sent))
    }

    #[test]
    fn a_start_with_no_answer_is_sent_again_with_its_key_until_it_is_answered() {
        let starts = OpenStarts::new();
        let lost = || Err(StartError::Unanswered("timed out".to_owned()));
        let (first, said) = start(&starts, &vps("frankfurt"), lost());
        let said = said.expect_err("no answer");
        assert!(
            said.contains("may or may not") && said.contains(SEND_AGAIN),
            "{said}"
        );
        // Another region is another purchase.
        let (other, _) = start(&starts, &vps("tokyo"), lost());
        assert_ne!(first, other);
        // The same again: its key, whatever it is refused with, and also
        // when the person says no in between.
        for refusal in [
            answer(402, "INSUFFICIENT_CREDIT"),
            answer(409, "OUT_OF_STOCK"),
        ] {
            let (key, said) = start(&starts, &vps("frankfurt"), Ok(refusal));
            assert_eq!(key, first);
            assert_eq!(said.expect("an answer")["next"], json!(SEND_AGAIN));
        }
        let no = Err(StartError::NotStarted("the user said no".to_owned()));
        assert_eq!(start(&starts, &vps("frankfurt"), no).0, first);
        let made = json!({ "httpStatus": 200, "done": true, "replayed": true, "userVpsId": 7 });
        let (key, said) = start(&starts, &vps("frankfurt"), Ok(made.clone()));
        assert_eq!((key, said), (first.clone(), Ok(made)));
        // Answered: the next one is a new purchase, and the other start is
        // still open.
        assert_ne!(start(&starts, &vps("frankfurt"), lost()).0, first);
        assert_eq!(start(&starts, &vps("tokyo"), lost()).0, other);
        // Stopped while the request was out: nothing was learned of it.
        let left = starts.key_for(&vps("ny")).expect("a key");
        assert_eq!(start(&starts, &vps("ny"), lost()).0, left);
    }

    #[test]
    fn a_first_start_keeps_its_key_only_when_its_outcome_is_not_known() {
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
            (409, "START_ENDED", false),
            (402, "", false),
            (400, "PAYMENT_AUTH_REQUIRED", false),
        ] {
            let starts = OpenStarts::new();
            let (_, said) = start(&starts, &vps("ny"), Ok(answer(status, code)));
            assert_eq!(starts.has(&vps("ny")), kept, "{status} {code}");
            let next = said.expect("an answer").get("next").cloned();
            assert_eq!(next, kept.then(|| json!(SEND_AGAIN)), "{status} {code}");
        }
        // Refused before it left.
        let starts = OpenStarts::new();
        let refused = Err(StartError::NotStarted("the start was not sent".to_owned()));
        let _ = start(&starts, &vps("ny"), refused);
        assert!(!starts.has(&vps("ny")));
    }

    #[test]
    fn a_key_that_starts_nothing_more_is_given_up_and_a_changed_service_is_not_bought_again() {
        let open = || {
            let starts = OpenStarts::new();
            let _ = start(&starts, &vps("ny"), Ok(answer(502, "")));
            starts
        };
        for code in [
            "START_ENDED",
            "IDEMPOTENCY_KEY_CONSUMED",
            "GPU_START_IDEMPOTENCY_FAILED",
        ] {
            let starts = open();
            let _ = start(&starts, &vps("ny"), Ok(answer(409, code)));
            assert!(!starts.has(&vps("ny")), "{code}");
        }
        // The gRPC, Shreds and Unlimited routes name the conflict in the
        // message.
        for changed in [
            answer(409, "IDEMPOTENCY_CONFLICT"),
            json!({ "httpStatus": 409, "done": false, "message": "IDEMPOTENCY_CONFLICT" }),
        ] {
            let starts = open();
            let (_, said) = start(&starts, &vps("ny"), Ok(changed));
            assert_eq!(said.expect("an answer")["next"], json!(CHANGED));
            assert!(starts.has(&vps("ny")));
        }
    }
}
