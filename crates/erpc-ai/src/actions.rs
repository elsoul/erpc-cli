// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The tools that change the account: starting an hourly product paid from
//! ERPC Credit, and ending one. Each asks the person first through
//! [`Confirm`], with the price and the balance as user-api gives them, and
//! sends nothing without a yes. The read that goes with them, the hourly
//! catalogue, is here too.

use erpc_api::{account, hourly};

use erpc_auth::AuthClient;

use secrecy::SecretString;

use serde_json::{Map, Value, json};

use crate::confirm::{Confirm, Confirmation};

use crate::i18n::{t, tn};

use crate::starts::OpenStarts;

use crate::tools::{pick, read};

/// Euros from cents, as a person reads them: `€0.14`.
fn euros(cents: f64) -> String {
    format!("€{:.2}", cents / 100.0)
}

/// A product's name, by its id; `None` when user-api does not say.
async fn product_name(client: &AuthClient, token: &SecretString, id: &str) -> Option<String> {
    let product = account::read_query(client, token, account::PRODUCT_URL, &[("productId", id)])
        .await
        .ok()?;
    product
        .get("message")
        .unwrap_or(&product)
        .get("name")
        .and_then(Value::as_str)
        .map(|n| n.trim().to_owned())
}

/// The catalogue's entry for `family`.
fn catalog_family<'a>(catalog: &'a Value, family: &str) -> Option<&'a Value> {
    catalog
        .get("families")
        .and_then(Value::as_array)?
        .iter()
        .find(|f| f.get("family").and_then(Value::as_str) == Some(family))
}

fn plans(entry: &Value) -> &[Value] {
    entry
        .get("plans")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// `hourly_catalog`: what can be started hourly, with its price per hour
/// and the fields each family's start takes. With a family, its products'
/// names too.
pub(crate) async fn hourly_catalog(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let catalog = read(client, token, hourly::CATALOG_URL).await?;
    let only = input.get("family").and_then(Value::as_str);
    if let Some(name) = only
        && hourly::find(name).is_none()
    {
        return Err(format!("there is no hourly family {name}"));
    }
    let mut families = Vec::new();
    for entry in catalog
        .get("families")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = entry.get("family").and_then(Value::as_str) else {
            continue;
        };
        if only.is_some_and(|o| o != name) {
            continue;
        }
        let Some(family) = hourly::find(name) else {
            // A family this version does not know how to start.
            continue;
        };
        let gpu = family.name == "gpu";
        let mut out_plans = Vec::new();
        for plan in plans(entry) {
            if gpu {
                out_plans.push(crate::gpu::catalog_plan(plan));
                continue;
            }
            let mut p = pick(plan, &["productId", "tier"]);
            if let Some(cents) = plan.get("hourlyCents").and_then(Value::as_f64) {
                p["eurPerHour"] = json!(cents / 100.0);
            }
            if only.is_some()
                && let Some(id) = plan.get("productId").and_then(Value::as_str)
            {
                p["name"] = json!(product_name(client, token, id).await);
            }
            out_plans.push(p);
        }
        let mut out = json!({
            "family": name,
            "requiredFields": family.required,
            "optionalFields": family.optional,
            "plans": out_plans,
        });
        if gpu {
            out["note"] = json!(crate::gpu::START_NOTE);
        } else if family.name == "geyser-grpc" {
            out["note"] = json!(DEDICATED_GRPC_NOTE);
        }
        families.push(out);
    }
    Ok(json!({ "families": families }))
}

/// What a Dedicated gRPC start takes besides its plan and region. One way to
/// write the address: the same start is known by its fields as they are
/// written ([`crate::starts`]), so a second way would be another purchase.
const DEDICATED_GRPC_NOTE: &str = "whitelistIp is the one IPv4 address allowed to reach the server \
     at first, written without a prefix length: the public address the user's application connects \
     from, which only the user knows. More addresses are added in the ERPC dashboard once it runs. \
     Billing starts once the address is in place, not at the start";

/// The balance and what is drawing on it now, from the credit snapshot.
struct Credit {
    balance_cents: f64,
    burn_cents_per_hour: f64,
    hourly: Vec<Value>,
}

async fn credit(client: &AuthClient, token: &SecretString) -> Result<Credit, String> {
    let snapshot = read(client, token, account::CREDIT_SNAPSHOT_URL).await?;
    let m = snapshot.get("message").unwrap_or(&Value::Null);
    let number = |v: Option<&Value>| v.and_then(Value::as_f64).unwrap_or(0.0);
    Ok(Credit {
        balance_cents: number(m.get("balance").and_then(|b| b.get("balanceCents"))),
        burn_cents_per_hour: number(m.get("burnRateCentsPerHour")),
        hourly: m
            .get("hourlyResources")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    })
}

/// A random purchase key: the `idempotency-key` of one start. user-api
/// takes the same key sent again as the same purchase, so a start that got
/// no answer is retried with its key and never with a new one.
///
/// # Errors
///
/// A message when the system gives no randomness.
pub fn purchase_key() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("no randomness for the purchase key: {e}"))?;
    Ok(bytes.iter().fold(String::with_capacity(32), |mut out, b| {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    }))
}

/// Why a start came back with no reply from user-api to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// Nothing was started: refused here or by the person, never sent, or
    /// refused by user-api before it did anything.
    NotStarted(String),
    /// The request left, or may have, and no answer came back: the product
    /// may or may not have been started. Only the same key sent again is
    /// safe; a new one could buy a second.
    Unanswered(String),
}

impl core::fmt::Display for StartError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotStarted(why) => f.write_str(why),
            Self::Unanswered(why) => write!(
                f,
                "the start may or may not have gone through: {why}. See what the account is \
                 charged for by the hour before starting it again: a second start could buy a \
                 second one"
            ),
        }
    }
}

impl From<String> for StartError {
    fn from(why: String) -> Self {
        Self::NotStarted(why)
    }
}

impl From<&str> for StartError {
    fn from(why: &str) -> Self {
        Self::NotStarted(why.to_owned())
    }
}

/// What a start that returned no reply says of the purchase. A refused
/// session and a request that was never sent started nothing; anything
/// else (a timeout, a connection that broke) may have reached user-api.
fn unanswered(e: &erpc_api::ApiError) -> StartError {
    use erpc_api::ApiError;
    match e {
        ApiError::Unauthorized => StartError::NotStarted(format!("the start was refused: {e}")),
        ApiError::Http(erpc_auth::HttpError::Allowlist(_)) | ApiError::Malformed(_) => {
            StartError::NotStarted(format!("the start was not sent: {e}"))
        }
        _ => StartError::Unanswered(format!("no answer came back ({e})")),
    }
}

pub(crate) const NO_ONE_TO_ASK: &str = "this changes what the account pays for, and only the person at the \
     terminal can say yes to that; erpc ai without a terminal (-m in a script, --json) cannot. \
     Tell the user to ask in `erpc ai` at a terminal";

mod lifecycle;
mod operations;
mod runtime;
mod setup;

pub(crate) use lifecycle::create_credit_wallet;
use lifecycle::{follow, now_unix, top_up_question, transfer_of, uuid_v4};
pub use operations::end_hourly_product;
pub(crate) use operations::{end_hourly_product_schema, point_udp_line, point_udp_line_schema};
#[cfg(test)]
use operations::{pointing_refused, udp_question, udp_unread};
pub(crate) use runtime::top_up_credit;
#[cfg(test)]
use runtime::{Submitted, cancels_after_unclear_submit, classify_submit, refusal, report};
use runtime::{is_settled, state_of};
#[cfg(test)]
use setup::after_start;
use setup::{end_question, outcome};
pub use setup::{start_hourly_product, start_hourly_product_with_key};

#[cfg(test)]
mod tests {
    use super::{
        cancels_after_unclear_submit, classify_submit, end_question, euros, is_settled, outcome,
        refusal, report,
    };
    use crate::starts::OpenStarts;
    use erpc_api::hourly::Reply;
    use serde_json::json;

    fn reply(status: u16, body: serde_json::Value) -> erpc_api::gasless::Reply {
        erpc_api::gasless::Reply { status, body }
    }

    #[test]
    fn a_submit_is_accepted_refused_or_unclear_and_nothing_else() {
        use super::Submitted;
        // Accepted: 2xx with a state.
        assert!(matches!(
            classify_submit(Ok(reply(200, json!({ "state": "submitted" })))),
            Submitted::Accepted(_)
        ));
        // Refused outright: a definite 4xx in user-api's own words.
        assert!(matches!(
            classify_submit(Ok(reply(
                400,
                json!({ "code": "bad_signature", "message": "no" })
            ))),
            Submitted::Refused(_)
        ));
        assert!(matches!(
            classify_submit(Ok(reply(409, json!({ "message": "the session expired" })))),
            Submitted::Refused(_)
        ));
        // Not a refusal: a 4xx whose own state says the session moved on.
        for live in ["submitted", "relayed", "granted", "stuck"] {
            let sorted = classify_submit(Ok(reply(
                409,
                json!({ "code": "already_submitted", "state": live }),
            )));
            assert!(
                matches!(sorted, Submitted::Unclear(_)),
                "{live}: {sorted:?}"
            );
        }
        // ...while one that says nothing was taken is.
        assert!(matches!(
            classify_submit(Ok(reply(
                409,
                json!({ "message": "expired", "state": "expired" })
            ))),
            Submitted::Refused(_)
        ));
        // Unclear: no answer, a 5xx, a timeout, a rate limit, a 2xx with no
        // state or still `ready`, or a 4xx with no words. The signature may
        // have been taken.
        for unclear in [
            classify_submit(Ok(reply(200, json!({ "state": "ready" })))),
            classify_submit(Err(erpc_api::ApiError::Status(502))),
            classify_submit(Ok(reply(502, json!(null)))),
            classify_submit(Ok(reply(500, json!({ "message": "internal" })))),
            classify_submit(Ok(reply(503, json!({ "state": "ready" })))),
            classify_submit(Ok(reply(408, json!({ "message": "timeout" })))),
            classify_submit(Ok(reply(429, json!({ "code": "slow_down" })))),
            classify_submit(Ok(reply(200, json!({ "ok": true })))),
            classify_submit(Ok(reply(404, json!(null)))),
        ] {
            assert!(matches!(unclear, Submitted::Unclear(_)), "{unclear:?}");
        }
    }

    #[test]
    fn a_refusal_says_nothing_was_paid() {
        let out = refusal(
            &reply(400, json!({ "code": "bad_signature", "message": "no" })),
            "s",
            "buy 5 credits",
        );
        assert_eq!(out["state"], "refused");
        assert_eq!(out["code"], "bad_signature");
        assert_eq!(out["done"], false);
        assert_eq!(out["paid"], false);
        assert_eq!(out["httpStatus"], 400);
        assert_eq!(out["sessionId"], "s");
    }

    #[test]
    fn only_a_session_still_waiting_for_its_signature_is_cancelled() {
        assert!(cancels_after_unclear_submit("ready"));
        for state in [
            "submitted",
            "relayed",
            "",
            "granted",
            "stuck",
            "expired",
            "cancelled",
        ] {
            assert!(!cancels_after_unclear_submit(state), "{state}");
        }
    }

    #[test]
    fn an_unsettled_session_is_never_reported_bare() {
        let unsettled = |out: &serde_json::Value| {
            assert_eq!(out["done"], false);
            assert_eq!(out["sessionId"], "s");
            let message = out["message"].as_str().expect("a message");
            assert!(message.contains("Do not buy again"), "{message}");
            assert!(!message.contains("not sent"), "{message}");
        };
        // Settled, whichever way the submit went: the state, done when granted.
        for unclear in [false, true] {
            let granted = report(
                unclear,
                &reply(200, json!({ "state": "granted" })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(granted["state"], "granted");
            assert_eq!(granted["done"], true);
            let cancelled = report(
                unclear,
                &reply(200, json!({ "state": "cancelled" })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(cancelled["state"], "cancelled");
            assert_eq!(cancelled["done"], false);
            // Stuck is settled, and said in words that keep a person from
            // buying again.
            let stuck = report(
                unclear,
                &reply(200, json!({ "state": "stuck" })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(stuck["state"], "stuck");
            unsettled(&stuck);
        }
        // Accepted submit, still in flight after the follow: its state, and
        // the words that keep a person from buying again.
        for state in ["submitted", "relayed"] {
            let out = report(
                false,
                &reply(200, json!({ "state": state })),
                "s",
                "buy 5 credits",
            );
            assert_eq!(out["state"], state);
            unsettled(&out);
        }
        // Accepted submit, then a poll that could not be read: unknown.
        let out = report(false, &reply(503, json!(null)), "s", "buy 5 credits");
        assert_eq!(out["state"], "unknown");
        assert!(
            out["message"]
                .as_str()
                .expect("a message")
                .contains("HTTP 503")
        );
        unsettled(&out);
        // Unclear submit and anything but a settled state: unknown.
        for last in [
            reply(200, json!({ "state": "ready" })),
            reply(200, json!({ "state": "submitted" })),
            reply(200, json!({ "state": "relayed" })),
            reply(502, json!(null)),
        ] {
            let out = report(true, &last, "s", "buy 5 credits");
            assert_eq!(out["state"], "unknown", "{last:?}");
            unsettled(&out);
        }
    }

    #[test]
    fn only_a_settled_session_is_left_alone() {
        for state in ["granted", "stuck", "expired", "cancelled"] {
            assert!(is_settled(state), "{state}");
        }
        for state in ["ready", "submitted", "relayed", ""] {
            assert!(!is_settled(state), "{state}");
        }
    }

    #[tokio::test]
    async fn nothing_is_started_or_ended_without_someone_to_ask() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let start =
            json!({ "family": "vps", "fields": { "productId": "prod_x", "region": "tokyo" } });
        let starts = OpenStarts::new();
        let refused = super::start_hourly_product(&client, &token, &start, None, &starts).await;
        assert_eq!(refused, Err(super::NO_ONE_TO_ASK.to_owned()));
        let end = json!({ "productType": "vps", "userProductId": 7 });
        let refused = super::end_hourly_product(&client, &token, &end, None).await;
        assert_eq!(refused, Err(super::NO_ONE_TO_ASK.to_owned()));
        // A wrong family or a field the route does not take is refused first.
        let bad = json!({ "family": "vps", "fields": { "productId": "prod_x", "region": "tokyo", "price": 0 } });
        assert!(
            super::start_hourly_product(&client, &token, &bad, None, &starts)
                .await
                .unwrap_err()
                .contains("does not take price")
        );
    }

    #[test]
    fn a_start_answered_with_an_earlier_one_is_not_told_as_a_new_one() {
        let told = |family: &str, body: serde_json::Value| {
            let out = super::outcome(&Reply { status: 200, body }, "start it");
            let next = super::after_start(family, &out);
            (out, next)
        };
        let (_, next) = told("vps", json!({ "success": true, "userVpsId": 7 }));
        assert!(
            next.is_some_and(|n| n.contains("it was started")),
            "{next:?}"
        );
        for (family, body) in [
            (
                "vps",
                json!({ "success": true, "replayed": true, "userVpsId": 7 }),
            ),
            (
                "gpu",
                json!({ "success": true, "replayed": true, "userGpuInstanceId": 7 }),
            ),
            (
                "grpc-bundle",
                json!({ "success": true, "replayed": true, "userGrpcIds": [7, 8] }),
            ),
            (
                "erpc",
                json!({ "success": true, "alreadyRunning": true, "userErpcPlanHourlyId": 7 }),
            ),
        ] {
            let (_, next) = told(family, body);
            assert!(
                next.is_some_and(|n| n.contains("othing new was") || n.contains("nothing was")),
                "{family}: {next:?}"
            );
        }
        // What user-api warns of, and the rows of a bundle, are passed on.
        let (out, _) = told(
            "grpc-bundle",
            json!({ "success": true, "assignWarning": "no server yet", "userGrpcIds": [7, 8] }),
        );
        assert_eq!(out["assignWarning"], json!("no server yet"));
        assert_eq!(out["userGrpcIds"], json!([7, 8]));
    }

    #[tokio::test]
    async fn a_udp_line_is_pointed_only_at_an_address_and_port_and_only_with_someone_to_ask() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let point = |destination: &str| json!({ "subscriptionId": 42, "destination": destination, "region": "tokyo" });
        // What is wrong with the input is said before anything is asked.
        for bad in [
            "203.0.113.10",
            "203.0.113.10:0",
            "0.0.0.0:10001",
            "[2001:db8::1]:10001",
            "127.0.0.1:10001",
            "10.0.0.5:10001",
            "192.168.1.2:10001",
            "172.16.0.1:10001",
            "100.64.0.1:10001",
            "169.254.1.1:10001",
            "224.0.0.1:10001",
            "255.255.255.255:10001",
            "203.0.113.10:10001",
        ] {
            let refused = super::point_udp_line(&client, &token, &point(bad), Some(&Yes))
                .await
                .expect_err(bad);
            assert!(
                refused.contains("public IPv4 address and a UDP port"),
                "{refused}"
            );
        }
        let no_id = json!({ "destination": "203.0.113.10:10001", "region": "tokyo" });
        assert!(
            super::point_udp_line(&client, &token, &no_id, Some(&Yes))
                .await
                .expect_err("no id")
                .contains("subscriptionId")
        );
        // Nobody to ask: refused before user-api is asked anything, since
        // where a line sends is the person's to say.
        assert_eq!(
            super::point_udp_line(&client, &token, &point("8.8.8.8:10001"), None).await,
            Err(super::NO_ONE_TO_ASK.to_owned())
        );
    }

    #[test]
    fn the_person_is_told_where_a_udp_line_will_send_and_what_it_is_charged() {
        use erpc_api::udp::FAMILIES;
        let to: std::net::SocketAddrV4 = "203.0.113.10:10001".parse().expect("address");
        let said = |family, row: &serde_json::Value| {
            super::udp_question(family, row, 42, to, "tokyo").text()
        };
        let unpointed = json!({ "status": "provisioning", "destination": null });
        // Standard: charged already, wherever it points.
        let standard = said(&FAMILIES[0], &unpointed);
        assert!(
            standard.contains("UDP Forwarding Standard line 42 at 203.0.113.10:10001")
                && standard.contains("203.0.113.10:10001 from tokyo")
                && standard.contains("no server yet")
                && standard.contains("by the hour already")
                && standard.contains("UDP port 10001"),
            "{standard}"
        );
        // Premium: charged already too, pointed or not. The account bills
        // a line of either product from its purchase.
        let premium = said(&FAMILIES[1], &unpointed);
        assert!(
            premium.contains("UDP Forwarding Premium line 42")
                && premium.contains("no server yet")
                && premium.contains("by the hour already, pointed or not"),
            "{premium}"
        );
        assert!(!premium.contains("from when it is pointed"), "{premium}");
        let moved = json!({
            "status": "active", "destination": "203.0.113.9:10001", "region": "frankfurt",
        });
        let premium = said(&FAMILIES[1], &moved);
        assert!(
            premium.contains("by the hour already")
                && premium.contains("203.0.113.9:10001 from frankfurt"),
            "{premium}"
        );
        // A refused list is user-api's word, not a session to sign in again.
        let refusal = erpc_api::account::udp_forwarding_reply(
            403,
            r#"{"message":"this route is not open to erpc-cli"}"#,
        )
        .expect_err("refused");
        let unread = super::udp_unread(&FAMILIES[0], &refusal);
        assert!(
            unread.contains("not open to erpc-cli") && !unread.contains("erpc login"),
            "{unread}"
        );
    }

    #[tokio::test]
    async fn a_purchase_key_is_asked_for_only_once_the_start_is_about_to_leave() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let start =
            json!({ "family": "vps", "fields": { "productId": "prod_x", "region": "tokyo" } });
        // Nobody to ask: refused before a key is made or put on record.
        let asked = std::cell::Cell::new(false);
        let refused = super::start_hourly_product_with_key(&client, &token, &start, None, || {
            asked.set(true);
            Ok("0".repeat(32))
        })
        .await;
        assert_eq!(
            refused,
            Err(super::StartError::NotStarted(
                super::NO_ONE_TO_ASK.to_owned()
            ))
        );
        assert!(!asked.get());
        // A key is 32 hex digits, and no two are the same.
        let (a, b) = (
            super::purchase_key().expect("key"),
            super::purchase_key().expect("key"),
        );
        assert!(a.len() == 32 && a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn a_start_with_no_answer_is_not_said_to_be_unsent() {
        use super::{StartError, unanswered};
        use erpc_api::ApiError;
        // A timeout or a broken connection: the request may have arrived.
        let lost = ApiError::Http(erpc_auth::HttpError::Transport {
            host: "user-api.erpc.global",
            reason: "operation timed out".to_owned(),
        });
        let said = unanswered(&lost);
        assert!(matches!(said, StartError::Unanswered(_)), "{said:?}");
        let said = said.to_string();
        assert!(said.contains("may or may not have gone through"), "{said}");
        assert!(!said.contains("not sent"), "{said}");
        // A refused session started nothing, and neither did a request
        // that never left.
        for definite in [
            ApiError::Unauthorized,
            ApiError::Malformed("no body".to_owned()),
        ] {
            let said = unanswered(&definite);
            assert!(matches!(said, StartError::NotStarted(_)), "{said:?}");
        }
    }

    #[tokio::test]
    async fn a_top_up_without_a_wallet_or_a_person_sends_nothing() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let ask = json!({ "amountCredits": 500 });
        let refused = super::top_up_credit(&client, &token, &ask, None, None).await;
        assert!(refused.unwrap_err().contains("no wallet support"));
        for bad in [
            json!({}),
            json!({ "amountCredits": 0 }),
            json!({ "amountCredits": 10_001 }),
        ] {
            let refused = super::top_up_credit(&client, &token, &bad, None, None).await;
            assert!(refused.unwrap_err().contains("1 to 10,000"), "{bad}");
        }
    }

    /// A wallet that is set up already, and makes none.
    struct SetUp;

    impl crate::confirm::CreditWallet for SetUp {
        fn address(&self) -> Result<erpc_wallet::evm::Address, String> {
            erpc_wallet::evm::Address::parse("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826")
                .map_err(|e| e.to_string())
        }
        fn key(&self) -> Result<erpc_wallet::evm::EvmKey, String> {
            Err("not in tests".to_owned())
        }
        fn vault(&self) -> Option<String> {
            None
        }
        fn create<'a>(
            &'a self,
            _: &'a str,
            _: bool,
        ) -> core::pin::Pin<Box<dyn Future<Output = Result<erpc_wallet::evm::Address, String>> + 'a>>
        {
            panic!("a wallet that exists is never replaced")
        }
    }

    /// No wallet configured here; one erpc made before is in 1Password.
    struct InOnePassword(std::cell::Cell<bool>);

    impl crate::confirm::CreditWallet for InOnePassword {
        fn address(&self) -> Result<erpc_wallet::evm::Address, String> {
            Err("none here".to_owned())
        }
        fn existing(&self) -> Option<String> {
            None
        }
        fn key(&self) -> Result<erpc_wallet::evm::EvmKey, String> {
            Err("not in tests".to_owned())
        }
        fn vault(&self) -> Option<String> {
            None
        }
        fn find(
            &self,
        ) -> core::pin::Pin<
            Box<dyn Future<Output = Result<Option<crate::confirm::FoundWallet>, String>> + '_>,
        > {
            Box::pin(async {
                Ok(Some(crate::confirm::FoundWallet {
                    address: SetUp.address()?,
                    reference: "op://v/i/private_key".to_owned(),
                    vault: "Private".to_owned(),
                    others: 0,
                }))
            })
        }
        fn adopt<'a>(
            &'a self,
            found: &'a crate::confirm::FoundWallet,
            _: bool,
        ) -> core::pin::Pin<Box<dyn Future<Output = Result<erpc_wallet::evm::Address, String>> + 'a>>
        {
            self.0.set(true);
            Box::pin(async move { Ok(found.address) })
        }
        fn create<'a>(
            &'a self,
            _: &'a str,
            _: bool,
        ) -> core::pin::Pin<Box<dyn Future<Output = Result<erpc_wallet::evm::Address, String>> + 'a>>
        {
            panic!("a wallet in 1Password is used, not a second one made")
        }
    }

    struct Yes;

    impl crate::confirm::Confirm for Yes {
        fn confirm<'a>(
            &'a self,
            _: &'a crate::confirm::Confirmation,
        ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
            Box::pin(async { true })
        }
    }

    #[tokio::test]
    async fn the_wallet_in_1password_is_used_rather_than_a_second_made() {
        let wallet = InOnePassword(std::cell::Cell::new(false));
        let out = super::create_credit_wallet(&json!({}), Some(&Yes), Some(&wallet))
            .await
            .expect("set up");
        assert_eq!(out["found"], json!(true));
        assert!(wallet.0.get(), "adopted");
        let configured = super::create_credit_wallet(&json!({}), None, Some(&SetUp))
            .await
            .expect("the configured one");
        assert_eq!(configured["already"], json!(true));
    }

    #[tokio::test]
    async fn an_existing_wallet_is_kept_and_none_is_made_without_a_person() {
        // SetUp's create panics: the configured wallet is answered with.
        let kept = super::create_credit_wallet(&json!({}), None, Some(&SetUp)).await;
        assert_eq!(kept.expect("kept")["already"], json!(true));
        let none = super::create_credit_wallet(&json!({}), None, None).await;
        assert!(none.is_err());
    }

    #[test]
    fn a_top_up_asks_in_the_language_of_the_run() {
        use erpc_core::i18n::Lang;
        let session = json!({ "quote": {
            "totalEurc": "5.05", "subtotalEurc": "5.00", "vatAmountEurc": "0.05",
            "vatRate": "1%", "quoteExpiresAt": "2026-11-02T10:00:00Z",
        }});
        let payer = erpc_wallet::evm::Address::parse("0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826")
            .expect("an address");
        let to = erpc_wallet::evm::Address::parse(erpc_wallet::eurc::TREASURY).expect("treasury");
        let ask = |lang, credits| {
            crate::i18n::speaking(lang, || {
                super::top_up_question(credits, &session, 5_050_000, &payer, &to).text()
            })
        };
        let english = ask(Lang::En, 500);
        assert!(
            english.starts_with("Buy 500 ERPC Credits for 5.05 EURC from your wallet?"),
            "{english}"
        );
        assert!(ask(Lang::En, 1).starts_with("Buy 1 ERPC Credit for"));
        let chinese = ask(Lang::Zh, 500);
        assert!(
            chinese.starts_with("从你的钱包支付 5.05 EURC，购买 500 ERPC 积分？"),
            "{chinese}"
        );
        assert!(chinese.contains("增值税") && chinese.contains("0.05 EURC（税率 1%）"));
        let russian = ask(Lang::Ru, 500);
        assert!(
            russian.starts_with("Купить 500 кредитов ERPC за 5.05 EURC"),
            "{russian}"
        );
        assert!(ask(Lang::Ru, 3).starts_with("Купить 3 кредита ERPC"));
        assert!(ask(Lang::Ru, 21).starts_with("Купить 21 кредит ERPC"));
        assert!(russian.contains("Итого") && russian.contains(&payer.to_string()));
        // The money and both ends are in every language, as they are.
        for text in [&english, &chinese, &russian] {
            assert!(text.contains("5.05 EURC") && text.contains("2026-11-02T10:00:00Z"));
        }
    }

    #[test]
    fn a_session_that_is_not_eurc_on_base_is_not_signed() {
        let ready = |contract: &str| {
            json!({
                "quote": { "totalEurcAtomic": "5050000" },
                "typedData": {
                    "domain": { "name": "EURC", "version": "2", "chainId": 8453, "verifyingContract": contract },
                    "primaryType": "TransferWithAuthorization",
                    "message": {
                        "from": "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826",
                        "to": erpc_wallet::eurc::TREASURY,
                        "value": "5050000", "validAfter": "0", "validBefore": "1792900000",
                        "nonce": format!("0x{}", "11".repeat(32)),
                    },
                },
            })
        };
        let (transfer, quoted) =
            super::transfer_of(&ready(erpc_wallet::eurc::EURC_CONTRACT)).expect("eurc");
        assert_eq!((transfer.value, quoted), (5_050_000, 5_050_000));
        assert!(super::transfer_of(&ready("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")).is_err());
    }

    #[test]
    fn money_reads_as_euros() {
        assert_eq!(euros(14.0), "€0.14");
        assert_eq!(euros(729.0 * 24.0), "€174.96");
    }

    #[test]
    fn an_outcome_keeps_the_product_ids_and_drops_stripes() {
        let reply = Reply {
            status: 200,
            body: json!({
                "success": true, "userVpsId": 7, "stripeSubscriptionId": "sub_x",
                "stripeSubscriptionItemId": "si_x", "provisioningPending": true
            }),
        };
        let out = outcome(&reply, "start VPS");
        assert_eq!(out["done"], json!(true));
        assert_eq!(out["userVpsId"], json!(7));
        assert!(out.get("stripeSubscriptionId").is_none());
        assert!(out.get("stripeSubscriptionItemId").is_none());
        let refused = Reply {
            status: 400,
            body: json!({ "success": false, "message": "no stock", "code": "OUT_OF_STOCK" }),
        };
        let out = outcome(&refused, "start VPS");
        assert_eq!(out["done"], json!(false));
        assert_eq!(out["code"], json!("OUT_OF_STOCK"));
        assert!(out.get("subscriptionId").is_none());
    }

    #[test]
    fn an_outcome_surfaces_a_gpu_by_its_id_and_drops_what_runs_it() {
        // A GPU start: the GPU comes back as `instance`.
        let reply = Reply {
            status: 202,
            body: json!({
                "success": true, "replayed": false, "workflowId": "wf-101",
                "instance": {
                    "userGpuInstanceId": 101, "status": "provisioning", "priceId": "p1",
                    "maxBudgetEurCents": 156, "expiresAt": "2026-12-11T12:00:00.000Z",
                    "machineName": "vm-1"
                }
            }),
        };
        let out = outcome(&reply, "start ERPC GPU");
        assert_eq!(out["done"], json!(true));
        assert_eq!(out["userGpuInstanceId"], json!(101));
        assert_eq!(out["gpu"]["status"], json!("provisioning"));
        assert_eq!(out["gpu"]["maxBudgetEurCents"], json!(156));
        assert!(out.get("workflowId").is_none());
        assert!(out.get("instance").is_none());
        assert!(out["gpu"].get("priceId").is_none());
        assert!(out["gpu"].get("machineName").is_none());
    }

    #[test]
    fn ending_a_gpu_says_the_hour_begun_is_paid_and_no_other_product_does() {
        use crate::i18n::t;
        let hour = t!("confirm.gpu.end_hour");
        assert!(!hour.contains("confirm."), "the line has its words: {hour}");
        let lines = |family: &str| -> Vec<String> {
            end_question(family, "ERPC GPU", family, 101, 78.0)
                .lines
                .into_iter()
                .map(|(_, value)| value)
                .collect()
        };
        let gpu = lines("gpu");
        assert!(gpu.contains(&hour), "{gpu:?}");
        // One still being set up is asked about with the same line, and it
        // has not been charged.
        let en = crate::i18n::speaking(erpc_core::i18n::Lang::En, || t!("confirm.gpu.end_hour"));
        assert!(
            en.contains("still being set up has not been charged"),
            "{en}"
        );
        // Its disk goes too, and that is still said.
        assert!(gpu.contains(&t!("confirm.gpu.disk")), "{gpu:?}");
        assert!(!lines("vps").contains(&hour));
    }

    #[test]
    fn an_outcome_surfaces_the_id_of_a_nested_subscription() {
        // A UDP Forwarding start: the line comes back as `subscription`.
        let reply = Reply {
            status: 200,
            body: json!({
                "success": true,
                "subscription": {
                    "id": 42, "productKey": "one_hop_direct", "status": "provisioning",
                    "stripeSubscriptionId": "sub_x"
                },
                "receipt": { "stripeInvoiceId": "in_x" },
                "replayed": false
            }),
        };
        let out = outcome(&reply, "start UDP Forwarding Standard");
        assert_eq!(out["done"], json!(true));
        assert_eq!(out["subscriptionId"], json!(42));
        assert!(out.get("subscription").is_none());
        assert!(out.get("receipt").is_none());
        // A subscription without an id names none.
        let unnamed = Reply {
            status: 200,
            body: json!({ "success": true, "subscription": { "status": "provisioning" } }),
        };
        assert!(outcome(&unnamed, "start").get("subscriptionId").is_none());
    }

    #[test]
    fn a_refused_pointing_tells_the_model_whether_to_try_again() {
        use erpc_api::ApiError;
        let said = |e: &ApiError| super::pointing_refused(e, 7, "8.8.8.8:10001", "frankfurt");
        let later = said(&ApiError::Refused {
            status: 409,
            message: "UDP_FORWARDING_PREMIUM_APPLY_IN_PROGRESS".to_owned(),
        });
        assert!(later.contains("try again in a minute"), "{later}");
        let never = said(&ApiError::Refused {
            status: 400,
            message: "INVALID_DESTINATION: not a public address".to_owned(),
        });
        assert!(
            never.contains("do not try again") && !never.contains("in a minute"),
            "{never}"
        );
        let signed_out = said(&ApiError::Unauthorized);
        assert!(
            signed_out.contains("signs in again") && !signed_out.contains("in a minute"),
            "{signed_out}"
        );
    }
}
