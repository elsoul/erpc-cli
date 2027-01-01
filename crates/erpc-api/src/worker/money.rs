// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Starting, switching and ending what an erpc worker environment runs on,
//! through the account's worker routes: the servers and data lines are paid
//! for by the hour, and the account records each in the environment as it
//! starts it and takes it off as it ends it.
//!
//! **A start** is sent with a [`StartKey`] the caller has kept first. The
//! same key sent again is the same start, never a second purchase. The
//! answer says whether it is sent again:
//! - [`super::Code::StartPending`] with [`Refusal::retry`], and
//!   [`super::Code::PurchaseUnavailable`]: this start may have bought what
//!   it was for. The same key is sent again, or [`retry_start`] names
//!   [`Refusal::start_id`]; never a new key.
//! - [`super::Code::StartPending`] without [`Refusal::retry`]: another start
//!   of the environment is open ([`Refusal::start_id`]), and this key bought
//!   nothing. That start is settled first; this key is sent again only if
//!   the environment, read again then, shows the other start did not buy
//!   what this one is for.
//! - No answer at all (a failed connection, a timeout, a reply that could
//!   not be read): it is not known to have bought nothing. The key is kept
//!   and sent again, never a new one.
//! - [`super::Code::StartEnded`] (what it was buying was ended meanwhile)
//!   and [`super::Code::StartUnsettled`], **whatever its reason**, one this
//!   version does not know included: the key is never sent to a start
//!   again, and the start is not retried ([`retry_start`] sends a start
//!   that is still open again under the same purchase) unless the reason
//!   says so. What comes next is the reason's, by the request it answered
//!   ([`super::Code::StartUnsettled`]); another purchase takes a new key.
//!
//! A key that was lost is found again through the environment's open
//! starts ([`list_starts`]), and when there is none, through its servers
//! and lines ([`super::get_env`]): more than before means the start bought
//! what it was for.
//!
//! **An end** names what it ends by the id the environment shows it with,
//! so an end sent after a switch cannot end another server. The account
//! ends the product and takes it off the environment; one that is no longer
//! the account's is taken off without an end. An end can also be refused
//! with the product's own failure, passed on as it came: an upper-case
//! code with no details, read as [`Other`](super::Code::Other) unless this
//! version names it (as [`super::Code::PaymentAuthRequired`]); among them
//! `RATE_LIMITED`, `LOCK_HELD`, `OPERATION_IN_PROGRESS` and
//! `ROW_CHANGED_RETRY` pass if sent again later. Its message says what
//! happened.
//!
//! **A caller does not send a repoint and an end of a server for the same
//! environment at the same time**, and this module does not keep them
//! apart: a line could be left pointing at an address that is no longer
//! the account's.
//!
//! The requests that can take a while on the account's side (starts,
//! retries, resolves, ends, repoints, and deletes that end what they hold)
//! are each given [`SLOW_TIMEOUT`]; the others, the usual one.

use core::time::Duration;

use erpc_auth::AuthClient;

use erpc_auth::credential::Audience;

use secrecy::SecretString;

use serde::{Deserialize, Serialize};

use serde_json::Value;

use super::{
    AdoptSlot, DETAIL_MAX, EnvDetail, LineKind, Refusal, Slot, WorkerError, Written, encode,
    env_in, env_url, one_line, reply, token, written_env,
};

use crate::ApiError;

/// How long a request that can take a while on the account's side may
/// take: a start, a retry, a resolve, an end, a repoint, and a delete that
/// ends what it holds. A repoint is answered only once every line moved.
pub const SLOW_TIMEOUT: Duration = Duration::from_secs(150);

/// The key that makes a start the same one when it is sent again: 32
/// lowercase hexadecimal digits. Never printed: [`fmt::Debug`] redacts it.
///
/// [`fmt::Debug`]: core::fmt::Debug
#[derive(Clone, PartialEq, Eq)]
pub struct StartKey(String);

impl StartKey {
    /// `key`, when it is 32 lowercase hexadecimal digits.
    ///
    /// # Errors
    ///
    /// [`WorkerError::StartKey`] for anything else. The key is not kept in
    /// the error.
    pub fn new(key: impl Into<String>) -> Result<Self, WorkerError> {
        let key = key.into();
        if key.len() == 32 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Self(key))
        } else {
            Err(WorkerError::StartKey)
        }
    }

    /// The key, to keep before the start is sent.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Debug for StartKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StartKey(<redacted>)")
    }
}

/// The body that starts a server: its size and region. The account picks
/// the slot (the one in use when the environment has none, else the one
/// coming in) and, for an environment that has a server, keeps the new one
/// in the same range of sizes ([`EnvDetail::core_options`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct StartServer {
    /// Its cores: 1, 2, 4, 8 or 16.
    pub cores: u16,
    /// Its region.
    pub region: String,
    /// The revision of the environment the start was decided on: the
    /// account refuses a start of an environment at another revision
    /// ([`super::Code::RevisionConflict`]), buying nothing. A start sent
    /// again under its key while it is open, or once it is done, is
    /// answered as before, whatever this says; one the account released is
    /// checked as a new start is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    /// The price of one hour the person was shown for it, in cents: the
    /// account refuses a start at any other price
    /// ([`super::Code::PriceChanged`], with [`Refusal::hourly_cents`]),
    /// buying nothing. A start sent again under its key while it is open,
    /// or once it is done, is answered as before, whatever this says; after
    /// a [`super::Code::PriceChanged`] the key holds nothing, and a send
    /// under it is checked again, as a new start is. Left out, the start is
    /// priced as the account prices it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_hourly_cents: Option<u64>,
}

impl StartServer {
    /// A server of `cores` cores in `region`.
    #[must_use]
    pub fn new(cores: u16, region: impl Into<String>) -> Self {
        Self {
            cores,
            region: region.into(),
            expected_revision: None,
            expected_hourly_cents: None,
        }
    }

    /// The same start, made only at the price of one hour shown, `cents`.
    #[must_use]
    pub const fn at_price(mut self, cents: Option<u64>) -> Self {
        self.expected_hourly_cents = cents;
        self
    }

    /// The same start, made only while the environment is at `revision`.
    #[must_use]
    pub const fn at_revision(mut self, revision: u64) -> Self {
        self.expected_revision = Some(revision);
        self
    }
}

/// What a server start of one size costs, as the account prices it for an
/// environment ([`server_prices`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ServerPrice {
    /// The cores of the start.
    pub cores: u16,
    /// The memory of the server it buys, in GB.
    pub memory_gb: u32,
    /// The price of one hour, in cents of [`ServerPrices::currency`].
    pub hourly_cents: u64,
}

/// The sizes a server start takes for an environment now, each with its
/// price by the hour: the same plans [`start_server`] buys. The price is
/// the same in every region. It does not say whether a start can be made
/// now: the start may still be refused (out of stock, a start pending,
/// both slots held).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ServerPrices {
    /// The currency of the prices: `eur`.
    pub currency: String,
    /// The sizes, fewest cores first; none when the account starts no
    /// server for the environment (its server in use is a bare-metal one,
    /// or of a plan it does not know).
    pub options: Vec<ServerPrice>,
    /// What a server asked about ([`server_prices`]'s `adopt`) costs by the
    /// hour now and once taken into the environment; `None` when it was not
    /// asked about, or the account does not say yet.
    #[serde(default)]
    pub adopt: Option<AdoptPrice>,
}

/// What taking a server into an environment does to its price, as the
/// account says it ([`server_prices`] asked with the server).
///
/// The names of these fields are the account's as far as they are known
/// now: they are read here only, and only here would they change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AdoptPrice {
    /// How it is paid for: [`super::Billing::Hourly`] or
    /// [`super::Billing::Contract`]; `None` when the answer does not say.
    #[serde(default)]
    pub billing: Option<super::Billing>,
    /// What it costs by the hour now, in cents; `None` for one paid by
    /// contract.
    #[serde(default)]
    pub current_hourly_cents: Option<u64>,
    /// What it costs by the hour once taken in, in cents, which the take-in
    /// is sent with ([`super::AdoptServer::expecting`]); `None`: it keeps the
    /// price of its contract.
    #[serde(default)]
    pub hourly_cents: Option<u64>,
}

/// The body that starts a data line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct StartLine {
    /// What kind of line.
    pub kind: LineKind,
    /// The plan, by the product id the hourly catalogue gives it.
    pub product_id: String,
    /// The address a gRPC or Shreds line lets in: required for those, not
    /// sent for the others.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// The region of an Unlimited RPC: required for it, not sent for the
    /// others.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

mod lifecycle;
mod operations;
mod setup;

#[cfg(test)]
use lifecycle::ending_url;
pub use lifecycle::{
    delete_app_ending_servers, delete_env_ending_servers, end_line, end_server, list_starts,
    repoint_lines, resolve_start, retry_start, set_app_running, start_line, switch_server,
};
pub(super) use operations::path_id;
#[cfg(test)]
use operations::prices_url;
use operations::{
    Route, app_state_body, deleting, empty, end_server_body, ended, post_slow, repoint_body,
    repointed, resolved, route_url,
};
pub use operations::{server_prices, start_server};
pub use setup::{
    Deleting, Ended, OpenStart, Repointed, RepointedLine, Resolved, RetryStart, StartOf,
};
use setup::{RepointedLineWire, RepointedWire, StartsWire, open_starts};

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::worker::Code;

    const START_ID: &str = "5d0c7e21-8a43-4b6f-9e12-3c4b5a6d7e8f";
    const SERVER_ID: &str = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60";
    const LINE_ID: &str = "c47a1e09-3b6d-4c28-a5f1-98e2d0b7a314";
    const ENV: &str = "https://user-api.erpc.global/v3/worker/apps/pump-sniper/envs/prod";

    fn env_json(revision: u64) -> Value {
        json!({
            "name": "prod",
            "revision": revision,
            "factsFormat": 2,
            "facts": {
                "desiredCores": 2, "host": "203.0.113.10", "sshUser": "root", "sshPort": null,
                "hostKey": null, "firewall": { "sshAllow": [], "appAllow": [] },
                "starting": {}, "backup": null
            },
            "servers": [{
                "id": SERVER_ID, "slot": "active", "cores": 2, "memoryGb": 8, "region": "amsterdam",
                "hourly": true, "appRunning": false, "state": "active"
            }],
            "desiredCores": 2, "activeCores": 2, "coreOptions": [1, 2, 4, 8],
            "lines": [{
                "id": LINE_ID, "kind": "grpc", "hourly": true, "pending": false, "state": "active",
                "endpoint": "grpc.example.net:443"
            }],
            "refStates": { "backup": null },
            "deployed": null, "deployedApp": null,
            "updatedAt": "2026-10-29T15:40:37.000Z"
        })
    }

    fn answer(status: u16, data: &Value) -> (u16, String) {
        (
            status,
            json!({ "success": true, "message": "ok", "data": data }).to_string(),
        )
    }

    fn refusal(status: u16, body: &Value) -> Refusal {
        match reply::<Value>(status, &body.to_string()) {
            Err(WorkerError::Refused(r)) => r,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_start_key_is_32_lowercase_hex_digits_and_never_printed() {
        let key = StartKey::new("0123456789abcdef0123456789abcdef").expect("a key");
        assert_eq!(key.as_str(), "0123456789abcdef0123456789abcdef");
        assert_eq!(format!("{key:?}"), "StartKey(<redacted>)");
        for bad in [
            "",
            "0123456789ABCDEF0123456789ABCDEF",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "start:0123456789abcdef0123456789ab",
            "0123456789abcdef0123456789abcdeg",
        ] {
            let err = StartKey::new(bad).expect_err(bad);
            assert!(matches!(err, WorkerError::StartKey), "{bad}");
            if !bad.is_empty() {
                assert!(!err.to_string().contains(bad), "{bad}");
            }
        }
    }

    #[test]
    fn every_route_has_its_url_under_the_environment() {
        let active = Slot::Active;
        let cases = [
            (Route::ServerStart, "server/start".to_owned()),
            (Route::ServerPrices, "server/prices".to_owned()),
            (Route::LineStart, "lines/start".to_owned()),
            (Route::Starts, "starts".to_owned()),
            (Route::Retry(START_ID), format!("starts/{START_ID}/retry")),
            (
                Route::Resolve(START_ID),
                format!("starts/{START_ID}/resolve"),
            ),
            (
                Route::AppState(&active),
                "servers/active/app-state".to_owned(),
            ),
            (Route::Switch, "server/switch".to_owned()),
            (Route::ServerEnd, "server/end".to_owned()),
            (Route::LineEnd(LINE_ID), format!("lines/{LINE_ID}/end")),
            (Route::Repoint, "lines/repoint".to_owned()),
        ];
        for (route, path) in cases {
            let url = route_url("pump-sniper", "prod", route).expect("a url");
            assert_eq!(url, format!("{ENV}/{path}"));
            assert!(erpc_core::endpoints::ensure_service_url(&url).is_ok());
        }
        for slot in [Slot::Incoming, Slot::Outgoing] {
            assert!(
                route_url("pump-sniper", "prod", Route::AppState(&slot))
                    .expect("a url")
                    .ends_with(&format!("servers/{slot}/app-state"))
            );
        }
        assert_eq!(
            ending_url(ENV, 7),
            format!("{ENV}?expectedRevision=7&endServers=true")
        );
    }

    #[test]
    fn an_id_or_slot_that_is_not_the_accounts_is_refused_before_a_path() {
        let unknown = Slot::Other("standby".to_owned());
        for route in [
            Route::Retry("../../seal-keys"),
            Route::Resolve("5D0C7E21-8A43-4B6F-9E12-3C4B5A6D7E8F"),
            Route::LineEnd("300003"),
            Route::LineEnd(""),
            Route::AppState(&unknown),
        ] {
            assert!(matches!(
                route_url("pump-sniper", "prod", route),
                Err(WorkerError::Id)
            ));
        }
        assert!(matches!(
            end_server_body(&Slot::Active, "200002"),
            Err(WorkerError::Id)
        ));
        assert!(matches!(
            route_url("Pump", "prod", Route::Starts),
            Err(WorkerError::Name { .. })
        ));
    }

    #[test]
    fn the_bodies_say_what_the_account_takes_and_nothing_else() {
        assert_eq!(
            serde_json::to_value(StartServer::new(4, "amsterdam")).expect("encodes"),
            json!({ "cores": 4, "region": "amsterdam" })
        );
        // At a revision: sent as `expectedRevision`.
        assert_eq!(
            serde_json::to_value(StartServer::new(2, "amsterdam").at_revision(7)).expect("encodes"),
            json!({ "cores": 2, "region": "amsterdam", "expectedRevision": 7 })
        );
        // At the price shown: sent as `expectedHourlyCents`; none, left out.
        assert_eq!(
            serde_json::to_value(
                StartServer::new(2, "amsterdam")
                    .at_revision(7)
                    .at_price(Some(13))
            )
            .expect("encodes"),
            json!({ "cores": 2, "region": "amsterdam", "expectedRevision": 7,
                "expectedHourlyCents": 13 })
        );
        assert_eq!(
            serde_json::to_value(StartServer::new(2, "amsterdam").at_price(None)).expect("encodes"),
            json!({ "cores": 2, "region": "amsterdam" })
        );
        let grpc = StartLine::new(
            LineKind::Grpc,
            "grpc-1",
            Some("203.0.113.10".to_owned()),
            None,
        );
        assert_eq!(
            serde_json::to_value(&grpc).expect("encodes"),
            json!({ "kind": "grpc", "productId": "grpc-1", "ip": "203.0.113.10" })
        );
        assert_eq!(
            serde_json::to_value(grpc.retry()).expect("encodes"),
            json!({ "ip": "203.0.113.10" })
        );
        let unlimited = StartLine::new(LineKind::Unlimited, "u-1", None, Some("tokyo".to_owned()));
        assert_eq!(
            serde_json::to_value(&unlimited).expect("encodes"),
            json!({ "kind": "unlimited", "productId": "u-1", "region": "tokyo" })
        );
        let udp = StartLine::new(LineKind::Udp, "udp-1", None, None);
        assert_eq!(
            serde_json::to_value(&udp).expect("encodes"),
            json!({ "kind": "udp", "productId": "udp-1" })
        );
        assert_eq!(
            serde_json::to_value(udp.retry()).expect("encodes"),
            json!({})
        );
        assert_eq!(empty(), json!({}));
        assert_eq!(app_state_body(true), json!({ "appRunning": true }));
        assert_eq!(
            end_server_body(&Slot::Outgoing, SERVER_ID).expect("a body"),
            json!({ "slot": "outgoing", "serverId": SERVER_ID })
        );
        assert_eq!(
            repoint_body(AdoptSlot::Incoming),
            json!({ "slot": "incoming" })
        );
        assert_eq!(repoint_body(AdoptSlot::Active), json!({ "slot": "active" }));
    }

    #[test]
    fn open_starts_are_read_by_what_they_were_for() {
        let (status, text) = answer(
            200,
            &json!({ "starts": [
                { "id": START_ID, "target": "server", "state": "open", "cores": 2,
                  "region": "amsterdam", "productId": null, "createdAt": "2026-10-29T15:40:37.000Z",
                  "stale": false },
                { "id": LINE_ID, "target": "line", "kind": "shreds", "state": "open", "cores": null,
                  "region": null, "productId": "shreds-1", "createdAt": "2026-10-29T15:40:37.000Z",
                  "stale": true },
                { "id": SERVER_ID, "target": "pool", "state": "open", "stale": false },
                { "id": SERVER_ID, "target": "line", "state": "open", "stale": false }
            ] }),
        );
        let starts = reply::<StartsWire>(status, &text)
            .map(|w| open_starts(w.record))
            .expect("reads");
        // One this version cannot tell the purpose of is kept, not
        // dropped: a start missed could be bought again.
        assert_eq!(starts.len(), 4);
        assert_eq!(starts[2].of, StartOf::Other("pool".to_owned()));
        assert_eq!(starts[3].of, StartOf::Other("line".to_owned()));
        assert_eq!(starts[0].of, StartOf::Server);
        assert_eq!((starts[0].cores, starts[0].stale), (Some(2), false));
        assert_eq!(starts[1].of, StartOf::Line(LineKind::Shreds));
        assert_eq!(starts[1].product_id.as_deref(), Some("shreds-1"));
        assert!(starts[1].stale);
    }

    #[test]
    fn a_server_start_s_prices_are_read_by_size() {
        let (status, text) = answer(
            200,
            &json!({ "currency": "eur", "options": [
                { "cores": 1, "memoryGb": 2, "hourlyCents": 7 },
                { "cores": 2, "memoryGb": 4, "hourlyCents": 13 }
            ] }),
        );
        let prices = reply::<ServerPrices>(status, &text)
            .map(|w| w.record)
            .expect("reads");
        assert_eq!(prices.currency, "eur");
        assert_eq!(
            prices.options[1],
            ServerPrice {
                cores: 2,
                memory_gb: 4,
                hourly_cents: 13
            }
        );
        let (status, text) = answer(200, &json!({ "currency": "eur", "options": [] }));
        let none = reply::<ServerPrices>(status, &text)
            .map(|w| w.record)
            .expect("reads");
        assert!(none.options.is_empty());
        assert_eq!(none.adopt, None, "not asked about, or not said yet");
        // Asked with a server: what taking it in does to its price.
        let (status, text) = answer(
            200,
            &json!({ "currency": "eur", "options": [], "adopt": {
                "billing": "hourly", "currentHourlyCents": 7, "hourlyCents": 11 } }),
        );
        let adopt = reply::<ServerPrices>(status, &text)
            .map(|w| w.record)
            .expect("reads")
            .adopt
            .expect("said");
        assert_eq!(adopt.billing, Some(super::super::Billing::Hourly));
        assert_eq!(
            (adopt.current_hourly_cents, adopt.hourly_cents),
            (Some(7), Some(11))
        );
        let (status, text) = answer(
            200,
            &json!({ "currency": "eur", "options": [], "adopt": {
                "billing": "contract", "currentHourlyCents": null, "hourlyCents": null } }),
        );
        let contract = reply::<ServerPrices>(status, &text)
            .map(|w| w.record)
            .expect("reads")
            .adopt
            .expect("said");
        assert_eq!(contract.billing, Some(super::super::Billing::Contract));
        assert_eq!(contract.hourly_cents, None);
        // Another shape is an error, never read as nothing said.
        let (status, text) = answer(
            200,
            &json!({ "currency": "eur", "options": [], "adopt": { "hourlyCents": "11" } }),
        );
        assert!(reply::<ServerPrices>(status, &text).is_err());
    }

    #[test]
    fn the_prices_of_a_server_to_take_in_are_asked_with_its_kind_and_number() {
        assert_eq!(
            prices_url("pump-sniper", "prod", None).expect("a url"),
            format!("{ENV}/server/prices")
        );
        for (kind, said) in [
            (super::super::ServerKind::Vps, "vps"),
            (super::super::ServerKind::SuperVps, "super-vps"),
            (super::super::ServerKind::PremiumVps, "premium-vps"),
            (super::super::ServerKind::BareMetal, "bare-metal"),
        ] {
            assert_eq!(
                prices_url("pump-sniper", "prod", Some((kind, 100_001))).expect("a url"),
                format!("{ENV}/server/prices?adoptKind={said}&adoptId=100001")
            );
            // The same word the take-in's body sends.
            assert_eq!(serde_json::to_value(kind).expect("encodes"), json!(said));
        }
    }

    #[test]
    fn a_price_changed_refusal_says_the_price_now_when_it_does() {
        let r = |data: Value| Refusal {
            status: 409,
            code: Some(super::super::Code::from("price_changed")),
            message: None,
            data,
        };
        assert_eq!(r(json!({})).code, Some(super::super::Code::PriceChanged));
        assert_eq!(r(json!({ "hourlyCents": 11 })).hourly_cents(), Some(11));
        assert_eq!(r(json!({ "hourlyCents": null })).hourly_cents(), None);
        assert_eq!(r(json!({ "hourlyCents": "11" })).hourly_cents(), None);
        assert_eq!(r(Value::Null).hourly_cents(), None);
    }

    #[test]
    fn an_end_is_done_with_the_environment_or_under_way_with_nothing() {
        let (status, text) = answer(200, &env_json(9));
        match ended(status, &text).expect("reads") {
            Ended::Done(env) => assert_eq!(env.revision, 9),
            Ended::Pending => panic!("done"),
        }
        let pending =
            json!({ "success": true, "code": "end_pending", "message": "under way" }).to_string();
        assert_eq!(ended(202, &pending).expect("reads"), Ended::Pending);
        assert_eq!(deleting(202, &pending).expect("reads"), Deleting::Pending);
        let (status, text) = answer(200, &json!({ "name": "prod", "deleted": true }));
        assert!(matches!(
            deleting(status, &text).expect("reads"),
            Deleting::Deleted(d) if d.name == "prod" && d.deleted
        ));
    }

    #[test]
    fn an_end_or_a_repoint_answered_in_a_newer_format_may_already_have_happened() {
        let mut newer = env_json(9);
        newer["factsFormat"] = json!(3);
        let (status, text) = answer(200, &newer);
        assert!(matches!(
            ended(status, &text),
            Err(WorkerError::NewerFormat {
                found: 3,
                after_write: true
            })
        ));
        let (status, text) = answer(200, &json!({ "env": newer, "lines": [] }));
        assert!(matches!(
            repointed(status, &text),
            Err(WorkerError::NewerFormat {
                found: 3,
                after_write: true
            })
        ));
    }

    #[test]
    fn a_servers_address_and_readiness_and_a_lines_sources_are_unknown_until_given() {
        let env: EnvDetail = serde_json::from_value(env_json(1)).expect("reads");
        assert_eq!(
            (env.servers[0].address.as_deref(), env.servers[0].ready),
            (None, None)
        );
        assert_eq!(env.lines[0].sources, None);
        let mut given = env_json(1);
        given["servers"][0]["address"] = json!("203.0.113.10");
        given["servers"][0]["ready"] = json!(true);
        given["lines"][0]["sources"] = json!(["198.51.100.21"]);
        let env: EnvDetail = serde_json::from_value(given).expect("reads");
        assert_eq!(env.servers[0].address.as_deref(), Some("203.0.113.10"));
        assert_eq!(env.servers[0].ready, Some(true));
        assert_eq!(
            env.lines[0].sources.as_deref(),
            Some(&["198.51.100.21".to_owned()][..])
        );
    }

    #[test]
    fn a_resolve_says_committed_with_the_environment_or_released() {
        let (status, text) = answer(201, &json!({ "outcome": "committed", "env": env_json(4) }));
        match resolved(status, &text).expect("reads") {
            Resolved::Committed { env, created } => {
                assert!(created);
                assert_eq!(env.servers[0].id, SERVER_ID);
            }
            Resolved::Released => panic!("committed"),
        }
        let (status, text) = answer(200, &json!({ "outcome": "committed", "env": env_json(4) }));
        assert!(matches!(
            resolved(status, &text).expect("reads"),
            Resolved::Committed { created: false, .. }
        ));
        let (status, text) = answer(200, &json!({ "outcome": "released" }));
        assert_eq!(resolved(status, &text).expect("reads"), Resolved::Released);
        for data in [
            json!({ "outcome": "committed" }),
            json!({ "outcome": "maybe" }),
        ] {
            let (status, text) = answer(200, &data);
            assert!(matches!(
                resolved(status, &text),
                Err(WorkerError::Api(ApiError::Malformed(_)))
            ));
        }
        let mut newer = env_json(4);
        newer["factsFormat"] = json!(3);
        let (status, text) = answer(200, &json!({ "outcome": "committed", "env": newer }));
        assert!(matches!(
            resolved(status, &text),
            Err(WorkerError::NewerFormat {
                found: 3,
                after_write: true
            })
        ));
    }

    #[test]
    fn a_repoint_reads_the_environment_and_each_line() {
        let (status, text) = answer(
            200,
            &json!({ "env": env_json(5), "lines": [
                { "id": LINE_ID, "kind": "grpc", "outcome": "repointed" },
                { "id": SERVER_ID, "kind": "udp", "outcome": "skipped", "reason": "gone" }
            ] }),
        );
        let done = repointed(status, &text).expect("reads");
        assert_eq!(
            done.env.lines[0].endpoint.as_deref(),
            Some("grpc.example.net:443")
        );
        assert_eq!(done.lines[0].outcome, "repointed");
        assert_eq!(done.lines[1].kind, LineKind::Udp);
        assert_eq!(done.lines[1].reason.as_deref(), Some("gone"));
    }

    #[test]
    fn an_ends_own_failure_is_read_as_other_unless_named() {
        // Passed on as the product answered it: an upper-case code, no
        // details. A 429 that is the end's own is not the account's
        // rate limit, and says no wait.
        for (status, text) in [
            (429, "RATE_LIMITED"),
            (503, "LOCK_HELD"),
            (409, "OPERATION_IN_PROGRESS"),
            (409, "ROW_CHANGED_RETRY"),
        ] {
            let r = refusal(
                status,
                &json!({ "success": false, "code": text, "message": "no" }),
            );
            assert_eq!(r.code, Some(Code::Other(text.to_owned())), "{text}");
            assert_eq!(r.retry_after(), None, "{text}");
        }
        let auth = refusal(
            400,
            &json!({ "success": false, "code": "PAYMENT_AUTH_REQUIRED", "message": "no" }),
        );
        assert_eq!(auth.code, Some(Code::PaymentAuthRequired));
    }

    #[test]
    fn each_new_code_is_read_with_its_details() {
        let cases = [
            (409, "IDEMPOTENCY_CONFLICT", Code::IdempotencyConflict),
            (409, "start_unsettled", Code::StartUnsettled),
            (409, "start_ended", Code::StartEnded),
            (502, "purchase_unavailable", Code::PurchaseUnavailable),
            (404, "start_not_found", Code::StartNotFound),
            (404, "server_not_found", Code::ServerNotFound),
            (404, "line_not_found", Code::LineNotFound),
            (400, "PAYMENT_AUTH_REQUIRED", Code::PaymentAuthRequired),
            (
                400,
                "billing_address_required",
                Code::BillingAddressRequired,
            ),
            (400, "purchase_refused", Code::PurchaseRefused),
            (402, "insufficient_credit", Code::InsufficientCredit),
            (409, "OUT_OF_STOCK", Code::OutOfStock),
            (409, "REGION_DOWN", Code::RegionDown),
            (
                409,
                "UDP_FORWARDING_PREMIUM_NOT_ON_SALE",
                Code::UdpPremiumNotOnSale,
            ),
            (409, "unsupported_for_account", Code::UnsupportedForAccount),
            (429, "rate_limited", Code::RateLimited),
            (409, "end_refused", Code::EndRefused),
            (409, "end_in_progress", Code::EndInProgress),
            (409, "servers_not_endable", Code::ServersNotEndable),
            (409, "switch_not_ready", Code::SwitchNotReady),
            (409, "repoint_incomplete", Code::RepointIncomplete),
            (409, "repoint_not_ready", Code::RepointNotReady),
        ];
        for (status, text, code) in cases {
            let r = refusal(
                status,
                &json!({ "success": false, "code": text, "message": "no" }),
            );
            assert_eq!(r.code.as_ref(), Some(&code), "{text}");
            assert_eq!(code.as_str(), text);
        }
        let pending = refusal(
            409,
            &json!({ "success": false, "code": "start_pending", "message": "no",
                     "data": { "startId": START_ID, "retry": true } }),
        );
        assert_eq!(pending.start_id().as_deref(), Some(START_ID));
        assert!(pending.retry());
        // Another start is open: no retry flag, and this key bought nothing.
        let other = refusal(
            409,
            &json!({ "success": false, "code": "start_pending", "message": "no",
                     "data": { "startId": START_ID } }),
        );
        assert_eq!(other.start_id().as_deref(), Some(START_ID));
        assert!(!other.retry());
        let unsettled = refusal(
            409,
            &json!({ "success": false, "code": "start_unsettled", "message": "no",
                     "data": { "startId": START_ID, "reason": "start_mismatch" } }),
        );
        assert_eq!(unsettled.reason().as_deref(), Some("start_mismatch"));
        assert!(!unsettled.retry());
        let ending = refusal(
            409,
            &json!({ "success": false, "code": "end_in_progress", "message": "no",
                     "data": { "remaining": 3, "currentRevision": 12 } }),
        );
        assert_eq!(
            (ending.remaining(), ending.current_revision()),
            (Some(3), Some(12))
        );
        let pointed = refusal(
            409,
            &json!({ "success": false, "code": "end_refused", "message": "no",
                     "data": { "reason": "lines_pointed", "lines": 2, "notRepointable": 1 } }),
        );
        assert_eq!(pointed.lines(), Some(2));
        assert_eq!(pointed.not_repointable(), Some(1));
        let address = refusal(
            400,
            &json!({ "success": false, "code": "billing_address_required", "message": "no",
                     "data": { "missingFields": ["line1", "postal code\u{1b}[2J"] } }),
        );
        assert_eq!(address.missing_fields(), ["line1", "postal?code??2J"]);
        // A reason is cleaned before it is printed.
        let odd = refusal(
            409,
            &json!({ "success": false, "code": "end_refused", "message": "no",
                     "data": { "reason": "not\u{202e}ended" } }),
        );
        assert_eq!(odd.reason().as_deref(), Some("not?ended"));
    }

    #[test]
    fn a_repoint_that_stops_says_what_is_left_and_when_to_send_it_again() {
        let incomplete = refusal(
            409,
            &json!({ "success": false, "code": "repoint_incomplete", "message": "no",
                     "data": { "retryAfter": 30, "lines": [
                         { "id": LINE_ID, "kind": "unlimited", "outcome": "failed",
                           "reason": "provisioning" },
                         { "id": SERVER_ID, "kind": "grpc", "outcome": "pending" }
                     ] } }),
        );
        assert_eq!(incomplete.retry_after(), Some(30));
        let lines = incomplete.repoint_lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].reason.as_deref(), Some("provisioning"));
        assert_eq!(
            (lines[1].outcome.as_str(), lines[1].reason.as_deref()),
            ("pending", None)
        );
        let stuck = refusal(
            409,
            &json!({ "success": false, "code": "repoint_incomplete", "message": "no",
                     "data": { "retryAfter": null, "lines": [] } }),
        );
        assert_eq!(stuck.retry_after(), None);
        let not_ready = refusal(
            409,
            &json!({ "success": false, "code": "repoint_not_ready", "message": "no",
                     "data": { "reason": "server_not_ready" } }),
        );
        assert_eq!(not_ready.reason().as_deref(), Some("server_not_ready"));
        let limited = refusal(
            429,
            &json!({ "success": false, "code": "rate_limited", "message": "no",
                     "data": { "retryAfter": 60 } }),
        );
        assert_eq!(limited.retry_after(), Some(60));
    }
}
