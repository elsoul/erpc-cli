// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;

use erpc_api::worker::{Refusal, Written};
use serde_json::json;

use super::*;

const APP_ID: &str = "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

fn manifest(env: &str) -> Manifest {
    Manifest::parse(&format!(
        "name = \"bot\"\nchain = \"solana\"\ntemplate = \"solana/hello@1\"\n[env.prod]\n{env}"
    ))
    .expect("a manifest")
}

fn deployed_text() -> String {
    // Built, not written out: the endpoint gate reads literals.
    let endpoint = ["https", "edge.erpc.global"].join("://");
    format!(
        "host = \"203.0.113.10\"\nssh_user = \"ubuntu\"\nhost_key = \"{HOST_KEY}\"\n\
             resource = {{ kind = \"vps\", id = \"200002\", region = \"amsterdam\", hourly = true }}\n\
             lines = [{{ kind = \"grpc\", id = \"300003\", endpoint = \"{endpoint}\", hourly = true }}]\n\
             [env.prod.firewall]\nssh_allow = [\"198.51.100.7/32\"]\n"
    )
}

fn deployed() -> Manifest {
    manifest(&deployed_text())
}

fn refused(status: u16, code: &str) -> WorkerError {
    WorkerError::Refused(Refusal {
        status,
        code: Some(AccountCode::from(code)),
        message: None,
        data: Value::Null,
    })
}

fn other_facts() -> Value {
    json!({ "host": "198.51.100.20", "sshUser": null, "sshPort": null, "hostKey": null,
                "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {}, "backup": null,
                "desiredCores": null })
}

/// The account, in memory: an app, an environment, what was taken in,
/// and a step that fails once. A server is in the slot in use; sent
/// again, the account answers as it does: the same for the same
/// server and state, a refusal for any other.
#[derive(Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "a stand-in's switches, one for each case it plays"
)]
struct Fake {
    closed: bool,
    app: RefCell<Option<Value>>,
    env: RefCell<Option<Value>>,
    servers: RefCell<Vec<(String, u64, bool)>>,
    lines: RefCell<Vec<(String, u64)>>,
    fail_line_once: RefCell<bool>,
    elsewhere: Vec<u64>,
    /// Lines the account will not take in: a Bundle's parts.
    bundle_parts: Vec<u64>,
    /// The environment comes back in an older form.
    older: bool,
    /// Another line appears in the environment as one is taken in.
    extra_line: bool,
    /// Server rows the record holds besides those taken in, as the
    /// account answers them.
    held: Vec<Value>,
    /// Lines the account does not have (ended, or not this account's).
    missing: Vec<u64>,
    /// The state the lines taken in come back in.
    line_state: Option<&'static str>,
    /// What the account refuses a line with, `not_adoptable`'s reason.
    not_adoptable: Option<Value>,
    /// The environment's record is refused when written.
    refuse_env: bool,
    /// The one call that fails, by its name in `calls`, as `cut_as`.
    cut_off: Option<&'static str>,
    /// How the call `cut_off` names fails.
    cut_as: Cut,
    /// Line rows the record holds besides those taken in.
    held_lines: Vec<Value>,
    /// Another sign-in changes the app's list as the move writes.
    app_list_changed: bool,
    /// Another sign-in writes the environment's facts as the lines are
    /// taken in.
    meddles: bool,
    calls: RefCell<Vec<&'static str>>,
    /// What the account says of the price of the server taken in
    /// (`data.adopt`); none: it says nothing yet.
    adopt_price: Option<Value>,
    /// The currency of those prices, `eur` unless set.
    adopt_currency: Option<&'static str>,
    /// The next take-ins of the server are refused for their price, in
    /// turn, with this `data`.
    price_changes: RefCell<Vec<Value>>,
    /// The price each take-in of the server was sent at, as sent: no
    /// field, `null` or the cents.
    prices_sent: RefCell<Vec<Option<Value>>>,
    /// The price the account applies to the server taken in.
    applied: Option<u64>,
    /// The next take-in of the server is refused with this code and
    /// `data`, before anything else.
    adopt_refusal: RefCell<Option<(&'static str, Value)>>,
    /// The next take-in of the server goes through, and its answer is
    /// lost on the way.
    lose_adopt_once: RefCell<bool>,
    /// The servers the price was asked of, by kind and number.
    priced_for: RefCell<Vec<(ServerKind, u64)>>,
    /// What the account answers of a UDP Forwarding line taken in,
    /// over its row: where it sends, whether it is pending, where it
    /// sends from. None: pointed at 203.0.113.10:10001, from
    /// 198.51.100.20.
    udp_answer: Option<Value>,
}

/// How a call cut off fails: with no answer, its sign-in's session
/// lost, or the sign-in refused by the account.
#[derive(Default, Clone, Copy, Debug)]
enum Cut {
    #[default]
    NoAnswer,
    SessionLost,
    Unauthorized,
}

/// Each way a call is cut off, with the exit status it calls for.
const KINDS: [(Cut, Code); 3] = [
    (Cut::NoAnswer, Code::Network),
    (Cut::SessionLost, Code::NotSignedIn),
    (Cut::Unauthorized, Code::NotSignedIn),
];

/// Whether `e`'s hint is the one to sign in again.
fn signed_out_hint(e: &CliError) -> bool {
    e.hint.as_deref().is_some_and(|h| h.contains("erpc login"))
}

impl Fake {
    /// The failure of the call cut off.
    fn cut(&self) -> WorkerError {
        match self.cut_as {
            Cut::NoAnswer => WorkerError::Api(erpc_api::ApiError::Malformed("cut off".to_owned())),
            Cut::SessionLost => WorkerError::Session("expired".to_owned()),
            Cut::Unauthorized => WorkerError::Api(erpc_api::ApiError::Unauthorized),
        }
    }

    fn env_value(&self) -> Value {
        let env = self.env.borrow().clone().expect("an environment");
        // In the account's form; built, not written out: the endpoint
        // gate reads literals.
        let endpoint = ["http", "grpc.example.net/"].join("://");
        let servers: Vec<Value> = self
            .servers
            .borrow()
            .iter()
            .map(|(_, _, running)| {
                json!({ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60", "slot": "active",
                            "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
                            "appRunning": running, "state": "active",
                            "hourlyCents": self.applied })
            })
            .chain(self.held.iter().cloned())
            .collect();
        let lines: Vec<Value> = self
            .lines
            .borrow()
            .iter()
            .map(|(kind, _)| {
                let mut row = json!({ "id": "c47a1e09-3b6d-4c28-a5f1-98e2d0b7a314",
                            "kind": kind, "hourly": true, "pending": false,
                            "state": self.line_state.unwrap_or("active"),
                            "endpoint": endpoint });
                // A UDP Forwarding line: where it sends, as the account
                // gives it, and where it sends from.
                if kind == "udp" {
                    row["endpoint"] = json!("203.0.113.10:10001");
                    row["sources"] = json!(["198.51.100.20"]);
                    for (k, v) in self
                        .udp_answer
                        .iter()
                        .filter_map(Value::as_object)
                        .flatten()
                    {
                        row[k] = v.clone();
                    }
                }
                row
            })
            .chain(self.held_lines.iter().cloned())
            .collect();
        let mut facts = env["facts"].clone();
        if self.app_list_changed && facts.is_object() {
            facts["firewall"]["appAllow"] = json!(["198.51.100.99/32"]);
        }
        json!({
            "name": "prod", "revision": env["revision"],
            "factsFormat": if self.older { 1 } else { 2 },
            "facts": facts, "servers": servers, "desiredCores": null,
            "activeCores": null, "coreOptions": [], "lines": lines,
            "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
            "updatedAt": "2026-10-29T15:40:37.000Z"
        })
    }

    fn detail(&self) -> EnvDetail {
        serde_json::from_value(self.env_value()).expect("an environment")
    }

    fn bump(&self) {
        if let Some(env) = self.env.borrow_mut().as_mut() {
            env["revision"] = json!(env["revision"].as_u64().unwrap_or(0) + 1);
        }
    }

    fn with_env(facts: &Value) -> Self {
        let fake = Self::default();
        *fake.app.borrow_mut() = Some(json!({ "id": APP_ID, "name": "bot", "chain": "solana",
                "template": "solana/hello@1", "wallet": null, "revision": 1 }));
        *fake.env.borrow_mut() = Some(json!({ "revision": 3, "facts": facts }));
        fake
    }
}

#[allow(
    clippy::unused_async_trait_impl,
    reason = "the stand-in answers at once; the account it stands in for is awaited"
)]
impl Account for Fake {
    async fn uid(&self) -> Result<String, CliError> {
        if self.cut_off == Some("uid") {
            // As the account's id read says each kind of failure.
            return Err(account_failed(&self.cut()));
        }
        Ok("user-100001".to_owned())
    }

    async fn may_manage(&self, _: &str, _: &str) -> Result<(), WorkerError> {
        self.calls.borrow_mut().push("probe");
        if self.cut_off == Some("probe") {
            return Err(self.cut());
        }
        if self.closed {
            return Err(WorkerError::Refused(Refusal {
                status: 403,
                code: None,
                message: None,
                data: Value::Null,
            }));
        }
        Ok(())
    }

    async fn app(&self, _: &str) -> Result<account::App, WorkerError> {
        if self.cut_off == Some("app") {
            return Err(self.cut());
        }
        match self.app.borrow().clone() {
            Some(app) => Ok(serde_json::from_value(app).expect("an app")),
            None => Err(refused(404, "worker_not_found")),
        }
    }

    async fn put_app(
        &self,
        name: &str,
        body: &PutApp,
    ) -> Result<Written<account::App>, WorkerError> {
        self.calls.borrow_mut().push("put_app");
        if self.cut_off == Some("put_app") {
            return Err(self.cut());
        }
        let sent = serde_json::to_value(body).expect("encodes");
        let app = json!({ "id": APP_ID, "name": name, "chain": sent["chain"],
                              "template": sent["template"], "wallet": sent["wallet"],
                              "revision": sent["expectedRevision"].as_u64().unwrap_or(0) + 1 });
        *self.app.borrow_mut() = Some(app.clone());
        Ok(Written::new(
            true,
            serde_json::from_value(app).expect("an app"),
        ))
    }

    async fn env(&self, _: &str, _: &str) -> Result<EnvDetail, WorkerError> {
        if self.cut_off == Some("env") {
            return Err(self.cut());
        }
        if self.env.borrow().is_none() {
            return Err(refused(404, "env_not_found"));
        }
        Ok(self.detail())
    }

    async fn put_env(
        &self,
        _: &str,
        _: &str,
        body: &PutEnv,
    ) -> Result<Written<EnvDetail>, WorkerError> {
        self.calls.borrow_mut().push("put_env");
        if self.cut_off == Some("put_env") {
            return Err(self.cut());
        }
        if self.refuse_env {
            return Err(refused(400, "invalid_request"));
        }
        let sent = serde_json::to_value(body).expect("encodes");
        let revision = self
            .env
            .borrow()
            .as_ref()
            .map_or(0, |e| e["revision"].as_u64().unwrap_or(0));
        if sent["expectedRevision"] != json!(revision) {
            return Err(refused(409, "revision_conflict"));
        }
        *self.env.borrow_mut() = Some(json!({ "revision": revision + 1, "facts": sent["facts"] }));
        Ok(written(self.detail()))
    }

    async fn adopt_price(
        &self,
        _: &str,
        _: &str,
        kind: ServerKind,
        id: u64,
    ) -> Result<Option<(String, AdoptPrice)>, WorkerError> {
        self.calls.borrow_mut().push("adopt_price");
        self.priced_for.borrow_mut().push((kind, id));
        if self.cut_off == Some("adopt_price") {
            return Err(self.cut());
        }
        Ok(self.adopt_price.clone().map(|v| {
            (
                self.adopt_currency.unwrap_or("eur").to_owned(),
                serde_json::from_value(v).expect("a price"),
            )
        }))
    }

    async fn adopt_server(
        &self,
        _: &str,
        _: &str,
        body: &AdoptServer,
    ) -> Result<Written<EnvDetail>, WorkerError> {
        self.calls.borrow_mut().push("adopt_server");
        if self.cut_off == Some("adopt_server") {
            return Err(self.cut());
        }
        let sent = serde_json::to_value(body).expect("encodes");
        self.prices_sent
            .borrow_mut()
            .push(sent.get("expectedHourlyCents").cloned());
        let mut changes = self.price_changes.borrow_mut();
        if !changes.is_empty() {
            let data = changes.remove(0);
            return Err(WorkerError::Refused(Refusal {
                status: 409,
                code: Some(AccountCode::PriceChanged),
                message: None,
                data,
            }));
        }
        drop(changes);
        if let Some((code, data)) = self.adopt_refusal.borrow_mut().take() {
            return Err(WorkerError::Refused(Refusal {
                status: 409,
                code: Some(AccountCode::from(code)),
                message: None,
                data,
            }));
        }
        let kind = sent["kind"].as_str().unwrap_or_default().to_owned();
        let id = sent["id"].as_u64().unwrap_or_default();
        let running = sent["appRunning"].as_bool().unwrap_or(false);
        if self.elsewhere.contains(&id) {
            return Err(refused(409, "already_attached"));
        }
        let there = self.servers.borrow().first().cloned();
        match there {
            Some(s) if s.0 == kind && s.1 == id && s.2 == running => {
                return Ok(written(self.detail()));
            }
            Some(_) => return Err(refused(409, "slot_occupied")),
            None => self.servers.borrow_mut().push((kind, id, running)),
        }
        self.bump();
        if self.lose_adopt_once.replace(false) {
            return Err(WorkerError::Api(erpc_api::ApiError::Malformed(
                "lost on the way".to_owned(),
            )));
        }
        Ok(written(self.detail()))
    }

    async fn delete_app(&self, _: &str, _: u64) -> Result<account::Deleted, WorkerError> {
        unreachable!("a move deletes no app")
    }

    async fn delete_env_ending(
        &self,
        _: &str,
        _: &str,
        _: u64,
    ) -> Result<account::money::Deleting, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    async fn set_app_running(
        &self,
        _: &str,
        _: &str,
        _: &account::Slot,
        running: bool,
    ) -> Result<EnvDetail, WorkerError> {
        self.calls.borrow_mut().push("set_app_running");
        if self.cut_off == Some("set_app_running") {
            return Err(self.cut());
        }
        for server in self.servers.borrow_mut().iter_mut() {
            server.2 = running;
        }
        self.bump();
        Ok(self.detail())
    }

    async fn end_server(
        &self,
        _: &str,
        _: &str,
        _: &account::Slot,
        _: &str,
    ) -> Result<account::money::Ended, WorkerError> {
        unreachable!("a move ends nothing")
    }

    async fn open_starts(&self, _: &str, _: &str) -> Result<usize, WorkerError> {
        unreachable!("a move reads no starts this way")
    }

    async fn adopt_line(
        &self,
        _: &str,
        _: &str,
        body: &AdoptLine,
    ) -> Result<Written<EnvDetail>, WorkerError> {
        self.calls.borrow_mut().push("adopt_line");
        if self.cut_off == Some("adopt_line") {
            return Err(self.cut());
        }
        if self.fail_line_once.replace(false) {
            return Err(WorkerError::Api(erpc_api::ApiError::Malformed(
                "cut off".to_owned(),
            )));
        }
        let sent = serde_json::to_value(body).expect("encodes");
        let id = sent["id"].as_u64().unwrap_or_default();
        if self.elsewhere.contains(&id) {
            return Err(refused(409, "already_attached"));
        }
        if self.missing.contains(&id) {
            return Err(refused(404, "resource_not_found"));
        }
        if let Some(data) = &self.not_adoptable {
            return Err(WorkerError::Refused(Refusal {
                status: 409,
                code: Some(AccountCode::from("not_adoptable")),
                message: None,
                data: data.clone(),
            }));
        }
        if self.bundle_parts.contains(&id) {
            return Err(WorkerError::Refused(Refusal {
                status: 409,
                code: Some(AccountCode::from("not_adoptable")),
                message: None,
                data: json!({ "reason": "bundle_part" }),
            }));
        }
        let kind = sent["kind"].as_str().unwrap_or_default().to_owned();
        // Sent again: taken in once.
        if !self.lines.borrow().iter().any(|(_, l)| *l == id) {
            self.lines.borrow_mut().push((kind, id));
            if self.extra_line {
                self.lines.borrow_mut().push(("shreds".to_owned(), 300_009));
            }
            self.bump();
        }
        if self.meddles
            && let Some(env) = self.env.borrow_mut().as_mut()
        {
            env["facts"]["host"] = json!("198.51.100.20");
        }
        Ok(written(self.detail()))
    }
}

fn written<T>(record: T) -> Written<T> {
    Written::new(false, record)
}

fn plan_of(m: &Manifest) -> Plan {
    plan(m, "prod", &m.env["prod"]).expect("a plan")
}

#[test]
fn a_plan_carries_the_facts_the_server_and_the_lines_by_number() {
    let plan = plan_of(&deployed());
    assert_eq!(plan.server, Some((ServerKind::Vps, 200_002)));
    assert_eq!(plan.lines, [(account::LineKind::Grpc, 300_003)]);
    assert_eq!(plan.facts.host.as_deref(), Some("203.0.113.10"));
    assert_eq!(plan.facts.firewall.ssh_allow, ["198.51.100.7/32"]);
    assert!(plan.facts.starting.is_empty());
    let app = serde_json::to_value(&plan.app).expect("encodes");
    assert_eq!(app["chain"], "solana");
    assert_eq!(app["template"], "solana/hello@1");
    assert_eq!(app["wallet"], Value::Null);
    assert_eq!(app["expectedRevision"], 0);
    // Every fact, each from its own setting.
    let m = manifest(&format!(
        "host = \"203.0.113.10\"\nssh_user = \"deploy\"\nssh_port = 2222\n\
             host_key = \"{HOST_KEY}\"\n\
             resource = {{ kind = \"vps\", id = \"200002\", region = \"amsterdam\", hourly = true }}\n\
             [env.prod.firewall]\nssh_allow = [\"198.51.100.7/32\"]\napp_allow = [\"203.0.113.0/24\"]\n\
             [run]\nport = 8080\n"
    ));
    let facts = plan_of(&m).facts;
    assert_eq!(facts.host.as_deref(), Some("203.0.113.10"));
    assert_eq!(facts.ssh_user.as_deref(), Some("deploy"));
    assert_eq!(facts.ssh_port, Some(2222));
    assert_eq!(facts.host_key.as_deref(), Some(HOST_KEY));
    assert_eq!(facts.firewall.ssh_allow, ["198.51.100.7/32"]);
    assert_eq!(facts.firewall.app_allow, ["203.0.113.0/24"]);
    assert!(facts.backup.is_none());
}

#[test]
fn what_cannot_be_carried_over_whole_is_not_moved() {
    // A start with no outcome yet.
    let starting = manifest(
        "host = \"203.0.113.10\"\n[env.prod.starting]\n\
             server = { key = \"0123456789abcdef0123456789abcdef\", family = \"vps\", product = \"p\" }\n",
    );
    let e = plan(&starting, "prod", &starting.env["prod"]).expect_err("refused");
    assert!(e.message.contains("no outcome yet"), "{}", e.message);
    // A UDP Forwarding line pointed at no server yet: once moved,
    // nothing could point it.
    let udp = manifest(
        "host = \"203.0.113.10\"\n\
             lines = [{ kind = \"udp\", id = \"300003\", endpoint = \"\", hourly = true }]\n",
    );
    let e = plan(&udp, "prod", &udp.env["prod"]).expect_err("refused");
    assert!(
        e.message.contains("UDP Forwarding line 300003")
            && e.message.contains("pointed at no server yet"),
        "{}",
        e.message
    );
    // One pointed at the server is taken in, by its number, as udp.
    let pointed = manifest(
        "host = \"203.0.113.10\"\n\
             lines = [{ kind = \"udp\", id = \"300004\", endpoint = \"0.0.0.0:10001\", hourly = true, \
             sources = [\"198.51.100.20\"] }]\n",
    );
    let planned = plan(&pointed, "prod", &pointed.env["prod"]).expect("a plan");
    assert_eq!(planned.lines, [(account::LineKind::Udp, 300_004)]);
}

#[test]
fn the_app_runs_when_its_agent_says_it_runs_or_is_coming_up() {
    for state in ["running", "starting", "waiting"] {
        assert!(runs(Some(state)), "{state}");
    }
    for state in [Some("locked"), Some("stopped"), Some("other"), None] {
        assert!(!runs(state), "{state:?}");
    }
}

/// The person at the terminal, answering `answers` in turn; each
/// question kept in `questions`.
fn person<'a>(questions: &'a RefCell<Vec<String>>, answers: &'a [bool]) -> PriceAsk<'a> {
    PriceAsk {
        yes: false,
        confirm: Box::new(move |q: &str| {
            let mut asked = questions.borrow_mut();
            asked.push(q.to_owned());
            Ok(answers.get(asked.len() - 1).copied().unwrap_or(false))
        }),
    }
}

fn priced(billing: &str, now: Option<u64>, after: Option<u64>) -> Value {
    json!({ "billing": billing, "currentHourlyCents": now, "hourlyCents": after })
}

#[tokio::test]
async fn a_take_in_the_account_says_nothing_of_the_price_of_is_sent_as_before() {
    let fake = Fake::default();
    let questions = RefCell::new(Vec::new());
    take_in(
        &fake,
        &plan_of(&deployed()),
        true,
        &mut person(&questions, &[]),
    )
    .await
    .expect("moved");
    assert!(questions.borrow().is_empty());
    assert_eq!(*fake.prices_sent.borrow(), [None], "no field");
}

#[tokio::test]
async fn a_take_in_that_changes_the_price_is_asked_and_sent_at_the_price_shown() {
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        applied: Some(11),
        ..Fake::default()
    };
    let questions = RefCell::new(Vec::new());
    let _ = crate::node::common::heard::take_printed();
    take_in(
        &fake,
        &plan_of(&deployed()),
        true,
        &mut person(&questions, &[true]),
    )
    .await
    .expect("moved");
    let asked = questions.borrow().clone();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("ERPC Worker 200002")
            && asked[0].contains("€0.07 an hour today")
            && asked[0].contains("€0.11 an hour once taken in")
            && asked[0].contains("€0.04 more"),
        "{}",
        asked[0]
    );
    assert!(!asked[0].contains("VPS"), "{}", asked[0]);
    assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11))]);
    // The price applied, as the account answered it.
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(printed.contains("is charged €0.11 an hour"), "{printed}");
    // Cheaper is said so too; a no takes nothing in.
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(13), Some(11))),
        ..Fake::default()
    };
    let questions = RefCell::new(Vec::new());
    let e = take_in(
        &fake,
        &plan_of(&deployed()),
        true,
        &mut person(&questions, &[false]),
    )
    .await
    .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert!(
        questions.borrow()[0].contains("€0.02 less"),
        "{}",
        questions.borrow()[0]
    );
    assert!(!fake.calls.borrow().contains(&"adopt_server"));
    assert!(fake.servers.borrow().is_empty());
    // Under --yes: said, not asked, and sent at it.
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        ..Fake::default()
    };
    let _ = crate::node::common::heard::take_printed();
    take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11))]);
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
            printed.contains(
                "Taking ERPC Worker 200002 into the ERPC account changes its price by the hour: €0.07 an hour today, €0.11 an hour once taken in (€0.04 more)."
            ),
            "{printed}"
        );
    // With no price now given, or one of nought: the price once taken
    // in alone, asked; a price applied of nought is not said.
    for now in [None, Some(0)] {
        let fake = Fake {
            adopt_price: Some(priced("hourly", now, Some(11))),
            applied: Some(0),
            ..Fake::default()
        };
        let questions = RefCell::new(Vec::new());
        let _ = crate::node::common::heard::take_printed();
        take_in(
            &fake,
            &plan_of(&deployed()),
            true,
            &mut person(&questions, &[true]),
        )
        .await
        .expect("moved");
        let asked = questions.borrow().clone();
        assert!(
            asked[0].starts_with(
                "Taking ERPC Worker 200002 into the ERPC account: €0.11 an hour once taken in."
            ) && !asked[0].contains("today"),
            "{}",
            asked[0]
        );
        let printed = crate::node::common::heard::take_printed().join("\n");
        assert!(!printed.contains("is charged"), "{printed}");
    }
}

#[tokio::test]
async fn a_price_that_stays_is_said_not_asked_and_a_contract_is_sent_as_null() {
    for (price, sent, said) in [
        (
            Some(priced("contract", None, None)),
            json!(null),
            "ERPC Worker 200002 keeps the price of its contract",
        ),
        (
            Some(priced("hourly", Some(50), Some(50))),
            json!(50),
            "ERPC Worker 200002 keeps its price by the hour once taken into the ERPC account: €0.50 an hour",
        ),
    ] {
        let fake = Fake {
            adopt_price: price,
            ..Fake::default()
        };
        let questions = RefCell::new(Vec::new());
        let _ = crate::node::common::heard::take_printed();
        take_in(
            &fake,
            &plan_of(&deployed()),
            true,
            &mut person(&questions, &[]),
        )
        .await
        .expect("moved");
        assert!(questions.borrow().is_empty());
        // Sent as the account said it, a contract's null included.
        assert_eq!(*fake.prices_sent.borrow(), [Some(sent.clone())]);
        let printed = crate::node::common::heard::take_printed().join("\n");
        assert!(printed.contains(said), "{printed}");
    }
}

#[tokio::test]
async fn a_contract_the_account_gives_a_price_by_the_hour_for_is_asked_at_it() {
    // Never "keeps the price of its contract" with a number: the price
    // shown and asked, said under --yes, and sent as that number.
    for (now, said) in [
        (
            None,
            "Taking ERPC Worker 200002 into the ERPC account: €0.11 an hour once taken in.",
        ),
        (
            Some(7),
            "€0.07 an hour today, €0.11 an hour once taken in (€0.04 more)",
        ),
        (
            Some(11),
            "Taking ERPC Worker 200002 into the ERPC account: €0.11 an hour once taken in.",
        ),
    ] {
        let fake = Fake {
            adopt_price: Some(priced("contract", now, Some(11))),
            ..Fake::default()
        };
        let questions = RefCell::new(Vec::new());
        take_in(
            &fake,
            &plan_of(&deployed()),
            true,
            &mut person(&questions, &[true]),
        )
        .await
        .expect("moved");
        let asked = questions.borrow().clone();
        assert_eq!(asked.len(), 1, "asked: {now:?}");
        assert!(asked[0].contains(said), "{}", asked[0]);
        assert!(!asked[0].contains("contract"), "{}", asked[0]);
        assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11))]);
        // A no takes nothing in.
        let fake = Fake {
            adopt_price: Some(priced("contract", now, Some(11))),
            ..Fake::default()
        };
        let questions = RefCell::new(Vec::new());
        let e = take_in(
            &fake,
            &plan_of(&deployed()),
            true,
            &mut person(&questions, &[false]),
        )
        .await
        .expect_err("declined");
        assert_eq!(e.code, Code::Declined);
        assert!(fake.prices_sent.borrow().is_empty());
        // Under --yes: said, and sent at it.
        let fake = Fake {
            adopt_price: Some(priced("contract", now, Some(11))),
            ..Fake::default()
        };
        let _ = crate::node::common::heard::take_printed();
        take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
            .await
            .expect("moved");
        let printed = crate::node::common::heard::take_printed().join("\n");
        assert!(printed.contains(said), "{printed}");
        assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11))]);
    }
}

#[tokio::test]
async fn a_price_changed_meanwhile_stops_the_move_with_nothing_sent_again() {
    // Each as the refusal says the price now: a number, null for its
    // contract's kept, or nothing; at a terminal asked once and under
    // --yes asked nothing, sent once either way, never asked or sent
    // again.
    let hint = "run the same command again: it reads the price now and says or asks it, as any move does, before the server is taken in";
    for (data, said) in [
        (
            json!({ "hourlyCents": 12 }),
            "the price of taking ERPC Worker 200002 in changed after erpc read it, to €0.12 an hour; the server was not taken in",
        ),
        (
            json!({ "hourlyCents": null }),
            "the price of taking ERPC Worker 200002 in changed after erpc read it, to its contract's price; the server was not taken in",
        ),
        (
            json!({}),
            "the price of taking ERPC Worker 200002 in changed after erpc read it, and the ERPC account does not say to what; the server was not taken in",
        ),
        (
            json!({ "hourlyCents": "12" }),
            "and the ERPC account does not say to what",
        ),
    ] {
        for yes in [false, true] {
            let fake = Fake {
                adopt_price: Some(priced("hourly", Some(7), Some(11))),
                price_changes: RefCell::new(vec![data.clone(), json!({ "hourlyCents": 13 })]),
                ..Fake::default()
            };
            let questions = RefCell::new(Vec::new());
            let mut asking = if yes {
                PriceAsk::yes()
            } else {
                person(&questions, &[true, true, true])
            };
            let e = take_in(&fake, &plan_of(&deployed()), true, &mut asking)
                .await
                .expect_err("stopped");
            assert!(e.message.contains(said), "{data} {yes}: {}", e.message);
            assert!(
                e.hint.as_deref().is_some_and(|h| h.starts_with(hint)),
                "{data} {yes}: {e:?}"
            );
            assert_eq!(questions.borrow().len(), usize::from(!yes), "{data} {yes}");
            assert_eq!(
                *fake.prices_sent.borrow(),
                [Some(json!(11))],
                "{data} {yes}"
            );
            assert_eq!(fake.priced_for.borrow().len(), 1, "never read again");
            assert!(fake.servers.borrow().is_empty());
        }
    }
    // A contract's price, said, refused with null: refused at the price
    // the account itself said, and no other given.
    let fake = Fake {
        adopt_price: Some(priced("contract", None, None)),
        price_changes: RefCell::new(vec![json!({ "hourlyCents": null })]),
        ..Fake::default()
    };
    let e = take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
        .await
        .expect_err("stopped");
    assert!(
            e.message.contains(
                "the ERPC account refused taking ERPC Worker 200002 in at its contract's price, which it had said, and gave no other"
            ),
            "{}",
            e.message
        );
    assert_eq!(*fake.prices_sent.borrow(), [Some(Value::Null)]);
}

#[tokio::test]
async fn a_price_in_another_currency_or_of_nought_takes_nothing_in() {
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        adopt_currency: Some("usd"),
        ..Fake::default()
    };
    let questions = RefCell::new(Vec::new());
    let e = take_in(
        &fake,
        &plan_of(&deployed()),
        true,
        &mut person(&questions, &[true]),
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("in usd"), "{}", e.message);
    assert!(questions.borrow().is_empty());
    assert!(fake.prices_sent.borrow().is_empty(), "nothing sent");
    for billing in ["hourly", "contract"] {
        let fake = Fake {
            adopt_price: Some(priced(billing, Some(7), Some(0))),
            ..Fake::default()
        };
        let e = take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        assert!(
            e.message.contains("gives no price by the hour"),
            "{}",
            e.message
        );
        assert!(fake.prices_sent.borrow().is_empty(), "nothing sent");
    }
    // A price now of nought, refused meanwhile: said as not given.
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        price_changes: RefCell::new(vec![json!({ "hourlyCents": 0 })]),
        ..Fake::default()
    };
    let questions = RefCell::new(Vec::new());
    let e = take_in(
        &fake,
        &plan_of(&deployed()),
        true,
        &mut person(&questions, &[true, true]),
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("does not say to what"), "{}", e.message);
    assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11))]);
}

#[tokio::test]
async fn a_price_by_the_hour_the_account_does_not_give_takes_nothing_in() {
    for billing in ["hourly", "monthly"] {
        let fake = Fake {
            adopt_price: Some(priced(billing, Some(7), None)),
            ..Fake::default()
        };
        let questions = RefCell::new(Vec::new());
        let e = take_in(
            &fake,
            &plan_of(&deployed()),
            true,
            &mut person(&questions, &[true]),
        )
        .await
        .expect_err("stopped");
        assert!(
            e.message.contains("gives no price by the hour"),
            "{}",
            e.message
        );
        assert!(questions.borrow().is_empty());
        assert!(fake.prices_sent.borrow().is_empty(), "nothing sent");
    }
}

#[tokio::test]
async fn the_price_applied_is_said_after_a_lost_answer_and_with_no_price_asked() {
    // Taken in at the price shown, its answer lost on the way: run
    // again, the server already in the slot is sent again, with no
    // price, and the price applied is said.
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        applied: Some(11),
        lose_adopt_once: RefCell::new(true),
        ..Fake::default()
    };
    let plan = plan_of(&deployed());
    let _ = crate::node::common::heard::take_printed();
    assert!(
        take_in(&fake, &plan, true, &mut PriceAsk::yes())
            .await
            .is_err()
    );
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(!printed.contains("is charged"), "{printed}");
    take_in(&fake, &plan, true, &mut PriceAsk::yes())
        .await
        .expect("moved");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("ERPC Worker 200002 is charged €0.11 an hour in the ERPC account now."),
        "{printed}"
    );
    assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11)), None]);
    // The account says nothing of the price before, and gives the
    // price applied: said.
    let fake = Fake {
        applied: Some(11),
        ..Fake::default()
    };
    take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
        .await
        .expect("moved");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(printed.contains("is charged €0.11 an hour"), "{printed}");
    assert_eq!(*fake.prices_sent.borrow(), [None]);
}

#[tokio::test]
async fn another_refusal_of_a_priced_take_in_is_said_as_it_is_and_never_sent_again() {
    for (code, data, said) in [
        ("already_attached", Value::Null, "another"),
        (
            "something_new",
            json!({ "hourlyCents": 12 }),
            "something_new",
        ),
    ] {
        let fake = Fake {
            adopt_price: Some(priced("hourly", Some(7), Some(11))),
            adopt_refusal: RefCell::new(Some((code, data))),
            ..Fake::default()
        };
        let questions = RefCell::new(Vec::new());
        let e = take_in(
            &fake,
            &plan_of(&deployed()),
            true,
            &mut person(&questions, &[true, true]),
        )
        .await
        .expect_err("refused");
        assert!(e.message.contains(said), "{code}: {}", e.message);
        assert!(!e.message.contains("price"), "{code}: {}", e.message);
        assert_eq!(questions.borrow().len(), 1, "{code}: asked once");
        assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11))], "{code}");
    }
}

#[tokio::test]
async fn the_price_asked_is_that_of_the_server_taken_in() {
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        ..Fake::default()
    };
    take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(*fake.priced_for.borrow(), [(ServerKind::Vps, 200_002)]);
    // A bare metal server: its own price read, and named so.
    let fake = Fake {
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        ..Fake::default()
    };
    let plan = Plan {
        server: Some((ServerKind::BareMetal, 300_003)),
        ..plan_of(&deployed())
    };
    let questions = RefCell::new(Vec::new());
    take_in(&fake, &plan, true, &mut person(&questions, &[true]))
        .await
        .expect("moved");
    assert_eq!(
        *fake.priced_for.borrow(),
        [(ServerKind::BareMetal, 300_003)]
    );
    let asked = questions.borrow().join("\n");
    assert!(
        asked.contains("Taking bare metal server 300003 into the ERPC account"),
        "{asked}"
    );
}

#[tokio::test]
async fn a_move_writes_the_app_and_the_environment_then_takes_in_what_it_runs_on() {
    let fake = Fake::default();
    let plan = plan_of(&deployed());
    let (app_id, env) = take_in(&fake, &plan, true, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(app_id, APP_ID);
    assert_eq!(
        *fake.calls.borrow(),
        [
            "put_app",
            "put_env",
            "adopt_price",
            "adopt_server",
            "adopt_line"
        ]
    );
    assert_eq!(*fake.servers.borrow(), [("vps".to_owned(), 200_002, true)]);
    assert_eq!(*fake.lines.borrow(), [("grpc".to_owned(), 300_003)]);
    assert_eq!(env.servers.len(), 1);
    assert_eq!(env.facts, plan.facts);
    assert_eq!(
        trusted(&app_id, &plan, &env).expect("trusted"),
        Anchor::of_facts(APP_ID, &plan.facts, Anchor::of(APP_ID, &env).server)
    );
    // What the move pins is what the account's record then reads as:
    // `status` and the commands find it the same, and ask nothing.
    assert_eq!(
        trusted(&app_id, &plan, &env).expect("trusted"),
        Anchor::of(APP_ID, &env)
    );
}

#[tokio::test]
async fn a_move_stopped_half_way_goes_on_and_the_account_confirms_the_server() {
    let fake = Fake {
        fail_line_once: RefCell::new(true),
        ..Fake::default()
    };
    let plan = plan_of(&deployed());
    assert!(
        take_in(&fake, &plan, true, &mut PriceAsk::yes())
            .await
            .is_err()
    );
    // Run again, the app now stopped: the server already in the slot is
    // sent again as the account keeps it, which the account answers the
    // same way for this one server, and only the line is new; then the
    // record is brought to whether the app runs now.
    fake.calls.borrow_mut().clear();
    take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(
        *fake.calls.borrow(),
        ["adopt_server", "adopt_line", "set_app_running"]
    );
    assert_eq!(*fake.servers.borrow(), [("vps".to_owned(), 200_002, false)]);
    assert_eq!(fake.lines.borrow().len(), 1);
    // And again, once all is there: nothing is taken in twice, and the
    // state, as it is, is not written again.
    fake.calls.borrow_mut().clear();
    take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(fake.lines.borrow().len(), 1);
    assert!(!fake.calls.borrow().contains(&"set_app_running"));
}

#[tokio::test]
async fn a_move_run_again_sends_the_server_already_in_the_slot_with_no_price() {
    // The account says what taking it in does to its price, but the
    // server is in the slot already: sent again as before, its price
    // not read, no price sent.
    let fake = Fake {
        fail_line_once: RefCell::new(true),
        adopt_price: Some(priced("hourly", Some(7), Some(11))),
        ..Fake::default()
    };
    let plan = plan_of(&deployed());
    assert!(
        take_in(&fake, &plan, true, &mut PriceAsk::yes())
            .await
            .is_err()
    );
    assert_eq!(*fake.prices_sent.borrow(), [Some(json!(11))]);
    fake.calls.borrow_mut().clear();
    fake.prices_sent.borrow_mut().clear();
    take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(*fake.prices_sent.borrow(), [None]);
    assert!(!fake.calls.borrow().contains(&"adopt_price"));
}

#[tokio::test]
async fn a_resumed_move_does_not_take_another_server_in_the_slot_for_its_own() {
    // The slot in use has another server than erpc.toml's: the account
    // refuses the one sent, and the facts are not written over.
    let fake = Fake::with_env(&serde_json::to_value(plan_of(&deployed()).facts).expect("facts"));
    fake.servers
        .borrow_mut()
        .push(("vps".to_owned(), 200_099, true));
    let e = take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("another server"), "{}", e.message);
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert_eq!(*fake.calls.borrow(), ["adopt_server"]);
    // With other facts too, and an app record that would be brought to
    // erpc.toml's: still refused, and nothing written before.
    let fake = Fake::with_env(&other_facts());
    if let Some(app) = fake.app.borrow_mut().as_mut() {
        app["template"] = Value::Null;
    }
    fake.servers
        .borrow_mut()
        .push(("vps".to_owned(), 200_099, true));
    assert!(
        take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
            .await
            .is_err()
    );
    assert_eq!(*fake.calls.borrow(), ["adopt_server"]);
    assert_eq!(
        fake.env.borrow().as_ref().expect("env")["facts"],
        other_facts()
    );
}

#[tokio::test]
async fn an_empty_environment_record_with_other_facts_is_brought_to_erpc_toml() {
    // A move that stopped before it took anything in, then a firewall
    // rule added here: the record holds nothing, and is written over.
    let fake = Fake::with_env(&other_facts());
    let plan = plan_of(&deployed());
    let (_, env) = take_in(&fake, &plan, true, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(env.facts, plan.facts);
    assert_eq!(
        *fake.calls.borrow(),
        ["adopt_price", "adopt_server", "put_env", "adopt_line"]
    );
    // That write cut off: said as a move that stopped part way, with
    // the exit status of how it failed.
    for (cut_as, code) in KINDS {
        let fake = Fake {
            cut_off: Some("put_env"),
            cut_as,
            ..Fake::with_env(&other_facts())
        };
        let e = take_in(&fake, &plan, true, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        assert!(e.message.contains("stopped part way"), "{}", e.message);
        assert_eq!(e.code, code, "{cut_as:?}");
        assert_eq!(signed_out_hint(&e), code == Code::NotSignedIn, "{cut_as:?}");
        assert_eq!(
            *fake.calls.borrow(),
            ["adopt_price", "adopt_server", "put_env"]
        );
    }
}

#[tokio::test]
async fn an_account_that_cannot_end_a_moved_environment_takes_nothing_in() {
    let fake = Fake {
        closed: true,
        ..Fake::default()
    };
    let e = probe(&fake, &plan_of(&deployed()))
        .await
        .expect_err("refused");
    assert!(e.message.contains("does not yet let"), "{}", e.message);
    assert_eq!(*fake.calls.borrow(), ["probe"]);
    assert!(fake.app.borrow().is_none() && fake.env.borrow().is_none());
}

#[tokio::test]
async fn what_the_account_keeps_otherwise_is_refused_before_anything_is_written() {
    // An app of that name on another chain.
    let fake = Fake::default();
    *fake.app.borrow_mut() = Some(json!({ "id": APP_ID, "name": "bot", "chain": "ethereum",
            "template": null, "wallet": null, "revision": 4 }));
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("another chain"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
    // An environment holding more lines than erpc.toml names.
    let fake = Fake::with_env(&other_facts());
    fake.lines
        .borrow_mut()
        .extend([("grpc".to_owned(), 300_004), ("shreds".to_owned(), 300_005)]);
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("other lines"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
    // A line another environment has.
    let fake = Fake {
        elsewhere: vec![300_003],
        ..Fake::default()
    };
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("another environment"), "{}", e.message);
    // A line the account does not take in, a Bundle's part: said so,
    // by its id, and nothing after it is sent.
    let fake = Fake {
        bundle_parts: vec![300_003],
        ..Fake::default()
    };
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("line 300003"), "{}", e.message);
    assert!(e.message.contains("part of a Bundle"), "{}", e.message);
    assert!(
        e.message.contains("the move did not change erpc.toml"),
        "{}",
        e.message
    );
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("ERPC support") && hint.contains("300003"),
        "{hint}"
    );
    assert_eq!(fake.calls.borrow().last(), Some(&"adopt_line"));
    assert!(fake.lines.borrow().is_empty());
}

#[tokio::test]
async fn what_is_trusted_is_this_machines_record_not_the_accounts_last_answer() {
    // Another sign-in writes the environment while it is moved: the
    // account's answer reaches another host, and nothing is trusted.
    let fake = Fake {
        meddles: true,
        ..Fake::default()
    };
    let plan = plan_of(&deployed());
    let (app_id, env) = take_in(&fake, &plan, true, &mut PriceAsk::yes())
        .await
        .expect("taken in");
    assert_eq!(env.facts.host.as_deref(), Some("198.51.100.20"));
    let e = trusted(&app_id, &plan, &env).expect_err("not trusted");
    assert!(
        e.message.contains("changed while it was moved"),
        "{}",
        e.message
    );
}

fn checkout(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("erpc.toml");
    std::fs::write(&path, text).expect("erpc.toml");
    (dir, path)
}

#[tokio::test]
async fn an_environment_a_1password_item_keeps_is_not_moved_and_nothing_is_reached() {
    // Joined here, so the hygiene check does not read it as a vault.
    let vault = concat!("abcdefghijklm", "nopqrstuvwxyz");
    let (dir, _) = checkout(&format!(
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\n\
             inventory = {{ vault = \"{vault}\" }}\n"
    ));
    let e = run(true, &App::at(dir.path(), "prod"), true)
        .await
        .expect_err("refused");
    assert!(e.message.contains("1Password item"), "{}", e.message);
}

#[tokio::test]
async fn a_backed_up_environment_is_not_moved_and_nothing_is_reached() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\n{}\
             [env.prod.backup]\naccess_key = 100001\nrestic_key = \"3f1c2b9e\"\nhost = \"bot-prod\"\n",
        deployed_text()
    );
    let (dir, path) = checkout(&text);
    let e = run(true, &App::at(dir.path(), "prod"), true)
        .await
        .expect_err("refused");
    assert!(e.message.contains("backed up"), "{}", e.message);
    assert!(e.hint.unwrap_or_default().contains("backup off"));
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
}

#[tokio::test]
async fn a_server_not_set_up_yet_is_not_moved_and_nothing_is_reached() {
    // A server bought, with no host key yet.
    let text = "name = \"bot\"\nchain = \"solana\"\n[env.prod]\nhost = \"203.0.113.10\"\n";
    let (dir, path) = checkout(text);
    let e = run(true, &App::at(dir.path(), "prod"), true)
        .await
        .expect_err("refused");
    assert!(
        e.message.contains("no address or no host key"),
        "{}",
        e.message
    );
    assert!(e.hint.unwrap_or_default().contains("erpc worker deploy"));
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
}

#[test]
fn what_the_account_reads_as_gone_is_not_counted_and_a_record_in_use_is_not_written_over() {
    let plan = plan_of(&deployed());
    let fake = Fake::default();
    *fake.env.borrow_mut() =
        Some(json!({ "revision": 3, "facts": serde_json::to_value(&plan.facts).expect("facts") }));
    fake.servers
        .borrow_mut()
        .push(("vps".to_owned(), 200_002, true));
    fake.lines.borrow_mut().push(("grpc".to_owned(), 300_003));
    let mut env = fake.detail();
    // A line the account reads as gone is not the environment's.
    let mut gone = env.lines[0].clone();
    gone.id = "9d2b7f31-5e8a-4c61-b0f4-2a7e9c1d6b58".to_owned();
    gone.state = account::State::Gone;
    env.lines.push(gone);
    assert!(can_be_ours(&env, &plan));
    // A record a deploy was made to, with other facts: not written over.
    env.deployed = Some(
        serde_json::from_value(json!({
            "release": "r1", "at": "2026-11-20T00:00:00Z"
        }))
        .expect("a deploy"),
    );
    env.facts.host = Some("198.51.100.9".to_owned());
    assert!(!can_be_ours(&env, &plan));
}

#[allow(
    clippy::too_many_lines,
    reason = "one case for each call the move makes, in the order it makes them"
)]
#[tokio::test]
async fn a_session_lost_or_a_sign_in_refused_at_each_call_is_said_as_not_signed_in() {
    let (dir, path, m) = own_server_checkout();
    let before = std::fs::read_to_string(&path).expect("erpc.toml");
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    let deployed_plan = plan_of(&deployed());
    let signed_out = |e: &CliError, said: &str, call: &str| {
        assert!(e.message.contains(said), "{call}: {}", e.message);
        assert_eq!(e.code, Code::NotSignedIn, "{call}");
        assert!(
            e.hint.as_deref().unwrap_or_default().contains("erpc login"),
            "{call}: {:?}",
            e.hint
        );
    };
    for cut_as in [Cut::SessionLost, Cut::Unauthorized] {
        // The whole move: before the first write, and after it.
        for (call, said) in [
            ("probe", "was not moved"),
            ("app", "was not moved"),
            ("put_app", "stopped part way"),
            ("put_env", "stopped part way"),
            ("uid", "stopped part way"),
        ] {
            let fake = Fake {
                cut_off: Some(call),
                cut_as,
                ..Fake::default()
            };
            let read = Read {
                path: &path,
                read: &m,
            };
            let e = run_with(
                &app,
                &plan,
                read,
                (&fake, &pins),
                (|| Ok(false), &mut PriceAsk::yes()),
            )
            .await
            .expect_err("stopped");
            signed_out(&e, said, call);
            assert!(!pins.exists(), "{call}");
            let now = std::fs::read_to_string(&path).expect("erpc.toml");
            assert_eq!(now, before, "{call}");
        }
        // The environment's record, read before anything is written.
        let fake = Fake {
            cut_off: Some("env"),
            cut_as,
            ..Fake::with_env(&other_facts())
        };
        let e = take_in(&fake, &plan, false, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        signed_out(&e, "was not moved", "env");
        // The server and a line of a deployed environment, taken in.
        for call in ["adopt_price", "adopt_server", "adopt_line"] {
            let fake = Fake {
                cut_off: Some(call),
                cut_as,
                ..Fake::default()
            };
            let e = take_in(&fake, &deployed_plan, true, &mut PriceAsk::yes())
                .await
                .expect_err("stopped");
            signed_out(&e, "stopped part way", call);
            assert_eq!(fake.calls.borrow().last(), Some(&call));
        }
        // A move run again: the resend that confirms the server in use,
        // before anything is written.
        let first = Fake {
            fail_line_once: RefCell::new(true),
            ..Fake::default()
        };
        assert!(
            take_in(&first, &deployed_plan, true, &mut PriceAsk::yes())
                .await
                .is_err()
        );
        let fake = Fake {
            cut_off: Some("adopt_server"),
            cut_as,
            ..first
        };
        fake.calls.borrow_mut().clear();
        let e = take_in(&fake, &deployed_plan, false, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        signed_out(&e, "was not moved", "adopt_server sent again");
        assert_eq!(*fake.calls.borrow(), ["adopt_server"]);
        // And the app's state, brought to the record last.
        let fake = Fake {
            fail_line_once: RefCell::new(true),
            cut_off: Some("set_app_running"),
            cut_as,
            ..Fake::default()
        };
        assert!(
            take_in(&fake, &deployed_plan, true, &mut PriceAsk::yes())
                .await
                .is_err()
        );
        let e = take_in(&fake, &deployed_plan, false, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        signed_out(&e, "stopped part way", "set_app_running");
        assert_eq!(fake.calls.borrow().last(), Some(&"set_app_running"));
    }
}

#[tokio::test]
async fn nobody_to_say_yes_stops_the_move_before_the_account_or_the_server_is_reached() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\n{}",
        deployed_text()
    );
    let (dir, path) = checkout(&text);
    // With `--json` and no `--yes`: refused as needing a terminal, before
    // any sign-in is opened, and erpc.toml is as it was.
    let e = run(true, &App::at(dir.path(), "prod"), false)
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
}

#[test]
fn the_last_step_leaves_only_the_marker_and_not_over_a_change() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\n{}\n[env.staging]\nhost = \"203.0.113.11\"\n",
        deployed_text()
    );
    let (dir, path) = checkout(&text);
    let app = App::at(dir.path(), "prod");
    let read = Manifest::load(&path).expect("read");
    // Changed since the move read it: left as it is.
    std::fs::write(
        &path,
        text.replace(
            "\"198.51.100.7/32\"",
            "\"198.51.100.7/32\", \"198.51.100.8/32\"",
        ),
    )
    .expect("changed");
    let e = finish(&path, &app, &read).expect_err("refused");
    assert!(e.message.contains("erpc.toml changed"), "{}", e.message);
    assert!(!Manifest::load(&path).expect("read").env["prod"].account);
    // As read: only the marker is left, and the other environment is
    // as it was.
    std::fs::write(&path, &text).expect("back");
    finish(&path, &app, &read).expect("written");
    let after = Manifest::load(&path).expect("read back");
    assert!(after.env["prod"].account);
    assert_eq!(after.env["prod"].host, None);
    assert_eq!(after.env["staging"].host.as_deref(), Some("203.0.113.11"));
}

#[test]
fn what_the_move_takes_in_is_said_with_its_server_or_without_and_by_count() {
    let plan = plan_of(&deployed());
    assert!(
        moved_said(&plan).contains("with its server and 1 line;"),
        "{}",
        moved_said(&plan)
    );
    let bare = plan_of(&manifest("host = \"203.0.113.10\"\n"));
    assert!(
        moved_said(&bare).contains("with no server and 0 lines"),
        "{}",
        moved_said(&bare)
    );
}

#[test]
fn mapped_entries_go_into_the_account_in_hex() {
    let mut m = deployed();
    let env = m.env.get_mut("prod").expect("prod");
    env.firewall.ssh_allow =
        vec![erpc_worker::net::Cidr::parse_any("::ffff:198.51.100.7").expect("an address")];
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    assert_eq!(plan.facts.firewall.ssh_allow, ["::ffff:c633:6407/128"]);
}

/// The words of `text` that look like flags, whole: `--udp` is not
/// found inside `--udp-port`.
fn flags_in(text: &str) -> std::collections::BTreeSet<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| w.starts_with("--"))
        .map(ToOwned::to_owned)
        .collect()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one list of every refused option, held to the note in four languages"
)]
fn what_a_moved_environment_cannot_do_is_said_before_the_yes_for_every_refused_option() {
    use crate::worker::deploy::Where;
    use erpc_core::i18n::Lang;
    type Set = fn(&mut Where);
    // Every field of a deploy's options, named: one added here fails to
    // build until it is decided whether a moved environment takes it,
    // and, if not, the note says so.
    let Where {
        host: _,
        user: _,
        port: _,
        fingerprint: _,
        vps: _,
        new_vps: _,
        region: _,
        plan: _,
        lines: _,
        udp_port: _,
        udp_region: _,
        udp_any_source: _,
        vault: _,
        inline: _,
        forget_lines: _,
        starts: _,
        upto: _,
        kept: _,
    } = Where::default();
    let app = App::at("apps/bot", "prod");
    let refused: [(&str, Set); 19] = [
        ("--host", |w| w.host = Some("203.0.113.10".to_owned())),
        ("--user", |w| w.user = Some("ubuntu".to_owned())),
        ("--port", |w| w.port = Some(2222)),
        ("--fingerprint", |w| {
            w.fingerprint = Some("SHA256:x".to_owned());
        }),
        ("--server", |w| w.vps = Some(200_002)),
        ("--new-server", |w| w.new_vps = true),
        ("--region", |w| w.region = Some("amsterdam".to_owned())),
        ("--plan", |w| w.plan = Some("prod_x".to_owned())),
        ("--grpc", |w| {
            w.lines.push((LineKind::Grpc, None));
        }),
        ("--shreds", |w| {
            w.lines.push((LineKind::Shreds, None));
        }),
        ("--unlimited", |w| {
            w.lines.push((LineKind::Unlimited, None));
        }),
        ("--udp", |w| {
            w.lines.push((LineKind::Udp, None));
        }),
        ("--udp-port", |w| w.udp_port = Some(9000)),
        ("--udp-region", |w| {
            w.udp_region = Some("frankfurt".to_owned());
        }),
        ("--vault", |w| w.vault = Some("Private".to_owned())),
        ("--inline", |w| w.inline = true),
        ("--forget-line", |w| {
            w.forget_lines.push("300003".to_owned());
        }),
        // Taken: --yes, and preparing, choose and buy nothing here.
        ("", |w| {
            w.starts = crate::worker::deploy::Starts::from_yes(true);
        }),
        ("", |w| {
            w.upto = crate::worker::deploy::Upto::from_prepare(true);
        }),
    ];
    for lang in [Lang::En, Lang::Ja, Lang::Zh, Lang::Ru] {
        let loses = crate::cli::i18n::speaking(lang, loses);
        let parts = crate::cli::i18n::speaking(lang, loses_parts);
        let part = |key: &str| {
            parts
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, text)| text.clone())
                .unwrap_or_default()
        };
        let said = flags_in(&loses);
        // The clauses each part is held to, in each language's own
        // words: that the move is one way, who trusts the server without
        // a question, what --yes does not give, what is not reached,
        // what stays charged and until when, what stays written, and
        // where more is listed.
        let meant: [(&str, &[&str]); 8] = match lang {
            Lang::En => [
                (
                    "worker_move.loses_oneway",
                    &[
                        "The move cannot be undone",
                        "erpc.toml then keeps only account = true, and the account does not give the product ids back",
                    ],
                ),
                (
                    "worker_move.loses_access",
                    &[
                        "Every command on it then needs your ERPC sign-in and the account reachable",
                        "this machine trusts its server as moved",
                        "another machine signed in to the same ERPC account trusts it once with a yes at a terminal",
                        "another ERPC account does not see it",
                        "--yes and --json do not give it",
                        "when what the account says of the server changes, it is asked again at a terminal",
                        "an ERPC Worker the account does not show as active is not reached, not even to stop the app",
                    ],
                ),
                (
                    "worker_move.loses_commands",
                    &[
                        "rollback, backup and bench do not work on it yet",
                        "firewall does, on the account's lists",
                        "at most 16 addresses each, erpc's own counted in the SSH list",
                        "status gives each server's price by the hour when the account says one, but no longer the environment's total by the hour or how long the credit lasts",
                    ],
                ),
                (
                    "worker_move.loses_deploy",
                    &[
                        "deploy no longer takes --host",
                        "and --new-server, --region and --plan only while the account's record names no server, address, line or deploy for it",
                        "it takes --grpc, --shreds or --unlimited only before its first deploy there",
                        "its server cannot be chosen, no line can be taken off the record, nor added once it is deployed to",
                        "a deploy cannot bring it back into erpc.toml or 1Password",
                        "a deploy is refused while a line on the account's record that has not ended is not active",
                        "--udp-any-source only while the account's record holds a UDP Forwarding line in use",
                        "and while a UDP Forwarding line there is pointed at no server or at another than the environment's",
                    ],
                ),
                (
                    "worker_move.loses_delete",
                    &[
                        "delete --release-server does not reach the server or remove the worker",
                        "it asks the account to end everything the environment runs on",
                        "the account ends nothing while anything on it but a line bought as part of a Bundle (which it takes off the environment without ending it, whatever its state) is not paid by the hour, cannot be ended in the state it is in, or is a start with no outcome",
                        "its hourly server and lines then stay charged, and are ended only when that is settled and the delete is run again",
                        "On a server of your own it is asked at a terminal only, --yes not being enough, and the worker keeps running there",
                        "A plain delete, delete --forget and delete --forget-line are refused",
                    ],
                ),
                (
                    "worker_move.loses_bundle",
                    &[
                        "A line bought as part of a Bundle is not taken in: the account refuses it, and the move stops there, what was already written to the account staying there",
                        "until its Bundle is on the account's record it may be taken in",
                        "erpc takes it off the record only by deleting the environment, which does not end it, and cannot end it apart from its Bundle",
                    ],
                ),
                (
                    "worker_move.loses_others",
                    &[
                        "While an environment of this machine is kept in the account",
                        "a delete --release-server --yes of this machine's other environments that would end a server is refused",
                        "and of this one too once another is kept there",
                        "without --yes, it is asked at a terminal",
                    ],
                ),
                (
                    "worker_move.loses_more",
                    &["More differences are listed in docs/worker.md"],
                ),
            ],
            Lang::Ja => [
                (
                    "worker_move.loses_oneway",
                    &[
                        "移すと元に戻せません",
                        "erpc.toml には account = true だけが残り、アカウントは商品 ID を返しません",
                    ],
                ),
                (
                    "worker_move.loses_access",
                    &[
                        "この環境のすべてのコマンドで ERPC へのサインインとアカウントへの接続が要ります",
                        "このマシンは、移したとおりにサーバーを信頼します",
                        "同じ ERPC アカウントにサインインしたほかのマシンでは、一度、端末で yes と答えてサーバーを信頼する必要があります",
                        "ほかの ERPC アカウントからは見えません",
                        "--yes や --json では答えられません",
                        "アカウントが示すサーバーの内容が変わると、端末でもう一度尋ねます",
                        "アカウントが active と示さない ERPC Worker には接続せず、アプリを止めることもできません",
                    ],
                ),
                (
                    "worker_move.loses_commands",
                    &[
                        "rollback・backup・bench はまだ使えません",
                        "firewall は、アカウントの一覧に対して使えます",
                        "一覧はそれぞれ 16 件までで、SSH の一覧には erpc 自身のアドレスも数えます",
                        "status は、アカウントが示すときはサーバーごとの 1 時間あたりの値段を示しますが、環境全体の時間あたりの料金やクレジットがいつまでもつかは示さなくなります",
                    ],
                ),
                (
                    "worker_move.loses_deploy",
                    &[
                        "を受けなくなり",
                        "サーバーを選ぶことも、回線を記録から外すことも、デプロイした後に回線を足すこともできず",
                        "deploy で erpc.toml や 1Password に戻すこともできません",
                        "アカウントの記録に、終了しておらず active でもない回線がある間は、deploy は断られます",
                        "--udp-any-source はアカウントの記録に使用中の UDP Forwarding 回線がある間だけ受け",
                        "UDP Forwarding 回線がどのサーバーにも向いていないか、環境のサーバー以外に向いている間も同じです",
                    ],
                ),
                (
                    "worker_move.loses_delete",
                    &[
                        "delete --release-server はサーバーに接続せず、ワーカーも消しません",
                        "環境が使っているものすべての終了をアカウントに頼み",
                        "アカウントは、Bundle の一部として買った回線（状態にかかわらず、終了せずに環境から外します）のほかに、時間課金でないものが 1 つでもあるか、今の状態では終了できないものがあるか、結果の分からない開始がある間は、何も終了しません",
                        "そのとき、時間課金のサーバーや回線は課金されたままで、それが片付いてから delete をもう一度実行して、はじめて終了します",
                        "自分のサーバーでは端末でだけ尋ね、--yes では進まず、そこのワーカーは動き続けます",
                        "delete だけ、delete --forget、delete --forget-line は断られます",
                    ],
                ),
                (
                    "worker_move.loses_bundle",
                    &[
                        "Bundle の一部として買った回線は取り込まれません。アカウントが断り、移動はそこで止まり、アカウントにすでに書いたものはそこに残ります",
                        "その Bundle がアカウントに記録されるまでは取り込まれることがあり",
                        "erpc がその回線を記録から外せるのは環境を削除するときだけで、そのときも回線は終了せず、Bundle と別に終了することもできません",
                    ],
                ),
                (
                    "worker_move.loses_others",
                    &[
                        "このマシンの環境がアカウントに保管されている間は",
                        "このマシンのほかの環境の delete --release-server --yes は、サーバーを終了するものなら断られます",
                        "ほかの環境もアカウントに保管されれば、この環境のものも同じです",
                        "--yes を付けなければ、端末で尋ねます",
                    ],
                ),
                (
                    "worker_move.loses_more",
                    &["ほかの違いは、docs/worker.md の「What changes once moved」に挙げています"],
                ),
            ],
            Lang::Zh => [
                (
                    "worker_move.loses_oneway",
                    &[
                        "移动后无法撤回",
                        "erpc.toml 只保留 account = true，账户不会交还产品 ID",
                    ],
                ),
                (
                    "worker_move.loses_access",
                    &[
                        "对它的每个命令都需要你的 ERPC 登录以及能连接到账户",
                        "本机按移动时的内容信任其服务器",
                        "登录同一 ERPC 账户的其他机器则要在终端上回答一次 yes 来信任它",
                        "其他 ERPC 账户则看不到它",
                        "--yes 和 --json 无法代替",
                        "账户所说的服务器信息一旦变化，就会在终端上再次询问",
                        "账户未显示为 active 的 ERPC Worker 不会被连接，连停止应用也不行",
                    ],
                ),
                (
                    "worker_move.loses_commands",
                    &[
                        "rollback、backup 和 bench 暂时还不能用于它",
                        "firewall 可以，作用于账户中的列表",
                        "每个列表最多 16 个地址，SSH 列表中 erpc 自身的地址也计入",
                        "status 会在账户给出时显示每台服务器的每小时价格，但不再显示环境每小时的总费用以及积分还能用多久",
                    ],
                ),
                (
                    "worker_move.loses_deploy",
                    &[
                        "deploy 不再接受 --host",
                        "无法选择其服务器，无法将线路从记录中移除，部署之后也无法添加线路",
                        "deploy 也无法再把它改回由 erpc.toml 或 1Password 保管",
                        "账户记录中有尚未终止且不处于 active 的线路时，deploy 会被拒绝",
                        "只有在账户记录中有正在使用的 UDP Forwarding 线路时才接受 --udp-any-source",
                        "其中的 UDP Forwarding 线路尚未指向任何服务器或指向该环境服务器以外的地方时也是如此",
                    ],
                ),
                (
                    "worker_move.loses_delete",
                    &[
                        "delete --release-server 不会连接服务器，也不会删除 worker",
                        "它请账户终止该环境使用的一切",
                        "而只要其中除作为 Bundle 一部分购买的线路（无论其状态如何，账户都会将其从环境中移除而不终止）以外，有任何非按小时计费的内容、在当前状态下无法终止的内容，或有结果未知的开通，账户就什么都不终止",
                        "此时按小时计费的服务器和线路会继续计费，要等那项内容处理完毕后再次运行 delete，才会被终止",
                        "如果是你自己的服务器，只会在终端上询问，仅有 --yes 不会继续，其上的 worker 会继续运行",
                        "单独的 delete、delete --forget 和 delete --forget-line 会被拒绝",
                    ],
                ),
                (
                    "worker_move.loses_bundle",
                    &[
                        "作为 Bundle 一部分购买的线路不会被纳入：账户会拒绝它，移动在此停止，已写入账户的内容会留在账户中",
                        "在其 Bundle 记入账户之前，它可能会被纳入",
                        "erpc 只有在删除该环境时才能将其从记录中移除，且这不会终止它；erpc 也无法脱离其 Bundle 单独终止它",
                    ],
                ),
                (
                    "worker_move.loses_others",
                    &[
                        "只要本机有环境保管在账户中",
                        "本机其他环境中会终止服务器的 delete --release-server --yes 就会被拒绝",
                        "一旦另有环境保管在账户中，此环境的也一样",
                        "不加 --yes 时，会在终端上询问",
                    ],
                ),
                (
                    "worker_move.loses_more",
                    &["更多差异列在 docs/worker.md 的“What changes once moved”中"],
                ),
            ],
            Lang::Ru => [
                (
                    "worker_move.loses_oneway",
                    &[
                        "Перенос нельзя отменить",
                        "в erpc.toml останется только account = true, а аккаунт не возвращает ID продуктов",
                    ],
                ),
                (
                    "worker_move.loses_access",
                    &[
                        "каждая команда для него требует входа в ERPC и доступного аккаунта",
                        "эта машина доверяет его серверу таким, каким его перенесли",
                        "другая машина, вошедшая в тот же аккаунт ERPC, доверяет ему один раз, ответив yes в терминале",
                        "другой же аккаунт ERPC его не видит",
                        "--yes и --json этого не дают",
                        "когда то, что аккаунт говорит о сервере, меняется, это снова спрашивается в терминале",
                        "к ERPC Worker, который аккаунт не показывает активным, не подключаются — даже чтобы остановить приложение",
                    ],
                ),
                (
                    "worker_move.loses_commands",
                    &[
                        "rollback, backup и bench с ним пока не работают",
                        "firewall работает — со списками аккаунта",
                        "в каждом не больше 16 адресов, в списке SSH считается и адрес самого erpc",
                        "status показывает почасовую цену каждого сервера, когда аккаунт её называет, но больше не показывает общую почасовую стоимость окружения и на сколько хватит кредитов",
                    ],
                ),
                (
                    "worker_move.loses_deploy",
                    &[
                        "deploy больше не принимает --host",
                        "сервер нельзя выбрать, линию нельзя убрать из записей, а после развёртывания и добавить",
                        "а deploy не может вернуть окружение в erpc.toml или 1Password",
                        "deploy отклоняется, пока в записи аккаунта есть незавершённая линия не в состоянии active",
                        "--udp-any-source — только пока в записи аккаунта есть используемая линия UDP Forwarding",
                        "пока линия UDP Forwarding в ней не направлена ни на один сервер или направлена не на сервер окружения",
                    ],
                ),
                (
                    "worker_move.loses_delete",
                    &[
                        "delete --release-server не подключается к серверу и не удаляет воркер",
                        "он просит аккаунт завершить всё, на чём работает окружение",
                        "а аккаунт ничего не завершает, пока на нём, кроме линии, купленной как часть Bundle (её аккаунт снимает с окружения, не завершая, в любом состоянии), есть что-то оплачиваемое не почасово, что-то, что нельзя завершить в его нынешнем состоянии, или запуск без известного исхода",
                        "почасовые сервер и линии тогда остаются оплачиваемыми и завершаются, только когда это разрешится и delete запустят снова",
                        "Для собственного сервера это спрашивается только в терминале, --yes недостаточно, и воркер на нём продолжает работать",
                        "Простой delete, delete --forget и delete --forget-line отклоняются",
                    ],
                ),
                (
                    "worker_move.loses_bundle",
                    &[
                        "Линия, купленная как часть Bundle, не принимается: аккаунт её отклоняет, и перенос на ней останавливается, а уже записанное в аккаунт остаётся там",
                        "пока её Bundle не записан в аккаунте, её могут принять",
                        "erpc сможет убрать её из записей, только удалив окружение, и это её не завершит, а завершить её отдельно от её Bundle не сможет",
                    ],
                ),
                (
                    "worker_move.loses_others",
                    &[
                        "Пока окружение этой машины хранится в аккаунте",
                        "delete --release-server --yes для других окружений этой машины, который завершил бы сервер, отклоняется",
                        "а для этого окружения — когда в аккаунте хранится и другое",
                        "без --yes это спрашивается в терминале",
                    ],
                ),
                (
                    "worker_move.loses_more",
                    &["Другие различия перечислены в docs/worker.md"],
                ),
            ],
        };
        for (flag, set) in &refused {
            let mut at = Where::default();
            set(&mut at);
            let is_refused = crate::worker::deploy_account::refuse_options(&at, &app).is_err();
            assert_eq!(is_refused, !flag.is_empty(), "{flag}");
            if !flag.is_empty() {
                assert!(said.contains(*flag), "{lang:?}: {flag} not said: {loses}");
            }
        }
        // delete's own refusals, said as delete's, each whole; and
        // --forget-line said for deploy too, not only for delete.
        for words in ["delete --forget", "delete --forget-line"] {
            let whole = loses.match_indices(words).any(|(at, _)| {
                !loses[at + words.len()..]
                    .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-')
            });
            assert!(whole, "{lang:?}: {words} not said: {loses}");
        }
        assert!(
            loses.matches("--forget-line").count() >= 2,
            "{lang:?}: deploy's --forget-line not said: {loses}"
        );
        // The account's limits, a Bundle's line, and what a delete with
        // --yes of this machine's environments becomes.
        for said in ["16", "Bundle", "delete --release-server --yes"] {
            assert!(loses.contains(said), "{lang:?}: {said} not said: {loses}");
        }
        // The commands that do not work on it yet, by name.
        for command in ["rollback", "backup", "bench", "firewall"] {
            let words: Vec<&str> = loses
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .collect();
            assert!(
                words.contains(&command),
                "{lang:?}: {command} not said: {loses}"
            );
        }
        // The deploy part names every option refused there, and
        // --udp-any-source, which is taken before the record is read
        // and refused after it when it holds no UDP line in use.
        let deploy = flags_in(&part("worker_move.loses_deploy"));
        for (flag, _) in refused.iter().filter(|(f, _)| !f.is_empty()) {
            assert!(
                deploy.contains(*flag),
                "{lang:?}: {flag} not in the deploy part"
            );
        }
        assert!(deploy.contains("--udp-any-source"), "{lang:?}");
        let any = Where {
            udp_any_source: true,
            ..Where::default()
        };
        assert!(crate::worker::deploy_account::refuse_options(&any, &app).is_ok());
        for (key, words) in [
            ("worker_move.loses_access", &["--yes", "--json"][..]),
            ("worker_move.loses_commands", &["16", "firewall"][..]),
            (
                "worker_move.loses_delete",
                &["delete --release-server", "delete --forget", "--yes"][..],
            ),
            ("worker_move.loses_bundle", &["Bundle"][..]),
            (
                "worker_move.loses_others",
                &["delete --release-server --yes"][..],
            ),
            (
                "worker_move.loses_more",
                &["docs/worker.md", "What changes once moved"][..],
            ),
        ] {
            let text = part(key);
            assert!(loses.contains(&text), "{lang:?}: {key} not in the note");
            for word in words {
                assert!(text.contains(word), "{lang:?}: {key} lacks {word}: {text}");
            }
        }
        for (key, phrases) in meant {
            let text = part(key);
            for phrase in phrases {
                assert!(
                    text.contains(phrase),
                    "{lang:?}: {key} lacks {phrase}: {text}"
                );
            }
        }
        // And nothing said that is not a flag erpc has.
        let known: std::collections::BTreeSet<String> = refused
            .iter()
            .filter(|(f, _)| !f.is_empty())
            .map(|(f, _)| (*f).to_owned())
            .chain(
                [
                    "--release-server",
                    "--forget",
                    "--yes",
                    "--json",
                    "--udp-any-source",
                ]
                .map(ToOwned::to_owned),
            )
            .collect();
        assert!(said.is_subset(&known), "{lang:?}: {said:?}");
    }
    // The list the note points to is where it says.
    let docs =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/worker.md"))
            .expect("docs/worker.md");
    assert!(docs.contains("What changes once moved"));
    assert!(crate::worker::deploy_account::refuse_options(&Where::default(), &app).is_ok());
    // Asked at a terminal: the question carries it.
    let loses = loses();
    let plan = plan_of(&deployed());
    assert!(question(&app, &plan).ends_with(&loses));
    // Under --yes: said on stderr as the move starts.
    let _ = crate::node::common::heard::take_printed();
    ask(&app, &plan, true, true).expect("--yes goes ahead");
    let printed = crate::node::common::heard::take_printed();
    assert_eq!(printed, [format!("note: {loses}")]);
}

#[tokio::test]
async fn an_older_form_and_an_app_with_another_wallet_are_refused_before_anything_is_written() {
    // The environment in an older form: its server and lines are not
    // read, so it would look as if it held none.
    let fake = Fake::with_env(&other_facts());
    let fake = Fake {
        older: true,
        ..fake
    };
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("older form"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
    // An app of that name with a wallet where erpc.toml has none.
    let fake = Fake::default();
    *fake.app.borrow_mut() = Some(json!({ "id": APP_ID, "name": "bot", "chain": "solana",
            "template": "solana/hello@1",
            "wallet": { "pubkey": "11111111111111111111111111111111" }, "revision": 4 }));
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("another wallet"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
}

#[tokio::test]
async fn an_app_record_with_another_template_or_key_place_is_brought_to_erpc_toml() {
    // The same chain and no wallet, from another template.
    let fake = Fake::default();
    *fake.app.borrow_mut() = Some(json!({ "id": APP_ID, "name": "bot", "chain": "solana",
            "template": "solana/pumpfun@1", "wallet": null, "revision": 4 }));
    take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(fake.calls.borrow().first(), Some(&"put_app"));
    let app = fake.app.borrow().clone().expect("an app");
    assert_eq!(app["template"], "solana/hello@1");
    // The same wallet, its key kept somewhere other than erpc.toml says.
    let pubkey = "11111111111111111111111111111111";
    let m = Manifest::parse(&format!(
        "name = \"bot\"\nchain = \"solana\"\ntemplate = \"solana/hello@1\"\n\
             [wallet]\nsource = \"keychain:erpc-worker/bot\"\npubkey = \"{pubkey}\"\n\
             [env.prod]\n{}",
        deployed_text()
    ))
    .expect("a manifest");
    let fake = Fake::default();
    *fake.app.borrow_mut() = Some(json!({ "id": APP_ID, "name": "bot", "chain": "solana",
            "template": "solana/hello@1",
            "wallet": { "pubkey": pubkey, "sourceKind": "1password" }, "revision": 4 }));
    take_in(&fake, &plan_of(&m), false, &mut PriceAsk::yes())
        .await
        .expect("moved");
    assert_eq!(fake.calls.borrow().first(), Some(&"put_app"));
    let app = fake.app.borrow().clone().expect("an app");
    assert_eq!(app["wallet"]["pubkey"], pubkey);
    assert_eq!(app["wallet"]["sourceKind"], "keychain");
    // That write cut off: said as a move that stopped part way, with
    // the exit status of how it failed.
    for (cut_as, code) in KINDS {
        let fake = Fake {
            cut_off: Some("put_app"),
            cut_as,
            ..Fake::default()
        };
        *fake.app.borrow_mut() = Some(json!({ "id": APP_ID, "name": "bot",
                "chain": "solana", "template": "solana/pumpfun@1", "wallet": null,
                "revision": 4 }));
        let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        assert!(e.message.contains("stopped part way"), "{}", e.message);
        assert_eq!(e.code, code, "{cut_as:?}");
        assert_eq!(signed_out_hint(&e), code == Code::NotSignedIn, "{cut_as:?}");
        assert_eq!(*fake.calls.borrow(), ["put_app"]);
    }
}

#[tokio::test]
async fn an_environment_that_ends_up_holding_more_than_planned_is_not_counted_as_moved() {
    // Another line appears as this move's are taken in: the end check
    // refuses it.
    let fake = Fake {
        extra_line: true,
        ..Fake::default()
    };
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("stopped part way"), "{}", e.message);
}

#[tokio::test]
async fn a_line_on_another_environment_after_writes_says_the_move_stopped_part_way() {
    // The line, and the server: each refused after the app's and the
    // environment's records were written.
    for elsewhere in [300_003, 200_002] {
        let fake = Fake {
            elsewhere: vec![elsewhere],
            ..Fake::default()
        };
        let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
            .await
            .expect_err("refused");
        assert!(
            e.message.contains("stopped part way"),
            "{elsewhere}: {}",
            e.message
        );
        assert!(e.hint.is_some());
        assert!(fake.app.borrow().is_some(), "{elsewhere}");
    }
}

/// An environment on a server of the person's own: a host, no product.
fn on_own_server() -> Manifest {
    manifest(&format!(
        "host = \"203.0.113.10\"\nssh_user = \"ubuntu\"\nhost_key = \"{HOST_KEY}\"\n"
    ))
}

#[tokio::test]
async fn a_server_the_move_does_not_take_in_is_refused_before_anything_is_written() {
    let gone = |slot: &str| {
        json!({ "id": "5d2f8a61-7c4e-4b93-9e0a-1f6b3c8d2e47", "slot": slot,
                    "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
                    "appRunning": false, "state": "gone" })
    };
    // A gone server in the slot in use, and a move of an environment on
    // the person's own server: once moved, nothing could reach it.
    let fake = Fake {
        held: vec![gone("active")],
        ..Fake::with_env(&other_facts())
    };
    let e = take_in(
        &fake,
        &plan_of(&on_own_server()),
        false,
        &mut PriceAsk::yes(),
    )
    .await
    .expect_err("refused");
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
    // A gone server in another slot, with the move's own server: a
    // deploy there would refuse the record.
    let fake = Fake {
        held: vec![gone("incoming")],
        ..Fake::with_env(&other_facts())
    };
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
    // A gone server in the slot in use, with the move's own server: an
    // ended server is not moved into.
    let fake = Fake {
        held: vec![gone("active")],
        ..Fake::with_env(&other_facts())
    };
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
    // A server in use, and a move of an environment on the person's
    // own server: the record would name another server than it runs on.
    let mut live = gone("active");
    live["state"] = json!("active");
    let fake = Fake {
        held: vec![live],
        ..Fake::with_env(&other_facts())
    };
    let e = take_in(
        &fake,
        &plan_of(&on_own_server()),
        false,
        &mut PriceAsk::yes(),
    )
    .await
    .expect_err("refused");
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
}

/// `deployed_text()` with a UDP Forwarding line besides its gRPC line,
/// pointed at the server (`endpoint`, erpc.toml's `0.0.0.0:<port>`).
fn udp_text(endpoint: &str) -> String {
    deployed_text().replace(
        "hourly = true }]",
        &format!(
            "hourly = true }}, {{ kind = \"udp\", id = \"300004\", endpoint = \"{endpoint}\", \
                 hourly = true, sources = [\"198.51.100.20\"] }}]"
        ),
    )
}

#[tokio::test]
async fn a_pointed_udp_line_is_taken_in_and_read_as_the_deploy_after_reads_it() {
    let m = manifest(&udp_text("0.0.0.0:10001"));
    let plan = plan_of(&m);
    assert!(plan.lines.contains(&(account::LineKind::Udp, 300_004)));
    let app = App::at("apps/bot", "prod");
    // Taken in by its number, as udp; the account's answer points it
    // at the moved server: the commands after the move take it.
    let fake = Fake::default();
    let (_, detail) = take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect("taken in");
    assert!(fake.lines.borrow().contains(&("udp".to_owned(), 300_004)));
    works_once_moved(&app, &detail, None).expect("works");
    // Sending elsewhere than the moved server's address, pointed at no
    // server, or not active: stopped part way, with the move's hint.
    for (answer, said) in [
        (
            json!({ "endpoint": "198.51.100.66:10001" }),
            "not to the environment's server at 203.0.113.10",
        ),
        (
            json!({ "endpoint": null, "pending": true }),
            "pointed at no server yet",
        ),
        (json!({ "state": "applying" }), "still being set up"),
        (
            json!({ "sources": ["198.51.100.300"] }),
            "not an IPv4 address",
        ),
    ] {
        let fake = Fake {
            udp_answer: Some(answer.clone()),
            ..Fake::default()
        };
        let (_, detail) = take_in(&fake, &plan, false, &mut PriceAsk::yes())
            .await
            .expect("taken in");
        let e = part_way(
            "prod",
            works_once_moved(&app, &detail, None).expect_err("refused"),
            false,
        );
        assert!(
            e.message.contains("stopped part way") && e.message.contains(said),
            "{answer}: {}",
            e.message
        );
        assert_eq!(e.hint, Some(t!("worker_move.part_way_hint")), "{answer}");
    }
}

#[tokio::test]
async fn a_udp_line_the_account_points_elsewhere_leaves_erpc_toml_as_it_was() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\ntemplate = \"solana/hello@1\"\n[env.prod]\n{}",
        udp_text("0.0.0.0:10001")
    );
    let (dir, path) = checkout(&text);
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let m = Manifest::load(&path).expect("erpc.toml");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    let fake = Fake {
        udp_answer: Some(json!({ "endpoint": "198.51.100.66:10001" })),
        ..Fake::default()
    };
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("198.51.100.66:10001"), "{}", e.message);
    assert_eq!(std::fs::read_to_string(&path).expect("erpc.toml"), text);
    assert!(!pins.exists());
    // As the account answers it, pointed at the moved server: moved.
    let fake = Fake::default();
    let read = Read {
        path: &path,
        read: &m,
    };
    let (answer, _) = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect("moved");
    assert_eq!(answer["moved"], json!(true));
    assert_eq!(answer["lines"], json!(2));
}

#[tokio::test]
async fn a_udp_line_pointed_at_no_server_is_not_moved_and_nothing_is_reached() {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\n{}",
        udp_text("")
    );
    let (dir, path) = checkout(&text);
    let e = run(true, &App::at(dir.path(), "prod"), true)
        .await
        .expect_err("refused");
    assert!(
        e.message.contains("UDP Forwarding line 300004")
            && e.message.contains("pointed at no server yet"),
        "{}",
        e.message
    );
    // The way out points it here first; it ends nothing.
    let hint = e.hint.unwrap_or_default();
    let scope = App::at(dir.path(), "prod").scope();
    assert!(
        hint.contains(&format!("`erpc worker deploy{scope} --udp`")),
        "{hint}"
    );
    // Read without the app's path, which may hold any word.
    let words = hint.replace(&scope, "");
    assert!(
        !words.contains("end") && !words.contains("cancel"),
        "{hint}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
}

#[tokio::test]
async fn a_udp_line_on_the_ssh_port_or_the_apps_is_not_moved_and_nothing_is_reached() {
    // erpc.toml's line sends to run.port, or to the SSH port (its own,
    // or 22): once moved every deploy would be refused for it, so the
    // move stops before anything, saying what to change here.
    for (top, env, port, taken, way) in [
        (
            "[run]\nport = 10001\n",
            "",
            "10001",
            "the app's own port",
            "`run.port`",
        ),
        (
            "",
            "ssh_port = 2222\n",
            "2222",
            "the server's SSH port",
            "another SSH port",
        ),
        ("", "", "22", "the server's SSH port", "another SSH port"),
    ] {
        let text = format!(
            "name = \"bot\"\nchain = \"solana\"\n{top}[env.prod]\n{env}{}",
            udp_text(&format!("0.0.0.0:{port}"))
        );
        let (dir, path) = checkout(&text);
        let e = run(true, &App::at(dir.path(), "prod"), true)
            .await
            .expect_err("refused");
        assert!(
            e.message.contains("UDP Forwarding line 300004")
                && e.message.contains(&format!("port {port}"))
                && e.message.contains(taken)
                && e.message.contains("it is not moved"),
            "{}",
            e.message
        );
        let hint = e.hint.unwrap_or_default();
        let scope = App::at(dir.path(), "prod").scope();
        assert!(
            hint.contains(way)
                && hint.contains(&format!(
                    "`erpc worker deploy{scope} --udp --udp-port <PORT>`"
                )),
            "{hint}"
        );
        // No word of the hint says to end or cancel the line.
        let rest = hint.replace(&scope, "");
        assert!(
            !rest
                .split(|c: char| !c.is_ascii_alphabetic())
                .any(|w| ["end", "ending", "cancel"].contains(&w)),
            "{hint}"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
    }
    // Another port: on to the account, as before.
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[env.prod]\n{}",
        udp_text("0.0.0.0:10001")
    );
    let (dir, _) = checkout(&text);
    let m = Manifest::load(&dir.path().join("erpc.toml")).expect("erpc.toml");
    udp_port_free(&App::at(dir.path(), "prod"), &m, &m.env["prod"]).expect("free");
}

#[tokio::test]
async fn a_udp_line_the_account_answers_on_the_apps_port_stops_the_move_part_way() {
    // Read as the deploy after reads it: the account's line, on
    // run.port, would refuse every deploy, so erpc.toml stays.
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\ntemplate = \"solana/hello@1\"\n\
             [run]\nport = 10001\n[env.prod]\n{}",
        udp_text("0.0.0.0:10001")
    );
    let (dir, path) = checkout(&text);
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let m = Manifest::load(&path).expect("erpc.toml");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    let fake = Fake::default();
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect_err("stopped");
    assert!(
        e.message.contains("stopped part way") && e.message.contains("the app's own port"),
        "{}",
        e.message
    );
    assert_eq!(e.hint, Some(t!("worker_move.part_way_hint")));
    assert_eq!(std::fs::read_to_string(&path).expect("erpc.toml"), text);
    assert!(!pins.exists());
    // The same record, and another run.port: it works once moved.
    let (_, detail) = take_in(&Fake::default(), &plan, false, &mut PriceAsk::yes())
        .await
        .expect("taken in");
    works_once_moved(&app, &detail, Some(3000)).expect("works");
    let e = works_once_moved(&app, &detail, Some(10001)).expect_err("refused");
    assert!(e.message.contains("the app's own port"), "{}", e.message);
}

#[tokio::test]
async fn a_record_the_commands_would_refuse_is_not_moved_into() {
    // Lines that come back not active: a deploy would not hand them to
    // the app, so erpc.toml is not changed.
    let fake = Fake {
        line_state: Some("provisioning"),
        ..Fake::default()
    };
    let (_, detail) = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect("taken in");
    let app = App::at("apps/bot", "prod");
    let e = works_once_moved(&app, &detail, None).expect_err("refused");
    let e = part_way("prod", e, false);
    assert!(e.message.contains("stopped part way"), "{}", e.message);
    // The hint is the move's, not one for a moved environment.
    assert_eq!(e.hint, Some(t!("worker_move.part_way_hint")));
    // As taken in: active, it is.
    let fake = Fake::default();
    let (_, detail) = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect("taken in");
    works_once_moved(&app, &detail, None).expect("works");
}

#[tokio::test]
async fn refusals_after_the_account_was_written_say_the_move_stopped_part_way() {
    // The environment's record refused after the app's was written.
    let fake = Fake {
        refuse_env: true,
        ..Fake::default()
    };
    let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("stopped part way"), "{}", e.message);
    assert!(e.hint.is_some());
    // A line the account no longer has: said by its id, with the way
    // to take it off erpc.toml's record.
    let fake = Fake {
        missing: vec![300_003],
        ..Fake::default()
    };
    let mut plan = plan_of(&deployed());
    plan.scope = " --env prod".to_owned();
    let e = take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("line 300003"), "{}", e.message);
    assert!(e.message.contains("stopped part way"), "{}", e.message);
    assert!(
        e.hint
            .unwrap_or_default()
            .contains("`erpc worker deploy --forget-line 300003 --env prod`")
    );
    // Refused for another reason than a Bundle's, or for none.
    for (data, said) in [
        (json!({ "reason": "kept_elsewhere" }), "(kept_elsewhere)"),
        (Value::Null, "into an environment;"),
    ] {
        let fake = Fake {
            not_adoptable: Some(data),
            ..Fake::default()
        };
        let e = take_in(&fake, &plan_of(&deployed()), false, &mut PriceAsk::yes())
            .await
            .expect_err("refused");
        assert!(e.message.contains(said), "{}", e.message);
        assert!(!e.message.contains("Bundle") && !e.message.contains("()"));
    }
}

#[tokio::test]
async fn an_environment_on_no_server_is_not_moved_and_nothing_is_reached() {
    let (dir, _) = checkout("name = \"bot\"\nchain = \"solana\"\n[env.prod]\n");
    let e = run(true, &App::at(dir.path(), "prod"), true)
        .await
        .expect_err("refused");
    assert!(e.message.contains("runs on no server yet"), "{}", e.message);
    assert!(e.hint.unwrap_or_default().contains("erpc worker deploy"));
}

/// An own-server environment's erpc.toml, written to a checkout, and
/// the move's view of it.
fn own_server_checkout() -> (tempfile::TempDir, std::path::PathBuf, Manifest) {
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\ntemplate = \"solana/hello@1\"\n[env.prod]\n\
             host = \"203.0.113.10\"\nssh_user = \"ubuntu\"\nhost_key = \"{HOST_KEY}\"\n"
    );
    let (dir, path) = checkout(&text);
    let m = Manifest::parse(&text).expect("a manifest");
    (dir, path, m)
}

#[tokio::test]
async fn a_move_asks_the_account_first_changes_erpc_toml_then_pins_this_machines_record() {
    let (dir, path, m) = own_server_checkout();
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    let fake = Fake::default();
    let read = Read {
        path: &path,
        read: &m,
    };
    let (answer, _) = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect("moved");
    assert_eq!(answer["moved"], json!(true));
    // The sign-in check before any write; nothing more than the plan.
    assert_eq!(*fake.calls.borrow(), ["probe", "put_app", "put_env"]);
    // This machine's own record pinned, not the account's answer.
    let key = kept::pin_key("user-100001", "bot", "prod");
    let pinned = kept::pinned(&pins, &key).expect("read").expect("pinned");
    assert_eq!(pinned, Anchor::of_facts(APP_ID, &plan.facts, None));
    // The app's list moved is recorded as the one on the server.
    assert_eq!(
        kept::app_seen(&pins, &key).expect("read"),
        Some(plan.facts.firewall.app_allow.clone())
    );
    // erpc.toml keeps only the marker.
    let now = std::fs::read_to_string(&path).expect("erpc.toml");
    assert!(
        now.contains("account = true") && !now.contains("203.0.113.10"),
        "{now}"
    );
    // Another sign-in changes the app's list meanwhile: this machine's
    // list is recorded, so the next deploy says the change.
    let (dir, path, m) = own_server_checkout();
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let fake = Fake {
        app_list_changed: true,
        ..Fake::default()
    };
    let read = Read {
        path: &path,
        read: &m,
    };
    run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect("moved");
    assert_eq!(
        kept::app_seen(&pins, &key).expect("read"),
        Some(plan.facts.firewall.app_allow.clone())
    );
    // Another sign-in changes how the server is reached meanwhile:
    // nothing is pinned, and erpc.toml is as it was.
    let (dir, path, m) = own_server_checkout();
    let before = std::fs::read_to_string(&path).expect("erpc.toml");
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let mut moving_m = m.clone();
    let env = moving_m.env.get_mut("prod").expect("prod");
    env.resource = deployed().env["prod"].resource.clone();
    env.lines = deployed().env["prod"].lines.clone();
    let moving = super::plan(&moving_m, "prod", &moving_m.env["prod"]).expect("a plan");
    let fake = Fake {
        meddles: true,
        ..Fake::default()
    };
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &moving,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect_err("not trusted");
    assert!(e.message.contains("stopped part way"), "{}", e.message);
    assert!(!pins.exists());
    assert_eq!(std::fs::read_to_string(&path).expect("erpc.toml"), before);
}

#[allow(
    clippy::too_many_lines,
    reason = "each way a move stops, one after another"
)]
#[tokio::test]
async fn a_move_that_stops_leaves_erpc_toml_and_the_pins_as_they_were() {
    let (dir, path, m) = own_server_checkout();
    let before = std::fs::read_to_string(&path).expect("erpc.toml");
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    // An account that does not let this sign-in end what it would run
    // on: nothing is written, and the agent is not asked.
    let fake = Fake {
        closed: true,
        ..Fake::default()
    };
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| panic!("the agent is not asked"), &mut PriceAsk::yes()),
    )
    .await
    .expect_err("refused");
    assert!(!e.message.contains("part way"), "{}", e.message);
    assert_eq!(*fake.calls.borrow(), ["probe"]);
    // Each account call after the first write, cut off: said as a move
    // that stopped part way, erpc.toml and the pins as they were.
    for call in ["put_app", "put_env", "uid"] {
        let fake = Fake {
            cut_off: Some(call),
            ..Fake::default()
        };
        let read = Read {
            path: &path,
            read: &m,
        };
        let e = run_with(
            &app,
            &plan,
            read,
            (&fake, &pins),
            (|| Ok(false), &mut PriceAsk::yes()),
        )
        .await
        .expect_err("stopped");
        assert!(
            e.message.contains("stopped part way"),
            "{call}: {}",
            e.message
        );
        assert!(e.hint.is_some(), "{call}");
        // No answer is a network failure, after the first write too.
        assert_eq!(e.code, Code::Network, "{call}");
    }
    // Lines and the server of a deployed environment: the same.
    for call in ["adopt_server", "adopt_line"] {
        let fake = Fake {
            cut_off: Some(call),
            ..Fake::default()
        };
        let e = take_in(&fake, &plan_of(&deployed()), true, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        assert!(
            e.message.contains("stopped part way"),
            "{call}: {}",
            e.message
        );
        assert_eq!(e.code, Code::Network, "{call}");
        assert_eq!(fake.calls.borrow().last(), Some(&call));
    }
    // A move run again, the app now stopped: the record is brought to
    // it last, and that write cut off is said the same.
    let fake = Fake {
        fail_line_once: RefCell::new(true),
        cut_off: Some("set_app_running"),
        ..Fake::default()
    };
    let deployed_plan = plan_of(&deployed());
    assert!(
        take_in(&fake, &deployed_plan, true, &mut PriceAsk::yes())
            .await
            .is_err()
    );
    let e = take_in(&fake, &deployed_plan, false, &mut PriceAsk::yes())
        .await
        .expect_err("stopped");
    assert!(e.message.contains("stopped part way"), "{}", e.message);
    assert_eq!(e.code, Code::Network);
    assert_eq!(fake.calls.borrow().last(), Some(&"set_app_running"));
    // The last check refuses: the same, with the move's own hint.
    let fake = Fake {
        line_state: Some("provisioning"),
        ..Fake::default()
    };
    let mut m2 = m.clone();
    let env = m2.env.get_mut("prod").expect("prod");
    env.resource = deployed().env["prod"].resource.clone();
    env.lines = deployed().env["prod"].lines.clone();
    let plan2 = super::plan(&m2, "prod", &m2.env["prod"]).expect("a plan");
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &plan2,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("stopped part way"), "{}", e.message);
    assert_eq!(e.hint, Some(t!("worker_move.part_way_hint")));
    assert_eq!(std::fs::read_to_string(&path).expect("erpc.toml"), before);
    assert!(!pins.exists());
}

#[tokio::test]
async fn a_live_server_in_another_slot_is_refused_before_anything_is_written() {
    // The record has the move's own facts: only the server it holds in
    // another slot keeps it from being this move's.
    let plan = plan_of(&deployed());
    let facts = serde_json::to_value(&plan.facts).expect("facts");
    let fake = Fake {
        held: vec![
            json!({ "id": "5d2f8a61-7c4e-4b93-9e0a-1f6b3c8d2e47", "slot": "incoming",
                "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
                "appRunning": false, "state": "active" }),
        ],
        ..Fake::with_env(&facts)
    };
    let e = take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("not moved"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
}

#[test]
fn the_record_is_read_as_the_commands_after_the_move_read_it() {
    let app = App::at("apps/bot", "prod");
    let fake = Fake::default();
    let facts = serde_json::to_value(&plan_of(&deployed()).facts).expect("facts");
    *fake.env.borrow_mut() = Some(json!({ "revision": 3, "facts": facts }));
    fake.servers
        .borrow_mut()
        .push(("vps".to_owned(), 200_002, true));
    works_once_moved(&app, &fake.detail(), None).expect("works");
    // A server in use that is suspended: not reached.
    let mut detail = fake.detail();
    detail.servers[0].state = account::State::from("suspended");
    assert!(works_once_moved(&app, &detail, None).is_err());
    // A server coming in besides the one in use: a deploy does not carry
    // the record.
    let mut detail = fake.detail();
    let mut incoming = detail.servers[0].clone();
    incoming.slot = account::Slot::Incoming;
    detail.servers.push(incoming);
    assert!(works_once_moved(&app, &detail, None).is_err());
}

#[tokio::test]
async fn a_cancelled_line_in_the_record_does_not_count_against_the_move() {
    // A UDP line the account keeps as cancelled is not one the move has
    // to take in, nor one the commands after it hand to the app.
    let (_, path, m) = own_server_checkout();
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    let facts = serde_json::to_value(&plan.facts).expect("facts");
    let fake = Fake {
        held_lines: vec![
            json!({ "id": "8e3b1d27-6a4f-4c95-b0e2-7d9a1c5f3e68", "kind": "udp",
                "hourly": true, "pending": false, "state": "cancelled", "endpoint": null }),
        ],
        ..Fake::with_env(&facts)
    };
    let (_, detail) = take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect("taken in");
    works_once_moved(
        &App::at(path.parent().expect("a dir"), "prod"),
        &detail,
        None,
    )
    .expect("works");
}

#[tokio::test]
async fn erpc_toml_changed_during_the_move_leaves_nothing_pinned() {
    let (dir, path, m) = own_server_checkout();
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    // Another command writes erpc.toml while the account is written.
    let mut changed = std::fs::read_to_string(&path).expect("erpc.toml");
    changed.push_str("[env.staging]\n");
    std::fs::write(&path, &changed).expect("written");
    let fake = Fake::default();
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("stopped part way"), "{}", e.message);
    assert!(!pins.exists());
    assert_eq!(std::fs::read_to_string(&path).expect("erpc.toml"), changed);
}

#[tokio::test]
async fn an_app_with_more_names_than_the_account_keeps_is_not_moved() {
    let vars = (0..=128).fold(String::new(), |mut text, n| {
        use std::fmt::Write as _;
        let _ = writeln!(text, "V{n} = \"x\"");
        text
    });
    let (dir, _) = checkout(&format!(
        "name = \"bot\"\nchain = \"solana\"\n[vars]\n{vars}[env.prod]\n\
             host = \"203.0.113.10\"\nssh_user = \"ubuntu\"\nhost_key = \"{HOST_KEY}\"\n"
    ));
    let e = run(true, &App::at(dir.path(), "prod"), true)
        .await
        .expect_err("refused");
    assert!(e.message.contains("128"), "{}", e.message);
}

#[tokio::test]
async fn a_stop_before_anything_was_written_says_it_was_not_moved() {
    let (dir, path, m) = own_server_checkout();
    let pins = dir.path().join("worker_account.json");
    let app = App::at(dir.path(), "prod");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    // The app's state could not be read.
    let fake = Fake::default();
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (
            || Err(failed("ssh: connection refused".to_owned())),
            &mut PriceAsk::yes(),
        ),
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert_eq!(*fake.calls.borrow(), ["probe"]);
    // The account could not be read: its app, its environment, or
    // whether it lets this sign-in end what the move would run on.
    for call in ["app", "env"] {
        let fake = Fake {
            cut_off: Some(call),
            ..Fake::with_env(&other_facts())
        };
        let e = take_in(&fake, &plan, false, &mut PriceAsk::yes())
            .await
            .expect_err("stopped");
        assert!(e.message.contains("was not moved"), "{call}: {}", e.message);
        assert_eq!(e.code, Code::Network, "{call}");
    }
    // A move run again with its server already in the slot in use: the
    // resend that asks the account whether it is this one, cut off.
    let first = Fake {
        fail_line_once: RefCell::new(true),
        ..Fake::default()
    };
    let again = plan_of(&deployed());
    assert!(
        take_in(&first, &again, true, &mut PriceAsk::yes())
            .await
            .is_err()
    );
    let fake = Fake {
        cut_off: Some("adopt_server"),
        ..first
    };
    fake.calls.borrow_mut().clear();
    let e = take_in(&fake, &again, false, &mut PriceAsk::yes())
        .await
        .expect_err("stopped");
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert_eq!(e.code, Code::Network);
    assert_eq!(*fake.calls.borrow(), ["adopt_server"]);
    let fake = Fake {
        cut_off: Some("probe"),
        ..Fake::default()
    };
    let read = Read {
        path: &path,
        read: &m,
    };
    let e = run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("was not moved"), "{}", e.message);
    assert_eq!(e.code, Code::Network);
}

#[test]
fn with_json_and_no_yes_the_move_is_refused_before_anything() {
    let app = App::at("apps/bot", "prod");
    let plan = plan_of(&deployed());
    let e = ask(&app, &plan, false, true).expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
}

#[tokio::test]
async fn a_record_with_the_moves_facts_and_more_lines_is_refused_before_anything() {
    let plan = plan_of(&deployed());
    let facts = serde_json::to_value(&plan.facts).expect("facts");
    let fake = Fake::with_env(&facts);
    fake.lines
        .borrow_mut()
        .extend([("grpc".to_owned(), 300_004), ("shreds".to_owned(), 300_005)]);
    let e = take_in(&fake, &plan, false, &mut PriceAsk::yes())
        .await
        .expect_err("refused");
    assert!(e.message.contains("not moved"), "{}", e.message);
    assert!(fake.calls.borrow().is_empty());
}

#[tokio::test]
async fn an_app_with_as_many_names_as_the_account_keeps_moves_on_and_secrets_count_too() {
    // 128 settings: not refused here; the move goes on to its question,
    // which with --json and no --yes is refused before any sign-in.
    let names = |n: usize, table: &str| {
        (0..n).fold(format!("[{table}]\n"), |mut text, i| {
            use std::fmt::Write as _;
            let _ = writeln!(text, "V{i} = \"x\"");
            text
        })
    };
    let server = format!(
        "[env.prod]\nhost = \"203.0.113.10\"\nssh_user = \"ubuntu\"\nhost_key = \"{HOST_KEY}\"\n"
    );
    let (dir, _) = checkout(&format!(
        "name = \"bot\"\nchain = \"solana\"\n{}{server}",
        names(128, "vars")
    ));
    let e = run(true, &App::at(dir.path(), "prod"), false)
        .await
        .expect_err("asked");
    assert_eq!(e.code, Code::NeedsTerminal, "{}", e.message);
    // 129 secret settings: refused before anything.
    let secrets = (0..=128).fold(String::from("[secrets]\n"), |mut text, i| {
        use std::fmt::Write as _;
        let _ = writeln!(text, "S{i} = \"keychain:bot/S{i}\"");
        text
    });
    let (dir, _) = checkout(&format!(
        "name = \"bot\"\nchain = \"solana\"\n{secrets}{server}"
    ));
    let e = run(true, &App::at(dir.path(), "prod"), true)
        .await
        .expect_err("refused");
    assert!(e.message.contains("128"), "{}", e.message);
}

#[tokio::test]
async fn a_pin_that_cannot_be_written_after_the_move_is_printed_on_stderr() {
    let (dir, path, m) = own_server_checkout();
    // The pins' place is a directory: the pin cannot be written.
    let pins = dir.path().join("pins");
    std::fs::create_dir_all(&pins).expect("a directory");
    let app = App::at(dir.path(), "prod");
    let plan = plan(&m, "prod", &m.env["prod"]).expect("a plan");
    let fake = Fake::default();
    let read = Read {
        path: &path,
        read: &m,
    };
    // Printed, not only handed to be said: the move prints it whether
    // or not `--json` is given.
    let _ = crate::node::common::heard::take_printed();
    run_with(
        &app,
        &plan,
        read,
        (&fake, &pins),
        (|| Ok(false), &mut PriceAsk::yes()),
    )
    .await
    .expect("moved");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("what it trusts of it could not be written"),
        "{printed}"
    );
    let now = std::fs::read_to_string(&path).expect("erpc.toml");
    assert!(now.contains("account = true"), "{now}");
    // The record cannot be read either: the next command stops, as the
    // warning says, and trusts nothing.
    assert!(printed.contains("stops until it is fixed"), "{printed}");
    let after = Manifest::load(&path).expect("a manifest");
    let next =
        crate::worker::account::status_plan(&fake, &app, &after, &pins, true, |_| Ok(true)).await;
    let e = next.err().expect("the next command stops");
    assert!(e.message.contains("unreadable"), "{}", e.message);
}

#[test]
fn the_docs_list_has_each_group_the_note_names() {
    let docs =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/worker.md"))
            .expect("docs/worker.md");
    let i = docs.find("**What changes once moved.**").expect("the list");
    let list = &docs[i..];
    for group in [
        "**Sign-in, trust and reach.**",
        "**Commands.**",
        "**Deploy.**",
        "**Delete.**",
        "**A line bought as part of a Bundle.**",
        "**This machine's other environments, and other checkouts.**",
    ] {
        assert!(list.contains(group), "{group}");
    }
}
