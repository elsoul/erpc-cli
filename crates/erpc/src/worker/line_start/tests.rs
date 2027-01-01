// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::cell::{Cell, RefCell};

use erpc_api::worker::Refusal;
use serde_json::{Value, json};

use super::*;

const LINE_ID: &str = "c47a1e09-3b6d-4c28-a5f1-98e2d0b7a314";
const START_ID: &str = "5d1e2f3a-4b5c-4d6e-8f70-819a2b3c4d5e";
const IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);

fn record(lines: &Value) -> EnvDetail {
    serde_json::from_value(json!({
        "name": "prod", "revision": 1, "factsFormat": 2,
        "facts": { "desiredCores": null, "host": "203.0.113.10", "sshUser": null,
            "sshPort": null, "hostKey": null,
            "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {}, "backup": null },
        "servers": [{ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60", "slot": "active",
            "cores": 1, "memoryGb": 2, "region": "amsterdam", "hourly": true,
            "appRunning": false, "state": "active" }],
        "desiredCores": null, "activeCores": null, "coreOptions": [],
        "lines": lines, "refStates": { "backup": null }, "deployed": null,
        "deployedApp": null, "updatedAt": "2026-11-24T12:00:00.000Z"
    }))
    .expect("an environment")
}

fn line(kind: &str, state: &str, endpoint: Option<&str>) -> Value {
    json!({ "id": LINE_ID, "kind": kind, "hourly": true, "pending": endpoint.is_none(),
            "state": state, "endpoint": endpoint })
}

/// How the stand-in answers a line start.
enum Answer {
    /// Started: the line is on record, active after `reads` more reads.
    Started { reads: u32 },
    /// Refused with this code and data.
    Refused(String, Value),
    /// No answer.
    Lost,
}

/// The account, the catalogue and the terminal, played.
struct Fake {
    store: PathBuf,
    lines: RefCell<Vec<Value>>,
    open: RefCell<Vec<OpenLine>>,
    answers: RefCell<Vec<Answer>>,
    /// Reads of the record left before a started line is active.
    reads_left: Cell<u32>,
    /// Each start as sent: its key, its body, and whether its key was
    /// kept here, as not to be sent again, as it was sent.
    sent: RefCell<Vec<(String, Value, bool)>>,
    says_yes: RefCell<Vec<bool>>,
    asked: RefCell<Vec<String>>,
    keys: Cell<u32>,
    pauses: Cell<u32>,
    /// The catalogue's price of each plan, in cents.
    cents: Cell<f64>,
    /// The plans the catalogue does not offer.
    unoffered: RefCell<Vec<&'static str>>,
    /// Whether the catalogue cannot be read.
    catalogue_down: Cell<bool>,
}

impl Fake {
    fn new(dir: &tempfile::TempDir) -> Self {
        Self {
            store: dir.path().join(FILE),
            lines: RefCell::new(Vec::new()),
            open: RefCell::new(Vec::new()),
            answers: RefCell::new(Vec::new()),
            reads_left: Cell::new(0),
            sent: RefCell::new(Vec::new()),
            says_yes: RefCell::new(Vec::new()),
            asked: RefCell::new(Vec::new()),
            keys: Cell::new(0),
            pauses: Cell::new(0),
            cents: Cell::new(12.5),
            unoffered: RefCell::new(Vec::new()),
            catalogue_down: Cell::new(false),
        }
    }

    fn kept_of(&self, kind: LineKind) -> Option<Kept> {
        load(&self.store)
            .expect("readable")
            .starts
            .get(&file_key(&pin(), kind))
            .cloned()
    }

    fn kept(&self) -> Option<Kept> {
        self.kept_of(LineKind::Grpc)
    }

    fn keep(&self, kind: LineKind, line: &Kept) {
        let mut starts = load(&self.store).expect("readable");
        starts.starts.insert(file_key(&pin(), kind), line.clone());
        write(&self.store, &starts).expect("kept");
    }

    fn open_one(&self, kind: Option<LineKind>, product: Option<&str>) {
        self.open.borrow_mut().push(OpenLine {
            id: START_ID.to_owned(),
            kind: kind.map(account_kind),
            product_id: product.map(str::to_owned),
        });
    }

    fn refuse(&self, code: &str, data: Value) {
        self.answers
            .borrow_mut()
            .push(Answer::Refused(code.to_owned(), data));
    }
}

fn pin() -> String {
    kept::pin_key("user-100001", "bot", "prod")
}

#[allow(
    clippy::unused_async_trait_impl,
    reason = "the stand-in answers at once; the account it stands in for is awaited"
)]
impl Reach for Fake {
    async fn uid(&self) -> Result<String, CliError> {
        Ok("user-100001".to_owned())
    }

    async fn env(&self, _: &str, _: &str) -> Result<EnvDetail, WorkerError> {
        let left = self.reads_left.get();
        if left > 0 {
            self.reads_left.set(left - 1);
        }
        let lines: Vec<Value> = self
            .lines
            .borrow()
            .iter()
            .map(|l| {
                if left > 0 {
                    line(l["kind"].as_str().unwrap_or("grpc"), "provisioning", None)
                } else {
                    l.clone()
                }
            })
            .collect();
        Ok(record(&json!(lines)))
    }

    async fn open_lines(&self, _: &str, _: &str) -> Result<Vec<OpenLine>, WorkerError> {
        Ok(self.open.borrow().clone())
    }

    async fn start(
        &self,
        _: &str,
        _: &str,
        key: &StartKey,
        body: &StartLine,
    ) -> Result<Written<EnvDetail>, WorkerError> {
        let body = serde_json::to_value(body).expect("encodes");
        let kind = body["kind"].as_str().unwrap_or("grpc").to_owned();
        let kept_then = LineKind::ALL
            .into_iter()
            .filter(|k| account_kind(*k).as_str() == kind)
            .filter_map(|k| self.kept_of(k))
            .any(|k| k.key.as_deref() == Some(key.as_str()) && !k.resend);
        self.sent
            .borrow_mut()
            .push((key.as_str().to_owned(), body.clone(), kept_then));
        let answer = if self.answers.borrow().is_empty() {
            Answer::Started { reads: 0 }
        } else {
            self.answers.borrow_mut().remove(0)
        };
        match answer {
            Answer::Started { reads } => {
                self.lines
                    .borrow_mut()
                    .push(line(&kind, "active", Some("grpc.example.net:443")));
                self.open.borrow_mut().clear();
                self.reads_left.set(reads);
                Ok(Written::new(
                    true,
                    record(&json!(self.lines.borrow().clone())),
                ))
            }
            Answer::Lost => Err(WorkerError::Api(erpc_api::ApiError::Malformed(
                "lost on the way".to_owned(),
            ))),
            Answer::Refused(code, data) => Err(WorkerError::Refused(Refusal {
                status: 409,
                code: Some(AccountCode::from(code.as_str())),
                message: Some("open the dashboard and press retry".to_owned()),
                data,
            })),
        }
    }

    async fn plan(&self, _: LineKind, asked: Option<&str>) -> Result<Plan, CliError> {
        if asked.is_some_and(|a| self.unoffered.borrow().contains(&a)) {
            return Err(failed("not offered".to_owned()));
        }
        Ok(Plan {
            id: asked.unwrap_or("prod_grpc_1").to_owned(),
            cents: self.cents.get(),
            name: "Geyser gRPC Shared".to_owned(),
        })
    }

    async fn offered(&self, kind: LineKind, id: &str) -> Result<Option<Plan>, CliError> {
        if self.catalogue_down.get() {
            return Err(CliError::new(Code::Network, "no answer".to_owned()));
        }
        if self.unoffered.borrow().contains(&id) {
            return Ok(None);
        }
        self.plan(kind, Some(id)).await.map(Some)
    }

    fn confirm(&self, question: &str) -> Result<bool, String> {
        self.asked.borrow_mut().push(question.to_owned());
        Ok(if self.says_yes.borrow().is_empty() {
            true
        } else {
            self.says_yes.borrow_mut().remove(0)
        })
    }

    fn new_key(&self) -> Result<StartKey, CliError> {
        let n = self.keys.get() + 1;
        self.keys.set(n);
        StartKey::new(format!("{n:032x}")).map_err(|e| failed(e.to_string()))
    }

    async fn pause(&self, _: Duration) {
        self.pauses.set(self.pauses.get() + 1);
    }
}

fn app() -> App {
    App::at("apps/bot", "prod")
}

fn target() -> Target<'static> {
    Target {
        ip: IP,
        region: Some("amsterdam"),
    }
}

async fn run(
    fake: &Fake,
    lines: &[(LineKind, Option<String>)],
    yes: bool,
) -> Result<Vec<String>, CliError> {
    run_agreed(fake, lines, yes, Agreed::default()).await
}

/// [`run`], the lines of `agreed` agreed to by this run's own yes, and
/// an app that needs none.
async fn run_agreed(
    fake: &Fake,
    lines: &[(LineKind, Option<String>)],
    yes: bool,
    agreed: Agreed,
) -> Result<Vec<String>, CliError> {
    let needs = |_: LineKind, _: &[LineKind]| false;
    start_lines(
        fake,
        (&app(), "bot"),
        lines,
        target(),
        &Run {
            store: &fake.store,
            yes,
            agreed,
            needs: &needs,
        },
    )
    .await
}

async fn go(fake: &Fake, kind: LineKind, yes: bool) -> Result<Vec<String>, CliError> {
    run(fake, &[(kind, None)], yes).await
}

/// A line owed at the stand-in's plan and price.
fn owed(agreed: bool) -> Kept {
    Kept::owed(
        &Plan {
            id: "prod_grpc_1".to_owned(),
            cents: 12.5,
            name: "Geyser gRPC Shared".to_owned(),
        },
        agreed,
    )
}

/// A start of a gRPC line kept here for `IP`.
fn sent_kept(resend: bool) -> Kept {
    Kept {
        key: Some("f".repeat(32)),
        ip: Some(IP.to_string()),
        resend,
        ..owed(true)
    }
}

#[tokio::test]
async fn a_line_is_asked_for_its_address_kept_before_it_is_sent_and_waited_for() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.answers.borrow_mut().push(Answer::Started { reads: 2 });
    let said = go(&fake, LineKind::Grpc, false).await.expect("started");
    let asked = fake.asked.borrow().clone();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("gRPC line (Geyser gRPC Shared, product prod_grpc_1)")
            && asked[0].contains("for 203.0.113.10")
            && asked[0].contains("€0.1250 an hour, the hourly catalogue's price"),
        "{}",
        asked[0]
    );
    let sent = fake.sent.borrow().clone();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].2,
        "kept before it was sent, as not to be sent again"
    );
    assert_eq!(
        sent[0].1,
        json!({ "kind": "grpc", "productId": "prod_grpc_1", "ip": "203.0.113.10" })
    );
    assert_eq!(fake.kept(), None, "let go once on record");
    assert!(said[0].contains("Started a gRPC line"), "{said:?}");
    // Waited for it to be active, reading its record again.
    assert_eq!(fake.pauses.get(), 2);
}

#[tokio::test]
async fn under_yes_the_price_is_said_and_a_no_starts_nothing_and_lets_the_line_kept_go() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    let _ = crate::node::common::heard::take_printed();
    go(&fake, LineKind::Grpc, true).await.expect("started");
    assert!(fake.asked.borrow().is_empty());
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("Starting a gRPC line")
            && printed.contains("for 203.0.113.10")
            && printed.contains("€0.1250 an hour"),
        "{printed}"
    );
    assert_eq!(fake.sent.borrow().len(), 1);
    // A no: nothing sent or kept, and the run goes on without it.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.says_yes.borrow_mut().push(false);
    go(&fake, LineKind::Grpc, false).await.expect("goes on");
    assert!(fake.sent.borrow().is_empty());
    assert_eq!(fake.kept(), None);
    // A no to a line kept here, owed: it is let go, and said.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(false));
    fake.says_yes.borrow_mut().push(false);
    let _ = crate::node::common::heard::take_printed();
    run(&fake, &[], false).await.expect("goes on");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("no longer keeps it") && printed.contains("does not add a line to it yet"),
        "{printed}"
    );
    assert_eq!(fake.kept(), None);
    assert!(fake.sent.borrow().is_empty());
}

#[tokio::test]
async fn a_line_is_started_only_after_a_yes_of_its_own_run() {
    // Agreed to by this run's own yes, at this price: said, not asked
    // again.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    let _ = crate::node::common::heard::take_printed();
    run_agreed(&fake, &[], false, Agreed::default().with(LineKind::Grpc))
        .await
        .expect("started");
    assert!(fake.asked.borrow().is_empty(), "not asked again");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("agreed to") && printed.contains("for 203.0.113.10"),
        "{printed}"
    );
    assert_eq!(fake.sent.borrow().len(), 1);
    assert_eq!(fake.kept(), None);
    // Agreed to on an earlier run: asked once in this one, at the
    // catalogue's price now, at the plan kept, not the cheapest.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(
        LineKind::Grpc,
        &Kept {
            product_id: "prod_grpc_2".to_owned(),
            ..owed(true)
        },
    );
    run(&fake, &[], false).await.expect("started");
    let asked = fake.asked.borrow().clone();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("agreed to on an earlier run")
            && asked[0].contains("for 203.0.113.10")
            && asked[0].contains("€0.1250"),
        "{}",
        asked[0]
    );
    assert_eq!(fake.sent.borrow()[0].1["productId"], "prod_grpc_2");
    // Under a yes that says the prices (one a run again carries only
    // with --new-server; see the first step's tests): said, not asked.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    let _ = crate::node::common::heard::take_printed();
    run(&fake, &[], true).await.expect("started");
    assert!(fake.asked.borrow().is_empty());
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(printed.contains("agreed to on an earlier run"), "{printed}");
    assert_eq!(fake.sent.borrow().len(), 1);
    // This run's yes, and the catalogue's price changed since: asked,
    // the price agreed said.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    fake.cents.set(20.0);
    run_agreed(&fake, &[], false, Agreed::default().with(LineKind::Grpc))
        .await
        .expect("started");
    let asked = fake.asked.borrow().clone();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("€0.1250") && asked[0].contains("€0.2000"),
        "{}",
        asked[0]
    );
    // This run's yes was for another kind, or the line agreed to no
    // longer, or asked for another plan: asked.
    for (line, lines, agreed) in [
        (owed(true), vec![], Agreed::default().with(LineKind::Shreds)),
        (owed(false), vec![], Agreed::default().with(LineKind::Grpc)),
        (
            owed(true),
            vec![(LineKind::Grpc, Some("prod_grpc_2".to_owned()))],
            Agreed::default().with(LineKind::Grpc),
        ),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let fake = Fake::new(&dir);
        fake.keep(LineKind::Grpc, &line);
        run_agreed(&fake, &lines, false, agreed)
            .await
            .expect("started");
        assert_eq!(fake.asked.borrow().len(), 1);
        assert_eq!(fake.sent.borrow().len(), 1);
    }
}

#[tokio::test]
async fn a_no_lets_the_line_go_and_the_deploy_goes_on_without_it_unless_the_app_needs_it() {
    // Two lines asked; a no to the first, a yes to the second.
    let both = [(LineKind::Grpc, None), (LineKind::Shreds, None)];
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    *fake.says_yes.borrow_mut() = vec![false, true];
    let _ = crate::node::common::heard::take_printed();
    run(&fake, &both, false).await.expect("goes on");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("no longer keeps it") && printed.contains("goes on without it"),
        "{printed}"
    );
    assert_eq!(fake.kept(), None, "the gRPC line kept here let go");
    let sent = fake.sent.borrow().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1["kind"], "shreds");
    // The app needs the gRPC line: stopped, nothing sent at all.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    *fake.says_yes.borrow_mut() = vec![false, true];
    let needs = |kind: LineKind, present: &[LineKind]| {
        kind == LineKind::Grpc && !present.contains(&LineKind::Grpc)
    };
    let e = start_lines(
        &fake,
        (&app(), "bot"),
        &both,
        target(),
        &Run {
            store: &fake.store,
            yes: false,
            agreed: Agreed::default(),
            needs: &needs,
        },
    )
    .await
    .expect_err("stopped");
    assert_eq!(e.code, Code::Declined);
    assert!(
        e.message.contains("GRPC_ENDPOINT") && e.message.contains("no line was started"),
        "{}",
        e.message
    );
    assert!(
        e.hint.as_deref().is_some_and(|h| h.contains("--grpc")),
        "{e:?}"
    );
    assert_eq!(fake.asked.borrow().len(), 2, "every line asked first");
    assert!(fake.sent.borrow().is_empty());
    assert_eq!(fake.kept_of(LineKind::Shreds), None);
    // What a line on the record gives counts: the app needs gRPC or
    // Shreds, and a Shreds line is there already.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.lines
        .borrow_mut()
        .push(line("shreds", "active", Some("shreds.example.net:443")));
    fake.says_yes.borrow_mut().push(false);
    let either = |kind: LineKind, present: &[LineKind]| {
        kind == LineKind::Grpc && !present.contains(&LineKind::Shreds)
    };
    start_lines(
        &fake,
        (&app(), "bot"),
        &[(LineKind::Grpc, None)],
        target(),
        &Run {
            store: &fake.store,
            yes: false,
            agreed: Agreed::default(),
            needs: &either,
        },
    )
    .await
    .expect("goes on");
    assert!(fake.sent.borrow().is_empty());
}

/// What one answer to a line start leaves kept here: its key, and
/// whether it is to be sent again.
async fn answered(code: Option<(&str, Value)>) -> (Fake, CliError, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    match code {
        Some((code, data)) => fake.refuse(code, data),
        None => fake.answers.borrow_mut().push(Answer::Lost),
    }
    let e = go(&fake, LineKind::Grpc, false)
        .await
        .expect_err("not started");
    (fake, e, dir)
}

#[tokio::test]
async fn an_answer_that_buys_nothing_lets_the_key_go_and_keeps_the_line_asked() {
    // The answers erpc_api::worker::money's start_server and start_line
    // say buy nothing, by the codes the account sends.
    let contract = [
        "invalid_request",
        "OUT_OF_STOCK",
        "REGION_DOWN",
        "insufficient_credit",
        "PAYMENT_AUTH_REQUIRED",
        "billing_address_required",
        "purchase_refused",
        "limit_exceeded",
        "UDP_FORWARDING_PREMIUM_NOT_ON_SALE",
        "unsupported_for_account",
        "worker_not_found",
        "env_not_found",
    ];
    let mut listed: Vec<&str> = NOTHING_BOUGHT.iter().map(AccountCode::as_str).collect();
    listed.sort_unstable();
    let mut written = contract.to_vec();
    written.sort_unstable();
    assert_eq!(listed, written);
    let gone: Vec<(&str, Value)> = contract
        .into_iter()
        .map(|c| (c, Value::Null))
        .chain([
            ("start_ended", Value::Null),
            ("start_pending", json!({ "startId": START_ID })),
        ])
        .collect();
    assert_eq!(gone.len(), 14);
    for (code, data) in gone {
        let (fake, e, _dir) = answered(Some((code, data))).await;
        let kept = fake.kept().expect("the line asked stays");
        assert_eq!(kept.key, None, "{code}: its key goes");
        assert!(!kept.agreed, "{code}: asked again");
        assert_eq!(kept.product_id, "prod_grpc_1");
        assert!(
            e.message.contains("let the line start's key go") && !e.message.contains("dashboard"),
            "{code}: {}",
            e.message
        );
        let hint = e.hint.clone().unwrap_or_default();
        assert!(!hint.contains("buys no second line"), "{code}: {hint}");
        assert_eq!(
            hint.contains("/user/billing"),
            code == "insufficient_credit",
            "{code}: {hint}"
        );
        // The next run asks again, and starts it under a new key.
        go(&fake, LineKind::Grpc, false).await.expect("started");
        assert_eq!(fake.asked.borrow().len(), 2, "{code}");
        assert_eq!(fake.keys.get(), 2, "{code}: a new key");
        assert_eq!(fake.kept(), None);
    }
    // Ended meanwhile, and another start open, say so.
    let (_, e, _dir) = answered(Some(("start_ended", Value::Null))).await;
    assert!(
        e.message.contains("ended while it was being started"),
        "{}",
        e.message
    );
    let (_, e, _dir) = answered(Some(("start_pending", json!({ "startId": START_ID })))).await;
    assert!(
        e.message.contains("another start") && e.message.contains(START_ID),
        "{}",
        e.message
    );
    assert!(
        e.hint.as_deref().is_some_and(|h| h.contains(START_ID)),
        "{e:?}"
    );
}

#[tokio::test]
async fn an_answer_that_says_to_send_it_again_or_none_keeps_the_key_to_send_again() {
    for (code, data) in [
        (
            Some("start_pending"),
            json!({ "retry": true, "startId": START_ID }),
        ),
        (Some("purchase_unavailable"), json!({ "startId": START_ID })),
        (Some("rate_limited"), Value::Null),
        (None, Value::Null),
    ] {
        let (fake, e, _dir) = answered(code.map(|c| (c, data))).await;
        let kept = fake.kept().expect("kept");
        assert!(kept.resend, "{code:?}: to be sent again");
        let key = kept.key.clone().expect("its key");
        assert!(
            e.message
                .contains("keeps the line start's key, to send it again"),
            "{code:?}: {}",
            e.message
        );
        if code == Some("rate_limited") {
            assert!(e.message.contains("took no start"), "{}", e.message);
        }
        if code.is_none() {
            assert!(e.message.contains("is not known"), "{}", e.message);
        }
        // The next run, nothing open: the same key, the same body, its
        // price asked again.
        go(&fake, LineKind::Grpc, false).await.expect("sent again");
        let sent = fake.sent.borrow().clone();
        assert_eq!(sent.len(), 2, "{code:?}");
        assert_eq!(sent[1].0, key, "{code:?}: the same key");
        assert!(
            sent[1].2,
            "{code:?}: kept as not to be sent again as it is sent"
        );
        assert_eq!(sent[0].1, sent[1].1, "{code:?}: the same body");
        assert_eq!(fake.keys.get(), 1, "{code:?}: no new key");
        assert_eq!(fake.asked.borrow().len(), 2, "{code:?}");
        assert!(
            fake.asked.borrow()[1].contains("same start"),
            "{}",
            fake.asked.borrow()[1]
        );
    }
    // Open in the account as the one kept here: sent again too.
    let (fake, _, _dir) = answered(Some((
        "purchase_unavailable",
        json!({ "startId": START_ID }),
    )))
    .await;
    fake.open_one(Some(LineKind::Grpc), Some("prod_grpc_1"));
    go(&fake, LineKind::Grpc, false).await.expect("sent again");
    assert_eq!(fake.keys.get(), 1);
    assert_eq!(fake.sent.borrow().len(), 2);
}

#[tokio::test]
async fn an_answer_that_settles_nothing_keeps_the_key_never_to_send_again() {
    // Every code the account may answer that is not one of the start
    // contract's classes: held, never sent again.
    let others = [
        "IDEMPOTENCY_CONFLICT",
        "something_new",
        "already_attached",
        "start_not_found",
        "slot_occupied",
        "revision_conflict",
        "servers_attached",
        "not_adoptable",
        "app_running_elsewhere",
        "user_not_found",
    ];
    let mut cases = vec![(
        "start_unsettled",
        json!({ "reason": "lookup_unavailable", "startId": START_ID }),
        "has not settled",
    )];
    cases.extend(others.map(|code| (code, Value::Null, "is not known")));
    for (code, data, said) in cases {
        let (fake, e, _dir) = answered(Some((code, data))).await;
        let kept = fake.kept().expect("kept");
        assert!(!kept.resend, "{code}: never sent again");
        assert!(
            e.message.contains(said)
                && e.message.contains("does not send it again")
                && !e.message.contains("dashboard"),
            "{code}: {}",
            e.message
        );
        let hint = e.hint.clone().unwrap_or_default();
        assert!(!hint.contains("buys no second line"), "{code}: {hint}");
        assert!(hint.contains("`erpc worker status"), "{code}: {hint}");
        if code == "start_unsettled" {
            assert!(
                e.message.contains(START_ID) && hint.contains(START_ID),
                "{code}: {e:?}"
            );
            assert_eq!(kept.start.as_deref(), Some(START_ID));
        }
        // The next run under --yes: stopped, nothing sent, the key kept.
        let e = go(&fake, LineKind::Grpc, true).await.expect_err("stopped");
        assert!(
            e.hint
                .as_deref()
                .is_some_and(|h| h.contains("without --yes")),
            "{e:?}"
        );
        assert_eq!(fake.sent.borrow().len(), 1);
        assert_eq!(fake.kept(), Some(kept.clone()));
        // At a terminal: asked whether to let it go; a no keeps it.
        fake.says_yes.borrow_mut().push(false);
        let e = go(&fake, LineKind::Grpc, false).await.expect_err("kept");
        assert_eq!(e.code, Code::Declined);
        assert!(
            fake.asked.borrow()[1].contains("new purchase"),
            "{}",
            fake.asked.borrow()[1]
        );
        assert_eq!(fake.kept(), Some(kept.clone()));
        assert_eq!(fake.sent.borrow().len(), 1);
        // A yes lets it go: a new start, under a new key, its price asked.
        go(&fake, LineKind::Grpc, false).await.expect("started");
        assert_eq!(fake.keys.get(), 2, "{code}");
        assert_ne!(fake.sent.borrow()[1].0, kept.key.clone().expect("a key"));
        assert_eq!(fake.asked.borrow().len(), 4, "{code}");
    }
}

#[tokio::test]
async fn a_start_that_bought_a_line_not_on_the_record_is_never_let_go_nor_replaced() {
    let (fake, e, _dir) = answered(Some((
        "start_unsettled",
        json!({ "reason": "start_mismatch", "startId": START_ID }),
    )))
    .await;
    assert!(
        e.message.contains("not put on the environment's record")
            && e.message.contains("does not send it again"),
        "{}",
        e.message
    );
    let hint = e.hint.clone().unwrap_or_default();
    assert!(
        hint.contains(START_ID) && hint.contains("`erpc worker status") && !hint.contains("let"),
        "{hint}"
    );
    let kept = fake.kept().expect("kept");
    assert_eq!(kept.unsettled.as_deref(), Some(MISMATCH));
    // Each run after, at a terminal or under --yes, the app needing the
    // line: stopped, naming the start, nothing asked or sent, the key
    // kept.
    let needs = |kind: LineKind, _: &[LineKind]| kind == LineKind::Grpc;
    for yes in [false, true] {
        let e = start_lines(
            &fake,
            (&app(), "bot"),
            &[(LineKind::Grpc, None)],
            target(),
            &Run {
                store: &fake.store,
                yes,
                agreed: Agreed::default(),
                needs: &needs,
            },
        )
        .await
        .expect_err("stopped");
        assert!(
            e.message.contains("bought a line it has not put")
                && e.message.contains("may be charged")
                && e.message.contains(START_ID),
            "{}",
            e.message
        );
        assert!(
            e.hint
                .as_deref()
                .is_some_and(|h| h.contains("ERPC support")),
            "{e:?}"
        );
        assert_eq!(fake.asked.borrow().len(), 1, "only the first price");
        assert_eq!(fake.sent.borrow().len(), 1);
        assert_eq!(fake.kept(), Some(kept.clone()));
    }
    // The app does not need it: the deploy goes on, the start kept and
    // named on stderr, nothing asked or sent.
    let _ = crate::node::common::heard::take_printed();
    go(&fake, LineKind::Grpc, false).await.expect("goes on");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains(START_ID) && printed.contains("goes on without it"),
        "{printed}"
    );
    assert_eq!(fake.asked.borrow().len(), 1);
    assert_eq!(fake.sent.borrow().len(), 1);
    assert_eq!(fake.kept(), Some(kept.clone()));
    // With no start's id: said without one.
    let unnamed = Kept {
        start: None,
        ..kept
    };
    let e = mismatch_kept(LineKind::Grpc, &unnamed, &app());
    assert!(!e.message.contains("()"), "{}", e.message);
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| !h.contains("given start ,")),
        "{e:?}"
    );
}

#[test]
fn a_start_kept_from_an_earlier_environment_is_said_as_the_account_answered_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let store = dir.path().join(FILE);
    let read = |line: &Kept| {
        let mut starts = Starts::default();
        starts
            .starts
            .insert(file_key(&pin(), LineKind::Grpc), line.clone());
        write(&store, &starts).expect("written");
        Owing::read(&store, (pin(), "prod"), (Vec::new(), Vec::new()), true)
            .expect("read")
            .refuse_kept_starts("bot")
            .expect_err("refused")
    };
    let held = Kept {
        start: Some(START_ID.to_owned()),
        ..sent_kept(false)
    };
    let e = read(&held);
    assert!(e.message.contains("not known"), "{}", e.message);
    let mismatched = Kept {
        unsettled: Some(MISMATCH.to_owned()),
        ..held.clone()
    };
    let e = read(&mismatched);
    assert!(
        e.message
            .contains("bought a line it did not put on the record")
            && e.message.contains("may be charged")
            && !e.message.contains("not known"),
        "{}",
        e.message
    );
    // The hint holds with nothing in erpc.toml for the environment.
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains(START_ID)
            && hint.contains("dashboard")
            && !hint.contains("erpc worker status"),
        "{hint}"
    );
    let e = read(&Kept {
        start: None,
        ..mismatched
    });
    assert!(!e.message.contains("()"), "{}", e.message);
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| h.contains("ERPC support")),
        "{e:?}"
    );
}

#[test]
fn a_mark_to_send_again_that_cannot_be_kept_says_the_next_run_does_not() {
    // The answer's mark is written over what another run kept since:
    // refused, and said.
    let dir = tempfile::tempdir().expect("a directory");
    let store = dir.path().join(FILE);
    let sent = sent_kept(false);
    let file_key = file_key(&pin(), LineKind::Grpc);
    let e = not_started(
        &WorkerError::Api(erpc_api::ApiError::Malformed("lost".to_owned())),
        (&app(), "bot", LineKind::Grpc),
        (&store, &file_key, &sent),
    );
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| h.contains("could not keep the mark")),
        "{e:?}"
    );
}

#[tokio::test]
async fn every_open_start_is_read_and_only_the_one_kept_here_is_sent_again() {
    // The one kept here, and one of a kind erpc cannot tell: refused.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &sent_kept(true));
    fake.open_one(Some(LineKind::Grpc), Some("prod_grpc_1"));
    fake.open_one(None, None);
    let e = go(&fake, LineKind::Grpc, false).await.expect_err("refused");
    assert!(e.message.contains("does not know"), "{}", e.message);
    assert!(fake.sent.borrow().is_empty() && fake.asked.borrow().is_empty());
    // Two of the kind: refused.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &sent_kept(true));
    fake.open_one(Some(LineKind::Grpc), Some("prod_grpc_1"));
    fake.open_one(Some(LineKind::Grpc), Some("prod_grpc_1"));
    let e = go(&fake, LineKind::Grpc, false).await.expect_err("refused");
    assert!(e.message.contains("2 starts"), "{}", e.message);
    assert!(fake.sent.borrow().is_empty());
    // One this machine did not keep, one kept not to be sent again, one
    // for another plan than kept: refused, each said so.
    for (kept, product, said) in [
        (None, Some("prod_grpc_1"), "keeps no start"),
        (Some(owed(true)), Some("prod_grpc_1"), "keeps no start"),
        (
            Some(sent_kept(false)),
            Some("prod_grpc_1"),
            "did not say to",
        ),
        (Some(sent_kept(true)), Some("prod_grpc_2"), "while another"),
        (Some(sent_kept(true)), None, "while another"),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let fake = Fake::new(&dir);
        if let Some(kept) = &kept {
            fake.keep(LineKind::Grpc, kept);
        }
        fake.open_one(Some(LineKind::Grpc), product);
        let e = go(&fake, LineKind::Grpc, false).await.expect_err("refused");
        assert!(
            e.message.contains(START_ID) && e.message.contains(said),
            "{said}: {}",
            e.message
        );
        assert!(e.hint.as_deref().is_some_and(|h| h.contains(START_ID)));
        assert!(fake.sent.borrow().is_empty() && fake.asked.borrow().is_empty());
    }
    // A start of another kind open is not this one's.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.open_one(Some(LineKind::Shreds), None);
    go(&fake, LineKind::Grpc, false).await.expect("started");
    assert_eq!(fake.sent.borrow().len(), 1);
}

#[tokio::test]
async fn a_start_kept_for_another_plan_or_place_is_not_sent_there() {
    // Open, kept to be sent again, for another address, or (an
    // Unlimited RPC) another region: refused, nothing sent.
    let unlimited = Kept {
        ip: None,
        region: Some("tokyo".to_owned()),
        ..sent_kept(true)
    };
    for (kind, kept) in [
        (
            LineKind::Grpc,
            Kept {
                ip: Some("198.51.100.7".to_owned()),
                ..sent_kept(true)
            },
        ),
        (LineKind::Unlimited, unlimited),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let fake = Fake::new(&dir);
        fake.keep(kind, &kept);
        fake.open_one(Some(kind), Some("prod_grpc_1"));
        let e = go(&fake, kind, false).await.expect_err("refused");
        assert!(e.message.contains("is not sent again"), "{}", e.message);
        assert!(fake.sent.borrow().is_empty() && fake.asked.borrow().is_empty());
        assert_eq!(fake.kept_of(kind), Some(kept));
    }
    // Open, for another plan than this run asks: refused, the plan to
    // send it again with said.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &sent_kept(true));
    fake.open_one(Some(LineKind::Grpc), Some("prod_grpc_1"));
    let e = run(
        &fake,
        &[(LineKind::Grpc, Some("prod_grpc_2".to_owned()))],
        false,
    )
    .await
    .expect_err("refused");
    assert_eq!(e.code, Code::Usage);
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| h.contains("--grpc-plan prod_grpc_1")),
        "{e:?}"
    );
    assert!(fake.sent.borrow().is_empty());
    // Nothing open, kept to be sent again, and this run asks another
    // plan: not sent again; under --yes stopped, nothing sent.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &sent_kept(true));
    let e = run(
        &fake,
        &[(LineKind::Grpc, Some("prod_grpc_2".to_owned()))],
        true,
    )
    .await
    .expect_err("stopped");
    assert!(e.message.contains("plan prod_grpc_1"), "{}", e.message);
    assert!(fake.sent.borrow().is_empty());
    assert_eq!(fake.kept(), Some(sent_kept(true)));
    // Nothing open, kept for another address: asked whether to let it
    // go, then a new start for where the server is now, asked.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    let elsewhere = Kept {
        ip: Some("198.51.100.7".to_owned()),
        ..sent_kept(true)
    };
    fake.keep(LineKind::Grpc, &elsewhere);
    let e = go(&fake, LineKind::Grpc, true).await.expect_err("stopped");
    assert!(e.message.contains("for 198.51.100.7"), "{}", e.message);
    assert!(fake.sent.borrow().is_empty());
    go(&fake, LineKind::Grpc, false).await.expect("started");
    let asked = fake.asked.borrow().clone();
    assert_eq!(asked.len(), 2);
    assert!(
        asked[0].contains("Let this machine forget it"),
        "{}",
        asked[0]
    );
    assert!(asked[1].contains("for 203.0.113.10"), "{}", asked[1]);
    let sent = fake.sent.borrow().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1["ip"], "203.0.113.10");
    assert_ne!(Some(sent[0].0.clone()), elsewhere.key);
}

#[tokio::test]
async fn a_line_on_record_is_used_as_it_is_and_lets_what_is_kept_go() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &sent_kept(false));
    fake.lines
        .borrow_mut()
        .push(line("grpc", "active", Some("grpc.example.net:443")));
    go(&fake, LineKind::Grpc, false).await.expect("there");
    assert!(fake.sent.borrow().is_empty() && fake.asked.borrow().is_empty());
    assert_eq!(fake.kept(), None);
    // One ended there is no line: a new one is asked.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.lines
        .borrow_mut()
        .push(line("grpc", "cancelled", None));
    go(&fake, LineKind::Grpc, false).await.expect("started");
    assert_eq!(fake.sent.borrow().len(), 1);
    assert_eq!(fake.asked.borrow().len(), 1);
    // One active without its endpoint yet is waited for.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    let mut pending = line("grpc", "active", Some("grpc.example.net:443"));
    pending["pending"] = json!(true);
    fake.lines.borrow_mut().push(pending);
    let e = go(&fake, LineKind::Grpc, false).await.expect_err("waited");
    assert!(e.message.contains("is not active yet"), "{}", e.message);
    assert_eq!(fake.pauses.get(), WAIT.0);
}

#[tokio::test]
async fn each_kind_is_sent_with_what_it_needs() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    go(&fake, LineKind::Unlimited, false)
        .await
        .expect("started");
    go(&fake, LineKind::Shreds, false).await.expect("started");
    let sent = fake.sent.borrow().clone();
    assert_eq!(
        sent[0].1,
        json!({ "kind": "unlimited", "productId": "prod_grpc_1", "region": "amsterdam" })
    );
    assert!(
        fake.asked.borrow()[0].contains("in amsterdam"),
        "{}",
        fake.asked.borrow()[0]
    );
    assert_eq!(sent[1].1["kind"], "shreds");
    assert_eq!(sent[1].1["ip"], "203.0.113.10");
    // An Unlimited RPC with no region to start in: refused, unsent.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    let e = start_lines(
        &fake,
        (&app(), "bot"),
        &[(LineKind::Unlimited, None)],
        Target {
            ip: IP,
            region: None,
        },
        &Run {
            store: &fake.store,
            yes: false,
            agreed: Agreed::default(),
            needs: &|_, _| false,
        },
    )
    .await
    .expect_err("refused");
    assert!(!e.message.is_empty());
    assert!(fake.sent.borrow().is_empty());
    assert_eq!(fake.kept_of(LineKind::Unlimited), None);
}

#[tokio::test]
async fn a_line_not_active_in_time_stops_and_says_the_deploy_goes_on() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.answers
        .borrow_mut()
        .push(Answer::Started { reads: u32::MAX });
    let e = go(&fake, LineKind::Grpc, false)
        .await
        .expect_err("not ready");
    assert!(e.message.contains("is not active yet"), "{}", e.message);
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| h.contains("buys nothing more")),
        "{e:?}"
    );
    assert_eq!(fake.pauses.get(), WAIT.0);
    assert_eq!(fake.sent.borrow().len(), 1);
}

#[test]
fn the_address_and_region_come_from_the_record() {
    let app = app();
    let (ip, region) = target_of(&record(&json!([])), &app).expect("a target");
    assert_eq!((ip, region.as_deref()), (IP, Some("amsterdam")));
    let mut none = record(&json!([]));
    none.facts.host = None;
    let e = target_of(&none, &app).expect_err("no address");
    assert!(e.message.contains("IPv4"), "{}", e.message);
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| h.contains("kept on this machine")),
        "{e:?}"
    );
}

fn plan(id: &str) -> Plan {
    Plan {
        id: id.to_owned(),
        cents: 12.5,
        name: "Geyser gRPC Shared".to_owned(),
    }
}

#[test]
fn a_first_deploy_asks_each_line_before_the_server_and_keeps_them_owed() {
    let dir = tempfile::tempdir().expect("a directory");
    let store = dir.path().join(FILE);
    let asked = vec![
        (LineKind::Grpc, plan("prod_grpc_1")),
        (LineKind::Unlimited, plan("prod_unl_1")),
    ];
    let owing =
        Owing::read(&store, (pin(), "prod"), (asked.clone(), Vec::new()), true).expect("read");
    assert_eq!(owing.kinds(), [LineKind::Grpc, LineKind::Unlimited]);
    let questions = RefCell::new(Vec::new());
    owing
        .agree(
            &|q| {
                questions.borrow_mut().push(q.to_owned());
                Ok(true)
            },
            false,
        )
        .expect("agreed");
    let questions = questions.into_inner();
    assert_eq!(questions.len(), 2);
    assert!(
        questions[0].contains("lets in the ERPC Worker's address")
            && questions[0].contains("€0.1250"),
        "{}",
        questions[0]
    );
    assert!(
        questions[1].contains("in the ERPC Worker's region"),
        "{}",
        questions[1]
    );
    let starts = load(&store).expect("readable");
    let grpc = &starts.starts[&file_key(&pin(), LineKind::Grpc)];
    assert!(grpc.agreed && grpc.key.is_none());
    assert_eq!(grpc.price, "0.1250");
    // A no: nothing kept.
    let dir = tempfile::tempdir().expect("a directory");
    let store = dir.path().join(FILE);
    let owing =
        Owing::read(&store, (pin(), "prod"), (asked.clone(), Vec::new()), true).expect("read");
    let e = owing.agree(&|_| Ok(false), false).expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert!(!store.exists());
    // Nothing asked, nothing kept: nothing written.
    let owing =
        Owing::read(&store, (pin(), "prod"), (Vec::new(), Vec::new()), false).expect("read");
    owing.agree(&|_| panic!("asked"), false).expect("agreed");
    owing.keep(false).expect("kept");
    assert!(!store.exists());
    // A no to a line an earlier run kept owed: it goes too.
    let mut starts = Starts::default();
    starts
        .starts
        .insert(file_key(&pin(), LineKind::Grpc), owed(true));
    write(&store, &starts).expect("written");
    let owing =
        Owing::read(&store, (pin(), "prod"), (asked.clone(), Vec::new()), false).expect("read");
    let e = owing.agree(&|_| Ok(false), false).expect_err("declined");
    assert!(
        e.message.contains("no longer keeps the gRPC line"),
        "{}",
        e.message
    );
    assert!(load(&store).expect("readable").starts.is_empty());
    // Under --yes: said, not asked.
    let owing = Owing::read(&store, (pin(), "prod"), (asked, Vec::new()), true).expect("read");
    let _ = crate::node::common::heard::take_printed();
    owing
        .agree(&|_| panic!("asked under --yes"), true)
        .expect("agreed");
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(printed.contains("Starting a gRPC line"), "{printed}");
}

#[allow(
    clippy::too_many_lines,
    reason = "each way what an earlier run kept is read, one after another"
)]
#[test]
fn what_an_earlier_run_kept_is_asked_kept_or_let_go_as_erpc_toml_has_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let store = dir.path().join(FILE);
    let keep = |kind: LineKind, line: &Kept| {
        let mut starts = load(&store).expect("readable");
        starts.starts.insert(file_key(&pin(), kind), line.clone());
        write(&store, &starts).expect("kept");
    };
    keep(LineKind::Shreds, &owed(true));
    keep(LineKind::Unlimited, &sent_kept(false));
    keep(LineKind::Grpc, &owed(false));
    // Kept in the account: those owed asked again before the server is
    // bought, one agreed to earlier said so first; a start kept under a
    // key refuses the run.
    let again = Owing::owed_again(&store, &pin(), &[], false).expect("read");
    assert_eq!(
        again,
        [
            (LineKind::Grpc, "prod_grpc_1".to_owned()),
            (LineKind::Shreds, "prod_grpc_1".to_owned())
        ]
    );
    assert!(
        Owing::owed_again(&store, &pin(), &[], true)
            .expect("read")
            .is_empty()
    );
    let owing = Owing::read(
        &store,
        (pin(), "prod"),
        (
            Vec::new(),
            again.iter().map(|(k, id)| (*k, plan(id))).collect(),
        ),
        false,
    )
    .expect("read");
    assert_eq!(
        owing.kinds(),
        [LineKind::Grpc, LineKind::Shreds, LineKind::Unlimited]
    );
    let e = owing.refuse_kept_starts("bot").expect_err("refused");
    assert!(
        e.message.contains("Unlimited RPC line start") && e.message.contains("not known"),
        "{}",
        e.message
    );
    let questions = RefCell::new(Vec::new());
    let _ = crate::node::common::heard::take_printed();
    let agreed = owing
        .agree(
            &|q| {
                questions.borrow_mut().push(q.to_owned());
                Ok(true)
            },
            false,
        )
        .expect("agreed");
    assert_eq!(questions.borrow().len(), 2);
    assert!(agreed.has(LineKind::Grpc) && agreed.has(LineKind::Shreds));
    assert!(!agreed.has(LineKind::Unlimited));
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("Shreds line") && printed.contains("agreed to on an earlier run"),
        "{printed}"
    );
    // One kept and not agreed to is asked, not said as agreed.
    assert!(!printed.contains("gRPC line"), "{printed}");
    let mut starts = load(&store).expect("readable");
    starts.starts.remove(&file_key(&pin(), LineKind::Grpc));
    write(&store, &starts).expect("written");
    // Asked not to be agreed again: one owed already stays as it is,
    // and a start's key is never written over.
    let owing = Owing::read(
        &store,
        (pin(), "prod"),
        (
            vec![
                (LineKind::Shreds, plan("prod_shreds_2")),
                (LineKind::Unlimited, plan("prod_unl_2")),
                (LineKind::Grpc, plan("prod_grpc_1")),
            ],
            Vec::new(),
        ),
        false,
    )
    .expect("read");
    owing.keep(false).expect("kept");
    let starts = load(&store).expect("readable");
    assert_eq!(
        starts.starts[&file_key(&pin(), LineKind::Shreds)],
        owed(true)
    );
    assert_eq!(
        starts.starts[&file_key(&pin(), LineKind::Unlimited)],
        sent_kept(false)
    );
    assert!(!starts.starts[&file_key(&pin(), LineKind::Grpc)].agreed);
    // Agreed to again (over what is owed): a start's key is never
    // written over.
    let owing = Owing::read(
        &store,
        (pin(), "prod"),
        (vec![(LineKind::Unlimited, plan("prod_unl_2"))], Vec::new()),
        false,
    )
    .expect("read");
    owing.agree(&|_| Ok(true), false).expect("agreed");
    assert_eq!(
        load(&store).expect("readable").starts[&file_key(&pin(), LineKind::Unlimited)],
        sent_kept(false)
    );
    // erpc.toml has nothing for it: what is owed goes, but for what is
    // asked; a start's key stays.
    let owing = Owing::read(
        &store,
        (pin(), "prod"),
        (vec![(LineKind::Grpc, plan("prod_grpc_1"))], Vec::new()),
        true,
    )
    .expect("read");
    assert_eq!(owing.kinds(), [LineKind::Grpc]);
    owing.agree(&|_| Ok(true), false).expect("agreed");
    let starts = load(&store).expect("readable");
    assert!(
        !starts
            .starts
            .contains_key(&file_key(&pin(), LineKind::Shreds))
    );
    assert!(starts.starts[&file_key(&pin(), LineKind::Grpc)].agreed);
    assert_eq!(
        starts.starts[&file_key(&pin(), LineKind::Unlimited)],
        sent_kept(false)
    );
}

#[test]
fn a_no_on_the_first_question_keeps_a_start_kept_under_a_key() {
    let dir = tempfile::tempdir().expect("a directory");
    let store = dir.path().join(FILE);
    let mut starts = Starts::default();
    starts
        .starts
        .insert(file_key(&pin(), LineKind::Grpc), sent_kept(false));
    write(&store, &starts).expect("written");
    let owing = Owing::read(
        &store,
        (pin(), "prod"),
        (vec![(LineKind::Grpc, plan("prod_grpc_1"))], Vec::new()),
        false,
    )
    .expect("read");
    let e = owing.agree(&|_| Ok(false), false).expect_err("declined");
    assert!(!e.message.contains("no longer keeps"), "{}", e.message);
    assert_eq!(
        load(&store).expect("readable").starts[&file_key(&pin(), LineKind::Grpc)],
        sent_kept(false)
    );
}

/// An app whose erpc.toml requires `requires`.
fn manifest(dir: &tempfile::TempDir, requires: &str) -> erpc_worker::manifest::Manifest {
    let path = dir.path().join("erpc.toml");
    std::fs::write(
        &path,
        format!("name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [{requires}]\n"),
    )
    .expect("erpc.toml");
    erpc_worker::manifest::Manifest::load(&path).expect("reads")
}

#[tokio::test]
async fn the_deploy_starts_the_lines_kept_here_and_knows_which_the_app_needs() {
    // Nothing named, nothing kept: nothing read beyond the account's id.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    let m = manifest(&dir, "");
    for_deploy_with(&fake, (&app(), &m), &Lines::default(), &fake.store)
        .await
        .expect("nothing");
    assert!(fake.asked.borrow().is_empty() && fake.sent.borrow().is_empty());
    // Nothing named, one kept here: asked and started.
    fake.keep(LineKind::Grpc, &owed(true));
    for_deploy_with(&fake, (&app(), &m), &Lines::default(), &fake.store)
        .await
        .expect("started");
    assert_eq!(fake.asked.borrow().len(), 1);
    assert_eq!(fake.sent.borrow().len(), 1);
    // This run's yes agreed to it, and --yes not given: started unasked.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    let agreed = Lines {
        agreed: Agreed::default().with(LineKind::Grpc),
        ..Lines::default()
    };
    for_deploy_with(&fake, (&app(), &m), &agreed, &fake.store)
        .await
        .expect("started");
    assert!(fake.asked.borrow().is_empty());
    assert_eq!(fake.sent.borrow().len(), 1);
    // A plan this run names is the one asked, over the one kept; under a
    // yes that says the prices, said, not asked.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    let named = Lines {
        named: vec![(LineKind::Grpc, Some("prod_grpc_2".to_owned()))],
        ..Lines::default()
    };
    for_deploy_with(&fake, (&app(), &m), &named, &fake.store)
        .await
        .expect("started");
    assert_eq!(fake.asked.borrow().len(), 1);
    assert_eq!(fake.sent.borrow()[0].1["productId"], "prod_grpc_2");
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    let said = Lines {
        yes: true,
        ..Lines::default()
    };
    for_deploy_with(&fake, (&app(), &m), &said, &fake.store)
        .await
        .expect("started");
    assert!(fake.asked.borrow().is_empty());
    assert_eq!(fake.sent.borrow().len(), 1);
    // The app requires the setting the line gives: a no stops.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    fake.says_yes.borrow_mut().push(false);
    let m = manifest(&dir, "\"GRPC_ENDPOINT\"");
    let e = for_deploy_with(&fake, (&app(), &m), &Lines::default(), &fake.store)
        .await
        .expect_err("stopped");
    assert!(e.message.contains("GRPC_ENDPOINT"), "{}", e.message);
    assert!(fake.sent.borrow().is_empty());
    // It does not: the deploy goes on without it.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    fake.says_yes.borrow_mut().push(false);
    let m = manifest(&dir, "\"OTHER\"");
    for_deploy_with(&fake, (&app(), &m), &Lines::default(), &fake.store)
        .await
        .expect("goes on");
    assert!(fake.sent.borrow().is_empty());
}

#[tokio::test]
async fn a_line_kept_owed_is_asked_at_its_plan_now_or_let_go_when_it_is_not_offered() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir);
    fake.keep(LineKind::Grpc, &owed(true));
    fake.keep(
        LineKind::Shreds,
        &Kept {
            product_id: "prod_gone".to_owned(),
            ..owed(true)
        },
    );
    fake.unoffered.borrow_mut().push("prod_gone");
    let _ = crate::node::common::heard::take_printed();
    let owing = owing_with(&fake, (pin(), "prod"), &[], (&fake.store, false))
        .await
        .expect("read");
    assert_eq!(owing.kinds(), [LineKind::Grpc]);
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("plan prod_gone") && printed.contains("lets it go"),
        "{printed}"
    );
    assert_eq!(fake.kept_of(LineKind::Shreds), None);
    assert!(fake.kept().is_some());
    // A catalogue that cannot be read: the run stops, the line kept.
    fake.catalogue_down.set(true);
    let e = owing_with(&fake, (pin(), "prod"), &[], (&fake.store, false))
        .await
        .expect_err("stopped");
    assert_eq!(e.code, Code::Network);
    assert!(fake.kept().is_some());
    fake.catalogue_down.set(false);
    // A plan this run names that is not offered: refused.
    fake.unoffered.borrow_mut().push("prod_grpc_9");
    let lines = [(LineKind::Grpc, Some("prod_grpc_9".to_owned()))];
    assert!(
        owing_with(&fake, (pin(), "prod"), &lines, (&fake.store, false))
            .await
            .is_err()
    );
}
