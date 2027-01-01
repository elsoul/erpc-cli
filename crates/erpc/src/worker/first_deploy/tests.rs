// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;

use erpc_worker::manifest::LineKind;

use super::*;
use crate::worker::server::{TestAccount, test_credit};

const TOML: &str = "name = \"bot\"\nchain = \"solana\"\n\n[run]\nport = 3000\n";

/// What the stand-in did at the start: whether erpc.toml kept the
/// environment in the account as the start would have been sent, the
/// region and whether `--yes` answered the price.
type Sent = (bool, String, bool);

/// This machine, the account and the terminal, in memory.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each says how one call of the stand-in answers"
)]
struct Fake {
    path: PathBuf,
    /// The account's record of the environment.
    record: Option<EnvDetail>,
    /// What the person picks.
    picked: Picked,
    /// Whether the person says yes to the price.
    says_yes: bool,
    /// How the start fails after the yes, if it does.
    fails_after_yes: bool,
    /// A start this machine kept went through before this run: the
    /// account answers with the server, asking nothing.
    went_through_before: bool,
    calls: RefCell<Vec<&'static str>>,
    sent: RefCell<Vec<Sent>>,
    /// The cores `--plan`'s name says.
    plan_cores: Option<u16>,
    /// What the stock read lists free; none: it is not answered.
    free: Option<Vec<(u16, &'static str)>>,
    /// Each start in turn is refused as out of stock, before its
    /// question, when `true`.
    out_of_stock: RefCell<Vec<bool>>,
    /// Each start's question is answered so, in turn (then yes).
    answers_yes: RefCell<Vec<bool>>,
    /// The size and region of each start, in turn.
    sizes: RefCell<Vec<(Option<u16>, String)>>,
    /// The lines each start was given with their prices, in turn.
    priced_with: RefCell<Vec<Vec<Priced>>>,
    /// Where the lines asked are kept.
    store: PathBuf,
    /// Whether the hourly catalogue offers the lines' plans.
    plans_offered: bool,
    /// Each line's question, in turn.
    line_asked: RefCell<Vec<String>>,
    /// Each line's question is answered so, in turn (then yes).
    line_yes: RefCell<Vec<bool>>,
    /// The lines each check of what the deploy needs was given.
    ready_lines: RefCell<Vec<Vec<LineKind>>>,
    /// Whether a server start kept here is to be sent again.
    kept_server_start: bool,
    /// The account the start goes to through the start itself
    /// ([`crate::worker::server::deploy_with`]); none: `start` answers.
    account: Option<TestAccount>,
    /// Each server's question that start asked, in turn.
    server_asked: RefCell<Vec<String>>,
}

impl Fake {
    fn new(dir: &tempfile::TempDir, toml: &str) -> Self {
        let path = dir.path().join("erpc.toml");
        std::fs::write(&path, toml).expect("written");
        Self {
            path,
            record: None,
            picked: Picked::New,
            says_yes: true,
            fails_after_yes: false,
            went_through_before: false,
            calls: RefCell::new(Vec::new()),
            sent: RefCell::new(Vec::new()),
            plan_cores: None,
            free: None,
            out_of_stock: RefCell::new(Vec::new()),
            answers_yes: RefCell::new(Vec::new()),
            sizes: RefCell::new(Vec::new()),
            priced_with: RefCell::new(Vec::new()),
            store: dir.path().join("worker_line_starts.json"),
            plans_offered: true,
            line_asked: RefCell::new(Vec::new()),
            line_yes: RefCell::new(Vec::new()),
            ready_lines: RefCell::new(Vec::new()),
            kept_server_start: false,
            account: None,
            server_asked: RefCell::new(Vec::new()),
        }
    }

    /// The kinds of the lines kept here for the environment, and
    /// whether each was agreed to.
    fn lines_kept(&self) -> Vec<(String, bool)> {
        let text = std::fs::read(&self.store).unwrap_or_default();
        if text.is_empty() {
            return Vec::new();
        }
        let v: serde_json::Value = serde_json::from_slice(&text).expect("json");
        v["starts"]
            .as_object()
            .expect("starts")
            .iter()
            .map(|(k, line)| {
                (
                    k.rsplit(' ').next().unwrap_or_default().to_owned(),
                    line["agreed"].as_bool().unwrap_or(false),
                )
            })
            .collect()
    }

    /// Keeps a line of `kind` here, owed, agreed to, as an earlier run
    /// did.
    fn owe(&self, kind: LineKind) {
        let pin = kept::pin_key("user-100001", "bot", "prod");
        let owing = Owing::read(
            &self.store,
            (pin, "prod"),
            (
                vec![(
                    kind,
                    crate::worker::line_start::Plan {
                        id: "prod_grpc_1".to_owned(),
                        cents: 12.5,
                        name: "Geyser gRPC Shared".to_owned(),
                    },
                )],
                Vec::new(),
            ),
            false,
        )
        .expect("read");
        owing.agree(&|_| Ok(true), true).expect("kept");
    }

    fn kept_there(&self) -> bool {
        kept::kept_there(&Manifest::load(&self.path).expect("reads"), "prod")
    }

    fn manifest(&self) -> Manifest {
        Manifest::load(&self.path).expect("reads")
    }
}

#[allow(
    clippy::unused_async_trait_impl,
    reason = "the stand-in answers at once; what it stands in for is awaited"
)]
impl Reach for Fake {
    fn ready(&self, _: &App, at: &Where) -> Result<(PathBuf, Manifest), CliError> {
        self.calls.borrow_mut().push("ready");
        self.ready_lines
            .borrow_mut()
            .push(at.lines.iter().map(|(k, _)| *k).collect());
        let m = at.kept.clone().unwrap_or_else(|| self.manifest());
        Ok((self.path.clone(), m))
    }

    async fn sign_in(&self) -> Result<(), CliError> {
        self.calls.borrow_mut().push("sign_in");
        Ok(())
    }

    async fn record(&self, _: &App, _: &str) -> Result<Option<EnvDetail>, CliError> {
        self.calls.borrow_mut().push("record");
        Ok(self.record.clone())
    }

    async fn pick(&self, offer: String) -> Result<Picked, CliError> {
        self.calls.borrow_mut().push("pick");
        assert!(offer.contains("ERPC Worker"), "{offer}");
        Ok(self.picked)
    }

    async fn start(
        &self,
        app: &App,
        m: &Manifest,
        (region, yes, size, lines): (Region<'_>, bool, Size<'_>, &[Priced]),
        agreed: impl FnOnce() -> Result<(), CliError>,
    ) -> Result<String, CliError> {
        self.calls.borrow_mut().push("start");
        self.priced_with.borrow_mut().push(lines.to_vec());
        if let Some(account) = &self.account {
            let confirm = |question: &str| {
                self.server_asked.borrow_mut().push(question.to_owned());
                Ok(true)
            };
            return crate::worker::server::deploy_with(
                account,
                &account.store,
                (app, m),
                (region, yes, size, lines),
                (confirm, agreed),
            )
            .await;
        }
        let region = match region {
            Region::Asked(r) | Region::Else(r) => r.to_owned(),
        };
        self.sizes
            .borrow_mut()
            .push((size_of(size), region.clone()));
        if size == Size::Cores(16) {
            return Err(CliError::new(Code::Usage, "not offered".to_owned()));
        }
        if let Size::Unread(plan) = size {
            return Err(CliError::new(
                Code::Usage,
                format!("{plan} gives no size; offered: 1 vCPU, 2 vCPU"),
            ));
        }
        if !self.answers_yes.borrow().is_empty() && !self.answers_yes.borrow_mut().remove(0) {
            return Err(CliError::new(Code::Declined, "declined".to_owned()));
        }
        if self.went_through_before {
            return Ok("The environment's record names a server now.".to_owned());
        }
        if !self.says_yes {
            return Err(CliError::new(
                Code::Declined,
                "nothing was started".to_owned(),
            ));
        }
        agreed()?;
        // The account answers out of stock after the yes, as it does.
        if !self.out_of_stock.borrow().is_empty() && self.out_of_stock.borrow_mut().remove(0) {
            return Err(CliError::new(Code::Failed, "nothing free".to_owned())
                .details(serde_json::json!({ "accountCode": "OUT_OF_STOCK" })));
        }
        self.sent
            .borrow_mut()
            .push((self.kept_there(), region, yes));
        if self.fails_after_yes {
            return Err(CliError::new(Code::Failed, "no answer".to_owned()));
        }
        Ok("Started a new server for environment prod.".to_owned())
    }

    async fn plan_cores(&self, plan: &str) -> Result<(String, Option<u16>), CliError> {
        self.calls.borrow_mut().push("plan");
        Ok((plan.to_owned(), self.plan_cores))
    }

    async fn stock(&self) -> Result<Vec<(u16, &'static str)>, CliError> {
        self.calls.borrow_mut().push("stock");
        self.free
            .clone()
            .ok_or_else(|| CliError::new(Code::Network, "no answer".to_owned()))
    }

    async fn owing(
        &self,
        (_, name): (&App, &str),
        lines: &[(LineKind, Option<String>)],
        fresh: bool,
    ) -> Result<Owing, CliError> {
        self.calls.borrow_mut().push("owing");
        if !lines.is_empty() && !self.plans_offered {
            return Err(CliError::new(Code::Usage, "plan not offered".to_owned()));
        }
        let plan = |id: Option<String>| crate::worker::line_start::Plan {
            id: id.unwrap_or_else(|| "prod_grpc_1".to_owned()),
            cents: 12.5,
            name: "Geyser gRPC Shared".to_owned(),
        };
        let asked = lines
            .iter()
            .map(|(kind, id)| (*kind, plan(id.clone())))
            .collect();
        let pin = kept::pin_key("user-100001", name, "prod");
        let again = Owing::owed_again(&self.store, &pin, lines, fresh)?
            .into_iter()
            .map(|(kind, id)| (kind, plan(Some(id))))
            .collect();
        Owing::read(&self.store, (pin, "prod"), (asked, again), fresh)
    }

    fn confirm(&self, question: &str) -> Result<bool, String> {
        self.line_asked.borrow_mut().push(question.to_owned());
        Ok(if self.line_yes.borrow().is_empty() {
            true
        } else {
            self.line_yes.borrow_mut().remove(0)
        })
    }

    async fn kept_server(&self, _: &App, _: &str) -> Result<bool, CliError> {
        self.calls.borrow_mut().push("kept_server");
        Ok(self.kept_server_start)
    }

    async fn kept_kinds(&self, _: &App, name: &str) -> Result<Vec<(LineKind, bool)>, CliError> {
        self.calls.borrow_mut().push("kept_kinds");
        crate::worker::line_start::kinds_kept_in(
            &self.store,
            &kept::pin_key("user-100001", name, "prod"),
        )
    }
}

/// A size as the stand-in records it: its cores, none for the
/// cheapest, 0 for a plan read as none.
fn size_of(size: Size<'_>) -> Option<u16> {
    match size {
        Size::Cheapest => None,
        Size::Cores(c) => Some(c),
        Size::Unread(_) => Some(0),
    }
}

fn app(fake: &Fake) -> App {
    App::at(fake.path.parent().expect("a directory"), "prod")
}

async fn go(
    fake: &Fake,
    at: &Where,
    yes: bool,
    (json, terminal): (bool, bool),
) -> Result<First, CliError> {
    go_next(fake, at, yes, (json, terminal))
        .await
        .map(|next| next.first)
}

/// [`go`], with the lines the run's own yes agreed to.
async fn go_agreed(
    fake: &Fake,
    at: &Where,
    yes: bool,
    (json, terminal): (bool, bool),
) -> Result<(First, Agreed), CliError> {
    let next = go_next(fake, at, yes, (json, terminal)).await?;
    Ok((next.first, next.lines.map(|l| l.agreed).unwrap_or_default()))
}

/// [`go`], with what follows whole.
async fn go_next(
    fake: &Fake,
    at: &Where,
    yes: bool,
    (json, terminal): (bool, bool),
) -> Result<Next, CliError> {
    let m = fake.manifest();
    first_with(fake, &app(fake), (at, yes), &m, (json, terminal)).await
}

fn new_server_at(region: Option<&str>) -> Where {
    Where {
        new_vps: true,
        region: region.map(str::to_owned),
        ..Where::default()
    }
}

#[tokio::test]
async fn a_new_server_is_started_in_the_account_with_account_true_written_before_it_is_sent() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir, TOML);
    let first = go(&fake, &new_server_at(Some("tokyo")), true, (false, true))
        .await
        .expect("started");
    assert_eq!(first, First::Started);
    // Checked here first, signed in, then started: no picker.
    assert_eq!(*fake.calls.borrow(), ["ready", "sign_in", "owing", "start"]);
    assert_eq!(
        *fake.sent.borrow(),
        [(true, "tokyo".to_owned(), true)],
        "erpc.toml said account = true as the start was sent"
    );
    assert!(fake.kept_there());
}

/// The server's question, and what is refused for credit, take in the
/// lines started after it: those asked, and one an earlier run left
/// owed, whatever size of server is asked.
#[tokio::test]
async fn a_server_is_priced_with_the_lines_started_after_it() {
    let grpc = |at: Where| Where {
        lines: vec![(LineKind::Grpc, None)],
        ..at
    };
    let priced = |left| {
        vec![Priced {
            kind: LineKind::Grpc,
            cents: 12.5,
            left,
        }]
    };
    let with_line = priced(false);
    // A new environment.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir, TOML);
    go(&fake, &grpc(new_server_at(None)), true, (false, true))
        .await
        .expect("started");
    assert_eq!(
        *fake.priced_with.borrow(),
        core::slice::from_ref(&with_line)
    );
    // At the size `--plan` names, then at the one offered in its place.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(2, "amsterdam"), (4, "amsterdam")]);
    *fake.out_of_stock.borrow_mut() = vec![true];
    go(&fake, &grpc(planned("amsterdam")), false, (false, true))
        .await
        .expect("started");
    assert_eq!(
        *fake.priced_with.borrow(),
        [with_line.clone(), with_line.clone()]
    );
    // A run again, the line owed from the one that stopped.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &format!("{TOML}\n[env.prod]\naccount = true\n"));
    fake.record = Some(empty_record());
    fake.owe(LineKind::Grpc);
    go(&fake, &Where::default(), false, (false, true))
        .await
        .expect("started");
    assert_eq!(*fake.priced_with.borrow(), [priced(true)]);
}

/// What is free: not the size `--plan` names where it is asked, but a
/// bigger one there (€1.20 an hour) and the same in london (€0.13).
fn offering(dir: &tempfile::TempDir, balance_cents: f64) -> Fake {
    let mut fake = Fake::new(dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam"), (2, "london")]);
    let mut account = TestAccount::new(dir);
    account.credit = Some(test_credit(balance_cents, 0.0));
    fake.account = Some(account);
    fake
}

/// The size and region of each start the account was sent.
fn started(fake: &Fake) -> Vec<(u16, String)> {
    fake.account.as_ref().expect("an account").started()
}

/// A size offered that the credit does not cover is said, as one gone
/// out of stock is, and the next is offered: it may cost less.
#[tokio::test]
async fn an_offer_the_credit_does_not_cover_goes_on_to_the_next() {
    // Refused here, before its price is asked.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = offering(&dir, 50.0);
    let _ = crate::node::common::heard::take_printed();
    let first = go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(first, First::Started);
    assert_eq!(started(&fake), [(2, "london".to_owned())]);
    assert_eq!(fake.server_asked.borrow().len(), 1);
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
        printed.contains("the balance is €0.50, and €1.20 is needed"),
        "{printed}"
    );
    // Refused by the account, after a yes.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = offering(&dir, 500.0);
    if let Some(account) = &mut fake.account {
        account.credit_short_for = Some(4);
    }
    go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(
        started(&fake),
        [(4, "amsterdam".to_owned()), (2, "london".to_owned())]
    );
}

/// None of what is offered covered: the stop says what the least of them
/// needs, and how credit is added.
#[tokio::test]
async fn offers_none_of_which_the_credit_covers_end_with_what_is_needed() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = offering(&dir, 5.0);
    let e = go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect_err("stopped");
    assert!(started(&fake).is_empty() && fake.server_asked.borrow().is_empty());
    assert!(
        e.message.contains("is not free now")
            && e.message
                .contains("the balance is €0.05, and €0.13 is needed"),
        "{}",
        e.message
    );
    let hint = e.hint.unwrap_or_default();
    assert!(hint.contains("/user/billing"), "{hint}");
    assert!(!fake.kept_there());
}

/// An environment kept in the account, with a gRPC line an earlier run
/// left (€0.125 an hour) beside a server of €0.07, and €0.15 of credit.
fn with_a_line_left(dir: &tempfile::TempDir, toml: &str) -> Fake {
    let mut fake = Fake::new(dir, toml);
    fake.record = Some(empty_record());
    fake.owe(LineKind::Grpc);
    let mut account = TestAccount::new(dir);
    account.credit = Some(test_credit(15.0, 0.0));
    fake.account = Some(account);
    fake
}

/// The credit covers the server and not a line an earlier run left with
/// it: that is said, and the deploy goes on without the line on a yes.
#[tokio::test]
async fn a_line_left_that_the_credit_does_not_cover_can_be_let_go() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = with_a_line_left(&dir, &kept_toml());
    let next = go_next(&fake, &Where::default(), false, (false, true))
        .await
        .expect("started");
    assert_eq!(next.first, First::Started);
    let asked = fake.line_asked.borrow().clone();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("the data lines an earlier run left (gRPC)")
            && asked[0].contains("the balance is €0.15, and €0.195 is needed")
            && asked[0].contains("Go on without them?"),
        "{}",
        asked[0]
    );
    // The server alone, and the line no longer kept.
    assert_eq!(started(&fake), [(1, near())]);
    assert!(!fake.server_asked.borrow()[0].contains("gRPC"));
    assert!(fake.lines_kept().is_empty());
    // A no: nothing started, the line kept, and how to be asked again.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = with_a_line_left(&dir, &kept_toml());
    *fake.line_yes.borrow_mut() = vec![false];
    let e = go(&fake, &Where::default(), false, (false, true))
        .await
        .expect_err("stopped");
    assert!(started(&fake).is_empty());
    assert_eq!(fake.lines_kept().len(), 1);
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("/user/billing")
            && hint.contains("asks whether to go on without the data lines"),
        "{hint}"
    );
}

/// Nobody is asked to let a line go under `--yes`, nor one the app needs.
#[tokio::test]
async fn a_line_left_is_not_let_go_unasked_or_when_the_app_needs_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = with_a_line_left(&dir, &kept_toml());
    let e = go(&fake, &new_server_at(None), true, (false, true))
        .await
        .expect_err("stopped");
    let hint = e.hint.unwrap_or_default();
    assert!(hint.contains("without --yes"), "{hint}");
    assert!(fake.line_asked.borrow().is_empty());
    assert_eq!(fake.lines_kept().len(), 1);
    let dir = tempfile::tempdir().expect("a directory");
    let needs = kept_toml().replace("[run]\n", "[run]\nrequires = [\"GRPC_ENDPOINT\"]\n");
    let fake = with_a_line_left(&dir, &needs);
    let e = go(&fake, &Where::default(), false, (false, true))
        .await
        .expect_err("stopped");
    let hint = e.hint.unwrap_or_default();
    assert!(hint.contains("the app needs GRPC_ENDPOINT"), "{hint}");
    assert!(fake.line_asked.borrow().is_empty());
    assert_eq!(fake.lines_kept().len(), 1);
}

/// The region a start goes to when none is named.
fn near() -> String {
    crate::worker::vps::nearest_region().to_owned()
}

fn planned(region: &str) -> Where {
    Where {
        plan: Some("prod_vps_2".to_owned()),
        ..new_server_at(Some(region))
    }
}

#[tokio::test]
async fn a_plan_is_started_at_its_size_when_it_is_free() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(2, "amsterdam"), (4, "amsterdam")]);
    let first = go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(first, First::Started);
    assert_eq!(*fake.sizes.borrow(), [(Some(2), "amsterdam".to_owned())]);
    assert!(fake.kept_there());
    // The stock not read: the size named is started all the same.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(*fake.sizes.borrow(), [(Some(2), "amsterdam".to_owned())]);
    // A name that gives no size: refused with the sizes offered, the
    // start asked for none.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = None;
    let e = go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::Usage);
    assert_eq!(*fake.sizes.borrow(), [(Some(0), "amsterdam".to_owned())]);
    assert!(!fake.kept_there());
}

#[tokio::test]
async fn a_plan_not_free_is_offered_another_in_turn_each_asked() {
    // The size named has no room: a bigger one there, then the same
    // elsewhere, each asked; a no goes on to the next.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam"), (2, "london")]);
    *fake.answers_yes.borrow_mut() = vec![false, true];
    let _ = crate::node::common::heard::take_printed();
    let first = go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(first, First::Started);
    assert_eq!(
        *fake.sizes.borrow(),
        [
            (Some(4), "amsterdam".to_owned()),
            (Some(2), "london".to_owned())
        ]
    );
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(
            printed.contains("ERPC Worker (2 vCPU) in amsterdam, the size --plan names, is not free now; offered in its place: ERPC Worker (4 vCPU) in amsterdam."),
            "{printed}"
        );
    // A yes to the size named, out of stock at the start, then a no to
    // what is offered: erpc.toml keeps the environment in the account
    // since the yes, and the stop says the deploy goes on from there.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(2, "amsterdam"), (4, "amsterdam")]);
    *fake.out_of_stock.borrow_mut() = vec![true];
    *fake.answers_yes.borrow_mut() = vec![true, false];
    let e = go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect_err("stopped");
    assert!(fake.kept_there());
    assert!(
        e.hint.as_deref().is_some_and(|h| {
            h.contains("`erpc worker deploy --plan prod_vps_2 --env prod")
                && h.contains("goes on from where this stopped")
        }),
        "{e:?}"
    );
    // Each declined: stopped, nothing started, what is free said.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam")]);
    *fake.answers_yes.borrow_mut() = vec![false];
    let e = go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect_err("stopped");
    assert!(
        e.message
            .contains("free now: ERPC Worker (4 vCPU) in amsterdam"),
        "{}",
        e.message
    );
    assert!(!fake.kept_there());
    // An alternative the account does not start: the next asked.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(16, "amsterdam"), (2, "london")]);
    go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(
        *fake.sizes.borrow(),
        [
            (Some(16), "amsterdam".to_owned()),
            (Some(2), "london".to_owned())
        ]
    );
    // An alternative out of stock at the start: the next asked.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam"), (2, "london")]);
    *fake.out_of_stock.borrow_mut() = vec![true];
    go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(
        *fake.sizes.borrow(),
        [
            (Some(4), "amsterdam".to_owned()),
            (Some(2), "london".to_owned())
        ]
    );
    // Out of stock at the start, though listed free: the next asked.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(2, "amsterdam"), (2, "london")]);
    *fake.out_of_stock.borrow_mut() = vec![true];
    go(&fake, &planned("amsterdam"), false, (false, true))
        .await
        .expect("started");
    assert_eq!(
        *fake.sizes.borrow(),
        [
            (Some(2), "amsterdam".to_owned()),
            (Some(2), "london".to_owned())
        ]
    );
}

#[tokio::test]
async fn under_yes_a_plan_takes_only_the_size_named() {
    // Not free: stopped, what is free said, nothing started.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam"), (2, "london")]);
    let e = go(&fake, &planned("amsterdam"), true, (false, true))
        .await
        .expect_err("stopped");
    assert!(
        e.message
            .contains("ERPC Worker (2 vCPU) in amsterdam, the size --plan names, is not free now")
            && e.message.contains("ERPC Worker (2 vCPU) in london")
            && e.message.contains("ERPC Worker (4 vCPU) in amsterdam"),
        "{}",
        e.message
    );
    assert!(fake.sizes.borrow().is_empty());
    assert!(!fake.kept_there());
    // Free, then out of stock at the start: stopped, nothing else.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(2, "amsterdam"), (2, "london")]);
    *fake.out_of_stock.borrow_mut() = vec![true];
    let e = go(&fake, &planned("amsterdam"), true, (false, true))
        .await
        .expect_err("stopped");
    assert!(e.message.contains("is not free now"), "{}", e.message);
    assert_eq!(*fake.sizes.borrow(), [(Some(2), "amsterdam".to_owned())]);
    // What is free not read, then out of stock: nothing said free.
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    *fake.out_of_stock.borrow_mut() = vec![true];
    let e = go(&fake, &planned("amsterdam"), true, (false, true))
        .await
        .expect_err("stopped");
    assert!(
        e.message.contains("what is free could not be read") && !e.message.contains("free now:"),
        "{}",
        e.message
    );
}

#[tokio::test]
async fn on_a_run_again_yes_takes_only_the_size_named_and_answers_no_price() {
    // --plan --yes, no --new-server: the price asked, and no other size
    // or region offered.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam"), (2, "london")]);
    let at = Where {
        plan: Some("prod_vps_2".to_owned()),
        region: Some("amsterdam".to_owned()),
        ..Where::default()
    };
    let e = go(&fake, &at, true, (false, true))
        .await
        .expect_err("stopped");
    assert!(e.message.contains("is not free now"), "{}", e.message);
    assert!(fake.sizes.borrow().is_empty(), "{:?}", fake.sizes.borrow());
    // Free: started, its price asked.
    fake.free = Some(vec![(2, "amsterdam")]);
    go(&fake, &at, true, (false, true)).await.expect("started");
    assert!(!fake.sent.borrow()[0].2, "asked");
    // Without --yes: what is free offered in turn, as on a first deploy.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam")]);
    go(&fake, &at, false, (false, true)).await.expect("started");
    assert_eq!(*fake.sizes.borrow(), [(Some(4), "amsterdam".to_owned())]);
}

#[allow(
    clippy::too_many_lines,
    reason = "each step of a first deploy's lines, one after another"
)]
#[tokio::test]
async fn each_line_is_read_before_anything_and_asked_after_the_servers_price() {
    let grpc = Where {
        lines: vec![(LineKind::Grpc, None)],
        ..new_server_at(None)
    };
    // A plan the hourly catalogue does not offer: refused before
    // anything is made or bought.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plans_offered = false;
    let e = go(&fake, &grpc, false, (false, true))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::Usage);
    assert_eq!(*fake.calls.borrow(), ["ready", "sign_in", "owing"]);
    assert!(!fake.kept_there() && fake.sent.borrow().is_empty());
    // Asked after the server's yes, before its start: kept here, owed,
    // agreed to, then erpc.toml written, then the start sent.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir, TOML);
    let (first, agreed) = go_agreed(&fake, &grpc, false, (false, true))
        .await
        .expect("started");
    assert_eq!(first, First::Started);
    // The deploy that follows starts it without asking again: this
    // run's yes agreed to it.
    assert!(agreed.has(LineKind::Grpc) && !agreed.has(LineKind::Shreds));
    let asked = fake.line_asked.borrow().clone();
    assert_eq!(asked.len(), 1);
    assert!(
        asked[0].contains("gRPC line") && asked[0].contains("lets in the ERPC Worker's address"),
        "{}",
        asked[0]
    );
    assert_eq!(fake.lines_kept(), [("grpc".to_owned(), true)]);
    assert!(
        fake.sent.borrow()[0].0,
        "erpc.toml written before the start"
    );
    assert_eq!(*fake.ready_lines.borrow(), [vec![LineKind::Grpc]]);
    // A no to the line: nothing sent, erpc.toml as it was, nothing kept.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir, TOML);
    fake.line_yes.borrow_mut().push(false);
    let e = go(&fake, &grpc, false, (false, true))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert!(fake.sent.borrow().is_empty());
    assert!(!fake.kept_there());
    assert!(fake.lines_kept().is_empty());
    // Under --yes: said, not asked.
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir, TOML);
    let _ = crate::node::common::heard::take_printed();
    go(&fake, &grpc, true, (false, true))
        .await
        .expect("started");
    assert!(fake.line_asked.borrow().is_empty());
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(printed.contains("Starting a gRPC line"), "{printed}");
    // A no to the line with --plan: no other size is offered for it.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(2, "amsterdam"), (4, "amsterdam")]);
    fake.line_yes.borrow_mut().push(false);
    let planned_grpc = Where {
        lines: vec![(LineKind::Grpc, None)],
        ..planned("amsterdam")
    };
    let e = go(&fake, &planned_grpc, false, (false, true))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert_eq!(*fake.sizes.borrow(), [(Some(2), "amsterdam".to_owned())]);
    assert!(!fake.kept_there());
    // A no to the line on a size offered in place of the one named: no
    // further size is offered.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam"), (2, "london")]);
    fake.line_yes.borrow_mut().push(false);
    let e = go(&fake, &planned_grpc, false, (false, true))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert_eq!(*fake.sizes.borrow(), [(Some(4), "amsterdam".to_owned())]);
    assert!(fake.sent.borrow().is_empty());
    // Asked once, on the first yes, though another size is offered.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(2, "amsterdam"), (4, "amsterdam")]);
    *fake.out_of_stock.borrow_mut() = vec![true];
    go(&fake, &planned_grpc, false, (false, true))
        .await
        .expect("started");
    assert_eq!(fake.sizes.borrow().len(), 2);
    assert_eq!(fake.line_asked.borrow().len(), 1);
    // A start that went through before this run: nothing asked, the
    // line kept, to be asked when it is started.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.went_through_before = true;
    go(&fake, &grpc, false, (false, true))
        .await
        .expect("started");
    assert!(fake.line_asked.borrow().is_empty());
    assert_eq!(fake.lines_kept(), [("grpc".to_owned(), false)]);
    // On a run again, the lines are asked as the server's price is.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    let at = Where {
        lines: vec![(LineKind::Grpc, None)],
        ..Where::default()
    };
    let (_, agreed) = go_agreed(&fake, &at, true, (false, true))
        .await
        .expect("started");
    assert!(agreed.has(LineKind::Grpc));
    assert_eq!(
        fake.line_asked.borrow().len(),
        1,
        "--yes without --new-server"
    );
    assert_eq!(fake.lines_kept(), [("grpc".to_owned(), true)]);
    // There too, a start that went through before keeps the lines
    // asked, to be asked when they are started.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    fake.went_through_before = true;
    go(&fake, &at, false, (false, true)).await.expect("started");
    assert!(fake.line_asked.borrow().is_empty());
    assert_eq!(fake.lines_kept(), [("grpc".to_owned(), false)]);
    // And one an earlier run agreed to is asked again there, before
    // the server is bought, said so first; this run's yes agreed to it.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    fake.owe(LineKind::Shreds);
    let _ = crate::node::common::heard::take_printed();
    let (_, agreed) = go_agreed(&fake, &Where::default(), false, (false, true))
        .await
        .expect("started");
    assert_eq!(fake.line_asked.borrow().len(), 1);
    assert!(agreed.has(LineKind::Shreds));
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(printed.contains("agreed to on an earlier run"), "{printed}");
    assert_eq!(*fake.ready_lines.borrow(), [vec![LineKind::Shreds]]);
    // A no there: nothing bought, the line kept here let go.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    fake.owe(LineKind::Shreds);
    fake.line_yes.borrow_mut().push(false);
    let e = go(&fake, &Where::default(), false, (false, true))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert!(fake.sent.borrow().is_empty());
    assert!(fake.lines_kept().is_empty());
}

#[tokio::test]
async fn the_first_step_says_which_lines_the_deploy_starts_and_whether_yes_says_them() {
    let grpc = vec![(LineKind::Grpc, None)];
    // A first deploy: none named, those its yes agreed to, its --yes.
    for yes in [false, true] {
        let dir = tempfile::tempdir().expect("a directory");
        let fake = Fake::new(&dir, TOML);
        let at = Where {
            lines: grpc.clone(),
            ..new_server_at(None)
        };
        let next = go_next(&fake, &at, yes, (false, true))
            .await
            .expect("started");
        let lines = next.lines.expect("lines started");
        assert!(lines.named.is_empty());
        assert!(lines.agreed.has(LineKind::Grpc));
        assert_eq!(lines.yes, yes);
    }
    // A run again, the record naming nothing: --yes says the line
    // prices only with --new-server.
    for (new_vps, yes, says) in [
        (false, true, false),
        (true, true, true),
        (true, false, false),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let mut fake = Fake::new(&dir, &kept_toml());
        fake.record = Some(empty_record());
        let at = Where {
            lines: grpc.clone(),
            new_vps,
            ..Where::default()
        };
        let next = go_next(&fake, &at, yes, (false, true))
            .await
            .expect("started");
        let lines = next.lines.expect("lines started");
        assert!(lines.agreed.has(LineKind::Grpc), "{new_vps} {yes}");
        assert_eq!(lines.yes, says, "{new_vps} {yes}");
    }
    // Owed: the lines named, none agreed in this run, --yes saying none.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    let at = Where {
        lines: grpc.clone(),
        ..Where::default()
    };
    let next = go_next(&fake, &at, true, (false, true))
        .await
        .expect("owed");
    assert_eq!(next.first, First::Owed);
    let lines = next.lines.expect("lines started");
    assert_eq!(lines.named, grpc);
    assert_eq!(lines.agreed, Agreed::default());
    assert!(!lines.yes);
    // As before, or a server picked: none.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.picked = Picked::Server(100_001);
    let next = go_next(&fake, &Where::default(), false, (false, true))
        .await
        .expect("picked");
    assert_eq!(next, Next::without_lines(First::Picked(100_001)));
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    let next = go_next(&fake, &Where::default(), false, (false, true))
        .await
        .expect("as before");
    assert_eq!(next, Next::without_lines(First::AsBefore));
}

#[tokio::test]
async fn a_line_start_kept_from_an_earlier_environment_refuses_before_anything() {
    for kept_toml_first in [false, true] {
        let dir = tempfile::tempdir().expect("a directory");
        let mut fake = if kept_toml_first {
            let mut fake = Fake::new(&dir, &kept_toml());
            fake.record = Some(empty_record());
            fake
        } else {
            Fake::new(&dir, TOML)
        };
        fake.plans_offered = true;
        let text = r#"{"starts": {"PIN grpc": {"product_id": "prod_grpc_1", "name": "Geyser gRPC Shared",
                "price": "0.1250", "agreed": true, "key": "ffffffffffffffffffffffffffffffff",
                "ip": "198.51.100.7", "resend": true, "start": "5d1e2f3a-4b5c-4d6e-8f70-819a2b3c4d5e"}}}"#
                .replace("PIN", &kept::pin_key("user-100001", "bot", "prod"));
        std::fs::write(&fake.store, text).expect("kept");
        let e = go(&fake, &new_server_at(None), false, (false, true))
            .await
            .expect_err("refused");
        assert!(
            e.message.contains("from an earlier environment or server")
                && e.message.contains("5d1e2f3a-4b5c-4d6e-8f70-819a2b3c4d5e"),
            "{}",
            e.message
        );
        assert!(
            e.hint
                .as_deref()
                .is_some_and(|h| h.contains("ERPC support")),
            "{e:?}"
        );
        assert!(fake.sent.borrow().is_empty() && fake.sizes.borrow().is_empty());
        assert!(!fake.calls.borrow().contains(&"start"));
    }
}

#[tokio::test]
async fn a_server_start_kept_to_send_again_goes_whatever_the_stock_lists() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    fake.plan_cores = Some(2);
    fake.free = Some(vec![(4, "amsterdam")]);
    fake.kept_server_start = true;
    let at = Where {
        plan: Some("prod_vps_2".to_owned()),
        region: Some("amsterdam".to_owned()),
        ..Where::default()
    };
    go(&fake, &at, false, (false, true)).await.expect("started");
    assert_eq!(*fake.sizes.borrow(), [(Some(2), "amsterdam".to_owned())]);
    assert!(!fake.calls.borrow().contains(&"stock"));
}

#[test]
fn what_is_offered_in_place_of_a_plan_goes_bigger_there_then_nearest_first() {
    let free = [
        (8, "amsterdam"),
        (4, "amsterdam"),
        (2, "tokyo"),
        (2, "frankfurt"),
        (2, "london"),
        (1, "amsterdam"),
    ];
    let (named, others) = offered(2, ("amsterdam", "amsterdam"), Some(&free));
    assert!(!named);
    assert_eq!(
        others,
        [
            (4, "amsterdam"),
            (8, "amsterdam"),
            (2, "london"),
            (2, "frankfurt"),
            (2, "tokyo")
        ]
    );
    // This machine's region first, when it is not the one asked.
    let (_, others) = offered(2, ("amsterdam", "tokyo"), Some(&free));
    assert_eq!(others[2], (2, "tokyo"));
    let (named, others) = offered(2, ("london", "amsterdam"), Some(&free));
    assert!(named);
    assert!(!others.contains(&(2, "london")));
    // Not read: the size named is taken to be free.
    assert_eq!(offered(2, ("london", "london"), None), (true, Vec::new()));
}

#[tokio::test]
async fn a_wallet_apps_first_deploy_goes_the_account_way_too() {
    let dir = tempfile::tempdir().expect("a directory");
    let toml = format!(
        "{TOML}\n[wallet]\nsource = \"keychain:erpc-worker/bot.wallet\"\n\
             pubkey = \"7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\"\n"
    );
    let fake = Fake::new(&dir, &toml);
    let _ = crate::node::common::heard::take_printed();
    let first = go(&fake, &new_server_at(None), true, (false, true))
        .await
        .expect("started");
    assert_eq!(first, First::Started);
    assert_eq!(*fake.calls.borrow(), ["ready", "sign_in", "owing", "start"]);
    assert!(fake.kept_there());
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(!printed.contains("as before"), "{printed}");
    // Under --json, or with nobody at a terminal, it is refused first,
    // as any first deploy the account way is.
    let fake = Fake::new(&dir, &toml);
    let e = go(&fake, &new_server_at(None), true, (true, true))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert!(fake.calls.borrow().is_empty());
}

#[tokio::test]
async fn a_server_picked_at_the_terminal_is_deployed_to_as_before_and_nothing_is_written() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.picked = Picked::Server(100_001);
    let first = go(&fake, &Where::default(), false, (false, true))
        .await
        .expect("picked");
    assert_eq!(first, First::Picked(100_001));
    assert_eq!(*fake.calls.borrow(), ["ready", "sign_in", "pick"]);
    assert!(!fake.kept_there());
    assert_eq!(std::fs::read_to_string(&fake.path).expect("read"), TOML);
    // A new one picked: started in the account.
    let mut fake = Fake::new(&dir, TOML);
    fake.picked = Picked::New;
    let first = go(&fake, &Where::default(), false, (false, true))
        .await
        .expect("started");
    assert_eq!(first, First::Started);
    assert_eq!(
        *fake.calls.borrow(),
        ["ready", "sign_in", "pick", "owing", "start"]
    );
    assert!(fake.kept_there());
}

#[tokio::test]
async fn a_start_that_went_through_before_this_run_still_writes_account_true() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.went_through_before = true;
    let first = go(&fake, &new_server_at(None), false, (false, true))
        .await
        .expect("done before");
    assert_eq!(first, First::Started);
    assert!(fake.sent.borrow().is_empty(), "nothing sent, nothing asked");
    assert!(fake.kept_there(), "erpc.toml says so all the same");
}

#[tokio::test]
async fn a_no_to_the_price_leaves_erpc_toml_as_it_was() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.says_yes = false;
    let e = go(&fake, &new_server_at(None), false, (false, true))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert!(e.hint.is_none(), "{:?}", e.hint);
    assert_eq!(std::fs::read_to_string(&fake.path).expect("read"), TOML);
}

#[tokio::test]
async fn a_stop_after_account_true_is_written_says_the_deploy_goes_on_from_there() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, TOML);
    fake.fails_after_yes = true;
    let e = go(&fake, &new_server_at(None), true, (false, true))
        .await
        .expect_err("stopped");
    assert!(fake.kept_there());
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("`erpc worker deploy --env prod") && hint.contains("goes on"),
        "{hint}"
    );
}

#[tokio::test]
async fn each_refusal_before_anything_reaches_nothing_and_writes_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    // Nobody at a terminal, or --json: the first login needs one.
    for (json, terminal) in [(true, true), (false, false), (true, false)] {
        let fake = Fake::new(&dir, TOML);
        let e = go(&fake, &new_server_at(None), true, (json, terminal))
            .await
            .expect_err("refused");
        assert_eq!(e.code, Code::NeedsTerminal);
        assert!(e.message.contains("nothing was started"), "{}", e.message);
        assert!(fake.calls.borrow().is_empty(), "{:?}", fake.calls.borrow());
        assert!(!fake.kept_there());
    }
    // A region the account does not name.
    let fake = Fake::new(&dir, TOML);
    let e = go(&fake, &new_server_at(Some("mars")), true, (false, true))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::Usage);
    assert!(fake.calls.borrow().is_empty(), "{:?}", fake.calls.borrow());
    // More settings than the account keeps the names of.
    let many = (0..=crate::worker::deploy_account::NAMES_MAX).fold(String::new(), |mut vars, i| {
        use std::fmt::Write as _;
        let _ = writeln!(vars, "V{i} = \"x\"");
        vars
    });
    let fake = Fake::new(&dir, &format!("{TOML}\n[vars]\n{many}"));
    let e = go(&fake, &new_server_at(None), true, (false, true))
        .await
        .expect_err("refused");
    assert!(e.message.contains("128"), "{}", e.message);
    assert_eq!(*fake.calls.borrow(), ["ready"]);
    assert!(!fake.kept_there());
    // At the picker: a server of the account picked is deployed to as
    // before, and a new one is refused before it is started.
    let mut fake = Fake::new(&dir, &format!("{TOML}\n[vars]\n{many}"));
    fake.picked = Picked::Server(100_001);
    let first = go(&fake, &Where::default(), true, (false, true))
        .await
        .expect("picked");
    assert_eq!(first, First::Picked(100_001));
    let fake = Fake::new(&dir, &format!("{TOML}\n[vars]\n{many}"));
    let e = go(&fake, &Where::default(), true, (false, true))
        .await
        .expect_err("refused");
    assert!(e.message.contains("128"), "{}", e.message);
    assert_eq!(*fake.calls.borrow(), ["ready", "sign_in", "pick"]);
    assert!(!fake.kept_there());
}

#[tokio::test]
async fn what_the_account_does_not_take_yet_reaches_nothing_and_goes_as_before() {
    let dir = tempfile::tempdir().expect("a directory");
    let fake = Fake::new(&dir, TOML);
    let lines = Where {
        lines: vec![(LineKind::Udp, None)],
        ..new_server_at(None)
    };
    let first = go(&fake, &lines, true, (true, false))
        .await
        .expect("as before");
    assert_eq!(first, First::AsBefore);
    assert!(fake.calls.borrow().is_empty());
    assert!(!fake.kept_there());
    // At a terminal too, with a line taken off the record alone.
    let forget = Where {
        forget_lines: vec!["200002".to_owned()],
        ..new_server_at(None)
    };
    let first = go(&fake, &forget, true, (false, true))
        .await
        .expect("as before");
    assert_eq!(first, First::AsBefore);
    assert!(fake.calls.borrow().is_empty());
    assert!(!fake.kept_there());
}

#[test]
fn a_deploy_that_started_its_server_is_never_read_as_one_with_none() {
    let app = App::at("apps/bot", "prod");
    let e = held_after(true, None::<()>, &app).expect_err("refused");
    assert!(
        e.message.contains("kept in the ERPC account"),
        "{}",
        e.message
    );
    assert_eq!(
        held_after(false, None::<()>, &app).expect("as before"),
        None
    );
    assert_eq!(held_after(true, Some(7), &app).expect("kept"), Some(7));
}

fn kept_toml() -> String {
    format!("{TOML}\n[env.prod]\naccount = true\n")
}

#[allow(
    clippy::too_many_lines,
    reason = "each way a run that stopped is run again, one after another"
)]
#[tokio::test]
async fn a_run_that_stopped_is_resumed_only_while_the_account_names_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    // A record naming nothing, as a first deploy that stopped leaves
    // it: started, the price asked unless --new-server came with --yes.
    for (new_vps, yes, said) in [
        (false, true, false),
        (true, true, true),
        (true, false, false),
    ] {
        let mut fake = Fake::new(&dir, &kept_toml());
        fake.record = Some(empty_record());
        let at = Where {
            new_vps,
            ..Where::default()
        };
        let first = go(&fake, &at, yes, (false, true)).await.expect("started");
        assert_eq!(first, First::Started);
        assert_eq!(
            *fake.calls.borrow(),
            ["sign_in", "record", "owing", "ready", "start"]
        );
        assert_eq!(fake.sent.borrow()[0].2, said, "{new_vps} {yes}");
    }
    // No record at all: another account's, or deleted. Refused as
    // before, nothing asked or started, unless --new-server asks for a
    // new server in the account signed in to.
    let fake = Fake::new(&dir, &kept_toml());
    let e = go(&fake, &Where::default(), true, (false, true))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::Failed);
    assert!(
        e.message
            .contains("the ERPC account you are signed in to has no record"),
        "{}",
        e.message
    );
    assert!(
        e.hint.unwrap_or_default().contains("erpc login"),
        "the account it was made in"
    );
    assert_eq!(*fake.calls.borrow(), ["sign_in", "record"]);
    for (yes, said) in [(true, true), (false, false)] {
        let fake = Fake::new(&dir, &kept_toml());
        let first = go(&fake, &new_server_at(None), yes, (false, true))
            .await
            .expect("started");
        assert_eq!(first, First::Started);
        assert_eq!(fake.sent.borrow()[0].2, said);
    }
    // More settings than the account keeps the names of: refused before
    // the start.
    let many = (0..=crate::worker::deploy_account::NAMES_MAX).fold(String::new(), |mut vars, i| {
        use std::fmt::Write as _;
        let _ = writeln!(vars, "V{i} = \"x\"");
        vars
    });
    let mut fake = Fake::new(&dir, &format!("{}\n[vars]\n{many}", kept_toml()));
    fake.record = Some(empty_record());
    let e = go(&fake, &new_server_at(None), true, (false, true))
        .await
        .expect_err("refused");
    assert!(e.message.contains("128"), "{}", e.message);
    assert_eq!(
        *fake.calls.borrow(),
        ["sign_in", "record", "owing", "ready"]
    );
    // A record that names a server: deployed to as before, nothing
    // started.
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    let first = go(&fake, &new_server_at(None), true, (false, true))
        .await
        .expect("as before");
    assert_eq!(first, First::AsBefore);
    assert_eq!(*fake.calls.borrow(), ["sign_in", "record"]);
    // Nobody at a terminal: refused, nothing started.
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(empty_record());
    let e = go(&fake, &Where::default(), true, (true, true))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert_eq!(*fake.calls.borrow(), ["sign_in", "record"]);
    // What a deploy there does not take: as before, unread.
    let fake = Fake::new(&dir, &kept_toml());
    let lines = Where {
        lines: vec![(LineKind::Udp, None)],
        ..Where::default()
    };
    let first = go(&fake, &lines, true, (false, true))
        .await
        .expect("as before");
    assert_eq!(first, First::AsBefore);
    assert!(fake.calls.borrow().is_empty());
}

#[tokio::test]
async fn a_line_owed_is_not_started_while_the_deploy_would_be_refused_for_the_records_lines() {
    // A server and no deploy (an environment moved in, say), and a
    // line on its record the deploy that follows refuses: no line is
    // owed, and nothing is kept here to start, so none is bought.
    let line = |kind: &str, state: &str, endpoint: &str| {
        serde_json::from_value::<erpc_api::worker::Line>(serde_json::json!({
                "id": "5e3a9c71-2b8d-4f60-a1e7-3c9d0b4f8a26", "kind": kind, "hourly": true,
                "pending": false, "state": state, "endpoint": endpoint,
                "sources": ["198.51.100.20"] }))
        .expect("a line")
    };
    let grpc = Where {
        lines: vec![(LineKind::Grpc, None)],
        ..Where::default()
    };
    let shreds = ["http", "shreds.example.net"].join("://");
    for (lines, said) in [
        // UDP Forwarding sending elsewhere than the server.
        (
            vec![line("udp", "active", "198.51.100.66:10001")],
            "198.51.100.66:10001",
        ),
        // On run.port (3000 in this erpc.toml).
        (
            vec![line("udp", "active", "203.0.113.10:3000")],
            "the app's own port",
        ),
        // Two of them.
        (
            vec![
                line("udp", "active", "203.0.113.10:10001"),
                line("udp", "active", "203.0.113.10:10002"),
            ],
            "two udp lines",
        ),
        // A line not active.
        (
            vec![line("shreds", "maintenance", &shreds)],
            "in state maintenance",
        ),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let mut fake = Fake::new(&dir, &kept_toml());
        let mut record = record_with_server();
        record.facts.host = Some("203.0.113.10".to_owned());
        record.servers[0].state = erpc_api::worker::State::Active;
        record.lines = lines;
        fake.record = Some(record);
        let e = go(&fake, &grpc, true, (false, true))
            .await
            .expect_err("refused");
        assert!(
            e.message.contains(said) && e.message.contains("nothing was deployed"),
            "{said}: {}",
            e.message
        );
        assert!(fake.lines_kept().is_empty(), "{said}");
        assert!(fake.sent.borrow().is_empty(), "{said}");
    }
    // A server whose first login is still to come: its address is on
    // its row, and the facts get it from that login, which the deploy
    // reads. A line sending there is owed; one sending elsewhere is
    // refused, naming both addresses; nothing is written to the record.
    for (endpoint, owed) in [("203.0.113.10:10001", true), ("198.51.100.66:10001", false)] {
        let dir = tempfile::tempdir().expect("a directory");
        let mut fake = Fake::new(&dir, &kept_toml());
        let mut record = record_with_server();
        assert_eq!(record.facts.host, None);
        record.servers[0].state = erpc_api::worker::State::Active;
        record.servers[0].address = Some("203.0.113.10".to_owned());
        record.lines = vec![line("udp", "active", endpoint)];
        fake.record = Some(record.clone());
        let got = go(&fake, &grpc, true, (false, true)).await;
        if owed {
            assert_eq!(got.expect("owed"), First::Owed);
            assert_eq!(fake.lines_kept(), [("grpc".to_owned(), false)]);
        } else {
            let e = got.expect_err("refused");
            assert!(
                e.message.contains(endpoint) && e.message.contains("at 203.0.113.10"),
                "{}",
                e.message
            );
            assert!(fake.lines_kept().is_empty());
        }
        assert_eq!(fake.record, Some(record));
    }
    // A line the deploy hands over: owed, as before.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    let mut record = record_with_server();
    record.facts.host = Some("203.0.113.10".to_owned());
    record.lines = vec![line("udp", "active", "203.0.113.10:10001")];
    fake.record = Some(record);
    assert_eq!(
        go(&fake, &grpc, true, (false, true)).await.expect("owed"),
        First::Owed
    );
    assert_eq!(fake.lines_kept(), [("grpc".to_owned(), false)]);
}

#[allow(
    clippy::too_many_lines,
    reason = "each way a line is owed, or not, one after another"
)]
#[tokio::test]
async fn a_line_asked_or_kept_here_before_the_first_deploy_is_owed_once_the_deploy_is_checked() {
    let dir = tempfile::tempdir().expect("a directory");
    let grpc = Where {
        lines: vec![(LineKind::Grpc, None)],
        ..Where::default()
    };
    // Asked of one whose server was started and never deployed to:
    // owed, once what refuses the deploy is checked, and kept here, to
    // be asked when it is started.
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    let first = go(&fake, &grpc, true, (false, true)).await.expect("owed");
    assert_eq!(first, First::Owed);
    assert_eq!(
        *fake.calls.borrow(),
        ["sign_in", "record", "kept_kinds", "owing", "ready"]
    );
    assert_eq!(fake.lines_kept(), [("grpc".to_owned(), false)]);
    // Refused first with nobody at a terminal, nothing kept.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    let e = go(&fake, &grpc, true, (true, true))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert!(fake.lines_kept().is_empty());
    // Kept here by an earlier run, nothing on the command line: owed,
    // as the plain deploy a stop names goes on.
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    fake.owe(LineKind::Grpc);
    let (first, agreed) = go_agreed(&fake, &Where::default(), false, (false, true))
        .await
        .expect("owed");
    assert_eq!(first, First::Owed);
    // Agreed to on an earlier run, not this one: asked when started.
    assert_eq!(agreed, Agreed::default());
    assert_eq!(fake.lines_kept(), [("grpc".to_owned(), true)]);
    // The deploy's checks see the line kept here as one asked: a
    // setting it gives does not refuse the deploy.
    assert_eq!(*fake.ready_lines.borrow(), [vec![LineKind::Grpc]]);
    // Neither asked nor kept here: as before, under --json too, with
    // nothing read but what is kept here.
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    let first = go(&fake, &Where::default(), false, (false, true))
        .await
        .expect("as before");
    assert_eq!(first, First::AsBefore);
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(record_with_server());
    let first = go(&fake, &Where::default(), false, (true, false))
        .await
        .expect("as before");
    assert_eq!(first, First::AsBefore);
    assert_eq!(*fake.calls.borrow(), ["sign_in", "record", "kept_kinds"]);
    // Kept here, under --json: refused before the catalogue is read or
    // anything kept here is changed.
    let json_dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&json_dir, &kept_toml());
    fake.record = Some(record_with_server());
    fake.owe(LineKind::Grpc);
    let e = go(&fake, &Where::default(), false, (true, false))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert!(
        e.message.contains("with its ERPC Worker and no deploy yet")
            && e.message.contains("asked at a terminal only")
            && !e.message.contains("names no ERPC Worker"),
        "{}",
        e.message
    );
    assert!(!fake.calls.borrow().contains(&"owing"));
    // Only a start kept that bought a line not on the record: nothing
    // to ask, so not refused for want of a terminal; the deploy goes on
    // past it as at one.
    let mismatch_dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&mismatch_dir, &kept_toml());
    fake.record = Some(record_with_server());
    let text =
        r#"{"starts": {"PIN grpc": {"product_id": "prod_grpc_1", "name": "Geyser gRPC Shared",
            "price": "0.1250", "agreed": true, "key": "ffffffffffffffffffffffffffffffff",
            "ip": "203.0.113.10", "start": "5d1e2f3a-4b5c-4d6e-8f70-819a2b3c4d5e",
            "unsettled": "start_mismatch"}}}"#
            .replace("PIN", &kept::pin_key("user-100001", "bot", "prod"));
    std::fs::write(&fake.store, &text).expect("kept");
    let next = go_next(&fake, &Where::default(), false, (true, false))
        .await
        .expect("owed");
    assert_eq!(next.first, First::Owed);
    assert!(next.lines.is_some_and(|l| !l.yes));
    // With a line to ask beside that start, the only one kept: refused
    // as before.
    let lines = Where {
        lines: vec![(LineKind::Shreds, None)],
        ..Where::default()
    };
    let e = go(&fake, &lines, false, (true, false))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    // A start kept under a key that is to be asked (sent again here):
    // refused, before the catalogue is read.
    let resend_dir = tempfile::tempdir().expect("a directory");
    let mut resend = Fake::new(&resend_dir, &kept_toml());
    resend.record = Some(record_with_server());
    let text =
        r#"{"starts": {"PIN grpc": {"product_id": "prod_grpc_1", "name": "Geyser gRPC Shared",
            "price": "0.1250", "agreed": true, "key": "ffffffffffffffffffffffffffffffff",
            "ip": "203.0.113.10", "resend": true}}}"#
            .replace("PIN", &kept::pin_key("user-100001", "bot", "prod"));
    std::fs::write(&resend.store, &text).expect("kept");
    let e = go(&resend, &Where::default(), false, (true, false))
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert!(
        e.message.contains("asked at a terminal only"),
        "{}",
        e.message
    );
    assert!(!resend.calls.borrow().contains(&"owing"));
    // With anything else for a server (--new-server, --region,
    // --plan), on a record with no server, or once deployed to: as
    // before, refused by the deploy that follows.
    let mut deployed = record_with_server();
    deployed.deployed = Some(erpc_api::worker::Deployed::new(
        "r1",
        "2026-11-27T00:00:00Z",
    ));
    let mut address_only = empty_record();
    address_only.facts.host = Some("203.0.113.10".to_owned());
    for (at, record) in [
        (
            Where {
                new_vps: true,
                ..grpc.clone()
            },
            record_with_server(),
        ),
        (
            Where {
                region: Some("tokyo".to_owned()),
                ..grpc.clone()
            },
            record_with_server(),
        ),
        (
            Where {
                plan: Some("prod_vps_2".to_owned()),
                ..grpc.clone()
            },
            record_with_server(),
        ),
        (grpc.clone(), address_only),
        (grpc.clone(), deployed),
    ] {
        let mut fake = Fake::new(&dir, &kept_toml());
        fake.record = Some(record);
        let first = go(&fake, &at, true, (false, true))
            .await
            .expect("as before");
        assert_eq!(first, First::AsBefore, "{at:?}");
        assert!(fake.lines_kept().is_empty());
    }
    // One moved in, never deployed to: owed the same.
    let mut moved = record_with_server();
    moved.servers[0].hourly = false;
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(moved);
    let first = go(&fake, &grpc, true, (false, true)).await.expect("owed");
    assert_eq!(first, First::Owed);
    // What refuses the deploy refuses before a line is owed: more
    // settings than the account keeps, a server coming in.
    let many = (0..=crate::worker::deploy_account::NAMES_MAX).fold(String::new(), |mut vars, i| {
        use std::fmt::Write as _;
        let _ = writeln!(vars, "V{i} = \"x\"");
        vars
    });
    let dir = tempfile::tempdir().expect("a directory");
    let mut fake = Fake::new(&dir, &format!("{}\n[vars]\n{many}", kept_toml()));
    fake.record = Some(record_with_server());
    let e = go(&fake, &grpc, true, (false, true))
        .await
        .expect_err("refused");
    assert!(e.message.contains("128"), "{}", e.message);
    assert!(fake.lines_kept().is_empty());
    let mut coming = record_with_server();
    coming.servers[0].slot = erpc_api::worker::Slot::Outgoing;
    let mut fake = Fake::new(&dir, &kept_toml());
    fake.record = Some(coming);
    let e = go(&fake, &grpc, true, (false, true))
        .await
        .expect_err("refused");
    assert!(e.message.contains("going out"), "{}", e.message);
    assert!(fake.lines_kept().is_empty());
}

fn empty_record() -> EnvDetail {
    let mut record = record_with_server();
    record.servers.clear();
    record
}

fn record_with_server() -> EnvDetail {
    serde_json::from_value(serde_json::json!({
        "name": "prod", "revision": 1, "factsFormat": 2,
        "facts": { "desiredCores": null, "host": null, "sshUser": null,
            "sshPort": null, "hostKey": null,
            "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {},
            "backup": null },
        "servers": [{ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60",
            "slot": "active", "cores": 1, "memoryGb": 2, "region": "amsterdam",
            "hourly": true, "appRunning": false, "state": "provisioning" }],
        "desiredCores": null, "activeCores": null, "coreOptions": [], "lines": [],
        "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
        "updatedAt": "2026-11-24T12:00:00.000Z"
    }))
    .expect("an environment")
}

fn fresh() -> Where {
    Where::default()
}

#[test]
fn a_new_server_for_an_environment_with_nothing_yet_goes_to_the_account() {
    let new = Where {
        new_vps: true,
        ..fresh()
    };
    let at_terminal = (false, true);
    // No table, or an empty one: --new-server, or the picker.
    for env in [None, Some(Env::default())] {
        assert_eq!(
            way(env.as_ref(), &new, at_terminal),
            Way::New { asked: true }
        );
        assert_eq!(
            way(env.as_ref(), &fresh(), at_terminal),
            Way::New { asked: false }
        );
    }
    // --region goes with it.
    let tokyo = Where {
        region: Some("tokyo".to_owned()),
        ..new.clone()
    };
    assert_eq!(way(None, &tokyo, at_terminal), Way::New { asked: true });
}

#[test]
fn what_names_where_it_goes_or_is_kept_goes_as_before() {
    let at_terminal = (false, true);
    let named = [
        Where {
            host: Some("203.0.113.7".to_owned()),
            ..fresh()
        },
        Where {
            vps: Some(100_001),
            ..fresh()
        },
        Where {
            inline: true,
            new_vps: true,
            ..fresh()
        },
        Where {
            vault: Some("v".to_owned()),
            new_vps: true,
            ..fresh()
        },
    ];
    for at in &named {
        assert_eq!(way(None, at, at_terminal), Way::AsBefore, "{at:?}");
    }
    // Anything in the table: a server, an address, a start on record,
    // a 1Password item, a firewall list.
    let mut with_lists = Env::default();
    with_lists.firewall.app_allow =
        vec![erpc_worker::net::Cidr::parse_any("203.0.113.0/24").expect("a network")];
    let tables = [
        Env {
            host: Some("203.0.113.7".to_owned()),
            ..Env::default()
        },
        Env {
            inventory: Some(erpc_worker::manifest::Inventory {
                vault: "v".to_owned(),
            }),
            ..Env::default()
        },
        with_lists,
    ];
    let new = Where {
        new_vps: true,
        ..fresh()
    };
    for env in &tables {
        assert_eq!(way(Some(env), &new, at_terminal), Way::AsBefore);
    }
    // Nobody to pick and nothing asked for: refused as before.
    assert_eq!(way(None, &fresh(), (false, false)), Way::AsBefore);
}

#[test]
fn what_the_account_does_not_take_yet_goes_as_before_and_is_said() {
    let new = || Where {
        new_vps: true,
        ..fresh()
    };
    let at_terminal = (false, true);
    // A gRPC, Shreds or Unlimited RPC line goes the account way, at a
    // terminal only.
    for kind in [LineKind::Grpc, LineKind::Shreds, LineKind::Unlimited] {
        let line = Where {
            lines: vec![(kind, None)],
            ..new()
        };
        assert_eq!(way(None, &line, at_terminal), Way::New { asked: true });
        assert_eq!(way(None, &line, (true, false)), Way::NeedsTerminal);
    }
    // A UDP Forwarding line, or one of its options, goes as before.
    let lines = Where {
        lines: vec![(LineKind::Grpc, None), (LineKind::Udp, None)],
        ..new()
    };
    assert_eq!(way(None, &lines, at_terminal), Way::Said(Why::Lines));
    // Without a terminal too: as before, where --yes answers all.
    assert_eq!(way(None, &lines, (true, false)), Way::Said(Why::Lines));
    for udp in [
        Where {
            udp_port: Some(10_001),
            ..new()
        },
        Where {
            udp_region: Some("tokyo".to_owned()),
            ..new()
        },
        Where {
            udp_any_source: true,
            ..new()
        },
    ] {
        assert_eq!(way(None, &udp, at_terminal), Way::Said(Why::Lines));
    }
    // A line taken off the record is a line asked about too.
    let forget = Where {
        forget_lines: vec!["200002".to_owned()],
        ..new()
    };
    assert_eq!(way(None, &forget, at_terminal), Way::Said(Why::Lines));
    let plan = Where {
        plan: Some("vps-1".to_owned()),
        ..new()
    };
    // --plan goes the account way, at a terminal only.
    assert_eq!(way(None, &plan, at_terminal), Way::New { asked: true });
    assert_eq!(way(None, &plan, (true, false)), Way::NeedsTerminal);
    assert!(why_said(Why::Lines).contains("UDP Forwarding line"));
}

#[test]
fn a_new_server_with_nobody_at_a_terminal_or_under_json_is_refused_first() {
    let new = Where {
        new_vps: true,
        ..fresh()
    };
    for (json, terminal) in [(true, true), (false, false), (true, false)] {
        assert_eq!(
            way(None, &new, (json, terminal)),
            Way::NeedsTerminal,
            "{json} {terminal}"
        );
    }
    // The picker under --json too.
    assert_eq!(way(None, &fresh(), (true, true)), Way::NeedsTerminal);
}

#[test]
fn an_environment_kept_in_the_account_is_resumed_whatever_is_asked() {
    let kept = crate::worker::EnvRecord::kept_in_account();
    for at in [
        fresh(),
        Where {
            new_vps: true,
            ..fresh()
        },
    ] {
        for (json, terminal) in [(false, true), (true, false)] {
            assert_eq!(way(Some(&kept), &at, (json, terminal)), Way::Resume);
        }
    }
}

#[test]
fn what_a_started_deploy_goes_on_with_is_taken_by_the_deploy_to_the_account() {
    let app = App::at("apps/bot", "prod");
    let kept = crate::worker::EnvRecord::kept_in_account();
    // Every command line a first deploy starts a server for, or a run
    // that stopped goes on from, with what else it may carry.
    let asked = [
        Where::default(),
        Where {
            new_vps: true,
            ..Where::default()
        },
        Where {
            new_vps: true,
            region: Some("tokyo".to_owned()),
            ..Where::default()
        },
        Where {
            region: Some("tokyo".to_owned()),
            upto: crate::worker::deploy::Upto::Prepared,
            ..Where::default()
        },
        Where {
            plan: Some("prod_vps_2".to_owned()),
            lines: vec![(LineKind::Grpc, None)],
            ..Where::default()
        },
    ];
    for at in asked {
        let routed = [
            way(None, &at, (false, true)),
            way(Some(&kept), &at, (false, true)),
        ];
        assert!(
            matches!(routed, [Way::New { .. }, Way::Resume]),
            "{at:?}: {routed:?}"
        );
        let mut after = at.clone();
        after_started(&mut after);
        assert!(
            crate::worker::deploy_account::refuse_options(&after, &app).is_ok(),
            "{at:?}"
        );
        // Not taken as it was, when it asked for a new server, a
        // region, a plan or a line.
        if at.new_vps || at.region.is_some() || at.plan.is_some() || !at.lines.is_empty() {
            assert!(crate::worker::deploy_account::refuse_options(&at, &app).is_err());
        }
    }
}

#[test]
fn only_a_record_that_names_nothing_is_started_for() {
    let record = |servers: serde_json::Value, host: Option<&str>, deployed: bool| {
        let mut value = serde_json::json!({
            "name": "prod", "revision": 1, "factsFormat": 2,
            "facts": { "desiredCores": null, "host": host, "sshUser": null,
                "sshPort": null, "hostKey": null,
                "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {},
                "backup": null },
            "servers": servers, "desiredCores": null, "activeCores": null,
            "coreOptions": [], "lines": [], "refStates": { "backup": null },
            "deployed": null, "deployedApp": null,
            "updatedAt": "2026-11-24T12:00:00.000Z"
        });
        if deployed {
            value["deployed"] =
                serde_json::json!({ "release": "r1", "at": "2026-11-25T08:00:00.000Z" });
        }
        serde_json::from_value::<EnvDetail>(value).expect("an environment")
    };
    let server = serde_json::json!([{ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60",
            "slot": "active", "cores": 1, "memoryGb": 2, "region": "amsterdam",
            "hourly": true, "appRunning": false, "state": "provisioning" }]);
    assert!(!names_something(&record(
        serde_json::json!([]),
        None,
        false
    )));
    assert!(names_something(&record(server, None, false)));
    // An address and no server, or a deploy on record: as `server end`
    // leaves one, which a deploy still refuses as before.
    assert!(names_something(&record(
        serde_json::json!([]),
        Some("203.0.113.7"),
        false
    )));
    assert!(names_something(&record(serde_json::json!([]), None, true)));
}

#[test]
fn the_region_is_one_the_account_names_or_the_nearest() {
    let asked = Where {
        region: Some("tokyo".to_owned()),
        ..fresh()
    };
    assert_eq!(region(&asked).expect("a region"), Region::Asked("tokyo"));
    let odd = Where {
        region: Some("mars".to_owned()),
        ..fresh()
    };
    let e = region(&odd).expect_err("not a region");
    assert_eq!(e.code, Code::Usage);
    assert!(e.message.contains("amsterdam"), "{}", e.message);
    match region(&fresh()).expect("a region") {
        Region::Else(r) => assert!(crate::worker::vps::REGIONS.contains(&r), "{r}"),
        other @ Region::Asked(_) => panic!("{other:?}"),
    }
}

#[test]
fn account_true_is_written_once_and_never_over_a_table_that_holds_something() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("erpc.toml");
    let base = "name = \"bot\"\nchain = \"solana\"\n\n[run]\nport = 3000\n";
    std::fs::write(&path, base).expect("written");
    let app = App::at(dir.path(), "prod");
    keep_in_account(&path, &app, "bot").expect("written");
    let m = Manifest::load(&path).expect("reads");
    assert!(kept::kept_there(&m, "prod"));
    // Again: nothing to do.
    let before = std::fs::read_to_string(&path).expect("read");
    keep_in_account(&path, &app, "bot").expect("as it is");
    assert_eq!(std::fs::read_to_string(&path).expect("read"), before);
    // A table that holds a server since is not written over.
    std::fs::write(
        &path,
        format!("{base}\n[env.prod]\nhost = \"203.0.113.7\"\n"),
    )
    .expect("written");
    let e = keep_in_account(&path, &app, "bot").expect_err("refused");
    assert!(e.message.contains("prod"), "{}", e.message);
    assert!(
        !kept::kept_there(&Manifest::load(&path).expect("reads"), "prod"),
        "left as it was"
    );
}

#[tokio::test]
async fn first_deploy_supports_top_level_and_per_env_access_policies() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("erpc.toml");
    let app = App::at(dir.path(), "prod");

    // 1. Brand-new app with top-level `[access]` and `[env.prod.access]` override,
    //    before `account = true` is written: `way` chooses `Way::New`,
    //    `keep_in_account` writes `account = true` while preserving `[env.prod.access]`,
    //    and after writing `account = true`, `way` chooses `Way::Resume`.
    let with_env_access = "name = \"bot\"\nchain = \"solana\"\n\
            [run]\nport = 3000\nrequires = [\"ANTHROPIC_AUTH_TOKEN\", \"ERPC_API_KEY\"]\n\
            [access]\nai = true\nai_monthly_cap_tokens = 1000000\nrpc = true\n\
            [env.prod.access]\nai_monthly_cap_tokens = 2500000\n";
    std::fs::write(&path, with_env_access).expect("written");
    let m_before = Manifest::load(&path).expect("parses");
    assert_eq!(
        way(m_before.env.get("prod"), &Where::default(), (false, true)),
        Way::New { asked: false }
    );

    let mut fake = Fake::new(&dir, with_env_access);
    fake.free = Some(vec![(2, "vps-2")]);
    let next = first_with(
        &fake,
        &app,
        (&Where::default(), true),
        &m_before,
        (false, true),
    )
    .await
    .expect("first deploy provisions account server for [access] app");
    assert_eq!(next.first, First::Started);

    let m_after = Manifest::load(&path).expect("reloads");
    assert!(kept::kept_there(&m_after, "prod"));
    assert_eq!(
        m_after
            .env
            .get("prod")
            .and_then(|e| e.access.as_ref())
            .and_then(|a| a.ai_monthly_cap_tokens),
        Some(2_500_000),
        "keep_in_account preserved [env.prod.access]"
    );
    assert_eq!(
        way(m_after.env.get("prod"), &Where::default(), (false, true)),
        Way::Resume
    );
    // Calling keep_in_account again on `account = true` + `[env.prod.access]` is a no-op.
    let text_before = std::fs::read_to_string(&path).expect("read");
    keep_in_account(&path, &app, "bot").expect("idempotent with [env.prod.access]");
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text_before);
}

#[test]
fn every_region_this_machine_may_be_near_is_one_the_account_starts_in() {
    let help = crate::cli::i18n::CATALOG
        .get(
            erpc_core::i18n::Lang::En,
            "cli_worker.worker server start --region",
            &[],
        )
        .expect("the help of --region");
    for region in crate::worker::vps::REGIONS {
        assert!(help.contains(region), "{region}: {help}");
    }
    for zone in [
        "Asia/Tokyo",
        "Asia/Hong_Kong",
        "Asia/Dubai",
        "Australia/Sydney",
        "America/New_York",
        "Europe/London",
        "Europe/Amsterdam",
        "Europe/Berlin",
        "Africa/Lagos",
        "Japan",
        "",
        "UTC",
    ] {
        let region = crate::worker::vps::region_for_zone(zone);
        assert!(
            crate::worker::vps::REGIONS.contains(&region),
            "{zone}: {region}"
        );
    }
}
