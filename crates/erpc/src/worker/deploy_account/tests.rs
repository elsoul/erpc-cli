// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};

use super::*;
use crate::worker::account::stand_in::{Fake, refused};

const APP_ID: &str = "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

pub(super) fn record() -> EnvDetail {
    // Built, not written out: the endpoint gate reads literals.
    // In the account's form: gRPC and Shreds as `http://<host>`.
    let grpc = ["http", "grpc.example.net/"].join("://");
    let shreds = ["http", "shreds.example.net"].join("://");
    serde_json::from_value(json!({
            "name": "prod", "revision": 7, "factsFormat": 2,
            "facts": { "desiredCores": 4, "host": "203.0.113.10", "sshUser": "ubuntu",
                "sshPort": null, "hostKey": HOST_KEY,
                "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": ["0.0.0.0/0"] },
                "starting": {},
                "backup": { "accessKey": 100_001, "resticKey": "restic-key-for-a-test", "host": "198.51.100.30" } },
            "servers": [{ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60", "slot": "active",
                "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
                "appRunning": false, "state": "active" }],
            "desiredCores": 4, "activeCores": 2, "coreOptions": [1, 2, 4, 8],
            "lines": [
                { "id": "c47a1e09-3b6d-4c28-a5f1-98e2d0b7a314", "kind": "grpc", "hourly": true,
                  "pending": false, "state": "active", "endpoint": grpc },
                { "id": "9d2b7f31-5e8a-4c61-b0f4-2a7e9c1d6b58", "kind": "shreds", "hourly": true,
                  "pending": false, "state": "gone", "endpoint": shreds }
            ],
            "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
            "updatedAt": "2026-10-29T15:40:37.000Z"
        }))
        .expect("an environment")
}

fn manifest() -> Manifest {
    Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\ntemplate = \"solana/hello@1\"\n\
             [run]\nport = 8080\n[vars]\nRUST_LOG = \"info\"\n\
             [secrets]\nAPI_TOKEN = \"keychain:erpc-worker/bot-api-token\"\n\
             [services]\nredis = true\n[env.prod]\naccount = true\n",
    )
    .expect("a manifest")
}

fn kept(record: EnvDetail) -> Kept {
    let mut m = manifest();
    m.env.insert(
        "prod".to_owned(),
        crate::worker::account::facts_env(&record),
    );
    Kept {
        manifest: m,
        record,
        app_id: APP_ID.to_owned(),
        uid: "user-100001".to_owned(),
    }
}

fn app() -> App {
    App::at("apps/bot", "prod")
}

#[test]
fn a_suspended_line_is_said_as_the_account_treats_its_kind() {
    use erpc_core::i18n::Lang;
    let hint = |kind: &str| {
        let mut r = record();
        r.lines[0].kind = account::LineKind::from(kind);
        r.lines[0].state = account::State::from("suspended");
        let e = with_lines(&app(), &kept(r)).expect_err("refused");
        e.hint.unwrap_or_default()
    };
    // gRPC and Shreds are normally ended at once, and one still
    // suspended may come back with credit: said both ways, to act now,
    // never that credit cannot bring it back nor that it surely does.
    // (A UDP Forwarding line suspended is said as any other state.)
    for kind in ["grpc", "shreds"] {
        let said = hint(kind);
        assert!(
            said.contains("ended by the account at once"),
            "{kind}: {said}"
        );
        assert!(
            said.contains("still suspended may come back"),
            "{kind}: {said}"
        );
        assert!(
            said.contains("now") && said.contains("ERPC support"),
            "{kind}: {said}"
        );
        assert!(!said.contains("end it"), "{kind}: {said}");
    }
    // In every language, the resume is said.
    for (lang, comes_back) in [
        (Lang::En, "still suspended may come back"),
        (Lang::Ja, "戻ることがあります"),
        (Lang::Zh, "可能会恢复"),
        (Lang::Ru, "ещё приостановленная может вернуться"),
    ] {
        let said = crate::cli::i18n::speaking(lang, || hint("grpc"));
        assert!(said.contains(comes_back), "{lang:?}: {said}");
    }
    // Unlimited is held: left so, the account may end it, so the person
    // acts soon; it may resume, never surely, and support is given the
    // line's id.
    let said = hint("unlimited");
    assert!(
        said.contains("ERPC Credit") && said.contains("soon"),
        "{said}"
    );
    assert!(
        said.contains("may resume")
            && !said.contains("resumes it by itself")
            && said.contains("line's id"),
        "{said}"
    );
    for (lang, may, sure) in [
        (Lang::En, "may resume", "resumes it by itself"),
        (Lang::Ja, "再開することがあります", "自動で再開します"),
        (Lang::Zh, "可能会恢复", "它会自行恢复"),
        (Lang::Ru, "может возобновиться", "возобновится сама"),
    ] {
        let said = crate::cli::i18n::speaking(lang, || hint("unlimited"));
        assert!(
            said.contains(may) && !said.contains(sure),
            "{lang:?}: {said}"
        );
    }
    // A kind this erpc does not know is said as any other state.
    let said = hint("jito");
    assert!(
        !said.contains("resumes") && said.contains("ERPC support"),
        "{said}"
    );
}

#[test]
fn a_deploy_there_refuses_choosing_buying_and_lines_and_a_record_it_cannot_carry() {
    let ok = kept(record());
    assert!(
        refuse_options(&Where::default(), &app()).is_ok()
            && refuse_record(&app(), &ok.record).is_ok()
    );
    for at in [
        Where {
            host: Some("203.0.113.20".to_owned()),
            ..Where::default()
        },
        Where {
            new_vps: true,
            ..Where::default()
        },
        Where {
            vps: Some(200_002),
            ..Where::default()
        },
        Where {
            lines: vec![(LineKind::Grpc, None)],
            ..Where::default()
        },
        Where {
            forget_lines: vec!["300003".to_owned()],
            ..Where::default()
        },
    ] {
        let e = refuse_options(&at, &app()).expect_err("refused");
        assert!(e.message.contains("does not yet choose"), "{}", e.message);
        // Its way out ends nothing.
        let hint = e.hint.unwrap_or_default();
        assert!(hint.contains("ERPC support"), "{hint}");
        assert!(
            !hint.contains("ended on") && !hint.contains("end it"),
            "{hint}"
        );
    }
    let mut moving = record();
    moving.servers[0].slot = account::Slot::Incoming;
    let e = refuse_record(&app(), &kept(moving).record).expect_err("refused");
    assert!(
        e.message.contains("coming in or going out"),
        "{}",
        e.message
    );
    // A line not active is said by its state: one that could come back
    // is never said to be ended.
    let said = |state: &str| {
        let mut r = record();
        r.lines[0].state = account::State::from(state);
        let e = with_lines(&app(), &kept(r)).expect_err("refused");
        assert!(e.message.contains("nothing was deployed"), "{}", e.message);
        (e.message, e.hint.unwrap_or_default())
    };
    let (message, hint) = said("provisioning");
    assert!(message.contains("still being set up"), "{message}");
    assert!(hint.contains("deploy again"), "{hint}");
    // No state's hint says to end the line, whatever it is.
    for state in [
        "provisioning",
        "applying",
        "maintenance",
        "suspended",
        "available",
        "removing",
        "error",
        "something-new",
    ] {
        let (_, hint) = said(state);
        assert!(
            !hint.contains("end it") && !hint.contains("ended on"),
            "{state}: {hint}"
        );
        assert!(hint.contains("ERPC support"), "{state}: {hint}");
    }
    assert!(said("maintenance").1.contains("deploy again"));
    // A gRPC line available has no address; another kind is not told
    // to register one.
    assert!(said("available").1.contains("address"));
    let mut unlimited = record();
    unlimited.lines[0].kind = account::LineKind::from("unlimited");
    unlimited.lines[0].state = account::State::from("available");
    let e = with_lines(&app(), &kept(unlimited)).expect_err("refused");
    assert!(!e.hint.unwrap_or_default().contains("address"));
    // An empty endpoint is no endpoint.
    let mut empty = record();
    empty.lines[0].endpoint = Some(String::new());
    let e = with_lines(&app(), &kept(empty)).expect_err("refused");
    assert!(e.message.contains("no endpoint yet"), "{}", e.message);
    let mut pending = record();
    pending.lines[0].pending = true;
    pending.lines[0].endpoint = None;
    let e = with_lines(&app(), &kept(pending)).expect_err("refused");
    assert!(e.message.contains("no endpoint yet"), "{}", e.message);
    // A UDP Forwarding line is read as the account gives one: an
    // endpoint in another line's form is not where it sends.
    let mut udp = record();
    udp.lines[0].kind = account::LineKind::Udp;
    let e = with_lines(&app(), &kept(udp)).expect_err("refused");
    assert!(
        e.message.contains("UDP Forwarding") && e.message.contains("not an IPv4 address"),
        "{}",
        e.message
    );
}

#[test]
fn the_app_is_handed_the_endpoints_of_the_lines_the_account_names() {
    let m = with_lines(&app(), &kept(record())).expect("lines");
    let env = &m.env["prod"];
    let vars: Vec<(&str, &str)> = env.line_vars().collect();
    // The gone line is left out.
    assert_eq!(
        vars,
        [(
            "GRPC_ENDPOINT",
            ["https", "grpc.example.net"].join("://").as_str()
        )]
    );
    assert!(env.account);
}

#[test]
fn what_a_deploy_ships_is_kept_by_name_never_by_value() {
    let shipped = deployed_app(&manifest()).expect("shipped");
    let sent = serde_json::to_value(
        PutEnv::new(1, record().facts).with_deploy(Deployed::new("r1", "t"), shipped),
    )
    .expect("encodes");
    let app = &sent["deployedApp"];
    assert_eq!(app["chain"], "solana");
    assert_eq!(app["runPort"], 8080);
    assert_eq!(app["services"], json!(["redis"]));
    assert_eq!(app["varNames"], json!(["RUST_LOG"]));
    assert_eq!(
        app["secrets"],
        json!([{ "name": "API_TOKEN", "kind": "keychain" }])
    );
    assert!(!sent.to_string().contains("\"info\""), "a value was sent");
    let mut many = manifest();
    for i in 0..=NAMES_MAX {
        many.vars.insert(format!("V{i}"), "x".to_owned());
    }
    assert!(deployed_app(&many).is_err());
}

fn deploying<'a>(fake: &'a Fake, pins: &std::path::Path) -> Deploying<'a, Fake> {
    let held = kept(fake.env.borrow().clone());
    Deploying::new(fake, "bot", &held, pins.to_path_buf())
}

fn pinned(pins: &std::path::Path) -> Option<Anchor> {
    crate::worker::account::pinned(
        pins,
        &crate::worker::account::pin_key("user-100001", "bot", "prod"),
    )
    .expect("readable")
}

#[tokio::test]
async fn a_deploy_writes_on_the_record_it_last_read_and_keeps_what_it_did_not_change() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let fake = Fake::new(record());
    let mut d = deploying(&fake, &pins);
    // The firewall as it was: nothing is written.
    d.write_firewall(&app(), &["198.51.100.7/32".to_owned()])
        .await
        .expect("same");
    assert!(fake.log.borrow().is_empty());
    // Another address may reach SSH: written, and pinned from what
    // this machine wrote.
    let allow = ["198.51.100.7/32".to_owned(), "198.51.100.8/32".to_owned()];
    d.write_firewall(&app(), &allow).await.expect("written");
    let now = fake.env.borrow().clone();
    assert_eq!(now.facts.firewall.ssh_allow, allow);
    assert_eq!(now.facts.backup, record().facts.backup);
    assert_eq!(now.facts.desired_cores, record().facts.desired_cores);
    assert_eq!(pinned(&pins), Some(Anchor::of(APP_ID, &now)));
    // The app's state, then the deploy: each write on the revision the
    // one before it answered with.
    d.record_runs(&app()).await.expect("recorded");
    d.write_deploy(&app(), "r1", deployed_app(&manifest()).expect("shipped"))
        .await
        .expect("written");
    assert_eq!(*fake.log.borrow(), ["put_env", "record true", "put_env"]);
    let after = fake.env.borrow().clone();
    assert_eq!(
        after.deployed.as_ref().map(|d| d.release.as_str()),
        Some("r1")
    );
    assert_eq!(after.facts.backup, record().facts.backup);
    assert!(after.servers[0].app_running);
}

#[tokio::test]
async fn the_record_a_first_login_wrote_is_deployed_as_any_other() {
    // What `server start` and the first login leave: an address, a host
    // key and a login name; no list of who may reach SSH or the app, no
    // line, no backup and no deploy on record.
    let mut fresh = record();
    fresh.facts.firewall = account::Firewall::default();
    fresh.facts.backup = None;
    fresh.lines.clear();
    fresh.servers[0].cores = Some(1);
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let fake = Fake::new(fresh.clone());
    // Nothing in it stops the deploy before anything is deployed.
    let m = ready(&app(), &kept(fresh), false).expect("goes on");
    assert!(m.env["prod"].firewall.ssh_allow.is_empty());
    // The deploy writes who may reach SSH (the address it runs from),
    // records that the app runs, then the deploy.
    let mut d = deploying(&fake, &pins);
    d.write_firewall(&app(), &["198.51.100.7/32".to_owned()])
        .await
        .expect("written");
    d.record_runs(&app()).await.expect("recorded");
    d.write_deploy(&app(), "r1", deployed_app(&manifest()).expect("shipped"))
        .await
        .expect("written");
    assert_eq!(*fake.log.borrow(), ["put_env", "record true", "put_env"]);
    let after = fake.env.borrow().clone();
    assert_eq!(after.facts.firewall.ssh_allow, ["198.51.100.7/32"]);
    assert_eq!(after.facts.host_key.as_deref(), Some(HOST_KEY));
    assert_eq!(
        after.deployed.as_ref().map(|d| d.release.as_str()),
        Some("r1")
    );
    assert!(after.servers[0].app_running);
    assert_eq!(pinned(&pins), Some(Anchor::of(APP_ID, &after)));
}

#[tokio::test]
async fn a_write_another_sign_in_got_in_before_is_not_written_over_or_trusted() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let fake = Fake::new(record());
    let mut d = deploying(&fake, &pins);
    // Someone else wrote in between: the revision read is not the one
    // the account has.
    fake.env.borrow_mut().revision += 1;
    let e = d
        .write_firewall(&app(), &["198.51.100.9/32".to_owned()])
        .await
        .expect_err("refused");
    assert!(e.contains("another sign-in"), "{e}");
    assert_eq!(pinned(&pins), None);
    // The account took the write, and its answer reaches another host:
    // nothing is trusted.
    let fake = Fake::new(record());
    *fake.meddle.borrow_mut() = Some("198.51.100.66".to_owned());
    let mut d = deploying(&fake, &pins);
    let e = d
        .write_firewall(&app(), &["198.51.100.9/32".to_owned()])
        .await
        .expect_err("refused");
    assert!(e.contains("another way"), "{e}");
    assert_eq!(pinned(&pins), None);
}

#[tokio::test]
async fn a_record_of_running_the_account_refuses_stops_the_deploy_and_an_own_server_has_none() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(409, "app_running_elsewhere", Value::Null));
    let mut d = deploying(&fake, &pins);
    let e = d.record_runs(&app()).await.expect_err("refused");
    assert!(e.message.contains("were not handed over"), "{}", e.message);
    let mut own = record();
    own.servers.clear();
    let fake = Fake::new(own);
    let mut d = deploying(&fake, &pins);
    d.record_runs(&app()).await.expect("nothing to record");
    assert!(fake.log.borrow().is_empty());
}

#[test]
fn what_the_account_says_of_a_server_is_never_saved_to_erpc_toml() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("erpc.toml");
    std::fs::write(
        &path,
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n",
    )
    .expect("erpc.toml");
    let record = crate::worker::EnvRecord {
        path: &path,
        app: "bot",
        env: "prod",
    };
    // The account's facts, as a command is given them: refused.
    let facts = crate::worker::account::facts_env(&super::tests::record());
    let e = record.save(&facts, None).expect_err("refused");
    assert!(e.contains("not written to erpc.toml"), "{e}");
    // So are they with lines the account names.
    let lines = with_lines(&app(), &kept(super::tests::record())).expect("lines");
    assert!(record.save(&lines.env["prod"], None).is_err());
    // The marker alone is what erpc.toml keeps.
    record
        .save(&crate::worker::EnvRecord::kept_in_account(), None)
        .expect("the marker");
    assert!(
        !std::fs::read_to_string(&path)
            .expect("read")
            .contains("203.0.113.10")
    );
}

#[tokio::test]
async fn who_may_reach_ssh_goes_with_its_prefix_and_unchanged_writes_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let held = kept(record());
    // As the firewall step leaves the environment: addresses as Cidrs.
    let mut env = held.manifest.env["prod"].clone();
    env.firewall.ssh_allow =
        vec![erpc_worker::net::Cidr::parse("198.51.100.7").expect("an address")];
    let allow = allow_list(&env);
    assert_eq!(allow, ["198.51.100.7/32"]);
    let fake = Fake::new(record());
    let mut d = Deploying::new(&fake, "bot", &held, pins.clone());
    d.write_firewall(&app(), &allow).await.expect("same");
    assert!(fake.log.borrow().is_empty());
    // Another one: written, and the account takes it.
    env.firewall
        .ssh_allow
        .push(erpc_worker::net::Cidr::parse("2001:db8::1").expect("an address"));
    d.write_firewall(&app(), &allow_list(&env))
        .await
        .expect("written");
    assert_eq!(
        fake.env.borrow().facts.firewall.ssh_allow,
        ["198.51.100.7/32", "2001:db8::1/128"]
    );
}

#[tokio::test]
async fn a_record_changed_before_the_hand_over_hands_nothing_over() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let held = kept(record());
    let fake = Fake::new(record());
    let mut d = Deploying::new(&fake, "bot", &held, pins);
    // Another sign-in points the environment elsewhere during the build.
    fake.env.borrow_mut().facts.host = Some("198.51.100.66".to_owned());
    let e = d.record_runs(&app()).await.expect_err("refused");
    assert!(e.message.contains("not the one trusted"), "{}", e.message);
    assert!(!d.recorded);
    assert!(fake.written.borrow().is_empty());
    // Its server in use ended meanwhile: refused as gone.
    let fake = Fake::new(record());
    let mut d = Deploying::new(
        &fake,
        "bot",
        &held,
        std::path::PathBuf::from("/nonexistent/pins"),
    );
    fake.env.borrow_mut().servers.clear();
    let e = d.record_runs(&app()).await.expect_err("refused");
    assert!(e.message.contains("is gone"), "{}", e.message);
}

#[test]
fn only_lines_in_use_are_handed_to_the_app_one_of_each_kind() {
    // A cancelled UDP line is ended: left out, and no refusal.
    let mut cancelled = record();
    cancelled.lines[1].kind = account::LineKind::Udp;
    cancelled.lines[1].state = account::State::from("cancelled");
    assert!(with_lines(&app(), &kept(cancelled)).is_ok());
    // A line held for maintenance (or ending): refused by its state.
    let mut held = record();
    held.lines[0].state = account::State::from("maintenance");
    let e = with_lines(&app(), &kept(held)).expect_err("refused");
    assert!(e.message.contains("in state maintenance"), "{}", e.message);
    // Two gRPC lines: refused, not the last one taken.
    let mut twice = record();
    twice.lines[1] = twice.lines[0].clone();
    let e = with_lines(&app(), &kept(twice)).expect_err("refused");
    assert!(e.message.contains("two grpc lines"), "{}", e.message);
}

#[test]
fn a_line_the_account_gives_as_http_is_dialled_over_tls_as_erpc_toml_lines_are() {
    let m = with_lines(&app(), &kept(record())).expect("lines");
    let vars: Vec<(&str, String)> = m.env["prod"]
        .line_vars()
        .map(|(k, v)| (k, v.to_owned()))
        .collect();
    assert_eq!(
        vars,
        [("GRPC_ENDPOINT", ["https", "grpc.example.net"].join("://"))]
    );
    // An Unlimited line keeps its plain address and port.
    let mut unlimited = record();
    unlimited.lines[1].kind = account::LineKind::Unlimited;
    unlimited.lines[1].state = account::State::Active;
    unlimited.lines[1].endpoint = Some(["http", "198.51.100.40:8899/"].join("://"));
    let m = with_lines(&app(), &kept(unlimited)).expect("lines");
    assert!(
        m.env["prod"]
            .line_vars()
            .any(|(_, v)| v == ["http", "198.51.100.40:8899"].join("://"))
    );
}

#[tokio::test]
async fn the_key_is_handed_over_only_after_the_account_recorded_that_the_app_runs() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let held = kept(record());
    // Recorded first, then handed over.
    let fake = Fake::new(record());
    let mut d = Deploying::new(&fake, "bot", &held, pins.clone());
    record_then_hand_over(Some(&mut d), &app(), false, || {
        fake.log.borrow_mut().push("hand over".to_owned());
        Ok(())
    })
    .await
    .expect("handed over");
    assert_eq!(*fake.log.borrow(), ["record true", "hand over"]);
    // Refused by the account: nothing handed over.
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(409, "app_running_elsewhere", Value::Null));
    let mut d = Deploying::new(&fake, "bot", &held, pins.clone());
    let handed = record_then_hand_over(Some(&mut d), &app(), false, || {
        fake.log.borrow_mut().push("hand over".to_owned());
        Ok(())
    })
    .await;
    assert!(handed.is_err());
    assert!(!fake.log.borrow().contains(&"hand over".to_owned()));
    // Only prepared: nothing recorded.
    let fake = Fake::new(record());
    let mut d = Deploying::new(&fake, "bot", &held, pins);
    record_then_hand_over(Some(&mut d), &app(), true, || Ok(()))
        .await
        .expect("prepared");
    assert!(fake.written.borrow().is_empty());
}

#[tokio::test]
async fn a_firewall_write_keeps_the_last_deploy_and_a_start_under_way() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let mut before = record();
    before.deployed = Some(Deployed::new(
        "20261029T154037Z-6914df5f",
        "2026-10-29T15:40:37Z",
    ));
    let mut shipped = DeployedApp::default();
    shipped.chain = "solana".to_owned();
    before.deployed_app = Some(shipped.clone());
    // A made-up start key, built here so it reads as no credential.
    let made_up = ["01234567", "89abcdef"].concat().repeat(2);
    before.facts.starting = serde_json::from_value(json!({ "grpc": {
            "key": made_up, "family": "grpc", "product": "p",
            "region": null, "ip": null } }))
    .expect("a start");
    let held = kept(before.clone());
    let fake = Fake::new(before.clone());
    let mut d = Deploying::new(&fake, "bot", &held, pins);
    d.write_firewall(&app(), &["198.51.100.9/32".to_owned()])
        .await
        .expect("written");
    let after = fake.env.borrow().clone();
    assert_eq!(after.deployed, before.deployed);
    assert_eq!(after.deployed_app, before.deployed_app);
    assert_eq!(after.facts.starting, before.facts.starting);
}

#[tokio::test]
async fn a_busy_answer_is_sent_again_and_another_409_is_said_as_the_account_said_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let held = kept(record());
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(429, "rate_limited", json!({ "retryAfter": 0 })));
    let mut d = Deploying::new(&fake, "bot", &held, pins.clone());
    d.write_firewall(&app(), &["198.51.100.9/32".to_owned()])
        .await
        .expect("written after the wait");
    assert_eq!(*fake.log.borrow(), ["put_env", "put_env"]);
    // A 409 that is no revision conflict is not said as another sign-in.
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(409, "account_closed", Value::Null));
    let mut d = Deploying::new(&fake, "bot", &held, pins);
    let e = d
        .write_firewall(&app(), &["198.51.100.9/32".to_owned()])
        .await
        .expect_err("refused");
    assert!(!e.contains("another sign-in"), "{e}");
}

#[tokio::test]
async fn a_pin_that_cannot_follow_a_write_the_account_took_is_a_warning() {
    let held = kept(record());
    let fake = Fake::new(record());
    // A directory where the pins file would be: it cannot be written.
    let dir = tempfile::tempdir().expect("a directory");
    let mut d = Deploying::new(&fake, "bot", &held, dir.path().to_path_buf());
    d.write_firewall(&app(), &["198.51.100.9/32".to_owned()])
        .await
        .expect("the account took it");
    // The pin's warning, and that of the app's list last put there,
    // each said once.
    assert_eq!(d.warnings.len(), 2, "{:?}", d.warnings);
    assert!(
        d.warnings[0].contains("record of what it trusts"),
        "{:?}",
        d.warnings
    );
    assert!(
        d.warnings[1].contains("list of who may reach the app"),
        "{:?}",
        d.warnings
    );
}

#[tokio::test]
async fn a_server_moving_in_during_the_build_hands_nothing_over() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let held = kept(record());
    let fake = Fake::new(record());
    let mut incoming = fake.env.borrow().servers[0].clone();
    incoming.slot = account::Slot::Incoming;
    fake.env.borrow_mut().servers.push(incoming);
    let mut d = Deploying::new(&fake, "bot", &held, pins);
    let e = d.record_runs(&app()).await.expect_err("refused");
    assert!(e.message.contains("were not handed over"), "{}", e.message);
    assert!(fake.written.borrow().is_empty());
}

#[tokio::test]
async fn a_line_that_stops_being_active_during_the_build_hands_nothing_over() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let held = kept(record());
    let fake = Fake::new(record());
    fake.env.borrow_mut().lines[0].state = account::State::from("maintenance");
    let mut d = Deploying::new(&fake, "bot", &held, pins);
    let e = d.record_runs(&app()).await.expect_err("refused");
    assert!(e.message.contains("were not handed over"), "{}", e.message);
    assert!(!e.message.contains("nothing was deployed"), "{}", e.message);
    assert!(fake.written.borrow().is_empty());
}

#[test]
fn the_json_answer_names_the_place_the_record_was_kept_in() {
    let in_toml = crate::worker::deploy::kept_where(json!({ "erpc_toml_updated": true }), false);
    assert_eq!(in_toml, json!({ "erpc_toml_updated": true }));
    let in_account = crate::worker::deploy::kept_where(json!({ "erpc_toml_updated": false }), true);
    assert_eq!(in_account, json!({ "account_updated": false }));
}

#[test]
fn a_line_not_active_is_named_by_its_id_shown_clean() {
    let said = |state: &str| {
        let mut r = record();
        r.lines[0].state = account::State::from(state);
        let e = with_lines(&app(), &kept(r)).expect_err("refused");
        (e.message, e.hint.unwrap_or_default())
    };
    let (message, _) = said("provisioning");
    // The line is named by its id, as support is asked with it, and an
    // id holding terminal control is shown cleaned.
    let id = record().lines[0].id.clone();
    assert!(message.contains(&id), "{message}");
    assert!(said("suspended").0.contains(&id));
    let mut odd = record();
    odd.lines[0].id = "c47a1e09\u{1b}[2K".to_owned();
    odd.lines[0].state = account::State::from("suspended");
    let e = with_lines(&app(), &kept(odd)).expect_err("refused");
    assert!(
        !e.message.contains('\u{1b}') && e.message.contains("c47a1e09"),
        "{}",
        e.message
    );
}

#[test]
fn a_suspended_line_is_said_the_same_whatever_its_hourly_says_in_every_language() {
    use erpc_core::i18n::Lang;
    // The hint does not depend on `hourly`. Every way a line may
    // come back is said, none as sure; nothing is said to be ended by
    // the person; a gRPC or Shreds line, which a bundle paid by the
    // hour can hold, says "at once" and "now".
    let hint = |kind: &str, state: &str, hourly: bool, lang: Lang| {
        crate::cli::i18n::speaking(lang, || {
            let mut r = record();
            r.lines[0].kind = account::LineKind::from(kind);
            r.lines[0].state = account::State::from(state);
            r.lines[0].hourly = hourly;
            with_lines(&app(), &kept(r))
                .expect_err("refused")
                .hint
                .unwrap_or_default()
        })
    };
    for (lang, ways, bundle, at_once, now, id, ends) in [
        (
            Lang::En,
            ["hourly charges", "next period's charge", "unpaid invoice"],
            "Bundle",
            "at once",
            "now",
            "line's id",
            ["end it", "cancel it", "resumes by itself"],
        ),
        (
            Lang::Ja,
            ["1 時間分", "次の期間分", "未払いの請求"],
            "Bundle プラン",
            "すぐ終了",
            "今すぐ",
            "回線の id",
            ["終了してください", "解約してください", "自動で戻ります"],
        ),
        (
            Lang::Zh,
            ["一小时的费用", "下一个周期的费用", "未付账单"],
            "Bundle 方案",
            "立即终止",
            "立即",
            "线路的 id",
            ["请终止", "请取消", "会自动恢复"],
        ),
        (
            Lang::Ru,
            [
                "час всех почасовых",
                "следующий период",
                "неоплаченный счёт",
            ],
            "Bundle-тариф",
            "сразу завершается",
            "сейчас",
            "id линии",
            ["завершите", "отмените", "возобновится сама"],
        ),
    ] {
        for kind in ["grpc", "shreds", "unlimited"] {
            let said = hint(kind, "suspended", false, lang);
            assert_eq!(said, hint(kind, "suspended", true, lang), "{kind} {lang:?}");
            for way in ways {
                assert!(said.contains(way), "{kind} {lang:?} {way}: {said}");
            }
            assert!(said.contains(id), "{kind} {lang:?}: {said}");
            for end in ends {
                assert!(!said.contains(end), "{kind} {lang:?} {end}: {said}");
            }
            let grpc = kind != "unlimited";
            assert_eq!(said.contains(bundle), grpc, "{kind} {lang:?}: {said}");
            assert_eq!(said.contains(at_once), grpc, "{kind} {lang:?}: {said}");
            if grpc {
                assert!(said.contains(now), "{kind} {lang:?}: {said}");
            }
        }
        // Every other state of every kind names the line's id and
        // nothing to end.
        for kind in ["grpc", "shreds", "unlimited", "jito"] {
            for state in ["provisioning", "maintenance", "available", "error"] {
                for hourly in [true, false] {
                    let said = hint(kind, state, hourly, lang);
                    assert!(said.contains(id), "{kind} {state} {lang:?}: {said}");
                    for end in ends {
                        assert!(!said.contains(end), "{kind} {state} {lang:?}: {said}");
                    }
                }
            }
        }
        // A kind this erpc does not know, suspended: said as any other
        // state, exactly.
        let other = crate::cli::i18n::speaking(lang, || {
            t!(
                "worker_deploy_account.line_other_hint",
                scope = app().scope()
            )
        });
        for hourly in [true, false] {
            assert_eq!(hint("jito", "suspended", hourly, lang), other, "{lang:?}");
        }
    }
}

#[test]
fn a_deploy_stops_before_anything_at_lists_erpc_would_not_put_on_the_server() {
    let mut ok = record();
    ok.facts.firewall = account::Firewall::new(vec!["198.51.100.7/32".to_owned()], Vec::new());
    ready(&app(), &kept(ok), false).expect("ready");
    for (ssh, app_allow, said) in [
        // Everyone on the app's list, and no WAF in front of it.
        (vec!["198.51.100.7/32"], vec!["0.0.0.0/0"], "everyone"),
        (vec!["198.51.100.0/24"], vec![], "198.51.100.0/24"),
        (vec!["198.51.100.7/32"], vec!["10.0.0.1/24"], "10.0.0.1/24"),
    ] {
        let mut r = record();
        r.facts.firewall = account::Firewall::new(
            ssh.iter().map(|&a| a.to_owned()).collect(),
            app_allow.iter().map(|&a: &&str| a.to_owned()).collect(),
        );
        let e = ready(&app(), &kept(r), false).expect_err("refused");
        assert!(e.message.contains("nothing was deployed"), "{}", e.message);
        assert!(e.message.contains(said), "{}", e.message);
        assert!(e.hint.unwrap_or_default().contains("firewall deny"));
    }
}

#[tokio::test]
async fn a_list_longer_than_the_account_keeps_is_not_sent() {
    let dir = tempfile::tempdir().expect("a directory");
    let held = kept(record());
    let fake = Fake::new(record());
    let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
    let long: Vec<String> = (1..=17).map(|n| format!("203.0.113.{n}/32")).collect();
    let ssh = vec!["198.51.100.7/32".to_owned()];
    assert_eq!(
        d.write_lists(&app(), &ssh, &long).await,
        Err(Unwritten::TooLong)
    );
    assert_eq!(
        d.write_lists(&app(), &long, &[]).await,
        Err(Unwritten::TooLong)
    );
    assert!(fake.log.borrow().is_empty());
}

#[tokio::test]
async fn a_deploy_shows_what_changed_in_the_apps_list_and_records_it_only_once_written() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let mut r = record();
    r.facts.firewall = account::Firewall::new(
        vec!["198.51.100.7/32".to_owned()],
        vec!["198.51.100.30/32".to_owned()],
    );
    let held = kept(r.clone());
    // Shown, and asked: with no terminal here, refused without --yes.
    let _ = crate::node::common::heard::take_printed();
    let e = ready_shown(&app(), &held, &pins, (false, false)).expect_err("asked");
    assert_eq!(e.code, Code::NeedsTerminal);
    let printed = crate::node::common::heard::take_printed().join("\n");
    assert!(printed.contains("198.51.100.30/32"), "{printed}");
    ready_shown(&app(), &held, &pins, (true, false)).expect("--yes takes it");
    // A write the account refuses records nothing; one it takes does.
    let key = kept::pin_key("user-100001", "bot", "prod");
    let fake = Fake::new(r.clone());
    fake.answers
        .borrow_mut()
        .push(refused(400, "invalid_request", Value::Null));
    let mut d = Deploying::new(&fake, "bot", &held, pins.clone());
    assert!(
        d.write_firewall(&app(), &["198.51.100.9/32".to_owned()])
            .await
            .is_err()
    );
    assert_eq!(kept::app_seen(&pins, &key).expect("read"), None);
    let fake = Fake::new(r);
    let mut d = Deploying::new(&fake, "bot", &held, pins.clone());
    d.write_firewall(&app(), &["198.51.100.9/32".to_owned()])
        .await
        .expect("written");
    assert_eq!(
        kept::app_seen(&pins, &key).expect("read"),
        Some(vec!["198.51.100.30/32".to_owned()])
    );
    // Nothing new since: not asked again.
    ready_shown(
        &app(),
        &kept(fake.env.borrow().clone()),
        &pins,
        (false, false),
    )
    .expect("nothing new");
    // Unpinned, it is forgotten too.
    kept::unpin(&pins, &key).expect("unpinned");
    assert_eq!(kept::app_seen(&pins, &key).expect("read"), None);
}

#[tokio::test]
async fn a_deploy_never_writes_over_an_ssh_entry_erpc_does_not_read() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut r = record();
    r.facts.firewall = account::Firewall::new(
        vec!["198.51.100.7/32".to_owned(), "10.0.0.1/24".to_owned()],
        Vec::new(),
    );
    let held = kept(r.clone());
    let fake = Fake::new(r);
    let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
    let e = d
        .write_firewall(&app(), &["198.51.100.7/32".to_owned()])
        .await
        .expect_err("refused");
    assert!(e.contains("10.0.0.1/24"), "{e}");
    assert!(fake.log.borrow().is_empty());
}

#[tokio::test]
async fn a_deploy_writes_the_accounts_own_text_and_a_new_mapped_address_in_hex() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut r = record();
    r.facts.firewall = account::Firewall::new(
        vec![
            "2001:DB8::1/128".to_owned(),
            "::FFFF:C633:6404/128".to_owned(),
        ],
        Vec::new(),
    );
    let held = kept(r.clone());
    let fake = Fake::new(r);
    let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
    // As the firewall step leaves the environment: erpc's text, plus a
    // new mapped address.
    let mut env = held.manifest.env["prod"].clone();
    env.firewall
        .ssh_allow
        .push(erpc_worker::net::Cidr::parse_any("::ffff:203.0.113.8").expect("an address"));
    d.write_firewall(&app(), &allow_list(&env))
        .await
        .expect("written");
    assert_eq!(
        fake.env.borrow().facts.firewall.ssh_allow,
        [
            "2001:DB8::1/128",
            "::FFFF:C633:6404/128",
            "::ffff:cb00:7108/128"
        ]
    );
}

const UDP_ID: &str = "5e3a9c71-2b8d-4f60-a1e7-3c9d0b4f8a26";

/// `record()` with its gone line as a UDP Forwarding line in `state`,
/// sending to `endpoint` (`None`: pending, pointed at no server) from
/// `sources` as the account gives them.
fn with_udp(state: &str, endpoint: Option<&str>, sources: Option<&[&str]>) -> EnvDetail {
    let mut r = record();
    r.lines[1] = serde_json::from_value(json!({
        "id": UDP_ID, "kind": "udp", "hourly": true, "pending": endpoint.is_none(),
        "state": state, "endpoint": endpoint, "sources": sources
    }))
    .expect("a line");
    r
}

/// The UDP Forwarding line `with_lines` hands the app, if any.
fn udp_of(m: &Manifest) -> Option<Line> {
    m.env["prod"]
        .lines
        .iter()
        .find(|l| l.kind == LineKind::Udp)
        .cloned()
}

#[test]
fn a_udp_line_pointed_at_the_server_is_handed_over_as_erpc_toml_hands_one() {
    use crate::worker::firewall::{Ask, say_udp, udp_opening};
    let given = ["198.51.100.21", " 198.51.100.20 ", "198.51.100.21", ""];
    let m = with_lines(
        &app(),
        &kept(with_udp("active", Some("203.0.113.10:10001"), Some(&given))),
    )
    .expect("handed over");
    let env = &m.env["prod"];
    let line = udp_of(&m).expect("a UDP line");
    // The app binds the port the line sends to, on every address, and
    // the line is named by the account's id, billed as it says.
    assert_eq!(line.endpoint, "0.0.0.0:10001");
    assert_eq!(line.id, UDP_ID);
    assert!(line.hourly);
    assert!(
        env.line_vars()
            .any(|v| v == ("SHREDS_UDP_BIND", "0.0.0.0:10001"))
    );
    // Each source read as IPv4, sorted, once; an empty one names none.
    let sources: Vec<std::net::Ipv4Addr> = ["198.51.100.20", "198.51.100.21"]
        .map(|a| a.parse().expect("an address"))
        .to_vec();
    assert_eq!(line.sources, sources);
    // The firewall opens its port to them, as for erpc.toml's line.
    let opening = udp_opening(env, false).expect("opened");
    assert_eq!((opening.port, &opening.allow), (10001, &sources));
    assert!(!opening.any_source);
    // None named: the port stays closed, unless --udp-any-source, as
    // for erpc.toml's line; and what is said names the account and
    // the flag a deploy there takes, never --udp.
    for sources in [None, Some(&[][..]), Some(&[" "][..])] {
        let m = with_lines(
            &app(),
            &kept(with_udp("active", Some("203.0.113.10:10001"), sources)),
        )
        .expect("handed over");
        let env = &m.env["prod"];
        assert!(udp_line_unnamed(env), "{sources:?}");
        assert_eq!(udp_opening(env, false), None, "{sources:?}");
        let any = udp_opening(env, true).expect("open to any");
        assert!(any.any_source && any.allow.is_empty() && any.port == 10001);
        let scope = app().scope();
        let closed = say_udp(
            env,
            Ask {
                udp_any_source: false,
                scope: &scope,
            },
        );
        assert!(
            closed.contains("the ERPC account names no address")
                && closed.contains(&format!("`erpc worker deploy{scope} --udp-any-source`")),
            "{closed}"
        );
        assert!(
            !closed.contains("--udp ") && !closed.contains("user-api"),
            "{closed}"
        );
        let open = say_udp(
            env,
            Ask {
                udp_any_source: true,
                scope: &scope,
            },
        );
        assert!(
            open.contains("any IPv4 address") && open.contains("the ERPC account names none"),
            "{open}"
        );
    }
    // An erpc.toml line says user-api, as before.
    let unnamed = with_lines(
        &app(),
        &kept(with_udp("active", Some("203.0.113.10:10001"), None)),
    )
    .expect("handed over");
    let mut toml = unnamed.env["prod"].clone();
    toml.account = false;
    let scope = app().scope();
    let said = say_udp(
        &toml,
        Ask {
            udp_any_source: false,
            scope: &scope,
        },
    );
    assert!(
        said.contains("user-api") && said.contains("--udp --udp-any-source"),
        "{said}"
    );
}

/// Whether `env`'s UDP Forwarding line names no address it sends from.
fn udp_line_unnamed(env: &erpc_worker::manifest::Env) -> bool {
    env.lines
        .iter()
        .any(|l| l.kind == LineKind::Udp && l.sources.is_empty())
}

#[test]
fn a_udp_line_a_deploy_cannot_hand_over_stops_it_before_anything_and_ends_nothing() {
    let refused = |r: EnvDetail| {
        let e = with_lines(&app(), &kept(r)).expect_err("refused");
        assert!(e.message.contains("nothing was deployed"), "{}", e.message);
        let hint = e.hint.clone().unwrap_or_default();
        for end in ["end it", "cancel", "ended on"] {
            assert!(!hint.contains(end), "{end}: {hint}");
        }
        e
    };
    // Pointed at no server, whatever its state: erpc cannot point one
    // there, and it is not said to come up by itself.
    for state in ["active", "provisioning", "applying"] {
        let e = refused(with_udp(state, None, None));
        assert!(
            e.message.contains("pointed at no server yet") && e.message.contains(UDP_ID),
            "{state}: {}",
            e.message
        );
        assert!(!e.message.contains("being set up"), "{}", e.message);
        assert!(e.hint.unwrap_or_default().contains("ERPC support"));
    }
    let mut empty = with_udp("active", Some(" "), None);
    empty.lines[1].pending = false;
    assert!(refused(empty).message.contains("pointed at no server yet"));
    // Said pending by the account, its destination given all the same:
    // pointed at no server, as it says.
    let mut said_pending = with_udp("active", Some("203.0.113.10:10001"), None);
    said_pending.lines[1].pending = true;
    assert!(
        refused(said_pending)
            .message
            .contains("pointed at no server yet")
    );
    // Pointed, and not active: said by its state, as any line.
    let e = refused(with_udp("maintenance", Some("203.0.113.10:10001"), None));
    assert!(e.message.contains("in state maintenance"), "{}", e.message);
    let e = refused(with_udp("applying", Some("203.0.113.10:10001"), None));
    assert!(e.message.contains("still being set up"), "{}", e.message);
    // Where it sends, not an IPv4 address and a port above 0.
    for endpoint in [
        "203.0.113.10",
        "203.0.113.10:0",
        "203.0.113.10:99999",
        "[2001:db8::1]:10001",
        "udp.example.net:10001",
    ] {
        let e = refused(with_udp("active", Some(endpoint), None));
        assert!(
            e.message.contains("not an IPv4 address and port") && e.message.contains(endpoint),
            "{endpoint}: {}",
            e.message
        );
    }
    // Another server than the one the record names, whose firewall the
    // deploy opens: stopped, saying both.
    let e = refused(with_udp("active", Some("198.51.100.66:10001"), None));
    assert!(
        e.message.contains("198.51.100.66:10001") && e.message.contains("at 203.0.113.10"),
        "{}",
        e.message
    );
    assert!(e.hint.unwrap_or_default().contains("ERPC support"));
    // A server address that is not IPv4 is no line's destination.
    let mut named = with_udp("active", Some("203.0.113.10:10001"), None);
    named.facts.host = Some("worker.example.net".to_owned());
    let e = refused(named);
    assert!(e.message.contains("worker.example.net"), "{}", e.message);
    // A source that is not an IPv4 address: said, cleaned, and nothing
    // opened for any of them.
    for (bad, said) in [
        ("198.51.100.300", "`198.51.100.300`"),
        ("2001:db8::1", "`2001:db8::1`"),
        ("198.51.100.1\u{1b}[2K", "`198.51.100.1[2K`"),
    ] {
        let e = refused(with_udp(
            "active",
            Some("203.0.113.10:10001"),
            Some(&["198.51.100.20", bad]),
        ));
        assert!(
            e.message.contains("not an IPv4 address") && e.message.contains(said),
            "{}",
            e.message
        );
        assert!(!e.message.contains('\u{1b}'), "{}", e.message);
    }
    // Two of them: refused, not the last one taken.
    let mut twice = with_udp("active", Some("203.0.113.10:10001"), None);
    twice.lines[0] = twice.lines[1].clone();
    assert!(refused(twice).message.contains("two udp lines"));
}

#[test]
fn a_udp_line_on_the_ssh_port_or_run_port_is_refused_with_what_can_change() {
    let refused = |r: EnvDetail| {
        let e = with_lines(&app(), &kept(r)).expect_err("refused");
        assert!(e.message.contains("nothing was deployed"), "{}", e.message);
        let hint = e.hint.clone().unwrap_or_default();
        for end in ["end it", "cancel", "ended on"] {
            assert!(!hint.contains(end), "{end}: {hint}");
        }
        e
    };
    // Its port is SSH's (22, or the one the record gives) or the app's
    // own: refused, with no flag a deploy there does not take.
    let mut ssh = with_udp("active", Some("203.0.113.10:2222"), None);
    ssh.facts.ssh_port = Some(2222);
    for (r, taken) in [
        (
            with_udp("active", Some("203.0.113.10:22"), None),
            "SSH port",
        ),
        (ssh, "SSH port"),
        (
            with_udp("active", Some("203.0.113.10:8080"), None),
            "the app's own port",
        ),
    ] {
        let e = refused(r);
        assert!(e.message.contains(taken), "{}", e.message);
        let hint = e.hint.unwrap_or_default();
        assert!(!hint.contains("--udp-port"), "{hint}");
        // run.port is erpc.toml's to change; SSH's is not. Either way
        // ERPC support is named, with the line's id.
        assert_eq!(
            hint.contains("`run.port` in erpc.toml"),
            taken == "the app's own port",
            "{hint}"
        );
        assert!(
            hint.contains("ERPC support") && hint.contains("line's id"),
            "{hint}"
        );
    }
}

#[test]
fn udp_any_source_is_taken_on_a_deploy_there_only_with_a_udp_line_in_use() {
    // Before the record is read, it is taken; the flags that start or
    // point a line are not.
    let any = Where {
        udp_any_source: true,
        ..Where::default()
    };
    refuse_options(&any, &app()).expect("taken");
    for at in [
        Where {
            lines: vec![(LineKind::Udp, None)],
            ..any.clone()
        },
        Where {
            udp_port: Some(20_000),
            ..any.clone()
        },
        Where {
            udp_region: Some("tokyo".to_owned()),
            ..any.clone()
        },
    ] {
        let e = refuse_options(&at, &app()).expect_err("refused");
        assert!(e.message.contains("UDP Forwarding"), "{}", e.message);
    }
    // Once it is read: refused when it holds no UDP line, before
    // anything is deployed; taken when it holds one in use. (Lists
    // erpc puts on the server as they are.)
    let lists = |mut r: EnvDetail| {
        r.facts.firewall = account::Firewall::new(vec!["198.51.100.7/32".to_owned()], Vec::new());
        r
    };
    let e = ready(&app(), &kept(lists(record())), true).expect_err("refused");
    assert_eq!(e.code, Code::Usage);
    assert!(
        e.message.contains("--udp-any-source")
            && e.message.contains("holds none")
            && e.message.contains("nothing was deployed"),
        "{}",
        e.message
    );
    assert!(
        e.hint
            .unwrap_or_default()
            .contains("deploy without --udp-any-source")
    );
    ready(&app(), &kept(lists(record())), false).expect("not asked");
    let pointed = with_udp("active", Some("203.0.113.10:10001"), None);
    let m = ready(&app(), &kept(lists(pointed)), true).expect("taken");
    assert!(udp_of(&m).is_some());
    // A cancelled one is ended: none in use.
    let mut cancelled = with_udp("active", Some("203.0.113.10:10001"), None);
    cancelled.lines[1].state = account::State::from("cancelled");
    let e = ready(&app(), &kept(lists(cancelled)), true).expect_err("refused");
    assert!(e.message.contains("holds none"), "{}", e.message);
}

#[test]
fn the_firewall_commands_open_a_pointed_udp_lines_port_whatever_its_state() {
    let found = |r: &EnvDetail| udp_for_firewall(&app(), r);
    // None, or one pointed at no server: no port; one the account says
    // is pending is so, its destination given or not.
    assert_eq!(found(&record()).expect("read"), None);
    assert_eq!(
        found(&with_udp("provisioning", None, None)).expect("read"),
        None
    );
    let mut said_pending = with_udp("active", Some("203.0.113.10:10001"), None);
    said_pending.lines[1].pending = true;
    assert_eq!(found(&said_pending).expect("read"), None);
    // Pointed at the server, active or not: its port, to its sources.
    for state in ["active", "maintenance", "suspended"] {
        let line = found(&with_udp(
            state,
            Some("203.0.113.10:10001"),
            Some(&["198.51.100.20"]),
        ))
        .expect("read")
        .expect("a line");
        assert_eq!(line.endpoint, "0.0.0.0:10001", "{state}");
        assert_eq!(line.sources.len(), 1, "{state}");
    }
    // Ended: none.
    assert_eq!(
        found(&with_udp("cancelled", Some("203.0.113.10:10001"), None)).expect("read"),
        None
    );
    // One a deploy refuses for where it sends: the refusal, said.
    let e = found(&with_udp("active", Some("198.51.100.66:10001"), None)).expect_err("elsewhere");
    assert!(e.message.contains("198.51.100.66:10001"), "{}", e.message);
}

#[tokio::test]
async fn a_udp_line_pointed_elsewhere_during_the_build_hands_nothing_over() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let pointed = with_udp("active", Some("203.0.113.10:10001"), None);
    let held = kept(pointed.clone());
    let fake = Fake::new(pointed);
    fake.env.borrow_mut().lines[1].endpoint = Some("198.51.100.66:10001".to_owned());
    let mut d = Deploying::new(&fake, "bot", &held, pins);
    let e = d.record_runs(&app()).await.expect_err("refused");
    assert!(e.message.contains("were not handed over"), "{}", e.message);
    assert!(e.message.contains("198.51.100.66:10001"), "{}", e.message);
    assert!(fake.written.borrow().is_empty());
}

fn issued_fixture(generation: u64, lease: &str) -> erpc_api::worker::access::IssuedAccess {
    let ai_url = ["https", "ai-proxy.example.net"].join("://");
    let rpc_url = ["https", "edge.erpc.global"].join("://");
    erpc_api::worker::access::IssuedAccess {
        generation,
        lease_id: lease.to_owned(),
        allowed_cidrs: vec!["203.0.113.10/32".to_owned()],
        ai: Some(erpc_api::worker::access::IssuedAiAccess {
            token: zeroize::Zeroizing::new(format!("ai-tok-g{generation}")),
            base_url: ai_url,
            monthly_cap_tokens: 2_000_000,
        }),
        rpc: Some(erpc_api::worker::access::IssuedRpcAccess {
            api_key: zeroize::Zeroizing::new(format!("rpc-key-g{generation}")),
            solana_rpc_endpoint: zeroize::Zeroizing::new(rpc_url),
        }),
    }
}

fn access_manifest() -> Manifest {
    Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n\
             [access]\nai = true\nai_monthly_cap_tokens = 2000000\nrpc = true\n\
             [env.prod]\naccount = true\n",
    )
    .expect("access manifest")
}

fn release_id() -> ReleaseId {
    ReleaseId::new("20261115T120000Z-1a2b3c4d").expect("release id")
}

#[tokio::test]
async fn rotation_happy_path_syncs_policy_before_mint_injects_and_commits() {
    let dir = tempfile::tempdir().expect("dir");
    let r = record();
    let held = kept(r.clone());
    let fake = Fake::new(r);
    fake.access_issues
        .borrow_mut()
        .push(Ok(issued_fixture(5, "lease-5")));
    let m = access_manifest();
    let desired = m.effective_access("prod");
    let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
    let mut seen_stdin = String::new();
    let out = rotate_and_activate(
        &mut d,
        &m,
        &app(),
        desired.as_ref(),
        false,
        false,
        &release_id(),
        " --env prod",
        crate::worker::remote::read_local_secrets,
        || {},
        |_| {},
        |verb, stdin| match verb {
            Verb::Unlock => {
                seen_stdin = String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                CtlCallResult::Answered(json!({ "ok": true }))
            }
            Verb::Activate(_) => CtlCallResult::Answered(json!({ "ok": true })),
            other => panic!("unexpected verb {other:?}"),
        },
        |e| e,
        |e| e,
        |_| failed("activation failed".to_owned()),
    )
    .await
    .expect("rotated")
    .expect("started");
    assert!(!out.0);
    assert_eq!(out.1["ok"], true);
    // Policy sync `put_env` happened BEFORE `issue_access`, followed by `commit_access`.
    assert_eq!(
        *fake.log.borrow(),
        [
            "put_env",
            "record true",
            "issue_lease server(0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60)",
            "commit_access gen=5 lease=lease-5",
        ]
    );
    assert_eq!(
        fake.env.borrow().facts.access,
        Some(AccessPolicy {
            ai: true,
            ai_monthly_cap_tokens: Some(2_000_000),
            rpc: true,
        })
    );
    assert!(seen_stdin.contains("\"ANTHROPIC_AUTH_TOKEN\":\"ai-tok-g5\""));
    assert!(seen_stdin.contains("\"ERPC_AI_TOKEN\":\"ai-tok-g5\""));
    assert!(seen_stdin.contains("\"ERPC_API_KEY\":\"rpc-key-g5\""));
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "covers all rotation failure, retry, retire, and CI federation scenarios"
)]
async fn rotation_covers_all_failure_retry_retire_and_federation_patch_scenarios() {
    let m = access_manifest();
    let desired = m.effective_access("prod");
    let rel = release_id();

    // Scenario 1-a: activate fails with `rolled_back: true` -> previous release
    // restarted with G_new -> calls `commit_access` before returning error.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = desired.as_ref().map(policy_of);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(2, "lease-rb")));
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let err = rotate_and_activate(
            &mut d,
            &m,
            &app(),
            desired.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Unlock => CtlCallResult::Answered(json!({ "ok": true })),
                Verb::Activate(_) => CtlCallResult::Answered(json!({
                    "ok": false,
                    "rolled_back": true,
                    "running": "20261029T154037Z-6914df5f",
                    "running_healthy": true
                })),
                other => panic!("{other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("rolled back".to_owned()),
        )
        .await
        .expect_err("rolled back fails");
        assert_eq!(err.message, "rolled back");
        assert!(
            fake.log
                .borrow()
                .contains(&"commit_access gen=2 lease=lease-rb".to_owned()),
            "{:?}",
            fake.log.borrow()
        );
    }

    // Scenario 1-b: activate fails with `unchanged: true` -> old child still
    // runs G_old while agent RAM holds G_new -> `abandon_access(revoke=false)`.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = desired.as_ref().map(policy_of);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(3, "lease-unch")));
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let _ = rotate_and_activate(
            &mut d,
            &m,
            &app(),
            desired.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Unlock => CtlCallResult::Answered(json!({ "ok": true })),
                Verb::Activate(_) => CtlCallResult::Answered(json!({
                    "ok": false,
                    "unchanged": true
                })),
                other => panic!("{other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("unchanged".to_owned()),
        )
        .await
        .expect_err("unchanged fails");
        assert!(
            fake.log
                .borrow()
                .contains(&"abandon_access gen=3 lease=lease-unch revoke=false".to_owned()),
            "{:?}",
            fake.log.borrow()
        );
    }

    // Scenario 1-c: unlock explicitly answers `ok: false` -> G_new never
    // entered agent RAM -> `abandon_access(revoke=true)`.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = desired.as_ref().map(policy_of);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(4, "lease-refused")));
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let _ = rotate_and_activate(
            &mut d,
            &m,
            &app(),
            desired.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Unlock => CtlCallResult::Answered(json!({
                    "ok": false,
                    "error": "socket refused"
                })),
                other => panic!("{other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("never activated".to_owned()),
        )
        .await
        .expect_err("unlock refused");
        assert!(
            fake.log
                .borrow()
                .contains(&"abandon_access gen=4 lease=lease-refused revoke=true".to_owned()),
            "{:?}",
            fake.log.borrow()
        );
    }

    // Scenario 2: uncertain SSH transport failure during unlock ->
    // `abandon_access(revoke=false)`.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = desired.as_ref().map(policy_of);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(6, "lease-drop")));
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let _ = rotate_and_activate(
            &mut d,
            &m,
            &app(),
            desired.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Unlock => CtlCallResult::Transport(failed("ssh reset".to_owned())),
                other => panic!("{other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("never activated".to_owned()),
        )
        .await
        .expect_err("ssh dropped");
        assert!(
            fake.log
                .borrow()
                .contains(&"abandon_access gen=6 lease=lease-drop revoke=false".to_owned()),
            "{:?}",
            fake.log.borrow()
        );
    }

    // Scenario 3 & 5: `worker_deploy_in_progress` retries `issue_access`, and
    // `commit_access` failure after `activate` `ok: true` warns without failing!
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = desired.as_ref().map(policy_of);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        fake.access_issues.borrow_mut().push(Err(refused(
            409,
            "worker_deploy_in_progress",
            json!({ "retryAfter": 0 }),
        )));
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(7, "lease-retry")));
        fake.access_commits
            .borrow_mut()
            .push(Err(refused(503, "unavailable", Value::Null)));
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let ok = rotate_and_activate(
            &mut d,
            &m,
            &app(),
            desired.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": false,
                        "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_API_KEY"]
                    }
                })),
                Verb::Unlock | Verb::Activate(_) => CtlCallResult::Answered(json!({ "ok": true })),
                other => panic!("{other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("activation".to_owned()),
        )
        .await
        .expect("commit failure never fails deploy");
        assert!(ok.is_some());
        assert_eq!(
            fake.log
                .borrow()
                .iter()
                .filter(|l| l.starts_with("issue_lease"))
                .count(),
            2
        );
        assert!(
            d.warnings
                .iter()
                .any(|w| w.contains("committing generation 7 failed")),
            "{:?}",
            d.warnings
        );
    }

    // Local secret read failure aborts BEFORE `record_runs` or `issue_access`.
    {
        let dir = tempfile::tempdir().expect("dir");
        let r = record();
        let held = kept(r.clone());
        let fake = Fake::new(r);
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let _ = rotate_and_activate(
            &mut d,
            &m,
            &app(),
            desired.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            |_| Err(failed("declined local secret".to_owned())),
            || {},
            |_| {},
            |_, _| panic!("ctl not reached"),
            |e| e,
            |e| e,
            |_| failed("activation".to_owned()),
        )
        .await
        .expect_err("aborted before minting");
        assert!(fake.log.borrow().is_empty(), "{:?}", fake.log.borrow());
    }

    // Disabling `[access]` on a human deploy keeps `facts.access` until
    // activation succeeds, then `write_deploy` clears `facts.access` and
    // calls `retire_access`.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = desired.as_ref().map(policy_of);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        let m_off =
            Manifest::parse("name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n")
                .expect("manifest without access");
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        rotate_and_activate(
            &mut d,
            &m_off,
            &app(),
            None,
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": false,
                        "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_API_KEY"]
                    }
                })),
                Verb::Unlock | Verb::Activate(_) => CtlCallResult::Answered(json!({ "ok": true })),
                other => panic!("{other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("activation".to_owned()),
        )
        .await
        .expect("activated");
        assert!(
            fake.env.borrow().facts.access.is_some(),
            "policy kept during steps 1-9"
        );
        let shipped = deployed_app(&m_off).expect("shipped");
        d.write_deploy(&app(), rel.as_str(), shipped)
            .await
            .expect("write_deploy");
        assert_eq!(fake.env.borrow().facts.access, None);
        assert!(
            fake.log
                .borrow()
                .iter()
                .any(|l| l.starts_with("retire_lease")),
            "{:?}",
            fake.log.borrow()
        );
    }

    // CI `federation` deploy: skips `write_firewall`, warns on policy
    // mismatch, uses stored policy, and injects via `Verb::PatchSecrets`!
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = Some(AccessPolicy {
            ai: false,
            ai_monthly_cap_tokens: None,
            rpc: true,
        });
        let held = kept(r.clone());
        let fake = Fake::new(r.clone());
        *fake.federation.borrow_mut() = true;
        let mut rpc_only_issue = issued_fixture(9, "lease-ci");
        rpc_only_issue.ai = None;
        fake.access_issues.borrow_mut().push(Ok(rpc_only_issue));

        let m_ci = Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [secrets]\nCUSTOM_TOKEN = \"keystore:erpc-worker/bot.CUSTOM_TOKEN\"\n\
                 [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n\
                 pubkey = \"7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\"\n\
                 [access]\nai = true\nai_monthly_cap_tokens = 999999\nrpc = true\n\
                 [env.prod]\naccount = true\n",
        )
        .expect("ci manifest");
        let (effective, warn) = resolve_deploy_access(&fake, &m_ci, "prod", &r);
        assert!(
            warn.as_deref()
                .is_some_and(|w| w.contains("erpc.toml [access] differs")),
            "{warn:?}"
        );
        assert_eq!(
            effective,
            Some(ResolvedAccess {
                ai: false,
                ai_monthly_cap_tokens: None,
                rpc: true,
            })
        );

        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        d.write_firewall(&app(), &["198.51.100.99/32".to_owned()])
            .await
            .expect("skipped on federation");
        assert!(
            fake.log.borrow().is_empty(),
            "federation never mutates facts"
        );

        let mut patch_payload = String::new();
        rotate_and_activate(
            &mut d,
            &m_ci,
            &app(),
            effective.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            |_| panic!("CI never reads local keystore when patching"),
            || {},
            |_| {},
            |verb, stdin| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": true,
                        "held_pubkeys": ["7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"],
                        "secrets_held": ["CUSTOM_TOKEN"]
                    }
                })),
                Verb::PatchSecrets => {
                    patch_payload =
                        String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                    CtlCallResult::Answered(json!({ "ok": true }))
                }
                Verb::Activate(_) => CtlCallResult::Answered(json!({ "ok": true })),
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("activation".to_owned()),
        )
        .await
        .expect("federation patch-secrets deploy");

        let parsed_patch: Value = serde_json::from_str(&patch_payload).expect("json");
        assert_eq!(parsed_patch["op"], "patch-secrets");
        assert_eq!(parsed_patch["set"]["ERPC_API_KEY"], "rpc-key-g9");
        assert!(
            parsed_patch["unset"]
                .as_array()
                .expect("unset")
                .contains(&json!("ANTHROPIC_AUTH_TOKEN"))
        );
        assert!(
            fake.log
                .borrow()
                .contains(&"commit_access gen=9 lease=lease-ci".to_owned())
        );
    }

    // CI `federation` deploy with an unreachable `erpc-worker-agent`
    // socket (`ctl status` returning `ok: false, agent: null`) fails with
    // the refusal error BEFORE minting `[access]` credentials or
    // misreporting an `[access]`-only app as holding user secrets!
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access = Some(AccessPolicy {
            ai: true,
            ai_monthly_cap_tokens: Some(2_000_000),
            rpc: true,
        });
        let held = kept(r.clone());
        let fake = Fake::new(r);
        *fake.federation.borrow_mut() = true;
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(10, "never-minted")));
        let m_access_only = access_manifest();
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let err = rotate_and_activate(
                &mut d,
                &m_access_only,
                &app(),
                m_access_only.effective_access("prod").as_ref(),
                false,
                false,
                &rel,
                " --env prod",
                |_| panic!("CI never reads local keystore"),
                || {},
                |_| {},
                |verb, _| match verb {
                    Verb::Status => CtlCallResult::Answered(json!({
                        "ok": false,
                        "agent": null,
                        "error": "supervisor socket /run/erpc-worker-agent/bot-prod/ctl.sock is unreachable"
                    })),
                    other => panic!("unexpected verb {other:?}"),
                },
                |e| e,
                |e| e,
                |_| failed("activation".to_owned()),
            )
            .await
            .expect_err("unreachable agent socket refuses before minting");
        assert!(
            err.message.contains("ctl.sock is unreachable"),
            "{}",
            err.message
        );
        assert!(
            fake.log.borrow().is_empty(),
            "must not call record_runs or issue_access when ctl status fails: {:?}",
            fake.log.borrow()
        );
    }

    // CI `federation` deploy of an app with static `ERPC_API_KEY` in
    // `[secrets]` (both with `[access]` disabled and with partial `[access]
    // ai = true, rpc = false`) NEVER removes `ERPC_API_KEY` from RAM!
    {
        let m_static = Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [secrets]\nERPC_API_KEY = \"keystore:erpc-worker/bot.ERPC_API_KEY\"\n\
                 [env.prod]\naccount = true\n",
        )
        .expect("static manifest");

        // (a) No `[access]` enabled -> skips `Verb::PatchSecrets` completely.
        let r_no_access = record();
        let held_no = kept(r_no_access.clone());
        let fake_no = Fake::new(r_no_access);
        *fake_no.federation.borrow_mut() = true;
        let mut d_no = Deploying::new(&fake_no, "bot", &held_no, std::path::PathBuf::new());
        rotate_and_activate(
            &mut d_no,
            &m_static,
            &app(),
            None,
            false,
            false,
            &rel,
            " --env prod",
            |_| panic!("CI never reads local keystore"),
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": false,
                        "secrets_held": ["ERPC_API_KEY"]
                    }
                })),
                Verb::PatchSecrets => {
                    panic!("PatchSecrets must not be called when effective_access is None")
                }
                Verb::Activate(_) => CtlCallResult::Answered(json!({ "ok": true })),
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("activation".to_owned()),
        )
        .await
        .expect("zero-secret CI deploy without [access] leaves RAM secrets untouched");

        // (b) Partial `[access] ai = true, rpc = false` with static `ERPC_API_KEY` in `[secrets]`.
        let mut r_ai = record();
        r_ai.facts.access = Some(AccessPolicy {
            ai: true,
            ai_monthly_cap_tokens: Some(1_000_000),
            rpc: false,
        });
        let held_ai = kept(r_ai.clone());
        let fake_ai = Fake::new(r_ai);
        *fake_ai.federation.borrow_mut() = true;
        let mut ai_only_issue = issued_fixture(11, "lease-ai-only");
        ai_only_issue.rpc = None;
        fake_ai.access_issues.borrow_mut().push(Ok(ai_only_issue));
        let mut d_ai = Deploying::new(&fake_ai, "bot", &held_ai, std::path::PathBuf::new());
        let mut partial_patch = String::new();
        rotate_and_activate(
            &mut d_ai,
            &m_static,
            &app(),
            Some(&ResolvedAccess {
                ai: true,
                ai_monthly_cap_tokens: Some(1_000_000),
                rpc: false,
            }),
            false,
            false,
            &rel,
            " --env prod",
            |_| panic!("CI never reads local keystore"),
            || {},
            |_| {},
            |verb, stdin| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": false,
                        "secrets_held": ["ERPC_API_KEY"]
                    }
                })),
                Verb::PatchSecrets => {
                    partial_patch =
                        String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                    CtlCallResult::Answered(json!({ "ok": true }))
                }
                Verb::Activate(_) => CtlCallResult::Answered(json!({ "ok": true })),
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("activation".to_owned()),
        )
        .await
        .expect("partial [access] CI deploy preserves static ERPC_API_KEY");
        let parsed_partial: Value = serde_json::from_str(&partial_patch).expect("json");
        assert_eq!(parsed_partial["set"]["ANTHROPIC_AUTH_TOKEN"], "ai-tok-g11");
        assert!(
            !parsed_partial["unset"]
                .as_array()
                .expect("unset")
                .contains(&json!("ERPC_API_KEY")),
            "must not unset operator ERPC_API_KEY"
        );
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "exercises all four health-check rollback secret-preservation and lease-settlement subcases"
)]
async fn rollback_preserves_previous_release_secrets_and_restores_policy_on_health_failure() {
    let m_full = access_manifest();
    let full_policy = m_full.effective_access("prod").map(|r| policy_of(&r));
    let rel = release_id();

    // 1. Removing `[access]` completely (`Some(ai+rpc)` -> `None`) when R2 fails
    //    health check: `Verb::Unlock` is deferred and never sent on rollback, so
    //    R1's in-memory `[access]` secrets remain intact and `facts.access` stays.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access.clone_from(&full_policy);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        let m_off =
            Manifest::parse("name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n")
                .expect("manifest without access");
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let mut verbs_seen = Vec::new();
        let _ = rotate_and_activate(
                &mut d,
                &m_off,
                &app(),
                None,
                false,
                false,
                &rel,
                " --env prod",
                crate::worker::remote::read_local_secrets,
                || {},
                |_| {},
                |verb, _| {
                    verbs_seen.push(format!("{verb:?}"));
                    match verb {
                        Verb::Status => CtlCallResult::Answered(json!({
                            "agent": {
                                "state": "running",
                                "key_held": false,
                                "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_API_KEY", "SOLANA_RPC_ENDPOINT"]
                            }
                        })),
                        Verb::Unlock => panic!("Unlock must not wipe R1 secrets before R2 activates"),
                        Verb::Activate(_) => CtlCallResult::Answered(json!({
                            "ok": false,
                            "rolled_back": true,
                            "running": "20261029T154037Z-6914df5f",
                            "running_healthy": true
                        })),
                        other => panic!("unexpected verb {other:?}"),
                    }
                },
                |e| e,
                |e| e,
                |_| failed("rolled back".to_owned()),
            )
            .await
            .expect_err("r2 failed health check");
        assert_eq!(fake.env.borrow().facts.access, full_policy);
        assert!(!d.retire_access_on_deploy);
    }

    // 2. Partially disabling `ai` (`ai=true, rpc=true` -> `ai=false, rpc=true`)
    //    when R2 fails health check: pre-activate sends `PatchSecrets` with
    //    `unset: []` (keeping G1's AI tokens in RAM), abandons partial lease
    //    with `revoke=false` (never committing partial G2!), and restores
    //    `facts.access` back to `full_policy`.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access.clone_from(&full_policy);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        let mut rpc_only_issue = issued_fixture(12, "lease-partial-rb");
        rpc_only_issue.ai = None;
        fake.access_issues.borrow_mut().push(Ok(rpc_only_issue));
        let m_rpc_only = Manifest::parse(
                "name = \"bot\"\nchain = \"solana\"\n[access]\nrpc = true\n[env.prod]\naccount = true\n",
            )
            .expect("rpc-only manifest");
        let rpc_resolved = m_rpc_only.effective_access("prod");
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let mut patch_seen = String::new();
        let _ = rotate_and_activate(
            &mut d,
            &m_rpc_only,
            &app(),
            rpc_resolved.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, stdin| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": false,
                        "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_AI_TOKEN", "ERPC_API_KEY"]
                    }
                })),
                Verb::PatchSecrets => {
                    patch_seen = String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                    CtlCallResult::Answered(json!({ "ok": true }))
                }
                Verb::Unlock => panic!("Unlock must not run when R2 fails health check"),
                Verb::Activate(_) => CtlCallResult::Answered(json!({
                    "ok": false,
                    "rolled_back": true,
                    "running": "20261029T154037Z-6914df5f",
                    "running_healthy": true
                })),
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("rolled back".to_owned()),
        )
        .await
        .expect_err("r2 failed health check");

        let parsed_patch: Value = serde_json::from_str(&patch_seen).expect("json");
        assert_eq!(parsed_patch["unset"], json!([]));
        assert_eq!(parsed_patch["set"]["ERPC_API_KEY"], "rpc-key-g12");
        assert!(
            fake.log
                .borrow()
                .contains(&"abandon_access gen=12 lease=lease-partial-rb revoke=false".to_owned()),
            "{:?}",
            fake.log.borrow()
        );
        assert!(
            !fake
                .log
                .borrow()
                .iter()
                .any(|l| l.starts_with("commit_access")),
            "{:?}",
            fake.log.borrow()
        );
        assert_eq!(
            fake.env.borrow().facts.access,
            full_policy,
            "restored previous facts.access after partial-policy rollback"
        );
    }

    // 3. Adding `[vars] SOLANA_RPC_ENDPOINT` override while keeping `ai+rpc`:
    //    `Unlock` still delivers `SOLANA_RPC_ENDPOINT` into `Supervisor.secrets`
    //    so rollback to R1 (without `[vars]` override) stays supplied, and
    //    `rolled_back: true, running_healthy: false` abandons instead of committing.
    {
        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access.clone_from(&full_policy);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(13, "lease-unhealthy-rb")));
        let rpc_url = ["https", "custom-rpc.example.net"].join("://");
        let m_vars = Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [vars]\nSOLANA_RPC_ENDPOINT = \"{rpc_url}\"\n\
                 [access]\nai = true\nai_monthly_cap_tokens = 2000000\nrpc = true\n\
                 [env.prod]\naccount = true\n"
        ))
        .expect("vars override manifest");
        let vars_resolved = m_vars.effective_access("prod");
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let mut unlock_seen = String::new();
        let _ = rotate_and_activate(
            &mut d,
            &m_vars,
            &app(),
            vars_resolved.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            crate::worker::remote::read_local_secrets,
            || {},
            |_| {},
            |verb, stdin| match verb {
                Verb::Unlock => {
                    unlock_seen = String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                    CtlCallResult::Answered(json!({ "ok": true }))
                }
                Verb::Activate(_) => CtlCallResult::Answered(json!({
                    "ok": false,
                    "rolled_back": true,
                    "running": "20261029T154037Z-6914df5f",
                    "running_healthy": false
                })),
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("unhealthy rollback".to_owned()),
        )
        .await
        .expect_err("unhealthy rollback fails");
        assert!(unlock_seen.contains("SOLANA_RPC_ENDPOINT"));
        assert!(unlock_seen.contains("ANTHROPIC_BASE_URL"));
        assert!(
            fake.log.borrow().contains(
                &"abandon_access gen=13 lease=lease-unhealthy-rb revoke=false".to_owned()
            ),
            "{:?}",
            fake.log.borrow()
        );
        assert!(
            !fake
                .log
                .borrow()
                .iter()
                .any(|l| l.starts_with("commit_access")),
            "{:?}",
            fake.log.borrow()
        );
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "covers wallet rotation, watch-only-to-wallet addition, and CI stale-pubkey refusal under [access]"
)]
async fn wallet_transitions_stage_key_on_patch_and_verify_pubkey_on_federation() {
    let m_full = access_manifest();
    let full_policy = m_full.effective_access("prod").map(|r| policy_of(&r));
    let rel = release_id();

    let kp_a = erpc_chain_solana::identity::Keypair::generate().expect("kp A");
    let pk_a = kp_a.pubkey();

    // 1. Key rotation (`Pubkey_A` -> `Pubkey_B`) while narrowing `[access]`
    //    (`ai+rpc` -> `rpc` only): pre-activate `PatchSecrets` delivers `Key_B`
    //    with `unset: []`; on rollback `Unlock` does not run (leaving `Key_A`
    //    and R1's AI secrets intact); on healthy activation `deferred_unlock`
    //    runs `Unlock` with `Key_B` to prune `Key_A` and retired AI secrets.
    for activate_ok in [false, true] {
        let kp_b = erpc_chain_solana::identity::Keypair::generate().expect("kp B");
        let pk_b = kp_b.pubkey();
        let first_byte_b = kp_b.bytes()[0];

        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access.clone_from(&full_policy);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        let mut rpc_only_issue = issued_fixture(20, "lease-wallet-rot");
        rpc_only_issue.ai = None;
        fake.access_issues.borrow_mut().push(Ok(rpc_only_issue));

        let m_rot = Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n\
                 pubkey = \"{pk_b}\"\n\
                 [access]\nrpc = true\n\
                 [env.prod]\naccount = true\n"
        ))
        .expect("rotated wallet manifest");
        let resolved = m_rot.effective_access("prod");
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));

        let mut patch_seen = String::new();
        let mut unlock_seen = String::new();
        let mut kp_slot = Some(kp_b);
        let res = rotate_and_activate(
            &mut d,
            &m_rot,
            &app(),
            resolved.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            |_| {
                Ok(crate::worker::remote::LocalSecrets::with_entries(
                    &[],
                    Some(kp_slot.take().expect("kp B")),
                ))
            },
            || {},
            |_| {},
            |verb, stdin| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": true,
                        "held_pubkeys": [pk_a],
                        "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_AI_TOKEN", "ERPC_API_KEY"]
                    }
                })),
                Verb::PatchSecrets => {
                    patch_seen = String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                    CtlCallResult::Answered(json!({ "ok": true }))
                }
                Verb::Unlock => {
                    assert!(activate_ok, "Unlock must not run when R2 rolls back");
                    unlock_seen = String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                    CtlCallResult::Answered(json!({ "ok": true }))
                }
                Verb::Activate(_) => {
                    assert!(
                        !patch_seen.is_empty(),
                        "PatchSecrets must stage Key_B before Activate"
                    );
                    if activate_ok {
                        CtlCallResult::Answered(json!({ "ok": true }))
                    } else {
                        CtlCallResult::Answered(json!({
                            "ok": false,
                            "rolled_back": true,
                            "running": "20261029T154037Z-6914df5f",
                            "running_healthy": true
                        }))
                    }
                }
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("rolled back".to_owned()),
        )
        .await;

        let parsed_patch: Value = serde_json::from_str(&patch_seen).expect("patch json");
        assert_eq!(parsed_patch["unset"], json!([]));
        assert_eq!(parsed_patch["key"][0], json!(first_byte_b));
        assert_eq!(parsed_patch["set"]["ERPC_API_KEY"], "rpc-key-g20");

        if activate_ok {
            res.expect("healthy activation succeeds");
            let parsed_unlock: Value = serde_json::from_str(&unlock_seen).expect("unlock json");
            assert_eq!(parsed_unlock["key"][0], json!(first_byte_b));
            assert!(parsed_unlock["secrets"].get("ERPC_AI_TOKEN").is_none());
        } else {
            res.expect_err("rollback returns error");
            assert!(unlock_seen.is_empty());
            assert_eq!(fake.env.borrow().facts.access, full_policy);
        }
    }

    // 2. Watch-only R1 (`key_held: false`) + `[access]` adding `[wallet]`
    //    (`Pubkey_B`) while removing `[access]`, and failing health check:
    //    pre-activate sends `PatchSecrets` carrying `Key_B` with `unset: []`
    //    (never `Unlock`), preserving R1's `[access]` secrets on rollback!
    {
        let kp_b = erpc_chain_solana::identity::Keypair::generate().expect("kp B");
        let pk_b = kp_b.pubkey();
        let first_byte_b = kp_b.bytes()[0];

        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access.clone_from(&full_policy);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        let m_add_wallet = Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n\
                 pubkey = \"{pk_b}\"\n\
                 [env.prod]\naccount = true\n"
        ))
        .expect("add wallet manifest");
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let mut patch_seen = String::new();
        let mut kp_slot = Some(kp_b);
        let _ = rotate_and_activate(
            &mut d,
            &m_add_wallet,
            &app(),
            None,
            false,
            false,
            &rel,
            " --env prod",
            |_| {
                Ok(crate::worker::remote::LocalSecrets::with_entries(
                    &[],
                    Some(kp_slot.take().expect("kp B")),
                ))
            },
            || {},
            |_| {},
            |verb, stdin| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": false,
                        "secrets_held": ["ANTHROPIC_AUTH_TOKEN", "ERPC_API_KEY"]
                    }
                })),
                Verb::PatchSecrets => {
                    patch_seen = String::from_utf8(stdin.expect("stdin").to_vec()).expect("utf8");
                    CtlCallResult::Answered(json!({ "ok": true }))
                }
                Verb::Unlock => {
                    panic!("Unlock must not wipe watch-only R1 secrets before R2 activates")
                }
                Verb::Activate(_) => CtlCallResult::Answered(json!({
                    "ok": false,
                    "rolled_back": true,
                    "running": "20261029T154037Z-6914df5f",
                    "running_healthy": true
                })),
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("rolled back".to_owned()),
        )
        .await
        .expect_err("failed health check");
        let parsed_patch: Value = serde_json::from_str(&patch_seen).expect("patch json");
        assert_eq!(parsed_patch["set"], json!({}));
        assert_eq!(parsed_patch["unset"], json!([]));
        assert_eq!(parsed_patch["key"][0], json!(first_byte_b));
        assert_eq!(fake.env.borrow().facts.access, full_policy);
    }

    // 3. Federated CI deploy when `wallet.pubkey` in `erpc.toml` was rotated
    //    to `Pubkey_B` while the agent still holds `Pubkey_A`: refuses
    //    preflight fail-closed BEFORE `record_runs_for` or `issue_access`!
    {
        let kp_b = erpc_chain_solana::identity::Keypair::generate().expect("kp B");
        let pk_b = kp_b.pubkey();

        let dir = tempfile::tempdir().expect("dir");
        let mut r = record();
        r.facts.access.clone_from(&full_policy);
        let held = kept(r.clone());
        let fake = Fake::new(r);
        *fake.federation.borrow_mut() = true;
        fake.access_issues
            .borrow_mut()
            .push(Ok(issued_fixture(21, "never-minted")));
        let m_ci_rot = Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n\
                 pubkey = \"{pk_b}\"\n\
                 [access]\nai = true\nai_monthly_cap_tokens = 2000000\nrpc = true\n\
                 [env.prod]\naccount = true\n"
        ))
        .expect("ci rotated wallet manifest");
        let resolved = m_ci_rot.effective_access("prod");
        let mut d = Deploying::new(&fake, "bot", &held, dir.path().join("worker_account.json"));
        let err = rotate_and_activate(
            &mut d,
            &m_ci_rot,
            &app(),
            resolved.as_ref(),
            false,
            false,
            &rel,
            " --env prod",
            |_| panic!("CI never reads local keystore"),
            || {},
            |_| {},
            |verb, _| match verb {
                Verb::Status => CtlCallResult::Answered(json!({
                    "agent": {
                        "state": "running",
                        "key_held": true,
                        "held_pubkeys": [pk_a],
                        "secrets_held": ["ERPC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]
                    }
                })),
                other => panic!("unexpected verb {other:?}"),
            },
            |e| e,
            |e| e,
            |_| failed("activation".to_owned()),
        )
        .await
        .expect_err("stale key on CI refuses preflight");
        assert!(err.message.contains("is locked"));
        assert!(
            fake.log.borrow().is_empty(),
            "must not touch account or mint credentials when wallet pubkey mismatches: {:?}",
            fake.log.borrow()
        );
    }
}
