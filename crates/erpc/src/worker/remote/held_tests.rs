// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::worker::EnvDetail;
use serde_json::{Value, json};

use super::*;
use crate::worker::account::stand_in::{Fake, refused};

fn record(running: bool) -> EnvDetail {
    serde_json::from_value(json!({
            "name": "prod", "revision": 3, "factsFormat": 2,
            "facts": { "host": "203.0.113.10", "sshUser": null, "sshPort": null,
                "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
                "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {}, "backup": null,
                "desiredCores": null },
            "servers": [{ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60", "slot": "active",
                "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
                "appRunning": running, "state": "active" }],
            "desiredCores": null, "activeCores": 2, "coreOptions": [], "lines": [],
            "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
            "updatedAt": "2026-10-29T15:40:37.000Z"
        }))
        .expect("an environment")
}

fn kept(running: bool) -> Kept {
    Kept {
        manifest: Manifest::parse(
            "name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n",
        )
        .expect("a manifest"),
        record: record(running),
        app_id: "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13".to_owned(),
        uid: "user-100001".to_owned(),
    }
}

fn app() -> App {
    App::at("apps/bot", "prod")
}

/// The steps of a start, each written to the stand-in's log as it runs,
/// failing where asked.
async fn started_on(
    fake: &Fake,
    kept: Option<&Kept>,
    again: bool,
    fail: Option<&str>,
) -> Result<Value, CliError> {
    let step = |name: &str| -> Result<(), CliError> {
        fake.log.borrow_mut().push(name.to_owned());
        if fail == Some(name) {
            Err(failed(format!("{name} failed")))
        } else {
            Ok(())
        }
    };
    start_steps(
        kept.map(|kept| (fake, "bot", kept)),
        &app(),
        again,
        Steps {
            status: || step("status").map(|()| json!({ "agent": { "state": "locked" } })),
            unlock: |_: &Value| step("unlock"),
            start: || step("start").map(|()| json!({ "ok": true })),
        },
    )
    .await
}

async fn started(
    fake: &Fake,
    held: bool,
    again: bool,
    fail: Option<&str>,
) -> Result<Value, CliError> {
    let kept = kept(false);
    started_on(fake, held.then_some(&kept), again, fail).await
}

#[tokio::test]
async fn the_account_records_that_the_app_runs_before_the_key_is_handed_over() {
    let fake = Fake::new(record(false));
    started(&fake, true, false, None).await.expect("started");
    assert_eq!(
        *fake.log.borrow(),
        ["status", "record true", "unlock", "start"]
    );
    // Kept in erpc.toml: nothing is recorded.
    let fake = Fake::new(record(false));
    started(&fake, false, false, None).await.expect("started");
    assert_eq!(*fake.log.borrow(), ["status", "unlock", "start"]);
}

#[tokio::test]
async fn a_record_the_account_does_not_take_hands_nothing_over_and_starts_nothing() {
    let fake = Fake::new(record(false));
    fake.answers
        .borrow_mut()
        .push(refused(409, "app_running_elsewhere", Value::Null));
    let e = started(&fake, true, false, None)
        .await
        .expect_err("refused");
    assert!(e.message.contains("it was not started"), "{}", e.message);
    assert_eq!(*fake.log.borrow(), ["status", "record true"]);
    // A restart says so in its own words.
    let fake = Fake::new(record(false));
    fake.answers
        .borrow_mut()
        .push(refused(409, "app_running_elsewhere", Value::Null));
    let e = started(&fake, true, true, None).await.expect_err("refused");
    assert!(e.message.contains("nothing was restarted"), "{}", e.message);
}

#[tokio::test]
async fn a_failure_after_the_record_says_the_account_now_says_the_app_runs() {
    let fake = Fake::new(record(false));
    let e = started(&fake, true, false, Some("unlock"))
        .await
        .expect_err("failed");
    assert_eq!(*fake.log.borrow(), ["status", "record true", "unlock"]);
    let hint = e.hint.unwrap_or_default();
    assert!(hint.contains("now says the app runs"), "{hint}");
}

#[tokio::test]
async fn a_server_not_reached_has_nothing_recorded_and_an_own_server_nothing_to_record() {
    // The server does not answer: nothing is recorded, nothing handed over.
    let fake = Fake::new(record(false));
    assert!(started(&fake, true, false, Some("status")).await.is_err());
    assert_eq!(*fake.log.borrow(), ["status"]);
    // A server of the person's own: the account has no state for it.
    let mut own = kept(false);
    own.record.servers.clear();
    let fake = Fake::new(own.record.clone());
    started_on(&fake, Some(&own), false, None)
        .await
        .expect("started");
    assert_eq!(*fake.log.borrow(), ["status", "unlock", "start"]);
    let (answer, said) = stop_steps(Some((&fake, "bot", &own)), &app(), || {
        Ok(json!({ "ok": true }))
    })
    .await
    .expect("stopped");
    assert_eq!(said, None);
    assert!(answer.get("accountRecorded").is_none());
    assert_eq!(*fake.written.borrow(), Vec::<bool>::new());
}

async fn stopped(fake: &Fake, running: bool) -> (Value, Option<String>) {
    let kept = kept(running);
    stop_steps(Some((fake, "bot", &kept)), &app(), || {
        fake.log.borrow_mut().push("stop".to_owned());
        Ok(json!({ "ok": true }))
    })
    .await
    .expect("stopped")
}

#[tokio::test]
async fn a_stop_is_recorded_after_it_is_made_and_a_record_not_written_is_said_truly() {
    let fake = Fake::new(record(true));
    let (answer, said) = stopped(&fake, true).await;
    assert_eq!(*fake.log.borrow(), ["stop", "record false"]);
    assert_eq!(answer["accountRecorded"], true);
    assert_eq!(said, None);
    // Busy every time while the account said it runs: run it again.
    let fake = Fake::new(record(true));
    for _ in 0..3 {
        fake.answers
            .borrow_mut()
            .push(refused(429, "rate_limited", json!({ "retryAfter": 0 })));
    }
    let (answer, said) = stopped(&fake, true).await;
    assert_eq!(answer["accountRecorded"], false);
    assert!(said.expect("said").contains("again records it"));
    assert_eq!(answer["accountError"]["again"], true);
    // No server in use: what the account answered, and no "again".
    let fake = Fake::new(record(true));
    fake.answers
        .borrow_mut()
        .push(refused(404, "server_not_found", Value::Null));
    let said = stopped(&fake, true).await.1.expect("said");
    assert!(
        said.contains("did not record it") && !said.contains("again"),
        "{said}"
    );
    // A sign-in to renew: said, with the way to record it after.
    let fake = Fake::new(record(true));
    fake.answers
        .borrow_mut()
        .push(erpc_api::worker::WorkerError::Session("refused".to_owned()));
    let (answer, said) = stopped(&fake, true).await;
    assert!(said.expect("said").contains("erpc login"));
    assert_eq!(answer["accountError"]["signIn"], true);
    // Failing on the account's side: whether it took the write is not
    // known, and that is said.
    let fake = Fake::new(record(true));
    fake.answers
        .borrow_mut()
        .push(refused(500, "internal_error", Value::Null));
    let (answer, said) = stopped(&fake, true).await;
    assert!(said.expect("said").contains("did not say whether"));
    assert_eq!(answer["accountError"]["unknown"], true);
}

#[tokio::test]
async fn a_start_whose_record_may_have_been_taken_says_the_account_may_say_it_runs() {
    let fake = Fake::new(record(false));
    for _ in 0..3 {
        fake.answers
            .borrow_mut()
            .push(refused(429, "rate_limited", json!({ "retryAfter": 0 })));
    }
    // Busy every time: answered before the write, so not taken.
    let e = started(&fake, true, false, None)
        .await
        .expect_err("not recorded");
    assert!(!e.hint.unwrap_or_default().contains("may have taken it"));
    assert!(!fake.log.borrow().contains(&"unlock".to_owned()));
    // Out of reach, failing, or taken and answered in a newer form:
    // the account may have taken it.
    for unknown in [
        refused(500, "internal_error", Value::Null),
        erpc_api::worker::WorkerError::Api(erpc_api::ApiError::Status(502)),
        erpc_api::worker::WorkerError::NewerFormat {
            found: 3,
            after_write: true,
        },
    ] {
        let fake = Fake::new(record(false));
        fake.answers.borrow_mut().push(unknown);
        let e = started(&fake, true, false, None)
            .await
            .expect_err("not recorded");
        assert!(e.hint.unwrap_or_default().contains("may have taken it"));
        assert!(!fake.log.borrow().contains(&"unlock".to_owned()));
    }
}

#[test]
fn an_environment_kept_in_the_account_is_compared_with_this_machines_list_by_its_address() {
    let dir = tempfile::tempdir().expect("a directory");
    let this = dir.path().join("bot");
    let other = dir.path().join("relay");
    std::fs::create_dir_all(&this).expect("made");
    std::fs::create_dir_all(&other).expect("made");
    std::fs::write(
            this.join("erpc.toml"),
            "name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n[env.staging]\naccount = true\n",
        )
        .expect("written");
    std::fs::write(
            other.join("erpc.toml"),
            "name = \"relay\"\nchain = \"solana\"\n[env.prod]\nhost = \"203.0.113.10\"\n[env.dev]\nhost = \"198.51.100.7\"\n",
        )
        .expect("written");
    let m = Manifest::load(&this.join("erpc.toml")).expect("read");
    let entries = vec![erpc_worker::index::Entry {
        name: "relay".to_owned(),
        dir: other.clone(),
    }];
    let no_item = |_: &str, _: &str, _: &str| -> Result<Option<Env>, String> { Ok(None) };
    let listed = || Ok(listed_besides(&this, (&m, "prod"), &entries, &no_item));
    let sharing = sharing_host_in(&m, "prod", "203.0.113.10", listed).expect("compared");
    // Everything there was read: no fixing settles it.
    assert!(!sharing.unread, "{sharing:?}");
    let shared = sharing.named;
    // The other app's environment at the address, and this app's other
    // environment kept in the account, which may be on it.
    assert!(
        shared
            .iter()
            .any(|n| n.contains("relay") && n.contains("prod")),
        "{shared:?}"
    );
    assert!(shared.iter().any(|n| n.contains("staging")), "{shared:?}");
    assert!(!shared.iter().any(|n| n.contains("dev")), "{shared:?}");
    // An environment whose server could not be read is said so.
    let unread = || {
        Ok(vec![Listed {
            name: "relay --env prod".to_owned(),
            record: None,
            in_account: false,
        }])
    };
    let sharing = sharing_host_in(&m, "prod", "203.0.113.10", unread).expect("compared");
    assert!(sharing.unread && sharing.named.len() == 1, "{sharing:?}");
    // An environment the manifest does not have is refused.
    let listed = || Ok(Vec::new());
    assert!(sharing_host_in(&m, "gone", "203.0.113.10", listed).is_err());
}
