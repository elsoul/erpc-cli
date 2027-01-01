// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use serde_json::json;

use super::stand_in::{Fake, refused};
use super::*;

const APP_ID: &str = "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13";
const SERVER_ID: &str = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60";
const LINE_ID: &str = "c47a1e09-3b6d-4c28-a5f1-98e2d0b7a314";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

fn env_detail() -> EnvDetail {
    serde_json::from_value(json!({
        "name": "prod",
        "revision": 7,
        "factsFormat": 2,
        "facts": {
            "desiredCores": 4, "host": "203.0.113.10", "sshUser": "ubuntu", "sshPort": null,
            "hostKey": HOST_KEY,
            "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": ["0.0.0.0/0"] },
            "starting": {}, "backup": null
        },
        "servers": [{
            "id": SERVER_ID, "slot": "active", "cores": 2, "memoryGb": 8, "region": "amsterdam",
            "hourly": true, "appRunning": true, "state": "active"
        }],
        "desiredCores": 4, "activeCores": 2, "coreOptions": [1, 2, 4, 8],
        "lines": [
            { "id": LINE_ID, "kind": "grpc", "hourly": true, "pending": false, "state": "active",
              "endpoint": "grpc.example.net:443" },
            { "id": SERVER_ID, "kind": "unlimited", "hourly": true, "pending": true,
              "state": "provisioning", "endpoint": null }
        ],
        "refStates": { "backup": null },
        "deployed": { "release": "20261029T154037Z-6914df5f", "at": "2026-10-29T15:40:37.000Z" },
        "deployedApp": null,
        "updatedAt": "2026-10-29T15:40:37.000Z"
    }))
    .expect("an environment")
}

fn app() -> App {
    App::at("apps/bot", "prod")
}

#[test]
fn a_pin_is_kept_per_account_app_and_environment_and_names_no_account() {
    let key = pin_key("user-100001", "bot", "prod");
    assert!(key.ends_with("/bot/prod"), "{key}");
    assert!(!key.contains("100001"), "{key}");
    assert_eq!(key, pin_key("user-100001", "bot", "prod"));
    assert_ne!(key, pin_key("user-200002", "bot", "prod"));
    assert_ne!(key, pin_key("user-100001", "bot", "staging"));
}

#[test]
fn what_the_account_says_is_trusted_once_by_a_person_and_then_as_pinned() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("worker_account.json");
    let key = pin_key("user-100001", "bot", "prod");
    let now = Anchor::of(APP_ID, &env_detail());
    // No terminal: a first sighting is refused, shown, and not pinned.
    let e = trust(&path, &key, ("bot", &app()), &now, false, |_| {
        panic!("nobody is asked without a terminal")
    })
    .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert!(e.message.contains("203.0.113.10"), "{}", e.message);
    assert!(e.message.contains("SHA256:"), "{}", e.message);
    assert!(!e.message.contains("AAAAC3"), "{}", e.message);
    assert_eq!(pinned(&path, &key).expect("reads"), None);
    // A person says no: nothing pinned.
    let e = trust(&path, &key, ("bot", &app()), &now, true, |_| Ok(false)).expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert_eq!(pinned(&path, &key).expect("reads"), None);
    // Yes: pinned, and the next time nobody is asked.
    trust(&path, &key, ("bot", &app()), &now, true, |_| Ok(true)).expect("trusted");
    assert_eq!(pinned(&path, &key).expect("reads").as_ref(), Some(&now));
    trust(&path, &key, ("bot", &app()), &now, false, |_| {
        panic!("the same is not asked again")
    })
    .expect("as pinned");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .expect("a file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // The account then says another host key: shown as a change, and
    // refused without a person.
    let mut moved = env_detail();
    moved.facts.host_key = Some("ssh-ed25519 AAAA".to_owned());
    let changed = Anchor::of(APP_ID, &moved);
    let e = trust(&path, &key, ("bot", &app()), &changed, false, |_| {
        panic!("nobody is asked without a terminal")
    })
    .expect_err("refused");
    assert!(e.message.contains("→"), "{}", e.message);
    assert_eq!(pinned(&path, &key).expect("reads").as_ref(), Some(&now));
}

#[test]
fn a_change_shows_what_changed_and_an_app_made_again() {
    let before = Anchor::of(APP_ID, &env_detail());
    let mut moved = env_detail();
    moved.facts.host = Some("198.51.100.20".to_owned());
    let now = Anchor::of("2c1d5e3a-7b4f-4a9e-8d6c-0f1e2a3b4c5d", &moved);
    let sighting = sighting(Some(&before), &now);
    assert_eq!(sighting, Sighting::Changed(before.clone()));
    let text = shown_sighting("bot", "prod", &sighting, &now);
    assert!(text.contains("203.0.113.10  →  198.51.100.20"), "{text}");
    assert!(text.contains("made again"), "{text}");
    // An unchanged field is not shown.
    assert!(!text.contains("ubuntu"), "{text}");
    assert_eq!(sighting_of_same(&before), Sighting::Same);
}

#[test]
fn the_same_server_said_another_way_is_the_same_anchor() {
    let given = Anchor::of(APP_ID, &env_detail());
    // The defaults erpc uses, said or left out; a host key's comment.
    let mut plain = env_detail();
    plain.facts.ssh_user = Some("ubuntu".to_owned());
    plain.facts.ssh_port = Some(22);
    plain.facts.host_key = Some(format!("{HOST_KEY} root@box"));
    assert_eq!(Anchor::of(APP_ID, &plain), given);
    let mut root = env_detail();
    root.facts.ssh_user = None;
    let mut said_root = env_detail();
    said_root.facts.ssh_user = Some("root".to_owned());
    assert_eq!(Anchor::of(APP_ID, &root), Anchor::of(APP_ID, &said_root));
    // Another port is another anchor.
    let mut other = env_detail();
    other.facts.ssh_port = Some(2222);
    assert_ne!(Anchor::of(APP_ID, &other), given);
}

fn sighting_of_same(a: &Anchor) -> Sighting {
    sighting(Some(a), a)
}

#[test]
fn a_pins_file_that_cannot_be_read_is_an_error_not_an_empty_list() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("worker_account.json");
    std::fs::write(&path, b"{ not json").expect("written");
    let anchor = Anchor::of(APP_ID, &env_detail());
    assert!(pinned(&path, "k").is_err());
    assert!(pin(&path, "k", &anchor).is_err());
    assert_eq!(std::fs::read(&path).expect("kept"), b"{ not json");
}

#[test]
fn a_pin_left_is_said_only_where_one_may_be_and_named_only_at_its_address() {
    let dir = tempfile::tempdir().expect("a directory");
    let hosts = dir.path().join("vps_hosts.json");
    let trust = dir.path().join("worker_account.json");
    let server = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60".to_owned();
    let ended = std::slice::from_ref(&server);
    let host = Some("203.0.113.10");
    let by_id = json!({ "hostKey": HOST_KEY, "user": "root", "port": 22, "vpsId": 0,
            "accountServer": server, "keyOnly": true });
    let by_key = json!({ "hostKey": HOST_KEY, "user": "root", "port": 22,
            "vpsId": 570_059, "keyOnly": true });
    let forget = |pins: &Value, ended: &[String]| {
        std::fs::write(&hosts, pins.to_string()).expect("pinned");
        forget_ended_hosts(&hosts, (&trust, "k"), (ended, host))
    };
    // Nothing ended: nothing is read, whatever cannot be.
    std::fs::write(&trust, b"{ not json").expect("written");
    assert_eq!(forget(&json!({ "203.0.113.10": by_key }), &[]), Ok(vec![]));
    // What this machine trusts unread: the pin known by the id goes; with
    // no pin left that has no account id, nothing could stay.
    assert_eq!(
        forget(&json!({ "203.0.113.10": by_id }), ended),
        Ok(vec!["203.0.113.10".to_owned()])
    );
    // One with no account id may be it: said, named at its address only.
    let left = forget(&json!({ "203.0.113.10": by_key }), ended).expect_err("may stay");
    assert!(left.error.contains("worker_account.json"), "{}", left.error);
    assert_eq!(left.host.as_deref(), host);
    let left = forget(&json!({ "203.0.113.20": by_key }), ended).expect_err("may stay");
    assert_eq!(left.host, None);
    // The pins unreadable: said, with the address the caller knows.
    std::fs::write(&hosts, b"{ not json").expect("written");
    let left = forget_ended_hosts(&hosts, (&trust, "k"), (ended, host)).expect_err("unread");
    assert!(left.error.contains("vps_hosts.json"), "{}", left.error);
    assert_eq!(left.host.as_deref(), host);
}

#[test]
fn status_says_servers_by_slot_and_size_and_lines_by_kind_never_a_number() {
    let env = env_detail();
    let said = account_said(&env).join("\n");
    assert!(said.contains("ERPC Worker (in use)"), "{said}");
    assert!(said.contains("2 vCPU, 8 GB memory"), "{said}");
    assert!(
        !said.contains("VPS") && !said.contains("server ("),
        "{said}"
    );
    assert!(said.contains("amsterdam"), "{said}");
    assert!(said.contains("app running"), "{said}");
    assert!(
        said.contains("4 vCPU asked for; the server in use has 2"),
        "{said}"
    );
    assert!(said.contains("gRPC line"), "{said}");
    assert!(said.contains("grpc.example.net:443"), "{said}");
    assert!(said.contains("Unlimited RPC line"), "{said}");
    assert!(said.contains("endpoint not ready"), "{said}");
    assert!(
        !said.contains(SERVER_ID) && !said.contains(LINE_ID),
        "{said}"
    );
    let json = account_json(&env);
    assert_eq!(json["servers"][0]["slot"], "active");
    assert_eq!(json["servers"][0]["cores"], 2);
    assert_eq!(json["lines"][1]["pending"], true);
    assert_eq!(json["deployed"]["release"], "20261029T154037Z-6914df5f");
    assert!(json["servers"][0].get("refId").is_none());
    assert_eq!(json["lines"][0]["bundlePart"], false);
    // No price the account gives for the server: none said.
    assert!(!said.contains("an hour"), "{said}");
    assert_eq!(json["servers"][0]["hourlyCents"], Value::Null);
    // One it gives: said with the server, and in `--json`.
    let mut charged = env_detail();
    charged.servers[0].hourly_cents = Some(11);
    let said = account_said(&charged).join("\n");
    assert!(said.contains("hourly €0.11 an hour app running"), "{said}");
    assert_eq!(account_json(&charged)["servers"][0]["hourlyCents"], 11);
    // Nought: none said.
    charged.servers[0].hourly_cents = Some(0);
    assert!(!account_said(&charged).join("\n").contains("an hour"));
    // A line bought as part of a Bundle: said so in place of whether
    // it is paid by the hour.
    let mut part = env_detail();
    part.lines[0].bundle_part = true;
    let said = account_said(&part).join("\n");
    assert!(
        said.contains("gRPC line active part of a Bundle grpc.example.net:443"),
        "{said}"
    );
    assert!(!said.contains("gRPC line active hourly"), "{said}");
    assert_eq!(account_json(&part)["lines"][0]["bundlePart"], true);
    // No server yet: said so.
    let mut empty = env_detail();
    empty.servers.clear();
    assert!(
        account_said(&empty)
            .iter()
            .any(|l| l.contains("no server yet"))
    );
}

#[test]
fn an_environment_kept_in_an_older_form_is_refused_not_read_as_without_a_server() {
    assert!(current_format(&app(), &env_detail()).is_ok());
    let mut older = env_detail();
    older.facts_format = 1;
    let e = current_format(&app(), &older).expect_err("refused");
    assert!(e.message.contains("older form"), "{}", e.message);
}

#[test]
fn a_line_and_a_server_say_their_state_each_in_its_own_word() {
    let said = account_said(&env_detail()).join("\n");
    assert!(
        said.contains("gRPC line  active") || said.contains("gRPC line active"),
        "{said}"
    );
}

#[test]
fn what_the_account_sent_is_cleaned_before_it_is_printed() {
    let mut env = env_detail();
    env.servers[0].region = Some("amster\u{1b}[2Jdam\u{202e}".to_owned());
    let said = account_said(&env).join("\n");
    assert!(
        !said.contains('\u{1b}') && !said.contains('\u{202e}'),
        "{said:?}"
    );
}

#[test]
fn the_server_facts_are_the_accounts_with_no_server_or_line_by_number() {
    let facts = facts_env(&env_detail());
    assert!(facts.account);
    assert_eq!(facts.host.as_deref(), Some("203.0.113.10"));
    assert_eq!(facts.ssh_user.as_deref(), Some("ubuntu"));
    assert_eq!(facts.firewall.ssh_allow.len(), 1);
    assert!(facts.resource.is_none() && facts.lines.is_empty() && facts.starting.is_empty());
}

#[test]
fn a_command_that_does_not_read_the_account_refuses_an_environment_kept_there() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("erpc.toml");
    std::fs::write(
        &path,
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n",
    )
    .expect("erpc.toml");
    let app = App::at(dir.path(), "prod");
    let e = crate::worker::load_env(&app).expect_err("refused");
    assert!(
        e.message.contains("kept in the ERPC account"),
        "{}",
        e.message
    );
    assert!(
        e.hint
            .as_deref()
            .unwrap_or_default()
            .contains("erpc worker status")
    );
    let (_, m) = crate::worker::load(&app.dir).expect("read");
    assert!(kept_there(&m, "prod"));
    assert!(!kept_there(&m, "staging"));
}

fn manifest() -> Manifest {
    Manifest::parse("name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n")
        .expect("a manifest")
}

fn never(_: &str) -> Result<bool, String> {
    panic!("nobody is asked")
}

#[tokio::test]
async fn a_pinned_record_is_handed_to_ssh_as_server_facts_never_as_erpc_toml() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let fake = Fake::new(env_detail());
    pin(
        &pins,
        &pin_key("user-100001", "bot", "prod"),
        &Anchor::of(APP_ID, &env_detail()),
    )
    .expect("pinned");
    let kept = for_ssh(&fake, &app(), &manifest(), &pins, false, never)
        .await
        .expect("handed over");
    let env = &kept.manifest.env["prod"];
    assert!(env.account);
    assert_eq!(env.host.as_deref(), Some("203.0.113.10"));
    assert_eq!(env.ssh_user.as_deref(), Some("ubuntu"));
    assert_eq!(env.host_key.as_deref(), Some(HOST_KEY));
    assert!(env.resource.is_none() && env.lines.is_empty());
    assert_eq!(kept.record.servers.len(), 1);
}

#[tokio::test]
async fn a_record_not_trusted_yet_is_asked_about_at_a_terminal_only() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let fake = Fake::new(env_detail());
    // Nobody at a terminal (or --json): refused, and nothing pinned.
    let e = for_ssh(&fake, &app(), &manifest(), &pins, false, never)
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert!(!pins.exists());
    // At a terminal, a no: refused, nothing pinned.
    let e = for_ssh(&fake, &app(), &manifest(), &pins, true, |_| Ok(false))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert!(!pins.exists());
    // A yes: pinned, and handed over.
    for_ssh(&fake, &app(), &manifest(), &pins, true, |_| Ok(true))
        .await
        .expect("trusted");
    assert!(pins.exists());
    // Then the record says another host key: asked again, and without a
    // terminal refused.
    fake.env.borrow_mut().facts.host_key = Some(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFxKi4i8Zcbq0z6y5H3d0r9sXv4iF8bGkqN2ly5pW7tH"
            .to_owned(),
    );
    let e = for_ssh(&fake, &app(), &manifest(), &pins, false, never)
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
}

#[tokio::test]
async fn a_pinned_server_in_use_that_leaves_the_record_is_refused_before_anyone_is_asked() {
    // Pinned with its server in use; then the account ends it, which
    // takes it off the record and leaves the address and host key.
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    pin(
        &pins,
        &pin_key("user-100001", "bot", "prod"),
        &Anchor::of(APP_ID, &env_detail()),
    )
    .expect("pinned");
    let mut ended = env_detail();
    ended.servers.clear();
    // Even at a terminal nobody is asked: refused as gone.
    let e = for_ssh(&Fake::new(ended), &app(), &manifest(), &pins, true, never)
        .await
        .expect_err("refused");
    assert!(e.message.contains("is gone"), "{}", e.message);
}

#[tokio::test]
async fn status_shows_alone_a_record_whose_pinned_server_left_and_asks_nobody() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let key = pin_key("user-100001", "bot", "prod");
    let before = Anchor::of(APP_ID, &env_detail());
    pin(&pins, &key, &before).expect("pinned");
    let mut ended = env_detail();
    ended.servers.clear();
    let fake = Fake::new(ended);
    // At a terminal, still nobody is asked: the record alone, with why.
    match status_plan(&fake, &app(), &manifest(), &pins, true, never)
        .await
        .expect("planned")
    {
        StatusPlan::Alone { text, .. } => assert!(text.contains("is gone"), "{text}"),
        StatusPlan::Reach { .. } => panic!("reached"),
    }
    // The pin is as it was, and the commands still refuse.
    assert_eq!(pinned(&pins, &key).expect("read"), Some(before));
    let e = for_ssh(&fake, &app(), &manifest(), &pins, true, never)
        .await
        .expect_err("refused");
    assert!(e.message.contains("is gone"), "{}", e.message);
    // A record as pinned is reached.
    let fake = Fake::new(env_detail());
    let plan = status_plan(&fake, &app(), &manifest(), &pins, false, never)
        .await
        .expect("planned");
    assert!(matches!(plan, StatusPlan::Reach { .. }));
}

#[tokio::test]
async fn a_pin_written_before_the_server_in_use_was_recorded_is_asked_about_again() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let mut old = Anchor::of(APP_ID, &env_detail());
    old.server = None;
    old.server_recorded = false;
    pin(&pins, &pin_key("user-100001", "bot", "prod"), &old).expect("pinned");
    // The record names no server in use: not read as the same.
    let mut ended = env_detail();
    ended.servers.clear();
    let e = for_ssh(&Fake::new(ended), &app(), &manifest(), &pins, false, never)
        .await
        .expect_err("asked about");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert!(e.message.contains("not recorded"), "{}", e.message);
}

#[tokio::test]
async fn only_a_server_in_use_that_is_active_is_reached() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let mut given_back = env_detail();
    given_back.servers[0].state = account::State::from("available");
    let e = for_ssh(
        &Fake::new(given_back),
        &app(),
        &manifest(),
        &pins,
        true,
        never,
    )
    .await
    .expect_err("refused");
    assert!(
        e.message.contains("is available, not active"),
        "{}",
        e.message
    );
}

#[tokio::test]
async fn a_server_in_use_gone_from_the_account_is_not_reached() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let mut gone = env_detail();
    gone.servers[0].state = account::State::Gone;
    pin(
        &pins,
        &pin_key("user-100001", "bot", "prod"),
        &Anchor::of(APP_ID, &gone),
    )
    .expect("pinned");
    let e = for_ssh(&Fake::new(gone), &app(), &manifest(), &pins, false, never)
        .await
        .expect_err("refused");
    assert!(e.message.contains("is gone"), "{}", e.message);
}

#[test]
fn a_session_that_cannot_give_a_token_is_said_as_a_sign_in_with_its_reason() {
    let e = worker_error(
        "bot",
        &app(),
        &WorkerError::Session("the refresh was refused".to_owned()),
    );
    assert_eq!(e.code, Code::NotSignedIn);
    assert!(
        e.message.contains("the refresh was refused"),
        "{}",
        e.message
    );
    assert!(e.hint.is_some());
}

#[test]
fn a_failed_read_of_the_accounts_id_keeps_the_exit_status_of_its_kind() {
    let e = uid_failed(&erpc_api::ApiError::Unauthorized);
    assert_eq!(e.code, Code::NotSignedIn);
    assert!(e.hint.is_some());
    let e = uid_failed(&erpc_api::ApiError::Status(503));
    assert_eq!(e.code, Code::Network);
    let e = uid_failed(&erpc_api::ApiError::Malformed("cut off".to_owned()));
    assert_eq!(e.code, Code::Network);
    let e = uid_failed(&erpc_api::ApiError::NoAccount);
    assert_eq!(e.code, Code::Failed);
}

#[tokio::test]
async fn a_record_with_no_server_to_reach_or_in_an_older_form_is_not_reached() {
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let mut bare = env_detail();
    bare.facts.host_key = None;
    let fake = Fake::new(bare.clone());
    pin(
        &pins,
        &pin_key("user-100001", "bot", "prod"),
        &Anchor::of(APP_ID, &bare),
    )
    .expect("pinned");
    let e = for_ssh(&fake, &app(), &manifest(), &pins, false, never)
        .await
        .expect_err("refused");
    assert!(
        e.message.contains("no address or host key"),
        "{}",
        e.message
    );
    let mut older = env_detail();
    older.facts_format = 1;
    let e = for_ssh(&Fake::new(older), &app(), &manifest(), &pins, false, never)
        .await
        .expect_err("refused");
    assert!(e.message.contains("older form"), "{}", e.message);
}

#[tokio::test]
async fn whether_the_app_runs_is_written_again_after_a_busy_answer_and_refusals_are_said() {
    let fake = Fake::new(env_detail());
    fake.answers
        .borrow_mut()
        .push(refused(429, "rate_limited", json!({ "retryAfter": 0 })));
    record_running(&fake, &app(), "bot", true)
        .await
        .expect("recorded");
    assert_eq!(*fake.written.borrow(), [true, true]);
    // Running on another server of the environment.
    fake.answers
        .borrow_mut()
        .push(refused(409, "app_running_elsewhere", Value::Null));
    let e = record_running(&fake, &app(), "bot", true)
        .await
        .expect_err("refused");
    assert!(
        e.error.message.contains("another server"),
        "{}",
        e.error.message
    );
    assert!(!e.again);
    // Busy every time: given up after a few, said as the account said it.
    let fake = Fake::new(env_detail());
    for _ in 0..BUSY_TRIES {
        fake.answers
            .borrow_mut()
            .push(refused(429, "rate_limited", json!({ "retryAfter": 0 })));
    }
    let e = record_running(&fake, &app(), "bot", false)
        .await
        .expect_err("busy");
    assert!(e.again);
    assert_eq!(
        fake.written.borrow().len(),
        usize::try_from(BUSY_TRIES).expect("small")
    );
    // No server in use: sending it again does not change that.
    let fake = Fake::new(env_detail());
    fake.answers
        .borrow_mut()
        .push(refused(404, "server_not_found", Value::Null));
    let e = record_running(&fake, &app(), "bot", false)
        .await
        .expect_err("refused");
    assert!(!e.again && e.error.message.contains("no server in use"));
}

#[test]
fn stopping_says_what_is_still_charged_by_the_hour_from_the_accounts_record() {
    let said = still_charged(&env_detail(), "").expect("charged");
    assert!(
        said.starts_with("its server, its gRPC line, its "),
        "{said}"
    );
    assert!(said.contains("delete --release-server"), "{said}");
    // With no ERPC server in use the delete may not end it: a line is
    // ended on the dashboard.
    let mut own = env_detail();
    own.servers.clear();
    let said = still_charged(&own, "").expect("its lines");
    assert!(said.contains("dashboard"), "{said}");
    assert!(said.contains("asks at a terminal"), "{said}");
    let mut free = env_detail();
    free.servers.clear();
    free.lines.clear();
    assert_eq!(still_charged(&free, ""), None);
    // What is gone from the account is ended: not said as charged.
    let mut ended = env_detail();
    for line in &mut ended.lines {
        line.state = account::State::Gone;
    }
    let said = still_charged(&ended, "").expect("the server");
    assert!(said.starts_with("its server:"), "{said}");
    ended.servers[0].state = account::State::Gone;
    assert_eq!(still_charged(&ended, ""), None);
    // A server given back is not billed.
    let mut given_back = env_detail();
    given_back.lines.clear();
    given_back.servers[0].state = account::State::from("available");
    assert_eq!(still_charged(&given_back, ""), None);
    // A cancelled line is ended too.
    let mut cancelled = env_detail();
    cancelled.servers.clear();
    cancelled.lines.truncate(1);
    cancelled.lines[0].state = account::State::from("cancelled");
    assert_eq!(still_charged(&cancelled, ""), None);
}

#[test]
fn a_server_not_active_is_not_reached_and_a_suspended_one_is_told_how_it_comes_back() {
    let mut suspended = env_detail();
    suspended.servers[0].state = account::State::from("suspended");
    let e = reachable(&app(), &suspended, None).expect_err("refused");
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("ERPC Credit") && hint.contains("soon"),
        "{hint}"
    );
    assert!(!hint.contains("end it"), "{hint}");
    // Resuming is never promised: the account makes it conditional.
    assert!(
        hint.contains("may resume") && !hint.contains("resumes it by itself"),
        "{hint}"
    );
    for (lang, may, sure) in [
        (
            erpc_core::i18n::Lang::Ja,
            "再開することがあります",
            "自動で再開します",
        ),
        (erpc_core::i18n::Lang::Zh, "可能会恢复", "它会自行恢复"),
        (
            erpc_core::i18n::Lang::Ru,
            "может возобновиться",
            "возобновится сам",
        ),
    ] {
        let said = crate::cli::i18n::speaking(lang, || {
            reachable(&app(), &suspended, None)
                .expect_err("refused")
                .hint
                .unwrap_or_default()
        });
        assert!(
            said.contains(may) && !said.contains(sure),
            "{lang:?}: {said}"
        );
    }
    // The server is named by its id, which support is asked with.
    let e = reachable(&app(), &suspended, None).expect_err("refused");
    assert!(
        e.message.contains(&suspended.servers[0].id),
        "{}",
        e.message
    );
    // Whatever its `hourly` says: the same hint, with every way it may
    // resume.
    let mut period = suspended.clone();
    period.servers[0].hourly = false;
    let hint = reachable(&app(), &period, None)
        .expect_err("refused")
        .hint
        .unwrap_or_default();
    let hourly = reachable(&app(), &suspended, None)
        .expect_err("refused")
        .hint
        .unwrap_or_default();
    assert_eq!(hint, hourly);
    assert!(
        hint.contains("next period's charge")
            && hint.contains("unpaid invoice")
            && hint.contains("hourly charges")
            && hint.contains("soon")
            && !hint.contains("resumes by itself"),
        "{hint}"
    );
    let mut held = env_detail();
    held.servers[0].state = account::State::from("maintenance");
    let hint = reachable(&app(), &held, None)
        .expect_err("refused")
        .hint
        .unwrap_or_default();
    assert!(
        hint.contains("once it is active") && hint.contains("ERPC support"),
        "{hint}"
    );
}

#[test]
fn a_server_not_active_is_said_in_every_language_with_its_id() {
    let mut suspended = env_detail();
    suspended.servers[0].state = account::State::from("suspended");
    let mut period = suspended.clone();
    period.servers[0].hourly = false;
    // In every language: the credit and the card ways, and the server's
    // id for support, paid by the hour or not, and in another state.
    let mut other = suspended.clone();
    other.servers[0].state = account::State::from("maintenance");
    for (lang, credit, card, id) in [
        (
            erpc_core::i18n::Lang::Ja,
            "次の期間分",
            "未払いの請求",
            "サーバーの id",
        ),
        (
            erpc_core::i18n::Lang::Zh,
            "下一个周期的费用",
            "未付账单",
            "服务器的 id",
        ),
        (
            erpc_core::i18n::Lang::Ru,
            "следующий период",
            "неоплаченный счёт",
            "id сервера",
        ),
    ] {
        let hint_of = |r: &EnvDetail| {
            crate::cli::i18n::speaking(lang, || {
                reachable(&app(), r, None)
                    .expect_err("refused")
                    .hint
                    .unwrap_or_default()
            })
        };
        let said = hint_of(&period);
        assert!(
            said.contains(credit) && said.contains(card) && said.contains(id),
            "{lang:?}: {said}"
        );
        assert!(hint_of(&suspended).contains(id), "{lang:?}");
        assert!(hint_of(&other).contains(id), "{lang:?}");
        // Whatever its recorded `hourly` says, the same hint, and
        // nothing said to end or sure to resume.
        assert_eq!(hint_of(&period), hint_of(&suspended), "{lang:?}");
        for r in [&suspended, &other] {
            let said = hint_of(r);
            for end in [
                "終了してください",
                "自動で戻ります",
                "请终止",
                "会自动恢复",
                "завершите",
                "возобновится сам",
            ] {
                assert!(!said.contains(end), "{lang:?} {end}: {said}");
            }
        }
    }
    for r in [&suspended, &period, &other] {
        let hint = reachable(&app(), r, None)
            .expect_err("refused")
            .hint
            .unwrap_or_default();
        assert!(hint.contains("with the server's id"), "{hint}");
    }
    // The id is shown clean.
    let mut odd = suspended.clone();
    odd.servers[0].id = "0b8e7c52\u{1b}[2K".to_owned();
    let e = reachable(&app(), &odd, None).expect_err("refused");
    assert!(
        !e.message.contains('\u{1b}') && e.message.contains("0b8e7c52"),
        "{}",
        e.message
    );
}

#[test]
fn federation_exchange_constants_are_declared_service_urls() {
    assert!(erpc_core::endpoints::ensure_service_url(FEDERATION_TOKEN_URL).is_ok());
    assert!(erpc_core::endpoints::ensure_service_url(FEDERATION_AUDIENCE).is_ok());
}

#[test]
fn wif_token_and_account_id_shapes_are_strictly_validated() {
    let valid = format!("erpcwif_{}", "A1_b-".repeat(8) + "xyz");
    assert_eq!(valid.len(), 51);
    assert!(is_wif_token(&valid));
    for bad in [
        "",
        "erpcwif_short",
        "erpc_0123456789012345678901234567890123456789012",
        &format!("erpcwif_{}!", "a".repeat(42)),
        &format!("erpcwif_{}", "a".repeat(44)),
    ] {
        assert!(!is_wif_token(bad), "{bad:?}");
    }
    assert!(is_account_id("1"));
    assert!(is_account_id("2147483647"));
    for bad in ["", "0", "042", "-1", "2147483648", "42a"] {
        assert!(!is_account_id(bad), "{bad:?}");
    }
}

#[tokio::test]
async fn direct_github_oidc_exchange_validates_audience_and_mints_in_memory_wif() {
    use secrecy::ExposeSecret as _;
    use std::io::{Read as _, Write as _};

    let expected_wif = format!("erpcwif_{}", "k".repeat(43));
    let expected_wif_server = expected_wif.clone();
    let rule_id = "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa";
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = std::thread::spawn(move || {
        // 1. OIDC token GET
        let (mut oidc_stream, _) = listener.accept().expect("accept oidc");
        let mut req = String::new();
        while !req.contains("\r\n\r\n") {
            let mut buf = [0_u8; 2048];
            let n = oidc_stream.read(&mut buf).expect("read oidc");
            assert!(n > 0, "unexpected EOF on oidc GET");
            req.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        let expected_query = concat!("audience=https%3A%2F%2F", "user-api.erpc.global");
        assert!(req.contains(expected_query));
        assert!(
            req.to_ascii_lowercase()
                .contains("authorization: bearer gh-req-tok")
        );
        let body = r#"{"value":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.c2ln"}"#;
        write!(
                oidc_stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .expect("write oidc");

        // 2. OAuth exchange POST
        let (mut ex_stream, _) = listener.accept().expect("accept exchange");
        let mut ex_req = String::new();
        while !ex_req.contains("\"organization_id\":\"42\"") {
            let mut ex_buf = [0_u8; 4096];
            let m = ex_stream.read(&mut ex_buf).expect("read exchange");
            assert!(m > 0, "unexpected EOF on exchange POST");
            ex_req.push_str(&String::from_utf8_lossy(&ex_buf[..m]));
        }
        assert!(ex_req.contains("\"grant_type\":\"urn:ietf:params:oauth:grant-type:jwt-bearer\""));
        assert!(ex_req.contains("\"federation_rule_id\":\"erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa\""));
        assert!(ex_req.contains("\"organization_id\":\"42\""));
        let ex_body = format!(
            "{{\"access_token\":\"{expected_wif_server}\",\"token_type\":\"Bearer\",\"expires_in\":900,\"scope\":\"worker.deploy\"}}"
        );
        write!(
                ex_stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ex_body}",
                ex_body.len()
            )
            .expect("write exchange");
    });

    let oidc_url = format!("http://127.0.0.1:{port}/token?api-version=2.0&audience=stale");
    let exchange_url = format!("http://127.0.0.1:{port}/v1/oauth/token");

    // Pre-existing `audience` query parameter is replaced rather than duplicated.
    let replaced = parse_oidc_request_url(&oidc_url, FEDERATION_AUDIENCE, true).expect("parsed");
    let aud_values: Vec<String> = replaced
        .query_pairs()
        .filter(|(k, _)| k == "audience")
        .map(|(_, v)| v.into_owned())
        .collect();
    assert_eq!(aud_values, vec![FEDERATION_AUDIENCE.to_owned()]);

    let token = exchange_github_oidc_loopback_for_test(
        rule_id,
        "42",
        &oidc_url,
        "gh-req-tok",
        FEDERATION_AUDIENCE,
        &exchange_url,
    )
    .await
    .expect("exchanged");
    assert_eq!(token.expose_secret(), expected_wif);
    server.join().expect("server");
}

#[tokio::test]
async fn direct_github_oidc_exchange_rejects_bad_urls() {
    let rule_id = "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa";
    let oidc_url = "http://127.0.0.1:9/token?api-version=2.0";
    let exchange_url = "http://127.0.0.1:9/v1/oauth/token";

    // Production entry point refuses loopback `http://` on both OIDC and exchange URLs.
    for loopback in [
        "http://127.0.0.1:9/token",
        "http://localhost:9/token",
        "http://[::1]:9/token",
    ] {
        let err = exchange_github_oidc_with_urls(
            rule_id,
            "42",
            loopback,
            "gh-req-tok",
            FEDERATION_AUDIENCE,
            FEDERATION_TOKEN_URL,
        )
        .await
        .expect_err("production refuses loopback http OIDC URL");
        assert_eq!(err.code, Code::Usage, "{loopback}");
    }
    assert_eq!(
        parse_oidc_exchange_url(exchange_url, false)
            .expect_err("production refuses loopback http exchange URL")
            .code,
        Code::Usage
    );

    // Non-https non-loopback OIDC request URL and exchange URL with userinfo are refused.
    let bad_http = ["http", "203.0.113.9/token"].join("://");
    let err = exchange_github_oidc_loopback_for_test(
        rule_id,
        "42",
        &bad_http,
        "gh-req-tok",
        FEDERATION_AUDIENCE,
        exchange_url,
    )
    .await
    .expect_err("non-https refused");
    assert_eq!(err.code, Code::Usage);

    let bad_userinfo_exchange =
        ["https", "user:pw@user-api.erpc.global/v1/oauth/token"].join("://");
    let err_userinfo = exchange_github_oidc_loopback_for_test(
        rule_id,
        "42",
        oidc_url,
        "gh-req-tok",
        FEDERATION_AUDIENCE,
        &bad_userinfo_exchange,
    )
    .await
    .expect_err("userinfo on exchange URL refused");
    assert_eq!(err_userinfo.code, Code::Usage);
}

#[tokio::test]
async fn direct_github_oidc_exchange_rejects_bad_scopes() {
    use std::io::{Read as _, Write as _};

    let expected_wif = format!("erpcwif_{}", "k".repeat(43));
    let rule_id = "erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa";

    // Missing, non-string, or wrong `scope` in exchange reply is refused.
    for (bad_reply, expected_code) in [
        (
            format!(
                "{{\"access_token\":\"{expected_wif}\",\"token_type\":\"Bearer\",\"expires_in\":900}}"
            ),
            Code::Failed,
        ),
        (
            format!(
                "{{\"access_token\":\"{expected_wif}\",\"token_type\":\"Bearer\",\"expires_in\":900,\"scope\":123}}"
            ),
            Code::Failed,
        ),
        (
            format!(
                "{{\"access_token\":\"{expected_wif}\",\"token_type\":\"Bearer\",\"expires_in\":900,\"scope\":\"ai.messages\"}}"
            ),
            Code::NotSignedIn,
        ),
    ] {
        let bad_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let bad_port = bad_listener.local_addr().expect("addr").port();
        let bad_server = std::thread::spawn(move || {
            let (mut s1, _) = bad_listener.accept().expect("accept 1");
            let mut r1 = [0_u8; 2048];
            let _ = s1.read(&mut r1);
            let jwt = r#"{"value":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.c2ln"}"#;
            write!(
                    s1,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{jwt}",
                    jwt.len()
                )
                .expect("write 1");
            let (mut s2, _) = bad_listener.accept().expect("accept 2");
            let mut r2 = [0_u8; 2048];
            let _ = s2.read(&mut r2);
            write!(
                    s2,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_reply}",
                    bad_reply.len()
                )
                .expect("write 2");
        });
        let bad_err = exchange_github_oidc_loopback_for_test(
            rule_id,
            "42",
            &format!("http://127.0.0.1:{bad_port}/token"),
            "gh-req-tok",
            FEDERATION_AUDIENCE,
            &format!("http://127.0.0.1:{bad_port}/v1/oauth/token"),
        )
        .await
        .expect_err("bad scope refused");
        assert_eq!(bad_err.code, expected_code);
        bad_server.join().expect("bad_server");
    }
}

#[tokio::test]
async fn federation_ssh_trust_requires_matching_fingerprint_and_ignores_disk_pins() {
    let dir = tempfile::tempdir().expect("tempdir");
    let existing_pins = dir.path().join("existing_worker_account.json");
    let fresh_pins = dir.path().join("fresh_worker_account.json");
    let m = Manifest::parse("name = \"bot\"\nchain = \"solana\"\n[env.prod]\naccount = true\n")
        .expect("manifest");
    let detail = env_detail();
    let actual_fp = HostKey::parse(HOST_KEY).expect("host key").fingerprint();

    let fake = Fake::new(detail.clone());
    *fake.federation.borrow_mut() = true;
    let fake_uid = fake.uid().await.expect("uid");

    // Pre-populate `existing_pins` with a matching Anchor to verify federated CI
    // never consults disk pins or lets a disk pin mask a missing/mismatched `--fingerprint`.
    pin(
        &existing_pins,
        &pin_key(&fake_uid, "bot", "prod"),
        &Anchor::of(APP_ID, &detail),
    )
    .expect("seed existing pin");

    // Without `--fingerprint` / `ERPC_WORKER_HOST_FINGERPRINT`, federated CI refuses even if a disk pin exists.
    let no_pin = for_ssh_with_fingerprint(&fake, &app(), &m, &existing_pins, None, false, |_| {
        panic!("never prompts")
    })
    .await
    .expect_err("refused without explicit fingerprint");
    assert_eq!(no_pin.code, Code::NeedsTerminal);
    assert!(no_pin.hint.unwrap_or_default().contains(&actual_fp));

    // Mismatched fingerprint is refused even when `existing_pins` matches on disk.
    let wrong = for_ssh_with_fingerprint(
        &fake,
        &app(),
        &m,
        &existing_pins,
        Some("SHA256:wrongfingerprintvalue"),
        false,
        |_| panic!("never prompts"),
    )
    .await
    .expect_err("mismatch refused despite matching disk pin");
    assert_eq!(wrong.code, Code::Failed);
    assert!(wrong.message.contains("mismatch"), "{}", wrong.message);

    // Matching fingerprint succeeds without a terminal and without writing pins to disk.
    let kept = for_ssh_with_fingerprint(
        &fake,
        &app(),
        &m,
        &fresh_pins,
        Some(&actual_fp),
        false,
        |_| panic!("never prompts"),
    )
    .await
    .expect("trusted via matching fingerprint");
    assert_eq!(
        kept.manifest.env["prod"].host.as_deref(),
        Some("203.0.113.10")
    );
    assert!(!fresh_pins.exists(), "ephemeral CI writes nothing to disk");
}

#[test]
fn federation_env_parsing_fails_closed_on_partial_empty_or_non_utf8_vars() {
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    let lookup = |vars: &BTreeMap<&str, OsString>| {
        let configured = federation_configured_with(|k| vars.get(k).cloned());
        let parsed = parse_federation_env_with(|k| vars.get(k).cloned());
        (configured, parsed)
    };

    // Ambient `ACTIONS_ID_TOKEN_REQUEST_*` without ERPC federation vars leaves human mode active.
    let mut ambient = BTreeMap::new();
    ambient.insert(
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        OsString::from(["https", "oidc.example.net/token"].join("://")),
    );
    ambient.insert("ACTIONS_ID_TOKEN_REQUEST_TOKEN", OsString::from("tok"));
    let (cfg, res) = lookup(&ambient);
    assert!(!cfg);
    assert!(matches!(res, Ok(ParsedFederationEnv::None)));

    // Missing `id-token: write` when `ERPC_FEDERATION_RULE_ID` is set fails closed (never falls back to human session).
    let mut missing_oidc = BTreeMap::new();
    missing_oidc.insert(
        "ERPC_FEDERATION_RULE_ID",
        OsString::from("erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa"),
    );
    missing_oidc.insert("ERPC_ACCOUNT_ID", OsString::from("42"));
    let (cfg_m, res_m) = lookup(&missing_oidc);
    assert!(cfg_m);
    let Err(err_m) = res_m else {
        panic!("expected NotSignedIn when OIDC vars missing");
    };
    assert_eq!(err_m.code, Code::NotSignedIn);
    assert!(err_m.message.contains("id-token: write"));

    // Empty `ERPC_ACCOUNT_ID` (e.g. unset `${{ vars.ERPC_ACCOUNT_ID }}`) fails closed.
    let mut empty_acct = ambient.clone();
    empty_acct.insert(
        "ERPC_FEDERATION_RULE_ID",
        OsString::from("erpcfr_aaaaaaaaaaaaaaaaaaaaaaaaaa"),
    );
    empty_acct.insert("ERPC_ACCOUNT_ID", OsString::from(""));
    let (cfg_e, res_e) = lookup(&empty_acct);
    assert!(cfg_e);
    let Err(err_e) = res_e else {
        panic!("expected Usage when ERPC_ACCOUNT_ID empty");
    };
    assert_eq!(err_e.code, Code::Usage);

    // Empty `ERPC_WORKER_DEPLOY_TOKEN` fails closed.
    let mut empty_tok = BTreeMap::new();
    empty_tok.insert("ERPC_WORKER_DEPLOY_TOKEN", OsString::from(""));
    let (cfg_t, res_t) = lookup(&empty_tok);
    assert!(cfg_t);
    assert!(res_t.is_err());

    // Non-UTF-8 `ERPC_WORKER_DEPLOY_TOKEN` on Unix fails closed instead of falling through.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let mut bad_utf8 = BTreeMap::new();
        bad_utf8.insert(
            "ERPC_WORKER_DEPLOY_TOKEN",
            OsString::from_vec(vec![0xff, 0xfe]),
        );
        let (cfg_u, res_u) = lookup(&bad_utf8);
        assert!(cfg_u);
        let Err(err_u) = res_u else {
            panic!("expected Usage on non-UTF-8 token");
        };
        assert_eq!(err_u.code, Code::Usage);
    }
}
