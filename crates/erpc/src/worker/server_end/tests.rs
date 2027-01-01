// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::cell::Cell;

use serde_json::json;

use super::*;
use crate::worker::account::stand_in::{Fake, refused};

const APP_ID: &str = "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13";
const SERVER: &str = "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60";
const HOST: &str = "203.0.113.10";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const NOW: Duration = Duration::ZERO;

fn app() -> App {
    App::at("apps/bot", "prod")
}

/// An environment with one server in use at [`HOST`], recorded by a
/// first login, and no line.
fn record() -> EnvDetail {
    serde_json::from_value(json!({
            "name": "prod", "revision": 7, "factsFormat": 2,
            "facts": { "desiredCores": null, "host": HOST, "sshUser": "erpc",
                "sshPort": 2222, "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEKEYEXAMPLEKEYEXAMPLEKEYEXAMPLEKEY01",
                "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {}, "backup": null },
            "servers": [{ "id": SERVER, "slot": "active",
                "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
                "appRunning": true, "state": "active", "address": HOST, "ready": true }],
            "desiredCores": null, "activeCores": 2, "coreOptions": [],
            "lines": [], "deployed": null, "deployedApp": null
        }))
        .map(|mut r: EnvDetail| {
            r.deployed = Some(account::Deployed::new("r1", "2026-11-25T08:00:00.000Z"));
            r
        })
        .expect("a record")
}

fn with(f: impl FnOnce(&mut EnvDetail)) -> EnvDetail {
    let mut r = record();
    f(&mut r);
    r
}

fn line(state: &str, bundle_part: bool) -> account::Line {
    serde_json::from_value(
        json!({ "id": "c47a1e09-3b6d-4c28-a5f1-98e2d0b7a314", "kind": "grpc",
            "hourly": true, "bundlePart": bundle_part, "pending": false, "state": state,
            "endpoint": null }),
    )
    .expect("a line")
}

/// The record after the end: the server off it, its address kept.
fn off() -> EnvDetail {
    with(|r| {
        r.servers.clear();
        r.revision = 8;
    })
}

struct Here {
    dir: tempfile::TempDir,
}

impl Here {
    fn new() -> Self {
        let here = Self {
            dir: tempfile::tempdir().expect("dir"),
        };
        kept::pin(&here.pins(), "k", &kept::Anchor::of(APP_ID, &record())).expect("pinned");
        here
    }

    fn pins(&self) -> PathBuf {
        self.dir.path().join("worker_account.json")
    }

    fn endings(&self) -> PathBuf {
        self.dir.path().join("worker_server_end.json")
    }

    fn local(&self) -> Local<'_> {
        Local {
            pins: self.pins(),
            pin_key: "k".to_owned(),
            endings: self.endings(),
            hosts: self.hosts(),
            sharing: &alone,
        }
    }

    fn hosts(&self) -> PathBuf {
        self.dir.path().join("vps_hosts.json")
    }

    /// Host keys pinned at a first login: [`SERVER`] at [`HOST`], and
    /// another server of the account's elsewhere.
    fn pin_hosts(&self) {
        let pin = |server: &str| {
            json!({ "hostKey": HOST_KEY, "user": "root", "port": 22, "vpsId": 0,
                    "accountServer": server, "keyOnly": true })
        };
        let pins = json!({
            HOST: pin(SERVER),
            "203.0.113.20": pin("1a2b3c4d-0000-4000-8000-000000000000"),
        });
        std::fs::write(self.hosts(), pins.to_string()).expect("pinned");
    }

    /// The addresses pinned at a first login.
    fn hosts_pinned(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.hosts()).expect("read");
        let pins: serde_json::Map<String, Value> = serde_json::from_str(&text).expect("pins");
        pins.keys().cloned().collect()
    }

    fn ending(&self) -> Option<Ending> {
        ending(&self.endings(), "k").expect("read")
    }

    fn pinned(&self) -> bool {
        kept::pinned(&self.pins(), "k").expect("read").is_some()
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "it stands in for the list, which can fail to be read"
)]
fn alone(_: &str) -> Result<crate::worker::remote::Sharing, CliError> {
    Ok(crate::worker::remote::Sharing::default())
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "it stands in for the list, which can fail to be read"
)]
/// Another app on the server at [`HOST`], and nothing elsewhere.
fn shared(at: &str) -> Result<crate::worker::remote::Sharing, CliError> {
    Ok(if at == HOST {
        crate::worker::remote::Sharing::named(vec!["bot (staging)".to_owned()])
    } else {
        crate::worker::remote::Sharing::default()
    })
}

const AT_TERMINAL: Asking = Asking {
    yes: false,
    json: false,
    terminal: true,
};

fn never(_: &str) -> Result<bool, String> {
    panic!("nobody is to be asked")
}

async fn run(fake: &Fake, local: &Local<'_>, asking: Asking) -> Result<(Value, String), CliError> {
    run_with(fake, (&app(), "bot"), local, asking, |_| Ok(true), NOW).await
}

fn ends(fake: &Fake) -> usize {
    fake.log
        .borrow()
        .iter()
        .filter(|l| l.starts_with("end "))
        .count()
}

fn writes(fake: &Fake) -> usize {
    fake.log.borrow().iter().filter(|l| *l == "put_env").count()
}

fn ours() -> Ending {
    Ending {
        app_id: APP_ID.to_owned(),
        server: SERVER.to_owned(),
        host: Some(HOST.to_owned()),
    }
}

#[test]
fn what_is_ended_is_decided_by_the_record_and_what_this_machine_was_ending() {
    let decide = |r: &EnvDetail, earlier: Option<&Ending>| decide((r, 0), earlier, APP_ID, &app());
    let refused =
        |r: &EnvDetail, earlier: Option<&Ending>| decide(r, earlier).expect_err("refused").message;
    // The one server in use, with its address on record.
    assert_eq!(
        decide(&record(), None).expect("ended"),
        Plan::End {
            server: record().servers[0].clone(),
            host: Some(HOST.to_owned())
        }
    );
    // Another server on record, coming in or gone: refused.
    let mut other = record().servers[0].clone();
    other.slot = account::Slot::from("incoming");
    other.id = "1a2b3c4d-0000-4000-8000-000000000000".to_owned();
    let two = with(|r| r.servers.push(other.clone()));
    assert_eq!(
        refused(&two, None),
        "environment prod's record names a server besides the one in use (one coming in or going out, or one gone); this command ends a server only when it is the environment's only one, and nothing was sent"
    );
    other.state = account::State::Gone;
    assert!(decide(&with(|r| r.servers.push(other.clone())), None).is_err());
    // A line not ended, a Bundle's part too: refused, said with a count.
    for (state, part) in [("active", false), ("active", true), ("suspended", false)] {
        let e = decide(&with(|r| r.lines.push(line(state, part))), None).expect_err("refused");
        assert_eq!(
            e.message,
            "environment prod has lines that are not ended (1; a line bought as part of a Bundle counts): ending its server would leave them pointing at an address that reaches nothing, billed as before; nothing was sent"
        );
        assert_eq!(
            e.hint.as_deref(),
            Some(
                "`erpc worker delete --release-server --env prod --dir apps/bot` ends the environment's servers and lines together (a line bought as part of a Bundle is taken off, not ended) and deletes its record"
            )
        );
    }
    // Lines that are ended do not count.
    for state in ["gone", "cancelled"] {
        assert!(decide(&with(|r| r.lines.push(line(state, false))), None).is_ok());
    }
    // A server not paid for by the hour: refused; one gone is taken off.
    let not_hourly = with(|r| r.servers[0].hourly = false);
    assert_eq!(
        refused(&not_hourly, None),
        "the server of environment prod is not paid for by the hour: this command ends only a server paid for by the hour, and nothing was sent"
    );
    // A gone server: the account gives it no address.
    let gone = |host: Option<&str>| {
        with(|r| {
            r.servers[0].hourly = false;
            r.servers[0].state = account::State::Gone;
            r.servers[0].address = None;
            r.facts.host = host.map(ToOwned::to_owned);
        })
    };
    assert!(matches!(decide(&gone(None), None), Ok(Plan::End { .. })));
    assert_eq!(
        refused(&gone(Some(HOST)), None),
        "environment prod's record names the address 203.0.113.10, but the ERPC account gives no address for its server in use: this command ends a server only when the record names its own address or none, so that no other address is ever cleared; nothing was sent"
    );
    // Only the server's own address: another, a name, or none given.
    let mismatch = with(|r| r.facts.host = Some("198.51.100.7".to_owned()));
    assert_eq!(
        refused(&mismatch, None),
        "environment prod's record names the address 198.51.100.7, but the ERPC account gives 203.0.113.10 for its server in use: this command ends a server only when the record names its own address or none, so that no other address is ever cleared; nothing was sent"
    );
    assert!(
        decide(
            &with(|r| r.facts.host = Some("bot.example.com".to_owned())),
            None
        )
        .is_err()
    );
    assert!(decide(&with(|r| r.servers[0].address = None), None).is_err());
    // A start not settled yet: its line may not be on the record.
    let e = super::decide((&record(), 1), None, APP_ID, &app()).expect_err("open");
    assert_eq!(
        e.message,
        "environment prod has starts that are not settled yet (1): what they bought may not be on its record, so this command does not end its server now, and nothing was sent"
    );
    // No address on the record: nothing to clear, ended all the same.
    assert_eq!(
        decide(&with(|r| r.facts.host = None), None).expect("ended"),
        Plan::End {
            server: record().servers[0].clone(),
            host: None
        }
    );
}

#[test]
fn a_record_with_no_server_is_cleared_or_tidied_only_for_what_this_machine_set_out_to_end() {
    let decide = |r: &EnvDetail, earlier: Option<&Ending>| decide((r, 0), earlier, APP_ID, &app());
    let refused =
        |r: &EnvDetail, earlier: Option<&Ending>| decide(r, earlier).expect_err("refused").message;
    // No server and no address: nothing to end; what this machine set
    // out to end, for the same app, is put away.
    let empty = with(|r| {
        r.servers.clear();
        r.facts.host = None;
    });
    assert_eq!(
        refused(&empty, None),
        "environment prod's record names no server and no address: there is nothing to end, and nothing was sent"
    );
    assert_eq!(decide(&empty, Some(&ours())).expect("tidy"), Plan::Tidy);
    let other_app = Ending {
        app_id: "9d0e1f2a-0000-4000-8000-000000000000".to_owned(),
        ..ours()
    };
    assert!(decide(&empty, Some(&other_app)).is_err());
    // An address and no server: cleared only for what this machine was
    // ending, of the same app at the same address.
    assert_eq!(
        decide(&off(), Some(&ours())).expect("cleared"),
        Plan::Clear {
            host: HOST.to_owned()
        }
    );
    let address_only = "environment prod's record names no server, but the address 203.0.113.10: a server of your own, or one that was ended, which this machine has no record of ending; nothing was changed";
    assert_eq!(refused(&off(), None), address_only);
    let other_app = Ending {
        app_id: "9d0e1f2a-0000-4000-8000-000000000000".to_owned(),
        ..ours()
    };
    assert_eq!(refused(&off(), Some(&other_app)), address_only);
    // What this machine recorded with no address never clears one.
    let no_host = Ending {
        host: None,
        ..ours()
    };
    assert_eq!(refused(&off(), Some(&no_host)), address_only);
    let other_host = Ending {
        host: Some("203.0.113.20".to_owned()),
        ..ours()
    };
    assert_eq!(refused(&off(), Some(&other_host)), address_only);
}

#[tokio::test]
async fn an_end_at_a_terminal_ends_clears_the_address_and_puts_away_what_this_machine_kept() {
    let here = Here::new();
    let fake = Fake::new(record());
    let asked = Cell::new(None);
    let (answer, text) = run_with(
        &fake,
        (&app(), "bot"),
        &here.local(),
        AT_TERMINAL,
        |q| {
            asked.set(Some(q.to_owned()));
            Ok(true)
        },
        NOW,
    )
    .await
    .expect("ended");
    assert_eq!(
        asked.take().as_deref(),
        Some(
            "End the ERPC Worker of environment prod of bot (2 vCPU, 8 GB memory, in amsterdam)? Its billing by the hour stops, and what is on it is lost. This cannot be undone."
        )
    );
    assert_eq!(
        *fake.log.borrow(),
        vec![format!("end {SERVER}"), "put_env".to_owned()]
    );
    let after = fake.env.borrow().clone();
    // What `server start` takes: no server, and no address.
    assert!(after.servers.is_empty());
    assert_eq!(after.facts.host, None);
    assert_eq!(after.facts.host_key, None);
    assert_eq!(after.facts.ssh_user, None);
    assert_eq!(after.facts.ssh_port, None);
    // The last deploy is carried by the write.
    assert_eq!(
        after.deployed.as_ref().map(|d| d.release.as_str()),
        Some("r1")
    );
    assert_eq!(answer["ended"], true);
    assert_eq!(answer["taken_off"], true);
    assert_eq!(answer["server"], SERVER);
    assert_eq!(answer["address"], "cleared");
    assert_eq!(answer["forgotten_here"], true);
    assert_eq!(
        text,
        "ended the server of environment prod: its billing by the hour stopped\ncleared its address, host key, login name and SSH port from the ERPC account's record"
    );
    assert_eq!(here.ending(), None);
    assert!(!here.pinned());
}

#[tokio::test]
async fn the_host_key_pinned_for_the_server_it_ended_goes_and_no_other() {
    let here = Here::new();
    here.pin_hosts();
    // Nobody to say yes: nothing ended, and nothing forgotten.
    let fake = Fake::new(record());
    let nobody = Asking {
        yes: false,
        json: true,
        terminal: false,
    };
    run(&fake, &here.local(), nobody).await.expect_err("nobody");
    assert_eq!(here.hosts_pinned(), [HOST, "203.0.113.20"]);
    // Ended: its pin goes, by the account's id of it; the account's
    // other server keeps its own.
    let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(here.hosts_pinned(), ["203.0.113.20"]);
    assert!(!text.contains("warning"), "{text}");
    assert_eq!(answer["hosts_error"], Value::Null);
}

#[tokio::test]
async fn a_server_moved_into_the_account_loses_the_pin_it_has_by_its_vps_id_alone() {
    // Pinned as an ERPC VPS kept in erpc.toml (its VPS id, no account
    // id), then moved into the account, which names its host key: this
    // machine trusts that key at its address, and the pin goes by it.
    let here = Here::new();
    let host_key = record().facts.host_key.expect("a host key");
    let pins = json!({
        HOST: { "hostKey": host_key, "user": "root", "port": 22, "vpsId": 570_059,
            "keyOnly": true },
        "203.0.113.20": { "hostKey": host_key, "user": "root", "port": 22,
            "vpsId": 570_060, "keyOnly": true },
    });
    std::fs::write(here.hosts(), pins.to_string()).expect("pinned");
    let fake = Fake::new(record());
    run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(here.hosts_pinned(), ["203.0.113.20"]);
}

#[tokio::test]
async fn a_run_again_after_the_end_forgets_the_host_key_of_the_server_it_ended() {
    // Ended by a run that stopped before the clear: the record holds
    // its address and no server; this machine recorded which server.
    let here = Here::new();
    here.pin_hosts();
    keep_ending(&here.endings(), "k", Some(&ours())).expect("kept");
    let fake = Fake::new(off());
    run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect("cleared");
    assert_eq!(here.hosts_pinned(), ["203.0.113.20"]);
    // Or stopped after the clear: the record holds nothing.
    let here = Here::new();
    here.pin_hosts();
    keep_ending(&here.endings(), "k", Some(&ours())).expect("kept");
    let fake = Fake::new(with(|r| {
        r.servers.clear();
        r.facts.host = None;
    }));
    run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect("tidied");
    assert_eq!(here.hosts_pinned(), ["203.0.113.20"]);
}

#[tokio::test]
async fn a_host_key_file_that_cannot_be_read_is_said_and_the_end_goes_on() {
    let here = Here::new();
    std::fs::write(here.hosts(), "{ not json").expect("written");
    let fake = Fake::new(record());
    let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(answer["address"], "cleared");
    assert_eq!(answer["forgotten_here"], true);
    assert!(
        text.contains("warning:") && text.contains("vps_hosts.json"),
        "{text}"
    );
    assert!(
        answer["hosts_error"]
            .as_str()
            .is_some_and(|e| e.contains("vps_hosts.json")),
        "{answer}"
    );
    assert_eq!(
        std::fs::read_to_string(here.hosts()).expect("read"),
        "{ not json"
    );
}

#[tokio::test]
async fn nobody_to_ask_sends_nothing_and_yes_asks_nobody() {
    for asking in [
        Asking {
            yes: false,
            json: true,
            terminal: true,
        },
        Asking {
            yes: false,
            json: false,
            terminal: false,
        },
    ] {
        let here = Here::new();
        let fake = Fake::new(record());
        let e = run_with(&fake, (&app(), "bot"), &here.local(), asking, never, NOW)
            .await
            .expect_err("nobody");
        assert_eq!(e.code, Code::NeedsTerminal);
        assert_eq!(
            e.message,
            "ending the server of environment prod cannot be undone, and nobody is here to say yes; nothing was sent"
        );
        assert_eq!(ends(&fake), 0);
        assert_eq!(here.ending(), None);
        assert!(here.pinned());
    }
    let here = Here::new();
    let fake = Fake::new(record());
    let yes = Asking {
        yes: true,
        json: true,
        terminal: false,
    };
    run_with(&fake, (&app(), "bot"), &here.local(), yes, never, NOW)
        .await
        .expect("ended");
    assert_eq!(ends(&fake), 1);
    // A no sends nothing and records nothing.
    let here = Here::new();
    let fake = Fake::new(record());
    let e = run_with(
        &fake,
        (&app(), "bot"),
        &here.local(),
        AT_TERMINAL,
        |_| Ok(false),
        NOW,
    )
    .await
    .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert_eq!(ends(&fake), 0);
    assert_eq!(here.ending(), None);
}

#[tokio::test]
async fn a_server_others_may_be_on_is_ended_only_after_a_yes_at_a_terminal_that_names_them() {
    let here = Here::new();
    let local = Local {
        sharing: &shared,
        ..here.local()
    };
    for (asking, code) in [
        (
            Asking {
                yes: true,
                json: false,
                terminal: true,
            },
            Code::Usage,
        ),
        (
            Asking {
                yes: false,
                json: true,
                terminal: true,
            },
            Code::NeedsTerminal,
        ),
    ] {
        let fake = Fake::new(record());
        let e = run_with(&fake, (&app(), "bot"), &local, asking, never, NOW)
            .await
            .expect_err("refused");
        assert_eq!(e.code, code);
        assert_eq!(
            e.message,
            "by this machine's list of apps, the server of environment prod may also run bot (staging), which ending it ends too. Such a server is ended only after a yes at a terminal, to a question that names them; nothing was sent"
        );
        assert_eq!(ends(&fake), 0);
    }
    // With no address in the facts, the server's own is compared.
    let fake = Fake::new(with(|r| r.facts.host = None));
    let yes = Asking {
        yes: true,
        json: false,
        terminal: true,
    };
    let e = run_with(&fake, (&app(), "bot"), &local, yes, never, NOW)
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::Usage);
    assert_eq!(ends(&fake), 0);
    let fake = Fake::new(record());
    let asked = Cell::new(None);
    run_with(
        &fake,
        (&app(), "bot"),
        &local,
        AT_TERMINAL,
        |q| {
            asked.set(Some(q.to_owned()));
            Ok(true)
        },
        NOW,
    )
    .await
    .expect("ended");
    assert!(
            asked
                .take()
                .is_some_and(|q| q.starts_with("By this machine's list of apps, the server may also run bot (staging), which ending it ends too. End the ERPC Worker")),
        );
    assert_eq!(ends(&fake), 1);
}

#[tokio::test]
async fn after_an_answer_without_the_record_what_is_said_comes_from_the_record_read_again() {
    // The account says the end is under way, and the server is still
    // on record: said so; nothing cleared, what this machine was ending
    // kept.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.ends.borrow_mut().push((Ok(Ended::Pending), None));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("pending");
    assert_eq!(
        e.message,
        "the ERPC account says the end of the server of environment prod is under way; the server is still on the record (active)"
    );
    assert_eq!(
        e.hint.as_deref(),
        Some("run `erpc worker server end --env prod --dir apps/bot` again later")
    );
    assert_eq!(writes(&fake), 0);
    assert_eq!(here.ending(), Some(ours()));
    assert!(here.pinned());
    // Under way, and off the record by the time it is read again: the
    // clear goes on.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.ends
        .borrow_mut()
        .push((Ok(Ended::Pending), Some(off())));
    let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(answer["ended"], false);
    assert!(
        text.starts_with(
            "the server of environment prod is no longer on the ERPC account's record\n"
        ),
        "{text}"
    );
    assert_eq!(fake.env.borrow().facts.host, None);
    // A refusal, the server still on record: the account's reason, and
    // what to do.
    let here = Here::new();
    let fake = Fake::new(record());
    let not_hourly = || refused(409, "end_refused", json!({ "reason": "not_hourly" }));
    fake.ends.borrow_mut().push((Err(not_hourly()), None));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("refused");
    let why = "the ERPC account answered 409 (end_refused, not_hourly)";
    assert_eq!(
        e.message,
        format!(
            "the server of environment prod is still on the ERPC account's record (active): {why}"
        )
    );
    assert_eq!(
        e.hint.as_deref(),
        Some(
            "the ERPC account says it is not paid for by the hour, and this command ends only a server that is"
        )
    );
    let here = Here::new();
    let fake = Fake::new(record());
    fake.ends.borrow_mut().push((
        Err(refused(
            409,
            "end_refused",
            json!({ "reason": "operation_in_progress", "retryAfter": 20 }),
        )),
        None,
    ));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("busy");
    assert_eq!(
        e.hint.as_deref(),
        Some(
            "another change to the environment is under way; run `erpc worker server end --env prod --dir apps/bot` again in 20 seconds"
        )
    );
}

#[tokio::test]
async fn after_a_failed_end_the_record_read_again_says_whether_it_ended() {
    // A failure the server is off the record after (a 500 after the
    // end, or a repeat refused once the first had ended it): the clear
    // goes on.
    for answer in [
        refused(500, "internal", Value::Null),
        refused(404, "server_not_found", Value::Null),
    ] {
        let here = Here::new();
        let fake = Fake::new(record());
        fake.ends.borrow_mut().push((Err(answer), Some(off())));
        let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
        // Not this run's 200: said as off the record, not as ended.
        assert_eq!(answer["ended"], false);
        assert_eq!(answer["taken_off"], false);
        assert_eq!(answer["address"], "cleared");
        assert!(
            text.starts_with(
                "the server of environment prod is no longer on the ERPC account's record\n"
            ),
            "{text}"
        );
        assert_eq!(here.ending(), None);
    }
    // The read after fails: not known.
    let here = Here::new();
    let fake = Fake::new(record());
    let lost = || refused(503, "unavailable", Value::Null);
    fake.ends.borrow_mut().push((Err(lost()), None));
    *fake.fail_read.borrow_mut() = Some((3, refused(500, "internal", Value::Null)));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("not known");
    let why = "the ERPC account answered 503 (unavailable)";
    assert_eq!(
        e.message,
        format!("whether the server of environment prod was ended is not known: {why}")
    );
    assert_eq!(here.ending(), Some(ours()));
    // Another server in use by then: said, and nothing cleared.
    let here = Here::new();
    let fake = Fake::new(record());
    let mut another = record();
    another.servers[0].id = "1a2b3c4d-0000-4000-8000-000000000000".to_owned();
    fake.ends.borrow_mut().push((
        Err(refused(
            409,
            "end_refused",
            json!({ "reason": "server_changed" }),
        )),
        Some(another),
    ));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert_eq!(
        e.message,
        "the server of environment prod is no longer on the ERPC account's record, which now names another server; nothing more was changed"
    );
    assert_eq!(writes(&fake), 0);
}

#[tokio::test]
async fn the_clear_is_written_again_after_a_conflict_or_a_busy_answer_and_said_from_the_record_after_anything_else()
 {
    // A conflict, then written at the revision read again.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(409, "revision_conflict", Value::Null));
    *fake.changes_at.borrow_mut() = Some((
        3,
        with(|r| {
            r.servers.clear();
            r.revision = 12;
        }),
    ));
    run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect("cleared");
    assert_eq!(writes(&fake), 2);
    assert_eq!(fake.env.borrow().facts.host, None);
    // Busy twice, then written: three writes, and no more.
    let here = Here::new();
    let fake = Fake::new(record());
    for _ in 0..2 {
        fake.answers
            .borrow_mut()
            .push(refused(429, "rate_limited", Value::Null));
    }
    run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect("cleared");
    assert_eq!(writes(&fake), 3);
    // Busy throughout: three writes, then said from the record.
    let here = Here::new();
    let fake = Fake::new(record());
    for _ in 0..3 {
        fake.answers
            .borrow_mut()
            .push(refused(429, "rate_limited", Value::Null));
    }
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("busy");
    assert_eq!(writes(&fake), 3);
    assert!(e.message.starts_with("the server of environment prod is off the ERPC account's record, but its address 203.0.113.10 is still on the record: "), "{}", e.message);
    // A 500, the address still on record: said, with the run again
    // kept possible.
    let here = Here::new();
    let fake = Fake::new(record());
    let failure = || refused(500, "internal", Value::Null);
    fake.answers.borrow_mut().push(failure());
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("left");
    let why = "the ERPC account answered 500 (internal)";
    assert_eq!(
        e.message,
        format!(
            "the server of environment prod is off the ERPC account's record, but its address 203.0.113.10 is still on the record: {why}"
        )
    );
    assert_eq!(
        e.hint.as_deref(),
        Some(
            "run `erpc worker server end --env prod --dir apps/bot` again: it clears the address of a server this machine was ending"
        )
    );
    assert_eq!(writes(&fake), 1);
    assert_eq!(here.ending(), Some(ours()));
    assert!(here.pinned());
    // The same command, run again, clears it without ending anything.
    let (answer, text) = run(
        &fake,
        &here.local(),
        Asking {
            yes: false,
            json: true,
            terminal: false,
        },
    )
    .await
    .expect("cleared");
    assert_eq!(ends(&fake), 1);
    assert_eq!(answer["ended"], false);
    assert_eq!(answer["taken_off"], false);
    assert_eq!(answer["address"], "cleared");
    assert!(text.starts_with("the server of environment prod this machine set out to end is no longer on the ERPC account's record\n"));
    assert_eq!(fake.env.borrow().facts.host, None);
    assert_eq!(here.ending(), None);
    assert!(!here.pinned());
}

#[tokio::test]
async fn after_a_failed_clear_what_is_said_comes_from_the_record_read_again() {
    let failure = || refused(500, "internal", Value::Null);
    let why = "the ERPC account answered 500 (internal)";
    // A failure the read after fails: not known.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.answers.borrow_mut().push(failure());
    *fake.fail_read.borrow_mut() = Some((3, refused(503, "unavailable", Value::Null)));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("not known");
    assert_eq!(
        e.message,
        format!(
            "the server of environment prod is off the ERPC account's record, but whether its address was cleared from it is not known: {why}"
        )
    );
    // A failure the address is gone after: said as gone, not as
    // cleared by this run.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.answers.borrow_mut().push(failure());
    fake.ends.borrow_mut().push((
        Ok(Ended::Done(Box::new(off()))),
        Some(with(|r| {
            r.servers.clear();
            r.facts.host = None;
        })),
    ));
    let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(answer["address"], "already_gone");
    assert!(
        text.ends_with("\nits address is no longer on the ERPC account's record"),
        "{text}"
    );
    assert_eq!(writes(&fake), 1);
    assert_eq!(here.ending(), None);
    // Another address by then: left as it is, and said.
    let here = Here::new();
    let fake = Fake::new(record());
    let moved = with(|r| {
        r.servers.clear();
        r.facts.host = Some("203.0.113.20".to_owned());
    });
    fake.ends
        .borrow_mut()
        .push((Ok(Ended::Done(Box::new(moved.clone()))), Some(moved)));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert_eq!(
        e.message,
        "the server of environment prod is off the ERPC account's record, but the record changed meanwhile: it names a server, or an address other than 203.0.113.10; erpc left it as it is"
    );
    assert_eq!(writes(&fake), 0);
    // A conflict, and another address on the record read again.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(409, "revision_conflict", Value::Null));
    *fake.meddle.borrow_mut() = None;
    fake.ends.borrow_mut().push((
        Ok(Ended::Done(Box::new(off()))),
        Some(with(|r| {
            r.servers.clear();
            r.facts.host = Some("203.0.113.20".to_owned());
        })),
    ));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert_eq!(
        e.message,
        "the server of environment prod is off the ERPC account's record, but the record changed meanwhile: it names a server, or an address other than 203.0.113.10; erpc left it as it is"
    );
    assert_eq!(
        e.hint.as_deref(),
        Some(
            "`erpc worker status --env prod --dir apps/bot` shows what the ERPC account's record holds now"
        )
    );
    assert_eq!(writes(&fake), 1);
}

#[tokio::test]
async fn a_server_on_the_record_by_the_clear_leaves_the_address_as_it_is() {
    // A conflict, and a server on the record read again, at the same
    // address: left as it is.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(409, "revision_conflict", Value::Null));
    fake.ends
        .borrow_mut()
        .push((Ok(Ended::Done(Box::new(off()))), Some(record())));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert!(
        e.message.ends_with("; erpc left it as it is"),
        "{}",
        e.message
    );
    assert_eq!(writes(&fake), 1);
    // A server on the record the end answered with: no write.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.ends
        .borrow_mut()
        .push((Ok(Ended::Done(Box::new(record()))), None));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert!(
        e.message.ends_with("; erpc left it as it is"),
        "{}",
        e.message
    );
    assert_eq!(writes(&fake), 0);
}

#[tokio::test]
async fn what_cannot_be_recorded_here_is_not_ended() {
    let here = Here::new();
    // Its parent is a file: nothing can be written there.
    let blocked = here.dir.path().join("blocked");
    std::fs::write(&blocked, b"").expect("file");
    let local = Local {
        endings: blocked.join("worker_server_end.json"),
        ..here.local()
    };
    let fake = Fake::new(record());
    let e = run(&fake, &local, AT_TERMINAL)
        .await
        .expect_err("not recorded");
    assert!(
        e.message
            .starts_with("this machine could not record which server it ends ("),
        "{}",
        e.message
    );
    assert_eq!(ends(&fake), 0);
}

#[tokio::test]
async fn a_gone_server_is_taken_off_and_said_so() {
    let here = Here::new();
    let gone = with(|r| {
        r.servers[0].state = account::State::Gone;
        r.servers[0].address = None;
        r.facts.host = None;
    });
    let fake = Fake::new(gone);
    let asked = Cell::new(None);
    let (answer, text) = run_with(
        &fake,
        (&app(), "bot"),
        &here.local(),
        AT_TERMINAL,
        |q| {
            asked.set(Some(q.to_owned()));
            Ok(true)
        },
        NOW,
    )
    .await
    .expect("taken off");
    assert_eq!(
        asked.take().as_deref(),
        Some(
            "The ERPC account says the server of environment prod of bot is gone (ended, or not this account's). Take it off the environment's record?"
        )
    );
    assert_eq!(answer["ended"], false);
    assert_eq!(answer["taken_off"], true);
    assert_eq!(
        text,
        "took the gone server of environment prod off its record"
    );
}

#[tokio::test]
async fn a_server_with_no_address_on_record_is_ended_with_nothing_to_clear() {
    let here = Here::new();
    let fake = Fake::new(with(|r| {
        r.facts.host = None;
        r.facts.host_key = None;
    }));
    let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(writes(&fake), 0);
    assert_eq!(answer["address"], "none");
    assert_eq!(
        text,
        "ended the server of environment prod: its billing by the hour stopped"
    );
    assert_eq!(here.ending(), None);
    // The address gone from the record the end answered with: nothing
    // to clear either.
    let here = Here::new();
    let fake = Fake::new(record());
    let bare = with(|r| {
        r.servers.clear();
        r.facts.host = None;
    });
    fake.ends
        .borrow_mut()
        .push((Ok(Ended::Done(Box::new(bare.clone()))), Some(bare)));
    let (answer, _) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(writes(&fake), 0);
    assert_eq!(answer["address"], "already_gone");
}

#[tokio::test]
async fn conflicts_throughout_stop_the_clear_after_three_writes() {
    let here = Here::new();
    let fake = Fake::new(record());
    for _ in 0..3 {
        fake.answers
            .borrow_mut()
            .push(refused(409, "revision_conflict", Value::Null));
    }
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("left");
    assert_eq!(writes(&fake), 3);
    assert!(e.message.starts_with("the server of environment prod is off the ERPC account's record, but its address 203.0.113.10 is still on the record: "), "{}", e.message);
    assert_eq!(here.ending(), Some(ours()));
}

#[tokio::test]
async fn a_pin_left_is_said_and_in_the_details_when_the_clear_stops_after_the_end() {
    // The server ended, its pin could not be forgotten (the file cannot
    // be read), and the clear stops after three conflicts.
    let here = Here::new();
    std::fs::write(here.hosts(), "{ not json").expect("written");
    let fake = Fake::new(record());
    for _ in 0..3 {
        fake.answers
            .borrow_mut()
            .push(refused(409, "revision_conflict", Value::Null));
    }
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("left");
    assert!(
        e.message.contains("is still on the record"),
        "{}",
        e.message
    );
    let details = e.details.expect("details");
    assert!(
        details["hosts_error"]
            .as_str()
            .is_some_and(|error| error.contains("vps_hosts.json")),
        "{details}"
    );
    // With every pin forgotten, the error carries no such field.
    let here = Here::new();
    here.pin_hosts();
    let fake = Fake::new(record());
    for _ in 0..3 {
        fake.answers
            .borrow_mut()
            .push(refused(409, "revision_conflict", Value::Null));
    }
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("left");
    assert!(
        e.details
            .as_ref()
            .is_none_or(|d| d.get("hosts_error").is_none()),
        "{:?}",
        e.details
    );
    assert_eq!(here.hosts_pinned(), ["203.0.113.20"]);
}

#[tokio::test]
async fn a_pin_left_when_the_clear_stops_is_printed_without_json_only() {
    // What the end did is printed either way; the pin it left is in the
    // details, and printed only without --json.
    for json in [false, true] {
        let here = Here::new();
        std::fs::write(here.hosts(), "{ not json").expect("written");
        let fake = Fake::new(record());
        for _ in 0..3 {
            fake.answers
                .borrow_mut()
                .push(refused(409, "revision_conflict", Value::Null));
        }
        let asking = Asking {
            yes: true,
            json,
            terminal: false,
        };
        let _ = crate::node::common::heard::take_printed();
        let e = run_with(&fake, (&app(), "bot"), &here.local(), asking, never, NOW)
            .await
            .expect_err("left");
        let printed = crate::node::common::heard::take_printed();
        assert!(
            e.details
                .as_ref()
                .is_some_and(|d| d["hosts_error"].is_string()),
            "{:?}",
            e.details
        );
        assert!(
            printed.iter().any(|l| l.starts_with("ended the server")),
            "{printed:?}"
        );
        assert_eq!(
            printed.iter().any(|l| l.contains("may still be pinned")),
            !json,
            "{printed:?}"
        );
    }
}

#[test]
fn a_pin_left_names_the_address_whose_entry_to_remove_when_it_is_known() {
    let said = crate::worker::remote::pin_left("unreadable", Some(HOST));
    assert!(
        said.starts_with("warning: ") && said.contains("unreadable") && said.contains(HOST),
        "{said}"
    );
    let said = crate::worker::remote::pin_left("unreadable", None);
    assert!(said.contains("remove its entry"), "{said}");
}

#[tokio::test]
async fn a_trust_file_that_cannot_be_read_is_said_and_the_ids_pins_still_go() {
    // What this machine trusts cannot be read. The pin known by the
    // account's id goes, and with no pin left that has no account id,
    // none could be known by the host key alone: nothing is said.
    let here = Here::new();
    here.pin_hosts();
    std::fs::write(here.pins(), "{ not json").expect("written");
    let fake = Fake::new(record());
    let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
    assert_eq!(here.hosts_pinned(), ["203.0.113.20"]);
    assert_eq!(answer["hosts_error"], Value::Null, "{answer}");
    assert!(!text.contains("may still be pinned"), "{text}");
    // A pin known only by its host key (a VPS moved into the account)
    // at the server's address stays, and is said, with that address,
    // whose entry to remove; one elsewhere, with no address.
    let vps_pin = json!({ "hostKey": HOST_KEY, "user": "root", "port": 22,
            "vpsId": 570_059, "keyOnly": true });
    for (at, said) in [
        (HOST, "remove the entry of 203.0.113.10"),
        ("203.0.113.20", "remove its entry"),
    ] {
        let here = Here::new();
        let pins = json!({ at: vps_pin });
        std::fs::write(here.hosts(), pins.to_string()).expect("pinned");
        std::fs::write(here.pins(), "{ not json").expect("written");
        let fake = Fake::new(record());
        let (answer, text) = run(&fake, &here.local(), AT_TERMINAL).await.expect("ended");
        assert_eq!(here.hosts_pinned(), [at]);
        assert!(
            answer["hosts_error"]
                .as_str()
                .is_some_and(|error| error.contains("worker_account.json")),
            "{answer}"
        );
        assert!(
            text.contains("may still be pinned") && text.contains(said),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_record_in_an_older_form_is_refused_before_anything_is_sent() {
    let here = Here::new();
    let fake = Fake::new(with(|r| r.facts_format = 1));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("older");
    assert_eq!(e.message, t!("worker_account.older_format", env = "prod"));
    assert_eq!(ends(&fake), 0);
}

#[tokio::test]
async fn the_record_is_read_and_decided_on_again_after_the_yes() {
    // A line added while asked: refused, nothing sent or recorded.
    let here = Here::new();
    let fake = Fake::new(record());
    *fake.changes_at.borrow_mut() = Some((2, with(|r| r.lines.push(line("active", false)))));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("refused");
    assert!(
        e.message
            .starts_with("environment prod has lines that are not ended (1;"),
        "{}",
        e.message
    );
    assert_eq!(ends(&fake), 0);
    assert_eq!(here.ending(), None);
    // Another server in use by then: not the one asked about.
    let here = Here::new();
    let fake = Fake::new(record());
    *fake.changes_at.borrow_mut() = Some((
        2,
        with(|r| r.servers[0].id = "1a2b3c4d-0000-4000-8000-000000000000".to_owned()),
    ));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert_eq!(
        e.message,
        "environment prod's record changed while you were asked: it no longer names the same server at the same address; nothing was sent"
    );
    assert_eq!(ends(&fake), 0);
    // The address gone from the record by then: not the one asked
    // about either.
    let here = Here::new();
    let fake = Fake::new(record());
    *fake.changes_at.borrow_mut() = Some((2, with(|r| r.facts.host = None)));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert!(
        e.message
            .starts_with("environment prod's record changed while you were asked"),
        "{}",
        e.message
    );
    assert_eq!(ends(&fake), 0);
    // Under --yes too.
    let here = Here::new();
    let fake = Fake::new(record());
    *fake.changes_at.borrow_mut() = Some((2, with(|r| r.lines.push(line("active", true)))));
    let yes = Asking {
        yes: true,
        json: true,
        terminal: false,
    };
    assert!(
        run_with(&fake, (&app(), "bot"), &here.local(), yes, never, NOW)
            .await
            .is_err()
    );
    assert_eq!(ends(&fake), 0);
}

#[tokio::test]
async fn what_this_machine_set_out_to_end_is_put_away_once_the_record_holds_nothing() {
    let here = Here::new();
    keep_ending(&here.endings(), "k", Some(&ours())).expect("kept");
    let fake = Fake::new(with(|r| {
        r.servers.clear();
        r.facts.host = None;
    }));
    let (answer, text) = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect("tidied");
    assert_eq!(
        text,
        "nothing is left to end for environment prod: its record names no server and no address"
    );
    assert_eq!(answer["ended"], false);
    assert_eq!(answer["address"], "none");
    assert_eq!(answer["forgotten_here"], true);
    assert_eq!(ends(&fake), 0);
    assert_eq!(writes(&fake), 0);
    assert_eq!(here.ending(), None);
    assert!(!here.pinned());
}

#[tokio::test]
async fn a_server_ended_or_back_while_asked_is_not_said_as_asked_about() {
    // Live when asked, gone by the read after the yes (ended
    // elsewhere): not sent, not said as ended.
    let here = Here::new();
    let bare = || with(|r| r.facts.host = None);
    let fake = Fake::new(bare());
    let mut gone = bare();
    gone.servers[0].state = account::State::Gone;
    gone.servers[0].address = None;
    *fake.changes_at.borrow_mut() = Some((2, gone.clone()));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert!(
        e.message
            .starts_with("environment prod's record changed while you were asked"),
        "{}",
        e.message
    );
    assert_eq!(ends(&fake), 0);
    // Gone when asked, live by then: not ended on a take-off's yes.
    let here = Here::new();
    let fake = Fake::new(gone);
    *fake.changes_at.borrow_mut() = Some((2, bare()));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("changed");
    assert!(
        e.message
            .starts_with("environment prod's record changed while you were asked"),
        "{}",
        e.message
    );
    assert_eq!(ends(&fake), 0);
    // A start opened by then: not sent.
    let here = Here::new();
    let fake = Fake::new(record());
    *fake.open.borrow_mut() = vec![0, 1];
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("open");
    assert!(
        e.message
            .starts_with("environment prod has starts that are not settled yet (1)"),
        "{}",
        e.message
    );
    assert_eq!(ends(&fake), 0);
}

#[tokio::test]
async fn the_accounts_own_text_of_a_refusal_is_not_said() {
    let here = Here::new();
    let fake = Fake::new(record());
    let pointed = WorkerError::Refused(account::Refusal {
        status: 409,
        code: Some(account::Code::from("end_refused")),
        message: Some(
            "Lines still point at this server; end that one first (lines/x/end).".to_owned(),
        ),
        data: json!({ "reason": "lines_pointed", "lines": 1 }),
    });
    fake.ends.borrow_mut().push((Err(pointed), None));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("refused");
    assert_eq!(
        e.message,
        "the server of environment prod is still on the ERPC account's record (active): the ERPC account answered 409 (end_refused, lines_pointed)"
    );
    assert_eq!(
        e.hint.as_deref(),
        Some(
            "`erpc worker status --env prod --dir apps/bot` shows what the ERPC account's record holds now"
        )
    );
}

#[tokio::test]
async fn a_server_at_another_address_is_not_taken_for_one_others_are_on() {
    let here = Here::new();
    let local = Local {
        sharing: &shared,
        ..here.local()
    };
    let fake = Fake::new(with(|r| {
        r.facts.host = None;
        r.servers[0].address = Some("203.0.113.30".to_owned());
    }));
    let yes = Asking {
        yes: true,
        json: false,
        terminal: true,
    };
    run_with(&fake, (&app(), "bot"), &local, yes, never, NOW)
        .await
        .expect("ended");
    assert_eq!(ends(&fake), 1);
}

#[tokio::test]
async fn what_the_end_did_is_said_when_the_clear_stops() {
    let here = Here::new();
    let fake = Fake::new(record());
    fake.answers
        .borrow_mut()
        .push(refused(500, "internal", Value::Null));
    let _ = crate::node::common::heard::take();
    run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("left");
    assert!(crate::node::common::heard::take().contains(
        &"ended the server of environment prod: its billing by the hour stopped".to_owned()
    ));
}

/// The record with the server in use gone, still on it, and its
/// address still in the facts.
fn gone_on_record() -> EnvDetail {
    with(|r| {
        r.servers[0].state = account::State::Gone;
        r.servers[0].address = None;
    })
}

#[test]
fn a_gone_servers_address_is_its_own_only_as_this_machine_recorded_it() {
    let decide = |earlier: Option<&Ending>| decide((&gone_on_record(), 0), earlier, APP_ID, &app());
    assert_eq!(
        decide(Some(&ours())).expect("taken off"),
        Plan::End {
            server: gone_on_record().servers[0].clone(),
            host: Some(HOST.to_owned())
        }
    );
    // Nothing recorded, another server, another app, no address or
    // another address recorded: refused.
    assert!(decide(None).is_err());
    for earlier in [
        Ending {
            server: "1a2b3c4d-0000-4000-8000-000000000000".to_owned(),
            ..ours()
        },
        Ending {
            app_id: "9d0e1f2a-0000-4000-8000-000000000000".to_owned(),
            ..ours()
        },
        Ending {
            host: None,
            ..ours()
        },
        Ending {
            host: Some("203.0.113.20".to_owned()),
            ..ours()
        },
    ] {
        assert!(decide(Some(&earlier)).is_err(), "{earlier:?}");
    }
    // A live server is held to the address the account gives, whatever
    // this machine recorded.
    let live_elsewhere = with(|r| r.servers[0].address = Some("203.0.113.20".to_owned()));
    assert!(super::decide((&live_elsewhere, 0), Some(&ours()), APP_ID, &app()).is_err());
}

#[tokio::test]
async fn a_run_again_takes_off_a_server_the_account_ended_but_left_on_the_record() {
    // The account ends the server, then fails to take it off: a 500,
    // and the server gone on the record with its address.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.ends.borrow_mut().push((
        Err(refused(500, "internal", Value::Null)),
        Some(gone_on_record()),
    ));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("left");
    assert_eq!(
        e.message,
        "the server of environment prod is still on the ERPC account's record (gone): the ERPC account answered 500 (internal)"
    );
    assert_eq!(here.ending(), Some(ours()));
    // Run again: asked about as gone, taken off, its address cleared.
    let asked = Cell::new(None);
    let (answer, text) = run_with(
        &fake,
        (&app(), "bot"),
        &here.local(),
        AT_TERMINAL,
        |q| {
            asked.set(Some(q.to_owned()));
            Ok(true)
        },
        NOW,
    )
    .await
    .expect("taken off");
    assert!(asked.take().is_some_and(|q| {
        q.starts_with("The ERPC account says the server of environment prod of bot is gone")
    }));
    assert_eq!(answer["taken_off"], true);
    assert_eq!(answer["ended"], false);
    assert_eq!(answer["address"], "cleared");
    assert_eq!(
        text,
        "took the gone server of environment prod off its record\ncleared its address, host key, login name and SSH port from the ERPC account's record"
    );
    let after = fake.env.borrow().clone();
    assert!(after.servers.is_empty());
    assert_eq!(after.facts.host, None);
    assert_eq!(here.ending(), None);
    assert!(!here.pinned());
    // A busy answer, and the server gone by the read: the hint's run
    // again in so many seconds is not refused either.
    let here = Here::new();
    let fake = Fake::new(record());
    fake.ends.borrow_mut().push((
        Err(refused(
            409,
            "end_refused",
            json!({ "reason": "operation_in_progress", "retryAfter": 20 }),
        )),
        Some(gone_on_record()),
    ));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("busy");
    assert!(e.hint.is_some_and(|h| h.ends_with("again in 20 seconds")));
    run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect("taken off");
    assert_eq!(fake.env.borrow().facts.host, None);
}

#[tokio::test]
async fn an_open_start_is_refused_before_anyone_is_asked() {
    let here = Here::new();
    let fake = Fake::new(record());
    *fake.open.borrow_mut() = vec![1];
    let e = run_with(
        &fake,
        (&app(), "bot"),
        &here.local(),
        AT_TERMINAL,
        never,
        NOW,
    )
    .await
    .expect_err("open");
    assert!(
        e.message
            .starts_with("environment prod has starts that are not settled yet (1)"),
        "{}",
        e.message
    );
    assert_eq!(ends(&fake), 0);
}

#[tokio::test]
async fn after_an_end_under_way_a_failed_read_is_said_with_the_reads_reason() {
    let here = Here::new();
    let fake = Fake::new(record());
    fake.ends.borrow_mut().push((Ok(Ended::Pending), None));
    *fake.fail_read.borrow_mut() = Some((3, refused(503, "unavailable", Value::Null)));
    let e = run(&fake, &here.local(), AT_TERMINAL)
        .await
        .expect_err("not known");
    assert_eq!(
        e.message,
        "whether the server of environment prod was ended is not known: the ERPC account answered 503 (unavailable)"
    );
}
