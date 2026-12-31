// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_worker::manifest::{Env, Line, LineKind, Resource, ResourceKind};
use serde_json::json;

use erpc_ssh::worker::UnitId;

#[test]
fn logs_prints_each_line_of_a_journal_without_what_a_terminal_acts_on() {
    use erpc_ssh::Stream;
    // What a server's journal holds is the app's, or the proxy's, to
    // write: a title change, a screen clear, a carriage return.
    let lines = [
        (
            Stream::Stdout,
            "blocked reason=probe path=\"/x\"\tstatus=403",
        ),
        (Stream::Stdout, "a\u{1b}]0;owned\u{7}\u{1b}[2Jb\rc"),
        (Stream::Stderr, "warn\u{9b}2J \u{202e}txt"),
    ];
    let mut printed = Vec::new();
    super::journal(
        |on_line| {
            for (stream, line) in lines {
                on_line(stream, line);
            }
            Ok::<(), String>(())
        },
        &mut |line| printed.push(line.to_owned()),
    )
    .expect("read");
    assert_eq!(
        printed,
        [
            "blocked reason=probe path=\"/x\"\tstatus=403",
            "a?]0;owned??[2Jb?c",
            "warn?2J ?txt"
        ]
    );
    // A journal that could not be read is the command's failure.
    let failed =
        super::journal(|_| Err("the connection was closed"), &mut |_| {}).expect_err("failed");
    assert_eq!(failed.message, "the connection was closed");
}

#[test]
fn logs_reads_the_journal_asked_for_and_prints_each_line_as_text() {
    use erpc_ssh::worker::Command as Worker;
    use erpc_ssh::{RemoteCommand, Stream};
    let id = || UnitId::new("bot-prod").expect("id");
    // What the server streams back, whichever journal it is asked
    // for: a line as it should be, and one a terminal would act on.
    let read = |lines: u32, follow: bool, waf: bool| {
        let (mut asked, mut printed) = (Vec::new(), Vec::new());
        super::logs_from(
            id(),
            (lines, follow),
            waf,
            |command: &RemoteCommand, on_line: &mut dyn FnMut(Stream, &str)| {
                asked.push(command.clone());
                on_line(Stream::Stdout, "blocked reason=probe status=403");
                on_line(Stream::Stderr, "a\u{1b}]0;owned\u{7}\u{1b}[2Jb");
                Ok::<(), String>(())
            },
            &mut |line| printed.push(line.to_owned()),
        )
        .expect("read");
        (asked, printed)
    };
    // The worker's journal, and with `--waf` its WAF's: the server is
    // sent the command for that unit, with the lines and the
    // following asked for.
    let worker = Worker::Logs {
        id: id(),
        lines: 50,
        follow: false,
    };
    let waf = Worker::WafLogs {
        id: id(),
        lines: 7,
        follow: true,
    };
    for (unit, got) in [(worker, read(50, false, false)), (waf, read(7, true, true))] {
        let (asked, printed) = got;
        assert_eq!(asked, [RemoteCommand::Worker(unit)]);
        // Each line is printed, and as text: what the server sent
        // reaches the terminal as `?` where it would act on it.
        assert_eq!(
            printed,
            ["blocked reason=probe status=403", "a?]0;owned??[2Jb"]
        );
    }
    // A journal that could not be read fails the command.
    let failed = super::logs_from(
        id(),
        (7, false),
        true,
        |_: &RemoteCommand, _: &mut dyn FnMut(Stream, &str)| Err("the connection was closed"),
        &mut |_| {},
    )
    .expect_err("failed");
    assert_eq!(failed.message, "the connection was closed");
}

#[tokio::test]
async fn status_asks_the_agent_for_its_status_and_says_the_waf_under_the_worker() {
    use crate::worker::{App, AppFlag, DirFlag};
    use erpc_ssh::worker::Verb;
    let m = erpc_worker::manifest::Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[waf]\nport = 8080\n\
             [env.prod]\nhost = \"203.0.113.10\"\n",
    )
    .expect("valid");
    let app = App::from(AppFlag {
        dir: DirFlag::default(),
        env: "prod".to_owned(),
    });
    // What the agent answers: the worker, and a WAF that was started
    // before its config or its unit on the server last changed.
    let answer = json!({
        "ok": true,
        "agent": { "state": "running", "release": "20261111T090000Z-1a2b3c4d" },
        "current": "20261111T090000Z-1a2b3c4d",
        "previous": null,
        "releases": 1,
        "waf": {
            "unit": "erpc-waf-bot-prod.service",
            "state": "active",
            "active": true,
            "listen": "0.0.0.0:8080",
            "port": 8080,
            "upstream": "127.0.0.1:3000",
            "config": m.waf_config("prod"),
            "started": "before_config",
            "binary": "installed",
            "config_error": null,
            "stats": null,
            "stats_error": null,
        },
    });
    let mut asked = Vec::new();
    let (reported, text) = super::status_from(&m, &app, |verb| {
        asked.push(verb);
        Ok(answer.clone())
    })
    .await
    .expect("a status");
    assert_eq!(asked, [Verb::Status]);
    // The worker, its releases, and the WAF: how it is, and that the
    // rules it runs are not taken for erpc.toml's, with the deploy
    // for this environment.
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert_eq!(
        lines[0],
        "bot-prod on 203.0.113.10: running, release 20261111T090000Z-1a2b3c4d"
    );
    assert!(lines[1].starts_with("  current 20261111T090000Z-1a2b3c4d, "));
    assert!(lines[2].starts_with("  WAF: listening on port 8080, "));
    assert!(
        lines[3].starts_with("  WAF: it was started before its config or its unit on ")
            && lines[3].contains("`erpc worker deploy --env prod` restarts it"),
        "{text}"
    );
    // What `--json` prints: the agent's answer, with whose rules the
    // WAF runs and what is paid for by the hour, here nothing.
    assert_eq!(reported["waf"], answer["waf"]);
    assert_eq!(reported["waf_rules"], "before_config");
    assert_eq!(reported["hourly"], json!({ "server": null, "lines": [] }));
    // An agent that could not be asked fails the command.
    let failed = super::status_from(&m, &app, |_| Err(super::failed("no answer")))
        .await
        .expect_err("failed");
    assert_eq!(failed.message, "no answer");
}

#[test]
fn status_says_how_the_waf_is_under_the_worker_and_json_says_whose_rules_it_runs() {
    let app = |waf: &str| {
        erpc_worker::manifest::Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n{waf}"
        ))
        .expect("valid")
    };
    let m = app("[waf]\nport = 8080\n");
    // The agent's answer: the worker, and a WAF that runs the config
    // erpc.toml makes and has written no counts yet.
    let answer = || {
        json!({
            "ok": true,
            "agent": { "state": "running", "release": "20261111T090000Z-1a2b3c4d" },
            "current": "20261111T090000Z-1a2b3c4d",
            "previous": null,
            "releases": 1,
            "waf": {
                "unit": "erpc-waf-bot-prod.service",
                "state": "active",
                "active": true,
                "listen": "0.0.0.0:8080",
                "port": 8080,
                "upstream": "127.0.0.1:3000",
                "config": m.waf_config("prod"),
                "started": "after_config",
                "binary": "installed",
                "config_error": null,
                "stats": null,
                "stats_error": null,
            },
        })
    };
    let said = |m: &erpc_worker::manifest::Manifest, answer: &mut serde_json::Value| {
        super::status_said(m, "prod", "203.0.113.10", answer, None, " --env prod")
    };
    let mut reported = answer();
    assert_eq!(
        said(&m, &mut reported),
        "bot-prod on 203.0.113.10: running, release 20261111T090000Z-1a2b3c4d\n\
             \x20 current 20261111T090000Z-1a2b3c4d, previous none, 1 release kept\n\
             \x20 WAF: listening on port 8080, forwarding to 127.0.0.1:3000; it has written no \
             counts yet"
    );
    assert_eq!(reported["waf_rules"], "erpc_toml");
    // `[waf]` was tightened since the deploy: a line more, and --json
    // says so.
    let tightened = app("[waf]\nport = 8080\ndeny_paths = [\"/admin/*\"]\n");
    let mut reported = answer();
    let text = said(&tightened, &mut reported);
    assert!(
        text.ends_with(
            "counts yet\n  WAF: the rules it runs are not erpc.toml's; `erpc worker deploy \
                 --env prod` puts erpc.toml's in place, and until then its port is not opened \
                 wider"
        ),
        "{text}"
    );
    assert_eq!(reported["waf_rules"], "other");
    // What it is charged for comes after the WAF.
    let mut reported = answer();
    let charged = Some("Charged by the hour".to_owned());
    let text = super::status_said(&m, "prod", "203.0.113.10", &mut reported, charged, "");
    assert!(
        text.ends_with("counts yet\n  Charged by the hour"),
        "{text}"
    );
    // An app without a WAF on a server without one: no line, and null.
    let mut plain = answer();
    plain["waf"] = serde_json::Value::Null;
    let text = said(&app(""), &mut plain);
    assert!(!text.contains("WAF"), "{text}");
    assert!(plain["waf_rules"].is_null());
}

#[test]
fn what_a_server_sent_is_shown_without_what_a_terminal_acts_on() {
    use super::shown;
    // A journal line, as `logs` and `logs --waf` print one: an escape
    // sequence, a carriage return and a character that reorders text
    // are not passed to the terminal; a tab and other scripts are.
    assert_eq!(
        shown("2026-11-11T09:00:00+00:00 host erpc-worker-agent[1]: blocked\tpath=\"/x\""),
        "2026-11-11T09:00:00+00:00 host erpc-worker-agent[1]: blocked\tpath=\"/x\""
    );
    assert_eq!(
        shown("a\u{1b}]0;owned\u{7}\u{1b}[2Jb\rc\u{9b}2Jd\u{7f}e\u{202e}f"),
        "a?]0;owned??[2Jb?c?2Jd?e?f"
    );
    assert_eq!(shown("日本語 ✓ ünï\n\tnext\n"), "日本語 ✓ ünï\n\tnext\n");
    assert_eq!(shown(""), "");

    // An agent's answer: every string in it, and every name, whether
    // it is then printed as text or as --json. The table keeps its
    // line breaks and its tabs.
    let sent = "noise\n{\"ok\":true,\"table\":\"table inet erpc_worker {\\n\\tchain input\\n}\",\
                    \"waf\":{\"state\":\"active\\u001b[2J\",\"stats\":{\"since\":\"\\u001b]0;x\\u0007\",\
                    \"requests\":3},\"list\":[\"a\\u009bb\"]},\"na\\u001bme\":1}\n";
    let answer = super::answer(sent.as_bytes()).expect("an answer");
    assert_eq!(
        answer,
        json!({
            "ok": true,
            "table": "table inet erpc_worker {\n\tchain input\n}",
            "waf": {
                "state": "active?[2J",
                "stats": { "since": "?]0;x?", "requests": 3 },
                "list": ["a?b"]
            },
            "na?me": 1
        })
    );
    // One that does not read is quoted in the error, and is shown the
    // same way.
    let refused = super::answer(b"sudo: \x1b[2Ja password is required\n").expect_err("no answer");
    assert!(
        refused.message.contains("sudo: ?[2Ja password is required"),
        "{}",
        refused.message
    );
}

use super::{
    Again, LineEnd, Released, Removal, delete_prompt, ends_server, failure_details, forget_prompt,
    hourly_items, left_over, line_end, must_keep, refuse_delete, retry_hint, say_still_charged,
    server_left_running, still_charged_line, unreached_hint,
};

#[test]
fn servers_are_the_same_by_their_kind_and_id_not_by_how_they_are_named() {
    // Every kind of VPS is named an ERPC Worker; one id of two kinds is
    // two servers all the same.
    let of = |kind: ResourceKind, host: Option<&str>| Env {
        resource: Some(Resource {
            kind,
            id: "100001".to_owned(),
            region: None,
            hourly: true,
        }),
        host: host.map(str::to_owned),
        ..Env::default()
    };
    assert_eq!(ResourceKind::Vps.as_str(), ResourceKind::SuperVps.as_str());
    assert!(super::same_server(
        &of(ResourceKind::Vps, None),
        &of(ResourceKind::Vps, None)
    ));
    assert!(!super::same_server(
        &of(ResourceKind::Vps, None),
        &of(ResourceKind::SuperVps, None)
    ));
    // The same address is the same server, whatever its kind.
    assert!(super::same_server(
        &of(ResourceKind::Vps, Some("203.0.113.10")),
        &of(ResourceKind::PremiumVps, Some("203.0.113.10"))
    ));
}

fn again(scope: &str) -> Again<'_> {
    Again {
        release_server: true,
        scope,
        env: "default",
    }
}

fn env() -> Env {
    Env {
        resource: Some(Resource {
            kind: ResourceKind::Vps,
            id: "100001".to_owned(),
            region: None,
            hourly: true,
        }),
        host: Some("203.0.113.10".to_owned()),
        lines: ["100002", "100003"]
            .into_iter()
            .map(|id| Line {
                kind: if id == "100002" {
                    LineKind::Grpc
                } else {
                    LineKind::Shreds
                },
                id: id.to_owned(),
                endpoint: String::new(),
                hourly: true,
                sources: Vec::new(),
            })
            .collect(),
        ..Env::default()
    }
}

#[test]
fn only_a_refusal_for_a_taken_port_says_where_the_port_is_set() {
    use erpc_worker::server::port_taken;
    // As `ctl install`, `activate` and `rollback` word it, by the
    // neighbour's name, and as the agent does before a start.
    for refusal in [
        port_taken(3000, Some("api-default")),
        port_taken(3000, None),
    ] {
        let hint = super::port_hint(&refusal).expect("a hint");
        assert!(
            hint.contains("port 3000") && hint.contains("erpc.toml"),
            "{hint}"
        );
        // What `install` and `rollback` fail with carries it.
        let failed = super::refusal(&json!({ "ok": false, "error": refusal }));
        assert_eq!(failed.message, refusal);
        assert_eq!(failed.hint, Some(hint));
    }
    // Anything else the agent refuses with gets no such hint.
    for other in [
        "locked: the trading key has not been handed over",
        "release r2 was not healthy within 35s (state starting, last exit none)",
        "another erpc is changing this worker; try again when it is done",
        "port is taken",
    ] {
        assert_eq!(super::port_hint(other), None, "{other}");
        let failed = super::refusal(&json!({ "ok": false, "error": other }));
        assert_eq!((failed.message.as_str(), failed.hint), (other, None));
    }
    // An answer without words of its own.
    let failed = super::refusal(&json!({ "ok": false }));
    assert_eq!(failed.message, "the server's agent refused");
}

#[test]
fn only_a_connection_that_never_happened_is_called_unreached() {
    let says = |text: &str| super::NOT_CONNECTED.iter().any(|m| text.contains(m));
    assert!(says(
        "the command failed on the node (exit 255): ssh: connect to host 192.0.2.48 port 22: Network is unreachable"
    ));
    assert!(says("ssh: connect to host h port 22: Connection timed out"));
    assert!(!says(
        "the command failed on the node (exit 1): no such unit"
    ));
}

#[test]
fn a_second_release_of_what_a_partial_one_left_has_no_server_to_end() {
    let released = Released {
        server: Some(json!({ "done": true })),
        lines_failed: vec!["100003".to_owned()],
        failed: vec!["Shreds line 100003: refused".to_owned()],
        ..Released::default()
    };
    let left = left_over(&env(), &released, &Removal::Done);
    // No server is left to end: a second release does not fail on it.
    assert!(!ends_server(&left));
    // The line left, seen before, is ended if charged or listed, and
    // dropped if neither: either way nothing remains.
    let mut line = left.lines[0].clone();
    line.endpoint = "203.0.113.20:20000".to_owned();
    let charged = vec![("shreds".to_owned(), 100_003)];
    assert_eq!(line_end(&line, Some(false), Some(&charged)), LineEnd::End);
    assert_eq!(line_end(&line, Some(true), Some(&[])), LineEnd::End);
    assert_eq!(line_end(&line, Some(false), Some(&[])), LineEnd::Drop);
    assert_eq!(line_end(&line, None, Some(&[])), LineEnd::End);
    assert_eq!(line_end(&line, Some(false), None), LineEnd::End);
    assert!(ends_server(&env()));
}

#[test]
fn a_line_just_started_is_ended_and_never_dropped() {
    // Never seen with its endpoint, and shown by neither: right after
    // a start both can be behind. It is ended, and stays on record if
    // that fails.
    let line = &env().lines[0];
    assert!(line.is_pending());
    assert_eq!(line_end(line, Some(false), Some(&[])), LineEnd::End);
    assert_eq!(line_end(line, None, None), LineEnd::End);
}

/// A UDP Forwarding line is released by the same rule, charged as
/// either of its products. One never pointed at the server is ended,
/// never dropped: the account bills a UDP Forwarding line from its
/// purchase, pointed or not.
#[test]
fn a_udp_forwarding_line_is_released_as_the_other_lines_are() {
    let line = |endpoint: &str| Line {
        kind: LineKind::Udp,
        id: "100004".to_owned(),
        endpoint: endpoint.to_owned(),
        hourly: true,
        sources: Vec::new(),
    };
    let pointed = line("0.0.0.0:10001");
    for product in ["one_hop_direct", "udp_forwarding_premium"] {
        let charged = vec![(product.to_owned(), 100_004)];
        assert_eq!(
            line_end(&pointed, Some(false), Some(&charged)),
            LineEnd::End,
            "{product}"
        );
    }
    // Charged as another product only: not this line's charge.
    let other = vec![("grpc".to_owned(), 100_004)];
    assert_eq!(line_end(&pointed, Some(false), Some(&other)), LineEnd::Drop);
    assert_eq!(line_end(&pointed, Some(true), Some(&other)), LineEnd::End);
    let pending = line("");
    assert_eq!(line_end(&pending, Some(true), Some(&[])), LineEnd::End);
    assert_eq!(line_end(&pending, Some(false), Some(&[])), LineEnd::End);
}

#[test]
fn a_plain_delete_never_forgets_a_server_bought_and_not_reached() {
    use super::asks_account;
    let bought = Env {
        host: None,
        lines: Vec::new(),
        ..env()
    };
    assert!(refuse_delete(&bought, (false, false), "").is_some());
    // --release-server ends it, and a reached server is removed.
    assert!(refuse_delete(&bought, (true, false), "").is_none());
    assert!(refuse_delete(&env(), (false, false), "").is_none());
    assert!(refuse_delete(&Env::default(), (false, false), "").is_none());
    // --forget of an hourly server is not refused from the record
    // alone: the account is asked first.
    assert!(refuse_delete(&bought, (false, true), "").is_none());
    // One not paid by the hour, which the account is not asked about,
    // is refused as before.
    let not_hourly = Env {
        resource: Some(Resource {
            hourly: false,
            ..env().resource.expect("a server")
        }),
        ..bought.clone()
    };
    let refused = refuse_delete(&not_hourly, (false, true), "").expect("refused");
    assert!(!refused.hint.unwrap_or_default().contains("--forget"));
    // Nor is a bare-metal server, which the account cannot be asked
    // about: refused at once, and --forget is not offered.
    let bare_metal = Env {
        resource: Some(Resource {
            kind: ResourceKind::BareMetal,
            ..env().resource.expect("a server")
        }),
        ..bought.clone()
    };
    for forget in [false, true] {
        let refused = refuse_delete(&bare_metal, (false, forget), "").expect("refused");
        assert!(!refused.hint.unwrap_or_default().contains("--forget"));
    }
    assert_eq!(asks_account(&bare_metal, false, true), None);
    // A plain delete of an hourly VPS names --forget for one ended
    // outside erpc.
    let refused = refuse_delete(&bought, (false, false), "").expect("refused");
    assert!(refused.hint.unwrap_or_default().contains("--forget"));
}

/// `delete --forget` of an hourly server never reached: the record
/// alone may be stale (the server ended in the dashboard, or from
/// another account), so it goes on only when the account signed in to
/// does not have it, and is refused while the account still has it or
/// cannot be asked.
#[test]
fn a_forget_of_a_server_never_reached_goes_by_what_the_account_says() {
    use super::{OnAccount, refuse_unconfirmed};
    let bought = Env {
        host: None,
        ..env()
    };
    let scope = " --env staging";
    let missing = OnAccount::Missing {
        account: "someone".to_owned(),
    };
    assert!(refuse_unconfirmed(&bought, (false, true), &missing, scope).is_none());
    let there = refuse_unconfirmed(&bought, (false, true), &OnAccount::There, scope)
        .expect("still on the account");
    assert!(there.message.contains("100001"), "{}", there.message);
    assert!(
        there
            .hint
            .unwrap_or_default()
            .contains("`erpc worker delete --release-server --env staging`")
    );
    let unknown =
        refuse_unconfirmed(&bought, (false, true), &OnAccount::Unknown, scope).expect("not known");
    let hint = unknown.hint.unwrap_or_default();
    assert!(hint.contains("`erpc login`"), "{hint}");
    assert!(
        hint.contains("`erpc worker delete --release-server --env staging`"),
        "{hint}"
    );
    // Nothing else is judged here: a release, a reached server, and a
    // delete without --forget (refused before the account is asked).
    for (env, flags) in [
        (&bought, (true, true)),
        (&bought, (false, false)),
        (&env(), (false, true)),
    ] {
        assert!(refuse_unconfirmed(env, flags, &OnAccount::Unknown, scope).is_none());
    }
}

/// What `delete --forget` says before the yes of a server never
/// reached and missing from the account: it leaves the record unended,
/// and the hourly lines, not ended by a plain delete, are named.
#[test]
fn a_forget_of_a_missing_server_says_it_leaves_the_record_unended() {
    let bought = Env {
        host: None,
        ..env()
    };
    let id = UnitId::new("app-prod").expect("id");
    let said = delete_prompt(&bought, &id, "prod", false, (true, Some("someone")));
    assert!(said.contains("without ending it"), "{said}");
    assert!(said.contains("someone"), "{said}");
    assert!(said.contains("100002"), "{said}");
    // The server is named once: not among what keeps being charged.
    assert_eq!(said.matches("100001").count(), 1, "{said}");
    // Without --forget's answer from the account, the server is said
    // to keep charging.
    let said = delete_prompt(&bought, &id, "prod", false, (false, None));
    assert!(!said.contains("without ending it"), "{said}");
}

/// A server `--forget` agreed missing leaves the record unended: it is
/// gone from what is said to be left running.
#[test]
fn a_forgotten_missing_server_is_gone_and_not_left_running() {
    use super::{ServerEnd, gone_server};
    let bought = Env {
        host: None,
        ..env()
    };
    let gone = gone_server(&bought, &ServerEnd::Gone("someone")).expect("gone");
    assert_eq!(Some(&gone.server), bought.resource.as_ref());
    assert_eq!(gone.account, "someone");
    assert!(gone_server(&bought, &ServerEnd::End).is_none());
    assert!(gone_server(&Env::default(), &ServerEnd::Gone("someone")).is_none());
}

#[test]
fn a_worker_that_may_still_run_keeps_its_whole_server_on_record() {
    let own = Env {
        resource: None,
        ..env()
    };
    let released = Released {
        failed: Vec::new(),
        ..Released::default()
    };
    let left = left_over(&own, &released, &Removal::Failed("refused".to_owned()));
    assert_eq!(left.host, own.host);
    // Removed, with no server to end: nothing of the server stays.
    let left = left_over(&own, &released, &Removal::Done);
    assert!(left.host.is_none());
    let left = left_over(&own, &released, &Removal::Skipped);
    assert!(left.host.is_none());
}

#[test]
fn the_backup_keys_leave_the_record_only_once_revoked() {
    let keys = erpc_worker::manifest::Backup {
        access_key: 42,
        restic_key: "0a".repeat(32),
        host: "erpc-worker-bot-default-0a1b2c3d".to_owned(),
    };
    let mut own = Env {
        backup: Some(keys.clone()),
        ..env()
    };
    let (said, problem) =
        super::backup_forgotten(&mut own, Err(vec!["access key 42: refused".to_owned()]));
    assert_eq!(own.backup, Some(keys));
    assert!(
        problem
            .expect("a problem")
            .contains("access key 42: refused")
    );
    assert_eq!(said, ["left: access key 42: refused"]);
    let (said, problem) = super::backup_forgotten(&mut own, Ok(vec!["revoked".to_owned()]));
    assert_eq!(own.backup, None);
    assert!(problem.is_none());
    assert_eq!(said, ["revoked"]);
}

#[test]
fn backup_keys_not_revoked_stay_on_record_and_the_hint_runs_delete_again() {
    let keys = erpc_worker::manifest::Backup {
        access_key: 42,
        restic_key: "0a".repeat(32),
        host: "erpc-worker-bot-default-0a1b2c3d".to_owned(),
    };
    let own = Env {
        resource: None,
        backup: Some(keys.clone()),
        ..env()
    };
    let left = left_over(&own, &Released::default(), &Removal::Done);
    assert!(left.host.is_none());
    assert_eq!(left.backup, Some(keys));
    // A server that cannot be reached: `off` revokes the keys first.
    let hint = super::unreached_hint(&own, &[], " --env prod");
    assert!(
        hint.contains("`erpc worker backup off --env prod` revokes"),
        "{hint}"
    );
    assert!(!super::unreached_hint(&env(), &[], "").contains("backup off"));
    let plain = Again {
        release_server: false,
        scope: " --env prod",
        env: "prod",
    };
    let hint = retry_hint(&own, &Released::default(), &Removal::Done, &plain);
    assert!(hint.contains("remove [env.prod.backup]"), "{hint}");
    assert!(
        hint.contains("`erpc worker delete --env prod` again"),
        "{hint}"
    );
    assert!(hint.contains("erpc storage keys revoke"), "{hint}");
}

#[test]
fn a_server_that_cannot_be_reached_has_a_way_out() {
    let own = Env {
        resource: None,
        lines: Vec::new(),
        ..env()
    };
    let failed = Removal::Failed("connection refused".to_owned());
    let hint = retry_hint(&own, &Released::default(), &failed, &again(""));
    assert!(hint.contains("--forget"), "{hint}");
    // No ERPC server and no line on record: no dashboard to point at.
    assert!(!hint.contains("dashboard"), "{hint}");
    // A line that could not be ended: its way out is named.
    let released = Released {
        lines_failed: vec!["100002".to_owned()],
        ..Released::default()
    };
    assert!(retry_hint(&env(), &released, &Removal::Done, &again("")).contains("--forget-line"));
    // The lines and the server both failed: both ways out are named.
    let both = retry_hint(&env(), &released, &Removal::Done, &again(""));
    assert!(
        both.contains("server can also be ended in the dashboard"),
        "{both}"
    );
    // Not reached, as asked: the re-run is asked the same way.
    let skipped = retry_hint(&env(), &released, &Removal::Skipped, &again(""));
    assert!(skipped.contains("`erpc worker delete --release-server --forget` again"));
}

#[test]
fn an_uptime_reads_as_a_person_says_it() {
    assert_eq!(super::humane(45), "45s");
    assert_eq!(super::humane(725), "12m 05s");
    assert_eq!(super::humane(7_500), "2h 05m");
    assert_eq!(super::humane(273_600), "3d 4h");
}

#[test]
fn a_token_and_a_body_are_quoted_for_curls_configuration() {
    assert_eq!(super::curl_quoted("plain-token"), "plain-token");
    assert_eq!(
        super::curl_quoted("say \"hi\"\\\n"),
        "say \\\"hi\\\"\\\\\\n"
    );
}

#[test]
fn a_request_carries_a_token_only_when_the_app_has_one() {
    let url = concat!("http://127.0.0.1", ":3000/");
    let with = super::api_request("GET", url, Some("tok\"en"), None);
    assert_eq!(
        with.as_str(),
        format!(
            "request = \"GET\"\nurl = \"{url}\"\nheader = \"Authorization: Bearer tok\\\"en\"\n"
        )
    );
    // An app with no API_TOKEN in [secrets], such as the hello app, is
    // asked without one, and a body goes as JSON either way.
    let without = super::api_request("POST", url, None, Some("{\"a\":1}"));
    assert!(!without.contains("Authorization"), "{}", without.as_str());
    assert!(
        without
            .ends_with("header = \"Content-Type: application/json\"\ndata = \"{\\\"a\\\":1}\"\n"),
        "{}",
        without.as_str()
    );
}

#[test]
fn an_app_that_refuses_a_request_without_a_token_is_told_where_one_goes() {
    let refused = super::api_refused("HTTP 401", "unauthorized", false, " --dir bot");
    let hint = refused.hint.expect("a hint");
    assert!(
        hint.contains("erpc worker secret put API_TOKEN --dir bot"),
        "{hint}"
    );
    assert!(refused.message.contains("HTTP 401"), "{}", refused.message);
    // A token was sent and refused, or the app said something else:
    // the app's answer is all there is to say.
    assert!(super::api_refused("HTTP 401", "", true, "").hint.is_none());
    assert!(super::api_refused("HTTP 404", "", false, "").hint.is_none());
}

#[test]
fn trades_on_an_app_with_no_trades_api_says_so_and_which_apps_have_one() {
    let path = "/api/trades/history";
    let scopes = (" --dir hello-world", " --env default --dir hello-world");
    // HelloWorld has no such route: a 404, said as that.
    let refused = super::trades_refused(path, ("HTTP 404", ""), false, scopes);
    assert_eq!(refused.code, crate::cli::error::Code::Failed);
    assert!(
        refused.message.contains("no trades API") && refused.message.contains(path),
        "{}",
        refused.message
    );
    assert!(
        !refused.message.contains("did not go through"),
        "{}",
        refused.message
    );
    let hint = refused.hint.expect("a hint");
    assert!(
        hint.contains("--template pumpfun-bot") && hint.contains("hft"),
        "{hint}"
    );
    assert!(
        hint.contains("erpc worker api --env default --dir hello-world"),
        "{hint}"
    );
    // What the app answered with stays.
    let refused = super::trades_refused(path, ("HTTP 404", "no route"), false, scopes);
    assert!(
        refused.message.ends_with("\nno route"),
        "{}",
        refused.message
    );
    // Any other refusal is said as `erpc worker api` says it.
    let refused = super::trades_refused(path, ("HTTP 401", ""), false, scopes);
    assert!(
        refused.message.contains("HTTP 401")
            && refused
                .hint
                .is_some_and(|h| h.contains("API_TOKEN --dir hello-world")),
        "{}",
        refused.message
    );
    let refused = super::trades_refused(path, ("HTTP 500", "boom"), true, scopes);
    assert!(
        refused.message.contains("did not go through: HTTP 500"),
        "{}",
        refused.message
    );
}

#[test]
fn an_ended_server_is_known_by_its_vps_id_and_by_its_host_key_at_its_address() {
    use crate::ai::vps_access::Ended;
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let mut on_record = env();
    on_record.host_key = Some(KEY.to_owned());
    assert_eq!(
        super::ended_server(&on_record),
        Some(Ended {
            vps_id: Some(100_001),
            at: Some(("203.0.113.10", KEY)),
            ..Ended::default()
        })
    );
    // A bare-metal server's id is another product's: its host key only.
    if let Some(r) = on_record.resource.as_mut() {
        r.kind = ResourceKind::BareMetal;
    }
    assert_eq!(
        super::ended_server(&on_record),
        Some(Ended {
            vps_id: None,
            at: Some(("203.0.113.10", KEY)),
            ..Ended::default()
        })
    );
    // Never reached: no address or host key, its VPS id alone.
    on_record.resource = env().resource;
    on_record.host = None;
    on_record.host_key = None;
    assert_eq!(
        super::ended_server(&on_record),
        Some(Ended {
            vps_id: Some(100_001),
            at: None,
            ..Ended::default()
        })
    );
    // No ERPC server on record: nothing was ended.
    on_record.resource = None;
    assert_eq!(super::ended_server(&on_record), None);
}

/// A server's stand-in: what it was asked, and the answer it gives.
struct Asked {
    heard: std::cell::RefCell<Vec<(Option<u16>, String)>>,
    answer: &'static str,
}

impl super::Runs for Asked {
    fn run_given(
        &self,
        command: &erpc_ssh::RemoteCommand,
        input: &[u8],
    ) -> Result<Vec<u8>, crate::cli::error::CliError> {
        let port = match command {
            erpc_ssh::RemoteCommand::Worker(super::Worker::Api { port }) => Some(*port),
            _ => None,
        };
        self.heard
            .borrow_mut()
            .push((port, String::from_utf8_lossy(input).into_owned()));
        Ok(self.answer.as_bytes().to_vec())
    }
}

impl super::Runs for &Asked {
    fn run_given(
        &self,
        command: &erpc_ssh::RemoteCommand,
        input: &[u8],
    ) -> Result<Vec<u8>, crate::cli::error::CliError> {
        (**self).run_given(command, input)
    }
}

/// `erpc worker api` and `trades` on an environment kept in the ERPC
/// account: the server is the one the account names, reached with what
/// it says of it, and erpc.toml, which names no server, is not read for
/// it; the app's port and secrets are erpc.toml's.
#[test]
fn api_on_an_environment_kept_in_the_account_asks_the_server_the_account_names() {
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let dir = tempfile::tempdir().expect("dir");
    let toml = dir.path().join("erpc.toml");
    std::fs::write(
        &toml,
        "name = \"hello-world\"\nchain = \"solana\"\n[run]\nport = 3000\n\
             [env.default]\naccount = true\n",
    )
    .expect("erpc.toml");
    let app = crate::worker::App::at(dir.path(), "default");
    let mut manifest = erpc_worker::manifest::Manifest::load(&toml).expect("read");
    manifest.env.insert(
        "default".to_owned(),
        Env {
            host: Some("203.0.113.10".to_owned()),
            host_key: Some(KEY.to_owned()),
            ..Env::default()
        },
    );
    let record = serde_json::from_value(json!({
        "name": "default", "revision": 7, "factsFormat": 2,
        "facts": { "desiredCores": null, "host": "203.0.113.10", "sshUser": null,
            "sshPort": null, "hostKey": KEY,
            "firewall": { "sshAllow": [], "appAllow": [] }, "starting": {}, "backup": null },
        "servers": [], "desiredCores": null, "activeCores": 2, "coreOptions": [],
        "lines": [], "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
        "updatedAt": "2026-10-29T15:40:37.000Z"
    }))
    .expect("an environment");
    let kept = crate::worker::account::Kept {
        manifest,
        record,
        app_id: "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13".to_owned(),
        uid: "user".to_owned(),
    };
    let server = Asked {
        heard: std::cell::RefCell::new(Vec::new()),
        answer: "{\"message\":\"Hello, World!\"}\n200",
    };
    let outcome = super::request_with(
        &app,
        Some(&kept),
        ("GET", "/", None),
        super::api_refused,
        |_, env: &Env| {
            assert_eq!(env.host.as_deref(), Some("203.0.113.10"));
            Ok(&server)
        },
    );
    match outcome {
        crate::account::commands::Outcome::Done(body) => {
            assert_eq!(body, "{\"message\":\"Hello, World!\"}");
        }
        _ => panic!("not answered"),
    }
    let heard = server.heard.borrow();
    assert_eq!(heard.len(), 1);
    assert_eq!(heard[0].0, Some(3000));
    assert!(
        heard[0].1.contains("url = \"http://127.0.0.1:3000/\"")
            && !heard[0].1.contains("Authorization"),
        "{}",
        heard[0].1
    );
    drop(heard);
    // Without what the account says, erpc.toml names no server: refused
    // by name, and nothing is reached.
    let outcome = super::request_with(
        &app,
        None,
        ("GET", "/", None),
        super::api_refused,
        |_, _: &Env| -> Result<&Asked, crate::cli::error::CliError> { panic!("not reached") },
    );
    match outcome {
        crate::account::commands::Outcome::Error(e) => assert!(
            e.message.contains("does not work on such an environment"),
            "{}",
            e.message
        ),
        _ => panic!("not refused"),
    }
}

#[test]
fn a_release_forgets_the_pins_only_of_a_server_it_ended_whatever_else_failed() {
    let env = env();
    // Nothing ended: a plain delete, or an end that failed.
    assert_eq!(super::ended_pins(&env, &super::Released::default()), None);
    let failed = super::Released {
        failed: vec!["ERPC Worker 100001: refused".to_owned()],
        ..super::Released::default()
    };
    assert_eq!(super::ended_pins(&env, &failed), None);
    // Missing from the account and only taken off the record: not ended
    // by this delete.
    let gone = super::Released {
        server_gone: Some(super::GoneServer {
            server: env.resource.clone().expect("a server"),
            account: "another".to_owned(),
        }),
        ..super::Released::default()
    };
    assert_eq!(super::ended_pins(&env, &gone), None);
    // Ended, with a line that could not be: its pins go all the same.
    let ended = super::Released {
        server: Some(json!({ "done": true })),
        failed: vec!["gRPC line 100002: refused".to_owned()],
        ..super::Released::default()
    };
    assert_eq!(
        super::ended_pins(&env, &ended),
        Some(crate::ai::vps_access::Ended {
            vps_id: Some(100_001),
            at: None,
            ..crate::ai::vps_access::Ended::default()
        })
    );
}

const PIN_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// An app whose environment prod runs on hourly ERPC VPS 100001 at
/// 203.0.113.10, and the host keys pinned at a first login: that VPS's,
/// and another's. Its gRPC line is added as the delete reads it.
struct Deleting {
    dir: tempfile::TempDir,
    toml: std::path::PathBuf,
    hosts: std::path::PathBuf,
}

impl Deleting {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let toml = dir.path().join("erpc.toml");
        std::fs::write(
            &toml,
            format!(
                "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n\
                     [env.prod]\nhost = \"203.0.113.10\"\nhost_key = \"{PIN_KEY}\"\n\
                     resource = {{ kind = \"vps\", id = \"100001\", hourly = true }}\n"
            ),
        )
        .expect("erpc.toml");
        let hosts = dir.path().join("vps_hosts.json");
        let pin = |vps_id: i64| {
            json!({ "hostKey": PIN_KEY, "user": "root", "port": 22, "vpsId": vps_id,
                    "keyOnly": true })
        };
        let pins = json!({ "203.0.113.10": pin(100_001), "203.0.113.20": pin(100_009) });
        std::fs::write(&hosts, pins.to_string()).expect("pinned");
        Self { dir, toml, hosts }
    }

    fn pinned(&self) -> Vec<String> {
        let text = std::fs::read_to_string(&self.hosts).expect("read");
        let pins: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&text).expect("pins");
        pins.keys().cloned().collect()
    }

    /// The rest of a delete of prod with `--release-server`, the worker
    /// removed from its server and `released` as the release left it.
    async fn settle(
        &self,
        released: &super::Released,
    ) -> Result<(serde_json::Value, String), crate::cli::error::CliError> {
        let app = crate::worker::App::at(self.dir.path(), "prod");
        let m = erpc_worker::manifest::Manifest::load(&self.toml).expect("read");
        let id = UnitId::new(&m.unit_id("prod")).expect("an id");
        let settling = super::Settling {
            app: &app,
            path: &self.toml,
            name: "bot",
            id: &id,
            env: Env {
                lines: vec![Line {
                    kind: LineKind::Grpc,
                    id: "100002".to_owned(),
                    endpoint: String::new(),
                    hourly: true,
                    sources: Vec::new(),
                }],
                ..m.env("prod").expect("prod").clone()
            },
            forgotten: Vec::new(),
            removal: super::Removal::Done,
            backup: (Vec::new(), None),
            release_server: true,
            hosts: Ok(self.hosts.clone()),
        };
        super::settle(
            settling,
            released,
            &crate::node::common::Say { quiet: true },
        )
        .await
    }

    /// The rest of a plain `delete --forget` of prod as if its server
    /// had never been reached, with `released` as the delete left it.
    async fn settle_forget(
        &self,
        released: &super::Released,
    ) -> Result<(serde_json::Value, String), crate::cli::error::CliError> {
        let app = crate::worker::App::at(self.dir.path(), "prod");
        let m = erpc_worker::manifest::Manifest::load(&self.toml).expect("read");
        let id = UnitId::new(&m.unit_id("prod")).expect("an id");
        let settling = super::Settling {
            app: &app,
            path: &self.toml,
            name: "bot",
            id: &id,
            env: Env {
                host: None,
                host_key: None,
                ..m.env("prod").expect("prod").clone()
            },
            forgotten: Vec::new(),
            removal: super::Removal::NoHost,
            backup: (Vec::new(), None),
            release_server: false,
            hosts: Ok(self.hosts.clone()),
        };
        super::settle(
            settling,
            released,
            &crate::node::common::Say { quiet: true },
        )
        .await
    }
}

/// A plain `delete --forget` of a server never reached that the person
/// agreed is missing from the account: the environment leaves the
/// record, the server is said to leave it unended, and it is not said
/// to be left running or charged; no host-key pin is touched.
#[tokio::test]
async fn a_forget_of_a_server_missing_from_the_account_leaves_the_record_unended() {
    let d = Deleting::new();
    let m = erpc_worker::manifest::Manifest::load(&d.toml).expect("read");
    let released = super::Released {
        server_gone: Some(super::GoneServer {
            server: m
                .env("prod")
                .expect("prod")
                .resource
                .clone()
                .expect("a server"),
            account: "someone".to_owned(),
        }),
        ..super::Released::default()
    };
    let (answer, text) = d.settle_forget(&released).await.expect("forgotten");
    assert!(text.contains("someone"), "{text}");
    assert!(text.contains("it was not ended"), "{text}");
    assert!(!text.contains("still runs"), "{text}");
    assert_eq!(answer["server_left_running"], serde_json::Value::Null);
    assert_eq!(answer["removal"], "no_server_on_record");
    assert_eq!(answer["erpc_toml"], true);
    let m = erpc_worker::manifest::Manifest::load(&d.toml).expect("read");
    assert!(m.env("prod").is_err(), "prod is off the record");
    let mut pinned = d.pinned();
    pinned.sort();
    assert_eq!(pinned, ["203.0.113.10", "203.0.113.20"]);
}

/// What a release that ended the server and the line answers with.
fn all_ended() -> super::Released {
    super::Released {
        server: Some(json!({ "done": true })),
        lines: vec![json!({ "done": true })],
        ..super::Released::default()
    }
}

/// The same, with the line not ended.
fn line_left() -> super::Released {
    super::Released {
        server: Some(json!({ "done": true })),
        failed: vec!["gRPC line 100002: refused".to_owned()],
        lines_failed: vec!["100002".to_owned()],
        ..super::Released::default()
    }
}

#[tokio::test]
async fn a_delete_that_ended_the_server_forgets_its_pin_and_no_other() {
    let d = Deleting::new();
    let (answer, text) = d.settle(&all_ended()).await.expect("deleted");
    assert_eq!(d.pinned(), ["203.0.113.20"]);
    assert_eq!(answer["hosts_error"], serde_json::Value::Null);
    assert!(!text.contains("vps_hosts.json"), "{text}");
    // The environment is put away.
    let after = erpc_worker::manifest::Manifest::load(&d.toml).expect("read");
    assert!(!after.env.contains_key("prod"));
    // Nothing ended: no pin goes.
    let d = Deleting::new();
    let nothing = super::Released {
        lines: vec![json!({ "done": true })],
        ..super::Released::default()
    };
    d.settle(&nothing).await.expect("deleted");
    assert_eq!(d.pinned(), ["203.0.113.10", "203.0.113.20"]);
}

#[tokio::test]
async fn a_pin_file_that_cannot_be_read_is_said_in_the_text_and_the_json() {
    let d = Deleting::new();
    std::fs::write(&d.hosts, "{ not json").expect("written");
    let (answer, text) = d.settle(&all_ended()).await.expect("deleted");
    assert!(
        answer["hosts_error"]
            .as_str()
            .is_some_and(|error| error.contains("vps_hosts.json")),
        "{answer}"
    );
    assert!(
        text.contains("warning:")
            && text.contains("vps_hosts.json")
            && text.contains("203.0.113.10"),
        "{text}"
    );
    assert_eq!(
        std::fs::read_to_string(&d.hosts).expect("read"),
        "{ not json"
    );
}

#[tokio::test]
async fn a_delete_that_stops_on_a_line_forgets_the_ended_servers_pin_and_says_so() {
    // The server ended and the line did not: what is left stays on
    // record, and the server's pin has gone all the same.
    let d = Deleting::new();
    let e = d.settle(&line_left()).await.expect_err("left");
    assert_eq!(d.pinned(), ["203.0.113.20"]);
    let details = e.details.expect("details");
    assert_eq!(details["hosts_error"], serde_json::Value::Null);
    let after = std::fs::read_to_string(&d.toml).expect("read");
    assert!(after.contains("[env.prod]"), "{after}");
    // A pin file that cannot be read: in the error's details.
    let d = Deleting::new();
    std::fs::write(&d.hosts, "{ not json").expect("written");
    let e = d.settle(&line_left()).await.expect_err("left");
    let details = e.details.expect("details");
    assert!(
        details["hosts_error"]
            .as_str()
            .is_some_and(|error| error.contains("vps_hosts.json")),
        "{details}"
    );
}

#[test]
fn a_restart_nobody_said_yes_to_says_nothing_was_restarted() {
    assert_eq!(super::start_refused(false), "nothing was started");
    assert_eq!(super::start_refused(true), "nothing was restarted");
}

#[test]
fn the_status_says_the_accounts_list_when_it_has_it_and_the_record_when_not() {
    use serde_json::json;
    let env = env();
    // With the account's list: a price for what is on it.
    let priced = crate::worker::charges::from_snapshot(
        &env,
        &json!({ "message": {
                "balance": { "balanceCents": 900 },
                "hourlyResources": [
                    { "productType": "vps", "userProductId": 100_001, "hourlyCents": 7 },
                ],
                "burnRateCentsPerHour": 7,
                "timeToZeroHours": 128,
            } }),
    )
    .expect("something hourly, and the list");
    let said = super::hourly_said(Some(&env), Some(&priced), " --env prod").expect("said");
    assert!(said.contains("€0.07 per hour"), "{said}");
    assert!(
        said.contains("not among the account's charges now"),
        "{said}"
    );
    // Without it (no session, user-api away): what is on record, as
    // before, and no price.
    let said = super::hourly_said(Some(&env), None, " --env prod").expect("said");
    assert_eq!(
        Some(said.clone()),
        still_charged_line(&env, " --env prod"),
        "the record's own sentence"
    );
    assert!(!said.contains('€'), "{said}");
    // Nothing on record: nothing said either way.
    assert_eq!(super::hourly_said(None, None, ""), None);
    assert_eq!(super::hourly_said(Some(&Env::default()), None, ""), None);
}

#[test]
fn what_keeps_being_charged_is_said_with_the_way_to_end_it() {
    use erpc_core::i18n::Lang;
    // An hourly server and hourly lines: named, with --release-server.
    let said = still_charged_line(&env(), " bot --env prod").expect("hourly things");
    assert!(said.contains("--release-server bot --env prod"), "{said}");
    for item in hourly_items(&env()) {
        assert!(said.contains(&item), "{said} lacks {item}");
    }
    // The prompt of a plain delete says so before the yes: that this
    // does not end them, and that what still runs stays charged. Not
    // that they keep running: one may have been ended elsewhere, and
    // erpc has not looked.
    let id = UnitId::new("bot-prod").expect("unit id");
    let prompt = delete_prompt(&env(), &id, "prod", false, (false, None));
    let items = hourly_items(&env()).join(", ");
    assert!(
        prompt.ends_with(&format!(
            "; its hourly {items} are not ended by this: any that still runs stays charged \
                 (add `--release-server` to end them)"
        )),
        "{prompt}"
    );
    assert!(!prompt.contains("keep running"), "{prompt}");
    // In every language: its own sentence, with the flag as it is
    // typed and the things it is about, saying that they are not
    // ended and not that they keep running.
    for (lang, not_ended, keep_running) in [
        (Lang::Ja, "この操作では終了しません", "動き続け"),
        (Lang::Zh, "这不会终止", "继续运行"),
        (Lang::Ru, "при этом не завершаются", "продолжают работать"),
    ] {
        let (said, items) = crate::cli::i18n::speaking(lang, || {
            (
                delete_prompt(&env(), &id, "prod", false, (false, None)),
                hourly_items(&env()),
            )
        });
        assert!(!said.contains("are not ended by this"), "{said}");
        assert!(
            said.contains("`--release-server`") && !said.contains('{'),
            "{said}"
        );
        assert!(said.contains(not_ended), "{said}");
        assert!(!said.contains(keep_running), "{said}");
        for item in items {
            assert!(said.contains(&item), "{said} lacks {item}");
        }
    }
    // Nothing hourly on record: nothing to say.
    let own = Env {
        resource: None,
        lines: env()
            .lines
            .into_iter()
            .map(|l| Line { hourly: false, ..l })
            .collect(),
        ..env()
    };
    assert!(still_charged_line(&own, "").is_none());
    assert!(!delete_prompt(&own, &id, "prod", false, (false, None)).contains("--release-server"));
}

#[test]
fn the_way_out_of_an_unreachable_server_never_forgets_what_is_charged() {
    // An hourly server, or an hourly line: --release-server with it.
    assert!(unreached_hint(&env(), &[], "").contains("--release-server --forget"));
    let lines_only = Env {
        resource: None,
        ..env()
    };
    assert!(unreached_hint(&lines_only, &[], "").contains("--release-server --forget"));
    // Nothing charged by the hour on record: --forget alone.
    let own = Env {
        resource: None,
        lines: Vec::new(),
        ..env()
    };
    let hint = unreached_hint(&own, &[], "");
    assert!(hint.contains("`erpc worker delete --forget`"), "{hint}");
    // The lines asked to be forgotten are asked again, and nothing else.
    let hint = unreached_hint(&own, &env().lines[..1], "");
    assert!(
        hint.contains("`erpc worker delete --forget --forget-line 100002`"),
        "{hint}"
    );
}

#[test]
fn every_way_out_names_the_environment_it_is_for() {
    // Following a hint printed for another environment must never act
    // on [env.default]: each command names its own.
    let scope = " --env staging --dir app";
    let failed = Removal::Failed("connection refused".to_owned());
    let hint = retry_hint(&env(), &Released::default(), &failed, &again(scope));
    assert!(
        hint.contains("`erpc worker delete --release-server --env staging --dir app` again"),
        "{hint}"
    );
    let hint = unreached_hint(&env(), &env().lines[..1], scope);
    assert!(
        hint.contains(
            "`erpc worker delete --release-server --forget --forget-line 100002 --env \
                 staging --dir app`"
        ),
        "{hint}"
    );
    let bought = Env {
        host: None,
        ..env()
    };
    let refused = refuse_delete(&bought, (false, false), scope).expect("refused");
    let hint = refused.hint.unwrap_or_default();
    assert!(
        hint.contains("`erpc worker delete --forget --env staging --dir app`"),
        "{hint}"
    );
    assert!(
        hint.contains("`erpc worker deploy --env staging --dir app`"),
        "{hint}"
    );
    assert!(
        hint.contains("`erpc worker delete --release-server --env staging --dir app`"),
        "{hint}"
    );
}

/// An answer is a success by its HTTP status alone; a refusal keeps
/// the body, where the app says why.
#[test]
fn an_api_answer_is_judged_by_its_status_and_keeps_its_body() {
    assert_eq!(
        super::api_answer("{\"running\":true}\n200"),
        Ok("{\"running\":true}".to_owned())
    );
    assert_eq!(super::api_answer("\n204"), Ok(String::new()));
    assert_eq!(
        super::api_answer("line one\nline two\n201"),
        Ok("line one\nline two".to_owned())
    );
    assert_eq!(
        super::api_answer("{\"error\":\"unauthorized\"}\n401"),
        Err((
            "HTTP 401".to_owned(),
            "{\"error\":\"unauthorized\"}".to_owned()
        ))
    );
    assert_eq!(
        super::api_answer("\n000"),
        Err(("HTTP 0".to_owned(), String::new()))
    );
    assert_eq!(
        super::api_answer("not what curl prints"),
        Err((
            "no HTTP status".to_owned(),
            "not what curl prints".to_owned()
        ))
    );
}

#[test]
fn a_failed_delete_tells_a_script_what_it_did() {
    let released = Released {
        server: Some(json!({ "done": true })),
        dropped: vec!["Shreds line 100003".to_owned()],
        ..Released::default()
    };
    let forgotten = &env().lines[..1];
    let left = Env::default();
    let written = failure_details(&Removal::Done, &released, forgotten, Some(&left));
    assert_eq!(written["removal"], "removed");
    assert_eq!(written["server_ended"]["done"], true);
    assert_eq!(written["lines_dropped"][0], "Shreds line 100003");
    assert_eq!(written["lines_forgotten"], json!(["100002"]));
    assert!(written["on_record"].is_object());
    // The record could not be written: nothing was forgotten.
    let failed = Removal::Failed("refused".to_owned());
    let unwritten = failure_details(&failed, &released, forgotten, None);
    assert_eq!(unwritten["removal"], "failed");
    assert!(unwritten["lines_forgotten"].is_null());
    assert!(unwritten["on_record"].is_null());
}

#[test]
fn a_plain_delete_names_the_charged_server_it_forgets() {
    assert_eq!(server_left_running(&env(), false), env().resource.as_ref());
    // A release ends it, or fails and keeps it on record.
    assert!(server_left_running(&env(), true).is_none());
    let mut not_hourly = env();
    if let Some(r) = not_hourly.resource.as_mut() {
        r.hourly = false;
    }
    assert!(server_left_running(&not_hourly, false).is_none());
}

#[test]
fn the_prompt_says_what_would_leave_the_record() {
    assert!(forget_prompt(&[]).is_none());
    let asked = forget_prompt(&env().lines[..1]).expect("one line");
    assert!(
        asked.contains("take gRPC line 100002 off the record"),
        "{asked}"
    );
    assert!(!asked.contains("leaves"), "{asked}");
}

#[test]
fn the_prompt_says_what_is_on_record() {
    let id = UnitId::new("app-prod").expect("id");
    let bought = Env {
        host: None,
        ..env()
    };
    assert!(delete_prompt(&bought, &id, "prod", true, (false, None)).contains("never reached"));
    assert!(
        delete_prompt(&Env::default(), &id, "prod", false, (false, None))
            .contains("no server is on record")
    );
    let skipped = delete_prompt(&env(), &id, "prod", false, (true, None));
    assert!(
        skipped.contains("without reaching 203.0.113.10"),
        "{skipped}"
    );
}

#[test]
fn a_plain_delete_says_how_each_line_left_is_billed() {
    let mut lines = env();
    lines.lines[1].hourly = false;
    let mut text = String::new();
    say_still_charged(&mut text, &lines, None);
    assert!(
        text.contains("100002 still runs and is charged by the hour"),
        "{text}"
    );
    // The account read, and charged for nothing: nothing hourly is said
    // to be charged.
    let mut text = String::new();
    say_still_charged(&mut text, &lines, Some(&[]));
    assert!(!text.contains("charged by the hour"), "{text}");
    assert!(
        text.contains("100003 still runs and is not billed by the hour"),
        "{text}"
    );
}

#[test]
fn a_worker_not_removed_keeps_its_record_unless_its_server_ended() {
    let failed = Removal::Failed("connection refused".to_owned());
    let nothing_ended = Released::default();
    assert!(must_keep(&failed, &nothing_ended, Some("203.0.113.10")).is_some());
    let server_ended = Released {
        server: Some(json!({ "done": true })),
        ..Released::default()
    };
    assert!(must_keep(&failed, &server_ended, Some("203.0.113.10")).is_none());
    assert!(must_keep(&Removal::Done, &nothing_ended, None).is_none());
    // The operator says it no longer runs there: the record goes.
    assert!(must_keep(&Removal::Skipped, &nothing_ended, Some("203.0.113.10")).is_none());
    assert!(must_keep(&Removal::NoHost, &nothing_ended, None).is_none());
}

#[test]
fn lines_erpc_does_not_end_stay_on_record_with_what_was_not_ended() {
    let released = Released {
        server: Some(json!({ "done": true })),
        lines_failed: vec!["100002".to_owned()],
        kept_ids: vec!["100003".to_owned()],
        failed: vec!["gRPC line 100002: refused".to_owned()],
        ..Released::default()
    };
    let left = left_over(&env(), &released, &Removal::Done);
    let ids: Vec<&str> = left.lines.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, ["100002", "100003"]);
}

#[test]
fn a_line_not_billed_by_the_hour_is_never_ended_or_dropped() {
    let mut line = env().lines[0].clone();
    line.hourly = false;
    assert_eq!(line_end(&line, Some(false), Some(&[])), LineEnd::Keep);
    assert_eq!(line_end(&line, None, None), LineEnd::Keep);
}

#[test]
fn what_was_not_ended_stays_on_record() {
    // The server ended, one line did not: only that line is left.
    let released = Released {
        server: Some(json!({ "done": true })),
        lines_failed: vec!["100003".to_owned()],
        failed: vec!["Shreds line 100003: refused".to_owned()],
        ..Released::default()
    };
    let left = left_over(&env(), &released, &Removal::Done);
    assert!(left.resource.is_none() && left.host.is_none());
    assert_eq!(left.lines.len(), 1);
    assert_eq!(left.lines[0].id, "100003");
    // The server did not end: it stays, with the line that did not.
    let released = Released {
        lines_failed: vec!["100002".to_owned()],
        failed: vec!["the server: refused".to_owned()],
        ..Released::default()
    };
    let left = left_over(&env(), &released, &Removal::Done);
    assert_eq!(left.resource, env().resource);
    assert_eq!(left.lines.len(), 1);
    assert_eq!(left.lines[0].id, "100002");
}

#[test]
fn the_delete_prompt_is_told_in_the_operators_language() {
    use erpc_core::i18n::Lang;
    let id = UnitId::new("app-prod").expect("id");
    let said = || delete_prompt(&env(), &id, "prod", true, (false, None));
    let english = said();
    for lang in [Lang::Ja, Lang::Ru] {
        let text = crate::cli::i18n::speaking(lang, said);
        assert_ne!(text, english);
        assert!(!text.contains('{'), "{text}");
    }
    // Russian counts in three forms.
    let restarts =
        |n: u64| crate::cli::i18n::speaking(Lang::Ru, || tn!("worker_remote.describe.restarts", n));
    assert_eq!(restarts(1), "1 перезапуск");
    assert_eq!(restarts(3), "3 перезапуска");
    assert_eq!(restarts(5), "5 перезапусков");
}

#[test]
fn a_secret_is_quoted_as_json_reads_it() {
    for value in [
        "plain",
        "a\"b\\c",
        "line\nbreak\ttab\r",
        "\u{1}\u{1f}",
        "ünï 秘密",
    ] {
        let quoted = super::json_string(value);
        let back: String = serde_json::from_str(&quoted).expect("json");
        assert_eq!(back, value);
        // Sized once, for the worst case, and never grown.
        assert_eq!(quoted.capacity(), value.len() * 6 + 2, "{value:?}");
    }
}

/// `--yes` does not end a server another app or environment on this
/// machine's list is on, or may be on: the delete names them before
/// anything is removed.
#[test]
fn yes_does_not_end_a_server_another_app_on_this_machine_is_on() {
    use super::{Listed, app_dir, sharing_server};
    let on = |name: &str, host: Option<&str>, id: Option<&str>| Listed {
        name: name.to_owned(),
        in_account: false,
        record: Some(Env {
            host: host.map(str::to_owned),
            resource: id.map(|id| Resource {
                kind: ResourceKind::Vps,
                id: id.to_owned(),
                region: None,
                hourly: true,
            }),
            ..Env::default()
        }),
    };
    // `env()` is VPS 100001 at 203.0.113.10.
    let listed = [
        // Another environment of the app, at the same address.
        on("bot --env staging", Some("203.0.113.10"), None),
        // Another app on the same ERPC server, by id, with no address.
        on("sniper --env prod", None, Some("100001")),
        // Another app on another server.
        on("relay --env prod", Some("203.0.113.30"), Some("100009")),
        // One whose server could not be read: a 1Password item that
        // did not open, or an erpc.toml that does not parse.
        Listed {
            name: "vault-bot --env prod".to_owned(),
            record: None,
            in_account: false,
        },
    ];
    let sharing = sharing_server(&env(), &listed);
    assert_eq!(sharing.len(), 3, "{sharing:?}");
    assert_eq!(sharing[0], "bot --env staging");
    assert_eq!(sharing[1], "sniper --env prod");
    assert!(
        sharing[2].starts_with("vault-bot --env prod"),
        "{sharing:?}"
    );
    // Alone on its server, nothing stops the delete.
    assert!(sharing_server(&env(), &listed[2..3]).is_empty());
    // A bare erpc.toml's app is the current directory, not "".
    assert_eq!(
        app_dir(std::path::Path::new("erpc.toml")),
        std::env::current_dir().expect("cwd")
    );
}

/// The decision `delete` makes before anything is removed: it stops only
/// on `--release-server --yes`, with a server to end that another app or
/// environment is, or may be, on; and it reads the list only then.
#[test]
fn a_delete_halts_on_yes_only_when_it_would_end_a_shared_server() {
    use super::{Listed, shared_server_stop};
    use crate::cli::error::{CliError, Code};
    let shared = || {
        Ok(vec![Listed {
            name: "sniper --env prod".to_owned(),
            record: Some(env()),
            in_account: false,
        }])
    };
    let e = shared_server_stop((true, true), &env(), shared, " --env prod").expect("stopped");
    assert_eq!(e.code, Code::Usage);
    assert!(e.message.contains("sniper --env prod"), "{}", e.message);
    let hint = e.hint.expect("a hint");
    assert!(
        hint.contains("erpc worker delete --release-server --env prod"),
        "{hint}"
    );
    // Fixing a file is offered only when one could not be read, and the
    // others are never to be deleted first.
    assert!(
        !hint.contains("could not be read") && !hint.contains("delete those"),
        "{hint}"
    );
    let unread = || {
        Ok(vec![Listed {
            name: "sniper --env prod".to_owned(),
            record: None,
            in_account: false,
        }])
    };
    let e = shared_server_stop((true, true), &env(), unread, "").expect("stopped");
    assert!(e.hint.unwrap_or_default().contains("could not be read"));
    // One kept in the account is not unread: nothing to fix.
    let in_account = || {
        Ok(vec![Listed {
            name: "sniper --env staging".to_owned(),
            record: None,
            in_account: true,
        }])
    };
    let e = shared_server_stop((true, true), &env(), in_account, "").expect("stopped");
    assert!(!e.hint.unwrap_or_default().contains("could not be read"));
    // In every language, fixing a file is offered only when one could
    // not be read.
    for (lang, fix) in [
        (erpc_core::i18n::Lang::Ja, "読めなかった"),
        (erpc_core::i18n::Lang::Zh, "无法读取"),
        (erpc_core::i18n::Lang::Ru, "не удалось прочитать"),
    ] {
        let read = crate::cli::i18n::speaking(lang, || {
            shared_server_stop((true, true), &env(), shared, "")
                .expect("stopped")
                .hint
                .unwrap_or_default()
        });
        assert!(!read.contains(fix), "{lang:?}: {read}");
        let not_read = crate::cli::i18n::speaking(lang, || {
            shared_server_stop((true, true), &env(), unread, "")
                .expect("stopped")
                .hint
                .unwrap_or_default()
        });
        assert!(not_read.contains(fix), "{lang:?}: {not_read}");
    }
    // Alone on its server: it goes ahead.
    assert!(shared_server_stop((true, true), &env(), || Ok(Vec::new()), "").is_none());
    // A list that cannot be read stops it too.
    assert!(
        shared_server_stop(
            (true, true),
            &env(),
            || Err(CliError::new(Code::Failed, "unreadable")),
            ""
        )
        .is_some()
    );
    // Without --yes, without --release-server, or with no hourly server
    // on record, nothing is ended on --yes: the list is not read.
    let unread = || -> Result<Vec<Listed>, CliError> { panic!("the list was read") };
    assert!(shared_server_stop((true, false), &env(), unread, "").is_none());
    assert!(shared_server_stop((false, true), &env(), unread, "").is_none());
    let no_server = Env {
        resource: None,
        ..env()
    };
    assert!(shared_server_stop((true, true), &no_server, unread, "").is_none());
}

/// What this machine's list gives the stop: what is on the same server
/// is named, what cannot be read is named, what is gone or is the
/// environment being deleted is not.
#[test]
fn the_list_names_what_shares_the_server_and_what_cannot_be_read() {
    use super::{listed_besides, sharing_server};
    use erpc_worker::index::Entry;
    use erpc_worker::manifest::Manifest;
    const VAULT_OK: &str = "abcdefghijklmnopqrstuvwxyz";
    const VAULT_SHUT: &str = "zyxwvutsrqponmlkjihgfedcba";
    let root = std::env::temp_dir().join(format!("erpc-w-shared-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let toml = |name: &str, envs: &str| {
        format!("name = \"{name}\"\nchain = \"solana\"\n[run]\nport = 3000\n{envs}")
    };
    // `env()` is VPS 100001 at 203.0.113.10.
    let here = "[env.prod]\nhost = \"203.0.113.10\"\n\
                    resource = { kind = \"vps\", id = \"100001\", hourly = true }\n\
                    [env.live]\naccount = true\n";
    let apps: [(&str, Option<String>); 10] = [
        // The app itself, and another checkout of it: left out.
        ("bot", Some(toml("bot", here))),
        ("bot-copy", Some(toml("bot", here))),
        // Kept in 1Password, its item on the same server: named.
        (
            "sniper",
            Some(toml(
                "sniper",
                &format!("[env.prod]\ninventory = {{ vault = \"{VAULT_OK}\" }}\n"),
            )),
        ),
        // Kept in 1Password, its item does not open: named.
        (
            "vaulted",
            Some(toml(
                "vaulted",
                &format!("[env.prod]\ninventory = {{ vault = \"{VAULT_SHUT}\" }}\n"),
            )),
        ),
        // On another server: not named.
        (
            "relay",
            Some(toml("relay", "[env.prod]\nhost = \"203.0.113.30\"\n")),
        ),
        // An erpc.toml that does not parse: named.
        ("broken", Some("name = \n".to_owned())),
        // An erpc.toml that is there and cannot be read: named.
        ("locked", None),
        // Gone: passed over.
        ("gone", Some(String::new())),
        // Never deployed: nothing on record.
        ("fresh", Some(toml("fresh", ""))),
        // Kept in the ERPC account, which this list does not say the
        // server of: named, as one whose server is not known here.
        (
            "accounted",
            Some(toml("accounted", "[env.prod]\naccount = true\n")),
        ),
    ];
    let mut entries = Vec::new();
    for (name, text) in &apps {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).expect("app dir");
        let file = dir.join("erpc.toml");
        match (name, text) {
            (&"gone", _) => {}
            // A directory where erpc.toml should be: it cannot be read.
            (_, None) => std::fs::create_dir(&file).expect("erpc.toml dir"),
            (_, Some(text)) => std::fs::write(&file, text).expect("erpc.toml"),
        }
        entries.push(Entry {
            name: (*name).to_owned(),
            dir,
        });
    }
    let m = Manifest::parse(&toml("bot", here)).expect("valid");
    let read = |vault: &str, _app: &str, _env: &str| match vault {
        VAULT_OK => Ok(Some(env())),
        _ => Err("the item did not open".to_owned()),
    };
    let listed = listed_besides(&root.join("bot"), (&m, "prod"), &entries, &read);
    let named = sharing_server(&env(), &listed);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(named.len(), 6, "{named:?}");
    // The app's own other environment, kept in the account, first.
    assert!(
        named[0].starts_with("bot --env live ") && named[0].contains("ERPC account"),
        "{named:?}"
    );
    assert_eq!(named[1], "sniper --env prod");
    assert!(named[2].starts_with("vaulted --env prod "), "{named:?}");
    assert!(named[3].starts_with("broken "), "{named:?}");
    assert!(named[4].starts_with("locked "), "{named:?}");
    assert!(
        named[5].starts_with("accounted --env prod ") && named[5].contains("ERPC account"),
        "{named:?}"
    );
    assert!(
        !named
            .iter()
            .any(|n| n.starts_with("bot --env prod") || n.starts_with("gone")),
        "{named:?}"
    );
}

/// A server missing from the account signed in to has nothing to end:
/// a release asks user-api nothing about it, takes it off the record
/// naming that account, and leaves nothing to do again.
#[tokio::test]
async fn a_server_missing_from_the_account_leaves_the_record_unended() {
    use super::{GoneServer, Say, ServerEnd, release, say_released};
    let never_reached = Env {
        host: None,
        lines: Vec::new(),
        ..env()
    };
    let quiet = Say { quiet: true };
    // Even under --yes, which ends what is on the account.
    let released = release(
        &never_reached,
        &quiet,
        ServerEnd::Gone("Example Account"),
        true,
    )
    .await;
    assert!(released.failed.is_empty(), "{:?}", released.failed);
    assert!(released.server.is_none(), "nothing was ended");
    assert_eq!(
        released.server_gone,
        Some(GoneServer {
            server: never_reached.resource.clone().expect("a server"),
            account: "Example Account".to_owned(),
        })
    );
    assert_eq!(
        left_over(&never_reached, &released, &Removal::NoHost),
        Env::default()
    );
    let hint = retry_hint(&never_reached, &released, &Removal::NoHost, &again(""));
    assert!(!hint.contains("dashboard"), "{hint}");
    let mut text = String::new();
    say_released(&mut text, &released, true);
    assert_eq!(
        text,
        " ERPC Worker 100001 is not on the account you are signed in to (Example Account): it was not \
             ended, and it leaves the record."
    );
    let details = failure_details(&Removal::NoHost, &released, &[], None);
    assert_eq!(details["removal"], "no_server_on_record");
    assert_eq!(details["server_ended"], serde_json::Value::Null);
    // Not ended and not missing: a worker not removed keeps it all.
    let not_ended = Released::default();
    assert!(!not_ended.server_off());
    let unreachable = Removal::Failed("connection refused".to_owned());
    assert!(ends_server(&left_over(&env(), &not_ended, &unreachable)));
}

/// A server missing from the account does not keep its lines: a UDP
/// Forwarding line still charged for, which sends to that server, is
/// ended as UDP Forwarding (its product read from the account's
/// charges) before the server leaves the record. Here the end has no
/// one to agree to it, so the line stays on record, failed, and the
/// delete says so and how to run it again: it is never dropped quietly
/// while charged.
#[tokio::test]
async fn a_udp_line_of_a_missing_server_is_ended_not_left_charged() {
    use super::{Say, ServerEnd, release_through};
    use crate::worker::vps::stub::{Request, Stub};
    let stub = Stub::serve(|request: &Request| match request.path.as_str() {
        "/v3/user/credit-snapshot" => (
            200,
            json!({ "message": { "hourlyResources": [
                    { "productType": "vps", "userProductId": 100_001 },
                    { "productType": "one_hop_direct", "userProductId": 200_002 },
                ] } }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let gone = Env {
        host: None,
        lines: vec![Line {
            kind: LineKind::Udp,
            id: "200002".to_owned(),
            endpoint: "0.0.0.0:10001".to_owned(),
            hourly: true,
            sources: Vec::new(),
        }],
        ..env()
    };
    let quiet = Say { quiet: true };
    let api = stub.api();
    let released = release_through(
        &gone,
        &quiet,
        ServerEnd::Gone("Example Account"),
        false,
        || async { Ok(api) },
    )
    .await;
    // Asked as a line still charged for, and ended as UDP Forwarding:
    // the end itself needs a yes no one here can give.
    assert_eq!(released.lines_failed, vec!["200002".to_owned()]);
    assert!(released.dropped.is_empty() && released.kept.is_empty());
    assert!(
        released.failed.iter().any(|f| f.contains("200002")),
        "{:?}",
        released.failed
    );
    assert!(
        released.server_gone.is_some(),
        "the server leaves the record"
    );
    assert!(
        stub.asked()
            .iter()
            .any(|asked| asked == "GET /v3/user/credit-snapshot"),
        "{:?}",
        stub.asked()
    );
    // What is left on record is the line, still to be ended, and the
    // command to run again names it.
    let left = left_over(&gone, &released, &Removal::NoHost);
    assert_eq!(left.resource, None);
    assert_eq!(left.lines, gone.lines);
    let hint = retry_hint(&gone, &released, &Removal::NoHost, &again(""));
    assert!(hint.contains("--release-server"), "{hint}");
}

/// The account is asked about the server only on `--release-server`,
/// for an hourly server never reached or one the person said is not
/// to be reached (`--forget`); a server that was reached is removed
/// from and ended as before, whatever the account says.
#[test]
fn the_account_is_asked_only_of_a_server_no_worker_is_known_to_run_on() {
    use super::asks_account;
    let never_reached = Env {
        host: None,
        ..env()
    };
    let reached = env();
    let not_hourly = Env {
        resource: Some(Resource {
            hourly: false,
            ..env().resource.expect("a server")
        }),
        host: None,
        ..env()
    };
    assert_eq!(
        asks_account(&never_reached, true, false),
        never_reached.resource.as_ref()
    );
    assert_eq!(
        asks_account(&reached, true, true),
        reached.resource.as_ref()
    );
    assert_eq!(asks_account(&reached, true, false), None);
    assert_eq!(
        asks_account(&never_reached, false, false),
        None,
        "a plain delete"
    );
    assert_eq!(asks_account(&reached, false, true), None, "a plain delete");
    // A plain --forget asks of a server never reached: the record
    // alone would keep it, charged, though it may have ended.
    assert_eq!(
        asks_account(&never_reached, false, true),
        never_reached.resource.as_ref()
    );
    assert_eq!(asks_account(&not_hourly, false, true), None);
    assert_eq!(asks_account(&not_hourly, true, false), None);
    assert_eq!(asks_account(&Env::default(), true, true), None);
}

/// A missing server leaves the record only when no worker is known to
/// be on it: never reached, or not reached as the person asked. After
/// any attempt to reach it, removed or not, it is ended as before.
#[test]
fn a_missing_server_leaves_the_record_only_when_no_worker_is_known_on_it() {
    use super::{ServerEnd, server_end};
    let account = Some("Example Account");
    let failed =
        Removal::Failed("ssh: connect to host 203.0.113.10: Connection timed out".to_owned());
    for removal in [Removal::NoHost, Removal::Skipped] {
        assert_eq!(
            server_end(account, &removal),
            ServerEnd::Gone("Example Account")
        );
        assert_eq!(server_end(None, &removal), ServerEnd::End);
    }
    for removal in [Removal::Done, failed] {
        assert_eq!(server_end(account, &removal), ServerEnd::End, "{removal:?}");
        assert_eq!(server_end(None, &removal), ServerEnd::End);
    }
}

/// The prompt names the account a server is missing from, so that the
/// yes is given knowing it, and still promises the end of one that is
/// not missing.
#[test]
fn the_prompt_names_the_account_a_server_is_missing_from() {
    let id = UnitId::new("app-prod").expect("id");
    let bought = Env {
        host: None,
        lines: Vec::new(),
        ..env()
    };
    let missing = Some("Example Account");
    assert_eq!(
        delete_prompt(&bought, &id, "prod", true, (false, missing)),
        "Forget [env.prod] (its server was never reached), then take ERPC Worker 100001 off the \
             record without ending it: it is not on the account you are signed in to (Example \
             Account), so it has ended, or it is another account's"
    );
    let forgotten = delete_prompt(&env(), &id, "prod", true, (true, missing));
    assert!(
            forgotten.starts_with("Forget [env.prod] without reaching 203.0.113.10, as asked")
                && forgotten.contains(
                    ", then end its data lines and take ERPC Worker 100001 off the record without ending it"
                )
                && forgotten.contains("(Example Account)"),
            "{forgotten}"
        );
    assert!(
        delete_prompt(&bought, &id, "prod", true, (false, None))
            .ends_with(", then end the hourly server")
    );
}

/// A server missing from the account leaves the record unended only on
/// the yes of a person asked with the account named: `--yes` does not
/// give it, and with nobody to ask nothing is done. Any other delete
/// asks as it always did.
#[test]
fn a_missing_server_leaves_the_record_only_on_a_persons_yes() {
    use super::agreed;
    use crate::cli::error::Code;
    use std::cell::{Cell, RefCell};

    let server = env().resource.expect("a server");
    let missing = Some(("Example Account", &server));
    let went_ahead = Cell::new(0);
    let go_ahead = || {
        went_ahead.set(went_ahead.get() + 1);
        Ok(())
    };
    let asked = RefCell::new(Vec::new());
    let answer = |yes: bool| {
        let asked = &asked;
        move |q: &str| {
            asked.borrow_mut().push(q.to_owned());
            Ok(yes)
        }
    };

    // Not missing: the delete's own yes, as before; nothing agreed
    // missing, so the server is ended as before.
    assert_eq!(
        agreed(None, false, answer(true), go_ahead).expect("as before"),
        None
    );
    assert_eq!(went_ahead.get(), 1);
    assert!(asked.borrow().is_empty());

    // Missing, nobody to ask (no terminal, --json; --yes or not).
    let nobody = agreed(missing, false, answer(true), go_ahead).expect_err("nobody");
    assert_eq!(nobody.code, Code::NeedsTerminal);
    assert!(
        nobody.message.contains("ERPC Worker 100001"),
        "{}",
        nobody.message
    );
    assert!(
        nobody.message.contains("(Example Account)"),
        "{}",
        nobody.message
    );
    assert!(
        nobody
            .hint
            .unwrap_or_default()
            .contains("`--yes` does not answer")
    );
    assert!(asked.borrow().is_empty());
    assert_eq!(went_ahead.get(), 1, "the plain yes is never asked instead");

    // Missing, a person: asked with the account named; their yes is
    // what lets the server leave the record unended.
    assert_eq!(
        agreed(missing, true, answer(true), go_ahead).expect("yes"),
        Some("Example Account")
    );
    assert!(
        asked.borrow()[0]
            .starts_with("Go ahead, taking ERPC Worker 100001 off the record without ending it?")
            && asked.borrow()[0].contains("(Example Account)"),
        "{:?}",
        asked.borrow()
    );
    let no = agreed(missing, true, answer(false), go_ahead).expect_err("no");
    assert_eq!(no.code, Code::Declined);
    assert_eq!(went_ahead.get(), 1);
}

/// What a release did is in a delete's JSON, done or not. A server
/// that left the record unended is not among it: only a person at a
/// terminal, never a `--json` run, can let one leave.
#[test]
fn what_a_release_did_is_in_the_json_done_or_not() {
    use super::what_was_released;
    let released = Released {
        dropped: vec!["Shreds line 100003".to_owned()],
        ..Released::default()
    };
    let fields = what_was_released(&released);
    assert!(!fields.contains_key("server_gone"));
    assert_eq!(fields["server_ended"], serde_json::Value::Null);
    assert_eq!(fields["lines_dropped"][0], "Shreds line 100003");
    assert_eq!(fields["lines_ended"], json!([]));
}

/// When a plain `erpc worker delete` (without `--release-server` or
/// `--forget`) cannot reach the server, it keeps `nothing_removed`, joins
/// any prior hint with `"; "`, and carries `--forget-line` for lines
/// already taken off the in-memory environment without re-reading disk.
#[test]
fn plain_delete_on_unreachable_host_keeps_nothing_removed_and_forget_line_hint() {
    let mut own = Env {
        resource: None,
        ..env()
    };
    let forgotten =
        crate::worker::deploy::take_lines(&mut own, &["100002".to_owned(), "100003".to_owned()])
            .expect("lines on record");
    assert!(own.lines.is_empty());
    let id = UnitId::new("bot-prod").expect("valid unit id");
    let ask = super::DeleteAsk {
        release_server: false,
        forget: false,
        forget_lines: vec!["100002".to_owned(), "100003".to_owned()],
        yes: true,
    };
    let say = super::Say { quiet: true };
    let scope = " --env prod --dir app";

    let timed_out =
        super::remove_worker_on_host_with(&own, &id, &ask, &forgotten, scope, &say, || {
            Err(super::failed(
                "ssh: connect to host 192.0.2.48 port 22: Connection timed out",
            ))
        })
        .expect_err("host unreachable");
    assert_eq!(
        timed_out.message,
        "ssh: connect to host 192.0.2.48 port 22: Connection timed out"
    );
    let hint = timed_out.hint.unwrap_or_default();
    assert!(hint.contains("nothing was removed"));
    assert!(
        hint.contains(
            "`erpc worker delete --forget --forget-line 100002 --forget-line 100003 --env prod --dir app`"
        )
    );
    assert!(!hint.contains("--release-server"));

    let with_prior =
        super::remove_worker_on_host_with(&own, &id, &ask, &forgotten[..1], scope, &say, || {
            Err(super::failed("key rejected").hint("check your SSH key"))
        })
        .expect_err("host rejected");
    let joined = with_prior.hint.unwrap_or_default();
    assert!(joined.starts_with("check your SSH key; "));
    assert!(joined.contains("--forget-line 100002"));
}
