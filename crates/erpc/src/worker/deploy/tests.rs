// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/// A made-up 1Password vault id, of the shape a real one has.
const OP_VAULT: &str = "abcdefghijklmnopqrstuvwxyz";
use erpc_ssh::HostKey;

use std::cell::RefCell;

use super::AgentSource;

fn bought() -> Resource {
    Resource {
        kind: ResourceKind::Vps,
        id: "100001".to_owned(),
        region: Some("amsterdam".to_owned()),
        hourly: true,
    }
}

/// The first step of a deploy, with the keystore locked and nobody at
/// a terminal: the case of an agent that prepares a deploy for a
/// person to finish.
#[test]
fn a_prepare_looks_for_what_the_keystore_holds_and_only_a_deploy_opens_it() {
    use super::{Upto, Where, app_ready};
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    use crate::worker::secrets::Store;
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _keystore = set_up(&desk);
    let token = zeroize::Zeroizing::new("tok-1".to_owned());
    let kept = crate::worker::secrets::put(
        &Store::Keystore { by_default: false },
        "bot",
        "X_TOKEN",
        &token,
    )
    .expect("kept");
    let home = tempfile::tempdir().expect("a directory");
    let app = super::App {
        dir: crate::worker::Dir::at(home.path()),
        env: "default".to_owned(),
    };
    let written = |secrets: &str| {
        let text = format!("name = \"bot\"\nchain = \"solana\"\n[secrets]\n{secrets}");
        std::fs::write(home.path().join("erpc.toml"), text).expect("erpc.toml");
    };
    let ready = |upto| {
        app_ready(
            &app,
            &Where {
                upto,
                ..Where::default()
            },
        )
    };
    desk.lock();
    desk.terminal.set(false);
    let asked = desk.asked();

    // Every entry the app names is kept here.
    written(&format!("X_TOKEN = \"{kept}\"\n"));
    // --prepare goes on, and asks for nothing.
    let (path, m) = ready(Upto::Prepared).expect("a --prepare goes on");
    assert_eq!(path, home.path().join("erpc.toml"));
    assert_eq!(m.name, "bot");
    // A deploy, which hands the secrets over, stops here, before
    // anything is bought, and names the command that unlocks.
    let e = ready(Upto::Started).expect_err("locked");
    assert_eq!(
        e.text(),
        "error: the keystore is locked, and nobody is at a terminal to type its passphrase: \
             run `erpc worker secret unlock` at a terminal, then this again"
    );

    // An entry that is not here is named by both, before a server is
    // bought for an app that could not be started on it.
    written(&format!(
        "X_TOKEN = \"{kept}\"\nY_TOKEN = \"keystore:erpc-worker/bot.Y_TOKEN\"\n"
    ));
    for upto in [Upto::Prepared, Upto::Started] {
        let e = ready(upto).expect_err("not here");
        assert_eq!(
            e.text(),
            "error: nothing is kept under keystore:erpc-worker/bot.Y_TOKEN on this machine",
            "{upto:?}"
        );
    }
    // None of it asked for the passphrase, and the keystore is still
    // locked.
    assert_eq!(desk.asked(), asked);
    assert!(!desk.is_unlocked());
}

/// A deploy of an app that lacks a setting names the command that
/// keeps it, with the flag that gives its value when nobody has to
/// type it: the one `init` named for the app's template.
#[test]
fn a_deploy_names_a_missing_secret_with_the_flag_that_gives_its_value() {
    use super::{Where, app_ready_in};
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    use erpc_secret::gate::Context;
    let home = tempfile::tempdir().expect("a directory");
    let app = super::App {
        dir: crate::worker::Dir::at(home.path()),
        env: "default".to_owned(),
    };
    let scope = app.dir.scope();
    let hint = |template: &str, requires: &str| {
        let text = format!(
            "name = \"bot\"\nchain = \"solana\"\n{template}[run]\nrequires = [{requires}]\n"
        );
        std::fs::write(home.path().join("erpc.toml"), text).expect("erpc.toml");
        let e = app_ready_in(Context::empty(), &app, &Where::default()).expect_err("missing");
        assert!(e.message.contains("bot"), "{}", e.message);
        e.hint.expect("a hint")
    };
    let said = |command: &str| format!("`{command}{scope}`, or set it in [vars]");
    let pumpfun = "template = \"solana/pumpfun@1\"\n";
    // The bot's own token is made, and the RPC key is the account's.
    let made = hint(pumpfun, "\"API_TOKEN\"");
    assert_eq!(made, said("erpc worker secret put API_TOKEN --generate"));
    assert_eq!(
        hint(pumpfun, "[\"ERPC_API_KEY\", \"SOLANA_RPC_ENDPOINT\"]"),
        said("erpc worker secret put ERPC_API_KEY --from-account")
    );
    // A secret the operator has to give is typed, and so is every
    // secret of an app that was made by hand.
    assert_eq!(
        hint(pumpfun, "\"X_TOKEN\""),
        said("erpc worker secret put X_TOKEN")
    );
    assert_eq!(
        hint("", "\"API_TOKEN\""),
        said("erpc worker secret put API_TOKEN")
    );
    // Each is a command erpc takes.
    for flag in [" --generate", " --from-account", ""] {
        let words = format!("erpc worker secret put API_TOKEN{flag}{scope}");
        assert!(
            <crate::Cli as clap::Parser>::try_parse_from(words.split_whitespace()).is_ok(),
            "{words}"
        );
    }
    // Said in the language of the run, with the same command.
    for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
        let there = speaking(lang, || hint(pumpfun, "\"API_TOKEN\""));
        assert_ne!(there, made, "{lang:?}");
        let command = format!("`erpc worker secret put API_TOKEN --generate{scope}`");
        assert!(there.contains(&command), "{there}");
        assert!(!there.contains('{'), "{there}");
    }
}

/// An environment kept in the account: a setting a line gives, missing,
/// names the line's flag, which starts one there before its first
/// deploy; a UDP Forwarding line's says erpc does not start one there,
/// and hands the app one the record holds pointed at the server.
#[test]
fn a_missing_line_setting_of_an_environment_kept_in_the_account_names_what_starts_it() {
    use super::{Where, app_ready_in};
    use erpc_secret::gate::Context;
    let home = tempfile::tempdir().expect("a directory");
    let app = super::App {
        dir: crate::worker::Dir::at(home.path()),
        env: "prod".to_owned(),
    };
    let scope = app.scope();
    for (setting, said) in [
            (
                "GRPC_ENDPOINT",
                format!("`erpc worker deploy --grpc{scope}` starts one in the ERPC account"),
            ),
            (
                "SHREDS_UDP_BIND",
                "erpc does not start one there yet; it hands the app one the record holds pointed at the server".to_owned(),
            ),
        ] {
            let text = format!(
                "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [\"{setting}\"]\n\n[env.prod]\naccount = true\n"
            );
            std::fs::write(home.path().join("erpc.toml"), text).expect("erpc.toml");
            let m = erpc_worker::manifest::Manifest::load(&home.path().join("erpc.toml"))
                .expect("reads");
            let at = Where {
                kept: Some(m),
                ..Where::default()
            };
            let e = app_ready_in(Context::empty(), &app, &at).expect_err("missing");
            let hint = e.hint.expect("a hint");
            assert!(hint.contains(&said), "{setting}: {hint}");
        }
}

/// The same first step for an app that trades, whose key is kept: a
/// deploy reads the key, so it asks the key's gate, before anything is
/// bought; a `--prepare` reads none, and does not ask.
#[test]
fn a_prepare_does_not_ask_whether_the_key_may_be_read_and_a_deploy_does() {
    use super::{Upto, Where, app_ready_in};
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    use crate::worker::secrets::Store;
    use erpc_secret::gate::Context;
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _keystore = set_up(&desk);
    let key = erpc_chain_solana::identity::Keypair::generate().expect("random");
    let store = Store::Keystore { by_default: false };
    let kept = crate::worker::secrets::put_key(&store, "bot", &key).expect("kept");
    let home = tempfile::tempdir().expect("a directory");
    let text = format!(
        "name = \"bot\"\nchain = \"solana\"\n[wallet]\nsource = \"{kept}\"\npubkey = \"{}\"\n",
        key.pubkey()
    );
    std::fs::write(home.path().join("erpc.toml"), text).expect("erpc.toml");
    let app = super::App {
        dir: crate::worker::Dir::at(home.path()),
        env: "default".to_owned(),
    };
    let ready = |context, upto| {
        let at = Where {
            upto,
            ..Where::default()
        };
        app_ready_in(context, &app, &at)
    };
    // The keystore locked, and whoever runs the command not a person
    // at a terminal: an agent, say, that prepares a deploy.
    desk.lock();
    let (nobody, asked) = (Context::empty(), desk.asked());
    // --prepare goes on: it is not asked whether it may read the key.
    let (_, m) = ready(nobody, Upto::Prepared).expect("a --prepare goes on");
    assert!(m.wallet.is_some());
    // A deploy is refused by the key's gate, and that before the
    // keystore is opened: nothing was asked for.
    let e = ready(nobody, Upto::Started).expect_err("the gate refuses");
    assert_eq!(
        e.text(),
        "error: erpc will not read the trading key here: no terminal is attached, and this key \
             needs a person present"
    );
    assert_eq!(desk.asked(), asked);
    // A person at a terminal passes the gate, and the deploy then
    // opens the keystore: the passphrase is asked for, once.
    let at_a_desk = Context {
        has_tty: true,
        ..Context::empty()
    };
    desk.will_type(&[PASSPHRASE]);
    let (_, m) = ready(at_a_desk, Upto::Started).expect("a deploy goes on");
    assert!(m.wallet.is_some());
    assert_eq!(desk.asked(), asked + 1);
    assert!(desk.is_unlocked());
}

#[test]
fn a_deploy_ends_with_its_waf_applied_its_port_opened_and_both_in_its_report() {
    use crate::worker::firewall::recorded::Recorded;
    use erpc_core::i18n::Lang;
    use erpc_worker::manifest::Manifest;
    use serde_json::{Value, json};
    let app = |waf: &str, allow: &str| {
        Manifest::parse(&format!(
            "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n{waf}\
                 [env.default]\nhost = \"203.0.113.10\"\n\
                 [env.default.firewall]\napp_allow = [{allow}]\n"
        ))
        .expect("valid")
    };
    let say = crate::node::common::Say { quiet: true };
    let me = Some("198.51.100.7".parse().expect("an address"));
    // The deploy's firewall step, and then its end: what it has said
    // so far and has still to say, and what it reports besides the WAF.
    let end = |m: &Manifest, server: &Recorded| {
        let synced = crate::worker::firewall::sync(
            server,
            m,
            "default",
            &m.env["default"],
            me,
            crate::worker::firewall::Ask::from_record(""),
            &say,
        )
        .expect("the firewall step");
        let step_5 = server.asked();
        let waf = crate::worker::waf::Deploy {
            server,
            scope: " --env default",
            lang: Lang::En,
            say: &say,
        };
        let report = super::ended(
            &waf,
            (m, "default", "20261111T090000Z-1a2b3c4d"),
            &synced,
            (vec!["bot runs.".to_owned()], vec!["Kept.".to_owned()]),
            json!({ "worker": "bot-default" }),
        );
        (step_5, server.asked(), report)
    };
    let m = app("[waf]\nport = 8080\n", "\"0.0.0.0/0\", \"::/0\"");

    // A first deploy with a WAF: the port is closed until the release
    // runs; then the WAF is put in place, and only then its port
    // opened as erpc.toml asks.
    let none = Recorded::with(&Value::Null, "bot-default", None);
    let (step_5, step_10, report) = end(&m, &none);
    assert_eq!(step_5, ["allow-ssh 198.51.100.7", "firewall-show", "close"]);
    assert_eq!(
        step_10,
        [
            "waf-apply 0.0.0.0:8080",
            "open 8080 to 0.0.0.0/0, ::/0, limit 50/100"
        ]
    );
    // The report is what it was handed, with the WAF's part: under
    // `waf`, and in the text between what came before and after.
    let report = report.expect("a report");
    assert_eq!(report["worker"], "bot-default");
    assert_eq!(report["waf"]["port"], 8080);
    assert_eq!(report["waf"]["open_to"], json!(["0.0.0.0/0", "::/0"]));
    let text: Vec<&str> = report["text"].as_str().expect("text").lines().collect();
    assert_eq!(text.len(), 4, "{text:?}");
    assert_eq!((text[0], text[3]), ("bot runs.", "Kept."));
    assert!(
        text[1].starts_with("Its WAF listens on port 8080 and forwards to the app on "),
        "{text:?}"
    );
    assert!(text[1].ends_with("the port is open to 0.0.0.0/0, ::/0, with new connections over 50 a second from one address dropped."));
    assert!(text[2].starts_with("`erpc worker firewall list --env default` "));

    // A WAF that does not come up fails the deploy there: no report,
    // and the port stays as the firewall step left it.
    let mut down = Recorded::with(&Value::Null, "bot-default", None);
    down.waf_applied = json!({ "ok": false, "error": "it did not come up" });
    let (_, step_10, report) = end(&m, &down);
    assert_eq!(step_10, ["waf-apply 0.0.0.0:8080"]);
    let failed = report.expect_err("failed");
    assert!(
        failed
            .message
            .ends_with("its WAF did not come up: it did not come up"),
        "{}",
        failed.message
    );
    // So does a server that does not take the opening: the deploy
    // does not report a port open that is not.
    let mut shut = Recorded::with(&Value::Null, "bot-default", None);
    shut.fails = vec!["open 8080 to 0.0.0.0/0, ::/0, limit 50/100"];
    let (_, step_10, report) = end(&m, &shut);
    assert_eq!(step_10.len(), 2, "{step_10:?}");
    assert_eq!(
        report.expect_err("failed").message,
        "the server did not do it: open 8080 to 0.0.0.0/0, ::/0, limit 50/100"
    );

    // An app without `[waf]`, on a server that has none: the server
    // is asked to remove one, and nothing of a WAF is reported.
    let mut plain = Recorded::with(&Value::Null, "bot-default", None);
    plain.waf_removed = json!({ "ok": true, "removed": false });
    let (step_5, step_10, report) = end(&app("", "\"198.51.100.7\""), &plain);
    assert_eq!(
        step_5,
        ["allow-ssh 198.51.100.7", "open 3000 to 198.51.100.7/32"]
    );
    assert_eq!(step_10, ["waf-remove"]);
    let report = report.expect("a report");
    assert!(report["waf"].is_null(), "{report}");
    assert_eq!(report["text"], "bot runs.\nKept.");
}

#[test]
fn the_end_of_a_deploy_names_what_is_charged_and_how_to_end_it() {
    use erpc_core::i18n::Lang;
    use erpc_worker::manifest::{Env, Line, LineKind};
    let env = Env {
        lines: vec![Line {
            kind: LineKind::Grpc,
            id: "7".to_owned(),
            endpoint: "line-7.example".to_owned(),
            hourly: true,
            sources: Vec::new(),
        }],
        ..Env::default()
    };
    let said = super::on_record_said(
        Lang::En,
        &env,
        &bought(),
        super::UdpState::default(),
        " --env prod bot",
    );
    assert_eq!(said.len(), 2, "{said:?}");
    assert!(
        said.iter()
            .all(|line| line.contains("delete --release-server --env prod bot")),
        "{said:?}"
    );
    // Nothing hourly: nothing to say.
    let own = Resource {
        hourly: false,
        ..bought()
    };
    let udp = super::UdpState::default();
    assert!(super::on_record_said(Lang::En, &Env::default(), &own, udp, "").is_empty());
}

#[test]
fn an_agent_that_waits_is_restarted_only_by_a_deploy_that_hands_the_key_over() {
    use super::{Upto, WaitingAgent};
    let (prepare, deploy) = (Upto::from_prepare(true), Upto::from_prepare(false));
    assert_eq!(deploy, Upto::default());
    // A newer agent waits for the one that runs. --prepare hands
    // neither the key nor a secret over, so it leaves it running; a
    // deploy restarts it, at step 8, right before it hands them over.
    assert_eq!(prepare.waiting_agent(true), WaitingAgent::Kept);
    assert_eq!(deploy.waiting_agent(true), WaitingAgent::Restart);
    // None waits: nothing to keep, and nothing to restart.
    for upto in [prepare, deploy] {
        assert_eq!(upto.waiting_agent(false), WaitingAgent::None);
    }
}

#[test]
fn step_4_asks_setup_to_keep_the_agent_whatever_the_deploy() {
    use super::{Upto, WaitingAgent, keep_agent};
    use erpc_ssh::worker::{RunningAgent, Verb};
    use serde_json::json;
    let kept = json!({ "ok": true, "agent": "kept", "newer_waits": true });
    for upto in [Upto::from_prepare(true), Upto::from_prepare(false)] {
        for agent_changed in [false, true] {
            // The one verb step 4 sends: an agent that runs holds the
            // key, and nothing hands it back before step 8.
            let sent = RefCell::new(Vec::new());
            let (set_up, waiting) = keep_agent(upto, agent_changed, |verb| {
                sent.borrow_mut().push(verb);
                Ok(kept.clone())
            })
            .expect("set up");
            assert_eq!(*sent.borrow(), [Verb::Setup(RunningAgent::Keep)]);
            assert_eq!(set_up, kept);
            // A newer one waits: a --prepare leaves it for the next
            // deploy, and a deploy restarts it at step 8.
            let then = if upto.prepares() {
                WaitingAgent::Kept
            } else {
                WaitingAgent::Restart
            };
            assert_eq!(waiting, then);
        }
    }
    // Started just now, or running what is installed: none waits.
    for answer in [
        json!({ "ok": true, "agent": "started", "newer_waits": false }),
        json!({ "ok": true, "agent": "kept", "newer_waits": false }),
    ] {
        let (_, waiting) =
            keep_agent(Upto::default(), false, |_| Ok(answer.clone())).expect("set up");
        assert_eq!(waiting, WaitingAgent::None);
    }
    // A setup that fails is the deploy's failure.
    let refused = keep_agent(Upto::default(), true, |_| Err(super::failed("no sudo")));
    assert_eq!(refused.expect_err("refused").message, "no sudo");
}

#[test]
fn step_8_reads_the_key_then_restarts_the_agent_then_unlocks() {
    use super::{Upto, WaitingAgent, hand_over};
    use erpc_ssh::worker::{RunningAgent, Verb};
    use serde_json::json;
    // What step 8 did, in order; `fail` names the event that fails.
    let walk_upto = |upto, waiting, fail: &'static str| {
        let events = RefCell::new(Vec::new());
        let note = |event: &str| {
            events.borrow_mut().push(event.to_owned());
            if event == fail {
                Err(super::failed(format!("{event} failed")))
            } else {
                Ok(())
            }
        };
        let done = hand_over(
            upto,
            waiting,
            " --env prod bot",
            || note("read").map(|()| zeroize::Zeroizing::new(b"the key".to_vec())),
            || {
                let _ = note("said");
            },
            |verb, stdin| {
                let event = match (&verb, stdin) {
                    (Verb::Setup(RunningAgent::Restart), None) => "restart",
                    (Verb::Unlock, Some(b"the key")) => "unlock",
                    _ => panic!("step 8 sent {verb:?}"),
                };
                note(event).map(|()| json!({ "ok": true }))
            },
        );
        (done, events.into_inner())
    };
    let walk = |waiting, fail| walk_upto(Upto::Started, waiting, fail);
    // A --prepare hands nothing over, whatever waits: the key is not
    // read, and the agent is asked nothing, so the app that runs there
    // runs on.
    for waiting in [
        WaitingAgent::None,
        WaitingAgent::Kept,
        WaitingAgent::Restart,
    ] {
        let (done, events) = walk_upto(Upto::Prepared, waiting, "");
        assert!(events.is_empty(), "{waiting:?}: {events:?}");
        assert_eq!(done.ok(), Some(None), "{waiting:?}");
    }
    // A newer agent waits: the key is read first, then the agent is
    // restarted, and the key goes to it at once.
    let (done, events) = walk(WaitingAgent::Restart, "");
    assert_eq!(events, ["read", "said", "restart", "unlock"]);
    assert_eq!(done.ok(), Some(Some(true)));
    // None waits: nothing is restarted.
    for waiting in [WaitingAgent::None, WaitingAgent::Kept] {
        let (done, events) = walk(waiting, "");
        assert_eq!(events, ["read", "unlock"], "{waiting:?}");
        assert_eq!(done.ok(), Some(Some(false)));
    }
    // A key nobody allowed: the agent is not touched, and the app that
    // runs runs on.
    let (done, events) = walk(WaitingAgent::Restart, "read");
    assert_eq!(events, ["read"]);
    let refused = done.expect_err("no key");
    assert_eq!((refused.hint, refused.details), (None, None));
    // A failure once the agent was restarted says that it was, and how
    // the key is handed over; --json has it in the details.
    for fail in ["restart", "unlock"] {
        let (done, _) = walk(WaitingAgent::Restart, fail);
        let failed = done.expect_err("failed");
        assert_eq!(failed.message, format!("{fail} failed"));
        let hint = failed.hint.expect("a hint");
        assert!(
            hint.contains("agent was restarted")
                && hint.contains("`erpc worker start --env prod bot`"),
            "{hint}"
        );
        assert_eq!(
            failed.details,
            Some(json!({ "agent": { "restarted": true } }))
        );
    }
    // An unlock that fails with the agent as it was says nothing of a
    // restart.
    let (done, _) = walk(WaitingAgent::None, "unlock");
    assert_eq!(done.expect_err("failed").details, None);
    // What a later failure carries keeps the details it had.
    let earlier = super::failed("unhealthy").details(json!({ "release": "r1" }));
    assert_eq!(
        super::agent_restarted(earlier).details,
        Some(json!({ "release": "r1", "agent": { "restarted": true } }))
    );
}

#[test]
fn a_needrestart_rule_that_could_not_be_written_is_said_and_carried_for_json() {
    use serde_json::{Value, json};
    let error = "could not write the rule: Permission denied (os error 13)";
    let agent = super::Agent {
        bytes: Vec::new(),
        source: AgentSource::Embedded,
        sha256: "ab".repeat(32),
    };
    let set_up = json!({ "ok": true, "agent": "started", "needrestart_error": error });
    // Said where a person reads it, with how the key is handed over
    // should a package run restart the worker.
    let said = super::needrestart_said(&set_up, " --env prod bot").expect("said");
    assert!(
        said.contains(error) && said.contains("`erpc worker start --env prod bot`"),
        "{said}"
    );
    // --json prints no such line: its answer carries the agent's words,
    // beside what it already said of the agent.
    let answer = super::agent_said(&agent, &set_up, true, false, true);
    assert_eq!(
        answer,
        json!({
            "sha256": "ab".repeat(32),
            "source": "embedded",
            "changed": true,
            "kept": false,
            "restarted": true,
            "needrestart_error": error,
        })
    );
    // The rule written, or an agent that says nothing of it: nothing
    // is said, and the answer has null.
    for written in [
        json!({ "ok": true, "needrestart_error": null }),
        json!({ "ok": true }),
    ] {
        assert_eq!(super::needrestart_said(&written, ""), None);
        let answer = super::agent_said(&agent, &written, false, true, false);
        assert_eq!(answer["needrestart_error"], Value::Null);
        assert_eq!(answer["kept"], true);
    }
}

#[test]
fn a_release_refused_for_its_port_says_what_stayed_and_what_to_change() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    use erpc_worker::server::port_taken;
    use serde_json::{Value, json};
    let failed = |answer: &Value| super::activation_failed(answer, "r2", " --env prod bot");
    let taken = port_taken(3000, Some("api-default"));

    // Refused before anything was switched. The release was installed
    // by then, and the agent may have been restarted for a newer one,
    // so this speaks of the release in use, not of the server.
    let unchanged = json!({ "ok": false, "release": "r2", "error": taken, "unchanged": true });
    let refused = failed(&unchanged);
    assert_eq!(
        refused.message,
        format!("release r2 failed: {taken}; the release in use, if any, was left as it was")
    );
    let hint = refused.hint.expect("a hint");
    assert!(
        hint.contains("port 3000") && hint.contains("erpc.toml"),
        "{hint}"
    );
    for (lang, release, server) in [
        (Lang::Ja, "リリース", "サーバー"),
        (Lang::Zh, "版本", "服务器"),
        (Lang::Ru, "релиз", "сервер"),
    ] {
        let said = speaking(lang, || failed(&unchanged).message);
        let (_, stayed) = said.split_once(taken.as_str()).expect("the agent's words");
        assert!(
            stayed.contains(release) && !stayed.contains(server) && !stayed.contains('{'),
            "{lang:?}: {stayed}"
        );
    }

    // Refused by the agent's own look at the port, once the release
    // was switched to: the server went back, and the hint is the same.
    let rolled_back = failed(&json!({
        "ok": false,
        "error": port_taken(3000, None),
        "rolled_back": true,
        "running": "r1",
        "running_healthy": true,
    }));
    assert!(
        rolled_back
            .message
            .ends_with("; the server went back to r1, which is healthy"),
        "{}",
        rolled_back.message
    );
    assert!(rolled_back.hint.expect("a hint").contains("port 3000"));

    // Any other failure points at the log, and says nothing of a port.
    let unhealthy = failed(&json!({
        "ok": false,
        "error": "release r2 was not healthy within 35s (state starting, last exit none)",
        "rolled_back": false,
    }));
    assert!(
        unhealthy.message.ends_with("so it is stopped"),
        "{}",
        unhealthy.message
    );
    assert_eq!(
        unhealthy.hint.as_deref(),
        Some("`erpc worker logs --env prod bot` shows why")
    );
}

#[test]
fn a_newer_agent_waits_when_the_one_that_runs_was_kept_over_it() {
    use serde_json::json;
    let kept = |waits: bool| json!({ "ok": true, "agent": "kept", "newer_waits": waits });
    // Its unit or its binary waits, as setup saw it; or this deploy
    // replaced the binary, whatever setup could tell.
    assert!(super::agent_waits(&kept(true), false));
    assert!(super::agent_waits(&kept(false), true));
    // Kept, and nothing newer: it runs what is installed.
    assert!(!super::agent_waits(&kept(false), false));
    // It did not run, and was started with what is installed.
    let started = json!({ "ok": true, "agent": "started", "newer_waits": false });
    assert!(!super::agent_waits(&started, true));
}

#[test]
fn every_server_but_one_bought_just_now_asks_to_go_ahead() {
    let taken_up = super::Waiting::Vps(super::Api::offline(), bought());
    let line = super::go_ahead_line(&taken_up, false, "bot", "erpc-worker-bot")
        .expect("a VPS taken up from an earlier deploy asks");
    assert!(line.contains("ERPC Worker 100001"), "{line}");
    assert!(super::go_ahead_line(&taken_up, true, "bot", "erpc-worker-bot").is_none());
}

#[tokio::test]
async fn a_bought_vps_is_on_record_before_it_is_waited_for() {
    let log = RefCell::new(Vec::new());
    let on_record = RefCell::new(Vec::new());
    let result = super::on_record_then(
        bought(),
        |r| {
            log.borrow_mut().push(format!("saved {}", r.id));
            Ok(())
        },
        &on_record,
        " --env staging",
        |r| {
            log.borrow_mut().push(format!("waited for {}", r.id));
            async { Err::<(), _>(super::failed("it did not get ready")) }
        },
    )
    .await;
    assert!(result.is_err());
    assert_eq!(*log.borrow(), ["saved 100001", "waited for 100001"]);
    // The failure is then told what is charged (deploy's wrapper).
    assert_eq!(*on_record.borrow(), ["ERPC Worker 100001"]);
}

#[tokio::test]
async fn a_vps_that_cannot_be_put_on_record_is_not_waited_for() {
    let waited = RefCell::new(false);
    let on_record = RefCell::new(Vec::new());
    let e = super::on_record_then(
        bought(),
        |_| Err("the disk is full".to_owned()),
        &on_record,
        " --env staging",
        |_| {
            *waited.borrow_mut() = true;
            async { Err::<(), _>(super::failed("unreachable")) }
        },
    )
    .await
    .expect_err("refused");
    assert!(!*waited.borrow());
    assert!(
        e.message.contains("could not be put on record"),
        "{}",
        e.message
    );
    // The way to take it up names the environment it is for.
    assert!(
        e.hint
            .unwrap_or_default()
            .contains("`erpc worker deploy --server 100001 --env staging`")
    );
}

/// The request of a start of `family`, as it goes on record.
fn request(family: &str, region: Option<&str>, ip: Option<&str>) -> super::Start {
    super::Start {
        key: "0a".repeat(16),
        family: family.to_owned(),
        product: "prod_One".to_owned(),
        region: region.map(ToOwned::to_owned),
        ip: ip.map(ToOwned::to_owned),
    }
}

#[test]
fn a_vps_start_is_on_record_before_it_leaves_and_goes_with_a_refusal() {
    use super::{EnvRecord, ServerStart, StartOf, StartRecord as _};
    use erpc_worker::manifest::Manifest;
    let tmp = tempfile::tempdir().expect("tmp");
    let path = tmp.path().join("erpc.toml");
    std::fs::write(&path, "name = \"bot\"\nchain = \"solana\"\n").expect("write");
    let record = EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = || Manifest::load(&path).expect("valid").env;
    let vps = request("vps", Some("amsterdam"), None);
    // A new environment: the request is what puts it on record.
    let mut start = ServerStart {
        env: Env::default(),
        record: &record,
        fresh: true,
        scope: " bot",
    };
    assert_eq!(start.pending(), None);
    start.begin(&vps).expect("on record");
    assert_eq!(on_record()["default"].starting[&StartOf::Server], vps);
    assert_eq!(start.pending(), Some(vps.clone()));
    // Refused: the environment the request alone made leaves with it,
    // and erpc.toml is as it was.
    start.settle().expect("settled");
    assert!(on_record().is_empty());
    assert_eq!(start.pending(), None);
    // An environment that was there before stays, without the request.
    let before = Env {
        lines: vec![Line {
            kind: LineKind::Grpc,
            id: "100002".to_owned(),
            endpoint: String::new(),
            hourly: true,
            sources: Vec::new(),
        }],
        ..Env::default()
    };
    let mut start = ServerStart {
        env: before.clone(),
        record: &record,
        fresh: false,
        scope: " bot",
    };
    start.begin(&vps).expect("on record");
    assert_eq!(on_record()["default"].starting.len(), 1);
    start.settle().expect("settled");
    assert_eq!(on_record()["default"], before);
    // The way out of a request for another purchase names where it is.
    let hint = start.other_hint();
    assert!(
        hint.contains("`server`") && hint.contains("[env.default.starting]"),
        "{hint}"
    );
}

#[test]
fn what_to_do_about_a_request_that_stays_never_makes_a_new_one() {
    use super::{StartOf, Stays, stays_hint};
    let new_env = Env::default();
    let deployed = Env {
        host: Some("203.0.113.10".to_owned()),
        ..Env::default()
    };
    let hint = |why, of, env: &Env| stays_hint(why, of, env, "prod", " --env prod bot");
    let every = [
        Stays::Unanswered,
        Stays::InProgress,
        Stays::NotKnown,
        Stays::Exists,
        Stays::Unnamed,
    ];
    for (of, env) in [(StartOf::Server, &new_env), (StartOf::Grpc, &deployed)] {
        for why in every {
            let said = hint(why, of, env);
            // Whatever the answer, the request stays on record, and no
            // way on makes a new one or tries another region: either
            // would buy a second.
            assert!(said.contains("stays on record"), "{why:?}: {said}");
            for wrong in ["new request", "new one", "new key", "region"] {
                assert!(!said.contains(wrong), "{why:?} says {wrong}: {said}");
            }
        }
        // An outcome left open: the same command sends the same
        // request again.
        for why in [Stays::Unanswered, Stays::InProgress, Stays::NotKnown] {
            let said = hint(why, of, env);
            assert!(said.contains("same command again"), "{why:?}: {said}");
            assert!(said.contains("same request"), "{why:?}: {said}");
        }
        // Still being made: again, shortly.
        assert!(hint(Stays::InProgress, of, env).contains("shortly"));
    }
    // An answer that did not speak for the request: where to look, and
    // how to clear it by hand once nothing was started.
    for why in [Stays::InProgress, Stays::NotKnown] {
        let server = hint(why, StartOf::Server, &new_env);
        assert!(
            server.contains("dashboard")
                && server.contains("remove `server` from [env.prod.starting] in erpc.toml"),
            "{server}"
        );
        // No server on record yet: nothing `status` could reach.
        assert!(!server.contains("erpc worker status"), "{server}");
        let line = hint(why, StartOf::Grpc, &deployed);
        assert!(
            line.contains("dashboard")
                && line.contains("`erpc worker status --env prod bot`")
                && line.contains("remove `grpc` from [env.prod.starting]"),
            "{line}"
        );
    }
    // A purchase that exists and is on no record: nothing is sent
    // again. It is looked up, taken up or ended, and the request then
    // removed by hand.
    for why in [Stays::Exists, Stays::Unnamed] {
        let server = hint(why, StartOf::Server, &new_env);
        assert!(!server.contains("same command"), "{server}");
        assert!(
            server.contains("account's servers")
                && server.contains("`erpc ai`")
                && server
                    .contains("`erpc worker deploy --server <ID> --env prod bot` takes one up")
                && server.contains("Then remove `server` from [env.prod.starting] in erpc.toml"),
            "{server}"
        );
        let line = hint(why, StartOf::Grpc, &deployed);
        assert!(
            !line.contains("same command") && !line.contains("--server"),
            "{line}"
        );
        assert!(
            line.contains("account's lines")
                && line.contains("cannot take up a line that is not on record")
                && line.contains("remove `grpc` from [env.prod.starting]"),
            "{line}"
        );
    }
    // The conflict answered to a request sent again leads with what it
    // most likely means.
    assert!(
        hint(Stays::Exists, StartOf::Server, &new_env)
            .starts_with("the server may well have been started by the earlier request")
    );
    assert!(
        hint(Stays::Exists, StartOf::Grpc, &deployed)
            .starts_with("the line may well have been started by the earlier request")
    );
    // An inventory environment keeps the request in its item.
    let inventory = Env {
        inventory: Some(erpc_worker::manifest::Inventory {
            vault: OP_VAULT.to_owned(),
        }),
        ..deployed
    };
    for why in [Stays::NotKnown, Stays::Exists] {
        assert!(hint(why, StartOf::Grpc, &inventory).contains("1Password item"));
    }
}

#[test]
fn a_line_named_goes_on_record_and_its_request_off_it_in_one_write() {
    use super::{EnvRecord, LineRecord as _, LineStart, StartOf, StartRecord as _};
    use erpc_worker::manifest::Manifest;
    let tmp = tempfile::tempdir().expect("tmp");
    let path = tmp.path().join("erpc.toml");
    std::fs::write(&path, "name = \"bot\"\nchain = \"solana\"\n").expect("write");
    let record = EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = || Manifest::load(&path).expect("valid").env["default"].clone();
    let named = RefCell::new(Vec::new());
    let mut env = Env {
        host: Some("203.0.113.10".to_owned()),
        // A VPS start an earlier run left: not this start's to touch.
        starting: [(StartOf::Server, request("vps", Some("tokyo"), None))].into(),
        ..Env::default()
    };
    let grpc = request("grpc", None, Some("203.0.113.10"));
    let mut start = LineStart {
        kind: LineKind::Grpc,
        env: &mut env,
        record: &record,
        on_record: &named,
        scope: " bot",
    };
    start.begin(&grpc).expect("on record");
    assert_eq!(on_record().starting[&StartOf::Grpc], grpc);
    assert!(on_record().lines.is_empty());
    // user-api names the line: it is on record, and the request is not.
    start.named("100002").expect("named");
    let kept = on_record();
    assert_eq!(kept.lines.len(), 1);
    assert_eq!(kept.lines[0].id, "100002");
    assert!(kept.lines[0].is_pending());
    assert_eq!(
        kept.starting.keys().copied().collect::<Vec<_>>(),
        [StartOf::Server]
    );
    assert_eq!(*named.borrow(), ["gRPC line 100002"]);
    // A refusal takes only its own request off.
    let shreds = request("shreds-shared", None, Some("203.0.113.10"));
    let mut start = LineStart {
        kind: LineKind::Shreds,
        env: &mut env,
        record: &record,
        on_record: &named,
        scope: " bot",
    };
    start.begin(&shreds).expect("on record");
    assert_eq!(on_record().starting.len(), 2);
    start.settle().expect("settled");
    assert_eq!(on_record(), kept);
    assert_eq!(env, kept);
}

/// A UDP Forwarding line's start is kept as the others are, under
/// `udp`: in erpc.toml from before its request leaves, until user-api
/// names the line. Its request names no region and no address (the
/// start route takes none), so a deploy that asks for another port or
/// region sends the same request again, and never buys a second line.
#[test]
fn a_udp_lines_start_is_on_record_under_its_own_key_and_sent_again_as_it_was() {
    use super::{EnvRecord, LineRecord as _, LineStart, StartOf, StartRecord as _};
    use erpc_core::i18n::Lang;
    use erpc_worker::manifest::Manifest;
    let tmp = tempfile::tempdir().expect("tmp");
    let path = tmp.path().join("erpc.toml");
    std::fs::write(&path, "name = \"bot\"\nchain = \"solana\"\n").expect("write");
    let record = EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = || Manifest::load(&path).expect("valid").env["default"].clone();
    let named = RefCell::new(Vec::new());
    let mut env = Env {
        host: Some("203.0.113.10".to_owned()),
        ..Env::default()
    };
    let udp = request("udp-forwarding", None, None);
    let mut start = LineStart {
        kind: LineKind::Udp,
        env: &mut env,
        record: &record,
        on_record: &named,
        scope: " bot",
    };
    start.begin(&udp).expect("on record");
    let text = std::fs::read_to_string(&path).expect("erpc.toml");
    assert!(
        text.contains("[env.default.starting]\nudp = { key = "),
        "{text}"
    );
    assert_eq!(on_record().starting[&StartOf::Udp], udp);
    assert_eq!(start.pending(), Some(udp.clone()));
    // Asked again with another port or region: the same purchase.
    assert!(udp.same_purchase(&request("udp-forwarding", None, None)));
    assert!(!udp.same_purchase(&request("udp-forwarding-premium", None, None)));
    // Not asked for by this command: left as it is, and said.
    let written = on_record();
    let left = super::starts_left(&written, &[(LineKind::Grpc, None)]);
    assert_eq!(
        left.iter().map(|(of, _)| *of).collect::<Vec<_>>(),
        [StartOf::Udp]
    );
    let said = super::starts_left_said(Lang::En, &left, &written, "default");
    assert!(
        said[0].contains("udp-forwarding prod_One")
            && said[0].contains("remove `udp` from [env.default.starting]"),
        "{said:?}"
    );
    assert!(super::starts_left(&written, &[(LineKind::Udp, None)]).is_empty());
    // user-api names the line: on record, pending, and the request off.
    start.named("100004").expect("named");
    let kept = on_record();
    assert!(kept.starting.is_empty());
    assert_eq!(
        (kept.lines[0].kind, kept.lines[0].id.as_str()),
        (LineKind::Udp, "100004")
    );
    assert!(kept.lines[0].is_pending());
    assert_eq!(*named.borrow(), ["UDP Forwarding line 100004"]);
}

#[test]
fn a_start_left_by_an_earlier_run_is_said_when_the_command_does_not_ask_for_it() {
    use super::StartOf;
    use erpc_core::i18n::Lang;
    let env = Env {
        starting: [
            (StartOf::Server, request("vps", Some("amsterdam"), None)),
            (StartOf::Grpc, request("grpc", None, Some("203.0.113.10"))),
        ]
        .into(),
        ..Env::default()
    };
    // --grpc carries on with the line's; the server's is not asked for
    // (a VPS bought by this run has left the record by now).
    let left = super::starts_left(&env, &[(LineKind::Grpc, None)]);
    assert_eq!(
        left.iter().map(|(of, _)| *of).collect::<Vec<_>>(),
        [StartOf::Server]
    );
    let said = super::starts_left_said(Lang::En, &left, &env, "prod");
    assert_eq!(said.len(), 1);
    assert!(
        said[0].contains("vps prod_One (amsterdam)")
            && said[0].contains("remove `server` from [env.prod.starting] in erpc.toml"),
        "{said:?}"
    );
    // No line asked for: both are left, and said.
    assert_eq!(super::starts_left(&env, &[]).len(), 2);
    // An inventory environment keeps them in its 1Password item.
    let inventory = Env {
        inventory: Some(erpc_worker::manifest::Inventory {
            vault: OP_VAULT.to_owned(),
        }),
        ..env
    };
    let left = super::starts_left(&inventory, &[]);
    let said = super::starts_left_said(Lang::En, &left, &inventory, "prod");
    assert!(said[0].contains("1Password item"), "{said:?}");
    // Nothing left: nothing said.
    assert!(super::starts_left(&Env::default(), &[]).is_empty());
}

#[test]
fn lines_to_forget_are_all_on_record_or_none_is_taken() {
    let line = |id: &str| Line {
        kind: LineKind::Grpc,
        id: id.to_owned(),
        endpoint: String::new(),
        hourly: true,
        sources: Vec::new(),
    };
    let mut env = Env {
        lines: vec![line("100002"), line("100003")],
        ..Env::default()
    };
    let asked = ["100002".to_owned(), "100009".to_owned()];
    assert!(super::take_lines(&mut env, &asked).is_err());
    assert_eq!(env.lines.len(), 2);
    let gone = super::take_lines(&mut env, &["100002".to_owned()]).expect("on record");
    assert_eq!(gone.len(), 1);
    assert_eq!(env.lines, [line("100003")]);
    assert!(super::say_forgotten(&gone).is_some_and(|s| s.contains("100002 leaves")));
    assert!(
        super::take_lines(&mut env, &[])
            .expect("nothing")
            .is_empty()
    );
    assert!(super::say_forgotten(&[]).is_none());
}

#[test]
fn a_line_on_record_is_bought_again_only_once_nothing_is_charged_for_it() {
    use super::{LineNext, WaitWhy};
    let on_records = [
        None,
        Some((false, false)),
        Some((false, true)),
        Some((true, false)),
        Some((true, true)),
    ];
    for kind in [LineKind::Grpc, LineKind::Shreds, LineKind::Unlimited] {
        for on_record in on_records {
            for listed in [false, true] {
                for charged in [false, true] {
                    let next = LineNext::of(kind, on_record, listed, charged);
                    // Forgotten only when hourly, seen with its endpoint
                    // before, and shown by neither.
                    let forget = on_record == Some((true, false)) && !listed && !charged;
                    assert_eq!(
                        next == LineNext::Forget,
                        forget,
                        "{kind:?} {on_record:?} {listed} {charged}"
                    );
                    if matches!(on_record, Some((true, _))) && next == LineNext::TakeUp {
                        assert!(listed && charged);
                    }
                    if on_record.is_none() {
                        assert_eq!(next, LineNext::Buy);
                    }
                }
            }
        }
    }
    let grpc =
        |on_record, listed, charged| LineNext::of(LineKind::Grpc, on_record, listed, charged);
    assert_eq!(
        grpc(Some((true, true)), false, false),
        LineNext::Wait(WaitWhy::NotSeenYet)
    );
    assert_eq!(
        grpc(Some((true, false)), true, false),
        LineNext::Wait(WaitWhy::NotYetCharged)
    );
    assert_eq!(
        grpc(Some((true, true)), false, true),
        LineNext::Wait(WaitWhy::SettingUp)
    );
    assert_eq!(
        grpc(Some((false, false)), false, false),
        LineNext::Wait(WaitWhy::Unbilled)
    );
}

#[test]
fn a_udp_line_never_pointed_at_the_server_is_taken_up_once_listed() {
    use super::{LineNext, WaitWhy};
    let udp = |on_record, listed, charged| LineNext::of(LineKind::Udp, on_record, listed, charged);
    // Pointing it at the server is what taking it up does: listed is
    // enough, whether or not the charges show it yet.
    assert_eq!(udp(Some((true, true)), true, false), LineNext::TakeUp);
    assert_eq!(udp(Some((true, true)), true, true), LineNext::TakeUp);
    assert_eq!(udp(Some((false, true)), true, false), LineNext::TakeUp);
    assert_eq!(
        udp(Some((true, true)), false, false),
        LineNext::Wait(WaitWhy::NotSeenYet)
    );
    assert_eq!(
        udp(Some((true, true)), false, true),
        LineNext::Wait(WaitWhy::SettingUp)
    );
    // Once pointed, it goes by the rule the other kinds go by.
    assert_eq!(
        udp(Some((true, false)), true, false),
        LineNext::Wait(WaitWhy::NotYetCharged)
    );
    assert_eq!(udp(Some((true, false)), true, true), LineNext::TakeUp);
    assert_eq!(udp(Some((true, false)), false, false), LineNext::Forget);
    assert_eq!(udp(None, false, false), LineNext::Buy);
}

#[test]
fn a_udp_line_sends_to_the_port_asked_else_the_one_on_record_else_the_default() {
    let ip: std::net::Ipv4Addr = "203.0.113.10".parse().expect("ip");
    let at = super::Where::default();
    let on_record = Line {
        kind: LineKind::Udp,
        id: "7".to_owned(),
        endpoint: "0.0.0.0:20000".to_owned(),
        hourly: true,
        sources: Vec::new(),
    };
    let target = super::line_target(LineKind::Udp, &at, ip, Some("tokyo"), &[]);
    assert_eq!(
        (target.ip, target.udp_port, target.region.as_deref()),
        (ip, Some(10001), Some("tokyo"))
    );
    let target = super::line_target(
        LineKind::Udp,
        &at,
        ip,
        Some("tokyo"),
        std::slice::from_ref(&on_record),
    );
    assert_eq!(target.udp_port, Some(20000));
    let asked = super::Where {
        udp_port: Some(30000),
        udp_region: Some("dublin".to_owned()),
        ..super::Where::default()
    };
    let target = super::line_target(LineKind::Udp, &asked, ip, Some("tokyo"), &[on_record]);
    assert_eq!(
        (target.udp_port, target.region.as_deref()),
        (Some(30000), Some("dublin"))
    );
    // A --host server has no region on record: the line needs --udp-region.
    assert!(
        super::line_target(LineKind::Udp, &at, ip, None, &[])
            .region
            .is_none()
    );
    // The other kinds are for the server's region, and send to no port.
    let other = super::line_target(LineKind::Unlimited, &asked, ip, Some("tokyo"), &[]);
    assert_eq!(
        (other.udp_port, other.region.as_deref()),
        (None, Some("tokyo"))
    );
}

/// A server UDP Forwarding cannot send to is refused before anything
/// is bought: user-api would refuse to point the line there after a
/// Standard line was started and charged. (The documentation ranges
/// are among those refused, so a public resolver's address stands for
/// a public one.)
#[test]
fn a_server_without_a_public_ipv4_address_takes_no_udp_line() {
    assert!(super::udp_public("8.8.8.8".parse().expect("ip")).is_ok());
    for private in [
        "10.0.0.5",
        "192.168.1.2",
        "100.100.1.1",
        "127.0.0.1",
        "203.0.113.10",
    ] {
        let e = super::udp_public(private.parse().expect("ip")).expect_err(private);
        assert!(e.message.contains(private), "{}", e.message);
        assert!(
            e.hint
                .as_deref()
                .is_some_and(|h| h.contains("100.64.0.0/10")),
            "{:?}",
            e.hint
        );
    }
}

/// The region a UDP line would send from is known before anything is
/// bought wherever the deploy decides the server itself: refused then
/// (a mistyped region, sydney, a server of one's own with no region),
/// nothing is charged. A VPS named with `--server` is checked once it is
/// read, before any line is started.
#[test]
fn the_udp_region_is_decided_before_anything_is_bought() {
    use erpc_worker::manifest::{Resource, ResourceKind};
    let region = |at: &super::Where, env: &Env| super::udp_region_before(at, env);
    let none = Env::default();
    let asked = super::Where {
        udp_region: Some("tokio".to_owned()),
        ..super::Where::default()
    };
    // --udp-region, whatever the server: checked against the product.
    assert_eq!(
        region(&asked, &none).expect("asked").as_deref(),
        Some("tokio")
    );
    // A new VPS: its --region, else the nearest.
    let sydney = super::Where {
        new_vps: true,
        region: Some("sydney".to_owned()),
        ..super::Where::default()
    };
    assert_eq!(
        region(&sydney, &none).expect("new").as_deref(),
        Some("sydney")
    );
    let nearest = super::Where {
        new_vps: true,
        ..super::Where::default()
    };
    assert_eq!(
        region(&nearest, &none).expect("new").as_deref(),
        Some(crate::worker::vps::nearest_region())
    );
    // A server of one's own: no region erpc knows.
    let own = super::Where {
        host: Some("203.0.113.10".to_owned()),
        ..super::Where::default()
    };
    assert!(region(&own, &none).is_err());
    let own_on_record = Env {
        host: Some("203.0.113.10".to_owned()),
        ..Env::default()
    };
    assert!(region(&super::Where::default(), &own_on_record).is_err());
    // An ERPC server on record: its region.
    let vps = Env {
        host: Some("203.0.113.10".to_owned()),
        resource: Some(Resource {
            kind: ResourceKind::Vps,
            id: "100001".to_owned(),
            region: Some("frankfurt".to_owned()),
            hourly: true,
        }),
        ..Env::default()
    };
    assert_eq!(
        region(&super::Where::default(), &vps)
            .expect("on record")
            .as_deref(),
        Some("frankfurt")
    );
    // --server: read with it, checked later; and nothing asked yet.
    let named = super::Where {
        vps: Some(100_001),
        ..super::Where::default()
    };
    assert_eq!(region(&named, &none).expect("later"), None);
    assert_eq!(
        region(&super::Where::default(), &none).expect("picked"),
        None
    );
}

#[test]
fn a_udp_port_the_server_has_in_use_is_refused() {
    let ports = |run| super::Ports {
        ssh: 22,
        run,
        others_udp: vec![("other-prod".to_owned(), 10002)],
    };
    assert!(super::udp_port_free(10001, &ports(Some(3000))).is_ok());
    assert!(super::udp_port_free(10001, &ports(None)).is_ok());
    let ssh = super::udp_port_free(22, &ports(None)).expect_err("the SSH port");
    assert!(ssh.message.contains("SSH"), "{}", ssh.message);
    let app = super::udp_port_free(3000, &ports(Some(3000))).expect_err("the app's port");
    assert!(app.message.contains("run.port"), "{}", app.message);
    assert!(app.hint.is_some_and(|h| h.contains("--udp-port")));
    // Another worker on the server receives on it already.
    let other = super::udp_port_free(10002, &ports(None)).expect_err("another worker's");
    assert!(
        other.message.contains("10002") && other.message.contains("other-prod"),
        "{}",
        other.message
    );
    assert!(other.hint.is_some_and(|h| h.contains("--udp-port")));
}

#[test]
fn the_address_checked_before_buying_is_the_one_the_deploy_uses() {
    let ip = |s: &str| s.parse::<std::net::Ipv4Addr>().ok();
    let own = super::Where {
        host: Some("10.0.0.5".to_owned()),
        ..super::Where::default()
    };
    // --host, with nothing on record.
    assert_eq!(
        super::udp_host_before(&own, &Env::default()),
        ip("10.0.0.5")
    );
    // The record's address first, as server() takes it.
    let recorded = Env {
        host: Some("203.0.113.10".to_owned()),
        ..Env::default()
    };
    assert_eq!(super::udp_host_before(&own, &recorded), ip("203.0.113.10"));
    // A VPS on record and not yet reached is the server, whatever
    // --host says: its address is checked once it is known.
    let pending = Env {
        resource: Some(bought()),
        ..Env::default()
    };
    assert_eq!(super::udp_host_before(&own, &pending), None);
    // A host name is not judged.
    let named = super::Where {
        host: Some("bot.example.invalid".to_owned()),
        ..super::Where::default()
    };
    assert_eq!(super::udp_host_before(&named, &Env::default()), None);
}

/// The UDP step's refusals are asked before the first line is started:
/// asked at the UDP step, the lines before it would be left charged.
/// A stubbed session refuses every start before it is sent, so what
/// shows the order is which refusal comes: the UDP line's, not the
/// gRPC line's start, which the catalogue offers a plan for.
#[tokio::test]
async fn no_line_is_started_when_the_udp_line_would_be_refused() {
    use crate::worker::vps::stub::{Request, Stub};
    let stub = Stub::serve(|request: &Request| match request.path.as_str() {
        "/v3/billing/hourly-catalog" => (
            200,
            json!({ "families": [
                    { "family": "grpc",
                      "plans": [{ "productId": "prod_grpc", "hourlyCents": 34.0 }] },
                ] }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let key = HostKey::parse(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    )
    .expect("key");
    let server = |host: &str| super::Server {
        target: erpc_ssh::Target {
            host: host.to_owned(),
            port: 22,
            user: "root".to_owned(),
            host_key: key.clone(),
            identity: erpc_ssh::Identity::File("/nonexistent/key".into()),
        },
        resource: bought(),
    };
    let ports = super::Ports {
        ssh: 22,
        run: Some(3000),
        others_udp: Vec::new(),
    };
    let asked = |udp_port| super::Where {
        lines: vec![(LineKind::Grpc, None), (LineKind::Udp, None)],
        udp_port,
        ..super::Where::default()
    };
    // A server address UDP Forwarding does not send to; the app's own
    // port; a catalogue that offers no UDP plan. The documentation
    // ranges are refused like the rest, so a public resolver stands
    // for a public address.
    for (host, at, says) in [
        ("10.0.0.5", asked(None), "public IPv4"),
        ("8.8.8.8", asked(Some(3000)), "run.port"),
        ("8.8.8.8", asked(None), "no udp-forwarding"),
    ] {
        let on_record = RefCell::new(Vec::new());
        let step = super::Step {
            record: &record,
            on_record: &on_record,
            scope: " --env default",
            say: &quiet,
        };
        let mut env = Env::default();
        let api = stub.api().accepting(true);
        let e = super::lines_with(&api, &at, &ports, &server(host), &mut env, step)
            .await
            .expect_err(says);
        assert!(e.message.contains(says), "{}", e.message);
        assert!(env.lines.is_empty() && on_record.borrow().is_empty());
    }
}

/// A UDP Forwarding line on record that ends while the deploy waits
/// for it: charged no more, so neither named as charged nor said to be
/// waited for again; its own hint says what is left to do.
#[tokio::test]
async fn a_line_cancelled_while_it_is_waited_for_is_not_called_charged() {
    use crate::worker::vps::stub::{Request, Stub};
    // Active through the checks before the lines; cancelled once the
    // credit snapshot, which only the line step reads, has been read.
    let mut snapshot_read = false;
    let stub = Stub::serve(move |request: &Request| match request.path.as_str() {
        "/v3/billing/hourly-catalog" => (
            200,
            json!({ "families": [
                    { "family": "udp-forwarding",
                      "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] },
                ] }),
        ),
        "/v3/user/credit-snapshot" => {
            snapshot_read = true;
            (
                200,
                json!({ "message": { "hourlyResources": [
                        { "productType": "one_hop_direct", "userProductId": 7 },
                    ] } }),
            )
        }
        "/v3/udp-forwarding/my" => (
            200,
            json!({ "success": true, "data": [{
                    "id": 7, "productKey": "one_hop_direct",
                    "status": if snapshot_read { "cancelled" } else { "active" },
                    "region": "amsterdam", "destination": "8.8.8.8:10001",
                    "sourceIp": "198.51.100.20",
                }] }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = RefCell::new(vec!["UDP Forwarding line 7".to_owned()]);
    let step = super::Step {
        record: &record,
        on_record: &on_record,
        scope: " --env default",
        say: &quiet,
    };
    let key = HostKey::parse(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    )
    .expect("key");
    // A public resolver stands for a public address: the documentation
    // ranges are refused.
    let server = super::Server {
        target: erpc_ssh::Target {
            host: "8.8.8.8".to_owned(),
            port: 22,
            user: "root".to_owned(),
            host_key: key,
            identity: erpc_ssh::Identity::File("/nonexistent/key".into()),
        },
        resource: bought(),
    };
    let ports = super::Ports {
        ssh: 22,
        run: Some(3000),
        others_udp: Vec::new(),
    };
    let at = super::Where {
        lines: vec![(LineKind::Udp, None)],
        ..super::Where::default()
    };
    let mut env = Env {
        lines: vec![udp_line("0.0.0.0:10001", &["198.51.100.20"])],
        ..Env::default()
    };
    let api = stub.api().accepting(true);
    let e = super::lines_with(&api, &at, &ports, &server, &mut env, step)
        .await
        .expect_err("cancelled");
    assert!(e.message.contains("is cancelled"), "{}", e.message);
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("--forget-line 7") && !hint.contains("charged by the hour"),
        "{hint}"
    );
    assert!(on_record.borrow().is_empty(), "{:?}", on_record.borrow());
}

/// A server at a public address, bought by the deploy: a public
/// resolver stands for one, since the documentation ranges are refused.
fn public_server() -> super::Server {
    let key = HostKey::parse(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    )
    .expect("key");
    super::Server {
        target: erpc_ssh::Target {
            host: "8.8.8.8".to_owned(),
            port: 22,
            user: "root".to_owned(),
            host_key: key,
            identity: erpc_ssh::Identity::File("/nonexistent/key".into()),
        },
        resource: bought(),
    }
}

/// user-api with Standard line 42 of the account pointed nowhere, which
/// refuses to point it (`INVALID_DESTINATION`); and, once the list has
/// been read twice (before the server's lines, and at the UDP step,
/// where the line is offered), refuses the list too when
/// `list_refused_after`.
async fn with_line_42_to_take_up(list_refused_after: bool) -> crate::worker::vps::stub::Stub {
    use crate::worker::vps::stub::{Request, Stub};
    let mut reads = 0;
    Stub::serve(move |request: &Request| match request.path.as_str() {
        "/v3/billing/hourly-catalog" => (
            200,
            json!({ "families": [
                    { "family": "udp-forwarding",
                      "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] },
                ] }),
        ),
        "/v3/udp-forwarding/my" => {
            reads += 1;
            if list_refused_after && reads > 2 {
                return (
                    403,
                    json!({ "success": false, "code": "ROUTE_NOT_ALLOWED",
                                "message": "this route is not open to erpc-cli" }),
                );
            }
            (
                200,
                json!({ "success": true, "data": [{
                        "id": 42, "productKey": "one_hop_direct", "billingCycle": "hourly",
                        "status": "provisioning", "region": null, "destination": null,
                    }] }),
            )
        }
        "/v3/udp-forwarding/destination" => (
            400,
            json!({ "success": false, "code": "INVALID_DESTINATION",
                        "message": "destination is not allowed" }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await
}

/// A UDP Forwarding line the deploy took up in place of a new one, on
/// the person's yes, was started before it and not bought by it: when
/// a step after that fails (user-api refuses the list the line is
/// looked for in, or refuses to point it at the server), it is never
/// offered to be ended. The hint says it is charged as before and on
/// record, and nothing reads the charges an end would read first.
#[tokio::test]
async fn a_line_taken_up_in_place_of_a_new_one_is_never_offered_to_be_ended() {
    let server = public_server();
    let ports = super::Ports {
        ssh: 22,
        run: Some(3000),
        others_udp: Vec::new(),
    };
    let at = super::Where {
        lines: vec![(LineKind::Udp, None)],
        ..super::Where::default()
    };
    let quiet = crate::node::common::Say { quiet: true };
    let scope = " --env default";
    for at_first_sight in [true, false] {
        let stub = with_line_42_to_take_up(at_first_sight).await;
        let (_dir, path) = app_on_disk();
        let record = super::EnvRecord {
            path: &path,
            app: "bot",
            env: "default",
        };
        let on_record = RefCell::new(Vec::new());
        let step = super::Step {
            record: &record,
            on_record: &on_record,
            scope,
            say: &quiet,
        };
        let mut env = Env::default();
        let api = stub.api().with_person(true);
        let e = super::lines_with(&api, &at, &ports, &server, &mut env, step)
            .await
            .expect_err("the step after the take-up fails");
        let failed = if at_first_sight {
            "ROUTE_NOT_ALLOWED"
        } else {
            "could not point UDP Forwarding line 42"
        };
        assert!(e.message.contains(failed), "{}", e.message);
        // Asked once, to take it up; nothing about ending it.
        assert_eq!(api.person_asked().len(), 1, "{:?}", api.person_asked());
        let hint = e.hint.unwrap_or_default();
        // At first sight the list's own hint stays, and the line is said
        // as it is after it; refused for good (INVALID_DESTINATION), the
        // hint is one that ends nothing, not that it is better ended.
        if at_first_sight {
            let kept = t!("worker_deploy.line.taken_up_kept", id = "42");
            assert!(hint.ends_with(&kept), "{hint}");
        } else {
            let refused = t!("worker_deploy.line.taken_up_refused", id = "42", scope);
            assert_eq!(hint, refused);
        }
        for offered in [
            t!("worker_deploy.line.not_ended", id = "42", scope),
            t!("worker_deploy.line.udp_end_alone", id = "42", scope),
            t!("worker_deploy.line.ended", id = "42"),
            t!("worker_vps.line.udp_point_hint_end"),
        ] {
            assert!(!hint.contains(&offered), "{hint}");
        }
        // An end reads the credit snapshot first, for the line's
        // product: nothing did. Nothing was started either.
        let asked = stub.asked();
        assert!(
            !asked.iter().any(|a| a.contains("credit-snapshot")),
            "{asked:?}"
        );
        assert!(stub.seen().iter().all(|r| r.method != "POST"), "{asked:?}");
        // It stays on record. Among what this deploy says is charged
        // and carried on with when it stops, only while deploying again
        // could point it.
        assert_eq!(
            env.lines.iter().map(|l| l.id.as_str()).collect::<Vec<_>>(),
            ["42"]
        );
        let named: &[&str] = if at_first_sight {
            &["UDP Forwarding line 42"]
        } else {
            &[]
        };
        assert_eq!(*on_record.borrow(), named);
    }
}

/// A line user-api does not show after its start: one this deploy
/// bought is offered to be ended (not an Unlimited RPC, whose error is
/// left as it is); one it took up is said as it is, never offered.
#[test]
fn a_line_not_seen_after_its_start_is_offered_to_be_ended_only_when_bought() {
    use super::{AfterWait, Came, after_first_sight};
    let scope = " --env staging";
    let unseen = || super::failed("line 7 is not listed").hint("its own hint");
    for kind in [LineKind::Udp, LineKind::Grpc, LineKind::Shreds] {
        let decided = after_first_sight(kind, "7", Came::Bought, unseen(), scope);
        assert!(
            matches!(decided, AfterWait::EndStarted(_)),
            "{kind:?}: {decided:?}"
        );
    }
    let AfterWait::Said(e) =
        after_first_sight(LineKind::Unlimited, "7", Came::Bought, unseen(), scope)
    else {
        panic!("Unlimited: said");
    };
    assert_eq!(e.hint.as_deref(), Some("its own hint"));
    let kept = t!("worker_deploy.line.taken_up_kept", id = "7");
    let AfterWait::Said(e) = after_first_sight(LineKind::Udp, "7", Came::TakenUp, unseen(), scope)
    else {
        panic!("taken up: said");
    };
    assert_eq!(e.hint, Some(format!("its own hint\n{kept}")));
}

/// The only line offered to be ended when a step after its start
/// fails is one this deploy bought, and not an Unlimited RPC.
#[test]
fn only_a_line_this_deploy_bought_is_offered_to_be_ended() {
    use super::{Came, offered_to_end};
    for kind in [LineKind::Udp, LineKind::Grpc, LineKind::Shreds] {
        assert!(offered_to_end(kind, Came::Bought), "{kind:?}");
    }
    assert!(!offered_to_end(LineKind::Unlimited, Came::Bought));
    for kind in [
        LineKind::Udp,
        LineKind::Grpc,
        LineKind::Shreds,
        LineKind::Unlimited,
    ] {
        assert!(!offered_to_end(kind, Came::TakenUp), "{kind:?}");
        assert!(!offered_to_end(kind, Came::OnRecord), "{kind:?}");
    }
}

/// What the UDP step would be refused for is asked before the server
/// is bought, through a session opened only when a UDP line is asked
/// for.
#[tokio::test]
async fn a_udp_line_is_refused_before_anything_is_bought() {
    use crate::worker::vps::stub::{Request, Stub};
    let offers = |udp: bool| {
        let families = if udp {
            json!([{ "family": "udp-forwarding",
                         "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] }])
        } else {
            json!([{ "family": "grpc",
                         "plans": [{ "productId": "prod_grpc", "hourlyCents": 34.0 }] }])
        };
        move |request: &Request| match request.path.as_str() {
            "/v3/billing/hourly-catalog" => (200, json!({ "families": families })),
            _ => (200, json!({ "success": true, "data": [] })),
        }
    };
    let (with_udp, without_udp) = (
        Stub::serve(offers(true)).await,
        Stub::serve(offers(false)).await,
    );
    let udp = |udp_port| super::Where {
        lines: vec![(LineKind::Udp, None)],
        udp_port,
        ..super::Where::default()
    };
    // A public resolver stands for a public address: the documentation
    // ranges are refused.
    let on = |host: &str| Env {
        host: Some(host.to_owned()),
        resource: Some(bought()),
        ..Env::default()
    };
    let check = |at: super::Where, env: Env, stub: &Stub| {
        let api = stub.api().accepting(true);
        async move {
            super::udp_before_buying(&at, &env, Some(3000), " --env default", || async {
                Ok(api)
            })
            .await
        }
    };
    check(udp(None), on("8.8.8.8"), &with_udp)
        .await
        .expect("nothing to refuse");
    for (at, env, stub, says) in [
        (udp(None), on("10.0.0.5"), &with_udp, "public IPv4"),
        (udp(Some(3000)), on("8.8.8.8"), &with_udp, "run.port"),
        (udp(None), on("8.8.8.8"), &without_udp, "no udp-forwarding"),
    ] {
        let e = check(at, env, stub).await.expect_err(says);
        assert!(e.message.contains(says), "{}", e.message);
    }
    // A new VPS in a region the product does not send from: refused
    // before the VPS is bought there.
    let sydney = super::Where {
        new_vps: true,
        region: Some("sydney".to_owned()),
        ..udp(None)
    };
    let e = check(sydney, Env::default(), &with_udp)
        .await
        .expect_err("sydney");
    assert!(e.message.contains("sydney"), "{}", e.message);
    // No UDP line asked for: no session is opened.
    super::udp_before_buying(
        &super::Where::default(),
        &Env::default(),
        None,
        "",
        || async { panic!("no session is opened") },
    )
    .await
    .expect("nothing asked");
}

/// An app on disk that this machine builds with no tool at all: its
/// `build.prebuilt` binary is one the servers run.
fn app_built() -> (tempfile::TempDir, super::App) {
    use crate::worker::elf::fixture::{GLIBC_X86_64, X86_64, linked};
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(dir.path().join("dist")).expect("dist");
    let binary = linked(X86_64, GLIBC_X86_64, b"\0GLIBC_2.17\0");
    std::fs::write(dir.path().join("dist/bot"), binary).expect("a binary");
    std::fs::write(
        dir.path().join("erpc.toml"),
        "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n\
             [build]\nprebuilt = \"dist/bot\"\n",
    )
    .expect("erpc.toml");
    let app = super::App {
        dir: crate::worker::Dir::at(dir.path()),
        env: "default".to_owned(),
    };
    (dir, app)
}

/// What a deploy is asked with in these tests: its environment's facts
/// kept in erpc.toml (`--inline`), so that no store this machine's erpc
/// is set up with is consulted.
fn kept_inline() -> super::Where {
    super::Where {
        inline: true,
        ..super::Where::default()
    }
}

/// [`super::before_buying`] for `app` and `at`, with `login` as the
/// key's check and `api`, when there is one, as the session; asking for
/// a session where there is none fails the test.
async fn before_buying(
    app: &super::App,
    at: &super::Where,
    login: Result<(), String>,
    api: Option<super::Api>,
) -> Result<super::Ready, crate::cli::error::CliError> {
    let open = move || async move {
        match api {
            Some(api) => Ok(api),
            None => panic!("a session was opened"),
        }
    };
    let ended = async |_: &mut super::Env, _: &crate::worker::EnvRecord<'_>| Ok(());
    super::before_buying(app, at, " --env default", move || login, ended, open).await
}

/// The app's directory goes into erpc's index absolute, however the
/// app was named: `--dir erpc.toml` too, whose parent is empty.
#[test]
fn the_index_is_given_the_apps_directory_absolute() {
    // Compared canonical on both sides: on Windows a canonical path
    // carries the `\\?\` prefix a plain one does not.
    let here = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .expect("a directory");
    let named = |path: &str| super::index_root(std::path::Path::new(path));
    assert_eq!(named("erpc.toml"), here);
    assert_eq!(named("./erpc.toml"), here);
    let dir = tempfile::tempdir().expect("a directory");
    let real = std::fs::canonicalize(dir.path()).expect("absolute");
    assert_eq!(super::index_root(&dir.path().join("erpc.toml")), real);
}

/// What `run` takes its app and record from refuses a deploy before
/// anything is bought, in its order: the key to log in with; a UDP
/// Forwarding line refused for its port, or its server's address,
/// before a session is opened; and one refused for its region through
/// the session. A deploy without a UDP line asks user-api nothing.
#[tokio::test]
async fn a_deploy_is_refused_before_anything_is_bought() {
    use crate::worker::vps::stub::{Request, Stub};
    let (_dir, app) = app_built();
    let ready = before_buying(&app, &kept_inline(), Ok(()), None)
        .await
        .expect("ready");
    assert_eq!(
        (ready.m.name.as_str(), ready.id.as_str()),
        ("bot", "bot-default")
    );
    assert_eq!(ready.env_before, Env::default());
    let no_key = before_buying(&app, &kept_inline(), Err("no SSH key".into()), None)
        .await
        .expect_err("no key");
    assert!(no_key.message.contains("no SSH key"), "{}", no_key.message);
    let udp = |more: super::Where| super::Where {
        lines: vec![(LineKind::Udp, None)],
        ..more
    };
    for (at, says) in [
        (
            udp(super::Where {
                udp_port: Some(3000),
                ..kept_inline()
            }),
            "run.port",
        ),
        (
            udp(super::Where {
                host: Some("10.0.0.5".to_owned()),
                ..kept_inline()
            }),
            "public IPv4",
        ),
    ] {
        let e = before_buying(&app, &at, Ok(()), None)
            .await
            .expect_err(says);
        assert!(e.message.contains(says), "{}", e.message);
    }
    let stub = Stub::serve(|request: &Request| match request.path.as_str() {
        "/v3/billing/hourly-catalog" => (
            200,
            json!({ "families": [
                    { "family": "udp-forwarding",
                      "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] },
                ] }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let new_vps = |region: &str| {
        udp(super::Where {
            new_vps: true,
            region: Some(region.to_owned()),
            ..kept_inline()
        })
    };
    let api = || Some(stub.api().accepting(true));
    let e = before_buying(&app, &new_vps("sydney"), Ok(()), api())
        .await
        .expect_err("sydney");
    assert!(e.message.contains("`sydney` is not a"), "{}", e.message);
    before_buying(&app, &new_vps("amsterdam"), Ok(()), api())
        .await
        .expect("amsterdam");
    assert!(stub.asked().iter().all(|asked| asked.starts_with("GET ")));
}

/// An app whose erpc.toml has `env` as its `[env.default]`, built as
/// [`app_built`] makes it.
fn app_with_env(env: &str) -> (tempfile::TempDir, super::App) {
    let (dir, app) = app_built();
    let path = dir.path().join("erpc.toml");
    let mut toml = std::fs::read_to_string(&path).expect("erpc.toml");
    toml.push_str("[env.default]\n");
    toml.push_str(env);
    std::fs::write(&path, toml).expect("erpc.toml");
    (dir, app)
}

/// An hourly UDP Forwarding line on record while no server it reached
/// is stops the deploy before anything is bought, judged on the record:
/// a VPS that ended and leaves the record in this run, the record that
/// run saved (as a deploy run again finds it), and a VPS bought and
/// never reached. The error names the line, and the hint how to point
/// it at the server or end it. With a server on record the deploy goes
/// on, and so it does once the line is forgotten (`--forget-line`).
#[tokio::test]
async fn a_udp_line_with_no_server_on_record_stops_the_deploy() {
    const UDP: &str = "lines = [{ kind = \"udp\", id = \"200002\", \
                           endpoint = \"0.0.0.0:10001\", hourly = true }]\n";
    const VPS: &str = "resource = { kind = \"vps\", id = \"100001\", \
                           region = \"frankfurt\", hourly = true }\n";
    let never = || async { panic!("no session is opened") };
    let gone = async |env: &mut super::Env, _: &crate::worker::EnvRecord<'_>| {
        env.resource = None;
        Ok(())
    };
    let stays = async |_: &mut super::Env, _: &crate::worker::EnvRecord<'_>| Ok(());
    let at = kept_inline();
    let stopped = |e: crate::cli::error::CliError| {
        assert!(e.message.contains("200002"), "{}", e.message);
        let hint = e.hint.unwrap_or_default();
        for command in [
            "erpc worker deploy --udp --env default",
            "--forget-line 200002",
            "erpc worker delete --release-server --env default",
        ] {
            assert!(hint.contains(command), "{command}: {hint}");
        }
    };

    // The VPS ends and leaves the record in this run.
    let (_dir, app) = app_with_env(&format!("{VPS}{UDP}"));
    let e = super::before_buying(&app, &at, " --env default", || Ok(()), gone, never)
        .await
        .expect_err("stops");
    stopped(e);
    // The record that run saved, as the next deploy finds it.
    let (_dir, app) = app_with_env(UDP);
    let e = super::before_buying(&app, &at, " --env default", || Ok(()), stays, never)
        .await
        .expect_err("stops again");
    stopped(e);
    // A VPS bought and never reached: the line was not pointed at it.
    let (_dir, app) = app_with_env(&format!("{VPS}{UDP}"));
    let e = super::before_buying(&app, &at, " --env default", || Ok(()), stays, never)
        .await
        .expect_err("stops");
    stopped(e);

    // A server on record: the line sends to it, and the deploy goes on.
    let (_dir, app) = app_with_env(&format!(
        "{VPS}host = \"203.0.113.10\"\nssh_user = \"ubuntu\"\n\
             host_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"\n{UDP}"
    ));
    super::before_buying(&app, &at, " --env default", || Ok(()), stays, never)
        .await
        .expect("a server on record");
    // Forgotten, the line is not the environment's any more.
    let (_dir, app) = app_with_env(UDP);
    let forgotten = super::Where {
        forget_lines: vec!["200002".to_owned()],
        ..kept_inline()
    };
    super::before_buying(&app, &forgotten, " --env default", || Ok(()), stays, never)
        .await
        .expect("forgotten");
}

/// With no server on record, only an hourly UDP Forwarding line neither
/// asked for again (`--udp`) nor forgotten (`--forget-line`) stops a
/// deploy.
#[test]
fn only_an_unasked_hourly_udp_line_with_no_server_stops_a_deploy() {
    let line = |kind, hourly| erpc_worker::manifest::Line {
        kind,
        id: "200002".to_owned(),
        endpoint: "0.0.0.0:10001".to_owned(),
        hourly,
        sources: Vec::new(),
    };
    let env = |lines| Env {
        lines,
        ..Env::default()
    };
    let left = env(vec![line(LineKind::Udp, true)]);
    let stop = |at: &super::Where, env: &Env| super::udp_left_unpointed(env, at, "");
    let e = stop(&super::Where::default(), &left).expect_err("stops");
    assert!(e.message.contains("200002"), "{}", e.message);
    let asked = super::Where {
        lines: vec![(LineKind::Udp, None)],
        ..super::Where::default()
    };
    stop(&asked, &left).expect("pointed at the server");
    let forgotten = super::Where {
        forget_lines: vec!["200002".to_owned()],
        ..super::Where::default()
    };
    stop(&forgotten, &left).expect("forgotten");
    let none = super::Where::default();
    let served = Env {
        host: Some("203.0.113.10".to_owned()),
        ..left.clone()
    };
    stop(&none, &served).expect("a server on record");
    stop(&none, &env(vec![line(LineKind::Udp, false)])).expect("not hourly");
    stop(&none, &env(vec![line(LineKind::Grpc, true)])).expect("no UDP line");
    stop(&none, &Env::default()).expect("no line");
}

/// The Rust that would build the app is asked of `rustc` before
/// anything is bought: an app that needs a newer one than this machine
/// has is refused there, ahead of its UDP Forwarding line's checks. A
/// probe that only looked, as `check`'s does, would not find it.
#[tokio::test]
async fn a_deploy_asks_the_rust_that_would_build_the_app() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(
        dir.path().join("erpc.toml"),
        "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n",
    )
    .expect("erpc.toml");
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"bot\"\nversion = \"0.1.0\"\nrust-version = \"99.0\"\n",
    )
    .expect("Cargo.toml");
    let app = super::App {
        dir: crate::worker::Dir::at(dir.path()),
        env: "default".to_owned(),
    };
    let at = super::Where {
        lines: vec![(LineKind::Udp, None)],
        udp_port: Some(3000),
        ..kept_inline()
    };
    let e = before_buying(&app, &at, Ok(()), None)
        .await
        .expect_err("too old a Rust");
    assert!(e.message.contains("99.0"), "{}", e.message);
}

/// A VPS picked at the terminal is checked for the UDP Forwarding line
/// asked for before it is bought: in a region the line's plan does not
/// send from, the line's refusal comes, and nothing is started.
#[tokio::test]
async fn a_vps_picked_at_the_terminal_is_checked_for_its_udp_line_first() {
    use crate::worker::vps::stub::{Request, Stub};
    let stub = Stub::serve(|request: &Request| match request.path.as_str() {
        "/v3/billing/hourly-catalog" => (
            200,
            json!({ "families": [
                    { "family": "udp-forwarding",
                      "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] },
                ] }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let start = super::ServerStart {
        env: Env::default(),
        record: &record,
        fresh: true,
        scope: " --env default",
    };
    let on_record = RefCell::new(Vec::new());
    let at = super::Where {
        lines: vec![(LineKind::Udp, None)],
        region: Some("sydney".to_owned()),
        ..super::Where::default()
    };
    let picked = super::buy_picked(
        stub.api().accepting(true),
        &at,
        "amsterdam",
        start,
        &on_record,
        &quiet,
    )
    .await;
    let Err(e) = picked else {
        panic!("bought in sydney");
    };
    assert!(e.message.contains("`sydney` is not a"), "{}", e.message);
    assert_eq!(stub.asked(), ["GET /v3/billing/hourly-catalog"]);
    assert!(on_record.borrow().is_empty());
}

/// What becomes of a line whose wait failed, in the order the line step
/// asks: a UDP Forwarding line cancelled meanwhile first, one this
/// deploy bought included, which is then not offered to be ended; a
/// line this deploy bought is offered to be ended; one it took up
/// instead of buying is never, and is said as it is; one from before,
/// or an Unlimited RPC, is said with what to do, after the hint of the
/// step that failed.
#[test]
fn a_failed_wait_is_decided_in_order_and_keeps_the_steps_own_hint() {
    use super::{AfterWait, Came, after_wait};
    let scope = " --env staging";
    let cancelled = || super::failed(t!("worker_vps.line.udp_cancelled", id = "7"));
    let for_good = || {
        super::failed("could not point UDP Forwarding line 7")
            .hint(t!("worker_vps.line.udp_point_hint_end"))
    };
    let other = || super::failed("not active in time").hint("its own hint");
    for came in [Came::Bought, Came::TakenUp, Came::OnRecord] {
        let decided = after_wait(LineKind::Udp, "7", came, cancelled(), scope);
        assert!(
            matches!(decided, AfterWait::Cancelled(_)),
            "{came:?}: {decided:?}"
        );
    }
    for kind in [LineKind::Udp, LineKind::Grpc, LineKind::Shreds] {
        let decided = after_wait(kind, "7", Came::Bought, for_good(), scope);
        assert!(
            matches!(decided, AfterWait::EndStarted(_)),
            "{kind:?}: {decided:?}"
        );
    }
    let AfterWait::Said(e) = after_wait(LineKind::Udp, "7", Came::OnRecord, for_good(), scope)
    else {
        panic!("said");
    };
    let alone = t!("worker_deploy.line.udp_end_alone", id = "7", scope);
    let own = t!("worker_vps.line.udp_point_hint_end");
    assert_eq!(e.hint, Some(format!("{own}\n{alone}")));
    // Taken up, not bought: never offered to be ended, and said as it
    // is. Refused for good, the step's own hint (that the line is
    // better ended) gives way to one that ends nothing.
    let kept = t!("worker_deploy.line.taken_up_kept", id = "7");
    let AfterWait::Said(e) = after_wait(LineKind::Udp, "7", Came::TakenUp, other(), scope) else {
        panic!("taken up: said");
    };
    assert_eq!(e.hint, Some(format!("its own hint\n{kept}")));
    let AfterWait::KeptRefused(e) =
        after_wait(LineKind::Udp, "7", Came::TakenUp, for_good(), scope)
    else {
        panic!("taken up, refused for good: kept");
    };
    let refused = t!("worker_deploy.line.taken_up_refused", id = "7", scope);
    assert_eq!(e.hint.as_deref(), Some(refused.as_str()));
    assert!(
        refused.contains("--forget-line 7") && !refused.contains("better ended"),
        "{refused}"
    );
    let waiting = t!("worker_deploy.line.still_waiting", id = "7", scope);
    for (kind, came) in [
        (LineKind::Grpc, Came::OnRecord),
        (LineKind::Unlimited, Came::Bought),
    ] {
        let AfterWait::Said(e) = after_wait(kind, "7", came, other(), scope) else {
            panic!("{kind:?} said");
        };
        assert_eq!(e.hint, Some(format!("its own hint\n{waiting}")), "{kind:?}");
    }
}

/// What became of a line offered to be ended is said after the hint of
/// the step that failed, which stays: ended; kept, refused for good,
/// and how to end it alone; or kept, and how to carry on with it.
#[test]
fn what_became_of_a_line_offered_to_be_ended_follows_the_steps_own_hint() {
    use super::Ended;
    let scope = " --env staging";
    for (ended, then) in [
        (Ended::Yes, t!("worker_deploy.line.ended", id = "7")),
        (
            Ended::KeptRefused,
            t!("worker_deploy.line.udp_end_alone", id = "7", scope),
        ),
        (
            Ended::Kept,
            t!("worker_deploy.line.not_ended", id = "7", scope),
        ),
    ] {
        let hinted = super::end_said(super::failed("x").hint("its own hint"), ended, "7", scope);
        assert_eq!(
            hinted.hint,
            Some(format!("its own hint\n{then}")),
            "{ended:?}"
        );
        let bare = super::end_said(super::failed("x"), ended, "7", scope);
        assert_eq!(bare.hint, Some(then), "{ended:?}");
    }
}

/// A pointing refused for good on a line on record: not to be waited
/// for again, but ended, and the hint says how to end it alone.
#[tokio::test]
async fn a_line_refused_for_good_is_not_waited_for_again() {
    use crate::worker::vps::stub::{Request, Stub};
    let stub = Stub::serve(|request: &Request| match request.path.as_str() {
        "/v3/billing/hourly-catalog" => (
            200,
            json!({ "families": [
                    { "family": "udp-forwarding",
                      "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] },
                ] }),
        ),
        "/v3/user/credit-snapshot" => (
            200,
            json!({ "message": { "hourlyResources": [
                    { "productType": "one_hop_direct", "userProductId": 7 },
                ] } }),
        ),
        // Pointed elsewhere: the deploy points it at this server.
        "/v3/udp-forwarding/my" => (
            200,
            json!({ "success": true, "data": [{
                    "id": 7, "productKey": "one_hop_direct", "status": "active",
                    "region": "amsterdam", "destination": "1.1.1.1:10001",
                }] }),
        ),
        "/v3/udp-forwarding/destination" => (
            400,
            json!({ "success": false, "code": "INVALID_DESTINATION",
                        "message": "the destination is not allowed" }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = RefCell::new(Vec::new());
    let step = super::Step {
        record: &record,
        on_record: &on_record,
        scope: " --env default",
        say: &quiet,
    };
    let key = HostKey::parse(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    )
    .expect("key");
    let server = super::Server {
        target: erpc_ssh::Target {
            host: "8.8.8.8".to_owned(),
            port: 22,
            user: "root".to_owned(),
            host_key: key,
            identity: erpc_ssh::Identity::File("/nonexistent/key".into()),
        },
        resource: bought(),
    };
    let ports = super::Ports {
        ssh: 22,
        run: Some(3000),
        others_udp: Vec::new(),
    };
    let at = super::Where {
        lines: vec![(LineKind::Udp, None)],
        ..super::Where::default()
    };
    let mut env = Env {
        lines: vec![udp_line("0.0.0.0:10001", &["198.51.100.20"])],
        ..Env::default()
    };
    let api = stub.api().accepting(true);
    let e = super::lines_with(&api, &at, &ports, &server, &mut env, step)
        .await
        .expect_err("refused");
    assert!(e.message.contains("could not point"), "{}", e.message);
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("comes back the same")
            && hint.contains("`erpc worker deploy --env default --forget-line 7`")
            && !hint.contains("waits for it again"),
        "{hint}"
    );
}

/// A line this deploy started, refused for good and not ended: said how
/// to end it, and not among what the next deploy carries on with.
#[tokio::test]
async fn a_started_line_refused_for_good_is_said_how_to_end() {
    use crate::worker::vps::stub::{Request, Stub};
    let stub = Stub::serve(|request: &Request| match request.path.as_str() {
        "/v3/user/credit-snapshot" => (
            200,
            json!({ "message": { "hourlyResources": [
                    { "productType": "one_hop_direct", "userProductId": 7 },
                ] } }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = RefCell::new(vec![
        "server 100001".to_owned(),
        "UDP Forwarding line 7".to_owned(),
    ]);
    let step = super::Step {
        record: &record,
        on_record: &on_record,
        scope: " --env staging",
        say: &quiet,
    };
    let mut env = Env {
        lines: vec![udp_line("", &[])],
        ..Env::default()
    };
    let refused = super::failed("could not point UDP Forwarding line 7")
        .hint(t!("worker_vps.line.udp_point_hint_end"));
    let e = super::end_started(&stub.api(), (LineKind::Udp, "7"), &mut env, step, refused).await;
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("stays charged by the hour until it is ended")
            && hint.contains("`erpc worker deploy --env staging --forget-line 7`")
            && !hint.contains("deploy again"),
        "{hint}"
    );
    assert_eq!(*on_record.borrow(), ["server 100001"]);
}

#[test]
fn a_hint_added_keeps_the_one_before_it() {
    let bare = super::and_hint(super::failed("x"), "then".to_owned());
    assert_eq!(bare.hint.as_deref(), Some("then"));
    let hinted = super::and_hint(super::failed("x").hint("first"), "then".to_owned());
    assert_eq!(hinted.hint.as_deref(), Some("first\nthen"));
    // A line cancelled while it was waited for is told apart: nothing
    // is said of waiting for it again.
    let cancelled = super::failed(t!("worker_vps.line.udp_cancelled", id = "7"));
    assert!(crate::worker::vps::is_udp_cancelled(&cancelled, "7"));
    assert!(!crate::worker::vps::is_udp_cancelled(&cancelled, "8"));
    assert!(!crate::worker::vps::is_udp_cancelled(
        &super::failed("x"),
        "7"
    ));
}

#[test]
fn the_other_workers_udp_ports_are_read_from_the_servers_openings() {
    // `firewall-show`, as the agent answers it.
    let shown = json!({
        "ok": true,
        "table": "table inet erpc_worker { }",
        "openings": {
            "bot-default": { "port": 0, "allow": [],
                "udp": { "port": 10001, "allow": ["198.51.100.20"] } },
            "other-prod": { "port": 3000, "allow": ["203.0.113.0/24"],
                "udp": { "port": 10002, "allow": [], "any_source": true } },
            "web-prod": { "port": 8080, "allow": ["203.0.113.0/24"] },
        },
        "pending": false,
    });
    // This worker's own port is not another's.
    assert_eq!(
        super::others_udp_ports(&shown, "bot-default"),
        [("other-prod".to_owned(), 10002)]
    );
    assert_eq!(super::others_udp_ports(&shown, "new-default").len(), 2);
    // A server with no worker firewall yet, or an answer that is not
    // one, names none.
    assert!(super::others_udp_ports(&json!({ "openings": {} }), "bot-default").is_empty());
    assert!(super::others_udp_ports(&json!({ "ok": false }), "bot-default").is_empty());
    let odd = json!({ "openings": { "x-prod": { "udp": { "port": 70000 } } } });
    assert!(super::others_udp_ports(&odd, "bot-default").is_empty());
}

fn udp_line(endpoint: &str, sources: &[&str]) -> Line {
    Line {
        kind: LineKind::Udp,
        id: "7".to_owned(),
        endpoint: endpoint.to_owned(),
        hourly: true,
        sources: sources.iter().map(|s| s.parse().expect("ip")).collect(),
    }
}

#[test]
fn the_summary_names_a_udp_line_whatever_state_it_is_in() {
    use erpc_core::i18n::Lang;
    let said = |line: &Line, any_source, charged| {
        super::udp_line_said(Lang::En, line, any_source, charged, " --env staging")
    };
    // Pointed, with its sources.
    let pointed = said(&udp_line("0.0.0.0:10001", &["198.51.100.20"]), false, None);
    assert!(
        pointed.contains("UDP port 10001 from 198.51.100.20")
            && pointed.contains("charged by the hour"),
        "{pointed}"
    );
    // Pointed, and user-api names no source: closed, with how to open
    // it, and charged all the same.
    let unnamed = udp_line("0.0.0.0:10001", &[]);
    let closed = said(&unnamed, false, None);
    assert!(
        closed.contains("UDP port 10001, which stays closed")
            && closed.contains("`erpc worker deploy --env staging --udp --udp-any-source`")
            && closed.contains("charged by the hour"),
        "{closed}"
    );
    let open = said(&unnamed, true, None);
    assert!(
        open.contains("open to any IPv4 address, as --udp-any-source asked"),
        "{open}"
    );
    // Pending: never pointed at the server. It was left out before,
    // though the account bills a UDP Forwarding line from its purchase.
    let pending = udp_line("", &[]);
    let charged = said(&pending, false, Some(true));
    assert!(
        charged.contains("UDP Forwarding line 7")
            && charged.contains("pointed at no server")
            && charged.contains("it is charged by the hour until")
            && charged.contains("`erpc worker delete --release-server --env staging`")
            && charged.contains("`erpc worker deploy --env staging --udp`"),
        "{charged}"
    );
    // The charges do not show it: they say so, and not that it is not
    // charged, of either product.
    let uncharged = said(&pending, false, Some(false));
    assert!(
        uncharged.contains("do not show this one now")
            && uncharged.contains("bills a UDP Forwarding line from its purchase")
            && !uncharged.contains("Premium"),
        "{uncharged}"
    );
    // The charges could not be read: charged from its purchase, pointed
    // or not, whichever its product.
    let unknown = said(&pending, false, None);
    assert!(
        unknown
            .contains("bills a UDP Forwarding line by the hour from its purchase, pointed or not")
            && !unknown.contains("Premium"),
        "{unknown}"
    );
    // Said in the run's language, as the rest of the summary is.
    let japanese = super::udp_line_said(Lang::Ja, &pending, false, Some(true), "");
    assert_ne!(
        japanese,
        super::udp_line_said(Lang::En, &pending, false, Some(true), "")
    );
    assert!(!japanese.contains('{'), "{japanese}");
}

/// An app's erpc.toml in a directory of its own, for a record to be
/// written to.
fn app_on_disk() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("erpc.toml");
    std::fs::write(&path, "name = \"bot\"\nchain = \"solana\"\n").expect("erpc.toml");
    (dir, path)
}

#[tokio::test]
async fn the_sources_on_record_follow_what_user_api_lists_and_stay_when_it_cannot_be_read() {
    use crate::worker::vps::stub::{Request, Stub};
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = || Env {
        host: Some("203.0.113.10".to_owned()),
        lines: vec![udp_line("0.0.0.0:10001", &["198.51.100.20"])],
        ..Env::default()
    };
    let listing = |row: Value| async move {
        Stub::serve(move |request: &Request| match request.path.as_str() {
            "/v3/udp-forwarding/my" => (200, json!({ "success": true, "data": [row] })),
            _ => (200, json!({ "success": true, "data": [] })),
        })
        .await
    };

    // ERPC moved the line: the record follows, in memory and on disk.
    let moved = listing(json!({ "id": 7, "sourceIp": "198.51.100.30" })).await;
    let mut env = on_record();
    super::refresh_udp_sources(|| async { Ok(moved.api()) }, &mut env, &record, &quiet)
        .await
        .expect("read");
    assert_eq!(
        env.lines[0].sources,
        ["198.51.100.30".parse::<std::net::Ipv4Addr>().expect("ip")]
    );
    let written = std::fs::read_to_string(&path).expect("erpc.toml");
    assert!(written.contains("198.51.100.30"), "{written}");
    assert_eq!(moved.asked(), ["GET /v3/udp-forwarding/my"]);

    // A source that is not an IPv4 address, a line user-api no longer
    // lists, a list it refuses, and no session at all: each is said,
    // and the record stays as it was.
    let odd = listing(json!({ "id": 7, "sourceIp": "2001:db8::30" })).await;
    let unlisted = listing(json!({ "id": 8, "sourceIp": "198.51.100.31" })).await;
    let refused = Stub::serve(|_: &Request| (403, json!({ "message": "not open" }))).await;
    for stub in [&odd, &unlisted, &refused] {
        let mut env = on_record();
        super::refresh_udp_sources(|| async { Ok(stub.api()) }, &mut env, &record, &quiet)
            .await
            .expect("goes on");
        assert_eq!(env, on_record());
    }
    let mut env = on_record();
    let no_session = || async { Err(super::failed("there is no session")) };
    super::refresh_udp_sources(no_session, &mut env, &record, &quiet)
        .await
        .expect("goes on");
    assert_eq!(env, on_record());

    // A pending line has nothing to read: no session is asked for.
    let mut pending = Env {
        lines: vec![udp_line("", &[])],
        ..Env::default()
    };
    let never = || async { panic!("no session is needed for a pending line") };
    super::refresh_udp_sources(never, &mut pending, &record, &quiet)
        .await
        .expect("nothing to do");
    // A pointed line the ERPC account's record names was read with that
    // record: user-api is not asked, and nothing is kept here.
    let mut kept = Env {
        account: true,
        lines: vec![udp_line("0.0.0.0:10001", &["198.51.100.20"])],
        ..Env::default()
    };
    let before = kept.clone();
    let never = || async { panic!("no session is needed for the account's line") };
    super::refresh_udp_sources(never, &mut kept, &record, &quiet)
        .await
        .expect("nothing to do");
    assert_eq!(kept, before);
}

/// What was decided of a line after a failed step is done: one bought
/// is offered to be ended (a stubbed session has no one to ask, so the
/// offer reads the charges and ends nothing); one taken up and refused
/// for good leaves what the deploy says is carried on with; one said
/// as it is stays there, and nothing is read.
#[tokio::test]
async fn what_was_decided_of_a_line_after_a_failed_step_is_done() {
    use super::AfterWait;
    use crate::worker::vps::stub::{Request, Stub};
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let failed = || super::failed("the step failed");
    for (decided, offered, named) in [
        (AfterWait::EndStarted(failed()), true, true),
        (AfterWait::KeptRefused(failed()), false, false),
        (AfterWait::Cancelled(failed()), false, false),
        (AfterWait::Said(failed()), false, true),
    ] {
        let stub = Stub::serve(|request: &Request| match request.path.as_str() {
            "/v3/user/credit-snapshot" => (
                200,
                json!({ "message": { "hourlyResources": [
                        { "productType": "one_hop_direct", "userProductId": 7 },
                    ] } }),
            ),
            _ => (200, json!({ "success": true, "data": [] })),
        })
        .await;
        let on_record = RefCell::new(vec!["UDP Forwarding line 7".to_owned()]);
        let step = super::Step {
            record: &record,
            on_record: &on_record,
            scope: " --env staging",
            say: &quiet,
        };
        let mut env = Env {
            lines: vec![udp_line("", &[])],
            ..Env::default()
        };
        let what = format!("{decided:?}");
        let e = super::settle(&stub.api(), (LineKind::Udp, "7"), &mut env, step, decided).await;
        let hint = e.hint.unwrap_or_default();
        assert_eq!(
            hint.contains("line 7 was not ended"),
            offered,
            "{what}: {hint}"
        );
        assert_eq!(
            stub.asked().iter().any(|a| a.contains("credit-snapshot")),
            offered,
            "{what}"
        );
        assert_eq!(!on_record.borrow().is_empty(), named, "{what}");
        assert_eq!(env.lines.len(), 1, "{what}");
    }
}

#[tokio::test]
async fn a_line_started_and_then_not_seen_is_offered_to_be_ended() {
    use crate::worker::vps::stub::{Request, Stub};
    // The step after the start failed. Ending the line is the
    // person's to confirm, and a stubbed session has no one to ask:
    // the offer is made, nothing is ended, and the hint says how to
    // carry on with the line that stays on record.
    let stub = Stub::serve(|request: &Request| match request.path.as_str() {
        "/v3/user/credit-snapshot" => (
            200,
            json!({ "message": { "hourlyResources": [
                    { "productType": "one_hop_direct", "userProductId": 7 },
                ] } }),
        ),
        _ => (200, json!({ "success": true, "data": [] })),
    })
    .await;
    let quiet = crate::node::common::Say { quiet: true };
    let (_dir, path) = app_on_disk();
    let record = super::EnvRecord {
        path: &path,
        app: "bot",
        env: "default",
    };
    let on_record = RefCell::new(vec!["UDP Forwarding line 7".to_owned()]);
    let step = super::Step {
        record: &record,
        on_record: &on_record,
        scope: " --env staging",
        say: &quiet,
    };
    let mut env = Env {
        lines: vec![udp_line("", &[])],
        ..Env::default()
    };
    let failed = super::failed("UDP Forwarding line 7 started, and user-api does not list it");
    let e = super::end_started(&stub.api(), (LineKind::Udp, "7"), &mut env, step, failed).await;
    assert!(e.message.contains("does not list it"), "{}", e.message);
    let hint = e.hint.unwrap_or_default();
    assert!(
        hint.contains("line 7 was not ended")
            && hint.contains("`erpc worker delete --release-server --env staging`"),
        "{hint}"
    );
    // Which product to end was looked up: the end got as far as asking.
    assert!(
        stub.asked()
            .contains(&"GET /v3/user/credit-snapshot".to_owned()),
        "{:?}",
        stub.asked()
    );
    // Not ended: still on record, and still named as charged.
    assert_eq!(env.lines.len(), 1);
    assert_eq!(*on_record.borrow(), ["UDP Forwarding line 7"]);
}

#[test]
fn a_deploy_names_rollback_only_where_rollback_works() {
    // Kept in erpc.toml or 1Password: the release before is named.
    assert_eq!(super::rollback_to(Some("r1"), false), Some("r1"));
    // Kept in the ERPC account, where rollback refuses: not named.
    assert_eq!(super::rollback_to(Some("r1"), true), None);
    // A first deploy has nothing to go back to.
    assert_eq!(super::rollback_to(None, false), None);
}

#[test]
fn the_agent_named_comes_first_then_the_one_erpc_carries() {
    assert_eq!(AgentSource::choose(true, true), AgentSource::Named);
    assert_eq!(AgentSource::choose(true, false), AgentSource::Named);
    assert_eq!(AgentSource::choose(false, true), AgentSource::Embedded);
    assert_eq!(AgentSource::choose(false, false), AgentSource::Beside);
}
use erpc_worker::manifest::{Env, Line, LineKind, Resource, ResourceKind};
use serde_json::{Value, json};

#[test]
fn a_vps_bought_and_not_yet_reached_is_taken_up() {
    let bought = Env {
        resource: Some(Resource {
            kind: ResourceKind::Vps,
            id: "100001".to_owned(),
            region: Some("amsterdam".to_owned()),
            hourly: true,
        }),
        ..Env::default()
    };
    assert_eq!(
        super::pending_vps(Some(&bought)).map(|r| r.id.as_str()),
        Some("100001")
    );
    // Reached already: the server is the one the environment names.
    let reached = Env {
        host: Some("203.0.113.10".to_owned()),
        ..bought.clone()
    };
    assert!(super::pending_vps(Some(&reached)).is_none());
    // A server of one's own has no resource to take up.
    assert!(super::pending_vps(Some(&Env::default())).is_none());
    assert!(super::pending_vps(None).is_none());
}

#[test]
fn what_deploy_says_is_said_in_the_language_of_the_run_and_json_in_english() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    let english = super::line_name(LineKind::Grpc, "100002");
    assert_eq!(english, "gRPC line 100002");
    let forgotten = |n: usize| {
        let lines: Vec<Line> = (0..n)
            .map(|i| Line {
                kind: LineKind::Grpc,
                id: format!("10000{i}"),
                endpoint: String::new(),
                hourly: true,
                sources: Vec::new(),
            })
            .collect();
        super::say_forgotten(&lines).expect("said")
    };
    for lang in [Lang::Ja, Lang::Ru] {
        let said = speaking(lang, || super::line_name(LineKind::Grpc, "100002"));
        assert_ne!(said, english);
        assert!(said.contains("gRPC") && said.contains("100002"), "{said}");
        let said = speaking(lang, || forgotten(2));
        assert_ne!(said, forgotten(2));
        assert!(!said.contains('{'), "{said}");
        // What `--json` carries stays English whatever the run speaks.
        let json = speaking(lang, || super::line_name_in(Lang::En, LineKind::Grpc, "1"));
        assert_eq!(json, "gRPC line 1");
    }
}

#[test]
fn a_pinned_host_key_round_trips_as_one_openssh_line() {
    let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let key = HostKey::parse(line).expect("key");
    assert_eq!(key.to_openssh(), line);
}

/// A VPS bought and never reached leaves the record only when it is
/// missing from the account signed in to and the person, asked with
/// that account named, says so. With nobody to ask, or a no, the deploy
/// stops with the way to take it off the record by hand; when the
/// account has it or cannot be read, nobody is asked and it stays.
#[test]
fn a_vps_missing_from_the_account_leaves_the_record_only_on_the_persons_yes() {
    use super::forget_missing;
    use crate::cli::error::Code;
    use crate::worker::vps::OnAccount;
    use std::cell::RefCell;

    let missing = OnAccount::Missing {
        account: "Example Account".to_owned(),
    };
    let asked = RefCell::new(Vec::new());
    let answer = |yes: bool| {
        let asked = &asked;
        move |q: &str| {
            asked.borrow_mut().push(q.to_owned());
            Ok(yes)
        }
    };
    let scope = " --env prod --dir app";
    for seen in [OnAccount::There, OnAccount::Unknown] {
        assert!(!forget_missing(&seen, "100001", scope, true, answer(true)).expect("kept"));
    }
    assert!(asked.borrow().is_empty(), "nobody is asked");

    assert!(forget_missing(&missing, "100001", scope, true, answer(true)).expect("yes"));
    assert!(
        asked.borrow()[0].contains("ERPC Worker 100001")
            && asked.borrow()[0].contains("(Example Account)"),
        "{:?}",
        asked.borrow()
    );

    let no = forget_missing(&missing, "100001", scope, true, answer(false)).expect_err("no");
    assert_eq!(no.code, Code::Declined);
    let hint = no.hint.unwrap_or_default();
    assert!(
        hint.contains("`erpc worker delete --release-server --env prod --dir app`"),
        "{hint}"
    );

    let before = asked.borrow().len();
    let nobody =
        forget_missing(&missing, "100001", scope, false, answer(true)).expect_err("nobody");
    assert_eq!(nobody.code, Code::NeedsTerminal);
    assert!(
        nobody.message.contains("(Example Account)"),
        "{}",
        nobody.message
    );
    assert_eq!(asked.borrow().len(), before, "nobody to ask is never asked");

    let broken = forget_missing(&missing, "100001", scope, true, |_| {
        Err(super::failed("the terminal went away"))
    });
    assert!(broken.is_err());
}

/// The record is rewritten without the VPS only when it is missing and
/// the person says so; a VPS that is there or not known, or a record
/// with no VPS bought and never reached, is left as it is, and nobody
/// is asked. A person is asked only at a terminal and not under
/// `--json`.
#[test]
fn the_record_loses_a_vps_only_when_it_is_missing_and_the_person_says_so() {
    use super::without_missing_vps;
    use crate::worker::vps::OnAccount;
    use crate::worker::vps::can_ask;
    use erpc_worker::manifest::{Env, Resource, ResourceKind};

    let pending = Env {
        resource: Some(Resource {
            kind: ResourceKind::Vps,
            id: "100001".to_owned(),
            region: None,
            hourly: true,
        }),
        ..Env::default()
    };
    let reached = Env {
        host: Some("203.0.113.10".to_owned()),
        ..pending.clone()
    };
    let missing = OnAccount::Missing {
        account: "Example Account".to_owned(),
    };
    let never =
        |_: &str| -> Result<bool, crate::cli::error::CliError> { panic!("nobody is to be asked") };
    for seen in [OnAccount::There, OnAccount::Unknown] {
        assert_eq!(
            without_missing_vps(&pending, &seen, "", true, never).expect("kept"),
            None
        );
    }
    assert_eq!(
        without_missing_vps(&reached, &missing, "", true, never).expect("kept"),
        None
    );
    assert_eq!(
        without_missing_vps(&Env::default(), &missing, "", true, never).expect("kept"),
        None
    );
    let without = without_missing_vps(&pending, &missing, "", true, |_| Ok(true))
        .expect("asked")
        .expect("rewritten");
    assert_eq!(without, Env::default());
    assert!(without_missing_vps(&pending, &missing, "", true, |_| Ok(false)).is_err());
    assert!(without_missing_vps(&pending, &missing, "", false, never).is_err());

    assert!(can_ask(false, true));
    assert!(!can_ask(true, true), "--json");
    assert!(!can_ask(false, false), "no terminal");
    assert!(!can_ask(true, false));
}

/// Once the account was asked, the record is written without the VPS,
/// and the deploy goes on with that record, only when it is missing
/// and the person says so; otherwise nothing is written and the record
/// the deploy goes on with is the one it had.
#[test]
fn the_record_without_the_vps_is_written_and_used_only_after_a_yes() {
    use super::{Asking, record_without_missing};
    use crate::worker::vps::OnAccount;
    use erpc_worker::manifest::{Env, Resource, ResourceKind};
    use std::cell::RefCell;

    let pending = Env {
        resource: Some(Resource {
            kind: ResourceKind::Vps,
            id: "100001".to_owned(),
            region: None,
            hourly: true,
        }),
        ..Env::default()
    };
    let missing = OnAccount::Missing {
        account: "Example Account".to_owned(),
    };
    let quiet = crate::node::common::Say { quiet: true };
    let saved = RefCell::new(Vec::new());
    let save = |env: &Env| {
        saved.borrow_mut().push(env.clone());
        Ok(())
    };
    let yes = || Asking {
        can_ask: true,
        ask: |_: &str| Ok(true),
    };

    let mut env = pending.clone();
    record_without_missing(&mut env, &missing, "", yes(), save, &quiet).expect("dropped");
    assert_eq!(env, Env::default(), "the deploy goes on without it");
    assert_eq!(saved.borrow().as_slice(), [Env::default()]);

    for seen in [OnAccount::There, OnAccount::Unknown] {
        let mut env = pending.clone();
        record_without_missing(&mut env, &seen, "", yes(), save, &quiet).expect("kept");
        assert_eq!(env, pending);
    }
    let mut env = pending.clone();
    let no = Asking {
        can_ask: true,
        ask: |_: &str| Ok(false),
    };
    assert!(record_without_missing(&mut env, &missing, "", no, save, &quiet).is_err());
    assert_eq!(env, pending);
    let mut env = pending.clone();
    let failing = |_: &Env| Err("read-only".to_owned());
    let refused = record_without_missing(&mut env, &missing, "", yes(), failing, &quiet)
        .expect_err("not written");
    assert!(refused.message.contains("read-only"), "{}", refused.message);
    assert_eq!(env, pending, "a record not written is not gone on with");
    assert_eq!(saved.borrow().len(), 1, "only the one yes wrote");
}

#[test]
fn the_deploy_record_is_written_whatever_became_of_the_firewall_write_and_each_failure_said() {
    let refused = || Err::<(), String>("refused".to_owned());
    assert_eq!(super::both_written(Ok(()), Ok(())), Ok(()));
    assert_eq!(super::both_written(refused(), Ok(())), refused());
    assert_eq!(super::both_written(Ok(()), refused()), refused());
    let both = super::both_written(refused(), Err("conflict".to_owned())).expect_err("both");
    assert!(
        both.starts_with("refused") && both.ends_with("conflict"),
        "{both}"
    );
}

#[test]
fn access_requires_account_mode_and_satisfies_run_requires() {
    use super::{Where, app_ready_in};
    use crate::cli::error::Code;
    use erpc_secret::gate::Context;

    let home = tempfile::tempdir().expect("tempdir");
    let app = super::App {
        dir: crate::worker::Dir::at(home.path()),
        env: "prod".to_owned(),
    };
    let without_account = "name = \"bot\"\nchain = \"solana\"\n\
            [run]\nrequires = [\"ANTHROPIC_AUTH_TOKEN\", \"ERPC_API_KEY\"]\n\
            [access]\nai = true\nai_monthly_cap_tokens = 100000\nrpc = true\n\
            [env.prod]\nhost = \"203.0.113.10\"\n";
    std::fs::write(home.path().join("erpc.toml"), without_account).expect("write");
    let err = app_ready_in(Context::empty(), &app, &Where::default())
        .expect_err("refused without account = true");
    assert_eq!(err.code, Code::Usage);
    assert!(err.message.contains("account = true"), "{}", err.message);

    // Brand-new app with `[access]` and no `[env.prod]` table yet: `assuming_account = true`
    // (used by `first_deploy::new_server` -> `ready_to_start`) succeeds before `account = true`
    // is written, while `assuming_account = false` still refuses.
    let fresh_access_app = "name = \"bot\"\nchain = \"solana\"\n\
            [run]\nrequires = [\"ANTHROPIC_AUTH_TOKEN\", \"ERPC_API_KEY\"]\n\
            [access]\nai = true\nai_monthly_cap_tokens = 100000\nrpc = true\n";
    std::fs::write(home.path().join("erpc.toml"), fresh_access_app).expect("write");
    assert!(app_ready_in(Context::empty(), &app, &Where::default()).is_err());
    let (_, ready_first) = super::app_ready_for(
        Context::empty(),
        &app,
        &Where::default(),
        super::EffectiveAccess::FromManifest,
        false,
        true,
    )
    .expect("ready_to_start allows [access] before keep_in_account writes account = true");
    assert_eq!(ready_first.name, "bot");

    let with_account = "name = \"bot\"\nchain = \"solana\"\n\
            [run]\nrequires = [\"ANTHROPIC_AUTH_TOKEN\", \"ERPC_API_KEY\", \"SOLANA_RPC_ENDPOINT\"]\n\
            [access]\nai = true\nai_monthly_cap_tokens = 100000\nrpc = true\n\
            [env.prod]\naccount = true\n";
    std::fs::write(home.path().join("erpc.toml"), with_account).expect("write");
    let kept_manifest = erpc_worker::manifest::Manifest::parse(with_account).expect("parse");
    let at = Where {
        kept: Some(kept_manifest),
        ..Where::default()
    };
    let (_, ready) =
        app_ready_in(Context::empty(), &app, &at).expect("access satisfies run.requires");
    assert_eq!(ready.name, "bot");

    // Stored account `[access]` policy in CI fails closed when checked-out `erpc.toml`
    // declares a conflicting `[secrets]` entry before an operator updates the account policy.
    let migrated_to_secrets = "name = \"bot\"\nchain = \"solana\"\n\
            [secrets]\nERPC_API_KEY = \"keystore:erpc-worker/bot.ERPC_API_KEY\"\n\
            [env.prod]\naccount = true\n";
    std::fs::write(home.path().join("erpc.toml"), migrated_to_secrets).expect("write");
    let kept_migrated = erpc_worker::manifest::Manifest::parse(migrated_to_secrets).expect("parse");
    let at_migrated = Where {
        kept: Some(kept_migrated),
        ..Where::default()
    };
    let stored_rpc = erpc_worker::manifest::ResolvedAccess {
        ai: false,
        ai_monthly_cap_tokens: None,
        rpc: true,
    };
    let conflict_err = super::app_ready_for(
        Context::empty(),
        &app,
        &at_migrated,
        super::EffectiveAccess::Override(Some(&stored_rpc)),
        true,
        false,
    )
    .expect_err("stored [access] conflicts with secrets.ERPC_API_KEY");
    assert_eq!(conflict_err.code, Code::Usage);
    assert!(
        conflict_err.message.contains("ERPC_API_KEY"),
        "{}",
        conflict_err.message
    );
}
