// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::{CommandFactory as _, Parser};
use erpc_core::i18n::Lang;
use erpc_worker::manifest::{Line, LineKind};

use super::{failed, take_line};
use crate::cli::i18n::speaking;
use crate::cli::interrupt::Hold;
use crate::worker::Action;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[test]
fn a_line_for_a_run_needs_the_address_it_lets_in() {
    let parse = |args: &[&str]| {
        Cli::command()
            .try_get_matches_from(["worker", "run"].iter().chain(args))
            .is_ok()
    };
    assert!(!parse(&["--grpc"]));
    assert!(!parse(&["--shreds"]));
    assert!(!parse(&["--grpc", "--ip", "2001:db8::1"]));
    assert!(!parse(&["--shreds-plan", "p", "--ip", "203.0.113.7"]));
    assert!(parse(&["--grpc", "--shreds", "--ip", "203.0.113.7"]));
    assert!(parse(&[
        "--shreds",
        "--shreds-plan",
        "p",
        "--ip",
        "203.0.113.7",
        "--keep-lines"
    ]));
}

/// A run of an app that lacks a setting names the command that keeps
/// it, with the flag that gives its value when nobody has to type it:
/// the one `init` named for the app's template.
#[test]
fn a_run_names_a_missing_secret_with_the_flag_that_gives_its_value() {
    use futures_util::FutureExt as _;
    let home = tempfile::tempdir().expect("a directory");
    let dir = crate::worker::Dir::at(home.path());
    let scope = dir.scope();
    let lines = super::Lines {
        kinds: Vec::new(),
        ip: None,
        keep: false,
    };
    let hint = |template: &str, requires: &str| {
        let text = format!(
            "name = \"bot\"\nchain = \"solana\"\n{template}[run]\nrequires = [{requires}]\n"
        );
        std::fs::write(home.path().join("erpc.toml"), text).expect("erpc.toml");
        // Refused before anything is built, started or waited for.
        let refused =
            super::start_and_watch(true, &dir, true, &lines, super::Api::open).now_or_never();
        let e = refused.expect("refused at once").expect_err("missing");
        assert!(e.message.contains("bot"), "{}", e.message);
        e.hint.expect("a hint")
    };
    let said = |command: &str| {
        format!("`{command}{scope}` keeps a secret; a plain setting goes in [vars]")
    };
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
    // Said in the language of the run, with the same command.
    for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
        let there = speaking(lang, || hint(pumpfun, "\"API_TOKEN\""));
        assert_ne!(there, made, "{lang:?}");
        let command = format!("`erpc worker secret put API_TOKEN --generate{scope}`");
        assert!(there.contains(&command), "{there}");
        assert!(!there.contains('{'), "{there}");
    }
}

fn line(kind: LineKind, id: &str) -> Line {
    Line {
        kind,
        id: id.to_owned(),
        endpoint: format!("line-{id}.example"),
        hourly: true,
        sources: Vec::new(),
    }
}

/// A hold a test presses Ctrl-C on by sending to the returned sender.
fn hold() -> (tokio::sync::oneshot::Sender<()>, Hold) {
    let (press, pressed) = tokio::sync::oneshot::channel::<()>();
    let interrupt = Hold::of(async move {
        let _ = pressed.await;
    });
    (press, interrupt)
}

/// `erpc worker run --grpc` in `dir`, on an hourly line the account has
/// already (77), of an app that ignores Ctrl-C and SIGTERM and says which
/// process it is in the file `pid`. For a child of the tests of
/// [`crate::cli::interrupt`], which are sent signals.
#[cfg(unix)]
pub(crate) async fn with_a_line(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let bin = dir.join("target/release/bot");
    std::fs::create_dir_all(bin.parent().expect("a parent")).expect("target/release");
    let script = "#!/bin/sh\ntrap '' INT TERM\necho $$ > pid\nwhile :; do sleep 0.05; done\n";
    std::fs::write(&bin, script).expect("the app");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    std::fs::write(
        dir.join("erpc.toml"),
        "name = \"bot\"\nchain = \"solana\"\n[build]\ncommand = [\"true\"]\n",
    )
    .expect("erpc.toml");
    let ip = std::net::Ipv4Addr::new(203, 0, 113, 7);
    let stub = crate::worker::vps::stub::Stub::serve(move |_| {
        // Built, not written out: the endpoint gate reads literals.
        let endpoint = ["https", "grpc.example.net"].join("://");
        let line = serde_json::json!({ "id": 77, "status": "active",
                "whiteListIp": ip.to_string(), "endpoint": endpoint });
        let charged = serde_json::json!({ "productType": "grpc", "userProductId": 77 });
        let reply = serde_json::json!({
                "data": [line], "message": { "hourlyResources": [charged] } });
        (200, reply)
    })
    .await;
    let lines = super::Lines {
        kinds: vec![(LineKind::Grpc, None)],
        ip: Some(ip),
        keep: false,
    };
    let dir = crate::worker::Dir::at(dir);
    let ran = super::start_and_watch(false, &dir, false, &lines, async || Ok(stub.api())).await;
    assert!(ran.is_ok(), "{:?}", ran.err().map(|e| e.message));
}

/// What left a line charged with nothing said: Ctrl-C while the line
/// was being bought. The purchase is let finish, the line it made is
/// held, to be ended with the rest, and the run stops before waiting.
#[tokio::test]
async fn ctrl_c_while_a_line_is_bought_keeps_the_line_to_end_it() {
    let (press, mut interrupt) = hold();
    let mut held = vec![line(LineKind::Grpc, "41")];
    let waited = std::cell::Cell::new(false);
    let taken = take_line(
        LineKind::Shreds,
        &mut held,
        &mut interrupt,
        async || Ok(None),
        async |named| {
            named("77")?;
            // Ctrl-C, with the request still under way.
            press.send(()).expect("the hold listens");
            tokio::task::yield_now().await;
            Ok("77".to_owned())
        },
        async |_, _| {
            waited.set(true);
            Ok(line(LineKind::Shreds, "77"))
        },
    )
    .await;
    assert_eq!(
        taken.expect_err("the run stops").message,
        t!("worker_run.check.interrupted")
    );
    assert!(!waited.get(), "the line was waited for after Ctrl-C");
    let ids: Vec<&str> = held.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, ["41", "77"], "both lines are there to be ended");
}

/// A run keeps no record of a start: what it says of one that is not
/// settled is that the line may have been started and where to look,
/// never that a request stays on record or that the same command
/// carries on with it. The next run makes a key of its own.
#[tokio::test]
async fn a_start_of_a_run_that_is_not_settled_says_nothing_of_a_record() {
    use crate::node::common::Say;
    use crate::worker::vps::{Sent, start_on_record};
    use erpc_ai::actions::StartError;
    use erpc_worker::manifest::Start;
    use serde_json::json;
    let wanted = Start {
        key: String::new(),
        family: "grpc".to_owned(),
        product: "prod_Grpc1".to_owned(),
        region: None,
        ip: Some("203.0.113.10".to_owned()),
    };
    let quiet = Say { quiet: true };
    let not_settled = [
        Ok(
            json!({ "done": false, "httpStatus": 409, "code": "PURCHASE_IN_PROGRESS",
                "message": "Another purchase is already in progress. Please retry shortly." }),
        ),
        Ok(json!({ "done": false, "httpStatus": 409, "message": "PURCHASE_IN_PROGRESS" })),
        Ok(json!({ "done": false, "httpStatus": 409,
                "message": "Stored purchase identity is invalid; retry with the same key." })),
        Ok(json!({ "done": false, "httpStatus": 502,
                "message": "Promotion status is unknown; retry with the same key." })),
        Ok(json!({ "done": true, "httpStatus": 202, "success": true })),
        Err(StartError::Unanswered("it timed out".to_owned())),
    ];
    let mut keys = Vec::new();
    for reply in not_settled {
        let mut held = |_: &str| Ok(());
        let mut record = super::Unrecorded(&mut held);
        let error = start_on_record(&wanted, "userGrpcId", &mut record, &quiet, async |key| {
            keys.push(key()?);
            reply
        })
        .await
        .expect_err("not settled");
        let hint = error.hint.unwrap_or_default();
        assert!(
            hint.contains("may have been started") && hint.contains("dashboard"),
            "{hint}"
        );
        // user-api's own words apart (its message is passed on as it
        // is), nothing erpc says speaks of a record or of carrying on.
        let said = format!(
            "{} {hint}",
            error.message.split(": ").next().unwrap_or_default()
        );
        for wrong in ["on record", "same command", "same request", "carries on"] {
            assert!(!said.contains(wrong), "{wrong}: {said}");
        }
    }
    // No request is kept: every run makes a key of its own.
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 6);
    // The line user-api names is the run's to hold.
    let mut named = Vec::new();
    let mut hold = |id: &str| {
        named.push(id.to_owned());
        Ok(())
    };
    let mut record = super::Unrecorded(&mut hold);
    let made = start_on_record(&wanted, "userGrpcId", &mut record, &quiet, async |key| {
        key()?;
        Ok(json!({ "done": true, "httpStatus": 200, "userGrpcId": 100_002 }))
    })
    .await
    .expect("made");
    assert!(
        matches!(made, Sent::Made { ref id, .. } if id == "100002"),
        "{made:?}"
    );
}

/// A purchase that fails after the account made the line all the same:
/// the line is held too.
#[tokio::test]
async fn a_line_made_by_a_start_that_failed_is_held() {
    let (_press, mut interrupt) = hold();
    let mut held = Vec::new();
    let taken = take_line(
        LineKind::Grpc,
        &mut held,
        &mut interrupt,
        async || Ok(None),
        async |named| {
            named("12")?;
            Err(failed("it never became active"))
        },
        async |_, _| unreachable!("a start that failed is not waited for"),
    )
    .await;
    assert!(taken.is_err());
    assert_eq!(
        held,
        [Line {
            endpoint: String::new(),
            ..line(LineKind::Grpc, "12")
        }]
    );
}

/// After a Ctrl-C nothing more is asked of the account: no line is
/// looked for and none is bought.
#[tokio::test]
async fn no_line_is_asked_for_after_ctrl_c() {
    let (press, mut interrupt) = hold();
    press.send(()).expect("the hold listens");
    let mut held = Vec::new();
    let taken = take_line(
        LineKind::Grpc,
        &mut held,
        &mut interrupt,
        async || unreachable!("looked for a line after Ctrl-C"),
        async |_| unreachable!("bought a line after Ctrl-C"),
        async |_, _| unreachable!("waited for a line after Ctrl-C"),
    )
    .await;
    assert!(taken.is_err());
    assert!(held.is_empty());

    // Between finding that there is none and buying one, too.
    let (press, mut interrupt) = hold();
    let taken = take_line(
        LineKind::Grpc,
        &mut held,
        &mut interrupt,
        async || {
            press.send(()).expect("the hold listens");
            Ok(None)
        },
        async |_| unreachable!("bought a line after Ctrl-C"),
        async |_, _| unreachable!("waited for a line after Ctrl-C"),
    )
    .await;
    assert!(taken.is_err());
    assert!(held.is_empty());
}

/// Ctrl-C while a line becomes active stops the wait, with the line
/// held; without one the line is taken as it became.
#[tokio::test]
async fn a_line_is_held_through_its_wait_and_taken_as_it_became() {
    let (press, mut interrupt) = hold();
    let mut held = Vec::new();
    let taken = take_line(
        LineKind::Grpc,
        &mut held,
        &mut interrupt,
        async || Ok(Some(("9".to_owned(), true))),
        async |_| unreachable!("a line found is not bought"),
        async |_, _| {
            press.send(()).expect("the hold listens");
            core::future::pending().await
        },
    )
    .await;
    assert!(taken.is_err());
    assert_eq!(held.len(), 1);

    let (_press, mut interrupt) = hold();
    let mut held = Vec::new();
    let taken = take_line(
        LineKind::Grpc,
        &mut held,
        &mut interrupt,
        async || Ok(Some(("9".to_owned(), true))),
        async |_| unreachable!("a line found is not bought"),
        async |id, _| Ok(line(LineKind::Grpc, id)),
    )
    .await
    .expect("the line");
    assert_eq!(taken.endpoint, "line-9.example");
    assert_eq!(held, [taken]);
}

#[test]
fn a_line_left_charged_is_said_with_how_to_take_it_up() {
    for lang in [Lang::En, Lang::Ja, Lang::Zh, Lang::Ru] {
        let said = speaking(lang, || {
            t!(
                "worker_run.line.not_ended",
                kind = "Shreds",
                id = 77,
                message = "no",
                dir_scope = " --dir bot",
                flag = "shreds",
                ip = "203.0.113.7"
            )
        });
        assert!(!said.contains('{'), "{said}");
        assert!(
            said.contains("erpc worker run --dir bot --shreds --ip 203.0.113.7"),
            "{said}"
        );
    }
}

#[test]
fn what_run_says_is_said_in_the_language_of_the_run() {
    let english = t!("worker_run.started", name = "bot", pid = 42);
    assert_eq!(english, "bot started (pid 42)");
    for lang in [Lang::Ja, Lang::Ru] {
        let said = speaking(lang, || t!("worker_run.started", name = "bot", pid = 42));
        assert_ne!(said, english);
        assert!(!said.contains('{'), "{said}");
        assert!(said.contains("bot") && said.contains("42"), "{said}");
    }
}

#[tokio::test]
async fn run_with_access_required_var_hints_deploy_instead_of_secret_put() {
    use super::{Lines, start_and_watch};
    use crate::worker::Dir;

    let tmp = tempfile::tempdir().expect("dir");
    std::fs::write(
        tmp.path().join("erpc.toml"),
        "name = \"bot\"\nchain = \"solana\"\n\
             [run]\nrequires = [\"ERPC_API_KEY\"]\n\
             [access]\nrpc = true\n\
             [env.prod]\naccount = true\n",
    )
    .expect("write erpc.toml");
    let dir = Dir::at(tmp.path());
    let err = start_and_watch(
        false,
        &dir,
        false,
        &Lines {
            kinds: Vec::new(),
            ip: None,
            keep: false,
        },
        super::Api::open,
    )
    .await
    .expect_err("refused locally");
    let hint = err.hint.unwrap_or_default();
    assert!(hint.contains("[access]"), "{hint}");
    assert!(hint.contains("erpc worker deploy"), "{hint}");
    assert!(!hint.contains("secret put"), "{hint}");
}
