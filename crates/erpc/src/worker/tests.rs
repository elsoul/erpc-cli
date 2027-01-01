// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{App, Dir, check, locate};
use crate::account::commands::Outcome;

#[test]
fn a_hint_names_an_app_given_by_name_by_its_directory() {
    // From inside another app with a directory called `bot`, `--dir
    // bot` would be that directory: a hint names where `bot` is, both
    // for the APP argument and for a --dir that named it.
    let resolve = |name: &str| -> Result<std::path::PathBuf, super::CliError> {
        assert_eq!(name, "bot");
        Ok("/srv/apps/bot".into())
    };
    let by_app = Dir {
        name: Some("bot".into()),
        dir: None,
    };
    let nowhere = |_: &std::path::Path| false;
    assert_eq!(by_app.scope_with(resolve, nowhere), " --dir /srv/apps/bot");
    // `--dir bot` where there is no path `bot`: the app named bot.
    let by_flag = Dir {
        name: None,
        dir: Some("bot".into()),
    };
    assert_eq!(by_flag.scope_with(resolve, nowhere), " --dir /srv/apps/bot");
    // Where there is a path `bot`, that is the app, and no name is
    // looked up.
    assert_eq!(
        by_flag.scope_with(
            |_| panic!("a path there is not looked up"),
            |p| p == std::path::Path::new("bot")
        ),
        " --dir bot"
    );
}

#[test]
fn an_app_is_found_by_the_name_in_its_erpc_toml_once_and_only_once() {
    use erpc_worker::index::{Entry, Index};
    let root = std::env::temp_dir().join(format!("erpc-w-named-{}", std::process::id()));
    let (a, b) = (root.join("a/hft-bot"), root.join("b/other"));
    for (dir, name) in [(&a, "hft-bot"), (&b, "other")] {
        std::fs::create_dir_all(dir).expect("dir");
        std::fs::write(dir.join("erpc.toml"), format!("name = \"{name}\"\n")).expect("toml");
    }
    let entry = |name: &str, dir: &std::path::Path| Entry {
        name: name.into(),
        dir: dir.into(),
    };
    let one = Index {
        workers: vec![entry("hft-bot", &a), entry("other", &b)],
    };
    assert_eq!(super::named(&one, "hft-bot").expect("found"), a);
    assert_eq!(super::named(&one, "other").expect("found"), b);
    // Renamed in its erpc.toml after the list was written: found by the
    // new name only, as `list` shows it.
    let renamed = Index {
        workers: vec![entry("old-name", &a)],
    };
    assert!(super::named(&renamed, "old-name").is_err());
    assert_eq!(super::named(&renamed, "hft-bot").expect("found"), a);
    // Unknown, two of one name, or an app no longer there: an error,
    // never a guess.
    assert!(super::named(&one, "nothing").is_err());
    // An app erpc knows whose erpc.toml no longer parses is not an
    // unknown app: the error names the file and how to see what is
    // wrong with it.
    std::fs::write(a.join("erpc.toml"), "name = \"hft-bot\"\n[run\n").expect("broken");
    let broken = super::named(&one, "hft-bot").expect_err("unreadable");
    assert!(
        broken.message.contains("cannot be read") && broken.message.contains("erpc.toml"),
        "{}",
        broken.message
    );
    assert!(
        broken
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("erpc worker check")),
        "{:?}",
        broken.hint
    );
    assert!(
        !broken.message.contains("knows no app"),
        "{}",
        broken.message
    );
    std::fs::write(a.join("erpc.toml"), "name = \"hft-bot\"\n").expect("restored");
    let two = Index {
        workers: vec![
            entry("hft-bot", &a),
            entry("hft-bot", &a.join("..").join("..").join("a/hft-bot")),
            entry("x", &b),
        ],
    };
    let e = super::named(&two, "hft-bot").expect_err("two");
    assert!(e.message.contains("more than one"), "{}", e.message);
    std::fs::remove_file(a.join("erpc.toml")).expect("rm");
    assert!(super::named(&one, "hft-bot").is_err());
    let _ = std::fs::remove_dir_all(&root);
}

/// Asked only at a terminal erpc draws on, never under `--json` or
/// `--yes`.
#[test]
fn a_verb_given_no_app_asks_only_a_person_at_a_terminal() {
    assert!(super::asks_for_app(false, false, true));
    for (json, yes, terminal) in [
        (true, false, true),
        (false, true, true),
        (true, true, true),
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, false),
    ] {
        assert!(
            !super::asks_for_app(json, yes, terminal),
            "json {json}, yes {yes}, terminal {terminal}"
        );
    }
    // A terminal erpc does not draw on (TERM=dumb) is not one to ask at.
    crate::cli::ui::force_drawn(false);
    assert!(!super::at_a_terminal(true));
    crate::cli::ui::force_drawn(true);
    assert!(super::at_a_terminal(true));
    assert!(!super::at_a_terminal(false));
    crate::cli::ui::force_drawn(false);
}

/// A worker command line, parsed.
fn worker_action(line: &str) -> super::Action {
    match <crate::Cli as clap::Parser>::try_parse_from(line.split_whitespace())
        .unwrap_or_else(|e| panic!("{line}: {e}"))
        .command
    {
        Some(crate::Command::Worker { action }) => *action,
        _ => panic!("not a worker command: {line}"),
    }
}

/// The verbs that ask for the app: they read, or ask before they buy,
/// end, delete, send or change anything; four of them (server start,
/// deploy, server end run again, delete of an environment the account
/// no longer has) may do something that costs nothing after the pick
/// and before, or without, a question of their own
/// ([`super::Action::app_slot`]).
const ASKING: [&str; 30] = [
    "check",
    "key show",
    "key balance",
    "key send --to 11111111111111111111111111111111 --all",
    "secret put API_TOKEN",
    "secret put API_TOKEN --replace",
    "secret list",
    "server start --cores 1 --region tokyo",
    "server end",
    "deploy",
    "bench",
    "status",
    "logs",
    "api /healthz",
    "api /healthz -X get",
    "trades",
    "start",
    "stop",
    "restart",
    "rollback",
    "releases",
    "delete",
    "move --to account",
    "firewall list",
    "firewall sync",
    "firewall allow 203.0.113.7",
    "firewall deny 203.0.113.7",
    "backup on",
    "backup off",
    "backup status",
];
/// Verbs given `--yes`.
const TOLD: [&str; 14] = [
    "server start --cores 1 --region tokyo --yes",
    "server end --yes",
    "deploy --yes",
    "start --yes",
    "stop --yes",
    "restart --yes",
    "rollback --yes",
    "delete --yes",
    "move --to account --yes",
    "firewall sync --yes",
    "firewall allow 203.0.113.7 --yes",
    "firewall deny 203.0.113.7 --yes",
    "backup on --yes",
    "backup off --yes",
];
/// Verbs that change something, or run the app's code, with no question.
const UNASKED: [&str; 14] = [
    "run",
    "run --check",
    "build",
    "key new",
    "key import wallet.json",
    "key import wallet.json --wipe",
    "secret put API_TOKEN --generate",
    "secret put ERPC_API_KEY --from-account",
    "secret rm API_TOKEN",
    "api /api/trade -X POST",
    "api /api/trade -X PUT",
    "api /api/trade -X DELETE",
    "api /api/trade -X PATCH",
    "backup now",
];
/// Verbs given the app, and verbs about no app.
const GIVEN: [&str; 9] = [
    "deploy hft-bot",
    "status hft-bot",
    "check hft-bot",
    "init",
    "import",
    "list",
    "seal list",
    "secret lock",
    "secret unlock",
];

/// Every verb that takes an app and only reads, or asks before it buys,
/// ends, deletes, sends or changes anything (four of them after a step
/// that costs nothing: [`super::Action::app_slot`]), asks for the app when it was not
/// named, and goes on with the directory picked in its `--dir`. A verb
/// given the app, one about no app, one given `--yes`, one that changes
/// something or runs the app's code without asking, and any run under
/// `--json` or with no terminal ask nothing.
#[test]
fn each_verb_that_takes_an_app_asks_for_it_unless_told_to_go_ahead() {
    let picked = |line: &str, json: bool, terminal: bool| {
        let mut action = worker_action(&format!("erpc worker {line}"));
        let mut asked = false;
        super::settle_app(&mut action, json, terminal, |dir| {
            asked = true;
            *dir = Some("/picked".into());
            Ok(())
        })
        .expect("settled");
        asked.then(|| action.app_slot().and_then(|slot| slot.dir.clone()))
    };
    for line in ASKING {
        assert_eq!(
            picked(line, false, true),
            Some(Some("/picked".into())),
            "{line}"
        );
        assert_eq!(picked(line, true, true), None, "{line} --json");
        assert_eq!(picked(line, false, false), None, "{line} off a terminal");
    }
    for line in TOLD.into_iter().chain(UNASKED).chain(GIVEN) {
        assert_eq!(picked(line, false, true), None, "{line}");
    }
    // A --dir given is the app: nothing is asked.
    assert_eq!(picked("deploy --dir somewhere", false, true), None);
    assert_eq!(
        picked("secret put API_TOKEN --dir apps/bot", false, true),
        None
    );
}

/// `run` asks through what it is handed, only at a terminal erpc draws
/// on, and never under `--json`: there, the verb goes on and says there
/// is no app here, as it always has.
#[tokio::test]
async fn run_asks_for_the_app_only_where_a_person_can_answer() {
    fn asked(_: &mut Option<std::path::PathBuf>) -> Result<(), super::CliError> {
        Err(super::CliError::new(super::Code::Failed, "asked"))
    }
    let asking = |tty| super::Asking { tty, pick: asked };
    let check = || worker_action("erpc worker check");
    let was_asked =
        |outcome: &Outcome| matches!(outcome, Outcome::Error(e) if e.message == "asked");
    crate::cli::ui::force_drawn(true);
    assert!(was_asked(&super::run(false, check(), asking(true)).await));
    assert!(
        !was_asked(&super::run(true, check(), asking(true)).await),
        "--json"
    );
    assert!(
        !was_asked(&super::run(false, check(), asking(false)).await),
        "no terminal"
    );
    crate::cli::ui::force_drawn(false);
    assert!(
        !was_asked(&super::run(false, check(), asking(true)).await),
        "TERM=dumb"
    );
}

/// `api` and `trades` reach an environment kept in the ERPC account
/// with what the account says of it, as `logs` does: they go to the
/// sign-in (which a test never opens) rather than refuse it by name.
/// `rollback` still refuses it.
#[tokio::test]
async fn api_and_trades_go_to_the_account_for_an_environment_kept_there() {
    fn never(_: &mut Option<std::path::PathBuf>) -> Result<(), super::CliError> {
        panic!("nobody is asked for the app")
    }
    let app = tempfile::tempdir().expect("a directory");
    std::fs::write(
        app.path().join("erpc.toml"),
        "name = \"hello-world\"\nchain = \"solana\"\n[run]\nport = 3000\n\
             [env.default]\naccount = true\n",
    )
    .expect("erpc.toml");
    let dir = app.path().display().to_string();
    let error = |outcome: Outcome| match outcome {
        Outcome::Error(e) => e,
        _ => panic!("not refused"),
    };
    for line in [
        "api /",
        "api /api/trade/status -X POST",
        "trades",
        "trades --profit",
        "logs",
    ] {
        let action = worker_action(&format!("erpc worker {line} --dir {dir}"));
        let asking = super::Asking {
            tty: false,
            pick: never,
        };
        let e = error(super::run(true, action, asking).await);
        assert_eq!(e.code, super::Code::NotSignedIn, "{line}");
        assert!(!e.message.contains("does not work"), "{line}");
    }
    let action = worker_action(&format!("erpc worker rollback --yes --dir {dir}"));
    let asking = super::Asking {
        tty: false,
        pick: never,
    };
    let e = error(super::run(true, action, asking).await);
    assert!(e.message.contains("does not work on such an environment"));
    let hint = e.hint.unwrap_or_default();
    assert!(hint.contains("`api`, `trades`"));
}

/// Apps for the picker's tests: two with a name, one whose directory
/// is gone and one whose erpc.toml says no name, and a directory with
/// no erpc.toml at or above it to run from.
struct Known {
    root: tempfile::TempDir,
    bot: std::path::PathBuf,
    other: std::path::PathBuf,
    index: erpc_worker::index::Index,
}

fn known() -> Known {
    use erpc_worker::index::{Entry, Index};
    let root = tempfile::tempdir().expect("a temporary directory");
    let (bot, other) = (root.path().join("bot"), root.path().join("apps/other"));
    let (gone, nameless) = (root.path().join("gone"), root.path().join("nameless"));
    for (dir, text) in [
        (&bot, "name = \"hft-bot\"\n"),
        (&other, "name = \"other\"\n"),
        (&nameless, "[run\n"),
    ] {
        std::fs::create_dir_all(dir).expect("dir");
        std::fs::write(dir.join("erpc.toml"), text).expect("erpc.toml");
    }
    std::fs::create_dir_all(root.path().join("elsewhere")).expect("elsewhere");
    let entry = |name: &str, dir: &std::path::Path| Entry {
        name: name.into(),
        dir: dir.into(),
    };
    let index = Index {
        workers: vec![
            entry("hft-bot", &bot),
            entry("gone", &gone),
            entry("nameless", &nameless),
            entry("other", &other),
        ],
    };
    Known {
        root,
        bot,
        other,
        index,
    }
}

/// No app named and no erpc.toml here: the person picks one of the
/// apps this machine knows, each by its name and directory, and the
/// verb goes on with the directory picked, as with `--dir`, its hints
/// naming it.
#[test]
fn a_verb_given_no_app_where_there_is_none_goes_on_with_the_app_picked() {
    let k = known();
    let here = k.root.path().join("elsewhere");
    assert!(
        erpc_worker::manifest::locate(&here).is_none(),
        "no app at {here:?}"
    );
    let mut dir = None;
    let mut asked = None;
    super::pick_app_with(
        &mut dir,
        || Some(here.clone()),
        || Ok(k.index.clone()),
        |question, options| {
            asked = Some((question.to_owned(), options.to_vec()));
            Ok(1)
        },
    )
    .expect("picked");
    let (question, options) = asked.expect("asked");
    assert_eq!(
        question,
        "Which app? There is no erpc.toml in this directory or above it"
    );
    // The apps whose erpc.toml says a name, each with its directory,
    // in the list's order; one that is gone or says no name is not
    // offered.
    assert_eq!(
        options,
        [
            format!("hft-bot  {}", k.bot.display()),
            format!("other  {}", k.other.display()),
        ]
    );
    assert_eq!(dir.as_ref(), Some(&k.other));
    let picked = Dir { name: None, dir };
    assert_eq!(locate(&picked).expect("found"), k.other.join("erpc.toml"));
    assert_eq!(
        picked.scope(),
        format!(
            " --dir {}",
            super::shell_word(&k.other.display().to_string())
        )
    );
}

/// An erpc.toml at or above the current directory, or a current
/// directory that cannot be read: nothing is asked or read, and the
/// verb finds its app (or says there is none) as it always has.
#[test]
fn nothing_is_asked_when_the_app_is_given_or_found_here() {
    let k = known();
    let unread = || -> Result<erpc_worker::index::Index, super::CliError> {
        panic!("the list of apps was read")
    };
    let unasked =
        |_: &str, _: &[String]| -> Result<usize, String> { panic!("the person was asked") };
    let mut dir = None;
    let inside = k.bot.join("src");
    std::fs::create_dir_all(&inside).expect("src");
    super::pick_app_with(&mut dir, || Some(inside.clone()), unread, unasked)
        .expect("nothing to do");
    assert_eq!(dir, None);
    super::pick_app_with(&mut dir, || None, unread, unasked).expect("nothing to do");
    assert_eq!(dir, None);
}

/// With no app to pick, that is said plainly, with `erpc worker init`
/// first in the hint, and nothing is asked.
#[test]
fn with_no_app_to_pick_it_says_so_and_leads_with_init() {
    let k = known();
    let here = k.root.path().join("elsewhere");
    let unasked =
        |_: &str, _: &[String]| -> Result<usize, String> { panic!("the person was asked") };
    let none =
        super::picked(&erpc_worker::index::Index::default(), &here, unasked).expect_err("no app");
    assert_eq!(
        none.message,
        format!(
            "there is no erpc.toml in {} or above it, and erpc knows no app on this machine yet",
            here.display()
        )
    );
    assert!(
        none.hint
            .as_deref()
            .is_some_and(|h| h.starts_with("run `erpc worker init` to make an app")),
        "{:?}",
        none.hint
    );
    // Known, and none of them readable: not said as none known.
    let unreadable = erpc_worker::index::Index {
        workers: k
            .index
            .workers
            .iter()
            .filter(|e| e.name == "gone" || e.name == "nameless")
            .cloned()
            .collect(),
    };
    let e = super::picked(&unreadable, &here, unasked).expect_err("none readable");
    assert!(
        e.message.contains("none of the apps erpc knows"),
        "{}",
        e.message
    );
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| h.starts_with("run `erpc worker init` to make an app")),
        "{:?}",
        e.hint
    );
}

/// Esc at the picker: an error, and no app taken.
#[test]
fn a_cancelled_pick_takes_no_app() {
    let k = known();
    let here = k.root.path().join("elsewhere");
    let mut dir = None;
    let e = super::pick_app_with(
        &mut dir,
        || Some(here.clone()),
        || Ok(k.index.clone()),
        |_, _| Err("nothing was chosen".to_owned()),
    )
    .expect_err("cancelled");
    assert_eq!(e.message, "nothing was chosen");
    assert_eq!(dir, None);
}

const CLI_NAMED_SOURCES: &[(&str, &str)] = &[
    ("worker/mod.rs", include_str!("mod.rs")),
    ("worker/account.rs", include_str!("account.rs")),
    ("worker/backup.rs", include_str!("backup.rs")),
    ("worker/bench.rs", include_str!("bench.rs")),
    ("worker/build.rs", include_str!("build.rs")),
    ("worker/charges.rs", include_str!("charges.rs")),
    (
        "worker/delete_account.rs",
        include_str!("delete_account.rs"),
    ),
    ("worker/deploy.rs", include_str!("deploy.rs")),
    (
        "worker/deploy_account.rs",
        include_str!("deploy_account.rs"),
    ),
    ("worker/firewall.rs", include_str!("firewall.rs")),
    ("worker/first_deploy.rs", include_str!("first_deploy.rs")),
    ("worker/first_login.rs", include_str!("first_login.rs")),
    ("worker/import.rs", include_str!("import.rs")),
    ("worker/inventory.rs", include_str!("inventory.rs")),
    ("worker/keys.rs", include_str!("keys.rs")),
    ("worker/keystore.rs", include_str!("keystore.rs")),
    ("worker/line_start.rs", include_str!("line_start.rs")),
    ("worker/move_account.rs", include_str!("move_account.rs")),
    ("worker/remote.rs", include_str!("remote.rs")),
    ("worker/run.rs", include_str!("run.rs")),
    ("worker/running.rs", include_str!("running.rs")),
    ("worker/seal.rs", include_str!("seal.rs")),
    ("worker/seal_keys.rs", include_str!("seal_keys.rs")),
    ("worker/secrets.rs", include_str!("secrets.rs")),
    ("worker/secrets/setup.rs", include_str!("secrets/setup.rs")),
    (
        "worker/secrets/operations.rs",
        include_str!("secrets/operations.rs"),
    ),
    (
        "worker/secrets/lifecycle.rs",
        include_str!("secrets/lifecycle.rs"),
    ),
    ("worker/server.rs", include_str!("server.rs")),
    ("worker/server_end.rs", include_str!("server_end.rs")),
    ("worker/tips.rs", include_str!("tips.rs")),
    ("worker/vps.rs", include_str!("vps.rs")),
    ("worker/waf.rs", include_str!("waf.rs")),
    ("worker/action.rs", include_str!("action.rs")),
    ("worker/action_slot.rs", include_str!("action_slot.rs")),
    ("worker/check_cmd.rs", include_str!("check_cmd.rs")),
    ("worker/deploy/agent.rs", include_str!("deploy/agent.rs")),
    (
        "worker/deploy/lines_step.rs",
        include_str!("deploy/lines_step.rs"),
    ),
    (
        "worker/deploy/lines_udp.rs",
        include_str!("deploy/lines_udp.rs"),
    ),
    (
        "worker/deploy/missing_vps.rs",
        include_str!("deploy/missing_vps.rs"),
    ),
    (
        "worker/deploy/pipeline.rs",
        include_str!("deploy/pipeline.rs"),
    ),
    (
        "worker/deploy/pipeline_finish.rs",
        include_str!("deploy/pipeline_finish.rs"),
    ),
    (
        "worker/deploy/pipeline_provision.rs",
        include_str!("deploy/pipeline_provision.rs"),
    ),
    (
        "worker/deploy/preflight.rs",
        include_str!("deploy/preflight.rs"),
    ),
    (
        "worker/deploy/server_pick.rs",
        include_str!("deploy/server_pick.rs"),
    ),
    (
        "worker/deploy/starts_record.rs",
        include_str!("deploy/starts_record.rs"),
    ),
    (
        "worker/deploy/udp_preflight.rs",
        include_str!("deploy/udp_preflight.rs"),
    ),
    ("worker/deploy_args.rs", include_str!("deploy_args.rs")),
    ("worker/dispatch.rs", include_str!("dispatch.rs")),
    (
        "worker/dispatch_deploy.rs",
        include_str!("dispatch_deploy.rs"),
    ),
    ("worker/init_cmd.rs", include_str!("init_cmd.rs")),
    ("worker/init_repo.rs", include_str!("init_repo.rs")),
    ("worker/list_cmd.rs", include_str!("list_cmd.rs")),
    ("worker/locate.rs", include_str!("locate.rs")),
    (
        "worker/remote/access_issue.rs",
        include_str!("remote/access_issue.rs"),
    ),
    (
        "worker/remote/delete_cmd.rs",
        include_str!("remote/delete_cmd.rs"),
    ),
    (
        "worker/remote/delete_guards.rs",
        include_str!("remote/delete_guards.rs"),
    ),
    (
        "worker/remote/delete_prompts.rs",
        include_str!("remote/delete_prompts.rs"),
    ),
    (
        "worker/remote/host_sharing.rs",
        include_str!("remote/host_sharing.rs"),
    ),
    (
        "worker/remote/http_logs.rs",
        include_str!("remote/http_logs.rs"),
    ),
    (
        "worker/remote/lifecycle_cmd.rs",
        include_str!("remote/lifecycle_cmd.rs"),
    ),
    (
        "worker/remote/release_exec.rs",
        include_str!("remote/release_exec.rs"),
    ),
    (
        "worker/remote/release_types.rs",
        include_str!("remote/release_types.rs"),
    ),
    (
        "worker/remote/start_cmd.rs",
        include_str!("remote/start_cmd.rs"),
    ),
    (
        "worker/remote/status_cmd.rs",
        include_str!("remote/status_cmd.rs"),
    ),
    (
        "worker/remote/unlock_payload.rs",
        include_str!("remote/unlock_payload.rs"),
    ),
    ("worker/sub_actions.rs", include_str!("sub_actions.rs")),
    (
        "worker/vps/account_presence.rs",
        include_str!("vps/account_presence.rs"),
    ),
    (
        "worker/vps/api_client.rs",
        include_str!("vps/api_client.rs"),
    ),
    ("worker/vps/catalog.rs", include_str!("vps/catalog.rs")),
    ("worker/vps/confirm.rs", include_str!("vps/confirm.rs")),
    (
        "worker/vps/line_provision.rs",
        include_str!("vps/line_provision.rs"),
    ),
    ("worker/vps/line_wait.rs", include_str!("vps/line_wait.rs")),
    (
        "worker/vps/server_lifecycle.rs",
        include_str!("vps/server_lifecycle.rs"),
    ),
    (
        "worker/vps/shared_rpc.rs",
        include_str!("vps/shared_rpc.rs"),
    ),
    (
        "worker/vps/start_answer.rs",
        include_str!("vps/start_answer.rs"),
    ),
    (
        "worker/vps/start_record.rs",
        include_str!("vps/start_record.rs"),
    ),
    ("worker/vps/udp_query.rs", include_str!("vps/udp_query.rs")),
    ("worker/vps/udp_start.rs", include_str!("vps/udp_start.rs")),
    (
        "worker/account/env_view.rs",
        include_str!("account/env_view.rs"),
    ),
    (
        "worker/account/held_ssh.rs",
        include_str!("account/held_ssh.rs"),
    ),
    (
        "worker/account/oidc_exchange.rs",
        include_str!("account/oidc_exchange.rs"),
    ),
    (
        "worker/account/oidc_url.rs",
        include_str!("account/oidc_url.rs"),
    ),
    ("worker/account/pins.rs", include_str!("account/pins.rs")),
    (
        "worker/account/signed_account.rs",
        include_str!("account/signed_account.rs"),
    ),
    (
        "worker/account/signed_client.rs",
        include_str!("account/signed_client.rs"),
    ),
    (
        "worker/account/status_ops.rs",
        include_str!("account/status_ops.rs"),
    ),
    (
        "worker/account/trait_def.rs",
        include_str!("account/trait_def.rs"),
    ),
    (
        "worker/deploy_account/deploying.rs",
        include_str!("deploy_account/deploying.rs"),
    ),
    (
        "worker/deploy_account/deploying_writes.rs",
        include_str!("deploy_account/deploying_writes.rs"),
    ),
    (
        "worker/deploy_account/lines.rs",
        include_str!("deploy_account/lines.rs"),
    ),
    (
        "worker/deploy_account/rotate_prep.rs",
        include_str!("deploy_account/rotate_prep.rs"),
    ),
    (
        "worker/deploy_account/rotate_settle.rs",
        include_str!("deploy_account/rotate_settle.rs"),
    ),
    (
        "worker/firewall/account_cmds.rs",
        include_str!("firewall/account_cmds.rs"),
    ),
    (
        "worker/firewall/account_lists.rs",
        include_str!("firewall/account_lists.rs"),
    ),
    (
        "worker/firewall/account_put.rs",
        include_str!("firewall/account_put.rs"),
    ),
    (
        "worker/firewall/account_write.rs",
        include_str!("firewall/account_write.rs"),
    ),
    (
        "worker/firewall/decide.rs",
        include_str!("firewall/decide.rs"),
    ),
    (
        "worker/firewall/report.rs",
        include_str!("firewall/report.rs"),
    ),
    (
        "worker/firewall/sync_ops.rs",
        include_str!("firewall/sync_ops.rs"),
    ),
    (
        "worker/firewall/toml_cmds.rs",
        include_str!("firewall/toml_cmds.rs"),
    ),
    (
        "worker/firewall/toml_view.rs",
        include_str!("firewall/toml_view.rs"),
    ),
    ("worker/import/files.rs", include_str!("import/files.rs")),
    (
        "worker/import/manifest_out.rs",
        include_str!("import/manifest_out.rs"),
    ),
    ("worker/import/survey.rs", include_str!("import/survey.rs")),
    (
        "worker/import/write_report.rs",
        include_str!("import/write_report.rs"),
    ),
    (
        "worker/line_start/decide.rs",
        include_str!("line_start/decide.rs"),
    ),
    (
        "worker/line_start/deploy_lines.rs",
        include_str!("line_start/deploy_lines.rs"),
    ),
    (
        "worker/line_start/deploy_wait.rs",
        include_str!("line_start/deploy_wait.rs"),
    ),
    (
        "worker/line_start/owing.rs",
        include_str!("line_start/owing.rs"),
    ),
    (
        "worker/line_start/reach.rs",
        include_str!("line_start/reach.rs"),
    ),
    (
        "worker/line_start/send_step.rs",
        include_str!("line_start/send_step.rs"),
    ),
    (
        "worker/server/credit_check.rs",
        include_str!("server/credit_check.rs"),
    ),
    (
        "worker/server/pricing.rs",
        include_str!("server/pricing.rs"),
    ),
    (
        "worker/server/questions.rs",
        include_str!("server/questions.rs"),
    ),
    (
        "worker/server/records.rs",
        include_str!("server/records.rs"),
    ),
    (
        "worker/server/start_flow.rs",
        include_str!("server/start_flow.rs"),
    ),
    (
        "worker/backup/off_status.rs",
        include_str!("backup/off_status.rs"),
    ),
    ("worker/backup/on_cmd.rs", include_str!("backup/on_cmd.rs")),
    (
        "worker/backup/revocation.rs",
        include_str!("backup/revocation.rs"),
    ),
    (
        "worker/build/cargo_probe.rs",
        include_str!("build/cargo_probe.rs"),
    ),
    (
        "worker/build/prebuilt.rs",
        include_str!("build/prebuilt.rs"),
    ),
    (
        "worker/delete_account/agreed.rs",
        include_str!("delete_account/agreed.rs"),
    ),
    (
        "worker/delete_account/end_kept.rs",
        include_str!("delete_account/end_kept.rs"),
    ),
    (
        "worker/delete_account/run_flow.rs",
        include_str!("delete_account/run_flow.rs"),
    ),
    (
        "worker/first_deploy/owing_step.rs",
        include_str!("first_deploy/owing_step.rs"),
    ),
    (
        "worker/first_deploy/server_step.rs",
        include_str!("first_deploy/server_step.rs"),
    ),
    (
        "worker/first_deploy/sizing.rs",
        include_str!("first_deploy/sizing.rs"),
    ),
    (
        "worker/first_login/wait_write.rs",
        include_str!("first_login/wait_write.rs"),
    ),
    (
        "worker/keys/balance_rpc.rs",
        include_str!("keys/balance_rpc.rs"),
    ),
    ("worker/keys/list_rm.rs", include_str!("keys/list_rm.rs")),
    ("worker/keys/put_ops.rs", include_str!("keys/put_ops.rs")),
    ("worker/keys/send_cmd.rs", include_str!("keys/send_cmd.rs")),
    (
        "worker/keystore/commands.rs",
        include_str!("keystore/commands.rs"),
    ),
    (
        "worker/move_account/adopt_ops.rs",
        include_str!("move_account/adopt_ops.rs"),
    ),
    (
        "worker/move_account/pricing.rs",
        include_str!("move_account/pricing.rs"),
    ),
    (
        "worker/move_account/run_flow.rs",
        include_str!("move_account/run_flow.rs"),
    ),
    (
        "worker/run/check_stop.rs",
        include_str!("run/check_stop.rs"),
    ),
    (
        "worker/run/spawn_watch.rs",
        include_str!("run/spawn_watch.rs"),
    ),
    ("worker/seal/open_ops.rs", include_str!("seal/open_ops.rs")),
    (
        "worker/seal_keys/commands.rs",
        include_str!("seal_keys/commands.rs"),
    ),
    (
        "worker/seal_keys/list_ops.rs",
        include_str!("seal_keys/list_ops.rs"),
    ),
    (
        "worker/seal_keys/show_ops.rs",
        include_str!("seal_keys/show_ops.rs"),
    ),
    (
        "worker/seal_keys/trust_revoke.rs",
        include_str!("seal_keys/trust_revoke.rs"),
    ),
    (
        "worker/server_end/end_clear.rs",
        include_str!("server_end/end_clear.rs"),
    ),
    (
        "worker/server_end/run_flow.rs",
        include_str!("server_end/run_flow.rs"),
    ),
    ("worker/waf/settle.rs", include_str!("waf/settle.rs")),
    ("node/common.rs", include_str!("../node/common.rs")),
];

const LIB_NAMED_SOURCES: &[(&str, &str)] = &[
    (
        "erpc-worker/manifest/mod.rs",
        include_str!("../../../erpc-worker/src/manifest/mod.rs"),
    ),
    (
        "erpc-worker/manifest/build_run.rs",
        include_str!("../../../erpc-worker/src/manifest/build_run.rs"),
    ),
    (
        "erpc-worker/manifest/env_spec.rs",
        include_str!("../../../erpc-worker/src/manifest/env_spec.rs"),
    ),
    (
        "erpc-worker/manifest/line_spec.rs",
        include_str!("../../../erpc-worker/src/manifest/line_spec.rs"),
    ),
    (
        "erpc-worker/manifest/param_scan.rs",
        include_str!("../../../erpc-worker/src/manifest/param_scan.rs"),
    ),
    (
        "erpc-worker/manifest/policy.rs",
        include_str!("../../../erpc-worker/src/manifest/policy.rs"),
    ),
    (
        "erpc-worker/manifest/refs.rs",
        include_str!("../../../erpc-worker/src/manifest/refs.rs"),
    ),
    (
        "erpc-worker/manifest/token_scan.rs",
        include_str!("../../../erpc-worker/src/manifest/token_scan.rs"),
    ),
    (
        "erpc-worker/manifest/validate.rs",
        include_str!("../../../erpc-worker/src/manifest/validate.rs"),
    ),
    (
        "erpc-worker/manifest/validate_env.rs",
        include_str!("../../../erpc-worker/src/manifest/validate_env.rs"),
    ),
    (
        "erpc-worker/manifest/value_scan.rs",
        include_str!("../../../erpc-worker/src/manifest/value_scan.rs"),
    ),
    (
        "erpc-worker/manifest/waf_spec.rs",
        include_str!("../../../erpc-worker/src/manifest/waf_spec.rs"),
    ),
    (
        "erpc-worker/edit.rs",
        include_str!("../../../erpc-worker/src/edit.rs"),
    ),
    (
        "erpc-worker/inventory.rs",
        include_str!("../../../erpc-worker/src/inventory.rs"),
    ),
    (
        "erpc-worker/release.rs",
        include_str!("../../../erpc-worker/src/release.rs"),
    ),
    (
        "erpc-worker/template.rs",
        include_str!("../../../erpc-worker/src/template.rs"),
    ),
    (
        "erpc-worker/bench.rs",
        include_str!("../../../erpc-worker/src/bench.rs"),
    ),
    (
        "erpc-worker/index.rs",
        include_str!("../../../erpc-worker/src/index.rs"),
    ),
];

/// Every `erpc worker …` a hint names, in the worker's sources outside
/// comments and tests, with Rust's line continuations joined.
fn named_sources() -> Vec<(&'static str, &'static str)> {
    CLI_NAMED_SOURCES
        .iter()
        .chain(LIB_NAMED_SOURCES)
        .copied()
        .collect()
}

/// The English catalogs of the worker's words, where a hint's command
/// is once its words are translated: its scope a placeholder named as
/// the source binds it (`{scope}`, `{dir_scope}`).
fn named_catalogs() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales/en");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("locales/en").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let toml = entry.path().extension().is_some_and(|e| e == "toml");
        if name.starts_with("worker") && toml {
            let text = std::fs::read_to_string(entry.path()).expect("catalog");
            out.push((format!("en/{name}"), text));
        }
    }
    out
}

fn named_commands() -> Vec<(String, char, String)> {
    let mut found = Vec::new();
    let sources = named_sources()
        .into_iter()
        .map(|(file, source)| (file.to_owned(), source.to_owned(), "//"));
    let catalogs = named_catalogs()
        .into_iter()
        .map(|(file, text)| (file, text, "#"));
    for (file, source, comment) in sources.chain(catalogs) {
        let code = source
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or(&source);
        let mut joined = String::new();
        let mut continued = false;
        for line in code.lines() {
            // A continued string goes on after the next line's indent.
            let line = if continued { line.trim_start() } else { line };
            if line.trim_start().starts_with(comment) {
                continued = false;
                joined.push('\n');
                continue;
            }
            if let Some(head) = line.strip_suffix('\\') {
                joined.push_str(head);
                continued = true;
            } else {
                joined.push_str(line);
                joined.push('\n');
                continued = false;
            }
        }
        // In backticks, in prose; or a string of its own (a next step).
        for quote in ['`', '"'] {
            let mut rest = joined.as_str();
            let start = format!("{quote}erpc worker ");
            while let Some(at) = rest.find(&start) {
                let after = &rest[at + 1..];
                let end = after.find(quote).unwrap_or(after.len());
                found.push((file.clone(), quote, after[..end].to_owned()));
                rest = &after[end..];
            }
        }
    }
    found
}

/// The `erpc worker` verbs that act on one environment, the ones that
/// act on an app as a whole, and the ones about no one app.
const ENV_VERBS: [&str; 16] = [
    "deploy", "delete", "logs", "rollback", "firewall", "status", "start", "stop", "restart",
    "releases", "bench", "backup", "api", "trades", "move", "server",
];
const DIR_VERBS: [&str; 5] = ["check", "key", "secret", "run", "build"];
const NO_APP_VERBS: [&str; 4] = ["init", "import", "list", "seal"];
/// The verbs under `secret` that act on this machine's keystore, not
/// on an app: they take no `--dir`.
const MACHINE_VERBS: [&str; 2] = ["secret unlock", "secret lock"];

#[test]
fn every_command_a_hint_names_is_scoped_to_its_app() {
    // Followed as printed, a hint acts on the app and environment it
    // was printed for, never on [env.default] or the app in the
    // current directory. An environment's command carries App::scope()
    // (bound as `scope`), an app's carries Dir::scope() (`dir_scope`),
    // and one about no app carries neither.
    let commands = named_commands();
    assert!(
        commands.len() > 30,
        "the scan finds the hints: {commands:?}"
    );
    let wrong: Vec<_> = commands
        .iter()
        .filter(|(_, quote, c)| {
            let verb = c
                .trim_start_matches("erpc worker ")
                .split([' ', '{'])
                .next()
                .unwrap_or_default();
            let (env, dir) = (c.contains("{scope}"), c.contains("{dir_scope}"));
            let of_the_machine = MACHINE_VERBS
                .iter()
                .any(|m| c.trim_start_matches("erpc worker ") == *m);
            if of_the_machine {
                env || dir
            } else if ENV_VERBS.contains(&verb) {
                !env || dir
            } else if DIR_VERBS.contains(&verb) {
                env || !dir
            } else if NO_APP_VERBS.contains(&verb) {
                env || dir
            } else {
                // In backticks, a verb this test does not know: say
                // which kind it is. A string of its own that starts
                // with no verb is a title or prose (`erpc worker {app}
                // {env}`), not a command.
                *quote == '`'
            }
        })
        .collect();
    assert!(wrong.is_empty(), "hints with the wrong scope: {wrong:#?}");
}

#[test]
fn check_warns_of_what_this_machines_keystore_does_not_hold() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _kept = set_up(&desk);
    crate::worker::keystore::write(
        "erpc-worker",
        "bot.API_TOKEN",
        erpc_auth::store::keystore::Kind::Secret,
        "tok-1",
        true,
    )
    .expect("kept");
    desk.lock();
    desk.terminal.set(false);
    let m = erpc_worker::manifest::Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n[secrets]\n\
             API_TOKEN = \"keystore:erpc-worker/bot.API_TOKEN\"\n\
             X_TOKEN = \"keystore:erpc-worker/bot.X_TOKEN\"\n\
             Y_TOKEN = \"keychain:erpc-worker/bot.Y_TOKEN\"\n\
             [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n",
    )
    .expect("manifest");
    // What is here is not warned about; what is not is named, the key
    // too. Looked for, never read: locked, with nobody to ask.
    let warnings = super::keystore_warnings(&m);
    assert_eq!(warnings.len(), 2, "{warnings:#?}");
    assert!(
        warnings[0].starts_with(
            "secrets.X_TOKEN is keystore:erpc-worker/bot.X_TOKEN, which this machine's \
                 keystore does not hold"
        ),
        "{warnings:#?}"
    );
    assert!(
        warnings[1].starts_with("wallet.source is keystore:erpc-worker/bot.wallet"),
        "{warnings:#?}"
    );
    assert_eq!(desk.asked(), 2);
}

#[test]
fn every_worker_source_is_scanned() {
    let scanned: Vec<&str> = named_sources().iter().map(|(name, _)| *name).collect();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // Moved here from beside the worker's sources, whose names they did
    // not share, and never scanned: an ELF reader and two test files.
    let unscanned = [
        "worker/elf.rs",
        "worker/udp_line_tests.rs",
        "worker/user_api_stub.rs",
        "worker/build/tests.rs",
        "worker/delete_account/tests.rs",
        "worker/first_deploy/tests.rs",
        "worker/first_login/tests.rs",
        "worker/keys/send_tests.rs",
        "worker/keys/tests.rs",
        "worker/keystore/fake.rs",
        "worker/keystore/tests.rs",
        "worker/move_account/tests.rs",
        "worker/run/tests.rs",
        "worker/seal/tests.rs",
        "worker/seal_keys/tests.rs",
        "worker/server_end/tests.rs",
        "worker/waf/tests.rs",
        "worker/account/stand_in.rs",
        "worker/account/tests.rs",
        "worker/deploy_account/tests.rs",
        "worker/firewall/recorded.rs",
        "worker/firewall/tests.rs",
        "worker/import/tests.rs",
        "worker/line_start/tests.rs",
        "worker/server/tests.rs",
        "worker/deploy/tests.rs",
        "worker/remote/an_environment_kept_in_the_account.rs",
        "worker/remote/held_tests.rs",
        "worker/remote/tests.rs",
        "worker/tests.rs",
        "worker/vps/tests.rs",
    ];
    for name in unscanned {
        assert!(src.join(name).is_file(), "{name} is listed but not there");
    }
    // Every file under worker/, a submodule's own directory included.
    let mut dirs = vec![src.join("worker")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("a directory under src/worker") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let name = path.strip_prefix(&src).expect("under src");
                let name = name.to_string_lossy().replace('\\', "/");
                assert!(
                    scanned.contains(&name.as_str()) || unscanned.contains(&name.as_str()),
                    "{name} is not scanned for hints"
                );
            }
        }
    }
    // The worker's sources lived here before worker/; one added here
    // again would not be scanned.
    for entry in std::fs::read_dir(&src).expect("src") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        let rust = entry.path().extension().is_some_and(|e| e == "rs");
        assert!(
            !(name.starts_with("worker") && rust),
            "{name} is a worker source outside worker/, and is not scanned for hints"
        );
    }
    let lib = src.join("../../erpc-worker/src");
    let skipped = [
        "erpc-worker/lib.rs",
        "erpc-worker/net.rs",
        "erpc-worker/manifest/tests.rs",
        "erpc-worker/server/mod.rs",
        "erpc-worker/server/backup.rs",
        "erpc-worker/server/opening.rs",
        "erpc-worker/server/protocol.rs",
        "erpc-worker/server/tests.rs",
        "erpc-worker/waf/mod.rs",
        "erpc-worker/waf/stats.rs",
        "erpc-worker/waf/tests.rs",
        "erpc-worker/waf/validate.rs",
    ];
    for name in skipped {
        let rel = name.trim_start_matches("erpc-worker/");
        assert!(lib.join(rel).is_file(), "{name} is listed but not there");
    }
    let mut dirs = vec![lib.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("erpc-worker/src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path.strip_prefix(&lib).expect("under erpc-worker/src");
                let name = format!("erpc-worker/{}", rel.to_string_lossy().replace('\\', "/"));
                assert!(
                    scanned.contains(&name.as_str()) || skipped.contains(&name.as_str()),
                    "{name} is not scanned for hints"
                );
            }
        }
    }
}

#[test]
fn each_scope_parses_for_the_verbs_it_is_for() {
    // The scopes as hints render them, through erpc's own parser: an
    // environment's command takes App::scope(), an app's Dir::scope()
    // (and not --env), init neither.
    let parses = |line: &str| {
        let words = line.split_whitespace();
        <crate::Cli as clap::Parser>::try_parse_from(words).is_ok()
    };
    let app = App {
        dir: Dir {
            name: None,
            dir: Some("apps/bot".into()),
        },
        env: "staging".to_owned(),
    };
    let here = super::manifest_scope(std::path::Path::new("erpc.toml"));
    assert_eq!(here, " --dir .");
    let up = super::manifest_scope(std::path::Path::new("../erpc.toml"));
    for verb in [
        "deploy",
        "deploy --server 100001",
        "deploy --new-server",
        // The names these had before still parse.
        "deploy --vps 100001",
        "deploy --new-vps",
        "delete --release-server --forget --forget-line 100002",
        "logs",
        "logs --waf",
        "rollback",
        "firewall sync",
        "firewall list",
        "firewall allow --to app 0.0.0.0/0",
        "status",
        "start",
        "stop",
        "restart",
        "releases",
        "bench",
    ] {
        let line = format!("erpc worker {verb}{}", app.scope());
        assert!(parses(&line), "{line}");
    }
    for verb in [
        "check",
        "key new",
        "key show",
        "secret put NAME",
        "run",
        "build",
    ] {
        for scope in [app.dir.scope(), here.clone(), up.clone()] {
            let line = format!("erpc worker {verb}{scope}");
            assert!(parses(&line), "{line}");
        }
        // check takes --env too, to require an environment; the rest
        // are the app's as a whole.
        let with_env = format!("erpc worker {verb}{}", app.scope());
        assert_eq!(parses(&with_env), verb == "check", "{with_env}");
    }
    assert!(parses("erpc worker init"));
    assert!(!parses(&format!("erpc worker init{}", app.dir.scope())));
    assert!(parses("erpc worker list"));
}

#[test]
fn the_server_flags_and_their_old_names_do_the_same() {
    let parse = |line: &str| <crate::Cli as clap::Parser>::try_parse_from(line.split_whitespace());
    let deploy = |line: &str| {
        let cli = parse(line).expect("parses");
        let Some(crate::Command::Worker { action }) = cli.command else {
            panic!("a worker command");
        };
        let super::Action::Deploy(super::DeployArgs { vps, new_vps, .. }) = *action else {
            panic!("a deploy");
        };
        (vps, new_vps)
    };
    for flag in ["--server", "--vps"] {
        assert_eq!(
            deploy(&format!("erpc worker deploy {flag} 100001")),
            (Some(100_001), false),
            "{flag}"
        );
    }
    for flag in ["--new-server", "--new-vps"] {
        assert_eq!(
            deploy(&format!("erpc worker deploy {flag}")),
            (None, true),
            "{flag}"
        );
    }
    // Whichever name is used, the same conflicts hold.
    for line in [
        "--server 1 --host 203.0.113.10",
        "--vps 1 --host 203.0.113.10",
        "--new-server --host 203.0.113.10",
        "--new-vps --host 203.0.113.10",
        "--new-server --server 1",
        "--new-vps --vps 1",
        "--new-vps --server 1",
        "--vps 1 --server 2",
    ] {
        assert!(
            parse(&format!("erpc worker deploy {line}")).is_err(),
            "{line}"
        );
    }
}

#[test]
fn a_udp_line_is_asked_for_with_its_plan_port_and_region() {
    let parse = |line: &str| <crate::Cli as clap::Parser>::try_parse_from(line.split_whitespace());
    let cli =
        parse("erpc worker deploy --udp --udp-plan prod_x --udp-port 20000 --udp-region tokyo")
            .expect("parses");
    let Some(crate::Command::Worker { action }) = cli.command else {
        panic!("a worker command");
    };
    let super::Action::Deploy(super::DeployArgs {
        udp,
        udp_plan,
        udp_port,
        udp_region,
        udp_any_source,
        ..
    }) = *action
    else {
        panic!("a deploy");
    };
    assert!(udp);
    assert_eq!(udp_plan.as_deref(), Some("prod_x"));
    assert_eq!(udp_port, Some(20000));
    assert_eq!(udp_region.as_deref(), Some("tokyo"));
    // Opening the port to any address is asked for, never the default.
    assert!(!udp_any_source);
    let any = parse("erpc worker deploy --udp --udp-any-source").expect("parses");
    assert!(matches!(
        any.command,
        Some(crate::Command::Worker { action })
            if matches!(*action, super::Action::Deploy(super::DeployArgs { udp_any_source: true, .. }))
    ));
    // These say how the line is started: without --udp they mean
    // nothing, and are refused.
    for flags in [
        "--udp-port 20000",
        "--udp-plan prod_x",
        "--udp-region tokyo",
        "--udp-any-source",
    ] {
        assert!(
            parse(&format!("erpc worker deploy {flags}")).is_err(),
            "{flags}"
        );
    }
    assert!(parse("erpc worker deploy --udp").is_ok());
    // A port the worker can bind: its unit has no capability for one
    // below 1024, so such a line would be charged and receive nothing.
    for low in ["0", "22", "1023"] {
        assert!(
            parse(&format!("erpc worker deploy --udp --udp-port {low}")).is_err(),
            "{low}"
        );
    }
    assert!(parse("erpc worker deploy --udp --udp-port 1024").is_ok());
    assert!(parse("erpc worker run --udp").is_err());
}

/// `erpc worker secret put`'s value comes from one place: the flags
/// name the account or erpc itself, neither names the person, and both
/// together are a usage error (exit 2) before anything is read.
#[test]
fn secret_put_takes_its_value_from_one_place() {
    use crate::worker::keys::Value;
    let parsed = |flags: &str| {
        let line = format!("erpc worker secret put API_TOKEN {flags}");
        <crate::Cli as clap::Parser>::try_parse_from(line.split_whitespace()).map(|cli| {
            match cli.command {
                Some(crate::Command::Worker { action }) => match *action {
                    super::Action::Secret {
                        action: super::SecretAction::Put { value, .. },
                    } => value.value(),
                    other => panic!("not secret put: {other:?}"),
                },
                _ => panic!("not a worker command"),
            }
        })
    };
    assert_eq!(parsed("").ok(), Some(Value::Typed));
    assert_eq!(parsed("--replace --dir apps/bot").ok(), Some(Value::Typed));
    assert_eq!(parsed("--generate").ok(), Some(Value::Generated));
    assert_eq!(parsed("--generate --replace").ok(), Some(Value::Generated));
    assert_eq!(parsed("--from-account").ok(), Some(Value::Account));
    assert_eq!(
        parsed("--from-account --store keystore").ok(),
        Some(Value::Account)
    );
    for both in [
        "--generate --from-account",
        "--from-account --generate",
        "--from-account --replace --generate",
    ] {
        let e = parsed(both).expect_err("both flags");
        assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict, "{both}");
        assert_eq!(e.exit_code(), 2, "{both}");
        assert!(e.to_string().contains("cannot be used with"), "{e}");
    }
}

fn request(template: Option<&str>) -> super::InitRequest<'_> {
    super::InitRequest {
        chain: super::Chain::Solana,
        template,
        name: None,
        into: None,
        git: false,
        ask: false,
    }
}

#[test]
fn what_to_make_is_named_by_a_choice_or_a_template() {
    use super::choose;
    let made = |asked: Option<&str>| {
        choose(&request(asked)).map(|(template, name)| (template.tag(), name))
    };
    let pumpfun = "solana/pumpfun@1".to_owned();
    // A choice, in any case: its template, and its own name.
    assert_eq!(made(Some("hft")).ok(), Some((pumpfun.clone(), "hft-bot")));
    assert_eq!(made(Some("HFT")).ok(), Some((pumpfun.clone(), "hft-bot")));
    assert_eq!(
        made(Some("Pumpfun-Bot")).ok(),
        Some((pumpfun.clone(), "pumpfun-bot"))
    );
    // A template id: the template's own name.
    assert_eq!(
        made(Some("pumpfun")).ok(),
        Some((pumpfun.clone(), "pumpfun-bot"))
    );
    assert_eq!(
        made(Some("solana/pumpfun")).ok(),
        Some((pumpfun, "pumpfun-bot"))
    );
    // The one to start from, under its choice's name or its id.
    let hello = "solana/hello@1".to_owned();
    assert_eq!(
        made(Some("HelloWorld")).ok(),
        Some((hello.clone(), "hello-world"))
    );
    assert_eq!(
        made(Some("hello")).ok(),
        Some((hello.clone(), "hello-world"))
    );
    // Nobody to ask and nothing named: the one to start from.
    assert_eq!(made(None).ok(), Some((hello, "hello-world")));
    // Coming soon, and nothing: a usage error that says which.
    let soon = made(Some("stablecoin")).expect_err("coming soon");
    assert_eq!(soon.code, super::Code::Usage);
    assert!(soon.message.contains("coming soon"), "{}", soon.message);
    let unknown = made(Some("nothing")).expect_err("unknown");
    assert_eq!(unknown.code, super::Code::Usage);
    assert!(
        unknown.message.contains("HelloWorld or HFT or pumpfun-bot"),
        "{}",
        unknown.message
    );
}

#[test]
fn check_names_a_key_only_to_an_app_that_trades() {
    use erpc_worker::template;
    let rendered = |id: &str| {
        let files = template::find(super::Chain::Solana, id)
            .expect("template")
            .render("my-app")
            .expect("renders");
        let (_, text) = files
            .into_iter()
            .find(|(p, _)| p.as_os_str() == "erpc.toml")
            .expect("erpc.toml");
        super::Manifest::parse(&String::from_utf8(text).expect("utf8")).expect("valid")
    };
    let path = std::path::Path::new("/apps/my-app/erpc.toml");
    // The bot is told how to make its key; the hello app, which needs
    // none, is not, and neither is an app made by hand.
    let bot = rendered("pumpfun");
    assert!(super::lacks_its_key(&bot));
    assert!(super::describe(path, &bot, &[]).contains("erpc worker key new"));
    let hello = rendered("hello");
    assert!(!super::lacks_its_key(&hello));
    assert!(!super::describe(path, &hello, &[]).contains("key new"));
    let by_hand = super::Manifest::parse("name = \"mine\"\nchain = \"solana\"\n").expect("valid");
    assert!(!super::lacks_its_key(&by_hand));
}

#[test]
fn the_next_steps_ask_for_a_key_only_of_an_app_that_trades() {
    use super::next_steps;
    use erpc_worker::template;
    let root = std::env::temp_dir().join(format!("erpc-w-next-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");
    let steps = |id: &str, name: &str| {
        let made = template::find(super::Chain::Solana, id).expect("template");
        let dest = root.join(name);
        made.write(name, &dest).expect("writes");
        next_steps(&dest, &format!(" {name}"), &format!(" --dir {name}"), &made)
    };
    // Nothing to set up: check, run, deploy.
    let hello = steps("hello", "my-api");
    assert_eq!(
        hello[1..],
        [
            "erpc worker check my-api",
            "erpc worker run my-api",
            "erpc worker deploy my-api"
        ],
        "{hello:?}"
    );
    // A bot: its key and its settings first, and the line it needs on
    // the run and the deploy alike.
    let bot = steps("pumpfun", "my-bot");
    assert_eq!(bot[1], "erpc worker key new my-bot", "{bot:?}");
    // `secret put` takes the app by --dir: its own argument comes
    // first. Neither value has to be typed: the bot's own token is
    // made, and the RPC key is the account's.
    assert_eq!(
        bot[2..4],
        [
            "erpc worker secret put API_TOKEN --generate --dir my-bot",
            "erpc worker secret put ERPC_API_KEY --from-account --dir my-bot"
        ],
        "{bot:?}"
    );
    for step in &bot {
        let words: Vec<String> = std::iter::once("erpc".to_owned())
            .chain(step.split_whitespace().skip(1).map(ToOwned::to_owned))
            .collect();
        if step.starts_with("erpc ") && !step.contains('<') {
            assert!(
                <crate::Cli as clap::Parser>::try_parse_from(&words).is_ok(),
                "`{step}` does not parse"
            );
        }
    }
    assert_eq!(
        bot[bot.len() - 2..],
        [
            "erpc worker run my-bot --grpc --ip <IPV4>",
            "erpc worker deploy my-bot --grpc"
        ],
        "{bot:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The flag a hint names for a secret is the one `init` named when it
/// made the app: the template's, found again from what erpc.toml says
/// the app was made from.
#[test]
fn a_hint_keeps_a_secret_with_the_flag_the_apps_template_names() {
    use super::{Manifest, secret_flag};
    use erpc_worker::template;
    let app = |template: &str| {
        Manifest::parse(&format!("name = \"bot\"\nchain = \"solana\"\n{template}")).expect("valid")
    };
    let bot = app("template = \"solana/pumpfun@1\"\n");
    assert_eq!(secret_flag(&bot, "API_TOKEN"), " --generate");
    assert_eq!(secret_flag(&bot, "ERPC_API_KEY"), " --from-account");
    // A secret the operator has to give is typed.
    assert_eq!(secret_flag(&bot, "X_TOKEN"), "");
    // A template with no token of its own: only the account's key
    // need not be typed.
    let hello = app("template = \"solana/hello@1\"\n");
    assert_eq!(secret_flag(&hello, "API_TOKEN"), "");
    assert_eq!(secret_flag(&hello, "ERPC_API_KEY"), " --from-account");
    // An app made by hand, or from a template this erpc does not
    // carry: nothing is known of its settings, so each is typed.
    for by_hand in [app(""), app("template = \"solana/nope@1\"\n")] {
        for setting in ["API_TOKEN", "ERPC_API_KEY"] {
            assert_eq!(secret_flag(&by_hand, setting), "", "{:?}", by_hand.template);
        }
    }
    // For every template, the choice `init`'s next steps make.
    for made_from in template::ALL {
        let m = app(&format!("template = \"{}\"\n", made_from.tag()));
        for setting in ["API_TOKEN", "ERPC_API_KEY", "X_TOKEN"] {
            assert_eq!(secret_flag(&m, setting), made_from.secret_flag(setting));
        }
    }
}

#[test]
fn only_a_person_picking_gets_a_numbered_name() {
    use super::app_name;
    let into = std::env::temp_dir().join(format!("erpc-w-names-{}", std::process::id()));
    std::fs::create_dir_all(into.join("hft-bot")).expect("dirs");
    let mut req = request(None);
    req.into = Some(&into);
    // A script: the choice's own name, which then fails as taken.
    let (name, _) = app_name(&req, "hft-bot").expect("named");
    assert_eq!(name, "hft-bot");
    // A person at the picker: the next free one.
    req.ask = true;
    let (name, dest) = app_name(&req, "hft-bot").expect("named");
    assert_eq!(name, "hft-bot-2");
    assert_eq!(dest, into.join("hft-bot-2"));
    // --name is kept as given, taken or not.
    req.name = Some("hft-bot");
    assert_eq!(app_name(&req, "hft-bot").expect("named").0, "hft-bot");
    let _ = std::fs::remove_dir_all(&into);
}

#[test]
fn a_name_taken_by_a_directory_gets_the_next_number() {
    use super::free_name;
    assert_eq!(free_name("hft-bot", |_| false), "hft-bot");
    let taken = ["hft-bot", "hft-bot-2"];
    assert_eq!(free_name("hft-bot", |n| taken.contains(&n)), "hft-bot-3");
    // All taken: the plain name, which then fails as taken.
    assert_eq!(free_name("hft-bot", |_| true), "hft-bot");
}

#[test]
fn a_hint_names_the_environment_and_directory_it_is_for() {
    let app = |dir: Option<&str>, env: &str| App {
        dir: Dir {
            name: None,
            dir: dir.map(Into::into),
        },
        env: env.to_owned(),
    };
    assert_eq!(app(None, "default").scope(), " --env default");
    assert_eq!(
        app(Some("apps/bot"), "staging").scope(),
        " --env staging --dir apps/bot"
    );
    // A path a shell would split or expand is quoted, as it reads back.
    assert_eq!(
        app(Some("my app/it's"), "prod").scope(),
        " --env prod --dir 'my app/it'\\''s'"
    );
    assert_eq!(
        app(Some("$HOME"), "prod").scope(),
        " --env prod --dir '$HOME'"
    );
}

fn app_dir(tag: &str, manifest: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("erpc-w-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(root.join("src")).expect("dirs");
    std::fs::write(root.join("erpc.toml"), manifest).expect("write");
    root
}

#[test]
fn the_manifest_is_found_from_inside_the_app() {
    let root = app_dir("find", "name = \"bot\"\nchain = \"solana\"\n");
    let dir = Dir {
        name: None,
        dir: Some(root.join("src")),
    };
    assert_eq!(locate(&dir).expect("found"), root.join("erpc.toml"));
    let file = Dir {
        name: None,
        dir: Some(root.join("erpc.toml")),
    };
    assert_eq!(locate(&file).expect("found"), root.join("erpc.toml"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn check_reports_problems_as_a_finding_not_a_failure() {
    let root = app_dir("bad", "name = \"Bot\"\nchain = \"solana\"\n");
    let dir = Dir {
        name: None,
        dir: Some(root.clone()),
    };
    assert!(matches!(check(false, &dir, None), Outcome::Problems(r) if r.contains("name `Bot`")));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn check_requires_the_environment_asked_for() {
    let root = app_dir("env", "name = \"bot\"\nchain = \"solana\"\n");
    let dir = Dir {
        name: None,
        dir: Some(root.clone()),
    };
    assert!(matches!(check(false, &dir, None), Outcome::Done(_)));
    assert!(matches!(
        check(false, &dir, Some("prod")),
        Outcome::Problems(_)
    ));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn check_names_an_erpc_server_on_record_an_erpc_worker() {
    crate::cli::ui::force_drawn(false);
    let root = app_dir(
        "kind",
        "name = \"bot\"\nchain = \"solana\"\n[env.prod]\nhost = \"203.0.113.10\"\n\
             resource = { kind = \"vps\", id = \"100001\", region = \"amsterdam\", hourly = true }\n",
    );
    let Outcome::Done(report) = check(false, &Dir::at(&root), None) else {
        panic!("a report");
    };
    assert!(report.contains("[ERPC Worker amsterdam"), "{report}");
    assert!(!report.contains("vps"), "{report}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn check_says_what_the_waf_will_do_and_what_is_wrong_with_it() {
    crate::cli::ui::force_drawn(false);
    let app = "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n";
    let root = app_dir("waf", &format!("{app}[waf]\nport = 8080\n"));
    let Outcome::Done(report) = check(false, &Dir::at(&root), None) else {
        panic!("a report");
    };
    assert!(
        report.contains("\n  waf       port 8080, in front of the app on 127.0.0.1:3000: "),
        "{report}"
    );
    assert!(
        report.contains("\n            per address: 50 requests a second (burst 100), "),
        "{report}"
    );
    let _ = std::fs::remove_dir_all(root);
    // An app without the table is told nothing of one.
    let root = app_dir("plain", app);
    let Outcome::Done(report) = check(false, &Dir::at(&root), None) else {
        panic!("a report");
    };
    assert!(!report.contains("\n  waf "), "{report}");
    let _ = std::fs::remove_dir_all(root);
    // What is wrong with the table is a finding that names its key.
    let root = app_dir(
        "waf-bad",
        &format!("{app}[waf]\nport = 80\nrate = {{ per_second = 0, burst = 1 }}\n"),
    );
    let Outcome::Problems(report) = check(false, &Dir::at(&root), None) else {
        panic!("a finding");
    };
    assert!(report.contains("waf.port 80 is below 1024"), "{report}");
    assert!(report.contains("waf.rate.per_second is 0"), "{report}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn check_says_its_findings_in_the_language_of_the_run() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    crate::cli::ui::force_drawn(false);
    let root = app_dir("lang", "name = \"Bot\"\nchain = \"solana\"\n");
    let dir = Dir::at(&root);
    let said = |lang| match speaking(lang, || check(false, &dir, None)) {
        Outcome::Problems(r) => r,
        _ => panic!("a finding"),
    };
    // erpc's own words follow the run; the manifest's problem, from
    // erpc-worker, stays as it is.
    let ja = said(Lang::Ja);
    assert!(ja.contains("問題が 1 件あります"), "{ja}");
    assert!(ja.contains("name `Bot`"), "{ja}");
    let ru = said(Lang::Ru);
    assert!(ru.contains(": 1 проблема"), "{ru}");
    assert!(said(Lang::En).contains(": 1 problem\n"));
    let _ = std::fs::remove_dir_all(root);
}

/// What a deploy would find only after it bought a server: `check`
/// reads the binary `build.prebuilt` names, and says what it is.
#[test]
fn check_warns_of_a_prebuilt_binary_no_server_can_run() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    crate::cli::ui::force_drawn(false);
    let root = app_dir(
        "prebuilt",
        "name = \"bot\"\nchain = \"solana\"\n[build]\nprebuilt = \"dist/bot\"\n",
    );
    std::fs::create_dir_all(root.join("dist")).expect("dist");
    let dir = Dir::at(&root);
    let said = || match speaking(Lang::En, || check(false, &dir, None)) {
        Outcome::Done(said) => said,
        _ => panic!("a warning, not a finding"),
    };
    let absent = said();
    assert!(
        absent.contains("before a deploy from this machine: build.prebuilt names dist/bot"),
        "{absent}"
    );
    for (bytes, why) in [
        (&b"#!/bin/sh\nexec python3 bot.py\n"[..], "it is a script"),
        (
            &[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1][..],
            "it is a macOS binary",
        ),
        (&b"just some text"[..], "it is not a Linux (ELF) binary"),
    ] {
        std::fs::write(root.join("dist/bot"), bytes).expect("a file");
        let said = said();
        let warned = said
            .lines()
            .find(|line| line.contains("before a deploy from this machine"))
            .unwrap_or_else(|| panic!("no warning: {said}"));
        assert!(warned.contains("cannot run on a server"), "{said}");
        assert!(warned.contains(why), "{said}");
    }
    // What it is, is said in the language of the run.
    let Outcome::Done(ja) = speaking(Lang::Ja, || check(false, &dir, None)) else {
        panic!("a warning, not a finding");
    };
    assert!(ja.contains("Linux（ELF）のバイナリではありません"), "{ja}");
    // A program for the servers' machine is not warned of.
    let program = {
        use crate::worker::elf::fixture::{GLIBC_X86_64, X86_64, linked};
        linked(X86_64, GLIBC_X86_64, b"\0GLIBC_2.31\0")
    };
    std::fs::write(root.join("dist/bot"), program).expect("a binary");
    let said = said();
    assert!(!said.contains("build.prebuilt"), "{said}");
    assert!(!said.contains("cannot run on a server"), "{said}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn check_warns_of_a_credential_under_vars_and_the_app_still_passes() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    crate::cli::ui::force_drawn(false);
    // Joined from parts: no file holds a URL with a password whole.
    let url = ["postgres", "://app:devpass", "@", "db/app"].concat();
    let root = app_dir(
        "cred",
        &format!(
            "name = \"bot\"\nchain = \"solana\"\n\
                 [vars]\nDATABASE_URL = \"{url}\"\nLOG_LEVEL = \"info\"\n"
        ),
    );
    let dir = Dir::at(&root);
    // A warning, in the language of the run, on an app that is valid:
    // one deployed before the rule was there still deploys.
    for (lang, words) in [
        (
            Lang::En,
            "carries a credential in its value (a URL with a password",
        ),
        (Lang::Ja, "認証情報が含まれています"),
        (Lang::Zh, "带有凭据"),
        (Lang::Ru, "содержит учётные данные"),
    ] {
        let Outcome::Done(said) = speaking(lang, || check(false, &dir, None)) else {
            panic!("a warning, not a finding");
        };
        assert!(said.contains(words), "{said}");
        assert!(
            said.contains("`erpc worker secret put DATABASE_URL --dir "),
            "{said}"
        );
        assert!(!said.contains("LOG_LEVEL carries"), "{said}");
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn each_firewall_verb_is_asked_as_given() {
    use super::firewall::FirewallAsk;
    let flag = || super::AppFlag {
        dir: super::DirFlag { dir: None },
        env: "prod".to_owned(),
    };
    let addresses = vec!["198.51.100.20".to_owned()];
    let (_, ask) = super::firewall_ask(super::FirewallAction::Deny {
        app: flag(),
        to: super::Port::App,
        addresses: addresses.clone(),
        yes: false,
    });
    assert!(
        matches!(
            ask,
            FirewallAsk::Change {
                allow: false,
                yes: false,
                to: super::Port::App,
                ..
            }
        ),
        "{ask:?}"
    );
    let (_, ask) = super::firewall_ask(super::FirewallAction::Allow {
        app: flag(),
        to: super::Port::Ssh,
        addresses,
        yes: true,
    });
    assert!(
        matches!(
            ask,
            FirewallAsk::Change {
                allow: true,
                yes: true,
                to: super::Port::Ssh,
                ..
            }
        ),
        "{ask:?}"
    );
    let app = super::App::at("apps/bot", "prod");
    let (_, ask) = super::firewall_ask(super::FirewallAction::Sync { app, yes: false });
    assert!(matches!(ask, FirewallAsk::Sync { yes: false }), "{ask:?}");
    let app = super::App::at("apps/bot", "prod");
    let (_, ask) = super::firewall_ask(super::FirewallAction::Sync { app, yes: true });
    assert!(matches!(ask, FirewallAsk::Sync { yes: true }), "{ask:?}");
    let (_, ask) = super::firewall_ask(super::FirewallAction::Deny {
        app: flag(),
        to: super::Port::Ssh,
        addresses: vec!["198.51.100.20".to_owned()],
        yes: true,
    });
    assert!(
        matches!(
            ask,
            FirewallAsk::Change {
                allow: false,
                yes: true,
                ..
            }
        ),
        "{ask:?}"
    );
    let app = super::App::at("apps/bot", "prod");
    let (_, ask) = super::firewall_ask(super::FirewallAction::List { app });
    assert!(matches!(ask, FirewallAsk::List), "{ask:?}");
}

/// An environment kept in the account, its app's list `app_allow`, as
/// `held` carries it.
fn kept_with(app_allow: &[&str]) -> crate::worker::account::Kept {
    let record: erpc_api::worker::EnvDetail = serde_json::from_value(serde_json::json!({
        "name": "prod", "revision": 7, "factsFormat": 2,
        "facts": { "desiredCores": null, "host": "203.0.113.10", "sshUser": null,
            "sshPort": null, "hostKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtest",
            "firewall": { "sshAllow": ["198.51.100.7/32"], "appAllow": app_allow },
            "starting": {}, "backup": null },
        "servers": [{ "id": "0b8e7c52-91d4-4f6a-8e23-7d1a5c9b3e60", "slot": "active",
            "cores": 2, "memoryGb": 8, "region": "amsterdam", "hourly": true,
            "appRunning": true, "state": "active" }],
        "desiredCores": null, "activeCores": 2, "coreOptions": [], "lines": [],
        "refStates": { "backup": null }, "deployed": null, "deployedApp": null,
        "updatedAt": "2026-10-29T15:40:37.000Z"
    }))
    .expect("an environment");
    let mut m = erpc_worker::manifest::Manifest::parse(
        "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[waf]\nport = 8080\n\
             [env.prod]\naccount = true\n",
    )
    .expect("valid");
    let mut env = crate::worker::account::facts_env(&record);
    env.account = true;
    m.env.insert("prod".to_owned(), env);
    crate::worker::account::Kept {
        manifest: m,
        record,
        app_id: "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13".to_owned(),
        uid: "user-100001".to_owned(),
    }
}

#[tokio::test]
async fn a_deploy_kept_in_the_account_shows_the_apps_list_and_asks_before_it_acts() {
    use crate::worker::account::stand_in::Fake;
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let kept = kept_with(&["198.51.100.30/32"]);
    let fake = Fake::new(kept.record.clone());
    let app = super::App::at(dir.path().join("bot").to_str().expect("a path"), "prod");
    // The app's list was never put on the server from here: said, and
    // with no --yes and no terminal, refused before the deploy acts.
    let said = super::deploy_kept(
        false,
        &app,
        super::deploy::Where::default(),
        false,
        (&fake, &kept),
        Some(&pins),
    )
    .await;
    assert!(
        matches!(&said, Outcome::Error(e) if e.code == crate::cli::error::Code::NeedsTerminal),
        "{said:?}"
    );
    assert!(fake.log.borrow().is_empty());

    // Federated CI skips `ready_shown` / disk pin reads (`pins: None`), advancing past `ready`
    // without triggering `app_list_first_seen` `NeedsTerminal`.
    *fake.federation.borrow_mut() = true;
    let fed_said = super::deploy_kept(
        false,
        &app,
        super::deploy::Where::default(),
        false,
        (&fake, &kept),
        None,
    )
    .await;
    assert!(
        !matches!(&fed_said, Outcome::Error(e) if e.code == crate::cli::error::Code::NeedsTerminal),
        "{fed_said:?}"
    );
    assert!(!pins.exists());
}

#[tokio::test]
async fn a_deploy_kept_in_the_account_refuses_udp_any_source_with_no_udp_line_before_it_acts() {
    use crate::worker::account::stand_in::Fake;
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let kept = kept_with(&[]);
    let fake = Fake::new(kept.record.clone());
    let app = super::App::at(dir.path().join("bot").to_str().expect("a path"), "prod");
    // The record holds no UDP Forwarding line: refused once it is read,
    // before the deploy acts, under --yes too.
    let at = super::deploy::Where {
        udp_any_source: true,
        ..super::deploy::Where::default()
    };
    let said = super::deploy_kept(false, &app, at, true, (&fake, &kept), Some(&pins)).await;
    assert!(
        matches!(&said, Outcome::Error(e)
                if e.code == crate::cli::error::Code::Usage
                    && e.message.contains("--udp-any-source")),
        "{said:?}"
    );
    assert!(fake.log.borrow().is_empty());
}

#[tokio::test]
async fn an_environment_kept_in_the_account_takes_the_accounts_firewall_path() {
    use crate::worker::account::stand_in::Fake;
    let dir = tempfile::tempdir().expect("a directory");
    let pins = dir.path().join("worker_account.json");
    let kept = kept_with(&[]);
    let fake = Fake::new(kept.record.clone());
    let app = super::App::at(dir.path().join("bot").to_str().expect("a path"), "prod");
    // Kept in the account: the account's path asks, and with no --yes
    // and no terminal it is refused before anything.
    let said = super::firewall_held(
        false,
        &app,
        super::firewall::FirewallAsk::Sync { yes: false },
        Some((&fake, &kept)),
        pins,
    )
    .await;
    assert!(matches!(
        &said,
        Outcome::Error(e) if e.code == crate::cli::error::Code::NeedsTerminal
    ));
    assert!(fake.log.borrow().is_empty());
    // Kept in erpc.toml (none here): erpc.toml's path, which finds no
    // erpc.toml.
    let said = super::firewall_held(
        false,
        &app,
        super::firewall::FirewallAsk::Sync { yes: false },
        None::<(&Fake, &crate::worker::account::Kept)>,
        std::path::PathBuf::new(),
    )
    .await;
    assert!(!matches!(
        &said,
        Outcome::Error(e) if e.code == crate::cli::error::Code::NeedsTerminal
    ));
}

#[tokio::test]
async fn an_environment_kept_in_erpc_toml_takes_erpc_tomls_firewall_path_for_each_verb() {
    use super::firewall::FirewallAsk;
    use crate::worker::account::stand_in::Fake;
    let dir = tempfile::tempdir().expect("a directory");
    let at = dir.path().join("bot");
    std::fs::create_dir_all(&at).expect("a directory");
    std::fs::write(
        at.join("erpc.toml"),
        "name = \"bot\"\nchain = \"solana\"\n[run]\nport = 3000\n[env.prod]\n",
    )
    .expect("written");
    let app = super::App::at(at.to_str().expect("a path"), "prod");
    let ask = |ask| async {
        super::firewall_held(
            true,
            &app,
            ask,
            None::<(&Fake, &crate::worker::account::Kept)>,
            std::path::PathBuf::new(),
        )
        .await
    };
    // Every verb takes erpc.toml's path, which needs the server's
    // address first, and refuses as that path does; the account is not
    // asked (none is given).
    for verb in [
        FirewallAsk::List,
        FirewallAsk::Sync { yes: true },
        FirewallAsk::Change {
            to: super::Port::Ssh,
            addresses: vec!["198.51.100.9".to_owned()],
            allow: true,
            yes: true,
        },
    ] {
        let said = ask(verb).await;
        assert!(matches!(
            &said,
            Outcome::Error(e) if e.message.contains("has no host yet")
        ));
    }
}
