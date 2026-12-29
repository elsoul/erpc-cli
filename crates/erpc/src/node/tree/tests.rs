// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{chain_flag, command};
use erpc_core::chain::{Chain, Role};

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// `text` without its escape sequences.
fn without_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for e in chars.by_ref() {
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Every path of subcommands under `command`.
fn paths(command: &clap::Command, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    for sub in command.get_subcommands() {
        if sub.get_name() == "help" {
            continue;
        }
        at.push(sub.get_name().to_owned());
        out.push(at.clone());
        paths(sub, at, out);
        at.pop();
    }
}

/// `deploys` is what gives a node's deploy its time under `erpc ai`.
/// It reads a line with the role's own parser, so there is no second
/// grammar to keep; this holds it to the tree all the same: every verb
/// path of every role on every chain, written with the chain and a
/// host before it, is a deploy exactly when the parser accepts the
/// line and its last verb is `deploy`, under each name the verb has.
#[test]
fn every_deploy_in_the_tree_and_nothing_else_is_read_as_one() {
    use super::deploys;
    let (mut long, mut short) = (0, 0);
    for role in [Role::Validator, Role::Rpc, Role::Node] {
        for chain in Chain::ALL {
            if !chain.roles().contains(&role) {
                continue;
            }
            let mut tree = command(role, chain);
            tree.build();
            let mut all = Vec::new();
            paths(&tree, &mut Vec::new(), &mut all);
            for path in all {
                let line: Vec<String> = ["--chain", chain.as_str(), "--name", "h1"]
                    .iter()
                    .map(|w| (*w).to_owned())
                    .chain(path.iter().cloned())
                    .collect();
                let full = std::iter::once(format!("erpc {role}")).chain(line.iter().cloned());
                let accepted = command(role, chain).try_get_matches_from(full).is_ok();
                let wanted = accepted && path.last().is_some_and(|verb| verb == "deploy");
                assert_eq!(deploys(role, &line), wanted, "{role} {line:?}");
                if wanted {
                    long += 1;
                } else {
                    short += 1;
                }
                // Under another name its last verb has, the same.
                let mut parent = &tree;
                for word in &path[..path.len() - 1] {
                    parent = parent.find_subcommand(word).expect("on the path");
                }
                let verb = parent
                    .find_subcommand(&path[path.len() - 1])
                    .expect("the verb");
                for alias in verb.get_all_aliases() {
                    let mut aliased = line.clone();
                    if let Some(last) = aliased.last_mut() {
                        alias.clone_into(last);
                    }
                    assert_eq!(deploys(role, &aliased), wanted, "{role} {aliased:?}");
                }
            }
        }
    }
    // Not vacuous: most chains' deploy needs no more than a host, and
    // far more verbs are not deploys.
    assert!(long >= 18, "{long} deploys were accepted as written");
    assert!(short > long, "{short} other verbs");
}

#[test]
fn a_line_without_a_chain_is_a_deploy_when_a_chain_with_the_role_reads_it_as_one() {
    use super::deploys;
    // The chain comes from a setting or a question then, which is not
    // read: any chain's reading counts.
    assert!(deploys(Role::Validator, &args(&["--name", "h1", "deploy"])));
    assert!(!deploys(
        Role::Validator,
        &args(&["--name", "h1", "status"])
    ));
    // A chain that is named decides alone, and one erpc does not know
    // reads nothing.
    assert!(!deploys(
        Role::Validator,
        &args(&["--chain", "nosuchchain", "deploy"])
    ));
    // An empty `--chain` names none, as erpc's own resolution has it:
    // the line is read as one without a chain.
    assert!(deploys(
        Role::Validator,
        &args(&["--chain", "", "--name", "h1", "deploy"])
    ));
    assert!(!deploys(
        Role::Validator,
        &args(&["--chain", "", "--name", "h1", "status"])
    ));
    // A chain that has no such role has no deploy of it, whatever its
    // tree would read: erpc refuses the line before the parser sees it.
    let mut without = 0;
    for role in [Role::Validator, Role::Rpc, Role::Node] {
        for chain in Chain::ALL {
            if !chain.roles().contains(&role) {
                without += 1;
                let line = args(&["--chain", chain.as_str(), "--name", "h1", "deploy"]);
                assert!(!deploys(role, &line), "{role} {line:?}");
            }
        }
    }
    assert!(without > 0, "some chain lacks some role");
}

#[test]
fn follower_verbs_and_explicit_incomplete_reset_have_closed_arguments() {
    for (chain, network) in [
        (Chain::Optimism, "sepolia"),
        (Chain::Base, "sepolia"),
        (Chain::Soneium, "minato"),
    ] {
        for verb in [
            "init",
            "deploy",
            "list",
            "status",
            "logs",
            "start",
            "stop",
            "restart",
            "update",
            "update-config",
            "plan",
            "destroy",
        ] {
            assert!(
                command(Role::Rpc, chain)
                    .try_get_matches_from(["erpc rpc", verb, "-n", network])
                    .is_ok(),
                "{chain} {verb}"
            );
        }
        assert!(
            command(Role::Rpc, chain)
                .try_get_matches_from(["erpc rpc", "deploy", "-n", network, "--reset-bootstrap"])
                .is_ok()
        );
        assert!(
            command(Role::Rpc, chain)
                .try_get_matches_from(["erpc rpc", "destroy", "-n", network, "--reset-bootstrap"])
                .is_err()
        );
        assert!(
            command(Role::Rpc, chain)
                .try_get_matches_from(["erpc rpc", "init", "-n", network, "--type", "pruned"])
                .is_err()
        );
    }
}

#[test]
fn the_chain_is_found_before_parsing_in_either_form() {
    assert_eq!(
        chain_flag(&args(&["deploy", "--chain", "eth"])).as_deref(),
        Some("eth")
    );
    assert_eq!(
        chain_flag(&args(&["--chain=sol", "status"])).as_deref(),
        Some("sol")
    );
    assert_eq!(chain_flag(&args(&["status"])), None);
}

#[test]
fn a_network_the_chain_does_not_have_is_refused() {
    let ok = command(Role::Node, Chain::Avax).try_get_matches_from([
        "erpc node",
        "status",
        "-n",
        "fuji",
    ]);
    assert!(ok.is_ok());
    let bad = command(Role::Node, Chain::Avax).try_get_matches_from([
        "erpc node",
        "status",
        "-n",
        "testnet",
    ]);
    assert!(bad.is_err());
}

#[test]
fn new_chain_networks_are_isolated_at_argument_parsing() {
    for (chain, network, wrong) in [
        (Chain::Bitcoin, "testnet4", "sepolia"),
        (Chain::Base, "sepolia", "fuji"),
        (Chain::Arbitrum, "nova", "amoy"),
        (Chain::Polygon, "amoy", "chapel"),
        (Chain::Bsc, "chapel", "amoy"),
        (Chain::Kaia, "kairos", "testnet"),
        (Chain::Soneium, "minato", "sepolia"),
        (Chain::Tron, "nile", "shasta"),
    ] {
        assert!(
            command(Role::Rpc, chain)
                .try_get_matches_from(["erpc rpc", "status", "-n", network])
                .is_ok()
        );
        assert!(
            command(Role::Rpc, chain)
                .try_get_matches_from(["erpc rpc", "status", "-n", wrong])
                .is_err()
        );
    }
    for chain in Chain::ALL {
        for role in chain.roles() {
            command(*role, chain).debug_assert();
        }
    }
}

#[tokio::test]
async fn robinhood_namespace_refuses_missing_host_authority_before_inventory_access() {
    let matches = command(Role::Validator, Chain::Robinhood)
        .try_get_matches_from(["erpc v", "deploy", "--chain", "robinhood", "-n", "testnet"])
        .expect("recognized command namespace");
    let (_, sub) = matches.subcommand().expect("verb");
    let verb = erpc_core::chain::COMMON_VERBS
        .iter()
        .find(|v| v.name == "deploy")
        .expect("deploy");
    let result = super::respond(
        Role::Validator,
        Chain::Robinhood,
        erpc_core::chain::Source::Flag,
        verb,
        sub,
        true,
    )
    .await;
    assert!(
        matches!(result, crate::account::commands::Outcome::Usage(ref reason) if reason.contains("--name") && reason.contains("before inventory access"))
    );
}

#[test]
fn polygon_exposes_twelve_owned_rpc_operations_without_validator_flags() {
    for verb in erpc_core::chain::COMMON_VERBS {
        let parsed = command(Role::Rpc, Chain::Polygon)
            .try_get_matches_from(["erpc rpc", verb.name, "-n", "amoy", "--name", "polygon1"]);
        assert!(parsed.is_ok(), "{}", verb.name);
    }
    let init = command(Role::Rpc, Chain::Polygon)
        .try_get_matches_from([
            "erpc rpc",
            "init",
            "-n",
            "amoy",
            "--name",
            "polygon1",
            "--host",
            "192.0.2.1",
            "--advertise-ip",
            "8.8.8.8",
            "--rpc-allow",
            "198.51.100.0/24,2001:db8::/32",
            "--l1-execution",
            "op://fixture",
            "--yes",
        ])
        .expect("public inputs parse");
    assert!(init.subcommand().unwrap().1.get_flag("yes"));
    for args in [
        vec!["erpc rpc", "status", "--yes"],
        vec!["erpc rpc", "update", "--version", "v0.0.1"],
        vec!["erpc rpc", "init", "--validator-key", "fixture"],
        vec!["erpc rpc", "deploy", "-n", "mumbai"],
    ] {
        assert!(
            command(Role::Rpc, Chain::Polygon)
                .try_get_matches_from(args)
                .is_err()
        );
    }
    assert!(
        command(Role::Rpc, Chain::Polygon)
            .try_get_matches_from(["erpc rpc", "deploy", "--restore-keys"])
            .is_ok()
    );
}

#[test]
fn arc_has_every_rpc_verb_with_its_flags() {
    let arc = command(Role::Rpc, Chain::Arc);
    let verbs: Vec<&str> = arc.get_subcommands().map(clap::Command::get_name).collect();
    for verb in erpc_core::chain::COMMON_VERBS {
        assert!(verbs.contains(&verb.name), "{}", verb.name);
    }
    let parsed = command(Role::Rpc, Chain::Arc)
        .try_get_matches_from([
            "erpc rpc",
            "init",
            "-n",
            "testnet",
            "--name",
            "arc1",
            "--host",
            "192.0.2.10",
            "--rpc-allow",
            "198.51.100.1,198.51.100.0/24",
            "--rpc-allow",
            "203.0.113.5",
        ])
        .expect("init parses");
    let (_, init) = parsed.subcommand().expect("a verb");
    let allowed: Vec<&String> = init.get_many("rpc-allow").expect("rpc-allow").collect();
    assert_eq!(allowed, ["198.51.100.1", "198.51.100.0/24", "203.0.113.5"]);
    let logs = command(Role::Rpc, Chain::Arc)
        .try_get_matches_from(["erpc rpc", "logs", "--layer", "consensus", "-f"])
        .expect("logs parses");
    let (_, logs) = logs.subcommand().expect("a verb");
    assert_eq!(logs.get_one::<u32>("lines"), Some(&100));
    assert!(logs.get_flag("follow"));
    command(Role::Rpc, Chain::Arc)
        .try_get_matches_from([
            "erpc rpc",
            "plan",
            "--change",
            "update-config",
            "--rpc-allow",
            "198.51.100.1",
        ])
        .expect("plan takes the lists update-config would be given");
    let init = command(Role::Rpc, Chain::Arc)
        .try_get_matches_from([
            "erpc rpc",
            "init",
            "--type",
            "archive",
            "--debug-api",
            "--name",
            "arc1",
        ])
        .expect("init takes a type");
    let (_, init) = init.subcommand().expect("a verb");
    let kind = super::arc_kind(init);
    assert_eq!(kind.rpc_type.as_deref(), Some("archive"));
    assert_eq!(kind.debug_api, Some(true));
    let off = command(Role::Rpc, Chain::Arc)
        .try_get_matches_from(["erpc rpc", "update-config", "--debug-api", "false"])
        .expect("debug-api takes false");
    assert!(
        command(Role::Rpc, Chain::Arc)
            .try_get_matches_from(["erpc rpc", "destroy", "--forget"])
            .is_err(),
        "forget needs purge-data"
    );
    assert_eq!(
        super::arc_kind(off.subcommand().expect("a verb").1).debug_api,
        Some(false)
    );
    assert!(
        command(Role::Rpc, Chain::Arc)
            .try_get_matches_from(["erpc rpc", "update-config", "--type", "archive"])
            .is_err(),
        "the type is fixed at init"
    );
}

#[test]
fn solana_rpc_has_every_verb_with_its_flags() {
    let rpc = command(Role::Rpc, Chain::Solana);
    let verbs: Vec<&str> = rpc.get_subcommands().map(clap::Command::get_name).collect();
    for verb in erpc_core::chain::COMMON_VERBS {
        assert!(verbs.contains(&verb.name), "{}", verb.name);
    }
    let parsed = command(Role::Rpc, Chain::Solana)
        .try_get_matches_from([
            "erpc rpc",
            "init",
            "-n",
            "mainnet",
            "--name",
            "rpc1",
            "--host",
            "192.0.2.10",
            "--client",
            "agave",
            "--type",
            "index",
            "--rpc-allow",
            "198.51.100.0/24,203.0.113.5",
        ])
        .expect("init parses");
    let (_, init) = parsed.subcommand().expect("a verb");
    assert_eq!(
        init.get_one::<String>("type").map(String::as_str),
        Some("index")
    );
    let allowed: Vec<&String> = init.get_many("rpc-allow").expect("rpc-allow").collect();
    assert_eq!(allowed, ["198.51.100.0/24", "203.0.113.5"]);
    // No client given means the stored one, or jito for a new node.
    let parsed = command(Role::Rpc, Chain::Solana)
        .try_get_matches_from(["erpc rpc", "init", "--type", "send-tx"])
        .expect("parses");
    assert!(
        parsed
            .subcommand()
            .expect("verb")
            .1
            .get_one::<String>("client")
            .is_none()
    );
    for bad in [
        vec!["erpc rpc", "init", "--type", "Index RPC"],
        vec!["erpc rpc", "init", "--client", "allnodes-jito"],
        vec!["erpc rpc", "logs", "--source", "other"],
        vec!["erpc rpc", "status", "-y"],
    ] {
        assert!(
            command(Role::Rpc, Chain::Solana)
                .try_get_matches_from(&bad)
                .is_err(),
            "{bad:?}"
        );
    }
    let restart = command(Role::Rpc, Chain::Solana)
        .try_get_matches_from(["erpc rpc", "restart", "--service", "faithful", "-y"])
        .expect("restart parses");
    assert!(restart.subcommand().expect("verb").1.get_flag("yes"));
}

#[test]
fn arc_reads_ask_nothing_and_arc_has_no_devnet() {
    for verb in ["status", "logs", "plan"] {
        let read = command(Role::Rpc, Chain::Arc).try_get_matches_from(["erpc rpc", verb, "-y"]);
        assert!(read.is_err(), "{verb} takes no --yes");
    }
    let devnet =
        command(Role::Rpc, Chain::Arc).try_get_matches_from(["erpc rpc", "status", "-n", "devnet"]);
    assert!(devnet.is_err());
}

#[test]
fn a_bare_role_shows_its_verbs_or_how_to_pick_a_chain() {
    let parsed = super::command(Role::Validator, Chain::Solana)
        .try_get_matches_from(["erpc validator"])
        .expect("no verb is not an error");
    assert!(parsed.subcommand().is_none());
    // For a script the overview is plain wherever it is run.
    let text = crate::node::help::overview(Role::Rpc, None, true);
    assert!(!text.contains('\x1b'), "plain for a script: {text:?}");
    assert!(
        text.contains("Usage: erpc rpc --chain <chain> <COMMAND>"),
        "{text}"
    );
    assert!(text.contains("erpc rpc --chain solana --help"), "{text}");
}

#[test]
fn help_never_asks_for_a_chain_and_a_chain_where_the_verb_goes_never_runs() {
    use super::{Opening, opening};
    use crate::node::help::Asked;
    let o = |list: &[&str], elsewhere| opening(Role::Validator, &args(list), elsewhere);
    let on = |verb: &str, chains: &[Chain]| {
        Opening::Overview(Some(Asked::On(verb.to_owned(), chains.to_vec())))
    };
    let everywhere = |verb: &str| Opening::Overview(Some(Asked::Everywhere(verb.to_owned())));
    for help in [
        &[][..],
        &["--help"],
        &["-h"],
        &["help"],
        &["-n", "testnet", "-h"],
        &["--chain=", "--help"],
        &["--chain", "", "-h"],
    ] {
        assert_eq!(o(help, false), Opening::Overview(None), "{help:?}");
    }
    assert_eq!(o(&["deploy", "--help"], false), everywhere("deploy"));
    assert_eq!(o(&["help", "deploy"], false), everywhere("deploy"));
    assert_eq!(
        o(&["--chain", "", "deploy", "--help"], false),
        everywhere("deploy")
    );
    assert_eq!(o(&["keys", "-h"], false), on("keys", &[Chain::Solana]));
    // `help` where clap reads it as a request for help.
    assert_eq!(
        o(&["migration", "help"], false),
        on("migration", &[Chain::Solana])
    );
    assert_eq!(
        o(&["bogus", "--help"], false),
        Opening::Overview(Some(Asked::Nowhere("bogus".to_owned())))
    );
    // A value is no command, and after a leading `help` comes the word
    // it asks about.
    assert_eq!(
        o(&["--name", "bogus", "-h"], false),
        Opening::Overview(None)
    );
    assert_eq!(
        o(&["-n", "testnet", "--name", "keys", "deploy", "-h"], false),
        everywhere("deploy")
    );
    assert_eq!(
        o(&["help", "bogus"], false),
        Opening::Overview(Some(Asked::Nowhere("bogus".to_owned())))
    );
    // rpc's commands without a chain: their own help.
    let rpc = |list: &[&str]| opening(Role::Rpc, &args(list), false);
    assert_eq!(
        rpc(&["help", "call"]),
        Opening::Chainless("call".to_owned())
    );
    assert_eq!(
        rpc(&["help", "list-networks"]),
        Opening::Chainless("list-networks".to_owned())
    );
    assert_eq!(
        rpc(&["help", "bogus"]),
        Opening::Overview(Some(Asked::Nowhere("bogus".to_owned())))
    );
    // A chain set on the line or elsewhere shows its own help.
    assert_eq!(o(&["--help"], true), Opening::Command);
    assert_eq!(o(&["deploy", "--help"], true), Opening::Command);
    assert_eq!(o(&["--chain", "solana", "--help"], false), Opening::Command);
    assert_eq!(o(&["--chain=eth", "-h"], false), Opening::Command);
    // A chain where the verb goes, whatever follows: chain_help decides.
    for line in [
        &["solana", "--help"][..],
        &["sol"],
        &["solana", "deploy"],
        &["solana", "logs", "--", "--help"],
    ] {
        assert_eq!(
            o(line, false),
            Opening::ChainWord(Chain::Solana),
            "{line:?}"
        );
    }
    assert_eq!(
        o(&["eth", "deploy", "-h"], true),
        Opening::ChainWord(Chain::Eth)
    );
    // Anything else is read as it always was: a verb with no chain
    // asks at a terminal.
    assert_eq!(o(&["deploy"], false), Opening::Command);
    assert_eq!(o(&["logs", "--name", "help"], false), Opening::Command);
    assert_eq!(o(&["--chain", "solana", "deploy"], false), Opening::Command);
}

#[test]
fn a_chain_where_the_verb_goes_is_its_help_or_refused_with_the_line_meant() {
    use crate::account::commands::Outcome;
    let refused = |role: Role, chain: Chain, line: &[&str]| match super::chain_help(
        role,
        chain,
        &args(line),
        false,
    ) {
        Outcome::Error(e) if e.code == crate::cli::error::Code::Usage => {
            (e.message, e.hint.unwrap_or_default())
        }
        other => panic!("{line:?}: refused, not {other:?}"),
    };
    let (message, hint) = refused(
        Role::Validator,
        Chain::Solana,
        &["sol", "logs", "--name", "my node"],
    );
    assert!(message.contains("`sol` is a chain"), "{message}");
    assert_eq!(
        hint,
        "run it as: erpc validator --chain solana logs --name 'my node'"
    );
    // A line clap refuses even with `--chain` gets no line to run: its
    // own words (logs takes nothing after `--`; bogus is no command;
    // status has no --bogus), or the chains a command is on.
    for line in [
        &["solana", "logs", "--", "--help"][..],
        &["solana", "bogus"],
        &["solana", "status", "--bogus"],
    ] {
        let said = super::chain_help(Role::Validator, Chain::Solana, &args(line), false);
        assert!(
            matches!(&said, Outcome::Usage(m) if m.is_empty()),
            "{line:?}: clap's own words, not {said:?}"
        );
    }
    for line in [&["eth", "keys"][..], &["eth", "keys", "-h"]] {
        let said = super::chain_help(Role::Validator, Chain::Eth, &args(line), false);
        assert!(
            matches!(&said, Outcome::Usage(m)
                    if m == "keys is on solana only: erpc validator --chain solana keys --help"),
            "{line:?}: {said:?}"
        );
    }
    // rpc's call and list-networks take no chain: the line meant has none.
    let (message, hint) = refused(Role::Rpc, Chain::Solana, &["solana", "call", "getSlot"]);
    assert!(message.contains("erpc rpc call takes none"), "{message}");
    assert_eq!(hint, "run it as: erpc rpc call getSlot");
    // A chain without the role says why, and names no line to run.
    for line in [&["bitcoin", "--help"][..], &["bitcoin", "deploy"]] {
        let bitcoin = super::chain_help(Role::Validator, Chain::Bitcoin, &args(line), false);
        assert!(
            matches!(&bitcoin, Outcome::Usage(m) if m.starts_with("validator N/A for bitcoin")),
            "{bitcoin:?}"
        );
    }
    let node = super::chain_help(Role::Node, Chain::Solana, &args(&["solana", "-h"]), false);
    assert!(
        matches!(&node, Outcome::Usage(m) if m.contains("(chain from the command line)")),
        "{node:?}"
    );
    // Help asked, or nothing after the chain: its help.
    for line in [
        &["eth"][..],
        &["eth", "--help"],
        &["eth", "help"],
        &["eth", "status", "-h"],
    ] {
        // Coloured at a terminal: read without its escapes.
        let help = super::chain_help(Role::Rpc, Chain::Eth, &args(line), false);
        assert!(
            matches!(&help, Outcome::Done(t) if without_escapes(t).contains("Usage: erpc rpc")),
            "{line:?}: {help:?}"
        );
    }
}

#[test]
fn a_chains_help_offers_only_the_chains_that_have_the_role() {
    let chain_help = |role: Role, chain: Chain| {
        super::command(role, chain)
            .get_arguments()
            .find(|a| a.get_id() == "chain")
            .and_then(clap::Arg::get_help)
            .map(ToString::to_string)
            .unwrap_or_default()
    };
    let validator = chain_help(Role::Validator, Chain::Solana);
    assert!(
        validator.contains("solana") && validator.contains("tron"),
        "{validator}"
    );
    assert!(!validator.contains("bitcoin"), "{validator}");
    assert!(chain_help(Role::Rpc, Chain::Solana).contains("bitcoin"));
    // A chain word is no grammar: it is never a deploy.
    assert!(!super::deploys(
        Role::Validator,
        &args(&["solana", "deploy"])
    ));
}
