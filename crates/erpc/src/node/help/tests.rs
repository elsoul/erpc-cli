// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::Command;
use erpc_core::chain::{COMMON_VERBS, Chain, Role};
use erpc_core::i18n::Lang;

use super::{Asked, chains_of, examples, overview_styled, tree, verb_about};
use crate::cli::i18n::speaking;

fn plain(role: Role) -> String {
    overview_styled(role, &chains_of(role), None).to_string()
}

#[test]
fn the_overview_has_the_usage_each_chain_with_its_networks_and_every_common_verb() {
    for role in [Role::Validator, Role::Rpc, Role::Node] {
        let text = plain(role);
        assert!(
            text.contains(&format!(
                "Usage: erpc {role} --chain <chain> <COMMAND> [OPTIONS]"
            )),
            "{text}"
        );
        for chain in chains_of(role) {
            let row = format!("{chain}  ");
            let networks = chain.networks().join(", ");
            assert!(
                text.lines()
                    .any(|l| l.trim_start().starts_with(&row) && l.ends_with(&networks)),
                "{role} {chain}: {text}"
            );
        }
        for verb in COMMON_VERBS {
            assert!(
                text.lines()
                    .any(|l| l.trim_start().starts_with(&format!("{}  ", verb.name))
                        && l.ends_with(verb.about)),
                "{role} {}: {text}",
                verb.name
            );
        }
        assert!(
            text.contains(&format!(
                "erpc {role} --chain {} --help",
                chains_of(role)[0]
            )),
            "{text}"
        );
        // Where a chain's own commands are, on a line of its own.
        let own = format!("erpc {role} --chain <chain> --help");
        assert!(text.lines().any(|l| l.trim() == own), "{text}");
    }
}

#[test]
fn only_rpc_lists_what_needs_no_chain_and_only_validator_what_has_no_validator() {
    let rpc = plain(Role::Rpc);
    assert!(rpc.contains("Usage: erpc rpc --chain"), "{rpc}");
    assert!(rpc.contains("erpc rpc call <METHOD> [PARAMS]"), "{rpc}");
    assert!(rpc.contains("list-networks"), "{rpc}");
    assert!(!rpc.contains("No validator"), "{rpc}");
    let validator = plain(Role::Validator);
    assert!(!validator.contains("list-networks"), "{validator}");
    assert!(validator.contains("No validator:"), "{validator}");
    // Each chain without a validator is said, grouped by why.
    let rows: Vec<&str> = validator
        .lines()
        .skip_while(|l| !l.starts_with("No validator:"))
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .collect();
    for chain in Chain::ALL {
        let said = rows
            .iter()
            .any(|l| l.split([' ', ',']).any(|w| w == chain.as_str()));
        assert_eq!(
            said,
            chain.validator_na_reason().is_some(),
            "{chain}: {rows:?}"
        );
    }
    assert!(validator.contains("  bitcoin  "), "{validator}");
    assert!(
        validator.contains("  base, optimism, soneium  "),
        "{validator}"
    );
}

/// The English of each common verb is its own `about`: the overview
/// says what `--chain <CHAIN> --help` says, in every language.
#[test]
fn the_common_verbs_read_as_their_own_about_in_english() {
    speaking(Lang::En, || {
        for verb in COMMON_VERBS {
            assert_eq!(
                verb_about(verb.name).as_deref(),
                Some(verb.about),
                "{}",
                verb.name
            );
        }
    });
}

/// The English of `call` and `list-networks` is their own about.
#[test]
fn what_needs_no_chain_reads_as_its_own_about_in_english() {
    let cli = <crate::Cli as clap::CommandFactory>::command();
    let rpc = cli.find_subcommand("rpc").expect("erpc rpc");
    let about = |name: &str| {
        rpc.find_subcommand(name)
            .and_then(clap::Command::get_about)
            .map(ToString::to_string)
    };
    speaking(Lang::En, || {
        assert_eq!(about("call"), Some(t!("node_help.rpc.call")));
        assert_eq!(
            about("list-networks"),
            Some(t!("node_help.rpc.list_networks"))
        );
    });
}

#[test]
fn the_overview_speaks_the_operators_language() {
    let text = speaking(Lang::Ja, || plain(Role::Validator));
    assert!(text.contains("使い方: erpc validator --chain"), "{text}");
    assert!(text.contains("オプション:"), "{text}");
    assert!(!text.contains("Record the node"), "{text}");
}

/// What `command` and everything under it say of themselves, but for
/// what every command has (`--json`, `--lang`, `--help`).
fn own_words(command: &Command, path: &str, out: &mut Vec<(String, String)>) {
    let path = format!("{path} {}", command.get_name());
    let said = [command.get_about(), command.get_long_about()];
    out.extend(
        said.into_iter()
            .flatten()
            .map(|s| (path.clone(), s.to_string())),
    );
    for arg in command.get_arguments() {
        let id = arg.get_id().as_str();
        if !matches!(id, "help" | "version" | "json" | "lang") {
            let said = [arg.get_help(), arg.get_long_help()];
            out.extend(
                said.into_iter()
                    .flatten()
                    .map(|s| (format!("{path} {id}"), s.to_string())),
            );
        }
    }
    for sub in command.get_subcommands().filter(|s| s.get_name() != "help") {
        own_words(sub, &path, out);
    }
}

/// A chain's tree keeps its own words in every language: a catalog key
/// is a command's path, and what `erpc`, or a command of the same name
/// elsewhere, says of itself is not what the chain's says. Arc's names
/// a condition of activation, and Robinhood's the default mode.
#[test]
fn a_chains_tree_keeps_its_own_words_in_every_language() {
    for role in [Role::Validator, Role::Rpc, Role::Node] {
        for chain in chains_of(role) {
            let mut own = Vec::new();
            let mut command = crate::node::tree::command(role, chain);
            command.build();
            own_words(&command, "", &mut own);
            for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
                let mut said = Vec::new();
                own_words(&speaking(lang, || tree(role, chain)), "", &mut said);
                assert_eq!(said, own, "{lang:?} {role} on {chain}");
            }
        }
    }
}

/// A command asked about is said where it is: on every chain, on some
/// (named, with one to try), or on none.
#[test]
fn a_command_asked_about_is_told_on_which_chains_it_is() {
    let v = Role::Validator;
    assert_eq!(Asked::of(v, "deploy"), Asked::Everywhere("deploy".into()));
    assert_eq!(
        Asked::of(v, "keys"),
        Asked::On("keys".into(), vec![Chain::Solana])
    );
    assert_eq!(Asked::of(v, "bogus"), Asked::Nowhere("bogus".into()));
    assert_eq!(Asked::of(Role::Rpc, "keys"), Asked::Nowhere("keys".into()));
    let last = |asked: &Asked| {
        overview_styled(v, &chains_of(v), Some(asked))
            .to_string()
            .trim_end()
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    speaking(Lang::En, || {
        assert_eq!(
            last(&Asked::of(v, "deploy")),
            "What deploy takes depends on the chain: erpc validator --chain <chain> deploy --help"
        );
        assert_eq!(
            last(&Asked::of(v, "keys")),
            "keys is on solana only: erpc validator --chain solana keys --help"
        );
        assert_eq!(
            last(&Asked::of(v, "bogus")),
            "`bogus` is no command of erpc validator on any chain"
        );
    });
}

/// A `list` example only where it runs with nothing set up: solana's,
/// which needs neither a network nor a vault (`tests/output.rs` runs it).
#[test]
fn a_list_example_is_given_only_for_solana() {
    let lists = |role: Role, chain: Chain| {
        examples(role, chain)
            .iter()
            .filter(|r| r.lit.ends_with(" list"))
            .count()
    };
    assert_eq!(lists(Role::Validator, Chain::Solana), 1);
    assert_eq!(lists(Role::Rpc, Chain::Solana), 1);
    assert_eq!(lists(Role::Node, Chain::Avax), 0);
    assert_eq!(chains_of(Role::Node)[0], Chain::Avax);
}
