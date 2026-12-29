// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc validator|rpc|node <verb>`: the node command tree.
//!
//! The chain is read from the arguments before they are parsed, and the
//! tree is built for that chain, so `--help` shows only what the chain
//! has. Verbs resolve the chain/network and apply the mainnet rule before
//! routing to a backend; unavailable operations return explicit failures.

use clap::ArgMatches;
use erpc_core::chain::{Chain, Role, Source, resolve};

use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};
use crate::cli::ui;

/// Finds `--chain X` or `--chain=X` without parsing anything else, so the
/// tree can be built for that chain first.
fn chain_flag(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--chain=") {
            return Some(value.to_owned());
        }
        if arg == "--chain" {
            return iter.next().cloned();
        }
    }
    None
}

/// Whether `args`, what follows `erpc <role>`, is a deploy: the role's own
/// parser, for the chain the line names, reads their last verb as
/// `deploy` (its own, or one under another verb, as `aqa deploy`). A line
/// that names no chain takes it from the environment, a setting or a
/// question, none of which is read here: it is a deploy when a chain that
/// has the role reads it as one. A line the parser refuses is not.
pub(crate) fn deploys(role: Role, args: &[String]) -> bool {
    let chains: Vec<Chain> = match chain_flag(args).filter(|named| !named.is_empty()) {
        Some(named) => Chain::parse(&named).into_iter().collect(),
        None => Chain::ALL.to_vec(),
    };
    chains
        .into_iter()
        .filter(|chain| chain.roles().contains(&role))
        .any(|chain| {
            let full = std::iter::once(format!("erpc {role}")).chain(args.iter().cloned());
            command(role, chain)
                .try_get_matches_from(full)
                .is_ok_and(|read| last_verb(&read) == Some("deploy"))
        })
}

/// The verb a parsed line ends in: `deploy` of `aqa deploy`.
fn last_verb(read: &ArgMatches) -> Option<&str> {
    let (mut at, mut last) = (read, None);
    while let Some((name, under)) = at.subcommand() {
        last = Some(name);
        at = under;
    }
    last
}

/// What `erpc <role> <args>` is before a chain is resolved.
#[derive(Debug, PartialEq, Eq)]
enum Opening {
    /// Help, or nothing at all, with no chain to show it for: the
    /// overview, with what a request for help asked about.
    Overview(Option<crate::node::help::Asked>),
    /// A chain named where the verb goes (`erpc validator solana …`): its
    /// help when that is what the line asks, else refused with the line
    /// meant. It is never read as `--chain` to run anything.
    ChainWord(Chain),
    /// `erpc rpc help call` or `help list-networks`: that command's own
    /// help, which needs no chain.
    Chainless(String),
    /// Anything else, read as it always was.
    Command,
}

/// Reads what `args` ask for before a chain is resolved, `set_elsewhere`
/// when `ERPC_CHAIN` or the `default_chain` setting names one
/// ([`chain_set_elsewhere`]). Help never asks for a chain nor fails for
/// want of one; an empty `--chain` names none.
fn opening(role: Role, args: &[String], set_elsewhere: bool) -> Opening {
    if let Some(chain) = chain_word(role, args) {
        return Opening::ChainWord(chain);
    }
    if role == Role::Rpc
        && args.first().is_some_and(|a| a == "help")
        && let Some(verb @ ("call" | "list-networks")) = args.get(1).map(String::as_str)
    {
        return Opening::Chainless(verb.to_owned());
    }
    let unresolved =
        !chain_named(args) && !set_elsewhere && crate::node::help::chains_of(role).len() > 1;
    if unresolved && (args.is_empty() || asks_help(role, args)) {
        return Opening::Overview(asked_about(role, args));
    }
    Opening::Command
}

/// Whether `args` name a chain with `--chain`: an empty one names none.
fn chain_named(args: &[String]) -> bool {
    chain_flag(args).is_some_and(|named| !named.is_empty())
}

/// Whether `ERPC_CHAIN` or the `default_chain` setting names a chain, or
/// a name [`chain_for`] refuses.
fn chain_set_elsewhere() -> bool {
    let env = std::env::var("ERPC_CHAIN").ok();
    let configured = crate::account::session::config_path()
        .ok()
        .and_then(|path| {
            crate::account::config::get(&path, "default_chain")
                .ok()
                .flatten()
        });
    !matches!(
        resolve(None, env.as_deref(), configured.as_deref()),
        Ok(None)
    )
}

/// Whether `args` ask for help: `--help` or `-h` before any `--`, `help`
/// as the first word, or a line clap reads as a request for help on some
/// chain of the role (`migration help`).
fn asks_help(role: Role, args: &[String]) -> bool {
    let textual = args
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--help" || a == "-h")
        || args.first().is_some_and(|a| a == "help");
    textual
        || crate::node::help::chains_of(role).into_iter().any(|chain| {
            let full = std::iter::once(format!("erpc {role}")).chain(args.iter().cloned());
            command(role, chain)
                .try_get_matches_from(full)
                .is_err_and(|e| e.kind() == clap::error::ErrorKind::DisplayHelp)
        })
}

/// The chain `args` name where the verb goes, as in `erpc validator
/// solana deploy`, when no `--chain` names one and the word is no verb of
/// the role.
fn chain_word(role: Role, args: &[String]) -> Option<Chain> {
    let first = args.first()?;
    if chain_named(args) {
        return None;
    }
    let chain = Chain::parse(first)?;
    (!is_verb(role, first)).then_some(chain)
}

/// Whether `word` is a verb of `role` on some chain.
fn is_verb(role: Role, word: &str) -> bool {
    crate::node::help::chains_of(role)
        .into_iter()
        .any(|chain| command(role, chain).find_subcommand(word).is_some())
}

/// What a request for help with no chain asks about: the first verb it
/// names, or its first word when that is a word and no verb at all.
fn asked_about(role: Role, args: &[String]) -> Option<crate::node::help::Asked> {
    command_word(role, args).map(|word| crate::node::help::Asked::of(role, word))
}

/// The word where the command goes: the first that is no option and no
/// value of one of the options every chain's tree takes before its
/// command (`--chain`, `--network`, `--name`), and after a leading `help`,
/// the word it asks about.
fn command_word(role: Role, args: &[String]) -> Option<&str> {
    let chain = crate::node::help::chains_of(role).first().copied()?;
    let root = command(role, chain);
    let takes_value = |arg: &str| {
        root.get_arguments().any(|a| {
            a.get_action().takes_values()
                && (arg
                    .strip_prefix("--")
                    .is_some_and(|l| a.get_long() == Some(l))
                    || arg
                        .strip_prefix('-')
                        .filter(|s| s.chars().count() == 1)
                        .and_then(|s| s.chars().next())
                        .is_some_and(|c| a.get_short() == Some(c)))
        })
    };
    let mut words = args.iter().take_while(|a| *a != "--");
    let mut after_help = false;
    while let Some(arg) = words.next() {
        if arg.starts_with('-') {
            if takes_value(arg) {
                words.next();
            }
            continue;
        }
        if arg == "help" && !after_help {
            after_help = true;
            continue;
        }
        return (!arg.is_empty()).then_some(arg.as_str());
    }
    None
}

/// `erpc rpc help call`: what `erpc rpc call --help` prints, from the same
/// definition, in the operator's language and plain for a script.
fn chainless_help(verb: &str, json: bool) -> Outcome {
    let cli = crate::cli::i18n::localized(
        <crate::Cli as clap::CommandFactory>::command().styles(ui::help_styles()),
        crate::cli::i18n::lang(),
    );
    // The program as clap names it in usage lines, from how it was run
    // (`erpc.exe` on Windows), so that this is what `erpc rpc <verb>
    // --help` prints.
    let program = std::env::args_os()
        .next()
        .unwrap_or_else(|| std::ffi::OsString::from("erpc"));
    let line = [program, "rpc".into(), verb.into(), "--help".into()];
    match cli.try_get_matches_from(line) {
        Err(error) => parse_outcome(&error, json),
        Ok(_) => Outcome::Usage(format!("`erpc rpc {verb} --help` lists what it takes")),
    }
}

/// A chain named where the verb goes: refused, with the line meant. For
/// rpc's `call` and `list-networks`, which take no chain, that is the line
/// without it.
fn chain_word_refused(role: Role, chain: Chain, args: &[String]) -> Outcome {
    let word = args.first().map_or("", String::as_str);
    let verb = args.get(1).map(String::as_str);
    let chainless = role == Role::Rpc && matches!(verb, Some("call" | "list-networks"));
    let mut command = if chainless {
        "erpc rpc".to_owned()
    } else {
        format!("erpc {role} --chain {chain}")
    };
    for word in args.iter().skip(1) {
        command.push(' ');
        command.push_str(&crate::worker::shell_word(word));
    }
    let message = match verb {
        Some(verb) if chainless => t!("node_help.chain_word.takes_none", word, verb),
        _ => t!("node_help.chain_word.refused", word, role),
    };
    Outcome::Error(
        CliError::new(Code::Usage, message).hint(t!("node_help.chain_word.hint", command)),
    )
}

/// `erpc <role> <chain> …`: the chain's help when the line, read with
/// `--chain <chain>`, asks for help or names no verb; anything clap would
/// run, or refuses, is refused as a chain where the verb goes, with the
/// line meant. A chain without the role says why first.
fn chain_help(role: Role, chain: Chain, args: &[String], json: bool) -> Outcome {
    if let Some(refused) = role_refused(role, chain, "the command line") {
        return refused;
    }
    let full = [
        format!("erpc {role}"),
        "--chain".to_owned(),
        chain.to_string(),
    ]
    .into_iter()
    .chain(args.iter().skip(1).cloned());
    match crate::node::help::tree(role, chain).try_get_matches_from(full) {
        Err(error) if !error.use_stderr() => parse_outcome(&error, json),
        Ok(matches) if matches.subcommand().is_none() => no_verb(role, chain, json),
        Ok(_) => chain_word_refused(role, chain, args),
        // clap refuses the line with `--chain`: no line to offer, but the
        // chains the command is on, or rpc's line without a chain, or
        // clap's own words.
        Err(error) => match args.get(1).map(String::as_str) {
            Some("call" | "list-networks") if role == Role::Rpc => {
                chain_word_refused(role, chain, args)
            }
            Some(verb)
                if is_verb(role, verb) && command(role, chain).find_subcommand(verb).is_none() =>
            {
                Outcome::Usage(crate::node::help::Asked::of(role, verb).said(role))
            }
            _ => parse_outcome(&error, json),
        },
    }
}

/// `erpc <role> --chain <chain>` with no verb: what the verbs are, as
/// `--help` shows them; a script (`--json`) gets an error it can test for.
fn no_verb(role: Role, chain: Chain, json: bool) -> Outcome {
    if json {
        return Outcome::Usage(format!(
            "erpc {role} needs a verb; `erpc {role} --chain {chain} --help` lists them"
        ));
    }
    let help = crate::node::help::tree(role, chain).render_help();
    Outcome::Done(crate::node::help::shown(&help, false))
}

/// Why `chain` has no `role` commands, when it has none; `from` says
/// where the chain came from.
fn role_refused(role: Role, chain: Chain, from: &str) -> Option<Outcome> {
    if chain.roles().contains(&role) {
        return None;
    }
    if role == Role::Validator
        && let Some(reason) = chain.validator_na_reason()
    {
        return Some(Outcome::Usage(format!(
            "validator N/A for {chain}: {reason}"
        )));
    }
    let roles: Vec<&str> = chain.roles().iter().map(|r| r.as_str()).collect();
    Some(Outcome::Usage(format!(
        "{chain} has no {role} commands (chain from {from}); use `erpc {}`",
        roles.join("` or `erpc ")
    )))
}

/// Resolves the chain for `role`, asking at a terminal when nothing names
/// one and more than one chain has the role.
fn chain_for(role: Role, args: &[String], json: bool) -> Result<(Chain, Source), Outcome> {
    let flag = chain_flag(args);
    let env = std::env::var("ERPC_CHAIN").ok();
    let configured = crate::account::session::config_path()
        .ok()
        .and_then(|path| {
            crate::account::config::get(&path, "default_chain")
                .ok()
                .flatten()
        });
    match resolve(flag.as_deref(), env.as_deref(), configured.as_deref()) {
        Err(e) => Err(Outcome::Usage(e)),
        Ok(Some(found)) => Ok(found),
        Ok(None) => {
            let candidates: Vec<Chain> = Chain::ALL
                .into_iter()
                .filter(|c| c.roles().contains(&role))
                .collect();
            if let [only] = candidates.as_slice() {
                return Ok((*only, Source::Prompt));
            }
            if json || !crate::account::session::has_terminal() {
                return Err(Outcome::Usage(
                    "no chain is chosen: pass --chain, set ERPC_CHAIN, or \
                     `erpc config set default_chain <chain>`"
                        .to_owned(),
                ));
            }
            let labels: Vec<String> = candidates.iter().map(ToString::to_string).collect();
            let index = crate::cli::prompt::pick("Which chain?", &labels, Some(0))
                .map_err(Outcome::Failed)?;
            Ok((candidates[index], Source::Prompt))
        }
    }
}

mod arc_args;
mod chain_dispatch;
mod command;
mod dispatch;
mod solana_args;

use arc_args::arc_args;
#[cfg(test)]
use chain_dispatch::arc_kind;
use chain_dispatch::{arc, polygon_backend, solana_rpc, solana_validator_init};
pub(crate) use command::command;
use dispatch::parse_outcome;
#[cfg(test)]
use dispatch::respond;
pub(crate) use dispatch::run;
use solana_args::solana_rpc_args;

#[cfg(test)]
mod tests;
