// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What `erpc validator`, `erpc rpc` and `erpc node` show for help.
//!
//! Before a chain is chosen there is no clap tree to ask: the overview is
//! drawn here, in the styles clap's help is drawn in, and in the
//! operator's language. A chain's own tree is clap's, with its headings
//! translated and a line after it on where a command's options are; the
//! commands' own words stay English, since a catalog key is a command's
//! path and the same path says different things on different chains.

use clap::Command;
use clap::builder::StyledStr;
use erpc_core::chain::{Chain, Role};

use crate::cli::{i18n, ui};

/// The chains that have `role`, in the order they are offered.
pub(crate) fn chains_of(role: Role) -> Vec<Chain> {
    Chain::ALL
        .into_iter()
        .filter(|c| c.roles().contains(&role))
        .collect()
}

/// The names of the chains that have `role`, for a `--chain` help line.
pub(crate) fn names_of(role: Role) -> String {
    chains_of(role)
        .iter()
        .map(|c| c.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Help clap rendered, for standard output, as `erpc` prints clap's help:
/// in colour when [`ui::help_coloured`] says so and it is not for a script
/// (`json`), wrapped by [`i18n::wrap`] only in Japanese and Chinese (clap
/// wraps the rest), without the blank line clap ends with.
pub(crate) fn shown(help: &StyledStr, json: bool) -> String {
    let text = coloured(help, json);
    if i18n::wraps_itself(i18n::lang()) {
        i18n::wrap(text.trim_end(), width())
    } else {
        text.trim_end().to_owned()
    }
}

/// `help` in colour or plain, as [`shown`] decides.
fn coloured(help: &StyledStr, json: bool) -> String {
    if json {
        help.to_string()
    } else {
        ui::help_text(help)
    }
}

/// The terminal's width, or 100 off a terminal.
fn width() -> usize {
    console::Term::stdout()
        .size_checked()
        .map_or(100, |(_, cols)| usize::from(cols))
}

/// `role`'s tree on `chain` as its help shows it: clap's headings in the
/// operator's language, and after the help, where a command's options are.
pub(crate) fn tree(role: Role, chain: Chain) -> Command {
    let command = crate::node::tree::command(role, chain);
    let next = t!("node_help.chain.next", role, chain);
    let after = match command.get_after_help() {
        Some(said) => format!("{said}\n\n{next}"),
        None => next,
    };
    i18n::localized(command.after_help(after), i18n::lang())
}

/// The overview of `role` before a chain is chosen: what it is for, how a
/// chain is chosen, the chains and their networks, the commands every
/// chain has and examples, plain for a script (`json`). What a request for
/// help asked about (`asked`) gets a line on where it is.
pub(crate) fn overview(role: Role, asked: Option<&Asked>, json: bool) -> String {
    // Drawn by hand, so wrapped here in every language.
    let text = coloured(&overview_styled(role, &chains_of(role), asked), json);
    i18n::wrap(text.trim_end(), width())
}

/// The command a request for help named, with no chain chosen, and on
/// which chains of the role it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Asked {
    /// On every chain: what it takes depends on the chain.
    Everywhere(String),
    /// Only on these chains.
    On(String, Vec<Chain>),
    /// On none: no such command.
    Nowhere(String),
}

impl Asked {
    /// Where `word` is a command of `role`.
    pub(crate) fn of(role: Role, word: &str) -> Self {
        let all = chains_of(role);
        let on: Vec<Chain> = all
            .iter()
            .copied()
            .filter(|c| {
                crate::node::tree::command(role, *c)
                    .find_subcommand(word)
                    .is_some()
            })
            .collect();
        let word = word.to_owned();
        if on.is_empty() {
            Self::Nowhere(word)
        } else if on.len() == all.len() {
            Self::Everywhere(word)
        } else {
            Self::On(word, on)
        }
    }

    /// The line the overview ends with.
    pub(crate) fn said(&self, role: Role) -> String {
        match self {
            Self::Everywhere(verb) => t!("node_help.verb_help.depends", verb, role),
            Self::On(verb, on) => {
                let chains = on.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ");
                let chain = on.first().copied().unwrap_or(Chain::Solana);
                t!("node_help.verb_help.only", verb, chains, role, chain)
            }
            Self::Nowhere(word) => t!("node_help.verb_help.none", word, role),
        }
    }
}

mod overview;
use overview::overview_styled;
#[cfg(test)]
use overview::{examples, verb_about};

#[cfg(test)]
mod tests;
