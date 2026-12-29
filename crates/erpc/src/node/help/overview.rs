// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use core::fmt::Write as _;

use clap::builder::StyledStr;
use clap::builder::styling::Style;
use erpc_core::chain::{COMMON_VERBS, Chain, Role};
use unicode_width::UnicodeWidthStr as _;

use super::Asked;
use crate::cli::ui;

/// One line of a list: drawn as clap draws a command or a flag (`lit`),
/// with what is plain before it (`lead`) and after it (`plain`, a
/// placeholder), then what it is.
pub(super) struct Row {
    lead: &'static str,
    pub(super) lit: String,
    plain: String,
    about: String,
}

impl Row {
    fn new(lit: impl Into<String>, about: impl Into<String>) -> Self {
        Self {
            lead: "",
            lit: lit.into(),
            plain: String::new(),
            about: about.into(),
        }
    }

    fn with(mut self, plain: &str) -> Self {
        plain.clone_into(&mut self.plain);
        self
    }

    /// A flag with no short form, under one with (`-n, --network`).
    const fn long_only(mut self) -> Self {
        self.lead = "    ";
        self
    }

    fn width(&self) -> usize {
        self.lead.width() + self.lit.width() + self.plain.width()
    }
}

/// Writes help in the styles of clap's own.
pub(super) struct Pen {
    out: StyledStr,
    header: Style,
    literal: Style,
    note: Style,
}

impl Pen {
    fn new() -> Self {
        let styles = ui::help_styles();
        Self {
            out: StyledStr::new(),
            header: *styles.get_header(),
            literal: *styles.get_literal(),
            note: *styles.get_context(),
        }
    }

    fn text(&mut self, text: &str) {
        let _ = writeln!(self.out, "{text}");
    }

    fn blank(&mut self) {
        let _ = writeln!(self.out);
    }

    /// A heading; `word` is a catalog's, without the colon clap adds.
    fn heading(&mut self, word: &str) {
        let h = self.header;
        let _ = writeln!(self.out, "{h}{word}:{h:#}");
    }

    /// The usage lines, the first after `Usage:` and the rest under it.
    fn usage(&mut self, lines: &[(String, &str)]) {
        let (h, l) = (self.header, self.literal);
        let word = t!("clap.usage");
        let under = " ".repeat(word.width() + 1);
        for (i, (lit, plain)) in lines.iter().enumerate() {
            if i == 0 {
                let _ = writeln!(self.out, "{h}{word}{h:#} {l}{lit}{l:#}{plain}");
            } else {
                let _ = writeln!(self.out, "{under}{l}{lit}{l:#}{plain}");
            }
        }
    }

    /// A list, its descriptions in one column, as clap aligns a section.
    fn rows(&mut self, rows: &[Row]) {
        let l = self.literal;
        let column = rows.iter().map(Row::width).max().unwrap_or(0) + 2;
        for row in rows {
            let pad = " ".repeat(column - row.width());
            let _ = writeln!(
                self.out,
                "  {}{l}{}{l:#}{}{pad}{}",
                row.lead, row.lit, row.plain, row.about
            );
        }
    }

    /// A command under a remark, drawn as clap draws a command.
    fn command(&mut self, command: &str) {
        let l = self.literal;
        let _ = writeln!(self.out, "    {l}{command}{l:#}");
    }

    /// A remark under a list, drawn as clap draws its notes.
    fn note(&mut self, text: &str) {
        let n = self.note;
        let _ = writeln!(self.out, "  {n}{text}{n:#}");
    }
}

pub(super) fn overview_styled(role: Role, chains: &[Chain], asked: Option<&Asked>) -> StyledStr {
    let mut pen = Pen::new();
    pen.text(&match role {
        Role::Validator => t!("node_help.about.validator"),
        Role::Rpc => t!("node_help.about.rpc"),
        Role::Node => t!("node_help.about.node"),
    });
    pen.blank();
    let mut usage = vec![(
        format!("erpc {role} --chain"),
        " <chain> <COMMAND> [OPTIONS]",
    )];
    if role == Role::Rpc {
        usage.push(("erpc rpc call".to_owned(), " <METHOD> [PARAMS]"));
    }
    pen.usage(&usage);
    pen.blank();
    if role == Role::Rpc {
        pen.heading(&t!("node_help.heading.without_chain"));
        pen.rows(&[
            Row::new("call", t!("node_help.rpc.call")).with(" <METHOD> [PARAMS]"),
            Row::new("list-networks", t!("node_help.rpc.list_networks")),
        ]);
        pen.blank();
    }
    pen.heading(&t!("node_help.heading.chains"));
    let networks: Vec<Row> = chains
        .iter()
        .map(|c| Row::new(c.as_str(), c.networks().join(", ")))
        .collect();
    pen.rows(&networks);
    pen.blank();
    if role == Role::Validator {
        pen.heading(&t!("node_help.heading.no_validator"));
        pen.rows(&no_validator_rows());
        pen.note(&t!("node_help.no_validator.rpc"));
        pen.blank();
    }
    pen.heading(&t!("node_help.heading.commands"));
    let verbs: Vec<Row> = COMMON_VERBS
        .iter()
        .map(|v| {
            Row::new(
                v.name,
                verb_about(v.name).unwrap_or_else(|| v.about.to_owned()),
            )
        })
        .collect();
    pen.rows(&verbs);
    pen.note(&t!("node_help.commands.more"));
    pen.command(&format!("erpc {role} --chain <chain> --help"));
    pen.blank();
    pen.heading(&t!("clap.options"));
    pen.rows(&[
        Row::new("--chain", t!("node_help.option.chain"))
            .with(" <chain>")
            .long_only(),
        Row::new("-n, --network", t!("node_help.option.network")).with(" <network>"),
        Row::new("--name", t!("node_help.option.name"))
            .with(" <name>")
            .long_only(),
        Row::new("-h, --help", t!("clap.help")),
    ]);
    pen.blank();
    pen.heading(&t!("node_help.heading.examples"));
    pen.rows(&examples(
        role,
        chains.first().copied().unwrap_or(Chain::Solana),
    ));
    if let Some(asked) = asked {
        pen.blank();
        pen.text(&asked.said(role));
    }
    pen.out
}

/// The chains with no validator, grouped by why.
pub(super) fn no_validator_rows() -> Vec<Row> {
    let mut rows: Vec<(Vec<&str>, String)> = Vec::new();
    for chain in Chain::ALL {
        let Some(why) = no_validator(chain) else {
            continue;
        };
        match rows.iter_mut().find(|(_, said)| *said == why) {
            Some((names, _)) => names.push(chain.as_str()),
            None => rows.push((vec![chain.as_str()], why)),
        }
    }
    rows.into_iter()
        .map(|(names, why)| Row::new(names.join(", "), why))
        .collect()
}

/// Why `chain` has no validator, in the operator's language: the reason
/// [`Chain::validator_na_reason`] gives, said short when it is one erpc
/// has words for, else as it is.
pub(super) fn no_validator(chain: Chain) -> Option<String> {
    let reason = chain.validator_na_reason()?;
    Some(if reason.contains("proof-of-work") {
        t!("node_help.no_validator.mining")
    } else if reason.contains("rollup") {
        t!("node_help.no_validator.rollup")
    } else {
        reason.to_owned()
    })
}

/// What one of [`COMMON_VERBS`] does, in the operator's language; the
/// English is the verb's own `about`, which a test holds.
pub(super) fn verb_about(name: &str) -> Option<String> {
    Some(match name {
        "init" => t!("node_help.verb.init"),
        "deploy" => t!("node_help.verb.deploy"),
        "list" => t!("node_help.verb.list"),
        "status" => t!("node_help.verb.status"),
        "logs" => t!("node_help.verb.logs"),
        "start" => t!("node_help.verb.start"),
        "stop" => t!("node_help.verb.stop"),
        "restart" => t!("node_help.verb.restart"),
        "update" => t!("node_help.verb.update"),
        "update-config" => t!("node_help.verb.update_config"),
        "plan" => t!("node_help.verb.plan"),
        "destroy" => t!("node_help.verb.destroy"),
        _ => return None,
    })
}

/// The examples: a chain's help, its `list` only where that runs on a
/// machine with nothing set up (solana's, which needs neither a network
/// nor a vault), the default chain, and for rpc one `call`, which needs a
/// sign-in (`erpc login`) as any request to ERPC's shared RPC does.
pub(super) fn examples(role: Role, chain: Chain) -> Vec<Row> {
    let mut rows = vec![Row::new(
        format!("erpc {role} --chain {chain} --help"),
        t!("node_help.example.help", chain),
    )];
    if chain == Chain::Solana {
        rows.push(Row::new(
            format!("erpc {role} --chain {chain} list"),
            t!("node_help.example.list", chain),
        ));
    }
    rows.push(Row::new(
        format!("erpc config set default_chain {chain}"),
        t!("node_help.example.default", role),
    ));
    if role == Role::Rpc {
        rows.push(Row::new(
            "erpc rpc call getSlot",
            t!("node_help.example.call"),
        ));
    }
    rows
}
