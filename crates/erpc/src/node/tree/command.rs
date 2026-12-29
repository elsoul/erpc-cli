// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::{Arg, Command};
use erpc_core::chain::{COMMON_VERBS, Chain, Role, Verb};

use super::{arc_args, solana_rpc_args};
use crate::cli::ui;

/// The clap tree for `role` on `chain`.
pub(crate) fn command(role: Role, chain: Chain) -> Command {
    let networks: Vec<&'static str> = chain.networks().to_vec();
    let mut command = Command::new(role.as_str())
        .bin_name(format!("erpc {role}"))
        .styles(ui::help_styles())
        .about(format!("{role} commands on {chain}"))
        .arg(
            Arg::new("chain")
                .long("chain")
                .global(true)
                .help(format!("The chain: {}", crate::node::help::names_of(role))),
        )
        .arg(
            Arg::new("network")
                .long("network")
                .short('n')
                .global(true)
                .value_parser(networks)
                .help("The network; mainnet changes need --chain on the command line too"),
        )
        .arg(
            Arg::new("name")
                .long("name")
                .global(true)
                .help("The host, by its inventory name"),
        );
    if role == Role::Rpc {
        command = command.after_help(
            "Send a request with erpc rpc call <METHOD> [PARAMS]. See erpc rpc call --help.",
        );
    }
    if role == Role::Validator && chain == Chain::Arc {
        command = command.about("Dedicated Arc validator preparation; production activation requires qualified signing history")
            .after_help("Preparation runs an observer with separate peer custody. Remote consensus signer keys remain external; use plan for the unresolved production history prerequisite.");
    }
    if role == Role::Validator && chain == Chain::Robinhood {
        command = command.about("Admitted Robinhood Defensive validators; original observing mode is the default")
            .after_help("Use plan and external administrator admission before explicit active deployment. RPC followers remain a separate role.");
    }
    for verb in COMMON_VERBS {
        let sub = Command::new(verb.name).about(verb.about);
        command = command.subcommand(common_args(sub, verb, role, chain));
    }
    if role == Role::Validator && chain == Chain::Arbitrum {
        command = crate::chains::arbitrum::tree::extras(command);
    }
    if role == Role::Validator && chain == Chain::Robinhood {
        command = crate::chains::robinhood::tree::extras(command);
    }
    if role == Role::Validator && chain == Chain::Eth {
        command = crate::chains::eth::validator_tree::extras(command);
    }
    if role == Role::Validator && chain == Chain::Hyperliquid {
        command = command.subcommand(crate::chains::hyperliquid::aqa::command());
    }
    if role == Role::Validator && chain == Chain::Solana {
        command = command.subcommand(keys_command()).subcommand(
            Command::new("vote-account")
                .about("Create the validator's vote account on chain and register its BLS key")
                .arg(
                    Arg::new("yes")
                        .long("yes")
                        .short('y')
                        .action(clap::ArgAction::SetTrue)
                        .help("Do not ask before sending a transaction"),
                ),
        );
    }
    if chain == Chain::Avax {
        for verb in crate::chains::avax::tree::EXTRA {
            command = command.subcommand(crate::chains::avax::tree::args(
                Command::new(verb.name).about(verb.about),
                verb,
            ));
        }
    }
    if chain == Chain::Monad {
        command = crate::chains::monad::tree::add_extras(command, role == Role::Validator);
    }
    command = arc_validator_extras(command, role, chain);
    if chain == Chain::Solana && matches!(role, Role::Rpc | Role::Validator) {
        command = command.subcommand(crate::chains::solana::migration::command());
    }
    registration_command(command, role, chain)
}

pub(super) fn arc_validator_extras(mut command: Command, role: Role, chain: Chain) -> Command {
    if role == Role::Validator && chain == Chain::Arc {
        for verb in crate::chains::arc::validator::tree::EXTRA {
            command = command.subcommand(crate::chains::arc::validator::tree::args(
                Command::new(verb.name).about(verb.about),
                verb,
            ));
        }
    }
    command
}

pub(super) fn common_args(mut sub: Command, verb: &Verb, role: Role, chain: Chain) -> Command {
    if role == Role::Validator && chain == Chain::Arc {
        sub = crate::chains::arc::validator::tree::args(sub, verb);
    }
    if role == Role::Validator && chain == Chain::Solana {
        match verb.name {
            "init" => sub = init_args(sub),
            "deploy" | "status" => sub = deploy_args(sub, verb.name == "deploy"),
            _ => {}
        }
    }
    if role == Role::Rpc && chain == Chain::Arc {
        sub = arc_args(sub, verb);
    }
    if role == Role::Rpc && chain == Chain::Solana {
        sub = solana_rpc_args(sub, verb);
    }
    if chain == Chain::Solana && matches!(role, Role::Rpc | Role::Validator) {
        sub = crate::chains::solana::native::args(sub, verb);
    }
    if role == Role::Rpc && chain == Chain::Eth {
        sub = crate::chains::eth::tree::args(sub, verb);
    }
    if role == Role::Validator && chain == Chain::Eth {
        sub = crate::chains::eth::validator_tree::common(sub, verb);
    }
    if chain == Chain::Avax {
        sub = crate::chains::avax::tree::args(sub, verb);
    }
    if chain == Chain::Sui && matches!(role, Role::Rpc | Role::Node | Role::Validator) {
        sub = crate::chains::sui::tree::args(sub, verb, role == Role::Validator);
    }
    if role == Role::Rpc && matches!(chain, Chain::Optimism | Chain::Base | Chain::Soneium) {
        sub = crate::chains::rollup::tree::args(sub, verb);
    }
    if role == Role::Rpc && chain == Chain::Bitcoin {
        sub = crate::chains::bitcoin::tree::args(sub, verb);
    }
    if matches!(role, Role::Rpc | Role::Validator) && chain == Chain::Near {
        sub = crate::chains::near::tree::args(sub, verb, role == Role::Validator);
    }
    if matches!(role, Role::Rpc | Role::Validator) && chain == Chain::Bsc {
        sub = crate::chains::bsc::tree::args(sub, verb, role == Role::Validator);
    }
    if chain == Chain::Kaia {
        sub = crate::chains::kaia::tree::args(sub, verb, role == Role::Validator);
    }
    if role == Role::Validator && chain == Chain::Arbitrum {
        sub = crate::chains::arbitrum::tree::args(sub, verb);
    }
    if role == Role::Validator && chain == Chain::Robinhood {
        sub = crate::chains::robinhood::tree::args(sub, verb);
    }
    if role == Role::Rpc && matches!(chain, Chain::Arbitrum | Chain::Robinhood) {
        sub = crate::chains::nitro::tree::args(sub, verb);
    }
    if chain == Chain::Monad {
        sub = crate::chains::monad::tree::args(sub, verb, role == Role::Validator);
    }
    if matches!(role, Role::Rpc | Role::Validator) && chain == Chain::Polygon {
        sub = crate::chains::polygon::tree::args(sub, verb, role == Role::Validator);
    }
    if chain == Chain::Hyperliquid {
        sub = crate::chains::hyperliquid::tree::args(sub, verb);
        if role == Role::Validator {
            sub = crate::chains::hyperliquid::validator::args(sub, verb);
        }
    }
    if chain == Chain::Tron {
        sub = crate::chains::tron::tree::args(sub, verb, role == Role::Validator);
    }
    sub
}

pub(super) fn registration_command(mut command: Command, role: Role, chain: Chain) -> Command {
    if role == Role::Validator {
        let registration = Command::new("registration");
        command = match chain {
            Chain::Solana => command.subcommand(crate::chains::solana::registration::command()),
            Chain::Robinhood => {
                command.subcommand(crate::chains::robinhood::admission::args(registration))
            }
            Chain::Sui => command.subcommand(crate::chains::sui::tree::args(
                registration,
                &crate::chains::sui::tree::REGISTRATION,
                true,
            )),
            Chain::Polygon => command.subcommand(crate::chains::polygon::tree::args(
                registration,
                &crate::chains::polygon::tree::REGISTRATION,
                true,
            )),
            Chain::Near => command.subcommand(crate::chains::near::tree::args(
                registration,
                &crate::chains::near::tree::REGISTRATION,
                true,
            )),
            Chain::Tron => command.subcommand(crate::chains::tron::tree::args(
                registration,
                &crate::chains::tron::tree::REGISTRATION,
                true,
            )),
            _ => command,
        };
    }
    command
}

/// The flags of `erpc v deploy` and `erpc v status`.
pub(super) fn deploy_args(sub: Command, asks: bool) -> Command {
    use clap::ArgAction;
    use clap::value_parser;
    let sub = sub
        .arg(
            Arg::new("host-name").long("host-name").help(
                "Which of the validator's hosts, by inventory name, when it has more than one",
            ),
        )
        .arg(
            Arg::new("ssh-key")
                .long("ssh-key")
                .value_parser(value_parser!(std::path::PathBuf))
                .help("The .pub file of the key that logs in as solv"),
        )
        .arg(
            Arg::new("ssh-agent")
                .long("ssh-agent")
                .value_parser(value_parser!(std::path::PathBuf))
                .help("The SSH agent's socket (default: 1Password's agent, else SSH_AUTH_SOCK)"),
        );
    if asks {
        sub.arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue)
                .help("Do not ask before running"),
        )
    } else {
        sub
    }
}

/// The flags of `erpc v init`.
pub(super) fn init_args(sub: Command) -> Command {
    use clap::ArgAction;
    use clap::value_parser;
    sub.arg(Arg::new("host").long("host").help("The server's address"))
        .arg(
            Arg::new("user")
                .long("user")
                .default_value("ubuntu")
                .help("The user that logs in before solv exists"),
        )
        .arg(
            Arg::new("port")
                .long("port")
                .default_value("22")
                .value_parser(value_parser!(u16))
                .help("The SSH port"),
        )
        .arg(
            Arg::new("spare")
                .long("spare")
                .action(ArgAction::SetTrue)
                .help("Add the server as a spare of an existing validator"),
        )
        .arg(
            Arg::new("ssh-key")
                .long("ssh-key")
                .value_parser(value_parser!(std::path::PathBuf))
                .help("The .pub file of the key that logs in; it is authorized for solv too"),
        )
        .arg(
            Arg::new("ssh-agent")
                .long("ssh-agent")
                .value_parser(value_parser!(std::path::PathBuf))
                .help("The SSH agent's socket (default: 1Password's agent, else SSH_AUTH_SOCK)"),
        )
        .arg(
            Arg::new("fingerprint")
                .long("fingerprint")
                .help("The server's host key fingerprint, SHA256:…, to pin without asking"),
        )
        .arg(
            Arg::new("vault")
                .long("vault")
                .help("The 1Password vault id for this network, when none is saved yet"),
        )
        .arg(
            Arg::new("client")
                .long("client")
                .default_value("agave")
                .value_parser(["agave", "jito", "allnodes-jito", "firedancer"])
                .help("The validator client (firedancer is the full Firedancer)"),
        )
        .arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue)
                .help("Do not ask before writing"),
        )
        .args(key_source_args(true))
}

/// The flags that name where a validator's keys come from.
pub(super) fn key_source_args(with_identity: bool) -> Vec<Arg> {
    const FORMS: &str = "new, op://<vault>/<item>/keypair, a file (such as ~/.slv/keys/<pubkey>.json), \
                         node:<host>:<path>, ssh:<user>@<address>:<path>";
    let mut out = Vec::new();
    if with_identity {
        out.push(Arg::new("identity").long("identity").help(format!(
            "Where the identity comes from (default: new): {FORMS}"
        )));
    }
    out.push(Arg::new("vote-account").long("vote-account").help(format!(
        "Where the vote account's key comes from (default: new): {FORMS}, or its public key"
    )));
    out.push(Arg::new("authority").long("authority").help(format!(
        "Where the withdraw authority comes from (default: new): {FORMS}, or its public key"
    )));
    out.push(
        Arg::new("source-fingerprint")
            .long("source-fingerprint")
            .help("The host key fingerprint, SHA256:…, of the machine an ssh: key is read from"),
    );
    out
}

/// `erpc v keys`: its flags.
pub(super) fn keys_command() -> Command {
    use clap::ArgAction;
    use clap::value_parser;
    Command::new("keys")
        .about("Show a validator's keys, and make or import its vote account key and withdraw authority")
        .args(key_source_args(false))
        .arg(
            Arg::new("ssh-key")
                .long("ssh-key")
                .value_parser(value_parser!(std::path::PathBuf))
                .help("The .pub of the key that logs in, to read a key from node: or ssh:"),
        )
        .arg(
            Arg::new("ssh-agent")
                .long("ssh-agent")
                .value_parser(value_parser!(std::path::PathBuf))
                .help("The SSH agent's socket"),
        )
        .arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue)
                .help("Do not ask before writing"),
        )
}
