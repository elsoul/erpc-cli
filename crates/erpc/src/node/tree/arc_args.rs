// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::{Arg, Command};
use erpc_core::chain::Verb;

/// What each verb does on an Arc RPC node, for `--help`.
pub(super) fn arc_about(verb: &Verb) -> &'static str {
    match verb.name {
        "init" => {
            "Check the server, pin the release, make the consensus key in 1Password and prepare the host"
        }
        "deploy" => {
            "Install the pinned release, fetch snapshots, apply the firewall and start both layers"
        }
        "list" => "List the Arc RPC nodes in the inventory",
        "status" => "Show both layers' state, the head and its lag behind the public endpoint",
        "logs" => "Show the journal of one layer or both",
        "start" => "Start the execution layer, then the consensus layer",
        "stop" => "Stop the consensus layer, then the execution layer",
        "restart" => "Restart both layers in order, then check the head moves",
        "update" => {
            "Move to a carried qualified release while preserving the highest opened source floor"
        }
        "update-config" => "Apply configuration through a fenced original-runtime deployment",
        "plan" => "Show what deploy, update or update-config would change, without changing it",
        "destroy" => "Retire original services while retaining data, key, receipts and filtering",
        _ => verb.about,
    }
}

/// The flags of each `erpc r --chain arc` verb: how to log in, the verb's
/// own, and `--yes` on anything that changes the node.
pub(super) fn arc_args(sub: Command, verb: &Verb) -> Command {
    use clap::ArgAction;
    use clap::value_parser;
    let mut sub = sub.about(arc_about(verb));
    if verb.name != "list" {
        sub = sub
            .arg(
                Arg::new("ssh-key")
                    .long("ssh-key")
                    .value_parser(value_parser!(std::path::PathBuf))
                    .help("The .pub file of the key that logs in"),
            )
            .arg(
                Arg::new("ssh-agent")
                    .long("ssh-agent")
                    .value_parser(value_parser!(std::path::PathBuf))
                    .help(
                        "The SSH agent's socket (default: 1Password's agent, else SSH_AUTH_SOCK)",
                    ),
            );
    }
    sub = sub.args(arc_verb_args(verb.name));
    if verb.read_only {
        sub
    } else {
        sub.arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue)
                .help("Do not ask before changing the node"),
        )
    }
}

/// `debug` and `trace`, and a provider node's peers from Arc's onboarding:
/// the flags init and update-config share.
pub(super) fn arc_kind_args() -> [Arg; 3] {
    use clap::ArgAction;
    use clap::value_parser;
    [
        Arg::new("debug-api")
            .long("debug-api")
            .num_args(0..=1)
            .default_missing_value("true")
            .value_parser(value_parser!(bool))
            .help("Serve debug and trace too (not on provider nodes); --debug-api false turns them off"),
        Arg::new("trusted-peers")
            .long("trusted-peers")
            .action(ArgAction::Append)
            .value_delimiter(',')
            .help("Provider nodes: the execution-layer peers from onboarding, enode URLs; replaces the stored list"),
        Arg::new("sentry-peers")
            .long("sentry-peers")
            .action(ArgAction::Append)
            .value_delimiter(',')
            .help("Provider nodes: the consensus-layer sentries from onboarding, multiaddrs; replaces the stored list"),
    ]
}

/// `destroy`'s flags.
pub(super) fn arc_destroy_args() -> Vec<Arg> {
    use clap::ArgAction;
    vec![
        Arg::new("purge-data")
            .long("purge-data")
            .action(ArgAction::SetTrue)
            .help("Unsupported: original Arc chain history is retained"),
        Arg::new("forget")
            .long("forget")
            .action(ArgAction::SetTrue)
            .requires("purge-data")
            .help("Unsupported: retain the original inventory item and its consensus-key binding"),
    ]
}

/// The flags only one Arc verb, or a few, take.
pub(super) fn arc_migration_args() -> Vec<Arg> {
    use clap::{ArgAction, value_parser};
    let mut args = Vec::new();
    args.push(Arg::new("migrate-authority").long("migrate-authority").action(ArgAction::SetTrue).help("Explicitly qualify a supported existing managed Arc host from independent original account/source records; leaves it retired"));
    for id in [
        "original-passwd",
        "original-group",
        "original-machine-id",
        "original-client-record",
    ] {
        args.push(
            Arg::new(id)
                .long(id)
                .value_parser(value_parser!(std::path::PathBuf))
                .requires("migrate-authority")
                .required_if_eq("migrate-authority", "true"),
        );
    }
    args
}

pub(super) fn arc_verb_args(verb: &str) -> Vec<Arg> {
    use clap::ArgAction;
    use clap::value_parser;
    let allow_lists = || {
        [
            ("rpc-allow", "Who may reach JSON-RPC (8545) and WebSocket (8546)"),
            ("management-allow", "Who may reach SSH, besides this machine"),
            ("monitoring-allow", "Who may scrape the metrics ports"),
        ]
        .map(|(id, what)| {
            Arg::new(id)
                .long(id)
                .action(ArgAction::Append)
                .value_delimiter(',')
                .help(format!(
                    "{what}: IPv4 addresses or CIDRs, repeated or comma-separated; replaces the stored list"
                ))
        })
    };
    let layer = || {
        Arg::new("layer")
            .long("layer")
            .default_value("both")
            .value_parser(["execution", "consensus", "both"])
            .help("Which layer: the execution layer, the consensus layer, or both in order")
    };
    let version = || {
        Arg::new("version")
            .long("version")
            .help("The source-qualified native tag in the carried execution catalog (v0.8.1)")
    };
    match verb {
        "init" => {
            let mut args = vec![
                Arg::new("host").long("host").help("The server's address"),
                Arg::new("user")
                    .long("user")
                    .default_value("ubuntu")
                    .help("The sudo user erpc logs in as"),
                Arg::new("port")
                    .long("port")
                    .default_value("22")
                    .value_parser(value_parser!(u16))
                    .help("The SSH port"),
                Arg::new("fingerprint")
                    .long("fingerprint")
                    .help("The server's host key fingerprint, SHA256:…, to pin without asking"),
                Arg::new("vault")
                    .long("vault")
                    .help("The 1Password vault id for this network, when none is saved yet"),
                version(),
                Arg::new("type")
                    .long("type")
                    .value_parser(erpc_chain_arc::kind::RpcType::NAMES)
                    .help("full: follows the public relays, keeps recent history (default); archive: keeps all history; provider: an RPC provider node Arc onboarded, peering with its sentries. Fixed once stored"),
            ];
            args.extend(arc_migration_args());
            args.extend(allow_lists());
            args.extend(arc_kind_args());
            args
        }
        "deploy" => vec![
            Arg::new("restore-custody").long("restore-custody").action(ArgAction::SetTrue).help("Restore the same original key after fenced shutdown, retaining old ciphertext, then continue deployment"),
            Arg::new("reset-bootstrap").long("reset-bootstrap").action(ArgAction::SetTrue).help("Quarantine an interrupted initial snapshot and retry; refuses active or promoted history"),
        ],
        "update" => vec![version()],
        "update-config" => {
            let mut args: Vec<Arg> = allow_lists().into();
            args.extend(arc_kind_args());
            args
        }
        "logs" => vec![
            layer(),
            Arg::new("lines")
                .long("lines")
                .default_value("100")
                .value_parser(value_parser!(u32))
                .help("How many lines from the end"),
            Arg::new("follow")
                .long("follow")
                .short('f')
                .action(ArgAction::SetTrue)
                .help("Keep printing new lines"),
        ],
        "start" | "stop" | "restart" => vec![layer()],
        "plan" => {
            let mut args = vec![
                Arg::new("change")
                    .long("change")
                    .default_value("deploy")
                    .value_parser(["deploy", "update", "update-config"])
                    .help("Which change to show"),
                version(),
            ];
            // What update-config would be given, to show what it changes.
            args.extend(allow_lists());
            args.extend(arc_kind_args());
            args
        }
        "destroy" => arc_destroy_args(),
        _ => Vec::new(),
    }
}
