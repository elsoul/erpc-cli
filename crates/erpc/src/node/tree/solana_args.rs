// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::{Arg, Command};
use erpc_core::chain::Verb;

pub(super) fn solana_rpc_init_base_args() -> Vec<Arg> {
    use clap::value_parser;
    vec![
        Arg::new("host").long("host").help("The server's address"),
        Arg::new("user")
            .long("user")
            .default_value("ubuntu")
            .help("The management SSH user (existing solv initialization keeps its original workflow)"),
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
        Arg::new("client")
            .long("client")
            .value_parser(["jito", "agave"])
            .help("Native uses qualified Agave; existing solv profiles retain their client"),
        Arg::new("type")
            .long("type")
            .value_parser(["send-tx", "index", "grpc", "index-grpc"])
            .help(
                "The RPC type: send-tx, index (with Old Faithful), grpc (Yellowstone) or index-grpc",
            ),
    ]
}

/// What each verb does on a Solana RPC node, for `--help`.
pub(super) fn solana_rpc_about(verb: &Verb) -> &'static str {
    match verb.name {
        "init" => {
            "Prepare isolated native accounts and original node ownership; resume existing solv nodes in place"
        }
        "deploy" => {
            "Build the qualified client, confirm ingress and start the original node identity"
        }
        "list" => "List the Solana RPC nodes in the inventory",
        "status" => {
            "Verify the selected backend's process, network synchronization and RPC ingress"
        }
        "logs" => "Show the validator's log, or a service's journal",
        "start" => "Start the original node through its recorded backend",
        "stop" => "Stop the original node through its recorded backend",
        "restart" => "Restart the original node through its recorded backend",
        "update" => "Build another client release and restart the validator on it",
        "update-config" => {
            "Apply startup and access settings through the recorded backend's guarded deployment"
        }
        "plan" => "Show what deploy, update or update-config would change, without changing it",
        "destroy" => {
            "Retire the node; native ownership retains data, encrypted custody and filtering"
        }
        _ => verb.about,
    }
}

/// The flags of each `erpc r --chain solana` verb: how to log in, the verb's
/// own, and `--yes` on anything that changes the node.
pub(super) fn solana_rpc_args(sub: Command, verb: &Verb) -> Command {
    use clap::ArgAction;
    use clap::value_parser;
    let mut sub = sub.about(solana_rpc_about(verb));
    if verb.name != "list" {
        sub = sub
            .arg(
                Arg::new("ssh-key")
                    .long("ssh-key")
                    .value_parser(value_parser!(std::path::PathBuf))
                    .help("The management SSH public key file; new native nodes keep management separate"),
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
    sub = sub.args(solana_rpc_verb_args(verb.name));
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

/// The flags only one Solana RPC verb, or a few, take.
// One table of every verb's flags reads better than pieces of it.
pub(super) fn solana_rpc_verb_args(verb: &str) -> Vec<Arg> {
    use clap::ArgAction;
    use clap::value_parser;
    let allow_lists = || {
        [
            (
                "rpc-allow",
                "Who may reach JSON-RPC (7211), WebSocket (7212), gRPC (10000) and Old Faithful (8888)",
            ),
            ("management-allow", "Who may reach SSH, besides this machine"),
            ("monitoring-allow", "Who may scrape the metrics ports (9100, 8999, 7999)"),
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
    let version = || {
        Arg::new("version").long("version").help(
            "The client release: an agave or jito tag (v4.3.2, v4.3.2-jito); default: the recommended one",
        )
    };
    let geyser = || {
        Arg::new("geyser-version").long("geyser-version").help(
            "The Yellowstone gRPC tag for the gRPC types (default: the newest built for the client's agave)",
        )
    };
    let service = || {
        Arg::new("service")
            .long("service")
            .default_value("validator")
            .value_parser(["validator", "faithful"])
            .help("The validator (solv), or Old Faithful")
    };
    match verb {
        "init" => {
            let mut args = solana_rpc_init_base_args();
            args.push(version());
            args.push(geyser());
            args.extend(allow_lists());
            args
        }
        "update" => vec![version(), geyser()],
        "update-config" => allow_lists().into(),
        "logs" => vec![
            Arg::new("source")
                .long("source")
                .default_value("validator")
                .value_parser(["validator", "journal", "faithful", "firewall"])
                .help(
                    "The validator's log, its unit's journal, Old Faithful's journal, or the firewall's",
                ),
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
        "start" | "stop" | "restart" => vec![service()],
        "plan" => {
            let mut args = vec![
                Arg::new("change")
                    .long("change")
                    .default_value("deploy")
                    .value_parser(["deploy", "update", "update-config"])
                    .help("Which change to show"),
                version(),
                geyser(),
            ];
            args.extend(allow_lists());
            args
        }
        "destroy" => vec![
            Arg::new("purge-data")
                .long("purge-data")
                .action(ArgAction::SetTrue)
                .help("Also delete the ledger, accounts and snapshots (the 1Password item is kept)"),
        ],
        _ => Vec::new(),
    }
}
