// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::ArgMatches;
use erpc_core::chain::{Role, Verb};

use crate::account::commands::Outcome;

pub(super) fn polygon_backend(
    role: Role,
    verb: &Verb,
    sub: &ArgMatches,
    network: Option<&str>,
    json: bool,
) -> Outcome {
    crate::chains::polygon::rpc::run_role(
        if role == Role::Validator {
            "validator"
        } else {
            "fullnode"
        },
        verb.name,
        sub,
        network,
        json,
    )
}

pub(super) async fn solana_validator_init(
    sub: &ArgMatches,
    network: Option<&str>,
    host: Option<&str>,
    json: bool,
) -> Outcome {
    let Some(name) = host else {
        return Outcome::Usage("`erpc v init` needs --name, the validator's name".to_owned());
    };
    let args = crate::chains::solana::validator::init::Args {
        network: network.unwrap_or_default().to_owned(),
        name: name.to_owned(),
        host: sub.get_one::<String>("host").cloned(),
        user: sub.get_one::<String>("user").cloned().unwrap_or_default(),
        port: sub.get_one::<u16>("port").copied().unwrap_or(22),
        spare: sub.get_flag("spare"),
        ssh_key: sub.get_one::<std::path::PathBuf>("ssh-key").cloned(),
        ssh_agent: sub.get_one::<std::path::PathBuf>("ssh-agent").cloned(),
        fingerprint: sub.get_one::<String>("fingerprint").cloned(),
        vault: sub.get_one::<String>("vault").cloned(),
        client: sub
            .get_one::<String>("client")
            .cloned()
            .unwrap_or_else(|| "agave".to_owned()),
        yes: sub.get_flag("yes"),
        identity: sub.get_one::<String>("identity").cloned(),
        vote_account: sub.get_one::<String>("vote-account").cloned(),
        authority: sub.get_one::<String>("authority").cloned(),
        source_fingerprint: sub.get_one::<String>("source-fingerprint").cloned(),
    };
    crate::chains::solana::validator::init::run(args, json).await
}

/// The strings of a repeatable flag, or `None` when it was not given.
pub(super) fn many(sub: &ArgMatches, id: &str) -> Option<Vec<String>> {
    sub.try_get_many::<String>(id)
        .ok()
        .flatten()
        .map(|v| v.cloned().collect())
}

/// Runs an `erpc r --chain arc` verb.
pub(super) fn arc_migration_inputs(sub: &ArgMatches) -> crate::chains::arc::migration::Inputs {
    crate::chains::arc::migration::Inputs {
        enabled: sub.get_flag("migrate-authority"),
        passwd: sub
            .get_one::<std::path::PathBuf>("original-passwd")
            .cloned(),
        group: sub.get_one::<std::path::PathBuf>("original-group").cloned(),
        machine: sub
            .get_one::<std::path::PathBuf>("original-machine-id")
            .cloned(),
        source: sub
            .get_one::<std::path::PathBuf>("original-client-record")
            .cloned(),
    }
}

pub(super) async fn arc(
    verb: &Verb,
    sub: &ArgMatches,
    network: Option<&str>,
    name: Option<&str>,
    json: bool,
) -> Outcome {
    let login = login(sub);
    let yes = sub
        .try_get_one::<bool>("yes")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false);
    if verb.name == "list" {
        return crate::chains::arc::ops::list(network, json);
    }
    let (Some(network), Some(name)) = (network, name) else {
        return Outcome::Usage(format!(
            "`erpc r --chain arc {}` needs --network and --name, the node's name",
            verb.name
        ));
    };
    match verb.name {
        "init" => {
            let args = crate::chains::arc::init::Args {
                network: network.to_owned(),
                name: name.to_owned(),
                host: sub.get_one::<String>("host").cloned(),
                user: sub.get_one::<String>("user").cloned().unwrap_or_default(),
                port: sub.get_one::<u16>("port").copied().unwrap_or(22),
                fingerprint: sub.get_one::<String>("fingerprint").cloned(),
                vault: sub.get_one::<String>("vault").cloned(),
                version: sub.get_one::<String>("version").cloned(),
                rpc_allow: many(sub, "rpc-allow"),
                management_allow: many(sub, "management-allow"),
                monitoring_allow: many(sub, "monitoring-allow"),
                kind: arc_kind(sub),
                login,
                yes,
                migration: arc_migration_inputs(sub),
            };
            crate::chains::arc::init::run(args, json).await
        }
        "status" | "logs" | "start" | "stop" | "restart" => {
            let args = crate::chains::arc::ops::Args {
                network: network.to_owned(),
                name: name.to_owned(),
                login,
            };
            arc_ops(verb.name, &args, sub, yes, json)
        }
        _ => {
            let args = crate::chains::arc::deploy::Args {
                network: network.to_owned(),
                name: name.to_owned(),
                login,
                yes,
                version: sub.try_get_one::<String>("version").ok().flatten().cloned(),
                rpc_allow: many(sub, "rpc-allow"),
                management_allow: many(sub, "management-allow"),
                monitoring_allow: many(sub, "monitoring-allow"),
                kind: arc_kind(sub),
                purge_data: sub
                    .try_get_one::<bool>("purge-data")
                    .ok()
                    .flatten()
                    .copied()
                    .unwrap_or(false),
                forget: sub
                    .try_get_one::<bool>("forget")
                    .ok()
                    .flatten()
                    .copied()
                    .unwrap_or(false),
                restore_custody: sub
                    .try_get_one::<bool>("restore-custody")
                    .ok()
                    .flatten()
                    .copied()
                    .unwrap_or(false),
                reset_bootstrap: sub
                    .try_get_one::<bool>("reset-bootstrap")
                    .ok()
                    .flatten()
                    .copied()
                    .unwrap_or(false),
                change: sub
                    .try_get_one::<String>("change")
                    .ok()
                    .flatten()
                    .cloned()
                    .unwrap_or_else(|| "deploy".to_owned()),
            };
            match verb.name {
                "deploy" => crate::chains::arc::deploy::deploy(&args, json),
                "update-config" => crate::chains::arc::deploy::update_config(&args, json),
                "update" => crate::chains::arc::deploy::update(&args, json).await,
                "plan" => crate::chains::arc::deploy::plan(&args, json).await,
                "destroy" => crate::chains::arc::deploy::destroy(&args, json),
                other => Outcome::Usage(format!("{other} is not an Arc RPC verb")),
            }
        }
    }
}

/// The login flags every node verb but `list` takes.
pub(super) fn login(sub: &ArgMatches) -> crate::node::host::Login {
    crate::node::host::Login::from_args(sub)
}

/// A string flag a verb may not have.
pub(super) fn opt(sub: &ArgMatches, id: &str) -> Option<String> {
    sub.try_get_one::<String>(id).ok().flatten().cloned()
}

/// A switch a verb may not have.
pub(super) fn flag(sub: &ArgMatches, id: &str) -> bool {
    sub.try_get_one::<bool>(id)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

/// Runs an `erpc r --chain solana` verb.
pub(super) async fn solana_rpc(
    verb: &Verb,
    sub: &ArgMatches,
    network: Option<&str>,
    name: Option<&str>,
    json: bool,
) -> Outcome {
    use erpc_ssh::arc::Action;
    if verb.name == "list" {
        return crate::chains::solana::rpc::ops::list(network, json);
    }
    let (Some(network), Some(name)) = (network, name) else {
        return Outcome::Usage(format!(
            "`erpc r --chain solana {}` needs --network and --name, the node's name",
            verb.name
        ));
    };
    let yes = flag(sub, "yes");
    match verb.name {
        "init" => {
            let args = crate::chains::solana::rpc::init::Args {
                network: network.to_owned(),
                name: name.to_owned(),
                host: opt(sub, "host"),
                user: opt(sub, "user").unwrap_or_default(),
                port: sub.get_one::<u16>("port").copied().unwrap_or(22),
                fingerprint: opt(sub, "fingerprint"),
                vault: opt(sub, "vault"),
                client: opt(sub, "client"),
                rpc_type: opt(sub, "type"),
                version: opt(sub, "version"),
                geyser_version: opt(sub, "geyser-version"),
                rpc_allow: many(sub, "rpc-allow"),
                management_allow: many(sub, "management-allow"),
                monitoring_allow: many(sub, "monitoring-allow"),
                login: login(sub),
                yes,
            };
            crate::chains::solana::rpc::init::run(args, json).await
        }
        "status" | "logs" | "start" | "stop" | "restart" => {
            let args = crate::chains::solana::rpc::ops::Args {
                network: network.to_owned(),
                name: name.to_owned(),
                login: login(sub),
            };
            let service = opt(sub, "service").unwrap_or_else(|| "validator".to_owned());
            match verb.name {
                "status" => crate::chains::solana::rpc::ops::status(&args, json),
                "logs" => crate::chains::solana::rpc::ops::logs(
                    &args,
                    &opt(sub, "source").unwrap_or_else(|| "validator".to_owned()),
                    sub.get_one::<u32>("lines").copied().unwrap_or(100),
                    sub.get_flag("follow"),
                ),
                "start" => crate::chains::solana::rpc::ops::service(
                    &args,
                    Action::Start,
                    &service,
                    yes,
                    json,
                ),
                "stop" => crate::chains::solana::rpc::ops::service(
                    &args,
                    Action::Stop,
                    &service,
                    yes,
                    json,
                ),
                _ => crate::chains::solana::rpc::ops::service(
                    &args,
                    Action::Restart,
                    &service,
                    yes,
                    json,
                ),
            }
        }
        _ => {
            let args = crate::chains::solana::rpc::deploy::Args {
                network: network.to_owned(),
                name: name.to_owned(),
                login: login(sub),
                yes,
                version: opt(sub, "version"),
                geyser_version: opt(sub, "geyser-version"),
                rpc_allow: many(sub, "rpc-allow"),
                management_allow: many(sub, "management-allow"),
                monitoring_allow: many(sub, "monitoring-allow"),
                purge_data: flag(sub, "purge-data"),
                change: opt(sub, "change").unwrap_or_else(|| "deploy".to_owned()),
            };
            match verb.name {
                "deploy" => crate::chains::solana::rpc::deploy::deploy(&args, json),
                "update-config" => crate::chains::solana::rpc::deploy::update_config(&args, json),
                "update" => crate::chains::solana::rpc::deploy::update(&args, json).await,
                "plan" => crate::chains::solana::rpc::deploy::plan(&args, json).await,
                "destroy" => crate::chains::solana::rpc::deploy::destroy(&args, json),
                other => Outcome::Usage(format!("{other} is not a Solana RPC verb")),
            }
        }
    }
}

/// The type flags a verb was given; a verb without them gives none.
pub(super) fn arc_kind(sub: &ArgMatches) -> crate::chains::arc::rpc::KindFlags {
    crate::chains::arc::rpc::KindFlags {
        rpc_type: sub.try_get_one::<String>("type").ok().flatten().cloned(),
        debug_api: sub.try_get_one::<bool>("debug-api").ok().flatten().copied(),
        trusted_peers: many(sub, "trusted-peers"),
        sentry_peers: many(sub, "sentry-peers"),
    }
}

/// The Arc verbs that read a node or run its services.
pub(super) fn arc_ops(
    verb: &str,
    args: &crate::chains::arc::ops::Args,
    sub: &ArgMatches,
    yes: bool,
    json: bool,
) -> Outcome {
    use erpc_ssh::arc::Action;
    let layer = sub
        .try_get_one::<String>("layer")
        .ok()
        .flatten()
        .map_or("both", String::as_str);
    match verb {
        "status" => crate::chains::arc::ops::status(args, json),
        "logs" => crate::chains::arc::ops::logs(
            args,
            layer,
            sub.get_one::<u32>("lines").copied().unwrap_or(100),
            sub.get_flag("follow"),
            json,
        ),
        "start" => crate::chains::arc::ops::service(args, Action::Start, layer, yes, json),
        "stop" => crate::chains::arc::ops::service(args, Action::Stop, layer, yes, json),
        _ => crate::chains::arc::ops::service(args, Action::Restart, layer, yes, json),
    }
}
