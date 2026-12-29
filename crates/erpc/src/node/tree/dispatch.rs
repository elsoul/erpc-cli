// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use clap::ArgMatches;
use erpc_core::chain::{COMMON_VERBS, Chain, Role, Source, Verb, guard_mainnet};

use super::{
    Opening, arc, chain_for, chain_help, chain_set_elsewhere, chainless_help, no_verb, opening,
    polygon_backend, role_refused, solana_rpc, solana_validator_init,
};
use crate::account::commands::Outcome;

/// Runs `erpc <role> ...`.
pub(crate) async fn run(role: Role, args: &[String], json: bool) -> Outcome {
    if args.is_empty() && json {
        // A script gets an error it can test for, not help text.
        return Outcome::Usage(format!(
            "erpc {role} needs a verb; `erpc {role} --help` lists them"
        ));
    }
    // Help, without asking for a chain first.
    match opening(role, args, chain_set_elsewhere()) {
        Opening::Overview(asked) => {
            return Outcome::Done(crate::node::help::overview(role, asked.as_ref(), json));
        }
        Opening::ChainWord(chain) => return chain_help(role, chain, args, json),
        Opening::Chainless(verb) => return chainless_help(&verb, json),
        Opening::Command => {}
    }
    let (chain, source) = match chain_for(role, args, json) {
        Ok(found) => found,
        Err(outcome) => return outcome,
    };
    if let Some(refused) = role_refused(role, chain, &source.to_string()) {
        return refused;
    }
    let full = std::iter::once(format!("erpc {role}")).chain(args.iter().cloned());
    let matches = match crate::node::help::tree(role, chain).try_get_matches_from(full) {
        Ok(matches) => matches,
        Err(error) => return parse_outcome(&error, json),
    };
    let Some((name, sub)) = matches.subcommand() else {
        return no_verb(role, chain, json);
    };
    if role == Role::Validator && chain == Chain::Eth {
        return crate::chains::eth::validator_tree::run(name, sub, source, json).await;
    }
    if chain == Chain::Solana && matches!(role, Role::Rpc | Role::Validator) && name == "migration"
    {
        return crate::chains::solana::migration::run(sub, role == Role::Rpc, json, source);
    }
    if role == Role::Validator && chain == Chain::Solana && name == "registration" {
        return crate::chains::solana::registration::run(sub, json).await;
    }
    if role == Role::Validator && chain == Chain::Hyperliquid && name == "aqa" {
        return crate::chains::hyperliquid::aqa::run(sub, source, json);
    }
    // `keys` and `vote-account` do not go through respond(), but both can
    // write a mainnet validator's keys to 1Password (`keys` fills in missing
    // ones even without its flags), so they take the same guard as every
    // verb that changes a node.
    if role == Role::Validator && chain == Chain::Solana && matches!(name, "keys" | "vote-account")
    {
        let verb = Verb {
            name: if name == "keys" {
                "keys"
            } else {
                "vote-account"
            },
            about: "",
            read_only: false,
        };
        let network = sub.get_one::<String>("network").map(String::as_str);
        if let Err(e) = guard_mainnet(&verb, chain, source, network) {
            return Outcome::Usage(e);
        }
    }
    if role == Role::Validator && chain == Chain::Solana && name == "vote-account" {
        let (Some(network), Some(vname)) = (
            sub.get_one::<String>("network"),
            sub.get_one::<String>("name"),
        ) else {
            return Outcome::Usage("`erpc v vote-account` needs --network and --name".to_owned());
        };
        if let Err(error) =
            crate::chains::solana::backend::legacy_key_preflight(network, vname, true)
        {
            return Outcome::from(error);
        }
        let args = crate::chains::solana::validator::vote::Args {
            network: network.clone(),
            name: vname.clone(),
            yes: sub.get_flag("yes"),
        };
        return crate::chains::solana::validator::vote::run(&args, json);
    }
    if role == Role::Validator && chain == Chain::Solana && name == "keys" {
        return crate::chains::solana::backend::keys(sub, json);
    }
    let Some(verb) = COMMON_VERBS
        .iter()
        .chain(extra_verbs(role, chain))
        .find(|v| v.name == name)
    else {
        return Outcome::Usage(format!("{name} is not a {role} verb on {chain}"));
    };
    respond(role, chain, source, verb, sub, json).await
}

pub(super) fn parse_outcome(error: &clap::Error, json: bool) -> Outcome {
    if !json && !error.use_stderr() {
        // --help: drawn as erpc draws help, wrapped for the language.
        return Outcome::Done(crate::node::help::shown(&error.render(), false));
    }
    if !json {
        let _ = error.print();
        return Outcome::Usage(String::new());
    }
    if !error.use_stderr() {
        // --help and --version: clap's text is the output, whole.
        return Outcome::Done(error.to_string().trim_end().to_owned());
    }
    // clap's first paragraph is the error and what it lists (the missing
    // arguments, the possible values); the usage block and the pointer to
    // --help after it are what the `usage` hint already says.
    let text = error.render().to_string();
    let message = text
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ");
    Outcome::Usage(message.trim_start_matches("error: ").to_owned())
}

pub(super) fn extra_verbs(role: Role, chain: Chain) -> &'static [Verb] {
    if chain == Chain::Arc && role == Role::Validator {
        crate::chains::arc::validator::tree::EXTRA
    } else if chain == Chain::Monad {
        crate::chains::monad::tree::extras(role == Role::Validator)
    } else if chain == Chain::Arbitrum && role == Role::Validator {
        crate::chains::arbitrum::tree::EXTRA
    } else if chain == Chain::Avax {
        crate::chains::avax::tree::EXTRA
    } else if chain == Chain::Robinhood && role == Role::Validator {
        crate::chains::robinhood::tree::EXTRA
    } else if chain == Chain::Sui && role == Role::Validator {
        std::slice::from_ref(&crate::chains::sui::tree::REGISTRATION)
    } else if chain == Chain::Polygon && role == Role::Validator {
        std::slice::from_ref(&crate::chains::polygon::tree::REGISTRATION)
    } else if chain == Chain::Near && role == Role::Validator {
        std::slice::from_ref(&crate::chains::near::tree::REGISTRATION)
    } else if chain == Chain::Tron && role == Role::Validator {
        std::slice::from_ref(&crate::chains::tron::tree::REGISTRATION)
    } else {
        &[]
    }
}

pub(super) async fn respond(
    role: Role,
    chain: Chain,
    source: Source,
    verb: &Verb,
    sub: &ArgMatches,
    json: bool,
) -> Outcome {
    let effective = if role == Role::Validator && chain == Chain::Near {
        crate::chains::near::tree::effective_verb(verb, sub)
    } else {
        *verb
    };
    let verb = &effective;
    let network = sub.get_one::<String>("network").map(String::as_str);
    let host = sub.get_one::<String>("name").map(String::as_str);
    if !verb.read_only && network.is_none() {
        return Outcome::Usage(format!(
            "`{}` changes a node, so it needs --network ({})",
            verb.name,
            chain.networks().join(", ")
        ));
    }
    if let Err(e) = guard_mainnet(verb, chain, source, network) {
        return Outcome::Usage(e);
    }
    if role == Role::Validator && chain == Chain::Robinhood && verb.name == "registration" {
        return crate::chains::robinhood::admission::run(sub, network, json);
    }
    if role == Role::Validator && chain == Chain::Robinhood {
        return crate::chains::robinhood::validator::run(verb.name, sub, network, json);
    }
    if role == Role::Validator && chain == Chain::Arc {
        return crate::chains::arc::validator::ops::run(verb.name, sub, network, json);
    }
    if chain == Chain::Solana && matches!(role, Role::Rpc | Role::Validator) {
        if verb.name == "list" {
            return crate::chains::solana::backend::list_nodes(
                sub,
                network,
                role == Role::Rpc,
                json,
            );
        }
        match crate::chains::solana::backend::native_selected(
            sub,
            network,
            role == Role::Rpc,
            verb.name == "init",
        ) {
            Ok(true) => {
                return crate::chains::solana::native::run(
                    verb.name,
                    sub,
                    network,
                    role == Role::Rpc,
                    json,
                );
            }
            Ok(false) => {
                if let Err(error) = crate::chains::solana::backend::legacy_options(sub) {
                    return Outcome::Usage(error);
                }
            }
            Err(error) => return Outcome::from(error),
        }
    }
    if let Some(result) = dispatch_backend(role, chain, verb, sub, network, host, json).await {
        return result;
    }
    // The verbs that are implemented so far.
    if role == Role::Validator && chain == Chain::Solana && verb.name == "list" {
        return crate::node::nodes::list_validators(network, json);
    }
    if role == Role::Validator && chain == Chain::Solana && verb.name == "init" {
        return solana_validator_init(sub, network, host, json).await;
    }
    if role == Role::Validator
        && chain == Chain::Solana
        && (verb.name == "deploy" || verb.name == "status")
    {
        let (Some(network), Some(name)) = (network, host) else {
            return Outcome::Usage(format!(
                "`erpc v {}` needs --network and --name, the validator's name",
                verb.name
            ));
        };
        let args = crate::chains::solana::validator::deploy::Args {
            network: network.to_owned(),
            name: name.to_owned(),
            host: sub.get_one::<String>("host-name").cloned(),
            ssh_key: sub.get_one::<std::path::PathBuf>("ssh-key").cloned(),
            ssh_agent: sub.get_one::<std::path::PathBuf>("ssh-agent").cloned(),
            yes: verb.name == "deploy" && sub.get_flag("yes"),
        };
        return if verb.name == "deploy" {
            crate::chains::solana::validator::deploy::deploy(&args, json)
        } else {
            crate::chains::solana::validator::deploy::status(&args, json)
        };
    }
    Outcome::Failed(format!(
        "`erpc {role} {}` is not implemented yet; it would run on {chain} (from {source}){}{}",
        verb.name,
        network.map_or_else(String::new, |n| format!(", network {n}")),
        host.map_or_else(String::new, |h| format!(", host {h}")),
    ))
}

pub(super) async fn dispatch_backend(
    role: Role,
    chain: Chain,
    verb: &Verb,
    sub: &ArgMatches,
    network: Option<&str>,
    host: Option<&str>,
    json: bool,
) -> Option<Outcome> {
    if role == Role::Rpc && chain == Chain::Arc {
        return Some(arc(verb, sub, network, host, json).await);
    }
    if role == Role::Rpc && chain == Chain::Solana {
        return Some(solana_rpc(verb, sub, network, host, json).await);
    }
    if role == Role::Rpc && chain == Chain::Eth {
        return Some(crate::chains::eth::tree::run(verb, sub, network, host, json).await);
    }
    if matches!(role, Role::Rpc | Role::Validator) && chain == Chain::Near {
        return Some(crate::chains::near::rpc::run(
            verb.name,
            sub,
            network,
            json,
            role == Role::Validator,
        ));
    }
    if matches!(role, Role::Rpc | Role::Validator) && chain == Chain::Bsc {
        return Some(crate::chains::bsc::rpc::run_role(
            verb.name,
            sub,
            network,
            json,
            role == Role::Validator,
        ));
    }
    if role == Role::Validator && chain == Chain::Arbitrum {
        return Some(crate::chains::arbitrum::validator::run(
            verb.name, sub, network, json,
        ));
    }
    if role == Role::Rpc && matches!(chain, Chain::Arbitrum | Chain::Robinhood) {
        return Some(crate::chains::nitro::rpc::run(
            verb.name,
            chain.as_str(),
            sub,
            network,
            json,
        ));
    }
    if chain == Chain::Avax {
        return Some(crate::chains::avax::tree::run(role, verb, sub, network, host, json).await);
    }
    if chain == Chain::Sui && matches!(role, Role::Rpc | Role::Node | Role::Validator) {
        return Some(crate::chains::sui::tree::run(
            verb,
            sub,
            network,
            host,
            json,
            role == Role::Validator,
        ));
    }
    if role == Role::Rpc && matches!(chain, Chain::Optimism | Chain::Base | Chain::Soneium) {
        return Some(crate::chains::rollup::ops::run(chain, verb.name, sub, network, json).await);
    }
    if chain == Chain::Kaia {
        return Some(crate::chains::kaia::rpc::run(
            verb.name,
            sub,
            network,
            json,
            role == Role::Validator,
        ));
    }
    if role == Role::Rpc && chain == Chain::Bitcoin {
        return Some(crate::chains::bitcoin::rpc::run(verb.name, sub, network, json).await);
    }
    if chain == Chain::Monad {
        return Some(crate::chains::monad::ops::run(
            role, verb.name, sub, network, json,
        ));
    }
    if matches!(role, Role::Rpc | Role::Validator) && chain == Chain::Polygon {
        return Some(polygon_backend(role, verb, sub, network, json));
    }
    if chain == Chain::Hyperliquid {
        return Some(if role == Role::Validator {
            crate::chains::hyperliquid::validator::run(verb.name, sub, network, json)
        } else {
            crate::chains::hyperliquid::ops::run(verb.name, sub, network, json)
        });
    }
    if chain == Chain::Tron {
        return Some(crate::chains::tron::tree::run(
            verb,
            sub,
            network,
            host,
            json,
            role == Role::Validator,
        ));
    }
    None
}
