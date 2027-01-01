// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Original Robinhood Defensive assertion-validator CLI orchestration.

use crate::{
    account::commands::Outcome,
    chains::robinhood::bundle,
    chains::robinhood::custody,
    node::common::{self, Say},
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, robinhood_validator::Validator};

use erpc_chain_nitro::robinhood_validator::{self as validator, Network, Phase};

use erpc_secret::OpRef;

use erpc_ssh::{RemoteCommand, Session, Target};

use secrecy::{ExposeSecret, SecretString};

use serde_json::{Value, json};

fn one<'a>(args: &'a ArgMatches, name: &str) -> Option<&'a str> {
    args.try_get_one::<String>(name)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn flag(args: &ArgMatches, name: &str) -> bool {
    args.try_get_one::<bool>(name)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn intent() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "cannot allocate original creation intent")?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn network(args: &ArgMatches) -> Result<Network, String> {
    one(args, "network")
        .and_then(Network::parse)
        .ok_or("Robinhood requires explicit mainnet or testnet".into())
}

fn open(args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let selected = network(args)?;
    let vault = common::vault_for(
        selected.name(),
        one(args, "vault"),
        "erpc v --chain robinhood init --network mainnet --vault <vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "robinhood", selected.name())?,
        vault,
    ))
}

fn target(
    address: &str,
    user: &str,
    port: u16,
    key: &str,
    args: &ArgMatches,
) -> Result<Target, String> {
    crate::node::host::target(
        crate::node::host::Endpoint {
            address,
            port,
            user,
            host_key: key,
        },
        &crate::node::host::Login::from_args(args),
    )
}

fn owned_target(node: &Validator, args: &ArgMatches) -> Result<Target, String> {
    target(
        &node.address,
        &node.ssh_user,
        node.ssh_port,
        &node.host_key,
        args,
    )
}

fn request(node: &Validator, action: &str) -> Result<Value, String> {
    Ok(json!({"action":action,"contract":node.contract().map_err(|e|e.to_string())?}))
}

fn control(session: &Session, request: &Value) -> Result<Value, String> {
    let output = session
        .run(
            &RemoteCommand::RobinhoodValidatorControl {
                testnet: request["contract"]["network"]
                    .as_str()
                    .and_then(Network::parse)
                    .ok_or("invalid original Robinhood network")?
                    == Network::Testnet,
            },
            Some(request.to_string().as_bytes()),
        )
        .map_err(
            |_| "original validator operation failed; inspect owned status and retry safely",
        )?;
    if output.stdout.len() > 262_144 {
        return Err("validator result exceeds limit".into());
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "invalid validator controller response".into())
}

fn private_body(mut public: Value, secret: &SecretString) -> Result<SecretString, String> {
    if public
        .as_object_mut()
        .ok_or("invalid private request envelope")?
        .remove("secret")
        .is_some()
    {
        return Err("unexpected preexisting secret field".into());
    }
    let quoted = SecretString::from(
        serde_json::to_string(secret.expose_secret())
            .map_err(|_| "cannot encode private validator input")?,
    );
    let prefix = public.to_string();
    let body = SecretString::from(format!(
        "{},\"secret\":{}}}",
        prefix
            .strip_suffix('}')
            .ok_or("invalid private request object")?,
        quoted.expose_secret()
    ));
    Ok(body)
}

fn play(
    session: &Session,
    target: &Target,
    inventory: &str,
    network: Network,
    path: &str,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String), String> {
    let built = bundle::build(network, inventory)?;
    let run = erpc_ops::run::start(session, &built, path).map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Retry using the original Robinhood validator inventory; never replace its wallet",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "validator run {} failed; original custody/data retained",
            run.as_str()
        ));
    }
    Ok((run, built.sha256))
}

fn carried_proof(
    session: &Session,
    target: &Target,
    name: &str,
    network: Network,
    request: &Value,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String, Value), String> {
    let inventory = bundle::control_inventory(name, request)?;
    let (run, digest) = play(
        session,
        target,
        &inventory,
        network,
        bundle::CONTROL_PLAY,
        say,
    )?;
    let output = session
        .run(&RemoteCommand::RobinhoodValidatorResult(run.clone()), None)
        .map_err(|_| "completed validator public result could not be authenticated")?;
    let result = validator::public_result(
        &output.stdout,
        run.as_str(),
        &digest,
        &bundle::helpers(network)?,
        request,
    )?;
    Ok((run, digest, result))
}

fn carried(
    session: &Session,
    target: &Target,
    name: &str,
    network: Network,
    request: &Value,
    say: &Say,
) -> Result<Value, String> {
    carried_proof(session, target, name, network, request, say).map(|(_, _, result)| result)
}

struct WalletStagePermit {
    run: erpc_ssh::RunId,
    bundle: String,
    helpers: String,
    request: String,
}

enum WalletStageDecision<T> {
    ObserverRequired,
    Ready,
    Import(T),
}

fn stage_wallet_with<T>(
    mut authorize: impl FnMut() -> Result<WalletStageDecision<T>, String>,
    observe: impl FnOnce() -> Result<(), String>,
    read: impl FnOnce() -> Result<custody::Original, String>,
    deliver: impl FnOnce(T, &SecretString) -> Result<(), String>,
) -> Result<(), String> {
    let mut decision = authorize()?;
    if matches!(decision, WalletStageDecision::ObserverRequired) {
        observe()?;
        decision = authorize()?;
    }
    if matches!(decision, WalletStageDecision::ObserverRequired) {
        return Err("original healthy observer is not yet established; inspect status and retry active deployment".into());
    }
    // No concealed backup is read until original host qualification succeeds.
    let original = read()?;
    if let WalletStageDecision::Import(permit) = decision {
        deliver(permit, &original.secret)?;
    }
    Ok(())
}

fn wallet_stage_request(node: &Validator, intent: &str, restore: bool) -> Result<Value, String> {
    let mut value = request(node, "wallet-stage-authorize")?;
    value["intent"] = json!(intent);
    value["restore"] = json!(restore);
    Ok(value)
}

mod operations;
mod setup;

#[cfg(test)]
pub(crate) use operations::report_status;
pub(crate) use operations::run;
use operations::{deploy, reserve_pending};
#[cfg(test)]
use operations::{deployment_order, desired_phase};
#[cfg(test)]
use setup::account_binding;
use setup::{host_check, initialize, stage_upstreams, stage_wallet};

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn fixture(network: Network) -> Validator {
        let mut node:Validator=serde_json::from_value(json!({"name":"fixture","network":network,"address":"192.0.2.1","ssh_user":"ubuntu","ssh_port":2222,"host_key":"fixture-key","host_binding":validator::host_binding("192.0.2.1","ubuntu",2222,"fixture-key").unwrap(),"data_uuid":"00000000-0000-0000-0000-000000000001","wallet":format!("0x{}","1".repeat(40)),"creation":"2".repeat(32),"signer_ref":"","upstreams_ref":format!("op://{}/{}/credential","v".repeat(26),"u".repeat(26)),"desired":"observing","management_allow":[],"last_run":"","last_result":"custody-pending"})).unwrap();
        node.id = Some("i".repeat(26));
        node.item_version = 1;
        node
    }
    #[test]
    fn allowlist_selector_matches_the_exact_public_native_abi() {
        assert_eq!(
            &erpc_wallet::evm::keccak256(b"isValidator(address)")[..4],
            &[0xfa, 0xcd, 0x74, 0x3b]
        );
    }
    #[test]
    fn both_parsed_networks_keep_explicit_activation_and_provider_before_wallet_or_history() {
        use erpc_core::chain::{Chain, Role};
        use std::cell::RefCell;
        for network in [Network::Mainnet, Network::Testnet] {
            let tree = crate::node::tree::command(Role::Validator, Chain::Robinhood);
            tree.clone().debug_assert();
            for (flags, old, wanted) in [
                (vec![], Phase::Observing, Phase::Observing),
                (vec!["--activate-signer"], Phase::Observing, Phase::Active),
                (vec!["--restore-custody"], Phase::Active, Phase::Active),
            ] {
                let mut arguments = vec!["validator", "deploy", "--network", network.name()];
                arguments.extend(flags);
                let parsed = tree.clone().try_get_matches_from(arguments).unwrap();
                let args = parsed.subcommand_matches("deploy").unwrap();
                assert_eq!(super::network(args).unwrap(), network);
                assert_eq!(desired_phase(old, args).unwrap(), wanted);
                let events = RefCell::new(Vec::new());
                deployment_order(
                    wanted,
                    || {
                        events.borrow_mut().push("wallet");
                        Ok(())
                    },
                    || {
                        events.borrow_mut().push("history");
                        Ok(())
                    },
                    || {
                        events.borrow_mut().push("provider");
                        Ok(())
                    },
                    || {
                        events.borrow_mut().push("start");
                        Ok("fixture".into())
                    },
                )
                .unwrap();
                assert_eq!(
                    *events.borrow(),
                    if wanted == Phase::Active {
                        vec!["provider", "wallet", "history", "start"]
                    } else {
                        vec!["provider", "history", "start"]
                    }
                );
            }
            let node = fixture(network);
            assert_eq!(
                request(&node, "status").unwrap()["contract"]["network"],
                network.name()
            );
            assert_eq!(
                account_binding(&node, "fixture-vault").unwrap().network,
                network.name()
            );
        }
        let tree = crate::node::tree::command(Role::Validator, Chain::Robinhood);
        for args in [
            ["deploy", "--strategy", "MakeNodes"],
            ["init", "--import-used-key", "fixture"],
            ["destroy", "--purge-data", "yes"],
        ] {
            assert!(
                tree.clone()
                    .try_get_matches_from(std::iter::once("validator").chain(args))
                    .is_err()
            );
        }
    }
    #[test]
    fn refused_original_parent_or_wallet_never_reaches_native_preparation() {
        assert!(
            deployment_order(
                Phase::Active,
                || panic!("wallet"),
                || panic!("prepare"),
                || Err("inert refused parent".into()),
                || panic!("start")
            )
            .is_err()
        );
        assert!(
            stage_wallet_with::<()>(
                || Err("inert foreign custody".into()),
                || panic!("observe"),
                || panic!("backup"),
                |(), _| panic!("deliver")
            )
            .is_err()
        );
    }
}
