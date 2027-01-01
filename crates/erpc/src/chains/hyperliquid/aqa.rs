// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0
//! Separate AQA host lifecycle. External approval stays with the selected master.

use crate::{
    account::commands::Outcome,
    chains::hyperliquid::ops as shared,
    node::common::{self, Say},
};

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

use erpc_chain::inventory::hyperliquid_aqa::Publisher;

use erpc_chain_hyperliquid::{
    Network,
    aqa::{self, AgentMaterial, Contract},
};

use erpc_core::chain::{COMMON_VERBS, Chain, Source, guard_mainnet};

use erpc_secret::OpRef;

use erpc_ssh::{
    RemoteCommand, Session, Target,
    hyperliquid_aqa::{Command as HostCommand, Owner},
};

use secrecy::ExposeSecret as _;

use serde::{Deserialize, Serialize};

use serde_json::{Value, json};

use sha2::{Digest as _, Sha256};

use std::path::PathBuf;

use zeroize::Zeroizing;

fn common_command(verb: &erpc_core::chain::Verb) -> Command {
    let mut sub = Command::new(verb.name)
        .about(verb.about)
        .arg(Arg::new("vault").long("vault"));
    if !verb.read_only {
        sub = sub.arg(
            Arg::new("yes")
                .long("yes")
                .short('y')
                .action(ArgAction::SetTrue),
        );
    }
    if !["list", "plan"].contains(&verb.name) {
        for name in ["ssh-key", "ssh-agent"] {
            sub = sub.arg(
                Arg::new(name)
                    .long(name)
                    .value_parser(value_parser!(PathBuf)),
            );
        }
    }
    sub
}

pub(crate) fn command() -> Command {
    let mut tree =
        Command::new("aqa").about("Manage a separate AQA publisher host and dedicated API agent");
    for verb in COMMON_VERBS {
        let mut sub = common_command(verb);
        if verb.name == "init" {
            for name in [
                "host",
                "user",
                "fingerprint",
                "validator-address",
                "consensus-signer",
                "agent-master",
                "agent-name",
                "agent-key-ref",
            ] {
                sub = sub.arg(Arg::new(name).long(name));
            }
            sub=sub.arg(Arg::new("port").long("port").value_parser(value_parser!(u16)))
                .arg(Arg::new("agent-exclusive").long("agent-exclusive").action(ArgAction::SetTrue)
                     .help("Attest this fresh dedicated agent is not used by another signing process and has never been deregistered"));
        }
        if ["init", "update-config"].contains(&verb.name) {
            sub = sub.arg(
                Arg::new("management-allow")
                    .long("management-allow")
                    .value_delimiter(',')
                    .action(ArgAction::Append),
            );
        }
        if verb.name == "update" {
            sub = sub.arg(Arg::new("version").long("version"));
        }
        if verb.name == "update-config" {
            sub = sub.arg(
                Arg::new("restore-key")
                    .long("restore-key")
                    .action(ArgAction::SetTrue)
                    .conflicts_with("management-allow")
                    .help("Stop and restore only the original concealed agent; do not restart"),
            );
        }
        if ["deploy", "update", "update-config"].contains(&verb.name) {
            sub = sub.arg(
                Arg::new("recover-preparation")
                    .long("recover-preparation")
                    .action(ArgAction::SetTrue)
                    .help(
                        "Fence and abandon an unfinished preparation, retaining original custody",
                    ),
            );
            if verb.name == "update-config" {
                sub = sub.mut_arg("recover-preparation", |arg| {
                    arg.conflicts_with("restore-key")
                });
            }
        }
        if verb.name == "logs" {
            sub = sub
                .arg(
                    Arg::new("lines")
                        .long("lines")
                        .default_value("100")
                        .value_parser(value_parser!(u32)),
                )
                .arg(
                    Arg::new("follow")
                        .long("follow")
                        .short('f')
                        .action(ArgAction::SetTrue),
                );
        }
        if verb.name == "plan" {
            sub = sub.arg(
                Arg::new("step")
                    .long("step")
                    .value_parser(["deploy", "approve-agent", "revoke-agent"])
                    .default_value("deploy"),
            );
        }
        tree = tree.subcommand(sub);
    }
    tree
}

fn required<'a>(args: &'a ArgMatches, name: &str) -> Result<&'a str, String> {
    shared::one(args, name).ok_or_else(|| format!("pass --{name}"))
}

fn target(node: &Publisher, args: &ArgMatches) -> Result<Target, String> {
    crate::node::host::target(
        crate::node::host::Endpoint {
            address: &node.address,
            port: node.ssh_port,
            user: &node.ssh_user,
            host_key: &node.host_key,
        },
        &crate::node::host::Login::from_args(args),
    )
}

fn settings(node: &mut Publisher, args: &ArgMatches) -> Result<(), String> {
    if let Some(values) = args
        .try_get_many::<String>("management-allow")
        .ok()
        .flatten()
    {
        node.management_allow = values.cloned().collect();
    }
    node.management_allow = aqa::management(&node.management_allow).map_err(str::to_owned)?;
    Ok(())
}

fn request(node: &Publisher, action: &str, intent: Option<&str>) -> Result<Value, String> {
    let catalog = aqa::catalog()?;
    let pin = &catalog["artifact"];
    let policy = json!({"management_allow":node.management_allow});
    let mut helper = Sha256::new();
    for name in erpc_ssh::hyperliquid_aqa::RUNTIME_FILES {
        helper.update(
            erpc_chain_hyperliquid::file(&format!("aqa/{name}"))
                .ok_or("compiled publisher helper missing")?,
        );
    }
    let mut value = json!({"action":action,"contract":node.contract,"policy":policy,"target":{
        "id":format!("aqa-{}",catalog["version"].as_str().ok_or("invalid publisher version")?),
        "sha256":pin["sha256"],"signed_at":pin["signed_at"],"helper_sha":base16ct::lower::encode_string(&helper.finalize()),
        "config_id":base16ct::lower::encode_string(&Sha256::digest(policy.to_string().as_bytes()))}});
    if let Some(intent) = intent {
        value["intent"] = json!(intent);
    }
    Ok(value)
}

fn control(session: &Session, value: &Value) -> Result<Value, String> {
    let response = session
        .run(
            &RemoteCommand::HyperliquidAqa(HostCommand::Control),
            Some(value.to_string().as_bytes()),
        )
        .map_err(|_| "AQA control refused; original authority and custody remain retained")?;
    serde_json::from_slice(&response.stdout).map_err(|_| "invalid public publisher response".into())
}

fn facts(session: &Session) -> Result<crate::node::host::Facts, String> {
    let value = crate::node::host::facts(session)?;
    if value.os != "ubuntu 24.04"
        || value.machine != "x86_64"
        || !value.sudo
        || value.cpus < 2
        || value.mem_kb < 1_536_000
        || value.ssh_port == 0
    {
        return Err("AQA requires Ubuntu24.04 x86-64, two CPUs, nominal2GiB RAM, passwordless sudo and the observed SSH listener".into());
    }
    Ok(value)
}

fn inventory(
    node: &Publisher,
    facts: &crate::node::host::Facts,
    value: &Value,
) -> Result<String, String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for entry in &node.management_allow {
        if entry.contains(':') {
            v6.push(entry.clone());
        } else {
            v4.push(entry.clone());
        }
    }
    match facts.controller_ip()? {
        std::net::IpAddr::V4(ip) => v4.push(ip.to_string()),
        std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    if facts.ssh_port == 0 {
        return Err("actual SSH server listener is unavailable".into());
    }
    Ok(json!({"all":{"hosts":{node.name.clone():{"ansible_connection":"local","aqa_request":value,
        "aqa_loader":aqa::carried_loader(),"aqa_management_v4":v4,"aqa_management_v6":v6,"aqa_ssh_port":facts.ssh_port}}}}).to_string())
}

mod lifecycle;
mod operations;
mod setup;

#[cfg(test)]
use lifecycle::report_operation;
#[cfg(test)]
pub(crate) use lifecycle::report_status;
pub(crate) use lifecycle::run;
#[cfg(test)]
use operations::{DeployStage, deployment_sequence};
use operations::{deploy, logs, plan, stop_with_carried_fallback};
#[cfg(test)]
use setup::initial_record;
use setup::{import_agent, init, material, play, public};

#[cfg(test)]
mod tests {
    use super::*;
    use erpc_core::chain::Role;
    #[test]
    fn observed_status_is_one_report_while_non_status_and_acquisition_errors_keep_their_contract() {
        use std::process::ExitCode;
        for json_out in [false, true] {
            for value in [
                json!({"publisher_service_ready":true}),
                json!({"publisher_service_ready":false}),
                json!({"publisher_service_ready":null}),
                json!({"publisher_service_ready":"true"}),
                json!({}),
                Value::Null,
            ] {
                for name in ["status", "deploy", "stop"] {
                    let mut reports = Vec::new();
                    let outcome =
                        report_operation(name, Ok(value.clone()), json_out, &mut |line| {
                            reports.push(line.to_owned());
                        });
                    let expected = if name == "status" && value["publisher_service_ready"] != true {
                        5
                    } else {
                        0
                    };
                    assert!(
                        matches!(&outcome, Outcome::Done(message) | Outcome::Problems(message) if message.is_empty())
                    );
                    assert_eq!(crate::finish(outcome), ExitCode::from(expected));
                    assert_eq!(reports.len(), 1);
                    assert_eq!(serde_json::from_str::<Value>(&reports[0]).unwrap(), value);
                    if json_out {
                        assert_eq!(reports[0].lines().count(), 1);
                    }
                }
            }
            for name in ["status", "deploy"] {
                let mut reports = Vec::new();
                let outcome = report_operation(
                    name,
                    Err("inert acquisition failure".into()),
                    json_out,
                    &mut |line| reports.push(line.to_owned()),
                );
                assert!(reports.is_empty());
                assert!(
                    matches!(&outcome, Outcome::Failed(message) if message == "inert acquisition failure")
                );
                assert_eq!(crate::finish(outcome), ExitCode::from(1));
            }
        }
    }

    fn parse(verb: &str, extra: &[&str]) -> ArgMatches {
        let mut args = vec!["v", "--network", "testnet", "aqa", verb];
        args.extend(extra);
        crate::node::tree::command(Role::Validator, Chain::Hyperliquid)
            .try_get_matches_from(args)
            .unwrap()
    }
    fn fixture() -> Publisher {
        let key =
            AgentMaterial::parse(format!("{{\"key\":\"{}\"}}", "02".repeat(32)).into()).unwrap();
        let args = parse(
            "init",
            &[
                "--host",
                "192.0.2.46",
                "--validator-address",
                &format!("0x{}", "ab".repeat(20)),
                "--consensus-signer",
                &format!("0x{}", "cd".repeat(20)),
                "--agent-master",
                &format!("0x{}", "ef".repeat(20)),
                "--agent-name",
                "original-agent",
            ],
        );
        let mut node = initial_record(
            Network::Testnet,
            args.subcommand_matches("aqa")
                .unwrap()
                .subcommand_matches("init")
                .unwrap(),
            "publisher",
            None,
            &key,
            &format!("op://{}/{}/agent", "a".repeat(26), "b".repeat(26)),
        )
        .unwrap();
        node.host_key = "inert-host-key".into();
        node.contract.host_binding =
            aqa::host_binding(&node.address, &node.ssh_user, node.ssh_port, &node.host_key);
        node
    }
    #[test]
    fn all_twelve_nested_verbs_and_custody_flags_are_closed_and_early_guarded() {
        for verb in COMMON_VERBS {
            let parsed = parse(verb.name, &[]);
            let nested = parsed.subcommand_matches("aqa").unwrap();
            if !["list", "plan"].contains(&verb.name) {
                assert!(matches!(
                    run(nested, Source::Flag, false),
                    Outcome::Usage(_)
                ));
            }
            for (flag, allowed) in [
                ("--restore-key", verb.name == "update-config"),
                ("--agent-exclusive", verb.name == "init"),
                (
                    "--recover-preparation",
                    ["deploy", "update", "update-config"].contains(&verb.name),
                ),
            ] {
                assert_eq!(
                    crate::node::tree::command(Role::Validator, Chain::Hyperliquid)
                        .try_get_matches_from(["v", "aqa", verb.name, flag])
                        .is_ok(),
                    allowed
                );
            }
            let missing = crate::node::tree::command(Role::Validator, Chain::Hyperliquid)
                .try_get_matches_from(["v", "aqa", verb.name])
                .unwrap();
            assert!(matches!(
                run(
                    missing.subcommand_matches("aqa").unwrap(),
                    Source::Flag,
                    false
                ),
                Outcome::Usage(_)
            ));
            if !verb.read_only {
                let main = crate::node::tree::command(Role::Validator, Chain::Hyperliquid)
                    .try_get_matches_from([
                        "v",
                        "--network",
                        "mainnet",
                        "aqa",
                        verb.name,
                        "--name",
                        "publisher",
                    ])
                    .unwrap();
                assert!(matches!(
                    run(main.subcommand_matches("aqa").unwrap(), Source::Env, false),
                    Outcome::Usage(_)
                ));
            }
        }
        assert!(
            crate::node::tree::command(Role::Validator, Chain::Hyperliquid)
                .try_get_matches_from([
                    "v",
                    "aqa",
                    "update-config",
                    "--restore-key",
                    "--recover-preparation"
                ])
                .is_err()
        );
        assert!(
            crate::node::tree::command(Role::Rpc, Chain::Hyperliquid)
                .try_get_matches_from(["rpc", "aqa", "plan"])
                .is_err()
        );
    }
    #[test]
    fn public_plans_never_claim_approval_proves_vote_eligibility_or_expose_custody_reference() {
        let node = fixture();
        for step in ["deploy", "approve-agent", "revoke-agent"] {
            let args = parse("plan", &["--step", step]);
            let args = args
                .subcommand_matches("aqa")
                .unwrap()
                .subcommand_matches("plan")
                .unwrap();
            let value = plan(Some(&node), args).unwrap();
            assert_eq!(value["signed"], false);
            assert_eq!(value["submitted"], false);
            assert!(value["accepted_vote"].is_null());
            assert!(!value.to_string().contains(&node.agent_key_ref));
            assert_eq!(
                value["vote_eligibility"],
                "not established by agent approval"
            );
            if step == "approve-agent" {
                assert_eq!(
                    value["external_approval"]["master"],
                    node.contract.identity.agent_master
                );
            }
        }
    }
    #[test]
    fn observed_server_port_and_exact_policy_and_helper_digest_are_carried() {
        let node = fixture();
        let request = request(&node, "prepare", Some(&"a".repeat(32))).unwrap();
        let mut facts = crate::node::host::Facts {
            os: "ubuntu 24.04".into(),
            machine: "x86_64".into(),
            cpus: 2,
            mem_kb: 2_000_000,
            sudo: true,
            controller: "192.0.2.10".into(),
            ssh_port: 2200,
            ..crate::node::host::Facts::default()
        };
        let vars: Value =
            serde_json::from_str(&inventory(&node, &facts, &request).unwrap()).unwrap();
        assert_eq!(vars["all"]["hosts"][&node.name]["aqa_ssh_port"], 2200);
        assert_eq!(
            request["target"]["config_id"],
            base16ct::lower::encode_string(&Sha256::digest(
                request["policy"].to_string().as_bytes()
            ))
        );
        assert!(!vars.to_string().contains(&node.agent_key_ref));
        facts.ssh_port = 0;
        assert!(inventory(&node, &facts, &request).is_err());
    }
    #[test]
    fn production_deployment_sequence_never_reaches_activation_after_any_failed_boundary() {
        for recover in [true, false] {
            let mut full = vec![];
            deployment_sequence(
                |stage| {
                    full.push(stage);
                    Ok(())
                },
                recover,
            )
            .unwrap();
            assert_eq!(full.last(), Some(&DeployStage::Activate));
            assert_eq!(
                full.iter().filter(|s| **s == DeployStage::Recover).count(),
                usize::from(recover)
            );
            for failed in &full {
                let mut observed = vec![];
                assert!(
                    deployment_sequence(
                        |stage| {
                            observed.push(stage);
                            if stage == *failed {
                                Err("inert failed boundary".into())
                            } else {
                                Ok(())
                            }
                        },
                        recover
                    )
                    .is_err()
                );
                assert_eq!(observed.last(), Some(failed));
                assert_eq!(observed, full[..observed.len()]);
            }
            assert!(
                full.iter().position(|s| *s == DeployStage::Confirm)
                    < full.iter().position(|s| *s == DeployStage::Activate)
            );
        }
    }
}
