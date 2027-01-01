// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Qualified follower lifecycle over scoped inventory, pinned SSH and confirmed policy.

use crate::{
    account::commands::Outcome,
    chains::rollup::bundle,
    node::common::{self, Say},
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, rollup::RollupRpc};

use erpc_chain_op::{
    access,
    release::{self, Architecture},
    snapshot::{self, Prepared},
};

use erpc_chain_rollup::profile::{self, Family, Profile};

use erpc_secret::OpRef;

use erpc_ssh::rollup::Command as NodeCommand;

use erpc_ssh::{RemoteCommand, RunId, Session, Target};

use secrecy::{ExposeSecret, SecretString};

use serde_json::{Value, json};

fn one<'a>(args: &'a ArgMatches, key: &str) -> Option<&'a str> {
    args.try_get_one::<String>(key)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn flag(args: &ArgMatches, key: &str) -> bool {
    args.try_get_one::<bool>(key)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn store(profile: Profile, args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        profile.network,
        one(args, "vault"),
        "initialize this follower with --vault <vault>",
    )?;
    Ok((
        common::store(
            &common::op_runner()?,
            &vault,
            profile.family.name(),
            profile.network,
        )?,
        vault,
    ))
}

fn find(store: &Store<OpCli>, args: &ArgMatches) -> Result<RollupRpc, String> {
    let name = one(args, "name").ok_or("follower operation requires --name")?;
    store
        .rollup_rpcs()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|node| node.name == name)
        .ok_or_else(|| "follower is not initialized in this chain/network scope".into())
}

fn settings(node: &mut RollupRpc, args: &ArgMatches) -> Result<(), String> {
    if let Some(ip) = one(args, "advertise-ip") {
        node.advertise_ip = ip.into();
    }
    node.advertise_ip = access::advertise(&node.advertise_ip)?;
    if let Some(reference) = one(args, "l1-upstreams") {
        node.upstream_ref = reference.into();
    }
    OpRef::parse(&node.upstream_ref).map_err(
        |_| "pass --l1-upstreams with an identifier-only secret reference and unique field label",
    )?;
    for (name, open, list) in [
        ("rpc-allow", true, &mut node.rpc_allow),
        ("management-allow", false, &mut node.management_allow),
        ("monitoring-allow", false, &mut node.monitoring_allow),
    ] {
        if let Some(values) = args.try_get_many::<String>(name).ok().flatten() {
            *list = values.cloned().collect();
        }
        *list = access::list(list, open)?;
    }
    Ok(())
}

fn target(node: &RollupRpc, args: &ArgMatches) -> Result<Target, String> {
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

fn facts(session: &Session) -> Result<(crate::node::host::Facts, Architecture), String> {
    let facts = crate::node::host::facts(session)?;
    if !["ubuntu 24.04", "ubuntu 26.04"].contains(&facts.os.as_str())
        || !facts.sudo
        || facts.mem_kb < 63_000_000
        || facts.cpus < 16
        || facts.root_free_kb < 20_000_000
    {
        return Err("follower hosts require Ubuntu 24.04/26.04, passwordless sudo, 64 GB RAM, 16 logical CPUs and 20 GB free system space".into());
    }
    let architecture =
        Architecture::parse(&facts.machine).ok_or("unsupported follower host architecture")?;
    if architecture == Architecture::Amd64 && facts.x86_64_v3 != 4 {
        return Err("AMD64 follower policy requires AVX2, BMI2, FMA and MOVBE".into());
    }
    Ok((facts, architecture))
}

fn preflight(session: &Session, node: &RollupRpc) -> Result<Value, String> {
    let body = bundle::contract(node)?.to_string();
    let out = session
        .run(
            &RemoteCommand::Rollup(NodeCommand::Preflight),
            Some(body.as_bytes()),
        )
        .map_err(|_| "follower remote ownership preflight refused")?;
    serde_json::from_slice(&out.stdout).map_err(|_| "invalid follower ownership response".into())
}

fn control_intent(
    session: &Session,
    node: &RollupRpc,
    action: &str,
    intent: Option<&str>,
) -> Result<Value, String> {
    let mut request = bundle::request(node, action)?;
    if let Some(intent) = intent {
        request["intent"] = json!(intent);
    }
    let body = request.to_string();
    let out = session
        .run(
            &RemoteCommand::Rollup(NodeCommand::Control),
            Some(body.as_bytes()),
        )
        .map_err(|_| "follower operation refused or failed; inspect its owned journal")?;
    serde_json::from_slice(&out.stdout).map_err(|_| "invalid follower control response".into())
}

fn control(session: &Session, node: &RollupRpc, action: &str) -> Result<Value, String> {
    control_intent(session, node, action, None)
}

fn follow(
    session: &Session,
    target: &Target,
    built: &erpc_ops::bundle::Built,
    play: &str,
    say: &Say,
) -> Result<RunId, String> {
    let run = erpc_ops::run::start(session, built, play).map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Resume the stored follower target with deploy; bootstrap uses start to resume",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "follower operation failed; data preserved (run {})",
            run.as_str()
        ));
    }
    Ok(run)
}

fn firewall(
    node: &RollupRpc,
    profile: Profile,
    facts: &crate::node::host::Facts,
    session: &Session,
    target: &Target,
    say: &Say,
    intent: &str,
) -> Result<(RunId, String), String> {
    let built = bundle::build(node, profile, facts, None, None, Some(intent))?;
    let run = follow(session, target, &built, "ansible/op/firewall.yml", say)?;
    let token = erpc_ssh::firewall::FirewallToken::new(run.clone(), &built.sha256)?;
    let family = erpc_ssh::rollup::Family::parse(profile.family.name())
        .ok_or("invalid follower namespace")?;
    // A fresh connection proves the new SSH policy admits the caller. The
    // controller separately verifies run identity, live filter and deadline.
    let fresh = Session::open(target).map_err(|_| "fresh SSH firewall confirmation failed")?;
    fresh
        .run(
            &RemoteCommand::Rollup(NodeCommand::FirewallConfirm { family, token }),
            None,
        )
        .map_err(|_| "follower firewall confirmation expired, changed or failed")?;
    Ok((run, built.sha256))
}

fn provision_upstreams(
    session: &Session,
    node: &RollupRpc,
    receipt: (&RunId, &str),
    intent: &str,
) -> Result<(), String> {
    let reference =
        OpRef::parse(&node.upstream_ref).map_err(|_| "invalid concealed upstream reference")?;
    let credential = crate::node::credentials::read_l1_upstream(&common::op_runner()?, &reference)?;
    let public = json!({"contract": bundle::contract(node)?, "action":"upstreams", "intent":intent, "firewall":{"run":receipt.0.as_str(),"bundle":receipt.1}}).to_string();
    let header = public
        .strip_suffix('}')
        .ok_or("cannot encode credential ownership")?;
    let secret = SecretString::from(format!(
        "{header},\"upstreams\":{}}}",
        credential.secret().expose_secret()
    ));
    session
        .run(
            &RemoteCommand::Rollup(NodeCommand::Control),
            Some(secret.expose_secret().as_bytes()),
        )
        .map_err(|_| "concealed upstream provisioning failed")?;
    Ok(())
}

mod operations;
mod setup;

#[cfg(test)]
pub(crate) use operations::report_status;
pub(crate) use operations::run;
use setup::{deploy, init};
