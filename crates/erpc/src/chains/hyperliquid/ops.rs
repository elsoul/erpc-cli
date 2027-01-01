// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0
//! RPC ownership and shared public supervisor orchestration.

use crate::{
    account::commands::Outcome,
    node::common::{self, Say},
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, hyperliquid::HyperliquidNode};

use erpc_chain_hyperliquid::{Network, contract::Contract};

use erpc_ssh::{
    RemoteCommand, Session, Target,
    hyperliquid::{Command as HostCommand, Owner},
};

use serde_json::{Value, json};

use sha2::{Digest, Sha256};

pub(crate) fn one<'a>(args: &'a ArgMatches, key: &str) -> Option<&'a str> {
    args.try_get_one::<String>(key)
        .ok()
        .flatten()
        .map(String::as_str)
}

pub(crate) fn flag(args: &ArgMatches, key: &str) -> bool {
    args.try_get_one::<bool>(key)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

pub(crate) fn nonce() -> Result<String, String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| "cannot create public operation identity")?;
    let alphabet = b"0123456789abcdef";
    let mut result = String::with_capacity(32);
    for byte in bytes {
        result.push(char::from(alphabet[usize::from(byte >> 4)]));
        result.push(char::from(alphabet[usize::from(byte & 15)]));
    }
    Ok(result)
}

pub(crate) fn open(network: Network, args: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        network.name(),
        one(args, "vault"),
        "pass --vault <network inventory vault>",
    )?;
    Ok((
        common::store(&common::op_runner()?, &vault, "hyperliquid", network.name())?,
        vault,
    ))
}

fn canonical(values: &[String], public: bool) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    for value in erpc_chain_op::access::list(values, public)? {
        let address = value
            .split('/')
            .next()
            .ok_or("missing access address")?
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid access address")?;
        if matches!(address,std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()) {
            return Err(
                "IPv4-mapped IPv6 ranges are ambiguous; use the canonical IPv4 range".into(),
            );
        }
        result.push(if value.contains('/') {
            value
        } else {
            format!("{value}/{}", if address.is_ipv4() { 32 } else { 128 })
        });
    }
    result.sort_unstable();
    result.dedup();
    Ok(result)
}

pub(crate) fn settings(node: &mut HyperliquidNode, args: &ArgMatches) -> Result<(), String> {
    for (name, public, list) in [
        ("rpc-allow", true, &mut node.rpc_allow),
        ("management-allow", false, &mut node.management_allow),
    ] {
        if let Some(values) = args.try_get_many::<String>(name).ok().flatten() {
            *list = values.cloned().collect();
        }
        *list = canonical(list, public)?;
    }
    Ok(())
}

pub(crate) fn target(node: &HyperliquidNode, args: &ArgMatches) -> Result<Target, String> {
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

pub(crate) fn request(node: &HyperliquidNode, action: &str, intent: &str) -> Result<Value, String> {
    let profile = node.contract.network.profile()?;
    let policy = json!({"rpc_allow":node.rpc_allow,"management_allow":node.management_allow});
    let mut helper = Sha256::new();
    for name in erpc_ssh::hyperliquid::RUNTIME_FILES {
        helper.update(
            erpc_chain_hyperliquid::file(&format!("node/{name}"))
                .ok_or("missing compiled native helper")?,
        );
    }
    Ok(
        json!({"action":action,"contract":node.contract,"policy":policy,"intent":intent,"target":{
        "id":profile["supervisor"]["id"],"sha256":profile["supervisor"]["sha256"],"signed_at":profile["supervisor"]["signed_at"],
        "helper_sha":base16ct::lower::encode_string(&helper.finalize()),"config_id":base16ct::lower::encode_string(&Sha256::digest(policy.to_string().as_bytes()))}}),
    )
}

pub(crate) fn control(session: &Session, value: &Value) -> Result<Value, String> {
    let output = session
        .run(
            &RemoteCommand::Hyperliquid(HostCommand::Control),
            Some(value.to_string().as_bytes()),
        )
        .map_err(|_| "Hyperliquid control refused; original data and ownership remain retained")?;
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid public Hyperliquid response".into())
}

pub(crate) fn facts(session: &Session) -> Result<crate::node::host::Facts, String> {
    let facts = crate::node::host::facts(session)?;
    if facts.os != "ubuntu 24.04"
        || facts.machine != "x86_64"
        || !facts.sudo
        || facts.cpus < 16
        || facts.mem_kb < 120_000_000
        || facts.ssh_port == 0
    {
        return Err("Hyperliquid RPC requires Ubuntu24.04 x86-64, sixteen CPU cores,128GB RAM, passwordless sudo and an observable SSH server port; native preflight checks its500GB-class data volume".into());
    }
    Ok(facts)
}

pub(crate) fn inventory(
    node: &HyperliquidNode,
    facts: &crate::node::host::Facts,
    intent: &str,
) -> Result<String, String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for address in &node.management_allow {
        if address.contains(':') {
            v6.push(address.clone());
        } else {
            v4.push(address.clone());
        }
    }
    match facts.controller_ip()? {
        std::net::IpAddr::V4(ip) => v4.push(ip.to_string()),
        std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    if facts.ssh_port == 0 {
        return Err("cannot identify the actual host SSH listener".into());
    }
    Ok(json!({"all":{"hosts":{node.name.clone():{"ansible_connection":"local","hyperliquid_request":request(node,"prepare",intent)?,
        "hyperliquid_management_v4":v4,"hyperliquid_management_v6":v6,"hyperliquid_ssh_port":facts.ssh_port}}}}).to_string())
}

pub(crate) fn play(
    session: &Session,
    target: &Target,
    inventory: &str,
    phase: &str,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String), String> {
    if ![
        "preflight",
        "initialize",
        "prepare",
        "firewall",
        "activate",
        "recover-private-filesystem",
    ]
    .contains(&phase)
    {
        return Err("unknown Hyperliquid deployment phase".into());
    }
    let mut bundle = erpc_ops::bundle::Bundle::new();
    for name in erpc_chain_hyperliquid::files() {
        bundle
            .add(
                name,
                erpc_chain_hyperliquid::file(name)
                    .ok_or("missing embedded resource")?
                    .to_vec(),
            )
            .map_err(|e| e.to_string())?;
    }
    bundle
        .add("rpc-firewall.py", erpc_ops::RPC_FIREWALL.to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add("inventory.yml", inventory.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let built = bundle.finish().map_err(|e| e.to_string())?;
    let run = erpc_ops::run::start(session, &built, &format!("ansible/hyperliquid/{phase}.yml"))
        .map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Retry the same qualified target after repairing the reported host condition; retained native data is preserved",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "Hyperliquid {phase} failed in {}; retained state remains fenced",
            run.as_str()
        ));
    }
    Ok((run, built.sha256))
}

mod setup;

pub(crate) use setup::run;

#[cfg(test)]
mod tests {
    use super::*;
    fn node() -> HyperliquidNode {
        let pin = Network::Testnet.profile().unwrap();
        HyperliquidNode {
            id: None,
            item_version: 0,
            name: "fixture".into(),
            address: "192.0.2.10".into(),
            ssh_user: "operator".into(),
            ssh_port: 2222,
            host_key: String::new(),
            contract: Contract {
                owner: "a".repeat(32),
                network: Network::Testnet,
                role: "rpc".into(),
                validator: None,
                public_ip: "8.8.8.8".into(),
            },
            supervisor_sha256: pin["supervisor"]["sha256"].as_str().unwrap().into(),
            signed_at: pin["supervisor"]["signed_at"].as_u64().unwrap(),
            rpc_allow: vec![],
            management_allow: vec![],
            last_run: String::new(),
            last_result: String::new(),
        }
    }
    #[test]
    fn firewall_uses_observed_server_port_and_refuses_unknown_listener() {
        let node = node();
        let mut facts = crate::node::host::Facts {
            controller: "192.0.2.20".into(),
            ssh_port: 22,
            ..Default::default()
        };
        let values: Value =
            serde_json::from_str(&inventory(&node, &facts, &"b".repeat(32)).unwrap()).unwrap();
        let host = &values["all"]["hosts"]["fixture"];
        assert_eq!(host["hyperliquid_ssh_port"], 22);
        assert_eq!(host["hyperliquid_management_v4"], json!(["192.0.2.20"]));
        facts.ssh_port = 0;
        assert!(inventory(&node, &facts, &"b".repeat(32)).is_err());
        facts.ssh_port = 22;
        facts.controller = "$(inert)".into();
        assert!(inventory(&node, &facts, &"b".repeat(32)).is_err());
    }
    #[test]
    fn all_twelve_verbs_parse_and_recovery_is_explicitly_scoped() {
        use erpc_core::chain::{COMMON_VERBS, Chain, Role};
        for verb in COMMON_VERBS {
            let parsed = crate::node::tree::command(Role::Rpc, Chain::Hyperliquid)
                .try_get_matches_from(["rpc", "--network", "testnet", verb.name])
                .unwrap();
            assert_eq!(parsed.subcommand_name(), Some(verb.name));
            if !["list", "plan"].contains(&verb.name) {
                let sub = parsed.subcommand_matches(verb.name).unwrap();
                assert!(matches!(
                    run(verb.name, sub, Some("testnet"), false),
                    Outcome::Usage(_)
                ));
            }
            let recovery = crate::node::tree::command(Role::Rpc, Chain::Hyperliquid)
                .try_get_matches_from(["rpc", verb.name, "--recover-preparation"]);
            assert_eq!(
                recovery.is_ok(),
                ["deploy", "update", "update-config"].contains(&verb.name)
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn actual_carried_qualification_accepts_controller_policy_and_runtime_digests() {
        let mut node = node();
        node.rpc_allow = canonical(&["192.0.2.20".into(), "192.0.2.20/32".into()], true).unwrap();
        node.management_allow = canonical(&["2001:db8::20".into()], false).unwrap();
        assert_eq!(node.rpc_allow, vec!["192.0.2.20/32"]);
        assert!(canonical(&["::ffff:192.0.2.20".into()], false).is_err());
        let payload = request(&node, "prepare", &"b".repeat(32)).unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-hyperliquid/templates/node");
        let program = "import os,sys,json\nsys.dont_write_bytecode=True\nsys.path.insert(0,sys.argv[1])\nimport erpc_hl_host as h,erpc_hl_common as c\nh.read=lambda p:c.read(p,owner=os.getuid())\nh.qualified(json.load(sys.stdin))\n";
        let mut child = std::process::Command::new("python3")
            .args(["-I", "-c", program])
            .arg(root)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(
            &mut child.stdin.take().unwrap(),
            payload.to_string().as_bytes(),
        )
        .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
