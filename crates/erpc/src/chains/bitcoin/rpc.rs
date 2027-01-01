// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Bitcoin RPC lifecycle over pinned SSH and scoped 1Password metadata.

use crate::{
    account::commands::Outcome,
    node::common::{self, Say},
    node::host::Facts,
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{Store, bitcoin::BitcoinRpc};

use erpc_chain_bitcoin::{
    download::{self, Authenticated},
    network::Network,
    release::{self, Platform, Version},
    storage::Storage,
};

use erpc_ops::bundle::Bundle;

use erpc_ssh::{RemoteCommand, Session, Target};

use serde_json::{Value, json};

fn one<'a>(args: &'a ArgMatches, name: &str) -> Option<&'a str> {
    args.try_get_one::<String>(name)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn yes(args: &ArgMatches) -> bool {
    args.try_get_one::<bool>("yes")
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn owner(node: &BitcoinRpc) -> Result<&str, String> {
    node.id
        .as_deref()
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .ok_or_else(|| "invalid Bitcoin inventory owner".into())
}

fn storage(node: &BitcoinRpc) -> Result<Storage, String> {
    let value = match node.storage.as_str() {
        "full" if node.prune_mib == 0 => Storage::Full,
        "pruned" => Storage::Pruned {
            target_mib: node.prune_mib,
        },
        _ => return Err("invalid stored Bitcoin retention contract".into()),
    };
    value.validate().map_err(str::to_owned)?;
    Ok(value)
}

fn target(node: &BitcoinRpc, args: &ArgMatches) -> Result<Target, String> {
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

fn host_check(facts: &Facts) -> Result<Platform, String> {
    let ubuntu = facts
        .os
        .strip_prefix("ubuntu ")
        .and_then(|v| v.split_once('.'))
        .and_then(|(major, minor)| Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?)))
        .is_some_and(|v| v >= (24, 4));
    if !ubuntu || !facts.sudo || facts.mem_kb < 3_500_000 || facts.cpus < 2 {
        return Err(
            "Bitcoin hosts require Ubuntu 24.04+, passwordless sudo, 4 GB RAM and two CPU cores"
                .into(),
        );
    }
    Platform::parse(&facts.machine)
        .ok_or_else(|| "Bitcoin release platform must be Linux x86_64 or aarch64".into())
}

fn request(node: &BitcoinRpc, network: Network, action: &str) -> Result<Value, String> {
    use sha2::{Digest as _, Sha256};
    storage(node)?;
    let version = Version::parse(&node.version).map_err(|e| e.to_string())?;
    let platform = Platform::parse(&node.platform).ok_or("invalid stored platform")?;
    if node.commit.len() != 40
        || !node.commit.bytes().all(|v| v.is_ascii_hexdigit())
        || node.sha256.len() != 64
        || !node.sha256.bytes().all(|v| v.is_ascii_hexdigit())
    {
        return Err("invalid stored release pin".into());
    }
    let binding = serde_json::to_vec(&json!([
        "erpc-bitcoin-original-host-v1",
        node.address,
        node.ssh_user,
        node.ssh_port,
        node.host_key
    ]))
    .map_err(|_| "cannot encode original Bitcoin host binding")?;
    Ok(
        json!({"owner":owner(node)?,"network":network.name(),"storage":node.storage,"prune_mib":node.prune_mib,
        "action":action,"host_binding":base16ct::lower::encode_string(&Sha256::digest(binding)),
        "pin":{"version":version.as_str(),"commit":node.commit,"sha256":node.sha256,"platform":platform.target()}}),
    )
}

fn control(
    session: &Session,
    node: &BitcoinRpc,
    network: Network,
    action: &str,
) -> Result<Value, String> {
    control_request(session, &request(node, network, action)?)
}

fn control_request(session: &Session, request: &Value) -> Result<Value, String> {
    let body = erpc_ssh::bitcoin::input(
        erpc_chain_bitcoin::CONTROLLER,
        request.to_string().as_bytes(),
    )
    .map_err(str::to_owned)?;
    let output = session
        .run(
            &RemoteCommand::BitcoinControl {
                program: erpc_chain_bitcoin::CONTROLLER,
            },
            Some(&body),
        )
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid Bitcoin controller response".into())
}

fn migration_request(
    node: &BitcoinRpc,
    network: Network,
    path: &std::path::Path,
) -> Result<Value, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|_| "cannot open original Bitcoin public runtime record")?;
    if !file
        .metadata()
        .map_err(|_| "cannot inspect original runtime record")?
        .is_file()
    {
        return Err("original runtime record must be a regular public JSON file".into());
    }
    let mut bytes = Vec::new();
    file.take(65_537)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read original Bitcoin public runtime record")?;
    if bytes.len() > 65_536 {
        return Err("original runtime record exceeds its bound".into());
    }
    let original: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "original runtime record is not valid public JSON")?;
    let mut value = request(node, network, "migrate-original")?;
    let fields = [
        "schema",
        "contract",
        "machine_sha256",
        "layout",
        "account",
        "highest_source",
        "daemon_sha256",
        "client_sha256",
    ];
    if original.as_object().is_none_or(|map| {
        map.len() != fields.len() || fields.iter().any(|name| !map.contains_key(*name))
    }) || original["schema"] != "erpc-bitcoin-original-v1"
    {
        return Err("original runtime record does not use the closed public history schema".into());
    }
    value["original"] = original;
    Ok(value)
}

fn migration_action(
    verb: &str,
    args: &ArgMatches,
    node: &BitcoinRpc,
    network: Network,
    mut send: impl FnMut(&Value) -> Result<Value, String>,
) -> Result<Option<Value>, String> {
    if verb != "deploy" {
        return Ok(None);
    }
    let Some(path) = args
        .try_get_one::<std::path::PathBuf>("original-runtime-record")
        .ok()
        .flatten()
    else {
        return Ok(None);
    };
    let request = migration_request(node, network, path)?;
    common::go_ahead(yes(args), "no legacy Bitcoin authority migrated")
        .map_err(|e| e.to_string())?;
    send(&request).map(Some)
}

fn deployment_request(
    node: &BitcoinRpc,
    network: Network,
    before: &Value,
) -> Result<Value, String> {
    use sha2::Digest as _;
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "cannot create Bitcoin deployment intent")?;
    let mut value = request(node, network, "authorize")?;
    value["intent"] = json!(format!("{:032x}", u128::from_be_bytes(bytes)));
    value["controller_sha256"] = json!(base16ct::lower::encode_string(&sha2::Sha256::digest(
        erpc_chain_bitcoin::CONTROLLER.as_bytes()
    )));
    let account = |field: &str| {
        before[field]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| "original Bitcoin numeric account is unavailable".to_owned())
    };
    if before["authority_valid"] != true {
        return Err("Bitcoin original authority is unproven; use explicit legacy migration".into());
    }
    value["unit"] = json!(erpc_chain_bitcoin::unit(
        account("service_uid")?,
        account("service_gid")?
    )?);
    value["generation"] = json!(
        before["generation"]
            .as_u64()
            .filter(|value| *value < i64::MAX as u64)
            .ok_or("missing original Bitcoin operation generation")?
    );
    Ok(value)
}

mod operations;
mod setup;

#[cfg(test)]
use operations::emit_log;
#[cfg(test)]
pub(crate) use operations::report_status;
pub(crate) use operations::run;
#[cfg(all(test, unix))]
use setup::add_templates;
use setup::{authenticated, change, find, init, open, readiness};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn actual_rust_bundle_and_generated_unit_reach_pinned_ansible_controller() {
        use std::io::Write as _;
        let python = std::env::var("ERPC_TEST_ANSIBLE_PYTHON").unwrap_or_else(|_| "python3".into());
        let id = |flag| {
            let out = std::process::Command::new("id").arg(flag).output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout)
                .unwrap()
                .trim()
                .parse::<u32>()
                .unwrap()
        };
        let mut bundle = Bundle::new();
        add_templates(&erpc_chain_bitcoin::TEMPLATES, &mut bundle).unwrap();
        let finished = bundle.finish().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("public-bundle.tar.gz");
        std::fs::write(&archive, finished.bytes).unwrap();
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../erpc-chain-bitcoin/tests/play.py");
        let payload =
            json!({"unit":erpc_chain_bitcoin::unit(id("-u"),id("-g")).unwrap()}).to_string();
        let mut child = std::process::Command::new(python)
            .arg(script)
            .arg(archive)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Written beside the wait: a child that ends before it reads all of
        // its input is reported with its exit status and output.
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || stdin.write_all(payload.as_bytes()));
        let result = child.wait_with_output().unwrap();
        let written = writer.join().unwrap();
        assert!(
            written.is_ok() && result.status.success(),
            "input: {written:?}; {}; stdout: {}; stderr: {}",
            result.status,
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        if std::env::var_os("ERPC_TEST_ANSIBLE_PYTHON").is_some() {
            assert!(!String::from_utf8_lossy(&result.stdout).contains("SKIP"));
        }
    }

    #[test]
    fn parsed_legacy_migration_uses_the_public_request_and_returns_without_deploying() {
        use erpc_core::chain::{Chain, Role};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("history.json");
        let record = json!({"schema":"erpc-bitcoin-original-v1","contract":{},"machine_sha256":"public",
            "layout":{},"account":{},"highest_source":{},"daemon_sha256":"public","client_sha256":"public"});
        std::fs::write(&path, record.to_string()).unwrap();
        let matches = crate::node::tree::command(Role::Rpc, Chain::Bitcoin)
            .try_get_matches_from([
                "rpc",
                "deploy",
                "--network",
                "signet",
                "--original-runtime-record",
                path.to_str().unwrap(),
                "--yes",
            ])
            .unwrap();
        let args = matches.subcommand_matches("deploy").unwrap();
        let node = BitcoinRpc {
            id: Some("publicowner".into()),
            version: "31.1".into(),
            platform: "x86_64".into(),
            commit: "a".repeat(40),
            sha256: "b".repeat(64),
            storage: "full".into(),
            ..BitcoinRpc::default()
        };
        let mut sent = Vec::new();
        let result = migration_action("deploy", args, &node, Network::Signet, |request| {
            sent.push(request.clone());
            Ok(json!({"migrated":true,"service":"stopped"}))
        })
        .unwrap();
        assert_eq!(result.unwrap()["service"], "stopped");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["action"], "migrate-original");
        assert_eq!(sent[0]["original"], record);
        assert!(sent[0].get("intent").is_none());
        std::fs::write(&path, "{\"unexpected\":\"private-format\"}").unwrap();
        assert!(
            migration_action("deploy", args, &node, Network::Signet, |_| panic!(
                "invalid file must not reach SSH"
            ))
            .is_err()
        );
        let ordinary = crate::node::tree::command(Role::Rpc, Chain::Bitcoin)
            .try_get_matches_from(["rpc", "deploy", "--network", "signet"])
            .unwrap();
        assert!(
            migration_action(
                "deploy",
                ordinary.subcommand_matches("deploy").unwrap(),
                &node,
                Network::Signet,
                |_| panic!("ordinary deploy does not send a migration request")
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn logs_route_compact_json_to_stdout_and_human_lines_to_stderr() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        emit_log(
            true,
            "public journal\nentry",
            |s| out.push(s.to_owned()),
            |s| err.push(s.to_owned()),
        );
        assert!(err.is_empty());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].lines().count(), 1);
        assert_eq!(
            serde_json::from_str::<Value>(&out[0]).unwrap()["line"],
            "public journal\nentry"
        );
        out.clear();
        emit_log(
            false,
            "public journal",
            |s| out.push(s.to_owned()),
            |s| err.push(s.to_owned()),
        );
        assert!(out.is_empty());
        assert_eq!(err, vec!["public journal"]);
    }

    #[test]
    fn actual_carried_controller_fits_windows_ssh_with_quoted_argument_margin() {
        let command = RemoteCommand::BitcoinControl {
            program: erpc_chain_bitcoin::CONTROLLER,
        }
        .line();
        assert!(command.starts_with("sudo -n /usr/bin/python3 -I -c 'import sys,hashlib;"));
        // The generated command is ASCII with no backslashes. Account for the
        // outer Windows quotes and escapes of every contained double quote.
        let quoted = command.encode_utf16().count() + command.matches('"').count() + 2;
        assert!(quoted + 8192 < 32_767, "encoded controller: {quoted}");
        assert!(
            erpc_chain_bitcoin::unit(20000, 20000)
                .unwrap()
                .contains("ExecStartPre=+/usr/bin/python3 -I -c")
        );
        assert!(
            !erpc_chain_bitcoin::unit(20000, 20000)
                .unwrap()
                .contains("@BITCOIN_GUARD@")
        );
    }
}
