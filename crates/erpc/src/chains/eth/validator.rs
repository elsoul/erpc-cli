// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Dedicated Ethereum signer ownership, deployment and lifecycle.

use crate::node::host::Login;

use crate::{
    account::commands::Outcome,
    node::common::{self, Say},
    node::host::Facts,
};

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::{EthRpc, Store, eth_validator::EthValidator};

use erpc_chain_eth::{
    releases::{self, Client},
    validator,
};

use erpc_ssh::{RemoteCommand, Session};

use secrecy::{ExposeSecret, SecretString};

use serde_json::{Value, json};

use std::path::Path;

fn one<'a>(sub: &'a ArgMatches, name: &str) -> Option<&'a str> {
    sub.try_get_one::<String>(name)
        .ok()
        .flatten()
        .map(String::as_str)
}

fn flag(sub: &ArgMatches, name: &str) -> bool {
    sub.try_get_one::<bool>(name)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

fn login(sub: &ArgMatches) -> Login {
    Login::from_args(sub)
}

fn owner(node: &EthValidator) -> Result<&str, String> {
    node.node
        .id
        .as_deref()
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .ok_or_else(|| "invalid validator inventory owner".into())
}

fn find(nodes: &[EthValidator], name: &str) -> Result<EthValidator, String> {
    nodes
        .iter()
        .find(|node| node.node.name == name)
        .cloned()
        .ok_or_else(|| "validator is not initialized in this network".into())
}

fn open(network: &str, sub: &ArgMatches) -> Result<(Store<OpCli>, String), String> {
    let vault = common::vault_for(
        network,
        one(sub, "vault"),
        "erpc v --chain eth init --network <network> --vault <vault>",
    )?;
    let runner = common::op_runner()?;
    Ok((common::store(&runner, &vault, "eth", network)?, vault))
}

fn contract(
    node: &EthValidator,
    network: &str,
) -> Result<erpc_chain_eth::authority::Contract, String> {
    let host = &node.node;
    let value = erpc_chain_eth::authority::Contract {
        schema: 1,
        role: "validator".into(),
        owner: owner(node)?.into(),
        network: network.into(),
        kind: "validator".into(),
        host_binding: erpc_chain_eth::authority::host_binding(
            &host.address,
            &host.ssh_user,
            host.ssh_port,
            &host.host_key,
        ),
    };
    value.validate().map_err(str::to_owned)?;
    Ok(value)
}

fn envelope(
    node: &EthValidator,
    network: &str,
    request: &SecretString,
) -> Result<SecretString, String> {
    if request.expose_secret().len() > 16 * 1024 * 1024 {
        return Err("validator private request exceeds its bound".into());
    }
    let identity = serde_json::to_string(&contract(node, network)?)
        .map_err(|_| "cannot encode original validator identity")?;
    // Only the public contract is serialized as an ordinary String. The private
    // request remains SecretString; no password is parsed into a debug Value.
    Ok(SecretString::from(format!(
        "{{\"contract\":{identity},\"request\":{}}}",
        request.expose_secret()
    )))
}

fn send(
    session: &Session,
    node: &EthValidator,
    network: &str,
    request: &Value,
) -> Result<Value, String> {
    let encoded = envelope(node, network, &SecretString::from(request.to_string()))?;
    send_secret(session, &encoded)
}

fn send_secret(session: &Session, encoded: &SecretString) -> Result<Value, String> {
    let output = session
        .run(
            &RemoteCommand::EthValidatorControl,
            Some(encoded.expose_secret().as_bytes()),
        )
        .map_err(|e| e.to_string())?;
    if output.stdout.len() > 1024 * 1024 {
        return Err("validator public response exceeds its bound".into());
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "validator returned an invalid public response".into())
}

fn connect(node: &EthValidator, sub: &ArgMatches) -> Result<(erpc_ssh::Target, Session), String> {
    let target = crate::chains::eth::rpc::target(&node.node, &login(sub))?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    Ok((target, session))
}

fn print(value: &Value, json_out: bool, problems: bool) -> Outcome {
    let message = if json_out {
        crate::print_json(value);
        String::new()
    } else {
        serde_json::to_string_pretty(value).unwrap_or_default()
    };
    if problems {
        Outcome::Problems(message)
    } else {
        Outcome::Done(message)
    }
}

fn emit_journal(
    json_out: bool,
    line: &str,
    mut stdout: impl FnMut(&str),
    mut stderr: impl FnMut(&str),
) {
    if json_out {
        stdout(&json!({"journal":line}).to_string());
    } else {
        stderr(line);
    }
}

fn journal_line(json_out: bool, line: &str, say: &Say) {
    emit_journal(json_out, line, crate::print_line, |value| say.line(value));
}

/// Read bounded private material without exposing it in errors or Debug.
fn input_file(path: &Path, private: bool) -> Result<SecretString, String> {
    use std::io::Read as _;
    #[cfg(not(unix))]
    let _ = private;
    let meta = std::fs::symlink_metadata(path).map_err(|_| "cannot read input file metadata")?;
    if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
        return Err("input must be a bounded regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if private && meta.permissions().mode() & 0o077 != 0 {
            return Err("custody input files must be private (chmod 600)".into());
        }
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    let file = std::fs::File::open(path).map_err(|_| "cannot open private input")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let opened = file
            .metadata()
            .map_err(|_| "cannot inspect private input")?;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err("private input changed while opening it".into());
        }
    }
    file.take(16 * 1024 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read private input")?;
    if text.len() > 16 * 1024 * 1024 {
        return Err("input too large".into());
    }
    Ok(SecretString::from(text.as_str()))
}

fn path<'a>(sub: &'a ArgMatches, name: &str) -> Result<&'a Path, String> {
    sub.try_get_one::<std::path::PathBuf>(name)
        .ok()
        .flatten()
        .map(std::path::PathBuf::as_path)
        .ok_or_else(|| "required input file missing".into())
}

async fn pin(
    client: Client,
    wanted: Option<&str>,
    facts: &Facts,
    previous: Option<&str>,
) -> Result<(String, String, String), String> {
    let platform = crate::chains::eth::rpc::platform(facts)?;
    let github = releases::Github::new().map_err(|e| e.to_string())?;
    // Deliberately no carried-list fallback for validator deployment or upgrade.
    let listing = github.releases(client).await.map_err(|e| e.to_string())?;
    let selected =
        releases::choose(client, &listing, wanted, platform).map_err(|e| e.to_string())?;
    validator::release(client, &selected.tag, previous)?;
    let commit = github
        .commit(client, &selected.tag)
        .await
        .map_err(|e| e.to_string())?;
    Ok((
        selected.tag.clone(),
        commit,
        selected
            .digest(platform)
            .ok_or("release has no checksum")?
            .to_owned(),
    ))
}

fn checked_facts(session: &Session) -> Result<Facts, String> {
    let facts = crate::node::host::facts(session)?;
    let failures = crate::chains::eth::rpc::refusals(&facts);
    if !failures.is_empty() {
        return Err(failures.join("; "));
    }
    Ok(facts)
}

mod lifecycle;
mod operations;
mod setup;

pub(crate) use lifecycle::run;
use lifecycle::update_pins;
#[cfg(test)]
use lifecycle::{deployment_retry, observation_problem};
use operations::{backup, deposit_review, import, migrate, restore_backup};
#[cfg(test)]
use operations::{transact_import, write_backup};
use setup::{deployment_source, init, play};
#[cfg(test)]
use setup::{deployment_variables, play_vars};

#[cfg(test)]
mod tests {
    #[test]
    fn actual_validator_play_variables_keep_mainnet_and_hoodi_out_of_rpc_authority() {
        use super::{EthRpc, EthValidator, Facts};
        let node = EthValidator {
            node: EthRpc {
                id: Some("inertvalidatorowner".into()),
                name: "fixture".into(),
                ssh_user: "ubuntu".into(),
                ssh_port: 22,
                rpc_type: "full".into(),
                reth_version: "v2.8.1".into(),
                reth_commit: "a".repeat(40),
                reth_sha256: "b".repeat(64),
                lighthouse_version: "v8.3.2".into(),
                lighthouse_commit: "c".repeat(40),
                lighthouse_sha256: "d".repeat(64),
                ..EthRpc::default()
            },
            fee_recipient: format!("0x{}", "1".repeat(40)),
            ..EthValidator::default()
        };
        let facts = Facts::parse(
            "os=ubuntu 24.04\nmachine=x86_64\nmem_kb=131000000\ncpus=32\nx86_64_v3=4\nroot_free_kb=400000000\ndata_free_kb=3800000000\ncontroller=203.0.113.7\nssh_port=22\nsudo=yes\n",
        );
        for name in ["mainnet", "hoodi"] {
            let profile = super::validator::network(name).unwrap();
            let net = erpc_chain_eth::network::Network {
                name: profile.name,
                client_name: profile.name,
                chain_id: profile.chain_id,
            };
            for phase in ["init", "deploy", "update", "update-config"] {
                let mut vars = super::play_vars(&node, &net, &facts, phase).unwrap();
                if phase != "init" {
                    let request = serde_json::json!({"owner":"inertvalidatorowner","action":"reserve-deploy","intent":"e".repeat(32),
                        "operation":phase,"target":super::deployment_source(&node,false)});
                    super::deployment_variables(&mut vars, &request).unwrap();
                }
                let encoded = vars
                    .inventory_json()
                    .expect("actual validator inventory builder");
                render_inventory_if_requested(&encoded);
                let inventory: serde_json::Value = serde_json::from_str(&encoded).unwrap();
                let host = &inventory["all"]["hosts"]["fixture"];
                assert_eq!(host["eth_chain_id"], profile.chain_id);
                assert_eq!(host["ev_network"], name);
                assert_eq!(host["ev_phase"], phase);
                assert_eq!(host["ev_owner"], "inertvalidatorowner");
                assert_eq!(host["ev_request"]["contract"]["role"], "validator");
                assert_eq!(host["ev_request"]["contract"]["network"], name);
                if phase != "init" {
                    assert_eq!(host["ev_intent"], "e".repeat(32));
                    assert_eq!(host["ev_request"]["request"]["operation"], phase);
                    assert_eq!(
                        host["ev_request"]["request"]["target"],
                        super::deployment_source(&node, false)
                    );
                }
                assert!(host.get("eth_authority_request").is_none());
                assert!(host.get("eth_authority_loader").is_none());
                assert!(host["eth_reth_url"].as_str().unwrap().contains("v2.8.1"));
                assert!(
                    host["eth_lighthouse_url"]
                        .as_str()
                        .unwrap()
                        .contains("v8.3.2")
                );
            }
        }
    }

    fn render_inventory_if_requested(inventory: &str) {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let Some(python) = std::env::var_os("ERPC_TEST_ANSIBLE_PYTHON") else {
            return;
        };
        let mut child = Command::new(python)
            .args(["-I", "-B"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../erpc-chain-eth/tests/authority_validator_play.py"
            ))
            .arg("--inventory")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("explicitly selected inert Ansible renderer");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(inventory.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn actual_update_retry_keeps_the_original_target_instead_of_fetching_another_release() {
        let node = super::EthValidator {
            node: super::EthRpc {
                reth_version: "v2.8.1".into(),
                lighthouse_version: "v8.3.2".into(),
                ..Default::default()
            },
            fee_recipient: format!("0x{}", "1".repeat(40)),
            ..Default::default()
        };
        let command = crate::node::tree::command(
            erpc_core::chain::Role::Validator,
            erpc_core::chain::Chain::Eth,
        );
        let args = command
            .clone()
            .try_get_matches_from(["validator", "update", "--renew-transport"])
            .unwrap();
        let sub = args.subcommand().unwrap().1;
        let mut observed = serde_json::json!({"pending_current":true,"pending":{"action":"update","target":super::deployment_source(&node,true)}});
        assert!(super::deployment_retry(&node, sub, "update", &observed).unwrap());
        observed["pending_current"] = serde_json::json!(false);
        assert!(super::deployment_retry(&node, sub, "update", &observed).is_err());
        observed["pending_current"] = serde_json::json!(true);
        let changed = command
            .try_get_matches_from([
                "validator",
                "update",
                "--renew-transport",
                "--reth-version",
                "v2.8.2",
            ])
            .unwrap();
        assert!(
            super::deployment_retry(&node, changed.subcommand().unwrap().1, "update", &observed)
                .is_err()
        );
        assert!(super::deployment_retry(&node, sub, "deploy", &observed).is_err());
    }

    #[test]
    fn json_journal_uses_stdout_one_record_per_line_and_pending_start_is_not_success() {
        for json in [false, true] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let input = "inert quote \" and CR\rLF\n marker";
            super::emit_journal(
                json,
                input,
                |value| stdout.push(value.to_owned()),
                |value| stderr.push(value.to_owned()),
            );
            if json {
                assert!(stderr.is_empty());
                assert_eq!(stdout.len(), 1);
                assert!(!stdout[0].contains(['\r', '\n']));
                let event: serde_json::Value = serde_json::from_str(&stdout[0]).unwrap();
                assert_eq!(event["journal"], input);
            } else {
                assert!(stdout.is_empty());
                assert_eq!(stderr, vec![input]);
            }
        }
        assert!(matches!(
            super::print(&serde_json::json!({"pending":true}), false, true),
            super::Outcome::Problems(_)
        ));
        for verb in ["status", "start", "restart"] {
            assert!(super::observation_problem(
                verb,
                &serde_json::json!({"started":true,"ready":false,"pending":false})
            ));
            assert!(!super::observation_problem(
                verb,
                &serde_json::json!({"ready":true,"pending":false})
            ));
        }
    }

    #[test]
    fn encrypted_backup_never_overwrites_an_existing_original_or_alias() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("encrypted.backup");
        super::write_backup(&path, b"inert encrypted capsule").unwrap();
        assert!(super::write_backup(&path, b"replacement").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"inert encrypted capsule");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(&path, &alias).unwrap();
            assert!(super::write_backup(&alias, b"replacement").is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn custody_reads_reject_shared_and_symlinked_files() {
        use secrecy::ExposeSecret as _;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = tempfile::tempdir().expect("temporary directory");
        let file = dir.path().join("input");
        std::fs::write(&file, "fixture-only").expect("fixture");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))
            .expect("permissions");
        assert!(super::input_file(&file, true).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .expect("permissions");
        assert_eq!(
            super::input_file(&file, true)
                .expect("private")
                .expose_secret(),
            "fixture-only"
        );
        let link = dir.path().join("link");
        symlink(&file, &link).expect("symlink");
        assert!(super::input_file(&link, true).is_err());
    }
    #[test]
    fn rejected_import_preserves_existing_owner_without_any_store_write() {
        use super::transact_import;
        use erpc_chain::inventory::eth_validator::EthValidator;
        use std::cell::Cell;
        for state in ["importing", "imported"] {
            let original = EthValidator {
                pubkey: "key-a".into(),
                state: state.into(),
                ..EthValidator::default()
            };
            let mut node = original.clone();
            let writes = Cell::new(0);
            let remote = Cell::new(false);
            assert!(
                transact_import(
                    &mut node,
                    "key-b",
                    |v| {
                        writes.set(writes.get() + 1);
                        Ok(v.clone())
                    },
                    || {
                        remote.set(true);
                        Ok(serde_json::json!({}))
                    }
                )
                .is_err()
            );
            assert_eq!(writes.get(), 0);
            assert!(!remote.get());
            assert_eq!(node, original);
            // A remote rejection of the SAME key is also not permission to downgrade its ownership state.
            assert!(
                transact_import(
                    &mut node,
                    "key-a",
                    |v| {
                        writes.set(writes.get() + 1);
                        Ok(v.clone())
                    },
                    || Err("remote rejected material".into())
                )
                .is_err()
            );
            assert_eq!(writes.get(), 0);
            assert_eq!(node, original);
        }
    }

    #[test]
    fn failed_new_import_keeps_reservation_and_failed_completion_does_not_clear_it() {
        use super::transact_import;
        use erpc_chain::inventory::eth_validator::EthValidator;
        let mut node = EthValidator {
            state: "prepared".into(),
            ..EthValidator::default()
        };
        let writes = std::cell::Cell::new(0);
        assert!(
            transact_import(
                &mut node,
                "key-a",
                |v| {
                    writes.set(writes.get() + 1);
                    Ok(v.clone())
                },
                || Err("lost SSH reply".into())
            )
            .is_err()
        );
        assert_eq!(writes.get(), 1);
        assert_eq!(node.pubkey, "key-a");
        assert_eq!(node.state, "importing");
        let reserved = node.clone();
        assert!(
            transact_import(
                &mut node,
                "key-a",
                |_| Err("store completion failed".into()),
                || Ok(serde_json::json!({}))
            )
            .is_err()
        );
        assert_eq!(node, reserved);
    }
}
