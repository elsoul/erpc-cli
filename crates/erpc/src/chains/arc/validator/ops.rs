// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Live caller wiring for dedicated Arc preparation; no production signing activation.

use clap::ArgMatches;

use erpc_auth::store::one_password::OpCli;

use erpc_chain::inventory::Store;

use erpc_chain::inventory::arc_validator::ArcValidatorNode;

use erpc_chain_arc::{
    key,
    validator::{self, GovernanceIntent, GovernanceStep},
};

use erpc_ssh::{Session, Target};

use serde_json::{Value, json};

use std::io::Read as _;

use std::path::{Path, PathBuf};

use crate::account::commands::Outcome;

use crate::node::common::{Say, op_runner, store, vault_for};

use crate::{chains::arc::rpc, chains::arc::validator::host};

pub(crate) const HISTORY_REQUIRED: &str = "Production Arc activation remains unavailable: the official Remote signing protocol receives opaque proposal hashes without public evidence of durable same-height/round anti-equivocation. Obtain Circle's qualified signing-history/recovery contract; PublicKey TLS verification or institutional approval alone does not authorize signing";

pub(crate) fn string<'a>(sub: &'a ArgMatches, field: &str) -> Option<&'a str> {
    sub.try_get_one::<String>(field)
        .ok()
        .flatten()
        .map(String::as_str)
}

pub(crate) fn flag(sub: &ArgMatches, field: &str) -> bool {
    sub.try_get_one::<bool>(field)
        .ok()
        .flatten()
        .copied()
        .unwrap_or(false)
}

pub(crate) fn path(sub: &ArgMatches, field: &str) -> Option<PathBuf> {
    sub.try_get_one::<PathBuf>(field).ok().flatten().cloned()
}

pub(crate) fn list(sub: &ArgMatches, field: &str) -> Option<Vec<String>> {
    sub.try_get_many::<String>(field)
        .ok()
        .flatten()
        .map(|values| values.cloned().collect())
}

pub(crate) fn public_file(path: &Path, maximum: u64) -> Result<String, String> {
    let before = std::fs::symlink_metadata(path)
        .map_err(|_| "could not inspect the supplied public Arc input")?;
    if !before.file_type().is_file() || before.len() > maximum {
        return Err("Arc public input must be a bounded regular file".into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| "could not read the supplied public Arc input")?;
    let opened = file
        .metadata()
        .map_err(|_| "could not inspect opened Arc public input")?;
    if !opened.is_file() || opened.len() > maximum {
        return Err("Arc public input must be a bounded regular file".into());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read bounded Arc public input")?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
        return Err("Arc public input exceeds its bound".into());
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| "Arc public input must be UTF-8".into())
}

pub(crate) struct Opened {
    pub(crate) runner: OpCli,
    pub(crate) store: Store<OpCli>,
    pub(crate) vault: String,
    pub(crate) nodes: Vec<ArcValidatorNode>,
}

pub(crate) fn open(network: &str, vault: Option<&str>, say: &Say) -> Result<Opened, String> {
    erpc_chain_arc::network::get(network).ok_or("unsupported Arc network")?;
    let vault = vault_for(
        network,
        vault,
        "erpc v --chain arc init --network <network> --vault <vault id>",
    )?;
    let runner = op_runner()?;
    let store = store(&runner, &vault, "arc", network)?;
    say.line("inventory  reading dedicated public Arc validator metadata");
    let nodes = store.arc_validators().map_err(|error| error.to_string())?;
    Ok(Opened {
        runner,
        store,
        vault,
        nodes,
    })
}

pub(crate) fn login(sub: &ArgMatches) -> crate::node::host::Login {
    crate::node::host::Login::from_args(sub)
}

fn find(opened: &Opened, name: &str) -> Result<ArcValidatorNode, String> {
    opened
        .nodes
        .iter()
        .find(|node| node.name == name)
        .cloned()
        .ok_or("no original Arc validator reservation with that name".into())
}

fn result(value: &Value, json_out: bool, problem: bool) -> Outcome {
    if json_out {
        crate::print_json(value);
    }
    let text = if json_out {
        String::new()
    } else {
        value.to_string()
    };
    if problem {
        Outcome::Problems(text)
    } else {
        Outcome::Done(text)
    }
}

pub(crate) fn run(verb: &str, sub: &ArgMatches, network: Option<&str>, json_out: bool) -> Outcome {
    if verb == "activate" {
        return Outcome::Failed(HISTORY_REQUIRED.into());
    }
    if verb == "plan" && string(sub, "name").is_none() {
        return result(
            &json!({"chain":"arc","role":"validator","preparation_available":true,
            "production_activation_available":false,"validator_ready":false,"reason":HISTORY_REQUIRED,
            "qualified_source":{"version":erpc_chain_arc::authority::VERSION,"commit":validator::SOURCE},
            "runtime":"dedicated-observer","remote_signer":"externally-prepared-official-service",
            "required_public_inputs":["endpoint/server-CA/public-key","tested-image/PCR0/PCR1/PCR2/PCR4",
                                      "external-controller/fee-recipient","approved-native-peers"],
            "aws_resources_created":false,"private_consensus_key_imported":false}),
            json_out,
            true,
        );
    }
    let Some(network) = network else {
        return Outcome::Usage("Arc validator operations need --network".into());
    };
    if verb != "list" && string(sub, "name").is_none() {
        return Outcome::Usage("Arc validator operations need --name".into());
    }
    if let Err(error) = validate_cli(verb, sub) {
        return Outcome::Usage(error);
    }
    let say = Say { quiet: json_out };
    let operation = if verb == "init" {
        crate::chains::arc::validator::init::run(sub, network, &say)
    } else {
        operate(verb, sub, network, &say)
    };
    match operation {
        Ok(value) => {
            let unhealthy = ["status", "health", "plan"].contains(&verb)
                && value.get("ready") != Some(&Value::Bool(true));
            result(&value, json_out, unhealthy)
        }
        Err(error) => Outcome::Failed(error),
    }
}

fn original_intent(sub: &ArgMatches) -> Result<&str, String> {
    let intent = string(sub, "original-intent").ok_or("--original-intent is required")?;
    if intent.len() != 32
        || !intent
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("original bootstrap intent must be 128-bit lowercase hexadecimal".into());
    }
    Ok(intent)
}

fn validate_cli(verb: &str, sub: &ArgMatches) -> Result<(), String> {
    if verb == "init" && path(sub, "signer-ca").is_none() {
        return Err("--signer-ca is required on initial or resumed init".into());
    }
    if verb == "reset-bootstrap" {
        original_intent(sub)?;
    }
    if ["prepare-registration", "validate-registration"].contains(&verb) {
        governance(sub)?;
        if !validator::address(string(sub, "from").ok_or("--from is required")?) {
            return Err("--from requires a canonical nonzero external governance address".into());
        }
        if verb == "validate-registration" && path(sub, "registration-file").is_none() {
            return Err("--registration-file is required".into());
        }
    }
    Ok(())
}

fn governance(sub: &ArgMatches) -> Result<GovernanceStep, String> {
    let number = |name: &str| {
        sub.try_get_one::<u64>(name)
            .ok()
            .flatten()
            .copied()
            .filter(|value| *value > 0)
            .ok_or_else(|| format!("--{name} requires a positive integer"))
    };
    let step = string(sub, "step").ok_or("--step is required")?;
    let expected: &[&str] = match step {
        "configure-controller" => &["registration-id", "voting-power-limit"],
        "voting-power" => &["voting-power"],
        _ => &[],
    };
    for field in ["registration-id", "voting-power-limit", "voting-power"] {
        if sub.try_get_one::<u64>(field).ok().flatten().is_some() && !expected.contains(&field) {
            return Err(format!("--{field} does not apply to this governance step"));
        }
    }
    Ok(match string(sub, "step").ok_or("--step is required")? {
        "register" => GovernanceStep::Register,
        "configure-controller" => GovernanceStep::ConfigureController {
            registration_id: number("registration-id")?,
            voting_power_limit: number("voting-power-limit")?,
        },
        "activate" => GovernanceStep::Activate,
        "voting-power" => GovernanceStep::VotingPower {
            voting_power: number("voting-power")?,
        },
        "remove" => GovernanceStep::Remove,
        _ => return Err("unsupported public governance step".into()),
    })
}

mod operations;
mod setup;

use operations::{deploy, logs};
#[cfg(test)]
use setup::public_node;
use setup::{deliver, operate};
pub(crate) use setup::{pin, update_policy};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_input_is_bounded_before_parsing_and_does_not_read_directories() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("public.json");
        std::fs::write(&file, b"{}").unwrap();
        assert_eq!(public_file(&file, 2).unwrap(), "{}");
        assert!(public_file(&file, 1).is_err());
        assert!(public_file(root.path(), 65536).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn public_input_refuses_links_and_fifos_before_any_blocking_read() {
        let root = tempfile::tempdir().unwrap();
        let original = root.path().join("original");
        std::fs::write(&original, b"{}").unwrap();
        let link = root.path().join("linked");
        std::os::unix::fs::symlink(&original, &link).unwrap();
        assert!(public_file(&link, 65536).is_err());
        let fifo = root.path().join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(public_file(&fifo, 65536).is_err());
    }

    #[test]
    fn public_list_shape_cannot_serialize_a_reference_or_external_private_field() {
        let node = ArcValidatorNode {
            host: erpc_chain::inventory::RpcNode {
                name: "inert".into(),
                consensus_key_ref: "inert must not escape".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let value = public_node(&node);
        assert!(!value.to_string().contains("reference"));
        assert!(!value.to_string().contains("must not escape"));
        assert_eq!(value["production_activation_available"], false);
    }
}
