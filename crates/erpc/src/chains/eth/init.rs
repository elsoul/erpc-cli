// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc r --chain eth init`: an Ethereum RPC node, from a fresh Ubuntu
//! server to a host ready for `deploy`.
//!
//! Everything is checked before anything is written: the vault opens, the
//! server's host key is the one the operator confirms, the server is Ubuntu
//! 24.04 or later with the processor, memory and sudo the clients need, a
//! free disk is found for the data, and the Reth and Lighthouse releases are
//! pinned with their commits and archive digests. Then the node's item is
//! stored and `init.yml` runs on the node. No secret is made: the engine's
//! JWT is made on the node by `deploy` and never leaves it.
//!
//! The same command again picks up a run that stopped part way: what was
//! stored is found and reused, never made twice.

use std::fmt::Write as _;

use erpc_chain::inventory::EthRpc;

use erpc_chain_eth::kind::RpcType;

use erpc_chain_eth::plays;

use erpc_chain_eth::releases::{self, Client};

use erpc_ssh::Session;

use serde_json::json;

use crate::account::commands::Outcome;

use crate::chains::eth::rpc::{RunVars, open, platform, refusals, rpc_type, run_play};

use crate::cli::error::CliError;

use crate::node::common::{
    FreeDisk, Say, check_ubuntu, free_disks, go_ahead, host_key, save_vault,
};

use crate::node::host::gb;

use crate::node::host::{Facts, facts};

use crate::node::host::{Login, allow_list};

/// What `erpc r --chain eth init` was asked to do.
#[derive(Debug, Clone, Default)]
pub(crate) struct Args {
    /// The network.
    pub network: String,
    /// The node's name.
    pub name: String,
    /// The server's address; needed for a new node.
    pub host: Option<String>,
    /// The sudo user erpc logs in as.
    pub user: String,
    /// The SSH port.
    pub port: u16,
    /// The host key fingerprint the operator expects, `SHA256:…`.
    pub fingerprint: Option<String>,
    /// The vault, when `keyless.toml` has none for the network.
    pub vault: Option<String>,
    /// `full` or `archive`; `full` for a new node when not given.
    pub rpc_type: Option<String>,
    /// The Reth release to pin; the newest at or above the floor when not given.
    pub reth_version: Option<String>,
    /// The Lighthouse release to pin, likewise.
    pub lighthouse_version: Option<String>,
    /// Who may reach RPC; `None` keeps what is stored.
    pub rpc_allow: Option<Vec<String>>,
    /// Who may reach SSH besides erpc; `None` keeps what is stored.
    pub management_allow: Option<Vec<String>>,
    /// Who may scrape metrics; `None` keeps what is stored.
    pub monitoring_allow: Option<Vec<String>>,
    /// How to log in.
    pub login: Login,
    /// Do not ask before writing.
    pub yes: bool,
    /// Explicit migration from independently retained original account records.
    pub migrate_authority: bool,
    /// Original host backup's passwd file, never a fresh NSS export.
    pub original_passwd: Option<std::path::PathBuf>,
    /// Original host backup's group file.
    pub original_group: Option<std::path::PathBuf>,
    /// Original host backup's machine-id file.
    pub original_machine_id: Option<std::path::PathBuf>,
    /// Original highest database-opening versions and source commits.
    pub original_client_record: Option<std::path::PathBuf>,
}

/// What a finished init reports.
struct Done {
    network: String,
    node: EthRpc,
    run: String,
}

impl Done {
    fn json(&self) -> serde_json::Value {
        json!({
            "status": "ok",
            "chain": "eth",
            "network": self.network,
            "node": {
                "name": self.node.name,
                "type": self.node.rpc_type,
                "reth_version": self.node.reth_version,
                "reth_commit": self.node.reth_commit,
                "lighthouse_version": self.node.lighthouse_version,
                "lighthouse_commit": self.node.lighthouse_commit,
                "rpc_allow": self.node.rpc_allow,
                "management_allow": self.node.management_allow,
                "monitoring_allow": self.node.monitoring_allow,
            },
            "run": self.run,
        })
    }

    fn text(&self) -> String {
        let short = |c: &str| c[..c.len().min(12)].to_owned();
        let list = |l: &[String]| {
            if l.is_empty() {
                "nobody".to_owned()
            } else {
                l.join(", ")
            }
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Ethereum RPC node {} ({}) is ready for deploy.",
            self.node.name, self.node.rpc_type
        );
        let _ = writeln!(
            out,
            "  reth        {} @ {}",
            self.node.reth_version,
            short(&self.node.reth_commit)
        );
        let _ = writeln!(
            out,
            "  lighthouse  {} @ {}",
            self.node.lighthouse_version,
            short(&self.node.lighthouse_commit)
        );
        let _ = writeln!(out, "  rpc         {}", list(&self.node.rpc_allow));
        let _ = writeln!(out, "  metrics     {}", list(&self.node.monitoring_allow));
        let _ = write!(
            out,
            "Next: erpc r --chain eth deploy -n {} --name {}",
            self.network, self.node.name
        );
        out
    }
}

/// Runs `erpc r --chain eth init`.
pub(crate) async fn run(args: Args, json_out: bool) -> Outcome {
    if args.migrate_authority {
        return migrate(&args, json_out);
    }
    let say = Say { quiet: json_out };
    match init(&args, &say).await {
        Ok(done) => {
            if json_out {
                crate::print_json(&done.json());
                Outcome::Done(String::new())
            } else {
                Outcome::Done(done.text())
            }
        }
        Err(e) => Outcome::from(e),
    }
}

fn migrate(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: json_out };
    let result = (|| -> Result<_, CliError> {
        if args.reth_version.is_some()
            || args.lighthouse_version.is_some()
            || args.rpc_allow.is_some()
            || args.management_allow.is_some()
            || args.monitoring_allow.is_some()
        {
            return Err("authority migration preserves the original profile; request source/access changes in a later deployment".to_owned().into());
        }
        let passwd = args.original_passwd.as_deref().ok_or(
            "--migrate-authority requires --original-passwd from the original host backup",
        )?;
        let group = args
            .original_group
            .as_deref()
            .ok_or("--migrate-authority requires --original-group from the original host backup")?;
        let machine = args.original_machine_id.as_deref().ok_or(
            "--migrate-authority requires --original-machine-id from the original host backup",
        )?;
        let clients = args.original_client_record.as_deref().ok_or("--migrate-authority requires --original-client-record from independently retained highest-opened source records")?;
        let opened = open(&args.network, args.vault.as_deref(), &say)?;
        let node = crate::chains::eth::rpc::find(&opened.nodes, &args.name, &args.network)?.clone();
        let proof = crate::chains::eth::authority_evidence::read(
            &node,
            &args.network,
            passwd,
            group,
            machine,
            clients,
        )?;
        let target = crate::chains::eth::rpc::target(&node, &args.login)?;
        let session = Session::open(&target).map_err(|e| e.to_string())?;
        let facts = facts(&session)?;
        say.line("migration  independently retained original account records will be checked against this pinned host; existing native writers must already be stopped; original units/data/JWT remain retained");
        go_ahead(args.yes, "original-authority migration was not confirmed")?;
        let mut extra = serde_json::Map::new();
        extra.insert(
            "eth_authority_request".into(),
            crate::chains::eth::authority::request(
                &node,
                &args.network,
                "migrate",
                json!({"evidence":proof}),
            )?,
        );
        let run = run_play(
            &session,
            &target,
            &RunVars {
                role: erpc_core::chain::Role::Rpc,
                node: &node,
                network: &opened.network,
                facts: &facts,
                extra,
            },
            plays::MIGRATE,
            "Repeat migration using the same original backup records",
            &say,
        )?;
        Ok(
            json!({"name":node.name,"run":run,"migrated":true,"started":false,"data_preserved":true}),
        )
    })();
    match result {
        Ok(value) => {
            if json_out {
                crate::print_json(&value);
                Outcome::Done(String::new())
            } else {
                Outcome::Done("Original Ethereum authority migrated; data and identity retained. Run an explicit deploy to install guarded native units.".into())
            }
        }
        Err(error) => Outcome::from(error),
    }
}

mod operations;
mod setup;

use operations::init;
pub(crate) use setup::pin;
use setup::{allow_lists, disk, server};

#[cfg(test)]
mod tests {
    use erpc_chain::inventory::EthRpc;

    use super::{Args, allow_lists, server};

    fn stored() -> EthRpc {
        EthRpc {
            name: "eth1".to_owned(),
            address: "192.0.2.10".to_owned(),
            ssh_user: "ubuntu".to_owned(),
            ssh_port: 2222,
            rpc_allow: vec!["198.51.100.0/24".to_owned()],
            ..EthRpc::default()
        }
    }

    fn args() -> Args {
        Args {
            network: "mainnet".to_owned(),
            name: "eth1".to_owned(),
            user: "ubuntu".to_owned(),
            port: 22,
            ..Args::default()
        }
    }

    #[test]
    fn a_stored_node_is_resumed_where_it_is_and_a_new_one_needs_an_address() {
        let node = stored();
        let (address, port, _, _) = server(Some(&node), &[], &args()).expect("resume");
        assert_eq!((address.as_str(), port), ("192.0.2.10", 2222));
        let elsewhere = Args {
            host: Some("192.0.2.99".to_owned()),
            ..args()
        };
        assert!(server(Some(&node), &[], &elsewhere).is_err());
        assert!(server(None, &[], &args()).is_err());
        let taken = Args {
            name: "eth2".to_owned(),
            host: Some("192.0.2.10".to_owned()),
            ..args()
        };
        assert!(server(None, &[node], &taken).is_err());
    }

    #[test]
    fn a_flag_replaces_a_stored_list_and_no_flag_keeps_it() {
        let node = stored();
        let (rpc, mgmt, _) = allow_lists(Some(&node), &args()).expect("kept");
        assert_eq!(rpc, ["198.51.100.0/24"]);
        assert!(mgmt.is_empty());
        let open_ssh = Args {
            management_allow: Some(vec!["0.0.0.0/0".to_owned()]),
            ..args()
        };
        assert!(allow_lists(Some(&node), &open_ssh).is_err());
    }
}
