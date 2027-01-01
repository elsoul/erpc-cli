// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Built, Bundle, Facts, IpAddr, KindFlags, Map, Network, RpcNode, Value, json, kind, releases,
};

/// `node` with the type the flags give, checked: the type is fixed once
/// stored (it decides what history the data holds), `debug` and `trace`
/// never go on a provider node, and only a provider node has peers, which
/// it must have.
pub(crate) fn with_kind(
    node: &RpcNode,
    stored: bool,
    flags: &KindFlags,
) -> Result<RpcNode, String> {
    let mut next = node.clone();
    let wanted = match (&flags.rpc_type, stored) {
        (Some(t), _) => t.clone(),
        (None, true) => node.rpc_type.clone(),
        (None, false) => "full".to_owned(),
    };
    let rpc_type = kind::RpcType::parse(&wanted).ok_or_else(|| {
        format!(
            "--type {wanted} is not one of {}",
            kind::RpcType::NAMES.join(", ")
        )
    })?;
    if stored && wanted != node.rpc_type {
        return Err(format!(
            "{} is a {} node; its type decides the history its data holds, so it cannot \
             become {wanted}. Destroy it with --purge-data and init it again, or init another node",
            node.name, node.rpc_type
        ));
    }
    next.rpc_type = wanted;
    if let Some(on) = flags.debug_api {
        next.debug_api = on;
    }
    if next.debug_api && !rpc_type.allows_debug_api() {
        return Err(
            "--debug-api is refused on a provider node: Arc's onboarding forbids debug and trace"
                .to_owned(),
        );
    }
    let peers = |flag: &Option<Vec<String>>, kept: &[String]| -> Vec<String> {
        let mut list: Vec<String> = flag.as_ref().map_or_else(
            || kept.to_vec(),
            |items| {
                items
                    .iter()
                    .map(|i| i.trim().to_owned())
                    .filter(|i| !i.is_empty())
                    .collect()
            },
        );
        let mut seen = std::collections::HashSet::new();
        list.retain(|i| seen.insert(i.clone()));
        list
    };
    next.trusted_peers = peers(&flags.trusted_peers, &node.trusted_peers);
    next.sentry_peers = peers(&flags.sentry_peers, &node.sentry_peers);
    if rpc_type == kind::RpcType::Provider {
        if next.trusted_peers.is_empty() || next.sentry_peers.is_empty() {
            return Err(
                "a provider node needs --trusted-peers <enode URLs> and --sentry-peers \
                 <multiaddrs>, both from Arc's onboarding"
                    .to_owned(),
            );
        }
        for enode in &next.trusted_peers {
            kind::check_enode(enode)?;
        }
        for sentry in &next.sentry_peers {
            kind::sentry_address(sentry)?;
        }
    } else if !next.trusted_peers.is_empty() || !next.sentry_peers.is_empty() {
        return Err(format!(
            "--trusted-peers and --sentry-peers are for provider nodes; a {} node follows the public relays",
            next.rpc_type
        ));
    }
    Ok(next)
}

/// The management sets: the stored list plus the address erpc connects
/// from, so a firewall erpc applies always admits erpc.
pub(crate) fn management(node: &RpcNode, controller: IpAddr) -> (Vec<String>, Vec<String>) {
    let mut v4 = node.management_allow.clone();
    let mut v6 = Vec::new();
    match controller {
        IpAddr::V4(ip) => {
            let ip = ip.to_string();
            if !v4.contains(&ip) {
                v4.push(ip);
            }
        }
        IpAddr::V6(ip) => v6.push(ip.to_string()),
    }
    (v4, v6)
}

/// What a run on the node is told about it: the inventory's host variables.
pub(crate) struct RunVars<'a> {
    pub(crate) node: &'a RpcNode,
    pub(crate) network: &'a Network,
    pub(crate) facts: &'a Facts,
    pub(crate) extra: Map<String, Value>,
}

impl RunVars<'_> {
    /// The host variables.
    pub(crate) fn host_vars(&self) -> Result<Map<String, Value>, String> {
        let platform = self.facts.platform()?;
        let controller = self.facts.controller_ip()?;
        if self.facts.ssh_port == 0 {
            return Err("the server-observed SSH destination port is missing".into());
        }
        let (v4, v6) = management(self.node, controller);
        let mut vars = Map::new();
        let mut set = |k: &str, v: Value| {
            vars.insert(k.to_owned(), v);
        };
        set("ansible_connection", json!("local"));
        set("arc_chain", json!(self.network.chain));
        set("arc_chain_id", json!(self.network.chain_id));
        set("arc_version", json!(self.node.version));
        set("arc_commit", json!(self.node.commit));
        set(
            "arc_archive_url",
            json!(releases::archive_url(&self.node.version, platform)),
        );
        set("arc_archive_sha256", json!(self.node.archive_sha256));
        set(
            "arc_follow",
            json!(
                self.network
                    .follow
                    .iter()
                    .map(erpc_chain_arc::network::Follow::flag)
                    .collect::<Vec<_>>()
            ),
        );
        set(
            "arc_relays",
            json!(
                self.network
                    .follow
                    .iter()
                    .map(|f| f.http.clone())
                    .collect::<Vec<_>>()
            ),
        );
        set("arc_rpc_type", json!(self.node.rpc_type));
        set("arc_debug_api", json!(self.node.debug_api));
        set("arc_trusted_peers", json!(self.node.trusted_peers));
        set("arc_sentry_peers", json!(self.node.sentry_peers));
        set(
            "arc_sentry_addresses",
            json!(
                self.node
                    .sentry_peers
                    .iter()
                    .map(|p| kind::sentry_address(p).map(|ip| ip.to_string()))
                    .collect::<Result<Vec<_>, _>>()?
            ),
        );
        set("arc_rpc_allow", json!(self.node.rpc_allow));
        set("arc_monitoring_allow", json!(self.node.monitoring_allow));
        set("arc_fw_management_v4", json!(v4));
        set("arc_fw_management_v6", json!(v6));
        set("arc_ssh_port", json!(self.facts.ssh_port));
        set(
            "arc_authority_loader",
            json!(erpc_chain_arc::authority::carried_loader()?),
        );
        set(
            "arc_authority_contract",
            crate::chains::arc::authority::contract(self.node, self.network)?,
        );
        set(
            "arc_authority_helpers",
            json!(erpc_chain_arc::authority::helper_hash()?),
        );
        set(
            "arc_authority_request",
            crate::chains::arc::authority::prepare(self.node, self.network)?,
        );
        vars.extend(self.extra.clone());
        Ok(vars)
    }

    /// The inventory a run reads: this node, run locally. Its address stays
    /// out of it.
    pub(crate) fn inventory_json(&self) -> Result<String, String> {
        Ok(
            json!({ "all": { "hosts": { self.node.name.clone(): self.host_vars()? } } })
                .to_string(),
        )
    }
}

/// A sealed run carries the complete helper profile, templates and public inventory.
pub(crate) fn bundle(inventory_json: &str) -> Result<Built, String> {
    let mut bundle = Bundle::new();
    for path in erpc_chain_arc::files() {
        let bytes = erpc_chain_arc::file(path).ok_or_else(|| format!("{path} is not carried"))?;
        bundle
            .add(path, bytes.to_vec())
            .map_err(|e| e.to_string())?;
    }
    bundle
        .add("inventory.yml", inventory_json.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add("rpc-firewall.py", erpc_ops::RPC_FIREWALL.to_vec())
        .map_err(|e| e.to_string())?;
    bundle.finish().map_err(|e| e.to_string())
}
