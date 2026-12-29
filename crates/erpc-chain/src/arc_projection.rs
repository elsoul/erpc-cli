// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Shared selected-field read projection for Arc RPC and dedicated Arc validator
//! inventory records.

#[path = "arc_projection_write.rs"]
mod write;

use super::{
    FORMAT, InventoryError, Kind, OpField, OpItem, RpcNode, Store, TAG, check_name, checked, field,
};
use erpc_auth::store::one_password::OpRunner;
use erpc_secret::OpRef;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(super) fn invalid() -> InventoryError {
    InventoryError::Unreadable("Arc inventory qualification")
}

pub(super) fn identifier(s: &str) -> bool {
    s.len() == 26
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub(super) fn rpc_node_fields(n: &RpcNode) -> Vec<(&'static str, String)> {
    vec![
        ("erpc_format", FORMAT.to_owned()),
        ("name", n.name.clone()),
        ("address", n.address.clone()),
        ("ssh_user", n.ssh_user.clone()),
        ("ssh_port", n.ssh_port.to_string()),
        ("host_key", n.host_key.clone()),
        ("version", n.version.clone()),
        ("commit", n.commit.clone()),
        ("archive_sha256", n.archive_sha256.clone()),
        ("consensus_key_ref", n.consensus_key_ref.clone()),
        ("consensus_public_key", n.consensus_public_key.clone()),
        ("rpc_type", n.rpc_type.clone()),
        ("debug_api", n.debug_api.to_string()),
        ("trusted_peers", n.trusted_peers.join(",")),
        ("sentry_peers", n.sentry_peers.join(",")),
        ("rpc_allow", n.rpc_allow.join(",")),
        ("management_allow", n.management_allow.join(",")),
        ("monitoring_allow", n.monitoring_allow.join(",")),
        ("last_run", n.last_run.clone()),
        ("last_result", n.last_result.clone()),
    ]
}

pub(super) fn read_rpc_node(item: &OpItem) -> Result<RpcNode, InventoryError> {
    let f = checked(item)?;
    let port = field(&f, "ssh_port");
    let list = |name: &str| -> Vec<String> {
        field(&f, name)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    };
    Ok(RpcNode {
        id: Some(item.id.clone()),
        item_version: item.version,
        name: field(&f, "name"),
        address: field(&f, "address"),
        ssh_user: field(&f, "ssh_user"),
        ssh_port: port.parse().map_err(|_| InventoryError::Item {
            title: item.title.clone(),
            reason: format!("ssh_port {port:?} is not a port"),
        })?,
        host_key: field(&f, "host_key"),
        version: field(&f, "version"),
        commit: field(&f, "commit"),
        archive_sha256: field(&f, "archive_sha256"),
        consensus_key_ref: field(&f, "consensus_key_ref"),
        consensus_public_key: field(&f, "consensus_public_key"),
        rpc_type: match field(&f, "rpc_type") {
            t if t.is_empty() => "full".to_owned(),
            t => t,
        },
        debug_api: field(&f, "debug_api") == "true",
        trusted_peers: list("trusted_peers"),
        sentry_peers: list("sentry_peers"),
        rpc_allow: list("rpc_allow"),
        management_allow: list("management_allow"),
        monitoring_allow: list("monitoring_allow"),
        last_run: field(&f, "last_run"),
        last_result: field(&f, "last_result"),
    })
}

pub(super) trait ArcProjectedNode: Clone + Default + Eq {
    const KIND: Kind;
    const PUBLIC: &'static str;
    const PENDING: &'static str;
    const REQUIRED: &'static [&'static str];

    fn host(&self) -> &RpcNode;
    fn host_mut(&mut self) -> &mut RpcNode;
    fn canonical_fields(&self) -> Vec<(&'static str, String)>;
    fn decode_item(item: &OpItem) -> Result<Self, InventoryError>;
    fn validate_decoded(&self) -> Result<(), InventoryError>;
    fn precheck_fresh_add(&self) -> Result<(), InventoryError>;
    fn cross_scope_conflict<R: OpRunner>(&self, store: &Store<R>) -> Result<bool, InventoryError>;
    fn preserves_immutable(&self, old: &Self) -> bool;
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Vault {
    pub id: String,
}

#[derive(Deserialize, PartialEq, Eq)]
pub(super) struct Metadata {
    pub id: String,
    pub title: String,
    pub category: String,
    pub vault: Vault,
    pub version: u64,
    pub tags: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct Field {
    pub id: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: Option<SecretString>,
    pub purpose: Option<String>,
    pub section: Option<serde::de::IgnoredAny>,
}

impl<R: OpRunner> Store<R> {
    pub(super) fn arc_proj_output(
        &self,
        args: &[&str],
        input: Option<&str>,
    ) -> Result<SecretString, InventoryError> {
        let output = self.runner.run(args, input).map_err(|_| invalid())?;
        let _stderr = SecretString::from(output.stderr);
        let raw = SecretString::from(output.stdout);
        if !output.success || raw.expose_secret().len() > 1_048_576 {
            return Err(invalid());
        }
        Ok(raw)
    }

    pub(super) fn arc_proj_listing<N: ArcProjectedNode>(
        &self,
    ) -> Result<Vec<Metadata>, InventoryError> {
        if !identifier(&self.vault)
            || self.scope.chain != "arc"
            || !["mainnet", "testnet"].contains(&self.scope.network.as_str())
        {
            return Err(invalid());
        }
        let tag = self.scope.tag(N::KIND);
        let raw = self.arc_proj_output(
            &[
                "item",
                "list",
                "--vault",
                &self.vault,
                "--tags",
                &tag,
                "--format",
                "json",
            ],
            None,
        )?;
        let list: Vec<Metadata> =
            serde_json::from_str(raw.expose_secret()).map_err(|_| invalid())?;
        let mut found = Vec::new();
        let mut ids = BTreeSet::new();
        let mut titles = BTreeSet::new();
        for mut item in list {
            if !identifier(&item.id) || !identifier(&item.vault.id) || !ids.insert(item.id.clone())
            {
                return Err(invalid());
            }
            if !item.tags.contains(&tag) {
                continue;
            }
            if item.category != "SECURE_NOTE"
                || item.version == 0
                || !item.tags.iter().any(|v| v == TAG)
                || item
                    .tags
                    .iter()
                    .any(|v| v.starts_with("erpc/") && v != &tag)
                || item.tags.iter().collect::<BTreeSet<_>>().len() != item.tags.len()
                || !titles.insert(item.title.clone())
                || self.vault != item.vault.id
            {
                return Err(invalid());
            }
            item.tags.sort();
            found.push(item);
        }
        found.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(found)
    }

    pub(super) fn arc_proj_fields(
        &self,
        item: &Metadata,
        selector: &str,
    ) -> Result<Vec<Field>, InventoryError> {
        let raw = self.arc_proj_output(
            &[
                "item",
                "get",
                &item.id,
                "--vault",
                &item.vault.id,
                "--fields",
                selector,
                "--format",
                "json",
            ],
            None,
        )?;
        match raw.expose_secret().trim_start().as_bytes().first() {
            Some(b'[') => serde_json::from_str(raw.expose_secret()).map_err(|_| invalid()),
            Some(b'{') => serde_json::from_str(raw.expose_secret())
                .map(|v| vec![v])
                .map_err(|_| invalid()),
            _ => Err(invalid()),
        }
    }

    pub(super) fn arc_proj_decode<N: ArcProjectedNode>(
        &self,
        item: &Metadata,
        fields: &[&Field],
    ) -> Result<N, InventoryError> {
        let known = N::default().canonical_fields();
        let mut public = Vec::new();
        let mut labels = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for f in fields {
            if f.id.is_empty()
                || !ids.insert(&f.id)
                || !labels.insert(&f.label)
                || f.kind != "STRING"
                || f.purpose.is_some()
                || f.section.is_some()
                || f.label == "consensus_key_ref"
                || !known.iter().any(|(key, _)| *key == f.label)
            {
                return Err(invalid());
            }
            let value = f.value.as_ref().map_or("", ExposeSecret::expose_secret);
            if N::REQUIRED.contains(&f.label.as_str()) && value.is_empty() {
                return Err(invalid());
            }
            public.push(OpField {
                label: f.label.clone(),
                kind: "STRING".into(),
                value: Some(value.to_owned()),
            });
        }
        if N::REQUIRED
            .iter()
            .any(|name| !labels.iter().any(|label| label.as_str() == *name))
        {
            return Err(invalid());
        }
        let node = N::decode_item(&OpItem {
            id: item.id.clone(),
            title: item.title.clone(),
            version: item.version,
            tags: item.tags.clone(),
            fields: public,
        })
        .map_err(|_| invalid())?;
        check_name(&node.host().name).map_err(|_| invalid())?;
        if item.title != self.title(N::KIND, &node.host().name) {
            return Err(invalid());
        }
        node.validate_decoded()?;
        Ok(node)
    }

    pub(super) fn arc_proj_public<N: ArcProjectedNode>(
        &self,
        item: &Metadata,
    ) -> Result<N, InventoryError> {
        let fields = self.arc_proj_fields(item, N::PUBLIC)?;
        self.arc_proj_decode(item, &fields.iter().collect::<Vec<_>>())
    }

    pub(super) fn arc_proj_selected<N: ArcProjectedNode>(
        &self,
        node: &N,
    ) -> Result<Metadata, InventoryError> {
        let host = node.host();
        let id = host
            .id
            .as_deref()
            .filter(|v| identifier(v))
            .ok_or_else(invalid)?;
        let item = self
            .arc_proj_listing::<N>()?
            .into_iter()
            .find(|v| v.id == id)
            .ok_or_else(invalid)?;
        if item.version != host.item_version {
            return Err(InventoryError::Changed(host.name.clone()));
        }
        if item.title != self.title(N::KIND, &host.name) {
            return Err(invalid());
        }
        Ok(item)
    }

    pub(super) fn list_arc_projected<N: ArcProjectedNode>(&self) -> Result<Vec<N>, InventoryError> {
        let before = self.arc_proj_listing::<N>()?;
        let nodes = before
            .iter()
            .map(|v| self.arc_proj_public(v))
            .collect::<Result<Vec<_>, _>>()?;
        if before != self.arc_proj_listing::<N>()? {
            return Err(invalid());
        }
        Ok(nodes)
    }

    pub(super) fn arc_projected_key_reference<N: ArcProjectedNode>(
        &self,
        node: &N,
    ) -> Result<Option<OpRef>, InventoryError> {
        let item = self.arc_proj_selected(node)?;
        if self.arc_proj_public::<N>(&item)? != *node {
            return Err(invalid());
        }
        let fields = self.arc_proj_fields(&item, "label=consensus_key_ref")?;
        if fields.len() != 1 {
            return Err(invalid());
        }
        let f = &fields[0];
        if f.id.is_empty()
            || f.label != "consensus_key_ref"
            || f.kind != "STRING"
            || f.section.is_some()
            || f.purpose.is_some()
        {
            return Err(invalid());
        }
        let value = f.value.as_ref().ok_or_else(invalid)?.expose_secret();
        let reference = if value == N::PENDING {
            None
        } else {
            Some(OpRef::parse(value).map_err(|_| invalid())?)
        };
        if reference
            .as_ref()
            .is_some_and(|v| v.field() != "private_key" || v.vault() != self.vault)
            || self.arc_proj_selected(node)? != item
        {
            return Err(invalid());
        }
        Ok(reference)
    }
}
