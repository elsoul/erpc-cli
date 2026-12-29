// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Arc public projection and original consensus-key reference binding.
use super::arc_projection::{ArcProjectedNode, invalid, read_rpc_node, rpc_node_fields};
use super::{InventoryError, Kind, OpItem, RpcNode, Store};
use erpc_auth::store::one_password::OpRunner;
use erpc_secret::OpRef;

const PUBLIC: &str = "label=erpc_format,label=name,label=address,label=ssh_user,label=ssh_port,label=host_key,label=version,label=commit,label=archive_sha256,label=consensus_public_key,label=rpc_type,label=debug_api,label=trusted_peers,label=sentry_peers,label=rpc_allow,label=management_allow,label=monitoring_allow,label=last_run,label=last_result";
const PENDING: &str = "erpc-arc-key-pending-v1";
const REQUIRED: &[&str] = &[
    "erpc_format",
    "name",
    "address",
    "ssh_user",
    "ssh_port",
    "host_key",
    "version",
    "commit",
    "archive_sha256",
    "consensus_public_key",
];

impl ArcProjectedNode for RpcNode {
    const KIND: Kind = Kind::Rpc;
    const PUBLIC: &'static str = PUBLIC;
    const PENDING: &'static str = PENDING;
    const REQUIRED: &'static [&'static str] = REQUIRED;

    fn host(&self) -> &RpcNode {
        self
    }

    fn host_mut(&mut self) -> &mut RpcNode {
        self
    }

    fn canonical_fields(&self) -> Vec<(&'static str, String)> {
        rpc_node_fields(self)
    }

    fn decode_item(item: &OpItem) -> Result<Self, InventoryError> {
        read_rpc_node(item)
    }

    fn validate_decoded(&self) -> Result<(), InventoryError> {
        if self.ssh_port == 0
            || self.consensus_public_key.is_empty()
            || !["full", "archive", "provider"].contains(&self.rpc_type.as_str())
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn precheck_fresh_add(&self) -> Result<(), InventoryError> {
        Ok(())
    }

    fn cross_scope_conflict<R: OpRunner>(&self, _store: &Store<R>) -> Result<bool, InventoryError> {
        Ok(false)
    }

    fn preserves_immutable(&self, old: &Self) -> bool {
        old.name == self.name
            && old.address == self.address
            && old.host_key == self.host_key
            && old.consensus_public_key == self.consensus_public_key
            && old.rpc_type == self.rpc_type
    }
}

impl<R: OpRunner> Store<R> {
    /// Public node fields only; consensus references and private values are not requested.
    /// # Errors
    /// Refuses ambiguous, concealed, malformed or changing projections.
    pub fn rpc_nodes(&self) -> Result<Vec<RpcNode>, InventoryError> {
        self.list_arc_projected()
    }

    /// Read only this original node's key reference for an explicit custody operation.
    /// # Errors
    /// Refuses a stale node, wrong field type or non-identifier reference.
    pub fn arc_key_reference(&self, node: &RpcNode) -> Result<Option<OpRef>, InventoryError> {
        self.arc_projected_key_reference(node)
    }

    /// Reserve the original public host and identity before any private key item is made.
    /// # Errors
    /// Refuses collisions, references on fresh reservations and ambiguous storage results.
    pub fn add_rpc_node(&self, node: &RpcNode) -> Result<RpcNode, InventoryError> {
        self.add_arc_projected(node)
    }

    /// Update mutable operation fields without fetching secrets for public readers.
    /// # Errors
    /// Refuses original host/identity/history changes and unsupported private item fields.
    pub fn update_rpc_node(&self, node: &RpcNode) -> Result<RpcNode, InventoryError> {
        self.update_arc_projected(node)
    }

    /// Bind the verified original key item's exact identifier reference once.
    /// # Errors
    /// A completed binding cannot be replaced, even after a failed write acknowledgement.
    pub fn bind_arc_key(
        &self,
        node: &RpcNode,
        reference: &OpRef,
    ) -> Result<RpcNode, InventoryError> {
        self.bind_arc_projected_key(node, reference)
    }
}
