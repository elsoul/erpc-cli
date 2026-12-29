// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Dedicated Arc validator public projection and original-key binding.
//! Selected-field/typed-write mechanics derive from reviewed Arc RPC inventory.
use super::arc_projection::{ArcProjectedNode, invalid, read_rpc_node, rpc_node_fields};
use super::{InventoryError, Kind, OpItem, RpcNode, Store};
use erpc_auth::store::one_password::OpRunner;
use erpc_secret::OpRef;

/// One dedicated validator host; it cannot reuse an RPC inventory item or key scope.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArcValidatorNode {
    /// Common pinned host/native release metadata; RPC exposure remains disabled.
    pub host: RpcNode,
    /// Original externally held governance controller address.
    pub controller: String,
    /// Approved external reward recipient.
    pub fee_recipient: String,
    /// `observer` before explicit activation, then `validator`.
    pub participation: String,
    /// Operator confirms institutional permission; live membership is checked remotely.
    pub admission_approved: bool,
    /// Dedicated external consensus signer; the common host key field is only P2P.
    pub signing_public_key: String,
    /// Closed public endpoint/CA hash/artifact/PCR input JSON, validated by the Arc client.
    pub remote_signer: String,
}

impl std::ops::Deref for ArcValidatorNode {
    type Target = RpcNode;
    fn deref(&self) -> &Self::Target {
        &self.host
    }
}

impl std::ops::DerefMut for ArcValidatorNode {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.host
    }
}

fn validator_node_fields(node: &ArcValidatorNode) -> Vec<(&'static str, String)> {
    let mut values = rpc_node_fields(&node.host);
    values.extend([
        ("arc_validator_format", "1".into()),
        ("controller", node.controller.clone()),
        ("fee_recipient", node.fee_recipient.clone()),
        ("participation", node.participation.clone()),
        ("admission_approved", node.admission_approved.to_string()),
        ("signing_public_key", node.signing_public_key.clone()),
        ("remote_signer", node.remote_signer.clone()),
    ]);
    values
}

fn read_validator_node(item: &OpItem) -> Result<ArcValidatorNode, InventoryError> {
    let fields = super::checked(item)?;
    if fields.get("arc_validator_format") != Some(&"1") {
        return Err(invalid());
    }
    let approved = match fields.get("admission_approved") {
        Some(&"true") => true,
        Some(&"false") => false,
        _ => return Err(invalid()),
    };
    let controller = super::field(&fields, "controller");
    let fee_recipient = super::field(&fields, "fee_recipient");
    let address = |s: &str| {
        s.len() == 42
            && s.starts_with("0x")
            && s.as_bytes()[2..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            && s.as_bytes()[2..].iter().any(|b| *b != b'0')
    };
    let participation = super::field(&fields, "participation");
    let signing_public_key = super::field(&fields, "signing_public_key");
    let remote_signer = super::field(&fields, "remote_signer");
    let profile: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&remote_signer).map_err(|_| invalid())?;
    let expected = [
        "endpoint",
        "server_ca_sha256",
        "image_sha256",
        "pcr0",
        "pcr1",
        "pcr2",
        "pcr4",
    ];
    if !address(&controller)
        || !address(&fee_recipient)
        || !matches!(participation.as_str(), "observer" | "validator")
        || signing_public_key.len() != 44
        || signing_public_key == super::field(&fields, "consensus_public_key")
        || profile.len() != expected.len()
        || expected.iter().any(|field| !profile.contains_key(*field))
        || profile
            .values()
            .any(|value| value.is_empty() || value.len() > 512)
    {
        return Err(invalid());
    }
    Ok(ArcValidatorNode {
        host: read_rpc_node(item)?,
        controller,
        fee_recipient,
        participation,
        admission_approved: approved,
        signing_public_key,
        remote_signer,
    })
}

const PUBLIC: &str = "label=erpc_format,label=name,label=address,label=ssh_user,label=ssh_port,label=host_key,label=version,label=commit,label=archive_sha256,label=consensus_public_key,label=rpc_type,label=debug_api,label=trusted_peers,label=sentry_peers,label=rpc_allow,label=management_allow,label=monitoring_allow,label=last_run,label=last_result,label=arc_validator_format,label=controller,label=fee_recipient,label=participation,label=admission_approved,label=signing_public_key,label=remote_signer";
const PENDING: &str = "erpc-arc-validator-key-pending-v1";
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
    "arc_validator_format",
    "controller",
    "fee_recipient",
    "participation",
    "admission_approved",
    "signing_public_key",
    "remote_signer",
];

impl ArcProjectedNode for ArcValidatorNode {
    const KIND: Kind = Kind::Validator;
    const PUBLIC: &'static str = PUBLIC;
    const PENDING: &'static str = PENDING;
    const REQUIRED: &'static [&'static str] = REQUIRED;

    fn host(&self) -> &RpcNode {
        &self.host
    }

    fn host_mut(&mut self) -> &mut RpcNode {
        &mut self.host
    }

    fn canonical_fields(&self) -> Vec<(&'static str, String)> {
        validator_node_fields(self)
    }

    fn decode_item(item: &OpItem) -> Result<Self, InventoryError> {
        read_validator_node(item)
    }

    fn validate_decoded(&self) -> Result<(), InventoryError> {
        if self.ssh_port == 0
            || self.consensus_public_key.is_empty()
            || self.rpc_type != "validator-minimal"
            || self.debug_api
            || !self.rpc_allow.is_empty()
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn precheck_fresh_add(&self) -> Result<(), InventoryError> {
        if self.rpc_type != "validator-minimal"
            || self.debug_api
            || !self.rpc_allow.is_empty()
            || self.ssh_port == 0
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn cross_scope_conflict<R: OpRunner>(&self, store: &Store<R>) -> Result<bool, InventoryError> {
        Ok(store
            .rpc_nodes()?
            .iter()
            .any(|old| old.address == self.address))
    }

    fn preserves_immutable(&self, old: &Self) -> bool {
        old.name == self.name
            && old.address == self.address
            && old.host_key == self.host_key
            && old.consensus_public_key == self.consensus_public_key
            && old.rpc_type == self.rpc_type
            && old.controller == self.controller
            && old.signing_public_key == self.signing_public_key
            && old.remote_signer == self.remote_signer
    }
}

impl<R: OpRunner> Store<R> {
    /// Public node fields only; consensus references and private values are not requested.
    /// # Errors
    /// Refuses ambiguous, concealed, malformed or changing projections.
    pub fn arc_validators(&self) -> Result<Vec<ArcValidatorNode>, InventoryError> {
        self.list_arc_projected()
    }

    /// Read only this original node's key reference for an explicit custody operation.
    /// # Errors
    /// Refuses a stale node, wrong field type or non-identifier reference.
    pub fn arc_validator_key_reference(
        &self,
        node: &ArcValidatorNode,
    ) -> Result<Option<OpRef>, InventoryError> {
        self.arc_projected_key_reference(node)
    }

    /// Reserve the original public host and identity before any private key item is made.
    /// # Errors
    /// Refuses collisions, references on fresh reservations and ambiguous storage results.
    pub fn add_arc_validator(
        &self,
        node: &ArcValidatorNode,
    ) -> Result<ArcValidatorNode, InventoryError> {
        self.add_arc_projected(node)
    }

    /// Update mutable operation fields without fetching secrets for public readers.
    /// # Errors
    /// Refuses original host/identity/history changes and unsupported private item fields.
    pub fn update_arc_validator(
        &self,
        node: &ArcValidatorNode,
    ) -> Result<ArcValidatorNode, InventoryError> {
        self.update_arc_projected(node)
    }

    /// Bind the verified original key item's exact identifier reference once.
    /// # Errors
    /// A completed binding cannot be replaced, even after a failed write acknowledgement.
    pub fn bind_arc_validator_key(
        &self,
        node: &ArcValidatorNode,
        reference: &OpRef,
    ) -> Result<ArcValidatorNode, InventoryError> {
        self.bind_arc_projected_key(node, reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use erpc_auth::store::{StoreError, one_password::OpOutput};
    use serde_json::{Value, json};
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        item: RefCell<Option<Value>>,
        calls: RefCell<Vec<Vec<String>>>,
    }

    impl OpRunner for Fake {
        fn run(&self, args: &[&str], input: Option<&str>) -> Result<OpOutput, StoreError> {
            self.calls
                .borrow_mut()
                .push(args.iter().map(|v| (*v).into()).collect());
            let field = |name: &str| args.iter().position(|v| *v == name).map(|i| args[i + 1]);
            let value = match args[1] {
                "list" => {
                    let item = self.item.borrow();
                    let rows: Vec<Value> = item
                        .as_ref()
                        .into_iter()
                        .filter(|item| {
                            item["tags"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .any(|v| Some(v.as_str().unwrap()) == field("--tags"))
                        })
                        .map(|item| {
                            json!({
                                "id":item["id"],
                                "title":item["title"],
                                "category":item["category"],
                                "vault":item["vault"],
                                "version":item["version"],
                                "tags":item["tags"]
                            })
                        })
                        .collect();
                    json!(rows)
                }
                "create" | "edit" => {
                    let mut item: Value = serde_json::from_str(input.unwrap()).unwrap();
                    let version = self
                        .item
                        .borrow()
                        .as_ref()
                        .map_or(1, |old| old["version"].as_u64().unwrap() + 1);
                    item["id"] = json!("i".repeat(26));
                    item["vault"] = json!({"id":"a".repeat(26)});
                    item["version"] = json!(version);
                    *self.item.borrow_mut() = Some(item.clone());
                    item
                }
                "get" => {
                    let item = self.item.borrow();
                    let item = item.as_ref().unwrap();
                    assert_eq!(args[2], item["id"].as_str().unwrap());
                    if let Some(selected) = field("--fields") {
                        let names: Vec<_> = selected
                            .split(',')
                            .map(|v| v.strip_prefix("label=").unwrap())
                            .collect();
                        super::super::fields_as_op_prints(
                            item["fields"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .filter(|v| names.contains(&v["label"].as_str().unwrap()))
                                .cloned()
                                .collect(),
                        )
                    } else {
                        item.clone()
                    }
                }
                other => panic!("unexpected inert op operation {other}"),
            };
            Ok(OpOutput {
                success: true,
                stdout: value.to_string(),
                stderr: String::new(),
            })
        }
    }

    fn node() -> ArcValidatorNode {
        ArcValidatorNode {
            host: super::super::RpcNode {
                name: "inert-validator".into(),
                address: "192.0.2.3".into(),
                ssh_user: "ubuntu".into(),
                ssh_port: 22,
                host_key: "inert pinned host metadata".into(),
                version: "v0.8.1".into(),
                commit: "b".repeat(40),
                archive_sha256: "c".repeat(64),
                consensus_public_key: "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".into(),
                rpc_type: "validator-minimal".into(),
                ..super::super::RpcNode::default()
            },
            controller: format!("0x{}", "d".repeat(40)),
            fee_recipient: format!("0x{}", "e".repeat(40)),
            participation: "observer".into(),
            admission_approved: false,
            signing_public_key: "PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=".into(),
            remote_signer: json!({
                "endpoint":"https://127.0.0.1:10340/",
                "server_ca_sha256":"a".repeat(64),
                "image_sha256":"b".repeat(64),
                "pcr0":"c".repeat(96),
                "pcr1":"d".repeat(96),
                "pcr2":"e".repeat(96),
                "pcr4":"f".repeat(96)
            })
            .to_string(),
        }
    }

    fn store(root: &std::path::Path) -> Store<Fake> {
        Store::new(
            Fake::default(),
            "a".repeat(26),
            super::super::Scope {
                chain: "arc".into(),
                network: "testnet".into(),
            },
            root.join("inventory.lock"),
        )
    }

    #[test]
    fn malformed_initial_runtime_role_refuses_before_creating_a_public_or_private_item() {
        for scenario in 0..4 {
            let root = tempfile::tempdir().unwrap();
            let store = store(root.path());
            let mut value = node();
            match scenario {
                0 => value.host.rpc_type = "full".into(),
                1 => value.host.debug_api = true,
                2 => value.host.rpc_allow = vec!["0.0.0.0/0".into()],
                _ => value.host.ssh_port = 0,
            }
            assert!(store.add_arc_validator(&value).is_err());
            assert!(store.runner.item.borrow().is_none());
            assert!(store.runner.calls.borrow().is_empty());
        }
    }

    #[test]
    fn public_validator_listing_never_requests_the_key_reference_or_full_item() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let original = store.add_arc_validator(&node()).unwrap();
        store.runner.calls.borrow_mut().clear();
        assert_eq!(store.arc_validators().unwrap(), vec![original]);
        for call in store
            .runner
            .calls
            .borrow()
            .iter()
            .filter(|call| call[1] == "get")
        {
            let index = call.iter().position(|v| v == "--fields").unwrap();
            assert!(!call[index + 1].contains("consensus_key_ref"));
            assert!(!call.iter().any(|v| v == "--reveal"));
        }
        assert!(store.rpc_nodes().unwrap().is_empty());
    }

    #[test]
    fn public_reservation_and_explicit_reference_binding_preserve_original_controller() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let original = store.add_arc_validator(&node()).unwrap();
        assert!(
            store
                .arc_validator_key_reference(&original)
                .unwrap()
                .is_none()
        );
        let reference = OpRef::parse(&format!(
            "op://{}/{}/private_key",
            "a".repeat(26),
            "k".repeat(26)
        ))
        .unwrap();
        let bound = store.bind_arc_validator_key(&original, &reference).unwrap();
        assert_eq!(
            store.arc_validator_key_reference(&bound).unwrap().unwrap(),
            reference
        );
        let mut changed = bound.clone();
        changed.controller = format!("0x{}", "f".repeat(40));
        assert!(store.update_arc_validator(&changed).is_err());
        assert!(store.update_arc_validator(&original).is_err());
        changed = bound;
        changed.participation = "validator".into();
        changed.admission_approved = true;
        let saved = store.update_arc_validator(&changed).unwrap();
        assert_eq!(saved.participation, "validator");
        assert!(saved.admission_approved);
        assert_eq!(
            store.arc_validator_key_reference(&saved).unwrap().unwrap(),
            reference
        );
    }

    #[test]
    fn duplicate_or_concealed_public_fields_and_foreign_scope_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        store.add_arc_validator(&node()).unwrap();
        let original = store.runner.item.borrow().clone().unwrap();
        let mut changed = original.clone();
        let field = changed["fields"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|v| v["label"] == "controller")
            .unwrap();
        field["type"] = json!("CONCEALED");
        *store.runner.item.borrow_mut() = Some(changed);
        assert!(store.arc_validators().is_err());
        let mut changed = original.clone();
        let duplicated = changed["fields"][0].clone();
        changed["fields"].as_array_mut().unwrap().push(duplicated);
        *store.runner.item.borrow_mut() = Some(changed);
        assert!(store.arc_validators().is_err());
        let mut changed = original;
        changed["tags"]
            .as_array_mut()
            .unwrap()
            .push(json!("erpc/arc/mainnet/validator"));
        *store.runner.item.borrow_mut() = Some(changed);
        assert!(store.arc_validators().is_err());
    }
}
