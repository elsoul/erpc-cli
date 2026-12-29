// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Shared projected 1Password `SECURE_NOTE` store engine for Nitro-family validators.

use super::{InventoryError, Kind, OpRunner, Scope, Store, TAG};
use erpc_chain_nitro::validator::identifier;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub(super) trait ProjectedRecord: Clone + Eq + Serialize + DeserializeOwned {
    const CHAIN: &'static str;
    const FORMAT: &'static str;
    const RECORD: &'static str;
    const SELECTOR: &'static str;
    const ERROR_CONTEXT: &'static str;

    fn scope_network_ok(network: &str) -> bool;
    fn id(&self) -> Option<&str>;
    fn item_version(&self) -> u64;
    fn set_identity(&mut self, id: Option<String>, item_version: u64);
    fn name(&self) -> &str;
    fn address(&self) -> &str;
    fn wallet(&self) -> &str;
    fn creation(&self) -> &str;
    fn signer_ref(&self) -> &str;
    fn is_observing(&self) -> bool;
    fn validate_for_scope(&self, scope: &Scope) -> Result<(), InventoryError>;
    fn same_original(&self, other: &Self) -> bool;

    fn invalid() -> InventoryError {
        InventoryError::Unreadable(Self::ERROR_CONTEXT)
    }
}

#[derive(Deserialize, PartialEq, Eq)]
struct Vault {
    id: String,
}

#[derive(Deserialize, PartialEq, Eq)]
struct Listed {
    id: String,
    title: String,
    version: u64,
    vault: Vault,
    category: String,
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct Field {
    id: String,
    label: String,
    #[serde(rename = "type")]
    kind: String,
    value: SecretString,
}

impl<R: OpRunner> Store<R> {
    fn projected_output<V: ProjectedRecord>(
        &self,
        args: &[&str],
        input: Option<&str>,
    ) -> Result<SecretString, InventoryError> {
        let out = self.runner.run(args, input).map_err(|_| V::invalid())?;
        let _stderr = SecretString::from(out.stderr);
        let raw = SecretString::from(out.stdout);
        if !out.success || raw.expose_secret().len() > 1_048_576 {
            return Err(V::invalid());
        }
        Ok(raw)
    }

    fn projected_listing<V: ProjectedRecord>(&self) -> Result<Vec<Listed>, InventoryError> {
        if self.scope.chain != V::CHAIN || !V::scope_network_ok(&self.scope.network) {
            return Err(V::invalid());
        }
        let tag = self.scope.tag(Kind::Validator);
        let raw = self.projected_output::<V>(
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
        let listed: Vec<Listed> =
            serde_json::from_str(raw.expose_secret()).map_err(|_| V::invalid())?;
        let mut ids = BTreeSet::new();
        let mut titles = BTreeSet::new();
        let mut exact = Vec::new();
        for item in listed {
            if !identifier(&item.id) || !identifier(&item.vault.id) || !ids.insert(item.id.clone())
            {
                return Err(V::invalid());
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
            {
                return Err(V::invalid());
            }
            exact.push(item);
        }
        exact.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(exact)
    }

    fn projected_item<V: ProjectedRecord>(&self, item: &Listed) -> Result<V, InventoryError> {
        let raw = self.projected_output::<V>(
            &[
                "item",
                "get",
                &item.id,
                "--vault",
                &item.vault.id,
                "--fields",
                V::SELECTOR,
                "--format",
                "json",
            ],
            None,
        )?;
        if raw.expose_secret().len() > 32_768 {
            return Err(V::invalid());
        }
        let fields: Vec<Field> =
            serde_json::from_str(raw.expose_secret()).map_err(|_| V::invalid())?;
        if fields.len() != 2 {
            return Err(V::invalid());
        }
        let mut values = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for field in fields {
            if field.kind != "STRING"
                || field.id.is_empty()
                || !ids.insert(field.id)
                || !["erpc_format", V::RECORD].contains(&field.label.as_str())
                || values.insert(field.label, field.value).is_some()
            {
                return Err(V::invalid());
            }
        }
        if values
            .get("erpc_format")
            .ok_or_else(V::invalid)?
            .expose_secret()
            != V::FORMAT
        {
            return Err(V::invalid());
        }
        let mut node: V = serde_json::from_str(
            values
                .get(V::RECORD)
                .ok_or_else(V::invalid)?
                .expose_secret(),
        )
        .map_err(|_| V::invalid())?;
        node.set_identity(Some(item.id.clone()), item.version);
        node.validate_for_scope(&self.scope)?;
        if item.title != self.title(Kind::Validator, node.name()) {
            return Err(V::invalid());
        }
        Ok(node)
    }

    pub(super) fn list_projected_validators<V: ProjectedRecord>(
        &self,
    ) -> Result<Vec<V>, InventoryError> {
        let before = self.projected_listing::<V>()?;
        let nodes = before
            .iter()
            .map(|v| self.projected_item::<V>(v))
            .collect::<Result<Vec<_>, _>>()?;
        if before != self.projected_listing::<V>()? {
            return Err(V::invalid());
        }
        Ok(nodes)
    }

    fn projected_template<V: ProjectedRecord>(&self, node: &V) -> Result<String, InventoryError> {
        node.validate_for_scope(&self.scope)?;
        Ok(json!({
            "title": self.title(Kind::Validator, node.name()),
            "category": "SECURE_NOTE",
            "tags": [TAG, self.scope.tag(Kind::Validator)],
            "fields": [
                {"id": "erpc_format", "label": "erpc_format", "type": "STRING", "value": V::FORMAT},
                {
                    "id": V::RECORD,
                    "label": V::RECORD,
                    "type": "STRING",
                    "value": serde_json::to_string(node).map_err(|_| V::invalid())?
                }
            ]
        })
        .to_string())
    }

    pub(super) fn add_projected_validator<V: ProjectedRecord>(
        &self,
        node: &V,
    ) -> Result<V, InventoryError> {
        if node.id().is_some() || !node.signer_ref().is_empty() || !node.is_observing() {
            return Err(V::invalid());
        }
        node.validate_for_scope(&self.scope)?;
        let _lock = self.lock()?;
        if self.list_projected_validators::<V>()?.iter().any(|v| {
            v.name() == node.name()
                || v.address() == node.address()
                || v.wallet() == node.wallet()
                || v.creation() == node.creation()
        }) {
            return Err(V::invalid());
        }
        let template = self.projected_template(node)?;
        let _concealed_output = self.projected_output::<V>(
            &[
                "item",
                "create",
                "-",
                "--vault",
                &self.vault,
                "--format",
                "json",
            ],
            Some(&template),
        )?;
        let back = self
            .list_projected_validators::<V>()?
            .into_iter()
            .find(|v| v.name() == node.name())
            .ok_or_else(V::invalid)?;
        let mut wanted = node.clone();
        wanted.set_identity(back.id().map(str::to_owned), back.item_version());
        if back != wanted {
            return Err(V::invalid());
        }
        Ok(back)
    }

    pub(super) fn update_projected_validator<V: ProjectedRecord>(
        &self,
        node: &V,
    ) -> Result<V, InventoryError> {
        let _lock = self.lock()?;
        node.validate_for_scope(&self.scope)?;
        let id = node.id().ok_or_else(V::invalid)?;
        let old = self
            .list_projected_validators::<V>()?
            .into_iter()
            .find(|v| v.id() == Some(id))
            .ok_or_else(V::invalid)?;
        if old.item_version() != node.item_version() || !old.same_original(node) {
            return Err(V::invalid());
        }
        let template = self.projected_template(node)?;
        let _concealed_output = self.projected_output::<V>(
            &[
                "item",
                "edit",
                id,
                "--vault",
                &self.vault,
                "--format",
                "json",
            ],
            Some(&template),
        )?;
        let back = self
            .list_projected_validators::<V>()?
            .into_iter()
            .find(|v| v.id() == Some(id))
            .ok_or_else(V::invalid)?;
        let mut wanted = node.clone();
        wanted.set_identity(node.id().map(str::to_owned), back.item_version());
        if back != wanted || back.item_version() <= old.item_version() {
            return Err(V::invalid());
        }
        Ok(back)
    }
}
