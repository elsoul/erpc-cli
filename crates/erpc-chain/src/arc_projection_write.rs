// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Typed snapshot readback and write mechanics for Arc RPC and dedicated Arc
//! validator inventory records.

use super::{ArcProjectedNode, Field, Metadata, Vault, invalid};
use crate::inventory::{InventoryError, Store, TAG, check_name};
use erpc_auth::store::one_password::OpRunner;
use erpc_secret::OpRef;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct Item {
    id: String,
    title: String,
    category: String,
    vault: Vault,
    version: u64,
    tags: Vec<String>,
    fields: Vec<Field>,
    sections: Option<Vec<serde::de::IgnoredAny>>,
    files: Option<Vec<serde::de::IgnoredAny>>,
    urls: Option<Vec<serde::de::IgnoredAny>>,
}

struct Snapshot<N> {
    metadata: Metadata,
    fields: Vec<Field>,
    node: N,
}

impl<N: ArcProjectedNode> Snapshot<N> {
    fn field(&self, label: &str) -> Option<&Field> {
        self.fields.iter().find(|v| v.label == label)
    }

    fn reference(&self) -> Result<&SecretString, InventoryError> {
        let value = self
            .field("consensus_key_ref")
            .and_then(|v| v.value.as_ref())
            .ok_or_else(invalid)?;
        if value.expose_secret() != N::PENDING
            && OpRef::parse(value.expose_secret())
                .map_err(|_| invalid())?
                .field()
                != "private_key"
        {
            return Err(invalid());
        }
        Ok(value)
    }

    fn note(&self) -> Option<&str> {
        self.field("notesPlain")
            .and_then(|v| v.value.as_ref())
            .map(ExposeSecret::expose_secret)
            .filter(|v| !v.is_empty())
    }
}

struct SecretValue<'a>(&'a SecretString);
impl Serialize for SecretValue<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.expose_secret())
    }
}

#[derive(Serialize)]
struct OutputField<'a> {
    id: &'a str,
    label: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    purpose: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<SecretValue<'a>>,
}

#[derive(Serialize)]
struct Template<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault: Option<&'a Vault>,
    title: &'a str,
    category: &'static str,
    tags: &'a [String],
    fields: Vec<OutputField<'a>>,
}

impl<R: OpRunner> Store<R> {
    fn arc_proj_snapshot<N: ArcProjectedNode>(
        &self,
        metadata: Metadata,
    ) -> Result<Snapshot<N>, InventoryError> {
        let raw = self.arc_proj_output(
            &[
                "item",
                "get",
                &metadata.id,
                "--vault",
                &metadata.vault.id,
                "--format",
                "json",
                "--reveal",
            ],
            None,
        )?;
        let mut item: Item = serde_json::from_str(raw.expose_secret()).map_err(|_| invalid())?;
        item.tags.sort();
        let found = Metadata {
            id: item.id,
            title: item.title,
            category: item.category,
            vault: item.vault,
            version: item.version,
            tags: item.tags,
        };
        if found != metadata
            || item.sections.as_ref().is_some_and(|v| !v.is_empty())
            || item.files.as_ref().is_some_and(|v| !v.is_empty())
            || item.urls.as_ref().is_some_and(|v| !v.is_empty())
        {
            return Err(invalid());
        }
        let known = N::default().canonical_fields();
        let mut ids = BTreeSet::new();
        let mut labels = BTreeSet::new();
        for f in &item.fields {
            if f.id.is_empty()
                || !ids.insert(&f.id)
                || !labels.insert(&f.label)
                || f.kind != "STRING"
                || f.section.is_some()
            {
                return Err(invalid());
            }
            if f.label == "notesPlain" {
                if f.purpose.as_deref() != Some("NOTES") {
                    return Err(invalid());
                }
            } else if f.purpose.is_some() || !known.iter().any(|(label, _)| *label == f.label) {
                return Err(invalid());
            }
        }
        let public = item
            .fields
            .iter()
            .filter(|v| v.label != "notesPlain" && v.label != "consensus_key_ref")
            .collect::<Vec<_>>();
        let node = self.arc_proj_decode::<N>(&metadata, &public)?;
        if self.arc_proj_selected(&node)? != metadata {
            return Err(invalid());
        }
        let snapshot = Snapshot {
            metadata,
            fields: item.fields,
            node,
        };
        let value = snapshot.reference()?.expose_secret();
        if value != N::PENDING && OpRef::parse(value).map_err(|_| invalid())?.vault() != self.vault
        {
            return Err(invalid());
        }
        Ok(snapshot)
    }

    fn arc_proj_document<N: ArcProjectedNode>(
        &self,
        node: &N,
        previous: Option<&Snapshot<N>>,
        reference: &str,
    ) -> Result<SecretString, InventoryError> {
        let title = self.title(N::KIND, &node.host().name);
        let tags = previous.map_or_else(
            || vec![TAG.into(), self.scope.tag(N::KIND)],
            |v| v.metadata.tags.clone(),
        );
        let mut canonical = node.canonical_fields();
        canonical
            .iter_mut()
            .find(|(k, _)| *k == "consensus_key_ref")
            .ok_or_else(invalid)?
            .1 = reference.into();
        let canonical = canonical
            .into_iter()
            .map(|(k, v)| (k, SecretString::from(v)))
            .collect::<Vec<_>>();
        let mut fields = Vec::new();
        for (label, value) in &canonical {
            fields.push(OutputField {
                id: previous
                    .and_then(|v| v.field(label))
                    .map_or(label, |v| v.id.as_str()),
                label,
                kind: "STRING",
                purpose: None,
                value: Some(SecretValue(value)),
            });
        }
        if let Some(note) = previous.and_then(|v| v.field("notesPlain")) {
            fields.push(OutputField {
                id: &note.id,
                label: &note.label,
                kind: &note.kind,
                purpose: note.purpose.as_deref(),
                value: note.value.as_ref().map(SecretValue),
            });
        }
        serde_json::to_string(&Template {
            id: previous.map(|v| v.metadata.id.as_str()),
            version: previous.map(|v| v.metadata.version),
            vault: previous.map(|v| &v.metadata.vault),
            title: &title,
            category: "SECURE_NOTE",
            tags: &tags,
            fields,
        })
        .map(SecretString::from)
        .map_err(|_| invalid())
    }

    fn arc_proj_write<N: ArcProjectedNode>(
        &self,
        node: &N,
        previous: &Snapshot<N>,
        reference: &str,
    ) -> Result<N, InventoryError> {
        let document = self.arc_proj_document(node, Some(previous), reference)?;
        if self.arc_proj_selected(&previous.node)? != previous.metadata {
            return Err(invalid());
        }
        let _response = self.arc_proj_output(
            &[
                "item",
                "edit",
                &previous.metadata.id,
                "--vault",
                &previous.metadata.vault.id,
                "--format",
                "json",
            ],
            Some(document.expose_secret()),
        )?;
        let found = self
            .arc_proj_listing::<N>()?
            .into_iter()
            .find(|v| v.id == previous.metadata.id)
            .ok_or_else(invalid)?;
        if found.version < previous.metadata.version {
            return Err(invalid());
        }
        let back = self.arc_proj_snapshot::<N>(found)?;
        let mut wanted = node.clone();
        wanted.host_mut().item_version = back.node.host().item_version;
        if wanted != back.node
            || previous.metadata.tags != back.metadata.tags
            || previous.note() != back.note()
            || back.reference()?.expose_secret() != reference
        {
            return Err(invalid());
        }
        Ok(back.node)
    }

    pub(in crate::inventory) fn add_arc_projected<N: ArcProjectedNode>(
        &self,
        node: &N,
    ) -> Result<N, InventoryError> {
        check_name(&node.host().name)?;
        let _lock = self.lock()?;
        node.precheck_fresh_add()?;
        let host = node.host();
        if host.id.is_some()
            || host.item_version != 0
            || !host.consensus_key_ref.is_empty()
            || host.consensus_public_key.is_empty()
            || node.cross_scope_conflict(self)?
            || self
                .list_arc_projected::<N>()?
                .iter()
                .any(|v| v.host().name == host.name || v.host().address == host.address)
        {
            return Err(invalid());
        }
        let document = self.arc_proj_document(node, None, N::PENDING)?;
        let _response = self.arc_proj_output(
            &[
                "item",
                "create",
                "-",
                "--vault",
                &self.vault,
                "--format",
                "json",
            ],
            Some(document.expose_secret()),
        )?;
        let back = self
            .list_arc_projected::<N>()?
            .into_iter()
            .find(|v| v.host().name == host.name)
            .ok_or_else(invalid)?;
        let mut wanted = node.clone();
        wanted.host_mut().id.clone_from(&back.host().id);
        wanted.host_mut().item_version = back.host().item_version;
        if wanted != back {
            return Err(invalid());
        }
        Ok(back)
    }

    pub(in crate::inventory) fn update_arc_projected<N: ArcProjectedNode>(
        &self,
        node: &N,
    ) -> Result<N, InventoryError> {
        let _lock = self.lock()?;
        let metadata = self.arc_proj_selected(node)?;
        let old = self.arc_proj_public::<N>(&metadata)?;
        if !node.host().consensus_key_ref.is_empty() || !node.preserves_immutable(&old) {
            return Err(invalid());
        }
        let snapshot = self.arc_proj_snapshot::<N>(metadata)?;
        if old != snapshot.node {
            return Err(invalid());
        }
        self.arc_proj_write(node, &snapshot, snapshot.reference()?.expose_secret())
    }

    pub(in crate::inventory) fn bind_arc_projected_key<N: ArcProjectedNode>(
        &self,
        node: &N,
        reference: &OpRef,
    ) -> Result<N, InventoryError> {
        let _lock = self.lock()?;
        let metadata = self.arc_proj_selected(node)?;
        if reference.field() != "private_key"
            || reference.vault() != self.vault
            || self.arc_proj_public::<N>(&metadata)? != *node
        {
            return Err(invalid());
        }
        let snapshot = self.arc_proj_snapshot::<N>(metadata)?;
        let old = snapshot.reference()?.expose_secret();
        let value = reference.to_string();
        if snapshot.node != *node || (old != N::PENDING && old != value) {
            return Err(invalid());
        }
        self.arc_proj_write(node, &snapshot, &value)
    }
}
