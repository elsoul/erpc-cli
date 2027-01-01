// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Small first-party bootstrap metadata, pinned before any large node download.

use erpc_chain_rollup::profile::{Family, Profile};

use serde::{Deserialize, Serialize};

use serde_json::Value;

use sha2::{Digest, Sha256};

use std::time::Duration;

const MAX_METADATA: usize = 16 * 1024 * 1024;

const OP_ROOT: &str = "https://datadirs.optimism.io/";

const FULL_HISTORY_BLOCKS: u64 = 13_392_000;

const BASE_COMPONENTS: [&str; 8] = [
    "state",
    "headers",
    "transactions",
    "transaction_senders",
    "receipts",
    "account_changesets",
    "storage_changesets",
    "rocksdb_indices",
];

const BASE_API: &str = "https://chain.base.org/api/snapshots";

/// Immutable public bootstrap pin. The large manifest itself stays outside inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    /// `genesis`, `op-archive` or `base-manifest`.
    pub kind: String,
    /// Official HTTPS archive or manifest URL, absent for genesis sync.
    pub url: String,
    /// SHA-256 of the exact archive/manifest bytes.
    pub sha256: String,
    /// Initial provisioning policy, reduced only by allocated partial bootstrap data.
    pub required_free_bytes: u64,
    /// L2 network identifier.
    pub chain_id: u64,
}

/// A pin and optional bounded manifest bytes ready to carry in a deployment bundle.
#[derive(Debug)]
pub struct Prepared {
    /// Safe public record for the node inventory.
    pub pin: Pin,
    /// Base's immutable local manifest; never provider credentials.
    pub manifest: Option<Vec<u8>>,
}

fn capacity(profile: Profile, archive: bool) -> u64 {
    let gb = match (profile.family, profile.network == "mainnet", archive) {
        (Family::Base, true, true) => 18_000,
        (Family::Base, true, false) | (Family::Optimism, true, true) => 4_000,
        (Family::Base, false, true) => 6_000,
        (Family::Base, false, false) | (_, true, _) | (_, false, true) => 2_000,
        (_, false, false) => 1_000,
    };
    gb * 1_000_000_000
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(45))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("erpc-rollup-bootstrap")
        .build()
        .map_err(|_| "cannot create bootstrap metadata client".into())
}

async fn get(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    erpc_core::endpoints::ensure_service_url(url)
        .map_err(|_| "bootstrap host is not registered")?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|_| "bootstrap metadata request failed")?;
    if !response.status().is_success() {
        return Err("bootstrap metadata is unavailable".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "bootstrap metadata transfer failed")?
    {
        if bytes.len() + chunk.len() > MAX_METADATA {
            return Err("bootstrap metadata exceeds limit".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn sha256(bytes: &[u8]) -> String {
    base16ct::lower::encode_string(&Sha256::digest(bytes))
}

fn hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|v| v.is_ascii_hexdigit())
}

fn safe_relative(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"-_.".contains(&v))
        })
}

fn base_host(profile: Profile) -> &'static str {
    if profile.network == "mainnet" {
        "mainnet-v2-snapshots.base.org"
    } else {
        "sepolia-v2-snapshots.base.org"
    }
}

fn base_url(profile: Profile, raw: &str, manifest: bool) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https"
        || url.host_str() != Some(base_host(profile))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    if !manifest {
        return url.path() == "/";
    }
    let parts: Vec<_> = url.path().split('/').collect();
    parts.len() == 3
        && parts[0].is_empty()
        && !parts[1].is_empty()
        && parts[1].bytes().all(|b| b.is_ascii_digit())
        && parts[2] == "manifest.json"
}

fn outputs(files: &Value) -> Result<u64, String> {
    let files = files
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or("snapshot has no output integrity records")?;
    let mut total = 0u64;
    for file in files {
        if !file["path"].as_str().is_some_and(safe_relative)
            || !file["blake3"].as_str().is_some_and(hash)
        {
            return Err("unsafe snapshot output path or integrity record".into());
        }
        total = total
            .checked_add(file["size"].as_u64().ok_or("invalid output size")?)
            .ok_or("snapshot output size overflow")?;
    }
    Ok(total)
}

fn component_shape(component: &Value, block: u64) -> Result<(), String> {
    if let Some(file) = component["file"].as_str() {
        if !safe_relative(file) || component["size"].as_u64().is_none() {
            return Err("unsafe snapshot archive".into());
        }
        let size = outputs(&component["output_files"])?;
        if component["decompressed_size"].as_u64() != Some(size) {
            return Err("inconsistent snapshot output size".into());
        }
        return Ok(());
    }
    let files = component["chunk_files"]
        .as_array()
        .ok_or("snapshot chunk paths are missing")?;
    let integrity = component["chunk_output_files"]
        .as_array()
        .ok_or("snapshot chunk integrity is missing")?;
    let sizes = component["chunk_sizes"]
        .as_array()
        .ok_or("snapshot chunk sizes missing")?;
    let plain = component["chunk_decompressed_sizes"]
        .as_array()
        .ok_or("snapshot expanded sizes missing")?;
    let span = component["blocks_per_file"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("invalid snapshot chunk span")?;
    if component["total_blocks"].as_u64() != Some(block)
        || files.len() as u64 != block.div_ceil(span)
        || [integrity.len(), sizes.len(), plain.len()]
            .iter()
            .any(|n| *n != files.len())
    {
        return Err("inconsistent snapshot chunks".into());
    }
    for (index, file) in files.iter().enumerate() {
        if !file.as_str().is_some_and(safe_relative)
            || sizes[index].as_u64().is_none()
            || plain[index].as_u64() != Some(outputs(&integrity[index])?)
        {
            return Err("unsafe or inconsistent snapshot chunk".into());
        }
    }
    Ok(())
}

fn base_manifest(profile: Profile, bytes: &[u8]) -> Result<Value, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| "invalid Base snapshot manifest")?;
    if value["chain_id"].as_u64() != Some(profile.chain_id)
        || value["storage_version"] != 2
        || !value["base_url"]
            .as_str()
            .is_some_and(|url| base_url(profile, url, false))
    {
        return Err("Base snapshot network/storage/source mismatch".into());
    }
    let block = value["block"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or("snapshot block is missing")?;
    let components = value["components"]
        .as_object()
        .filter(|c| BASE_COMPONENTS.iter().all(|name| c.contains_key(*name)))
        .ok_or("required snapshot components are missing")?;
    for (name, component) in components {
        if !BASE_COMPONENTS.contains(&name.as_str()) && name != "proofs" {
            return Err("unknown snapshot component".into());
        }
        component_shape(component, block)?;
    }
    Ok(value)
}

mod setup;

#[cfg(test)]
use setup::base_capacity;
pub use setup::{prepare, resume};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> (Profile, Value) {
        let profile = erpc_chain_rollup::profile::get(Family::Base, "mainnet").expect("profile");
        let output =
            json!([{"path":"db/data", "size":100_000_000_000u64, "blake3":"a".repeat(64)}]);
        let mut components = serde_json::Map::new();
        for name in BASE_COMPONENTS {
            let value = if ["state", "rocksdb_indices"].contains(&name) {
                json!({"file":format!("123/{name}.tar.zst"), "size":50_000_000_000u64,
                    "decompressed_size":100_000_000_000u64, "output_files":output})
            } else {
                json!({"blocks_per_file":1_000_000, "total_blocks":20_000_000,
                    "chunk_files":(0..20).map(|i|format!("123/{name}-{i}.tar.zst")).collect::<Vec<_>>(),
                    "chunk_sizes":vec![50_000_000_000u64;20],
                    "chunk_decompressed_sizes":vec![100_000_000_000u64;20],
                    "chunk_output_files":vec![output.clone();20]})
            };
            components.insert(name.into(), value);
        }
        (
            profile,
            json!({"block":20_000_000,"chain_id":8453,"storage_version":2,
            "base_url":"https://mainnet-v2-snapshots.base.org", "components":components}),
        )
    }

    fn bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("fixture JSON")
    }

    #[test]
    fn capacity_matches_pinned_full_selection_and_archive_history() {
        let (profile, manifest) = fixture();
        // Full: state + 20 header chunks + 14 chunks from each of four tails.
        // Archive additionally retains senders, indices, and every history chunk.
        assert_eq!(
            base_capacity(profile, false, &bytes(&manifest)),
            Ok(77 * 300_000_000_000)
        );
        assert_eq!(
            base_capacity(profile, true, &bytes(&manifest)),
            Ok(122 * 300_000_000_000)
        );
        let mut small = manifest.clone();
        small["components"]["state"]["size"] = json!(50_000_000_001u64);
        assert_eq!(
            base_capacity(profile, false, &bytes(&small)),
            Ok(77 * 300_000_000_000 + 2)
        );
    }

    #[test]
    fn incomplete_history_wrong_network_and_unsafe_integrity_are_refused() {
        let (profile, manifest) = fixture();
        let mutations = [
            ("/chain_id", json!(84532)),
            ("/base_url", json!("https://github.com")),
            ("/components/headers/blocks_per_file", json!(0)),
            ("/components/headers/total_blocks", json!(19_000_000)),
            (
                "/components/headers/chunk_files/0",
                json!("../outside.tar.zst"),
            ),
            (
                "/components/headers/chunk_output_files/0/0/path",
                json!("/etc/cron.d/job"),
            ),
            (
                "/components/headers/chunk_output_files/0/0/blake3",
                json!("missing"),
            ),
            ("/components/headers/chunk_decompressed_sizes/0", json!(0)),
            ("/components/state/size", json!(u64::MAX)),
        ];
        for (pointer, value) in mutations {
            let mut bad = manifest.clone();
            *bad.pointer_mut(pointer).expect("fixture path") = value;
            assert!(
                base_capacity(profile, true, &bytes(&bad)).is_err(),
                "{pointer}"
            );
        }
        for name in BASE_COMPONENTS {
            let mut bad = manifest.clone();
            bad["components"]
                .as_object_mut()
                .expect("components")
                .remove(name);
            assert!(
                base_capacity(profile, true, &bytes(&bad)).is_err(),
                "missing {name}"
            );
        }
    }
}
