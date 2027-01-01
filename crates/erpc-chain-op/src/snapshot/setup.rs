// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    BASE_API, FULL_HISTORY_BLOCKS, Family, OP_ROOT, Pin, Prepared, Profile, Value, base_manifest,
    base_url, capacity, client, get, hash, sha256,
};

/// Apply Base's `(2 × database + compressed snapshot) × 1.2` provisioning formula
/// to exactly the components selected by the pinned v1.5.1 downloader. Its full
/// preset retains 13,392,000 blocks, so catalog `fullSize` is not authoritative.
/// # Errors
/// Incomplete or inconsistent manifests and integer overflow fail closed.
pub(super) fn base_capacity(profile: Profile, archive: bool, bytes: &[u8]) -> Result<u64, String> {
    let value = base_manifest(profile, bytes)?;
    let components = value["components"]
        .as_object()
        .ok_or("missing components")?;
    let mut disk = 0u64;
    for (name, component) in components {
        if name == "proofs"
            || (!archive && matches!(name.as_str(), "transaction_senders" | "rocksdb_indices"))
        {
            continue;
        }
        let selected = if component["file"].is_string() {
            vec![(
                component["size"].as_u64(),
                component["decompressed_size"].as_u64(),
            )]
        } else {
            let total = component["total_blocks"]
                .as_u64()
                .ok_or("missing block count")?;
            let span = component["blocks_per_file"]
                .as_u64()
                .ok_or("missing chunk span")?;
            let first = if archive || name == "headers" {
                0
            } else {
                total.saturating_sub(FULL_HISTORY_BLOCKS) / span
            };
            component["chunk_sizes"]
                .as_array()
                .ok_or("missing chunk sizes")?
                .iter()
                .zip(
                    component["chunk_decompressed_sizes"]
                        .as_array()
                        .ok_or("missing output sizes")?,
                )
                .skip(usize::try_from(first).map_err(|_| "chunk index overflow")?)
                .map(|(compressed, plain)| (compressed.as_u64(), plain.as_u64()))
                .collect()
        };
        for (compressed, plain) in selected {
            let estimate = plain
                .ok_or("missing output size")?
                .checked_mul(2)
                .and_then(|n| n.checked_add(compressed?))
                .ok_or("snapshot capacity overflow")?;
            disk = disk
                .checked_add(estimate)
                .ok_or("snapshot capacity overflow")?;
        }
    }
    let required = disk
        .checked_mul(6)
        .ok_or("snapshot capacity overflow")?
        .div_ceil(5)
        .max(capacity(profile, archive));
    if required > 100_000_000_000_000 {
        return Err("snapshot capacity exceeds the reviewed provisioning range".into());
    }
    Ok(required)
}

pub(super) fn op_filename(name: &str, archive: bool) -> bool {
    let prefix = if archive {
        "mainnet-op-mainnet-reth-archive-storage-v2-"
    } else {
        "mainnet-op-mainnet-reth-full-storage-v2-"
    };
    let Some(date) = name
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(".tar.zst"))
    else {
        return false;
    };
    let parts: Vec<_> = date.split('-').collect();
    parts.len() == 3
        && parts[0].len() == 4
        && parts[1].len() == 2
        && parts[2].len() == 2
        && parts.iter().all(|v| v.bytes().all(|c| c.is_ascii_digit()))
        && parts[1].parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
        && parts[2].parse::<u8>().is_ok_and(|d| (1..=31).contains(&d))
}

pub(super) async fn op_snapshot(
    client: &reqwest::Client,
    profile: Profile,
    archive: bool,
) -> Result<Prepared, String> {
    let index = String::from_utf8(get(client, OP_ROOT).await?)
        .map_err(|_| "invalid official snapshot index")?;
    // Match only exact closed filename grammar, never an arbitrary href destination.
    let name = index
        .split(['"', '\'', '<', '>', ' ', '\n', '\r'])
        .map(|s| s.trim_start_matches('/'))
        .filter(|name| op_filename(name, archive))
        .max()
        .ok_or("official OP Mainnet storage-v2 snapshot unavailable")?;
    let url = format!("{OP_ROOT}{name}");
    let manifest = String::from_utf8(get(client, &format!("{url}.sha256sum")).await?)
        .map_err(|_| "invalid OP snapshot checksum")?;
    let fields: Vec<_> = manifest.split_whitespace().collect();
    if fields.len() != 2 || !hash(fields[0]) || fields[1] != name {
        return Err("OP snapshot checksum does not identify the selected file".into());
    }
    Ok(Prepared {
        pin: Pin {
            kind: "op-archive".into(),
            url,
            sha256: fields[0].to_ascii_lowercase(),
            required_free_bytes: capacity(profile, archive),
            chain_id: profile.chain_id,
        },
        manifest: None,
    })
}

/// Select fresh first-party metadata for a new, not-yet-started bootstrap.
/// # Errors
/// Transport, chain, source or integrity metadata errors prevent provisioning.
pub async fn prepare(profile: Profile, archive: bool) -> Result<Prepared, String> {
    if erpc_chain_rollup::profile::get(profile.family, profile.network) != Some(profile) {
        return Err("unsupported follower profile".into());
    }
    if profile.family == Family::Base {
        let client = client()?;
        let list: Vec<Value> = serde_json::from_slice(&get(&client, BASE_API).await?)
            .map_err(|_| "invalid Base snapshot listing")?;
        let wanted = profile.chain_id.to_string();
        let selected = list
            .iter()
            .filter(|row| row["chainId"].as_str() == Some(wanted.as_str()))
            .filter(|row| {
                row["metadataUrl"]
                    .as_str()
                    .is_some_and(|url| base_url(profile, url, true))
            })
            .max_by_key(|row| row["block"].as_u64())
            .ok_or("official Base snapshot is missing")?;
        let url = selected["metadataUrl"]
            .as_str()
            .ok_or("snapshot URL missing")?
            .to_owned();
        let manifest = get(&client, &url).await?;
        let required_free_bytes = base_capacity(profile, archive, &manifest)?;
        return Ok(Prepared {
            pin: Pin {
                kind: "base-manifest".into(),
                url,
                sha256: sha256(&manifest),
                required_free_bytes,
                chain_id: profile.chain_id,
            },
            manifest: Some(manifest),
        });
    }
    if profile.pre_bedrock {
        return op_snapshot(&client()?, profile, archive).await;
    }
    Ok(Prepared {
        pin: Pin {
            kind: "genesis".into(),
            url: String::new(),
            sha256: String::new(),
            required_free_bytes: capacity(profile, archive),
            chain_id: profile.chain_id,
        },
        manifest: None,
    })
}

/// Retrieve the same immutable manifest for an interrupted installation, never re-pin.
/// # Errors
/// Missing/changed metadata or a mismatched stored source fails closed.
pub async fn resume(profile: Profile, archive: bool, pin: Pin) -> Result<Prepared, String> {
    if erpc_chain_rollup::profile::get(profile.family, profile.network) != Some(profile) {
        return Err("unsupported follower profile".into());
    }
    if pin.chain_id != profile.chain_id
        || (profile.family != Family::Base && pin.required_free_bytes != capacity(profile, archive))
    {
        return Err("stored bootstrap network/capacity policy differs".into());
    }
    let manifest = match pin.kind.as_str() {
        "base-manifest"
            if profile.family == Family::Base
                && base_url(profile, &pin.url, true)
                && hash(&pin.sha256) =>
        {
            let bytes = get(&client()?, &pin.url).await?;
            if sha256(&bytes) != pin.sha256 {
                return Err("stored Base snapshot manifest changed".into());
            }
            if pin.required_free_bytes != base_capacity(profile, archive, &bytes)? {
                return Err("stored Base capacity differs from its immutable manifest".into());
            }
            Some(bytes)
        }
        "op-archive"
            if profile.pre_bedrock
                && pin
                    .url
                    .strip_prefix(OP_ROOT)
                    .is_some_and(|name| op_filename(name, archive))
                && hash(&pin.sha256) =>
        {
            None
        }
        "genesis"
            if !profile.pre_bedrock
                && profile.family != Family::Base
                && pin.url.is_empty()
                && pin.sha256.is_empty() =>
        {
            None
        }
        _ => return Err("unsupported stored bootstrap source".into()),
    };
    Ok(Prepared { pin, manifest })
}
