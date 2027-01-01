// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Args, Client, EthRpc, Facts, FreeDisk, RpcType, Say, allow_list, gb, platform, releases,
};

/// Where the server is and how it is reached, for a new node or a stored
/// one.
pub(super) fn server(
    existing: Option<&EthRpc>,
    others: &[EthRpc],
    args: &Args,
) -> Result<(String, u16, String, Option<String>), String> {
    if let Some(node) = existing {
        if let Some(host) = &args.host
            && host != &node.address
        {
            return Err(format!(
                "{} is stored at {}, not {host}; pick another --name for another server",
                node.name, node.address
            ));
        }
        return Ok((
            node.address.clone(),
            node.ssh_port,
            node.ssh_user.clone(),
            Some(node.host_key.clone()),
        ));
    }
    let host = args
        .host
        .clone()
        .ok_or("pass --host <address> for the new node's server")?;
    if let Some(other) = others.iter().find(|n| n.address == host) {
        return Err(format!(
            "{host} is already the Ethereum RPC node {}",
            other.name
        ));
    }
    Ok((host, args.port, args.user.clone(), None))
}

/// RPC, management and monitoring allow lists, in that order.
pub(super) type AllowLists = (Vec<String>, Vec<String>, Vec<String>);

/// The allow lists the node will have: the flags where given, else what is
/// stored.
pub(super) fn allow_lists(existing: Option<&EthRpc>, args: &Args) -> Result<AllowLists, String> {
    let stored = existing.cloned().unwrap_or_default();
    let pick = |flag: &Option<Vec<String>>, what: &str, open_ok: bool, kept: Vec<String>| {
        flag.as_ref()
            .map_or(Ok(kept), |items| allow_list(what, items, open_ok))
    };
    Ok((
        pick(&args.rpc_allow, "--rpc-allow", true, stored.rpc_allow)?,
        pick(
            &args.management_allow,
            "--management-allow",
            false,
            stored.management_allow,
        )?,
        pick(
            &args.monitoring_allow,
            "--monitoring-allow",
            false,
            stored.monitoring_allow,
        )?,
    ))
}

/// A pin: tag, commit and archive digest.
pub(crate) type Pin = (String, String, String);

/// `client`'s release for a node on `facts`' platform, with its commit and
/// digest.
pub(crate) async fn pin(
    client: Client,
    wanted: Option<&str>,
    facts: &Facts,
    say: &Say,
) -> Result<Pin, String> {
    let platform = platform(facts)?;
    let github = releases::Github::new().map_err(|e| e.to_string())?;
    let (release, source) = releases::pin(&github, client, wanted, platform)
        .await
        .map_err(|e| e.to_string())?;
    let digest = release
        .digest(platform)
        .ok_or("the release has no digest for this platform")?
        .to_owned();
    if let releases::Source::Snapshot(why) = source {
        say.line(&format!(
            "release    GitHub could not be read ({why}); using the carried list of {}",
            releases::snapshot().read
        ));
    }
    say.line(&format!(
        "release    {} {} @ {} ({})",
        client.name(),
        release.tag,
        &release.commit[..12],
        platform.target()
    ));
    Ok((release.tag, release.commit, digest))
}

/// The disk the data goes on, if the server has a free one.
pub(super) fn disk(
    disks: &[FreeDisk],
    facts: &Facts,
    kind: RpcType,
    say: &Say,
) -> Option<FreeDisk> {
    let want_kb = kind.min_free_gb() * 1_000_000;
    if let Some(first) = disks.first() {
        say.line(&format!(
            "disk       /dev/{} ({}) becomes /var/lib/ethereum{}{}",
            first.name,
            gb(first.bytes / 1000),
            if first.wipe {
                format!(
                    ", after removing its empty partitions ({})",
                    first.partitions
                )
            } else {
                String::new()
            },
            if first.bytes / 1000 < want_kb {
                format!(
                    " — too small for a {} node, which needs {}",
                    kind.as_str(),
                    gb(want_kb)
                )
            } else {
                String::new()
            }
        ));
        return Some(first.clone());
    }
    let free = facts.data_free_kb.unwrap_or(facts.root_free_kb);
    say.line(&format!(
        "disk       no free disk; the data goes on the root disk ({} free){}",
        gb(free),
        if free < want_kb {
            format!(
                " — a {} node needs {}; deploy stops before the snapshot",
                kind.as_str(),
                gb(want_kb)
            )
        } else {
            String::new()
        }
    ));
    None
}
