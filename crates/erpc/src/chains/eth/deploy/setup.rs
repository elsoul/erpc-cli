// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Args, CliError, Client, EthRpc, Facts, Map, Outcome, RunVars, Say, Session, Value, allow_list,
    done, facts, find, go_ahead, head_line, json, list_or_nobody, open, pair, plays, reach,
    read_status, record, recover, run_play, target, vars,
};

pub(super) fn volume_evidence(path: &std::path::Path) -> Result<Value, String> {
    use std::io::Read as _;
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| "cannot inspect original filesystem record")?;
    if !metadata.is_file() || metadata.len() > 4096 {
        return Err("original filesystem record must be a bounded ordinary file".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| "cannot open original filesystem record")?
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read original filesystem record")?;
    if bytes.len() > 4096 {
        return Err("original filesystem record exceeds its bound".into());
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid original filesystem JSON")?;
    let object = value
        .as_object()
        .ok_or("original filesystem object required")?;
    let uuid = value["uuid"]
        .as_str()
        .ok_or("original filesystem UUID required")?;
    let valid_uuid = uuid.len() == 36
        && uuid.bytes().enumerate().all(|(i, byte)| {
            if [8, 13, 18, 23].contains(&i) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        && uuid != "00000000-0000-0000-0000-000000000000";
    if object.len() != 3
        || !valid_uuid
        || value["root"] != "/"
        || !matches!(value["type"].as_str(), Some("ext4" | "xfs"))
    {
        return Err("original ext4/xfs UUID, type and whole-filesystem root required".into());
    }
    Ok(value)
}

pub(super) fn upgrade_volume(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: json_out };
    let result = (|| -> Result<Value, CliError> {
        let path = args
            .upgrade_volume_authority
            .as_ref()
            .ok_or("original filesystem record required")?;
        let evidence = volume_evidence(path)?;
        if args.recover_cutover.is_some()
            || args.reth_version.is_some()
            || args.lighthouse_version.is_some()
            || args.rpc_allow.is_some()
            || args.management_allow.is_some()
            || args.monitoring_allow.is_some()
        {
            return Err(
                "volume upgrade is stop-only; complete recovery or deployment separately".into(),
            );
        }
        let opened = open(&args.network, None, &say)?;
        let node = find(&opened.nodes, &args.name, &args.network)?.clone();
        let target = target(&node, &args.login)?;
        let session = Session::open(&target).map_err(|e| e.to_string())?;
        let facts = facts(&session)?;
        go_ahead(
            args.yes,
            "Original filesystem authority upgrade was not confirmed",
        )?;
        let mut extra = Map::new();
        extra.insert(
            "eth_authority_request".into(),
            crate::chains::eth::authority::request(
                &node,
                &args.network,
                "upgrade-volume",
                json!({"filesystem":evidence}),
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
            plays::UPGRADE_VOLUME,
            "Repeat only with the same independent original filesystem record",
            &say,
        )?;
        Ok(
            json!({"name":node.name,"run":run,"upgraded":true,"started":false,"data_preserved":true}),
        )
    })();
    match result {
        Ok(value) => done("Original filesystem evidence bound; node remains stopped. Complete any original init or legacy migration, then use a separate explicit deploy.".into(), json_out, &value),
        Err(error) => Outcome::from(error),
    }
}

/// Runs `erpc r --chain eth deploy`.
pub(crate) fn deploy(args: &Args, json_out: bool) -> Outcome {
    if args.upgrade_volume_authority.is_some() {
        return upgrade_volume(args, json_out);
    }
    if args.recover_cutover.is_some() {
        return recover(args, json_out);
    }
    let say = Say { quiet: json_out };
    let result = (|| {
        let r = reach(args, &say)?;
        say.line(&format!(
            "plan       {} on {}: {}{}, {}, firewall (rpc {}, metrics {})",
            r.node.name,
            args.network,
            pair(&r.node),
            if r.status.current.is_empty() {
                " (new)"
            } else {
                ""
            },
            if r.status.snapshot_done {
                "data in place".to_owned()
            } else {
                format!(
                    "Reth's {} snapshot fetched first ({})",
                    r.node.rpc_type,
                    if r.node.rpc_type == "archive" {
                        "about 1.8 TB: hours"
                    } else {
                        "about 730 GB: an hour or more"
                    }
                )
            },
            list_or_nobody(&r.node.rpc_allow),
            list_or_nobody(&r.node.monitoring_allow)
        ));
        if let Some(warning) =
            crate::node::host::lockout_warning(&r.node.management_allow, &r.facts.controller)
        {
            say.line(&warning);
        }
        go_ahead(args.yes, "nothing was changed")?;
        let run = run_play(
            &r.session,
            &r.target,
            &vars(&r, &r.node, "deploy"),
            plays::DEPLOY,
            "Run deploy again to see how it ended",
            &say,
        )?;
        let fresh = Session::open(&r.target).map_err(|e| e.to_string())?;
        let status = read_status(&fresh, &r.node, &args.network)?;
        let node = record(&r, r.node.clone(), &run, "deploy ok", &say);
        Ok::<_, CliError>((node, run, status))
    })();
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, run, s)) => done(
            format!(
                "{} runs {}: {}.\nNext: erpc r --chain eth status -n {} --name {}",
                node.name,
                pair(&node),
                head_line(&s),
                args.network,
                node.name
            ),
            json_out,
            &json!({ "status": "ok", "name": node.name, "reth_version": node.reth_version,
                    "lighthouse_version": node.lighthouse_version, "run": run, "head": s.head,
                    "lighthouse_head_block": s.cl_head_block, "caught_up": s.caught_up() }),
        ),
    }
}

/// The node with the allow lists the flags give, and what changes.
pub(super) fn with_lists(node: &EthRpc, args: &Args) -> Result<(EthRpc, Vec<String>), String> {
    let mut next = node.clone();
    let mut changes = Vec::new();
    for (flag, what, open_ok, field) in [
        (&args.rpc_allow, "--rpc-allow", true, 0),
        (&args.management_allow, "--management-allow", false, 1),
        (&args.monitoring_allow, "--monitoring-allow", false, 2),
    ] {
        let Some(items) = flag else { continue };
        let list = allow_list(what, items, open_ok)?;
        let slot = match field {
            0 => &mut next.rpc_allow,
            1 => &mut next.management_allow,
            _ => &mut next.monitoring_allow,
        };
        if *slot != list {
            changes.push(format!(
                "{}: {} -> {}",
                what.trim_start_matches("--"),
                list_or_nobody(slot),
                list_or_nobody(&list)
            ));
            *slot = list;
        }
    }
    Ok((next, changes))
}

/// Runs `erpc r --chain eth update-config`.
pub(crate) fn update_config(args: &Args, json_out: bool) -> Outcome {
    if args.recover_cutover.is_some() {
        return recover(args, json_out);
    }
    let say = Say { quiet: json_out };
    let result = (|| {
        let r = reach(args, &say)?;
        let (next, changes) = with_lists(&r.node, args)?;
        say.line(&format!(
            "plan       {} on {}: {}; units and firewall applied through a guarded original cutover, then both layers restarted",
            r.node.name,
            args.network,
            if changes.is_empty() {
                "nothing stored changes".to_owned()
            } else {
                changes.join("; ")
            }
        ));
        if let Some(warning) =
            crate::node::host::lockout_warning(&next.management_allow, &r.facts.controller)
        {
            say.line(&warning);
        }
        go_ahead(args.yes, "nothing was changed")?;
        let node = if changes.is_empty() {
            next
        } else {
            r.opened
                .store
                .update_eth_rpc(&next)
                .map_err(|e| e.to_string())?
        };
        let run = run_play(
            &r.session,
            &r.target,
            &vars(&r, &node, "config"),
            plays::DEPLOY,
            "Run update-config again to see how it ended",
            &say,
        )?;
        let node = record(&r, node, &run, "deploy ok (config)", &say);
        Ok::<_, CliError>((node, run, changes))
    })();
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, run, changes)) => done(
            format!(
                "{} is configured as stored{}.",
                node.name,
                if changes.is_empty() {
                    ""
                } else {
                    ", with the changes"
                }
            ),
            json_out,
            &json!({ "status": "ok", "name": node.name, "run": run, "changes": changes }),
        ),
    }
}

/// The pair `update` would move to: each client's release asked for, or
/// its newest at or above the floor.
pub(super) async fn next_pair(node: &EthRpc, facts: &Facts, args: &Args) -> Result<EthRpc, String> {
    let say = Say { quiet: true };
    let (reth_version, reth_commit, reth_sha256) =
        crate::chains::eth::init::pin(Client::Reth, args.reth_version.as_deref(), facts, &say)
            .await?;
    let (lighthouse_version, lighthouse_commit, lighthouse_sha256) = crate::chains::eth::init::pin(
        Client::Lighthouse,
        args.lighthouse_version.as_deref(),
        facts,
        &say,
    )
    .await?;
    Ok(EthRpc {
        reth_version,
        reth_commit,
        reth_sha256,
        lighthouse_version,
        lighthouse_commit,
        lighthouse_sha256,
        ..node.clone()
    })
}

pub(super) fn same_pair(a: &EthRpc, b: &EthRpc) -> bool {
    a.reth_version == b.reth_version && a.lighthouse_version == b.lighthouse_version
}
