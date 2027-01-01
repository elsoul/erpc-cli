// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Args, CAUGHT_UP_BLOCKS, CliError, Map, Outcome, RpcNode, Say, Session, Status, Value,
    allow_list, go_ahead, json, plays, put_key, reach, read_status, record, run_play, vars,
    with_kind,
};

/// A completed play and an observed healthy node are separate results.
pub(super) fn observed_done(
    node: &RpcNode,
    network: &str,
    state: &Status,
    action: &str,
    json_out: bool,
    mut body: Value,
) -> Outcome {
    let Some(network) = erpc_chain_arc::network::get(network) else {
        return Outcome::Usage("unsupported Arc network".to_owned());
    };
    let problems = state.problems(node, network.chain_id);
    let readiness = state.readiness(&problems);
    body["status"] = json!(match readiness {
        Some(true) => "ready",
        Some(false) => "not_ready",
        None => "unknown",
    });
    body["ready"] = json!(readiness);
    body["catchup"] = json!(if state.public_head.is_none() {
        "unknown"
    } else if state.lag().is_some_and(|lag| lag <= CAUGHT_UP_BLOCKS) {
        "within_reference_threshold"
    } else {
        "behind"
    });
    body["genesis_hash"] = json!(state.genesis_hash);
    body["head_timestamp"] = json!(state.head_timestamp);
    body["problems"] = json!(problems);
    body["head"] = json!(state.head);
    body["public_head"] = json!(state.public_head);
    body["behind"] = json!(state.lag());
    body["running"] = json!(state.running);
    body["running_commit"] = json!(state.running_commit);
    let message = if json_out {
        crate::print_json(&body);
        String::new()
    } else {
        format!(
            "{}: {action} finished; {}",
            node.name,
            if problems.is_empty() {
                if readiness.is_some() {
                    "observed node checks passed".to_owned()
                } else {
                    "local checks passed, network catch-up unknown (public reference unavailable)"
                        .to_owned()
                }
            } else {
                format!("readiness problems: {}", problems.join("; "))
            }
        )
    };
    if readiness == Some(true) {
        Outcome::Done(message)
    } else {
        Outcome::Problems(message)
    }
}

/// What a failed update left: the play rolls back to the release the node
/// ran, so when the node serves that release again, say so instead of the
/// generic advice to run the same command again.
pub(super) fn failed_update(
    old: &RpcNode,
    next: &RpcNode,
    now: Option<&Status>,
    error: String,
) -> String {
    match now {
        Some(s) if s.running.starts_with(&format!("{} ", old.version)) => format!(
            "{} did not complete: the previous release is still observed on {} ({}, {}). No automatic database rollback was attempted. 1Password still pins {}; \
             the logs are in `erpc r --chain arc logs`",
            next.version,
            old.name,
            old.version,
            head_line(s),
            old.version
        ),
        _ => error,
    }
}

pub(super) fn head_line(s: &Status) -> String {
    format!(
        "head {} (public {}{})",
        s.head.map_or_else(|| "-".to_owned(), |h| h.to_string()),
        s.public_head
            .map_or_else(|| "-".to_owned(), |h| h.to_string()),
        s.lag().map_or_else(String::new, |l| {
            if l <= CAUGHT_UP_BLOCKS {
                ", caught up".to_owned()
            } else {
                format!(", {l} behind and catching up")
            }
        })
    )
}

/// Runs `erpc r --chain arc deploy`.
pub(crate) fn deploy(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: json_out };
    let result = (|| {
        let r = reach(args, &say)?;
        say.line(&format!(
            "plan       {} on {}: arc-node {}{}, {}, firewall (rpc {}, metrics {})",
            r.node.name,
            args.network,
            r.node.version,
            if r.status.current.is_empty() {
                " (new)"
            } else {
                ""
            },
            if r.status.snapshot_done {
                "data in place"
            } else {
                "snapshots fetched first (tens of minutes)"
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
        if args.reset_bootstrap {
            let observed = crate::chains::arc::authority::invoke(
                &r.session,
                &r.node,
                &r.opened.network,
                "status",
                json!({}),
            )?;
            let intent = observed
                .get("bootstrap_intent")
                .and_then(Value::as_str)
                .ok_or("no incomplete original Arc bootstrap is recorded")?;
            crate::chains::arc::authority::invoke(
                &r.session,
                &r.node,
                &r.opened.network,
                "reset-bootstrap",
                json!({"intent":intent}),
            )?;
        }
        put_key(&r, &r.node, &say, args.restore_custody)?;
        let run = run_play(
            &r.session,
            &r.target,
            &vars(&r, &r.node, "deploy", Map::new()),
            plays::DEPLOY,
            "Run deploy again to see how it ended",
            &say,
        )?;
        let fresh = Session::open(&r.target).map_err(|e| e.to_string())?;
        let status = read_status(&fresh, &r.node, &r.opened.network)?;
        let node = record(
            &r,
            r.node.clone(),
            &run,
            "deploy applied; readiness observed separately",
            &say,
        );
        Ok::<_, CliError>((node, run, status))
    })();
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, run, s)) => observed_done(
            &node,
            &args.network,
            &s,
            "deploy",
            json_out,
            json!({ "name": node.name, "version": node.version, "run": run }),
        ),
    }
}

pub(super) fn list_or_nobody(list: &[String]) -> String {
    if list.is_empty() {
        "nobody".to_owned()
    } else {
        list.join(",")
    }
}

/// The node with the allow lists, `debug` and `trace` and the peers the
/// flags give, and what changes.
pub(super) fn with_lists(node: &RpcNode, args: &Args) -> Result<(RpcNode, Vec<String>), String> {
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
    let kinded = with_kind(&next, true, &args.kind)?;
    if kinded.debug_api != next.debug_api {
        changes.push(format!(
            "debug and trace: {}",
            if kinded.debug_api { "on" } else { "off" }
        ));
    }
    for (what, before, after) in [
        ("trusted-peers", &next.trusted_peers, &kinded.trusted_peers),
        ("sentry-peers", &next.sentry_peers, &kinded.sentry_peers),
    ] {
        if before != after {
            changes.push(format!("{what}: {} -> {}", before.len(), after.len()));
        }
    }
    Ok((kinded, changes))
}

/// Runs `erpc r --chain arc update-config`.
pub(crate) fn update_config(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: json_out };
    let result = (|| {
        let r = reach(args, &say)?;
        let (next, changes) = with_lists(&r.node, args)?;
        say.line(&format!(
            "plan       {} on {}: {}; units and firewall written again, layers restarted only if their units change",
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
        let (node, run) = crate::chains::arc::custody::configure(
            &r.opened.store,
            &r.node,
            &next,
            |saved| put_key(&r, saved, &say, false),
            |saved| {
                run_play(
                    &r.session,
                    &r.target,
                    &vars(&r, saved, "config", Map::new()),
                    plays::DEPLOY,
                    "Run update-config again to see how it ended",
                    &say,
                )
            },
        )?;
        let status = read_status(&r.session, &r.node, &r.opened.network)?;
        let node = record(
            &r,
            node,
            &run,
            "configuration applied; readiness observed separately",
            &say,
        );
        Ok::<_, CliError>((node, run, changes, status))
    })();
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, run, changes, s)) => observed_done(
            &node,
            &args.network,
            &s,
            "update-config",
            json_out,
            json!({ "name": node.name, "run": run, "changes": changes }),
        ),
    }
}
