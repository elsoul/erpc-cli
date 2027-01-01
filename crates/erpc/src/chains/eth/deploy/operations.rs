// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Runs `erpc r --chain eth update`.
pub(crate) async fn update(args: &Args, json_out: bool) -> Outcome {
    if args.recover_cutover.is_some() {
        return recover(args, json_out);
    }
    let say = Say { quiet: json_out };
    let result = async {
        let r = reach(args, &say)?;
        let next = next_pair(&r.node, &r.facts, args).await?;
        if same_pair(&next, &r.node) {
            return Ok::<_, CliError>((r.node.clone(), String::new(), None));
        }
        say.line(&format!(
            "plan       {} on {}: {} -> {}; installed beside the running pair, then both layers \
             restart on it (RPC is down meanwhile); a failed upgrade stays fenced with original data retained",
            r.node.name,
            args.network,
            pair(&r.node),
            pair(&next)
        ));
        go_ahead(args.yes, "nothing was changed")?;
        let run = match run_play(
            &r.session,
            &r.target,
            &vars(&r, &next, "update"),
            plays::UPDATE,
            "Run update again to see how it ended",
            &say,
        ) {
            Ok(run) => run,
            Err(e) => {
                record(&r, r.node.clone(), "", &format!("update to {} failed", pair(&next)), &say);
                return Err(e.into());
            }
        };
        // The node runs the new pair: only now is it the pin.
        let mut stored = r.opened.store.update_eth_rpc(&next).map_err(|e| {
            format!(
                "the node runs {} but 1Password still pins {}: {e}",
                pair(&next),
                pair(&r.node)
            )
        })?;
        stored = record(&r, stored, &run, &format!("update to {} ok", pair(&next)), &say);
        let status = read_status(&r.session, &stored, &args.network)?;
        Ok((stored, run, Some(status)))
    }
    .await;
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, _, None)) => done(
            format!(
                "{} already selects {}; no release or runtime state was changed.",
                node.name,
                pair(&node)
            ),
            json_out,
            &json!({ "status": "ok", "name": node.name, "changed": false }),
        ),
        Ok((node, run, Some(s))) => done(
            format!("{} runs {}: {}.", node.name, pair(&node), head_line(&s)),
            json_out,
            &json!({ "status": "ok", "name": node.name, "reth_version": node.reth_version,
                    "lighthouse_version": node.lighthouse_version, "changed": true, "run": run }),
        ),
    }
}

pub(super) fn original_operation_lines(
    authority: &serde_json::Value,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    for key in ["pending", "recovery"] {
        if let Some(intent) = authority[key]["intent"].as_str() {
            if intent.len() != 32
                || !intent
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("invalid original operation identity in host state".into());
            }
            lines.push(format!(
                "{key}: original intent {intent}; {}",
                if key == "pending" && authority["pending_current"] == true {
                    "resume the same request, or explicitly --recover-cutover this intent"
                } else {
                    "repeat --recover-cutover with this intent before fresh deployment"
                }
            ));
        }
    }
    Ok(lines)
}

pub(super) fn original_operation_plan(
    reached: &Reached,
    network: &str,
) -> Result<Vec<String>, String> {
    let authority = crate::chains::eth::authority::invoke(
        &reached.session,
        &reached.node,
        network,
        "deployment",
        json!({}),
    )?;
    original_operation_lines(&authority)
}

/// Runs `erpc r --chain eth plan`.
pub(crate) async fn plan(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: true };
    let result = async {
        let r = reach(args, &say)?;
        let mut lines = original_operation_plan(&r, &args.network)?;
        match args.change.as_str() {
            "update" => {
                let next = next_pair(&r.node, &r.facts, args).await?;
                if same_pair(&next, &r.node) {
                    lines.push(format!(
                        "update: {} is the newest pair; nothing to do",
                        pair(&r.node)
                    ));
                } else {
                    lines.push(format!("update: {} -> {}", pair(&r.node), pair(&next)));
                }
            }
            "update-config" => {
                let (_, changes) = with_lists(&r.node, args)?;
                if changes.is_empty() {
                    lines.push(
                        "update-config: nothing stored changes; units and firewall written again"
                            .to_owned(),
                    );
                }
                lines.extend(changes.into_iter().map(|c| format!("update-config: {c}")));
            }
            _ => {
                let s = &r.status;
                let wanted = format!(
                    "reth-{}--lighthouse-{}",
                    r.node.reth_version, r.node.lighthouse_version
                );
                lines.push(format!(
                    "deploy: {} {}",
                    pair(&r.node),
                    if s.current.ends_with(&format!("/{wanted}")) {
                        "in place"
                    } else {
                        "installed, each archive checked against its digest and signature"
                    }
                ));
                lines.push(format!(
                    "deploy: Reth's {} snapshot {}",
                    r.node.rpc_type,
                    if s.snapshot_done {
                        "in place"
                    } else {
                        "fetched"
                    }
                ));
                lines.push(format!(
                    "deploy: engine JWT {}",
                    if s.jwt {
                        "in place"
                    } else {
                        "made on the node"
                    }
                ));
                lines.push(format!(
                    "deploy: firewall rpc {}, metrics {}, ssh {} and erpc",
                    list_or_nobody(&r.node.rpc_allow),
                    list_or_nobody(&r.node.monitoring_allow),
                    list_or_nobody(&r.node.management_allow)
                ));
                lines.push(format!(
                    "deploy: layers {}",
                    if s.execution == "active" && s.consensus == "active" {
                        "stopped and restarted through the original guarded cutover"
                    } else {
                        "started"
                    }
                ));
            }
        }
        Ok::<_, String>(lines)
    }
    .await;
    match result {
        Err(e) => Outcome::Failed(e),
        Ok(lines) => {
            if json_out {
                crate::print_json(&json!({ "change": args.change, "plan": lines }));
                return Outcome::Done(String::new());
            }
            let mut out = String::new();
            for l in &lines {
                let _ = writeln!(out, "{l}");
            }
            let _ = write!(out, "Nothing was changed.");
            Outcome::Done(out)
        }
    }
}

/// Runs `erpc r --chain eth destroy`.
pub(crate) fn destroy(args: &Args, json_out: bool) -> Outcome {
    if args.forget || args.purge_data {
        return Outcome::Usage("original-authority retirement preserves native data, JWT and inventory; --purge-data and --forget are not supported by this operation".into());
    }
    let say = Say { quiet: json_out };
    let result = (|| -> Result<_, CliError> {
        let opened = open(&args.network, None, &say)?;
        let node = find(&opened.nodes, &args.name, &args.network)?.clone();
        let target = target(&node, &args.login)?;
        let session = Session::open(&target).map_err(|e| e.to_string())?;
        let facts = facts(&session)?;
        say.line(&format!(
            "plan       {} on {}: stop and disable both original layers, fence startup, and retain native data, JWT, ingress, releases and the inventory binding",
            node.name,args.network
        ));
        go_ahead(args.yes, "nothing was changed")?;
        let mut extra = Map::new();
        extra.insert("eth_phase".to_owned(), json!("destroy"));
        extra.insert("eth_purge_data".to_owned(), json!(args.purge_data));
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
            plays::DESTROY,
            "Run destroy again to see how it ended",
            &say,
        )?;
        if let Err(e) = opened.store.update_eth_rpc(&EthRpc {
            last_run: run.clone(),
            last_result: "retired (original data retained)".to_owned(),
            ..node.clone()
        }) {
            say.line(&format!(
                "warning    the run is not recorded in 1Password: {e}"
            ));
        }
        Ok::<_, CliError>((node, run))
    })();
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, run)) => done(
            format!(
                "{} is retired with its original data and inventory retained; an explicit deploy is required to resume.",
                node.name
            ),
            json_out,
            &json!({ "status": "ok", "name": node.name, "run": run, "purged": args.purge_data, "forgotten": args.forget }),
        ),
    }
}
