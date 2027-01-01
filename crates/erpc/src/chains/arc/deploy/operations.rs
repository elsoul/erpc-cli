// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// The release `update` would move to, and what stands in the way.
pub(super) async fn next_release(
    node: &RpcNode,
    facts: &Facts,
    wanted: Option<&str>,
) -> Result<(releases::Release, Vec<releases::Migration>), String> {
    let platform = facts.platform()?;
    let github = releases::Github::new().map_err(|e| e.to_string())?;
    let (release, _) = releases::pin(
        &github,
        Some(wanted.unwrap_or(erpc_chain_arc::authority::VERSION)),
        platform,
    )
    .await
    .map_err(|e| e.to_string())?;
    erpc_chain_arc::authority::qualify_source(
        &release.tag,
        &release.commit,
        release
            .digest(platform)
            .ok_or("qualified Arc archive is unavailable")?,
        platform,
    )?;
    let migrations = releases::migrations_between(&node.version, &release.tag);
    Ok((release, migrations))
}

/// Runs `erpc r --chain arc update`.
pub(crate) async fn update(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: json_out };
    let result = async {
        let r = reach(args, &say)?;
        let (release, migrations) = next_release(&r.node, &r.facts, args.version.as_deref()).await?;
        if release.tag == r.node.version {
            return Ok::<_, CliError>((r.node.clone(), String::new(), r.status));
        }
        if !migrations.is_empty() {
            return Err(format!(
                "moving {} from {} to {} needs a step erpc does not take on its own: {}. Nothing was changed",
                r.node.name,
                r.node.version,
                release.tag,
                migrations.iter().map(|m| format!("{} ({})", m.at, m.step)).collect::<Vec<_>>().join("; ")
            ).into());
        }
        let platform = r.facts.platform()?;
        let next = RpcNode {
            version: release.tag.clone(),
            commit: release.commit.clone(),
            archive_sha256: release
                .digest(platform)
                .ok_or("the release has no digest for this platform")?
                .to_owned(),
            ..r.node.clone()
        };
        say.line(&format!(
            "plan       {} on {}: arc-node {} -> {} @ {}; installed beside the running release, \
             then both layers restart on it (RPC is down meanwhile); failures remain fenced without a database downgrade",
            r.node.name,
            args.network,
            r.node.version,
            next.version,
            &next.commit[..12]
        ));
        go_ahead(args.yes, "nothing was changed")?;
        let run = run_play(
            &r.session,
            &r.target,
            &vars(&r, &next, "update", Map::new()),
            plays::UPDATE,
            "Run update again to see how it ended",
            &say,
        );
        let run = match run {
            Ok(run) => run,
            Err(e) => {
                record(&r, r.node.clone(), "", &format!("update to {} failed", next.version), &say);
                let now = read_status(&r.session, &r.node, &r.opened.network).ok();
                return Err(failed_update(&r.node, &next, now.as_ref(), e).into());
            }
        };
        let status = read_status(&r.session, &r.node, &r.opened.network)?;
        if !status.release_matches(&next, &r.opened.network) {
            return Err("update play completed but the expected running release/source/network was not observed; inventory pin was retained".into());
        }
        // Only the observed source-qualified release becomes the inventory pin.
        let mut stored = r
            .opened
            .store
            .update_rpc_node(&next)
            .map_err(|e| format!("the node runs {} but 1Password still pins {}: {e}", next.version, r.node.version))?;
        stored = record(&r, stored, &run, &format!("update to {} applied; readiness observed separately", next.version), &say);
        Ok((stored, run, status))
    }
    .await;
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, run, s)) => observed_done(
            &node,
            &args.network,
            &s,
            "update",
            json_out,
            json!({ "name": node.name, "version": node.version, "changed": !run.is_empty(), "run": run }),
        ),
    }
}

/// Runs `erpc r --chain arc plan`.
pub(crate) async fn plan(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: true };
    let result = async {
        let r = reach(args, &say)?;
        let mut lines: Vec<String> = Vec::new();
        match args.change.as_str() {
            "update" => {
                let (release, migrations) =
                    next_release(&r.node, &r.facts, args.version.as_deref()).await?;
                if release.tag == r.node.version {
                    lines.push(format!(
                        "update: {} is the qualified release; nothing to do",
                        r.node.version
                    ));
                } else {
                    lines.push(format!(
                        "update: arc-node {} -> {} @ {}",
                        r.node.version,
                        release.tag,
                        &release.commit[..12]
                    ));
                    for m in migrations {
                        lines.push(format!(
                            "  refused until done by hand: {} ({})",
                            m.at, m.step
                        ));
                    }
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
                lines.push(format!(
                    "deploy: release {}",
                    if s.release_matches(&r.node, &r.opened.network) {
                        format!("{} in place", r.node.version)
                    } else {
                        format!("{} installed", r.node.version)
                    }
                ));
                lines.push(format!(
                    "deploy: snapshots {}",
                    if s.snapshot_done {
                        "in place"
                    } else {
                        "fetched"
                    }
                ));
                lines.push(format!(
                    "deploy: consensus key {}",
                    if s.credential {
                        "in place"
                    } else {
                        "put in place from 1Password"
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
                        "fenced and restarted through the original authority"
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

/// Runs `erpc r --chain arc destroy`.
pub(crate) fn destroy(args: &Args, json_out: bool) -> Outcome {
    if args.forget || args.purge_data {
        return Outcome::Usage("Arc original inventory, key and data history must be retained; --forget and --purge-data are not supported".into());
    }
    let say = Say { quiet: json_out };
    let result = (|| -> Result<_, CliError> {
        let opened = open(&args.network, None, &say)?;
        let node = find(&opened.nodes, &args.name, &args.network)?.clone();
        let session = Session::open(&target(&node, &args.login)?).map_err(|e| e.to_string())?;
        say.line("plan       stop and durably retire original Arc services; preserve identity, data and filtering");
        go_ahead(args.yes, "nothing was changed")?;
        crate::chains::arc::authority::invoke(
            &session,
            &node,
            &opened.network,
            "destroy",
            json!({"layer":"both"}),
        )?;
        let recorded = opened
            .store
            .update_rpc_node(&RpcNode {
                last_result: "retired; original data and custody retained".into(),
                ..node.clone()
            })
            .is_ok();
        Ok((node, recorded))
    })();
    match result {
        Err(error) => Outcome::from(error),
        Ok((node, recorded)) => done(
            format!(
                "{} is retired and fenced at boot. Original identity and chain data remain. Inventory receipt: {}.",
                node.name,
                if recorded {
                    "saved"
                } else {
                    "not saved; reload inventory before retrying"
                }
            ),
            json_out,
            &json!({"retired":true,"name":node.name,"data_preserved":true,"key_preserved":true,"inventory_recorded":recorded}),
        ),
    }
}
