// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn render_status(
    node: &RpcNode,
    network: &str,
    s: &Status,
    problems: &[String],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} ({network}, {}, {}{})",
        node.name,
        node.rpc_type,
        node.address,
        if node.debug_api {
            ", debug and trace"
        } else {
            ""
        }
    );
    let _ = writeln!(
        out,
        "  execution  {:<10} restarts {}  since {}  memory {}",
        s.execution,
        s.restarts_execution,
        s.since_execution,
        mb(s.mem_execution)
    );
    let _ = writeln!(
        out,
        "  consensus  {:<10} restarts {}  memory {}",
        s.consensus,
        s.restarts_consensus,
        mb(s.mem_consensus)
    );
    let _ = writeln!(
        out,
        "  release    {} (pinned {})",
        if s.running.is_empty() {
            "-"
        } else {
            &s.running
        },
        node.version
    );
    let _ = writeln!(
        out,
        "  head       {}  public {}  behind {}  syncing {}",
        s.head.map_or_else(|| "-".to_owned(), |h| h.to_string()),
        s.public_head
            .map_or_else(|| "-".to_owned(), |h| h.to_string()),
        s.lag().map_or_else(|| "-".to_owned(), |l| l.to_string()),
        s.syncing
    );
    let _ = writeln!(
        out,
        "  data       {} used, {} free",
        crate::node::host::gb(s.data_used_kb.unwrap_or(0)),
        crate::node::host::gb(s.data_free_kb.unwrap_or(0))
    );
    let _ = writeln!(
        out,
        "  firewall   {}{}  key {}",
        if s.firewall_table {
            "loaded"
        } else {
            "not loaded"
        },
        if s.firewall_armed {
            " (unconfirmed)"
        } else {
            ""
        },
        if s.credential { "in place" } else { "missing" }
    );
    if problems.is_empty() {
        let _ = write!(
            out,
            "{}",
            if s.public_head.is_some() {
                "ok"
            } else {
                "local checks passed; network catch-up unknown (public reference unavailable)"
            }
        );
    } else {
        let _ = write!(out, "problems: {}", problems.join("; "));
    }
    out
}

pub(super) fn status_json(node: &RpcNode, network: &str, s: &Status, problems: &[String]) -> Value {
    json!({
        "network": network,
        "name": node.name,
        "type": node.rpc_type,
        "debug_api": node.debug_api,
        "execution": s.execution,
        "consensus": s.consensus,
        "running": s.running,
        "running_commit": s.running_commit,
        "ready": s.readiness(problems),
        "catchup": if s.public_head.is_none() { "unknown" } else if s.lag().is_some_and(|lag| lag <= CAUGHT_UP_BLOCKS) { "within_reference_threshold" } else { "behind" },
        "pinned": node.version,
        "chain_id": s.chain_id,
        "head": s.head,
        "head_hash": s.head_hash,
        "head_timestamp": s.head_timestamp,
        "observed_unix": s.observed_unix,
        "genesis_hash": s.genesis_hash,
        "public_head": s.public_head,
        "behind": s.lag(),
        "syncing": s.syncing,
        "data_used_kb": s.data_used_kb,
        "data_free_kb": s.data_free_kb,
        "firewall_loaded": s.firewall_table,
        "firewall_unconfirmed": s.firewall_armed,
        "firewall_startup_revoked": s.firewall_revoked,
        "key_in_place": s.credential,
        "problems": problems,
    })
}

/// Runs `erpc r --chain arc status`.
pub(crate) fn status(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: true };
    let result = (|| {
        let opened = open(&args.network, None, &say)?;
        let node = find(&opened.nodes, &args.name, &args.network)?.clone();
        let session = Session::open(&target(&node, &args.login)?).map_err(|e| e.to_string())?;
        let s = read_status(&session, &node, &opened.network)?;
        let problems = s.problems(&node, opened.network.chain_id);
        Ok::<_, String>((node, s, problems))
    })();
    match result {
        Err(e) => Outcome::Failed(e),
        Ok((node, s, problems)) => {
            if json_out {
                crate::print_json(&status_json(&node, &args.network, &s, &problems));
                return if s.readiness(&problems) == Some(true) {
                    Outcome::Done(String::new())
                } else {
                    Outcome::Problems(String::new())
                };
            }
            let text = render_status(&node, &args.network, &s, &problems);
            if s.readiness(&problems) == Some(true) {
                Outcome::Done(text)
            } else {
                Outcome::Problems(text)
            }
        }
    }
}

pub(super) fn journal_output(
    json_out: bool,
    stream: impl FnOnce(&mut dyn FnMut(Stream, &str)) -> Result<(), String>,
    mut stdout: impl FnMut(&str),
    mut stderr: impl FnMut(&str),
) -> Result<(), String> {
    stream(&mut |stream, line| {
        if json_out {
            stdout(&json!({"journal":line}).to_string());
        } else {
            match stream {
                Stream::Stdout => stdout(line),
                Stream::Stderr => stderr(line),
            }
        }
    })
}

/// Runs `erpc r --chain arc logs`.
pub(crate) fn logs(args: &Args, layer: &str, lines: u32, follow: bool, json_out: bool) -> Outcome {
    let say = Say { quiet: true };
    let Some(layer) = Layer::parse(layer) else {
        return Outcome::Usage(format!(
            "--layer {layer} is not execution, consensus or both"
        ));
    };
    let result = (|| {
        let opened = open(&args.network, None, &say)?;
        let node = find(&opened.nodes, &args.name, &args.network)?.clone();
        let session = Session::open(&target(&node, &args.login)?).map_err(|e| e.to_string())?;
        journal_output(
            json_out,
            |sink| {
                session
                    .stream(
                        &RemoteCommand::ArcLogs {
                            layer,
                            lines,
                            follow,
                        },
                        sink,
                    )
                    .map_err(|e| e.to_string())
            },
            crate::print_line,
            crate::cli::interrupt::say,
        )
    })();
    match result {
        Ok(()) => {
            if json_out {
                crate::print_json(&json!({"logs":"complete"}));
            }
            Outcome::Done(String::new())
        }
        Err(e) => Outcome::Failed(e),
    }
}

/// Report an applied service operation without weakening full-node readiness.
pub(super) fn started_result(
    node: &RpcNode,
    args: &Args,
    state: &Status,
    chain_id: u64,
    operation: (Action, Layer),
    json_out: bool,
    mut emit: impl FnMut(&Value),
) -> Outcome {
    let (action, layer) = operation;
    let action = match action {
        Action::Start => "start",
        Action::Restart => "restart",
        Action::Stop => "stop",
    };
    let layer = match layer {
        Layer::Execution => "execution",
        Layer::Consensus => "consensus",
        Layer::Both => "both",
    };
    let problems = state.problems(node, chain_id);
    let ready = state.readiness(&problems);
    let message = if json_out {
        let mut report = status_json(node, &args.network, state, &problems);
        report["operation"] = json!({"action":action,"layer":layer,"startup_requested":true,
            "native_started": if layer == "execution" && action == "start" {state.execution_authority} else {state.original_authority}});
        emit(&report);
        String::new()
    } else {
        format!(
            "Requested {action} for {layer}; native readiness follows.\n{}",
            render_status(node, &args.network, state, &problems)
        )
    };
    if ready == Some(true) {
        Outcome::Done(message)
    } else {
        Outcome::Problems(message)
    }
}
