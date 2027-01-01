// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, Args, CliError, EthRpc, Layer, Outcome, RemoteCommand, Say, Session, Status, Stream,
    find, go_ahead, json, open, read_status, render_status, status_json, target,
};

pub(super) fn report(
    node: &EthRpc,
    network: &str,
    s: &Status,
    problems: &[String],
    json_out: bool,
) -> Outcome {
    if json_out {
        crate::print_json(&status_json(node, network, s, problems));
        return if problems.is_empty() {
            Outcome::Done(String::new())
        } else {
            Outcome::Problems(String::new())
        };
    }
    let text = render_status(node, network, s, problems);
    if problems.is_empty() {
        Outcome::Done(text)
    } else {
        Outcome::Problems(text)
    }
}

/// Runs `erpc r --chain eth status`.
pub(crate) fn status(args: &Args, json_out: bool) -> Outcome {
    let say = Say { quiet: true };
    let result = (|| {
        let opened = open(&args.network, None, &say)?;
        let node = find(&opened.nodes, &args.name, &args.network)?.clone();
        let session = Session::open(&target(&node, &args.login)?).map_err(|e| e.to_string())?;
        let s = read_status(&session, &node, &args.network)?;
        let problems = s.problems(&node, opened.network.chain_id);
        Ok::<_, String>((node, s, problems))
    })();
    match result {
        Err(e) => Outcome::Failed(e),
        Ok((node, s, problems)) => report(&node, &args.network, &s, &problems, json_out),
    }
}

pub(super) fn journal_line(stream: Stream, line: &str, json_out: bool) -> (bool, String) {
    let stdout = matches!(stream, Stream::Stdout);
    if json_out {
        (
            true,
            json!({"stream":if stdout{"stdout"}else{"stderr"},"line":line}).to_string(),
        )
    } else {
        (stdout, line.to_owned())
    }
}

/// Runs `erpc r --chain eth logs`.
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
        crate::chains::eth::authority::invoke(
            &session,
            &node,
            &args.network,
            "public-status",
            json!({}),
        )?;
        session
            .stream(
                &RemoteCommand::EthLogs {
                    layer,
                    lines,
                    follow,
                },
                &mut |stream, line| {
                    let (stdout, text) = journal_line(stream, line, json_out);
                    if stdout {
                        crate::print_line(&text);
                    } else {
                        eprintln!("{text}");
                    }
                },
            )
            .map_err(|e| e.to_string())
    })();
    match result {
        Ok(()) => Outcome::Done(String::new()),
        Err(e) => Outcome::Failed(e),
    }
}

/// The problems a start or restart of `layer` answers for: a layer just
/// started has not caught up yet, and starting Reth alone leaves
/// Lighthouse as it was.
pub(super) fn after_start(problems: Vec<String>, layer: Layer) -> Vec<String> {
    problems
        .into_iter()
        .filter(|p| !p.contains("behind") && !p.contains("beacon API"))
        .filter(|p| layer != Layer::Execution || !p.starts_with("lighthouse "))
        .collect()
}

/// Runs `erpc r --chain eth start|stop|restart`, then reads the node's state.
pub(crate) fn service(
    args: &Args,
    action: Action,
    layer: &str,
    yes: bool,
    json_out: bool,
) -> Outcome {
    let say = Say { quiet: json_out };
    let Some(layer) = Layer::parse(layer) else {
        return Outcome::Usage(format!(
            "--layer {layer} is not execution, consensus or both"
        ));
    };
    let verb = match action {
        Action::Start => "start",
        Action::Stop => "stop",
        Action::Restart => "restart",
    };
    let result = (|| {
        let opened = open(&args.network, None, &say)?;
        let node = find(&opened.nodes, &args.name, &args.network)?.clone();
        let session = Session::open(&target(&node, &args.login)?).map_err(|e| e.to_string())?;
        if action != Action::Start {
            say.line(&format!(
                "plan       {verb} {} of {} on {}; RPC clients lose the node while it is down",
                match layer {
                    Layer::Execution => "Reth (and Lighthouse, which needs it)",
                    Layer::Consensus => "Lighthouse",
                    Layer::Both => "both layers",
                },
                node.name,
                args.network
            ));
            go_ahead(yes, "nothing was changed")?;
        }
        say.line(&format!("service    {verb}…"));
        crate::chains::eth::authority::invoke(
            &session,
            &node,
            &args.network,
            verb,
            json!({"layer":match layer{Layer::Both=>"both",Layer::Execution=>"execution",Layer::Consensus=>"consensus"}}),
        )?;
        let s = read_status(&session, &node, &args.network)?;
        Ok::<_, CliError>((node, s, opened.network.chain_id))
    })();
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, s, _)) if action == Action::Stop => {
            if json_out {
                crate::print_json(
                    &json!({ "name": node.name, "reth": s.execution, "lighthouse": s.consensus }),
                );
                return Outcome::Done(String::new());
            }
            Outcome::Done(format!(
                "{}: reth {}, lighthouse {}. Startup remains fenced until an explicit `erpc r --chain eth start`.",
                node.name, s.execution, s.consensus
            ))
        }
        Ok((node, s, chain_id)) => {
            let problems = after_start(s.problems(&node, chain_id), layer);
            report(&node, &args.network, &s, &problems, json_out)
        }
    }
}
