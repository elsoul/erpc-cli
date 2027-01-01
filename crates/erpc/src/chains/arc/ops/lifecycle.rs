// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Action, Args, CliError, Layer, Outcome, Say, Session, find, go_ahead, json, open, read_status,
    started_result, target,
};

/// Runs `erpc r --chain arc start|stop|restart`, then reads the node's state.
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
                    Layer::Execution =>
                        "the execution layer (and the consensus layer, which needs it)",
                    Layer::Consensus => "the consensus layer",
                    Layer::Both => "both layers",
                },
                node.name,
                args.network
            ));
            go_ahead(yes, "nothing was changed")?;
        }
        say.line(&format!("service    {verb}…"));
        crate::chains::arc::authority::invoke(
            &session,
            &node,
            &opened.network,
            verb,
            json!({"layer":match layer{Layer::Both=>"both",Layer::Execution=>"execution",Layer::Consensus=>"consensus"}}),
        )?;
        let s = read_status(&session, &node, &opened.network)?;
        Ok::<_, CliError>((node, s, opened.network.chain_id))
    })();
    match result {
        Err(e) => Outcome::from(e),
        Ok((node, s, _)) if action == Action::Stop => {
            let text = format!(
                "{}: execution {}, consensus {}. The selected layers remain fenced at boot until an explicit start or deployment.",
                node.name, s.execution, s.consensus
            );
            if json_out {
                crate::print_json(
                    &json!({ "name": node.name, "execution": s.execution, "consensus": s.consensus }),
                );
                return Outcome::Done(String::new());
            }
            Outcome::Done(text)
        }
        Ok((node, s, chain_id)) => started_result(
            &node,
            args,
            &s,
            chain_id,
            (action, layer),
            json_out,
            crate::print_json,
        ),
    }
}
