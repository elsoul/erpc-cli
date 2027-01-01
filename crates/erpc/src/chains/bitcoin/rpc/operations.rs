// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, Network, Outcome, RemoteCommand, Say, Session, Value, authenticated, change,
    control, find, init, json, one, open, readiness, target,
};

pub(super) fn emit_log(
    json_out: bool,
    line: &str,
    mut stdout: impl FnMut(&str),
    mut stderr: impl FnMut(&str),
) {
    if json_out {
        stdout(&json!({"type":"log","chain":"bitcoin","line":line}).to_string());
    } else {
        stderr(line);
    }
}

pub(super) async fn operation(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    say: &Say,
) -> Result<Value, String> {
    if verb == "init" {
        return init(network, args, say).await;
    }
    let (store, _) = open(network, args)?;
    if verb == "list" {
        return Ok(json!({"nodes":store.bitcoin_rpcs().map_err(|e|e.to_string())?}));
    }
    let mut node = find(&store, args)?;
    if verb == "plan" {
        let change = one(args, "change").unwrap_or("deploy");
        let candidate = if change == "update" {
            Some(
                authenticated(
                    &node,
                    Some(one(args, "version").ok_or("plan --change update requires --version")?),
                )
                .await?,
            )
        } else {
            None
        };
        return Ok(
            json!({"name":node.name,"network":network.name(),"change":change,"version":candidate.as_ref().map_or(node.version.as_str(),|r|r.pin.version.as_str()),"storage":node.storage,"prune_mib":node.prune_mib,"rpc":"loopback with local cookie; wallet disabled","automatic_database_rollback":false,"destroy_preserves_data":true}),
        );
    }
    if ["status", "logs"].contains(&verb) {
        let target = target(&node, args)?;
        let session = Session::open(&target).map_err(|e| e.to_string())?;
        let response = control(&session, &node, network, "status")?;
        if verb == "logs" {
            let logs = Say { quiet: false };
            session
                .stream(
                    &RemoteCommand::BitcoinLogs {
                        lines: args.get_one::<u32>("lines").copied().unwrap_or(100),
                        follow: args.get_flag("follow"),
                    },
                    &mut |_, line| {
                        emit_log(say.quiet, line, crate::print_line, |text| logs.line(text));
                    },
                )
                .map_err(|e| e.to_string())?;
            return Ok(json!({"logs":"complete"}));
        }
        return readiness(network, &node, response);
    }
    change(verb, network, args, &mut node, &store, say).await
}

pub(crate) fn report_status(
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    crate::node::report::status(result, "/readiness/ready", json_out, output)
}

pub(crate) async fn run(
    verb: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
) -> Outcome {
    let Some(network) = network.and_then(Network::parse) else {
        return Outcome::Usage(
            "Bitcoin operations require --network mainnet, testnet4, signet or regtest".into(),
        );
    };
    let say = Say { quiet: json_out };
    let result = operation(verb, network, args, &say).await;
    if verb == "status" {
        return report_status(result, json_out, &mut crate::print_line);
    }
    match result {
        Ok(value) => {
            if json_out {
                crate::print_json(&value);
            } else {
                say.line(&serde_json::to_string_pretty(&value).unwrap_or_default());
            }
            Outcome::Done(String::new())
        }
        Err(error) => Outcome::Failed(error),
    }
}
