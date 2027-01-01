// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, DeploymentOperations, HostDeployment, Network, Node, Outcome, Say, Session, Value,
    authorize_deploy, common, control, deploy, find, host_check, init, json, logs, management, one,
    open, owned, play, reviewed, run_deployment, target, variables, yes,
};

impl DeploymentOperations for HostDeployment<'_> {
    fn is_validator(&self) -> bool {
        self.node.is_validator()
    }
    fn restore(&mut self) -> Result<(), String> {
        crate::chains::kaia::signer::restore(self.session, self.node, self.network).map(|_| ())
    }
    fn configure(&mut self, verb: &str, args: &ArgMatches) -> Result<(), String> {
        let facts = crate::node::host::facts(self.session)?;
        host_check(&facts)?;
        if verb == "update" {
            let wanted = one(args, "version").ok_or("update requires --version")?;
            let qualified = self.network.qualify(wanted)?;
            let numbers = |value: &str| {
                value
                    .split('.')
                    .map(str::parse::<u16>)
                    .collect::<Result<Vec<_>, _>>()
            };
            if numbers(wanted).map_err(|_| "invalid wanted version")?
                < numbers(&self.node.version).map_err(|_| "invalid current version")?
            {
                return Err("Kaia database downgrades are refused".into());
            }
            self.node.version = wanted.into();
            self.node.commit = qualified["commit"]
                .as_str()
                .ok_or("missing source pin")?
                .into();
            self.node.image = erpc_chain_kaia::release::IMAGE.into();
        }
        reviewed(self.node, self.network)?;
        crate::chains::kaia::signer::configure(self.node, args)?;
        self.node.management_allow = management(args, &self.node.management_allow)?;
        owned::save(self.store, self.node).map_err(|e| e.to_string())?;
        self.variables = Some(variables(self.node, self.network, &facts)?);
        Ok(())
    }
    fn authorize_and_prepare(&mut self) -> Result<(), String> {
        let mut vars = self
            .variables
            .take()
            .ok_or("deployment configuration unavailable")?;
        let intent = authorize_deploy(self.session, self.node, self.network)?;
        vars["kaia_request"]["intent"] = json!(intent);
        vars["kaia_prepare_action"] = json!("begin-install");
        let inventory = json!({"all":{"hosts":{self.node.name.clone():vars}}}).to_string();
        // The carried controller fences/stops the old owner before replacing code.
        play(
            self.session,
            self.target,
            &inventory,
            "node/prepare.yml",
            self.say,
        )?;
        self.inventory = Some(inventory);
        Ok(())
    }
    fn deploy(&mut self) -> Result<(), String> {
        let inventory = self
            .inventory
            .as_deref()
            .ok_or("deployment preparation unavailable")?;
        self.node.last_run = deploy(
            self.session,
            self.target,
            self.node,
            self.network,
            inventory,
            self.say,
        )?;
        Ok(())
    }
    fn finish(&mut self, verb: &str) -> Result<Value, String> {
        self.node.last_result = format!("{verb} complete; synchronization observed separately");
        owned::save(self.store, self.node).map_err(|e| e.to_string())?;
        control(self.session, self.node, self.network, "status")
    }
}

pub(super) fn operation(
    verb: &str,
    network: Network,
    args: &ArgMatches,
    say: &Say,
    json_out: bool,
    validator: bool,
) -> Result<Value, String> {
    if verb == "init" {
        return init(network, args, say, validator);
    }
    let (store, _) = open(network, args)?;
    if verb == "list" {
        return Ok(
            json!({"nodes":owned::list(&store,validator).map_err(|e|e.to_string())?.iter().map(Node::public).collect::<Result<Vec<_>,_>>()?}),
        );
    }
    let mut node = find(&store, args, validator)?;
    if verb == "plan" {
        let wanted = one(args, "version").unwrap_or(&node.version);
        network.qualify(wanted)?;
        let initial_free = network.initial_capacity(&node.storage, &node.snapshot)?;
        return Ok(
            json!({"name":node.name,"family":"kaia","network":network.name(),"change":one(args,"change").unwrap_or("deploy"),"current_version":node.version,"version":wanted,"storage":node.storage,"snapshot":node.snapshot,"initial_free_bytes_before_allocated_data":initial_free,"rpc":"loopback HTTP/WS","validator":validator,"destroy_preserves_data":true,"financial_transactions":"external tools only","registration":crate::chains::kaia::signer::registration(&node)}),
        );
    }
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let before = control(&session, &node, network, "status")?;
    if verb == "status" {
        return Ok(before);
    }
    if verb == "logs" {
        return logs(&session, args, json_out);
    }
    if before["phase"] == "installing" && !["deploy", "stop", "destroy"].contains(&verb) {
        return Err("resume deploy at the stored target before another operation".into());
    }
    common::go_ahead(yes(args), "no Kaia host changed").map_err(|e| e.to_string())?;
    match verb {
        "deploy" | "update" | "update-config" => run_deployment(
            verb,
            args,
            &mut HostDeployment {
                store: &store,
                node: &mut node,
                session: &session,
                target: &target,
                network,
                say,
                variables: None,
                inventory: None,
            },
        ),
        "start" | "stop" | "restart" | "destroy" => {
            let result = control(&session, &node, network, verb)?;
            node.last_result = format!("{verb} complete; data retained");
            owned::save(&store, &mut node).map_err(|e| e.to_string())?;
            Ok(result)
        }
        _ => Err("unsupported Kaia operation".into()),
    }
}

pub(crate) fn report_status(
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    crate::node::report::status(result, "/ready", json_out, output)
}

pub(crate) fn run(
    verb: &str,
    args: &ArgMatches,
    network: Option<&str>,
    json_out: bool,
    validator: bool,
) -> Outcome {
    let Some(network) = network.and_then(Network::parse) else {
        return Outcome::Usage("Kaia requires an explicit mainnet or kairos network".into());
    };
    let say = Say { quiet: json_out };
    let result = operation(verb, network, args, &say, json_out, validator);
    if verb == "status" {
        return report_status(result, json_out, &mut crate::print_line);
    }
    match result {
        Ok(value) => {
            if json_out {
                if verb == "logs" {
                    crate::print_line(&value.to_string());
                } else {
                    crate::print_json(&value);
                }
            } else {
                say.line(&serde_json::to_string_pretty(&value).unwrap_or_default());
            }
            Outcome::Done(String::new())
        }
        Err(error) => Outcome::Failed(error),
    }
}
