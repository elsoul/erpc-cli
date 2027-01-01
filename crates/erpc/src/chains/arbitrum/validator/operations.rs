// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, OpRef, Outcome, Phase, RemoteCommand, Say, Session, Target, Validator, Value,
    bundle, carried, common, control, flag, host_check, initialize, intent, json, management, one,
    open, owned_target, play, request, stage_upstreams, stage_wallet, validator,
};

pub(super) fn deployment_order(
    desired: Phase,
    stage_wallet: impl FnOnce() -> Result<(), String>,
    prepare: impl FnOnce() -> Result<(), String>,
    upstreams: impl FnOnce() -> Result<(), String>,
    finish: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    upstreams()?;
    if desired == Phase::Active {
        stage_wallet()?;
    }
    prepare()?;
    finish()
}

pub(super) fn desired_phase(current: Phase, args: &ArgMatches) -> Result<Phase, String> {
    let wanted = if flag(args, "activate-signer") {
        Phase::Active
    } else {
        current
    };
    if flag(args, "restore-custody") && wanted != Phase::Active {
        return Err("custody restore requires the original active signer mode".into());
    }
    Ok(wanted)
}

pub(super) fn deploy(
    session: &Session,
    target: &Target,
    node: &Validator,
    args: &ArgMatches,
    vault: &str,
    say: &Say,
) -> Result<String, String> {
    let facts = crate::node::host::facts(session)?;
    host_check(&facts)?;
    let token = intent()?;
    let inventory = bundle::deploy_inventory(node, &facts, &token)?;
    deployment_order(
        node.desired,
        || stage_wallet(session, target, node, vault, &token, args, say),
        || {
            play(
                session,
                target,
                &inventory,
                "validator/ansible/prepare.yml",
                say,
            )
            .map(|_| ())
        },
        || stage_upstreams(session, target, node, &token, say),
        || {
            let (prepared, digest) = play(
                session,
                target,
                &inventory,
                "validator/ansible/firewall.yml",
                say,
            )?;
            let fresh = Session::open(target).map_err(|e| e.to_string())?;
            let mut confirm = request(node, "firewall-confirm")?;
            confirm["intent"] = json!(token);
            confirm["operation"] = json!(prepared.as_str());
            confirm["bundle"] = json!(digest);
            control(&fresh, &confirm)?;
            let confirmed = erpc_ops::firewall_inventory(&inventory, &prepared, &digest)?;
            let (run, _) = play(
                session,
                target,
                &confirmed,
                "validator/ansible/deploy.yml",
                say,
            )?;
            Ok(run.as_str().into())
        },
    )
}

pub(super) fn logs(session: &Session, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    session
        .stream(
            &RemoteCommand::NitroLogs {
                robinhood: false,
                lines: args.get_one::<u32>("lines").copied().unwrap_or(100),
                follow: flag(args, "follow"),
            },
            &mut |_, line| {
                if say.quiet {
                    crate::print_line(&json!({"journal":line}).to_string());
                } else {
                    say.line(line);
                }
            },
        )
        .map_err(|_| "validator journal stream failed")?;
    Ok(json!({"logs":"complete"}))
}

pub(super) fn upgrade_volume_authority(args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let original = crate::chains::arbitrum::volume::read(
        args.get_one::<std::path::PathBuf>("original-root-volume-record")
            .map(std::path::PathBuf::as_path),
    )?;
    let (store, _) = open(args)?;
    let name = one(args, "name").ok_or("original volume upgrade requires --name")?;
    let node = store
        .arbitrum_validators()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|node| node.name == name)
        .ok_or("original validator is not initialized")?;
    let query = crate::chains::arbitrum::volume::request(
        &node.contract().map_err(|e| e.to_string())?,
        &original,
    )?;
    common::go_ahead(flag(args, "yes"), "no original validator changed")
        .map_err(|e| e.to_string())?;
    let target = owned_target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    // Always use the exact sealed carried source. No wallet read, inventory
    // rewrite, native activation or deployment follows this stopped upgrade.
    carried(&session, &target, name, &query, say)
}

pub(super) fn operation(verb: &str, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    if verb == "init" && flag(args, "upgrade-volume-authority") {
        return upgrade_volume_authority(args, say);
    }
    if verb == "init" {
        return initialize(args, say);
    }
    let (store, vault) = open(args)?;
    let nodes = store.arbitrum_validators().map_err(|e| e.to_string())?;
    if verb == "list" {
        return Ok(json!({"validators":nodes}));
    }
    let name = one(args, "name").ok_or("validator operation requires --name")?;
    let mut node = nodes
        .into_iter()
        .find(|v| v.name == name)
        .ok_or("original validator is not initialized")?;
    if let Some(version) = one(args, "version")
        && version != validator::VERSION
    {
        return Err("version is outside the reviewed assertion-validator catalog".into());
    }
    if verb == "plan" {
        return Ok(
            json!({"name":node.name,"network":"mainnet","role":"assertion-validator","phase":node.desired,"change":one(args,"change").unwrap_or("deploy"),"version":validator::VERSION,"commit":validator::COMMIT,"helpers_sha256":bundle::helpers()?,"financial_registration":"external funding, wrap and allowance; explicit active mode uses original native assertion signer","data_and_history_preserved":true}),
        );
    }
    let target = owned_target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    if verb == "logs" {
        let owner = request(&node, "metadata")?;
        if control(&session, &owner).is_err() {
            carried(&session, &target, name, &owner, say)?;
        }
        return logs(&session, args, say);
    }
    let action = match verb {
        "prepare-registration" => "registration-prepare",
        "validate-registration" => "registration-validate",
        "registration-status" => "registration-status",
        value => value,
    };
    if [
        "status",
        "registration-prepare",
        "registration-validate",
        "registration-status",
    ]
    .contains(&action)
    {
        return carried(&session, &target, name, &request(&node, action)?, say);
    }
    common::go_ahead(flag(args, "yes"), "no original validator changed")
        .map_err(|e| e.to_string())?;
    if ["stop", "destroy", "start", "restart"].contains(&verb) {
        let query = request(&node, verb)?;
        let result = match control(&session, &query) {
            Ok(value) => value,
            Err(_) => carried(&session, &target, name, &query, say)?,
        };
        node.last_result = format!("{verb} requested; readiness observed separately");
        store
            .update_arbitrum_validator(&node)
            .map_err(|e| e.to_string())?;
        return Ok(result);
    }
    if !["deploy", "update", "update-config"].contains(&verb) {
        return Err("unsupported assertion-validator operation".into());
    }
    node.desired = desired_phase(node.desired, args)?;
    if let Some(reference) = one(args, "l1-upstreams") {
        OpRef::parse(reference).map_err(|_| "invalid parent credential reference")?;
        node.upstreams_ref = reference.into();
    }
    node.management_allow = management(args, &node.management_allow)?;
    node = store
        .update_arbitrum_validator(&node)
        .map_err(|e| e.to_string())?;
    node.last_run = deploy(&session, &target, &node, args, &vault, say)?;
    node.last_result = format!("{verb} submitted; readiness observed separately");
    store
        .update_arbitrum_validator(&node)
        .map_err(|e| e.to_string())?;
    control(&session, &request(&node, "status")?)
}

pub(crate) fn report_status(
    result: Result<Value, String>,
    json_out: bool,
    output: &mut dyn FnMut(&str),
) -> Outcome {
    crate::node::report::status(result, "/validator_ready", json_out, output)
}

pub(crate) fn run(verb: &str, args: &ArgMatches, network: Option<&str>, json_out: bool) -> Outcome {
    if network != Some("mainnet") {
        return Outcome::Usage("assertion validators support explicit Arbitrum One mainnet only; Nova, Sepolia and Robinhood admission are not implemented".into());
    }
    if verb != "list"
        && one(args, "name").is_none_or(|name| erpc_chain::inventory::check_name(name).is_err())
    {
        return Outcome::Usage(
            "Arbitrum validator operation requires a valid --name before inventory access".into(),
        );
    }
    let say = Say { quiet: json_out };
    let result = operation(verb, args, &say);
    if verb == "status" {
        return report_status(result, json_out, &mut crate::print_line);
    }
    match result {
        Ok(value) => {
            if json_out {
                crate::print_line(&value.to_string());
            } else {
                say.line(&serde_json::to_string_pretty(&value).unwrap_or_default());
            }
            Outcome::Done(String::new())
        }
        Err(error) => Outcome::Failed(error),
    }
}
