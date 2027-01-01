// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn plan(node: Option<&Publisher>, args: &ArgMatches) -> Result<Value, String> {
    let catalog = aqa::catalog()?;
    let mut value = json!({"profile":"hyperliquid-aqa","version":catalog["version"],"source_commit":catalog["source_commit"],
        "archive_sha256":catalog["artifact"]["sha256"],"signed_at":catalog["artifact"]["signed_at"],
        "approval_and_revocation":"external wallet or official SDK","agent_authority":"general API-agent trading authority; not vote scoped",
        "vote_eligibility":"not established by agent approval","accepted_vote":null,"signed":false,"submitted":false});
    if let Some(node) = node {
        value["publisher"] = public(node);
        match shared::one(args, "step").unwrap_or("deploy") {
            "approve-agent" => {
                value["external_approval"] = json!({"master":node.contract.identity.agent_master,
                "action_fields":{"type":"approveAgent","hyperliquidChain":if node.contract.network==Network::Mainnet{"Mainnet"}else{"Testnet"},
                                 "agentAddress":node.contract.identity.agent,"agentName":node.contract.identity.agent_name},
                "operator_supplies":"fresh nonce, signing-chain domain and signature using the external master; this is not a broadcastable transaction"});
            }
            "revoke-agent" => {
                value["external_revocation"] = json!({"master":node.contract.identity.agent_master,"agent":node.contract.identity.agent,
                "name":node.contract.identity.agent_name,"instructions":"Stop this publisher, then revoke or replace the named approval using the official external wallet or SDK. Do not reapprove a pruned agent key."});
            }
            _ => {}
        }
    }
    Ok(value)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicEvent {
    pub(super) sequence: u64,
    pub(super) time: u64,
    pub(super) action: String,
    pub(super) ok: bool,
}

pub(super) fn logs(
    session: &Session,
    node: &Publisher,
    args: &ArgMatches,
    json_out: bool,
    say: &Say,
) -> Result<Value, String> {
    let mut invalid = false;
    session
        .stream(
            &RemoteCommand::HyperliquidAqa(HostCommand::Logs {
                owner: Owner::new(&node.contract.owner)?,
                lines: args.get_one::<u32>("lines").copied().unwrap_or(100),
                follow: shared::flag(args, "follow"),
            }),
            &mut |stream, line| {
                if !matches!(stream, erpc_ssh::Stream::Stdout) {
                    return;
                }
                let parsed = serde_json::from_str::<PublicEvent>(line);
                if let Ok(event) = parsed {
                    if event.sequence == 0
                        || ![
                            "initialize",
                            "import-agent",
                            "authorize",
                            "prepare",
                            "configure",
                            "activate",
                            "start",
                            "stop",
                            "restart",
                            "destroy",
                            "recover-preparation",
                            "observe",
                            "firewall-apply",
                            "firewall-confirm",
                        ]
                        .contains(&event.action.as_str())
                    {
                        invalid = true;
                        return;
                    }
                    if let Ok(text) = serde_json::to_string(&event) {
                        if json_out {
                            crate::print_line(&text);
                        } else {
                            say.line(&text);
                        }
                    }
                } else {
                    invalid = true;
                }
            },
        )
        .map_err(|_| "publisher lifecycle journal could not be read")?;
    if invalid {
        return Err("publisher returned an invalid public lifecycle event".into());
    }
    Ok(json!({"journal":"complete","native_diagnostics_forwarded":false}))
}

pub(super) fn stop_with_carried_fallback(
    session: &Session,
    target: &Target,
    node: &Publisher,
    verb: &str,
    say: &Say,
) -> Result<Value, String> {
    let request = json!({"action":verb,"contract":node.contract});
    if let Ok(value) = control(session, &request) {
        return Ok(value);
    }
    // The sealed recovery bundle contains public scope only, never an agent key.
    let vars=json!({"all":{"hosts":{node.name.clone():{"ansible_connection":"local","aqa_loader":aqa::carried_loader(),"aqa_request":request}}}}).to_string();
    play(session, target, &vars, "control", say)?;
    Ok(
        json!({"publisher_stopped":true,"retired":verb=="destroy","custody_preserved":true,"carried_recovery":true}),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeployStage {
    Recover,
    Authorize,
    Prepare,
    Firewall,
    Confirm,
    Activate,
}

pub(super) fn deployment_sequence(
    mut step: impl FnMut(DeployStage) -> Result<(), String>,
    recover: bool,
) -> Result<(), String> {
    if recover {
        step(DeployStage::Recover)?;
    }
    for stage in [
        DeployStage::Authorize,
        DeployStage::Prepare,
        DeployStage::Firewall,
        DeployStage::Confirm,
        DeployStage::Activate,
    ] {
        step(stage)?;
    }
    Ok(())
}

pub(super) fn remote_deploy(
    node: &Publisher,
    session: &Session,
    target: &Target,
    recover: bool,
    say: &Say,
) -> Result<erpc_ssh::RunId, String> {
    let facts = facts(session)?;
    let intent = shared::nonce()?;
    let vars = inventory(node, &facts, &request(node, "prepare", Some(&intent))?)?;
    let mut confirmation = None;
    let mut fresh = None;
    let mut completed = None;
    deployment_sequence(
        |stage| {
            match stage {
                DeployStage::Recover => {
                    let recovery = inventory(
                        node,
                        &facts,
                        &json!({"action":"recover-preparation","contract":node.contract}),
                    )?;
                    play(session, target, &recovery, "recovery", say)?;
                }
                DeployStage::Authorize => {
                    control(session, &request(node, "authorize", Some(&intent))?)?;
                }
                DeployStage::Prepare => {
                    play(session, target, &vars, "prepare", say)?;
                }
                DeployStage::Firewall => {
                    confirmation = Some(play(session, target, &vars, "firewall", say)?);
                }
                DeployStage::Confirm => {
                    let (run, sha) = confirmation
                        .as_ref()
                        .ok_or("publisher firewall receipt missing")?;
                    let connection = Session::open(target).map_err(
                        |_| "fresh publisher SSH confirmation failed; rollback remains armed",
                    )?;
                    control(
                        &connection,
                        &json!({"action":"firewall-confirm","contract":node.contract,"intent":intent,"run":run.as_str(),"bundle":sha}),
                    )?;
                    fresh = Some(connection);
                }
                DeployStage::Activate => {
                    let (run, sha) = confirmation
                        .as_ref()
                        .ok_or("publisher firewall receipt missing")?;
                    let confirmed = erpc_ops::firewall_inventory(&vars, run, sha)?;
                    completed = Some(
                        play(
                            fresh
                                .as_ref()
                                .ok_or("fresh publisher confirmation missing")?,
                            target,
                            &confirmed,
                            "activate",
                            say,
                        )?
                        .0,
                    );
                }
            }
            Ok(())
        },
        recover,
    )?;
    completed.ok_or_else(|| "publisher activation did not complete".into())
}

pub(super) fn deploy(
    node: &mut Publisher,
    session: &Session,
    target: &Target,
    verb: &str,
    args: &ArgMatches,
    say: &Say,
) -> Result<Value, String> {
    let catalog = aqa::catalog()?;
    let version = catalog["version"]
        .as_str()
        .ok_or("invalid publisher version")?;
    let sha = catalog["artifact"]["sha256"]
        .as_str()
        .ok_or("invalid publisher archive")?;
    let signed_at = catalog["artifact"]["signed_at"]
        .as_u64()
        .ok_or("invalid publisher signature time")?;
    if signed_at < node.signed_at || (node.version == version && node.archive_sha256 != sha) {
        return Err("publisher rollback or same-version substitution is refused".into());
    }
    if verb == "update" {
        if required(args, "version")? != version {
            return Err("version is not qualified by this CLI".into());
        }
    } else if node.version != version || node.archive_sha256 != sha {
        return Err(
            "publisher qualification changed; inspect plan and select update explicitly".into(),
        );
    }
    let run = remote_deploy(
        node,
        session,
        target,
        shared::flag(args, "recover-preparation"),
        say,
    )?;
    node.version = version.into();
    node.archive_sha256 = sha.into();
    node.signed_at = signed_at;
    node.last_run = run.as_str().into();
    node.last_result = "publisher started; external vote acceptance not established".into();
    Ok(
        json!({"publisher":public(node),"publisher_started":true,"accepted_vote":null,"vote_eligibility":"not established by agent approval"}),
    )
}
