// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn play(
    session: &Session,
    target: &Target,
    inventory: &str,
    phase: &str,
    say: &Say,
) -> Result<(erpc_ssh::RunId, String), String> {
    if ![
        "preflight",
        "initialize",
        "prepare",
        "firewall",
        "activate",
        "recovery",
        "control",
    ]
    .contains(&phase)
    {
        return Err("unknown AQA phase".into());
    }
    let mut bundle = erpc_ops::bundle::Bundle::new();
    for name in erpc_chain_hyperliquid::files()
        .into_iter()
        .filter(|name| name.starts_with("aqa/") || name.starts_with("ansible/aqa/"))
    {
        bundle
            .add(
                name,
                erpc_chain_hyperliquid::file(name)
                    .ok_or("compiled AQA resource missing")?
                    .to_vec(),
            )
            .map_err(|e| e.to_string())?;
    }
    bundle
        .add("rpc-firewall.py", erpc_ops::RPC_FIREWALL.to_vec())
        .map_err(|e| e.to_string())?;
    bundle
        .add("inventory.yml", inventory.as_bytes().to_vec())
        .map_err(|e| e.to_string())?;
    let archive = bundle.finish().map_err(|e| e.to_string())?;
    let run = erpc_ops::run::start(session, &archive, &format!("ansible/aqa/{phase}.yml"))
        .map_err(|e| e.to_string())?;
    let result = common::follow(
        target,
        &run,
        "Repair the original host condition and retry the same publisher target; custody is retained",
        say,
    )?;
    if !result.ok() {
        return Err(format!(
            "AQA {phase} failed in {}; original custody is retained",
            run.as_str()
        ));
    }
    Ok((run, archive.sha256))
}

pub(super) fn material(reference: &str) -> Result<AgentMaterial, String> {
    let reference = OpRef::parse(reference)
        .map_err(|_| "identifier-only concealed agent reference required")?;
    AgentMaterial::parse(crate::node::credentials::read_concealed(
        &common::op_runner()?,
        &reference,
    )?)
    .map_err(str::to_owned)
}

#[derive(Serialize)]
pub(super) struct PrivateImport<'a> {
    pub(super) action: &'static str,
    pub(super) contract: &'a Contract,
    pub(super) original: &'a str,
    pub(super) restore: bool,
    pub(super) unhosted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CustodyResult {
    pub(super) custody: String,
    pub(super) restored: bool,
    #[serde(default)]
    pub(super) journal_recorded: Option<bool>,
}

pub(super) fn import_agent(
    session: &Session,
    node: &Publisher,
    key: &AgentMaterial,
    restore: bool,
    exclusive: bool,
) -> Result<Value, String> {
    let expected = &node.contract.identity;
    if key
        .identity(
            &expected.validator,
            &expected.consensus_signer,
            &expected.agent_master,
            &expected.agent_name,
        )
        .map_err(str::to_owned)?
        != *expected
    {
        return Err("concealed agent differs from the immutable original public identity".into());
    }
    let value = PrivateImport {
        action: "import-agent",
        contract: &node.contract,
        original: key.original().expose_secret(),
        restore,
        unhosted: exclusive,
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(8192));
    serde_json::to_writer(&mut *bytes, &value)
        .map_err(|_| "cannot encode concealed original agent transport")?;
    let response = session
        .run(
            &RemoteCommand::HyperliquidAqa(HostCommand::Control),
            Some(bytes.as_slice()),
        )
        .map_err(|_| "original AQA custody import refused; inspect retained host state")?;
    let stdout = Zeroizing::new(response.stdout);
    let _stderr = Zeroizing::new(response.stderr);
    let result: CustodyResult =
        serde_json::from_slice(&stdout).map_err(|_| "invalid public original-agent receipt")?;
    if result.custody != "original" || result.restored != restore {
        return Err("unexpected original-agent import outcome".into());
    }
    Ok(
        json!({"custody":"original","restored":result.restored,"started":false,"journal_recorded":result.journal_recorded.unwrap_or(true)}),
    )
}

pub(super) fn public(node: &Publisher) -> Value {
    json!({"name":node.name,"network":node.contract.network.name(),"profile":"hyperliquid-aqa","host":node.address,
        "identity":node.contract.identity,"version":node.version,"archive_sha256":node.archive_sha256,
        "management_allow":node.management_allow,"last_run":node.last_run,"last_result":node.last_result})
}

pub(super) fn initial_record(
    network: Network,
    args: &ArgMatches,
    name: &str,
    previous: Option<&Publisher>,
    key: &AgentMaterial,
    reference: &str,
) -> Result<Publisher, String> {
    let catalog = aqa::catalog()?;
    let pin = &catalog["artifact"];
    let node = if let Some(old) = previous {
        for (flag, stored) in [
            ("host", old.address.as_str()),
            ("user", old.ssh_user.as_str()),
            ("agent-key-ref", old.agent_key_ref.as_str()),
            (
                "validator-address",
                old.contract.identity.validator.as_str(),
            ),
            (
                "consensus-signer",
                old.contract.identity.consensus_signer.as_str(),
            ),
            ("agent-master", old.contract.identity.agent_master.as_str()),
            ("agent-name", old.contract.identity.agent_name.as_str()),
        ] {
            if shared::one(args, flag).is_some_and(|value| value != stored) {
                return Err("original publisher host and agent authority cannot change".into());
            }
        }
        if args
            .get_one::<u16>("port")
            .is_some_and(|port| *port != old.ssh_port)
        {
            return Err("original publisher SSH port cannot change".into());
        }
        old.clone()
    } else {
        Publisher {
            id: None,
            item_version: 0,
            name: name.into(),
            address: required(args, "host")?.into(),
            ssh_user: shared::one(args, "user").unwrap_or("ubuntu").into(),
            ssh_port: args.get_one::<u16>("port").copied().unwrap_or(22),
            host_key: String::new(),
            contract: Contract {
                schema: 1,
                profile: "hyperliquid-aqa".into(),
                owner: shared::nonce()?,
                network,
                host_binding: String::new(),
                identity: key
                    .identity(
                        required(args, "validator-address")?,
                        required(args, "consensus-signer")?,
                        required(args, "agent-master")?,
                        required(args, "agent-name")?,
                    )
                    .map_err(str::to_owned)?,
            },
            agent_key_ref: reference.into(),
            version: catalog["version"]
                .as_str()
                .ok_or("invalid publisher version")?
                .into(),
            archive_sha256: pin["sha256"]
                .as_str()
                .ok_or("invalid publisher archive")?
                .into(),
            signed_at: pin["signed_at"]
                .as_u64()
                .ok_or("invalid publisher signature time")?,
            management_allow: vec![],
            last_run: String::new(),
            last_result: String::new(),
        }
    };
    Ok(node)
}

pub(super) fn init(network: Network, args: &ArgMatches, say: &Say) -> Result<Value, String> {
    let name = required(args, "name")?;
    let (store, vault) = shared::open(network, args)?;
    let previous = store
        .hyperliquid_publishers()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name);
    if previous.is_none() && !shared::flag(args, "agent-exclusive") {
        return Err(
            "initial AQA custody requires --agent-exclusive for a fresh dedicated agent".into(),
        );
    }
    let reference = previous.as_ref().map_or_else(
        || required(args, "agent-key-ref"),
        |n| Ok(n.agent_key_ref.as_str()),
    )?;
    let key = material(reference)?;
    let mut node = initial_record(network, args, name, previous.as_ref(), &key, reference)?;
    let identity = &node.contract.identity;
    if key
        .identity(
            &identity.validator,
            &identity.consensus_signer,
            &identity.agent_master,
            &identity.agent_name,
        )
        .map_err(str::to_owned)?
        != *identity
    {
        return Err("selected agent field no longer holds the original key".into());
    }
    settings(&mut node, args)?;
    erpc_ssh::config::check_host(&node.address).map_err(|e| e.to_string())?;
    node.host_key = common::host_key(
        &node.address,
        node.ssh_port,
        previous.as_ref().map(|n| n.host_key.as_str()),
        shared::one(args, "fingerprint"),
        say,
    )?
    .to_openssh();
    let binding = aqa::host_binding(&node.address, &node.ssh_user, node.ssh_port, &node.host_key);
    if previous.is_some() && binding != node.contract.host_binding {
        return Err("original pinned publisher connection changed".into());
    }
    node.contract.host_binding = binding;
    node.contract.validate()?;
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    let facts = facts(&session)?;
    common::go_ahead(shared::flag(args, "yes"), "AQA host unchanged").map_err(|e| e.to_string())?;
    let vars = inventory(&node, &facts, &request(&node, "preflight", None)?)?;
    play(&session, &target, &vars, "preflight", say)?;
    node = if previous.is_some() {
        store.update_hyperliquid_publisher(&node)
    } else {
        store.add_hyperliquid_publisher(&node)
    }
    .map_err(|e| e.to_string())?;
    let (run, _) = play(&session, &target, &vars, "initialize", say)?;
    let imported = import_agent(&session, &node, &key, false, true)?;
    node.last_run = run.as_str().into();
    node.last_result = "initialized; original agent encrypted; publishing not started".into();
    store
        .update_hyperliquid_publisher(&node)
        .map_err(|e| e.to_string())?;
    common::save_vault(network.name(), &vault)?;
    Ok(json!({"publisher":public(&node),"custody":imported,"started":false,"approval":"external"}))
}
