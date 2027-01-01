// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn material(node: &MonadNode) -> Result<SecretString, String> {
    let reference =
        OpRef::parse(&node.keys_ref).map_err(|_| "invalid original native key reference")?;
    let secret = crate::node::credentials::read_concealed(&common::op_runner()?, &reference)?;
    if secret.expose_secret().len() > 32768 {
        return Err("native identity bundle exceeds 32 KiB".into());
    }
    let parsed: NativeBundle = serde_json::from_str(secret.expose_secret())
        .map_err(|_| "invalid concealed native key bundle")?;
    if parsed.schema != 1
        || parsed.secp.public_key != node.contract.secp
        || parsed.bls.public_key != node.contract.bls
        || [parsed.secp.keystore_base64, parsed.bls.keystore_base64]
            .iter()
            .any(|v| v.expose_secret().is_empty() || v.expose_secret().len() > 8192)
    {
        return Err("original native identity bundle differs from reserved public keys".into());
    }
    Ok(secret)
}

pub(super) fn import(
    session: &Session,
    node: &MonadNode,
    secret: &SecretString,
    intent: &str,
    restore: bool,
) -> Result<Value, String> {
    let mut public = request(
        node,
        if restore {
            "restore-identity"
        } else {
            "import-identity"
        },
    );
    public["intent"] = json!(intent);
    let public = public.to_string();
    let encoded = SecretString::from(format!(
        "{},\"identity\":{}}}",
        public
            .strip_suffix('}')
            .ok_or("invalid public import request")?,
        secret.expose_secret()
    ));
    let output = session
        .run(
            &RemoteCommand::Monad(HostCommand::Control),
            Some(encoded.expose_secret().as_bytes()),
        )
        .map_err(|_| "native identity import/restore refused; no replacement key was generated")?;
    serde_json::from_slice(&output.stdout).map_err(|_| "invalid public identity response".into())
}

pub(super) fn build_monad_init_node(
    (name, network, role): (&str, &str, &str),
    existing: Option<MonadNode>,
    c: &Value,
    args: &ArgMatches,
) -> Result<MonadNode, String> {
    if let Some(old) = existing {
        for (field, stored) in [
            ("host", old.address.as_str()),
            ("device-partuuid", old.contract.partuuid.as_str()),
            ("public-ip", old.contract.public_ip.as_str()),
            ("secp-public-key", old.contract.secp.as_str()),
            ("bls-public-key", old.contract.bls.as_str()),
            ("keys-ref", old.keys_ref.as_str()),
            ("beneficiary", old.contract.beneficiary.as_str()),
            ("auth-address", old.contract.auth_address.as_str()),
        ] {
            if one(args, field).is_some_and(|v| v != stored) {
                return Err("init cannot replace immutable host/device/identity fields".into());
            }
        }
        return Ok(old);
    }
    if !flag(args, "exclusive-identity") {
        return Err("initial reservation requires --exclusive-identity for dedicated unhosted consensus keys; financial keys stay external".into());
    }
    let value = |key| {
        one(args, key)
            .map(str::to_owned)
            .ok_or_else(|| format!("init requires --{key}"))
    };
    let zero = format!("0x{}", "0".repeat(40));
    Ok(MonadNode {
        id: None,
        item_version: 0,
        name: name.into(),
        address: value("host")?,
        ssh_user: one(args, "user").unwrap_or("ubuntu").into(),
        ssh_port: args.get_one::<u16>("port").copied().unwrap_or(22),
        host_key: String::new(),
        contract: Contract {
            owner: new_intent()?,
            network: network.into(),
            role: role.into(),
            partuuid: value("device-partuuid")?,
            public_ip: value("public-ip")?,
            name_record_sequence: *args
                .get_one::<u64>("name-record-sequence")
                .ok_or("init requires explicit --name-record-sequence")?,
            secp: value("secp-public-key")?,
            bls: value("bls-public-key")?,
            beneficiary: if role == "validator" {
                value("beneficiary")?
            } else {
                zero.clone()
            },
            auth_address: if role == "validator" {
                value("auth-address")?
            } else {
                zero
            },
        },
        keys_ref: value("keys-ref")?,
        version: c["version"].as_str().ok_or("invalid catalog")?.into(),
        consensus_commit: c["consensus_commit"]
            .as_str()
            .ok_or("invalid catalog")?
            .into(),
        execution_commit: c["execution_commit"]
            .as_str()
            .ok_or("invalid catalog")?
            .into(),
        rpc_allow: vec![],
        management_allow: vec![],
        monitoring_allow: vec![],
        last_run: String::new(),
        last_result: String::new(),
    })
}

pub(super) fn init(
    network: &str,
    role: &str,
    args: &ArgMatches,
    say: &Say,
) -> Result<Value, String> {
    let (store, vault) = open(network, args)?;
    let name = one(args, "name").ok_or("init requires --name")?;
    erpc_chain::inventory::check_name(name).map_err(|e| e.to_string())?;
    let existing = store
        .monad_nodes(role)
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|n| n.name == name);
    let c = catalog()?;
    let mut node = build_monad_init_node((name, network, role), existing.clone(), &c, args)?;
    node.contract.validate()?;
    OpRef::parse(&node.keys_ref).map_err(|_| "use an identifier-only concealed key reference")?;
    settings(&mut node, args)?;
    erpc_ssh::config::check_host(&node.address).map_err(|e| e.to_string())?;
    let key = common::host_key(
        &node.address,
        node.ssh_port,
        existing.as_ref().map(|n| n.host_key.as_str()),
        one(args, "fingerprint"),
        say,
    )?;
    node.host_key = key.to_openssh();
    let target = target(&node, args)?;
    let session = Session::open(&target).map_err(|e| e.to_string())?;
    session
        .run(
            &RemoteCommand::Monad(HostCommand::Probe),
            Some(json!({"contract":node.contract}).to_string().as_bytes()),
        )
        .map_err(
            |_| "remote ownership mismatch or unowned artifacts; no inventory reservation made",
        )?;
    let f = facts(&session)?;
    say.line("Reserve the dedicated Monad host and specified raw partition, install the authenticated native package and persistent permissions. Initializing TrieDB requires a separate deploy --initialize-device.");
    common::go_ahead(flag(args, "yes"), "Monad host unchanged").map_err(|e| e.to_string())?;
    drop(material(&node)?);
    let vars = inventory(&node, &f, &new_intent()?, true, false)?;
    play(&session, &target, &vars, "preflight", say)?;
    node = if existing.is_some() {
        store.update_monad_node(&node)
    } else {
        store.add_monad_node(&node)
    }
    .map_err(|e| e.to_string())?;
    let (run, _) = play(&session, &target, &vars, "prepare", say)?;
    node.last_run = run.as_str().into();
    node.last_result = "initialized; device not initialized".into();
    store.update_monad_node(&node).map_err(|e| e.to_string())?;
    common::save_vault(network, &vault)?;
    Ok(
        json!({"name":node.name,"network":network,"role":role,"state":"initialized","version":node.version,"raw_device_written":false}),
    )
}
