// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ArgMatches, EthValidator, ExposeSecret, OpCli, Path, RemoteCommand, SecretString, Session,
    Store, Value, common, connect, contract, envelope, find, flag, input_file, json, one, owner,
    path, send, send_secret, validator,
};

pub(super) fn import(
    node: &mut EthValidator,
    sub: &ArgMatches,
    network: validator::Network,
    session: &Session,
    store: &Store<OpCli>,
) -> Result<Value, String> {
    let key = input_file(path(sub, "keystore")?, true)?;
    let password = input_file(path(sub, "password-file")?, true)?;
    let history = input_file(path(sub, "slashing-history")?, true)?;
    let key_doc: Value =
        serde_json::from_str(key.expose_secret()).map_err(|_| "invalid encrypted keystore JSON")?;
    let pubkey = validator::keystore(&key_doc)?;
    let history_doc: Value =
        serde_json::from_str(history.expose_secret()).map_err(|_| "invalid history JSON")?;
    validator::history(&history_doc, network, &pubkey, true)?;
    if store
        .eth_validators()
        .map_err(|e| e.to_string())?
        .iter()
        .any(|v| v.node.id != node.node.id && v.pubkey == pubkey)
    {
        return Err("this key already belongs to a managed validator; use migrate".into());
    }
    // Public scope/readiness proof precedes any private bytes sent to the host.
    // A failed cross-network initialization must not receive the signer secret.
    let authority = send(
        session,
        node,
        network.name,
        &json!({"owner":owner(node)?,"action":"key-authority","pubkey":pubkey,"new_key":true}),
    )?;
    if authority["authorized"] != true || authority["pubkey"] != pubkey {
        return Err(
            "original validator host did not authorize this exact public key import".into(),
        );
    }
    common::go_ahead(flag(sub, "yes"), "no key imported").map_err(|e| e.to_string())?;
    // JSON encoding only; password is never placed in argv, env, inventory or a run bundle.
    let pass = SecretString::from(
        serde_json::to_string(password.expose_secret().trim_end_matches(['\r', '\n']))
            .map_err(|_| "cannot encode password")?,
    );
    let request = SecretString::from(format!(
        "{{\"owner\":\"{}\",\"action\":\"import\",\"new_key\":true,\"material\":{{\"keystore\":{},\"password\":{},\"history\":{}}}}}",
        owner(node)?,
        key.expose_secret(),
        pass.expose_secret(),
        history.expose_secret()
    ));
    let request = envelope(node, network.name, &request)?;
    transact_import(
        node,
        &pubkey,
        |candidate| {
            store
                .update_eth_validator(candidate)
                .map_err(|e| e.to_string())
        },
        || send_secret(session, &request),
    )
}

/// Reserve only an empty owner. Existing custody is never rewritten before the
/// remote host accepts the exact retry; a rejected import leaves it unchanged.
pub(super) fn transact_import(
    node: &mut EthValidator,
    pubkey: &str,
    mut persist: impl FnMut(&EthValidator) -> Result<EthValidator, String>,
    remote: impl FnOnce() -> Result<Value, String>,
) -> Result<Value, String> {
    if (!node.pubkey.is_empty() && node.pubkey != pubkey)
        || !matches!(node.state.as_str(), "prepared" | "importing" | "imported")
    {
        return Err("this validator owner cannot import a different or fenced key".into());
    }
    if node.pubkey.is_empty() {
        let mut reserved = node.clone();
        pubkey.clone_into(&mut reserved.pubkey);
        reserved.state = "importing".into();
        *node = persist(&reserved)?;
    }
    let result = remote()?;
    let mut complete = node.clone();
    complete.state = "imported".into();
    *node = persist(&complete)?;
    Ok(result)
}

pub(super) fn migrate(
    node: &mut EthValidator,
    network: &str,
    sub: &ArgMatches,
    session: &Session,
    store: &Store<OpCli>,
) -> Result<Value, String> {
    let destination = one(sub, "to").ok_or("migrate requires --to")?;
    let mut to = find(
        &store.eth_validators().map_err(|e| e.to_string())?,
        destination,
    )?;
    if owner(node)? == owner(&to)? {
        return Err("migration needs a different owned host".into());
    }
    let (_, target_session) = connect(&to, sub)?;
    let target_state = send(
        &target_session,
        &to,
        network,
        &json!({"owner":owner(&to)?,"action":"status"}),
    )?;
    if !["prepared", "importing", "imported"]
        .contains(&target_state["state"].as_str().unwrap_or_default())
    {
        return Err("destination cannot accept a migration".into());
    }
    if target_state["pubkey"]
        .as_str()
        .is_some_and(|key| !key.is_empty() && key != node.pubkey)
    {
        return Err("destination already owns another validator key".into());
    }
    let authority = send(
        &target_session,
        &to,
        network,
        &json!({"owner":owner(&to)?,"action":"key-authority","pubkey":node.pubkey,"source_owner":owner(node)?}),
    )?;
    if authority["authorized"] != true || authority["pubkey"] != node.pubkey {
        return Err(
            "original destination did not authorize this exact managed signer transfer".into(),
        );
    }
    common::go_ahead(flag(sub, "yes"), "no signer moved").map_err(|e| e.to_string())?;
    let request = SecretString::from(
        json!({"owner":owner(node)?,"action":"fence-export","destination":owner(&to)?}).to_string(),
    );
    let request = envelope(node, network, &request)?;
    let exported = session
        .run(
            &RemoteCommand::EthValidatorControl,
            Some(request.expose_secret().as_bytes()),
        )
        .map_err(|e| e.to_string())?;
    let bytes = zeroize::Zeroizing::new(exported.stdout);
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("private validator migration response exceeds its bound".into());
    }
    let material = std::str::from_utf8(&bytes).map_err(|_| "invalid migration response")?;
    // Source is already persistently fenced and shutdown was confirmed before any target import.
    node.state = "fenced".into();
    *node = store
        .update_eth_validator(node)
        .map_err(|e| e.to_string())?;
    let request = SecretString::from(format!(
        "{{\"owner\":\"{}\",\"action\":\"import\",\"source_owner\":\"{}\",\"material\":{}}}",
        owner(&to)?,
        owner(node)?,
        material
    ));
    let request = envelope(&to, network, &request)?;
    let result = transact_import(
        &mut to,
        &node.pubkey,
        |candidate| {
            store
                .update_eth_validator(candidate)
                .map_err(|e| e.to_string())
        },
        || send_secret(&target_session, &request),
    )?;

    Ok(
        json!({"source_fenced":true,"destination":destination,"import":result,"signing_started":false}),
    )
}

pub(super) fn write_backup(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(
        |_| "backup output must be a new file in an existing operator-controlled directory",
    )?;
    file.write_all(bytes).and_then(|()|file.sync_all()).map_err(|_|"encrypted backup write is incomplete; preserve it and retry with a new output name")?;
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent).and_then(|file|file.sync_all()).map_err(|_|"encrypted backup directory persistence failed; preserve the output and verify storage")?;
    }
    Ok(())
}

pub(super) fn backup(
    node: &EthValidator,
    network: &str,
    sub: &ArgMatches,
    session: &Session,
) -> Result<Value, String> {
    common::go_ahead(flag(sub, "yes"), "no encrypted backup written").map_err(|e| e.to_string())?;
    let request = envelope(
        node,
        network,
        &SecretString::from(json!({"owner":owner(node)?,"action":"custody-backup"}).to_string()),
    )?;
    let output = session
        .run(
            &RemoteCommand::EthValidatorControl,
            Some(request.expose_secret().as_bytes()),
        )
        .map_err(|e| e.to_string())?;
    let bytes = zeroize::Zeroizing::new(output.stdout);
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err("original encrypted backup exceeds its bound".into());
    }
    let metadata: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid original encrypted backup response")?;
    if metadata.as_object().is_none_or(|v| v.len() != 4)
        || metadata["schema"] != 1
        || metadata["contract"] != json!(contract(node, network)?)
        || metadata["pubkey"] != node.pubkey
        || metadata["ciphertext"].as_str().is_none_or(|value| {
            value.is_empty()
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        })
    {
        return Err("encrypted backup does not match the original managed signer".into());
    }
    write_backup(path(sub, "output")?, &bytes)?;
    Ok(
        json!({"encrypted_backup_saved":true,"plaintext_exported":false,"slashing_history_included":false,
        "recovery":"Requires this same original host authority and its existing systemd host encryption key; no signing-history reset"}),
    )
}

pub(super) fn restore_backup(
    node: &EthValidator,
    network: &str,
    sub: &ArgMatches,
    session: &Session,
) -> Result<Value, String> {
    let raw = input_file(path(sub, "backup")?, true)?;
    if raw.expose_secret().len() > 1024 * 1024 {
        return Err("encrypted backup exceeds its bound".into());
    }
    common::go_ahead(flag(sub, "yes"), "no original custody restored")
        .map_err(|e| e.to_string())?;
    let request = SecretString::from(format!(
        "{{\"owner\":\"{}\",\"action\":\"custody-restore\",\"backup\":{}}}",
        owner(node)?,
        raw.expose_secret()
    ));
    send_secret(session, &envelope(node, network, &request)?)
}

pub(super) fn deposit_review(
    sub: &ArgMatches,
    network: validator::Network,
    node: &EthValidator,
    session: &Session,
) -> Result<Value, String> {
    let raw = input_file(path(sub, "deposit-data")?, false)?;
    let data: Value =
        serde_json::from_str(raw.expose_secret()).map_err(|_| "invalid deposit JSON")?;
    let review = erpc_chain_eth::deposit::review(
        &data,
        network,
        &node.pubkey,
        one(sub, "withdrawal-address").ok_or("missing withdrawal address")?,
    )?;
    let status = send(
        session,
        node,
        network.name,
        &json!({"owner":owner(node)?,"action":"status"}),
    )?;
    if status["ready"] != true
        || status["activation"] != "not_in_beacon_state"
        || status["pubkey"] != review.pubkey
    {
        return Err("deposit review requires a synced matching key absent from beacon state; pending deposits outside state must be checked in the official launchpad".into());
    }
    Ok(
        json!({"network":network.name,"pubkey":review.pubkey,"withdrawal_address":review.withdrawal_address,"amount_gwei":review.amount_gwei,"chain_id":network.chain_id,"deposit_data_root":data[0]["deposit_data_root"],"ssz_and_bls_valid":true,"transaction_submitted":false,"next":"Review pending deposit transactions and submit through the official network staking launchpad; do not repeat a pending deposit"}),
    )
}
