// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::send_cmd::rpc_url;
use super::{
    Already, CliError, Code, Dir, Keeping, Kept, Keypair, Outcome, Report, SecretRef, StoreFlag,
    edit, failed, json, key_cautions, load, rewrite, secrets,
};

/// Keeps `keypair` in the store and names it in erpc.toml's `[wallet]`.
pub(super) fn keep(
    dir: &Dir,
    store: Option<StoreFlag>,
    vault: Option<&str>,
    keypair: &Keypair,
) -> Result<Keeping, CliError> {
    let (path, m) = load(dir)?;
    if let Some(wallet) = m.wallet {
        return Ok(Keeping::Already(Already {
            app: m.name,
            pubkey: wallet.pubkey,
            source: wallet.source,
        }));
    }
    let store = secrets::choose(store, vault).map_err(failed)?;
    let pubkey = keypair.pubkey();
    let source = secrets::put_key(&store, &m.name, keypair).map_err(failed)?;
    rewrite(&path, |text| edit::set_wallet(text, &source, &pubkey))
        .map_err(|e| e.hint(t!("worker_keys.kept.by_hand", source, pubkey)))?;
    Ok(Keeping::Kept(Kept {
        warning: key_cautions(&m, &store),
        app: m.name,
        pubkey,
        source,
        store,
    }))
}

/// `erpc worker key show`: the public key and where the key is kept.
pub(crate) fn show(json: bool, dir: &Dir) -> Outcome {
    let (_, m) = match load(dir) {
        Ok(found) => found,
        Err(e) => return e.into(),
    };
    let Some(wallet) = m.wallet else {
        return failed(t!("worker_keys.show.no_wallet", app = m.name))
            .hint(t!("worker_keys.show.new_hint", dir_scope = dir.scope()))
            .mark("🔑")
            .into();
    };
    // A key in the keystore is a file on the machine that kept it: where,
    // and whether this is that machine. Asks for no passphrase.
    let in_keystore = match &wallet.source {
        SecretRef::Keystore { service, account } => {
            let found = crate::worker::keystore::file_of(service, account)
                .and_then(|file| Ok((file, crate::worker::keystore::has(service, account)?)));
            match found {
                Ok(found) => Some(found),
                Err(e) => return failed(e).into(),
            }
        }
        SecretRef::OnePassword(_) | SecretRef::Keychain { .. } => None,
    };
    if json {
        let mut body = json!({ "pubkey": wallet.pubkey, "source": wallet.source });
        if let Some((file, here)) = &in_keystore {
            body["keystore"] = json!({ "file": file, "here": here });
        }
        crate::print_json(&body);
        return Outcome::Done(String::new());
    }
    let mut report = Report::new()
        .marked(
            "🔑",
            format!(
                "{}  {}",
                m.name,
                wallet
                    .pubkey
                    .unwrap_or_else(|| t!("worker_keys.show.no_pubkey"))
            ),
        )
        .detail(t!("worker_keys.show.kept_at", source = wallet.source));
    match in_keystore.map(|(file, here)| (crate::cli::ui::tidy(&file), here)) {
        Some((file, true)) => report = report.detail(t!("worker_keys.show.keystore_file", file)),
        Some((file, false)) => {
            report = report.warning(t!("worker_keys.show.keystore_missing", file));
        }
        None => {}
    }
    Outcome::Done(report.text())
}

/// `erpc worker key balance`: the key's SOL, from the app's own RPC
/// setting, or `--rpc`.
pub(crate) async fn balance(json: bool, dir: &Dir, rpc_flag: Option<&str>) -> Outcome {
    let (_, m) = match load(dir) {
        Ok(found) => found,
        Err(e) => return e.into(),
    };
    let Some(pubkey) = m.wallet.as_ref().and_then(|w| w.pubkey.clone()) else {
        return failed(t!("worker_keys.balance.no_pubkey", app = m.name)).into();
    };
    let url = match rpc_url(&m, rpc_flag) {
        Ok(url) => url,
        Err(e) => return e.into(),
    };
    let answer = rpc(&url, "getBalance", json!([pubkey]))
        .await
        .and_then(|v| {
            v["result"]["value"]
                .as_u64()
                .ok_or_else(|| t!("worker_keys.balance.no_balance", status = 200))
        });
    let lamports = match answer {
        Ok(lamports) => lamports,
        Err(e) => {
            return CliError::new(Code::Network, t!("worker_keys.balance.failed", error = e))
                .into();
        }
    };
    #[allow(
        clippy::cast_precision_loss,
        reason = "a balance shown, not computed with"
    )]
    let sol = lamports as f64 / 1e9;
    if json {
        crate::print_json(&json!({ "pubkey": pubkey, "lamports": lamports, "sol": sol }));
        return Outcome::Done(String::new());
    }
    Outcome::Done(
        Report::new()
            .marked("💰", format!("{pubkey}  {sol:.9} SOL"))
            .text(),
    )
}

/// Why a JSON-RPC call gave no result. The two are told apart because
/// they say different things about a request that changes something: a
/// node that refused it did not do it, and anything else may have.
#[derive(Debug)]
pub(super) enum RpcFailure {
    /// The RPC node refused the request itself ([`PREFLIGHT_REFUSALS`]).
    Refused(String),
    /// No answer that settles it: a timeout, a connection that dropped, a
    /// body that is not JSON, or a JSON-RPC error that is not a node's
    /// refusal (a gateway's, a proxy's).
    NoAnswer(String),
}

impl RpcFailure {
    pub(super) fn into_message(self) -> String {
        match self {
            Self::Refused(m) | Self::NoAnswer(m) => m,
        }
    }
}

/// One JSON-RPC call to `url`, the whole answer back.
pub(super) async fn rpc_call(
    url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, RpcFailure> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let response = reqwest::Client::new()
        .post(url)
        .json(&body)
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| RpcFailure::NoAnswer(e.without_url().to_string()))?;
    let status = response.status();
    let value: serde_json::Value = response.json().await.map_err(|e| {
        RpcFailure::NoAnswer(t!(
            "worker_keys.balance.not_json_rpc",
            status,
            error = e.without_url()
        ))
    })?;
    if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
        let message = error["message"].as_str().unwrap_or("").to_owned();
        let message = if message.is_empty() {
            error.to_string()
        } else {
            message
        };
        return Err(match error["code"].as_i64() {
            Some(code) if PREFLIGHT_REFUSALS.contains(&code) => RpcFailure::Refused(message),
            // Any other error may come from something between here and the
            // validator, after the transaction went on: a gateway's
            // timeout, a proxy's. It says nothing about the transaction.
            _ => RpcFailure::NoAnswer(message),
        });
    }
    Ok(value)
}

/// The JSON-RPC errors an RPC node answers with when its own check of the
/// transaction refused it before sending it on. -32002: the preflight
/// simulation failed (a blockhash it does not know, too little SOL, a
/// signature that does not verify). -32003 is the code agave defines for a
/// signature that does not verify; its current `sendTransaction` reports
/// that as -32002 instead, and the code is kept for nodes that use it.
/// Only these say nothing was sent.
pub(super) const PREFLIGHT_REFUSALS: [i64; 2] = [-32_002, -32_003];

/// As [`rpc_call`], for a read: why it failed is only something to show.
pub(super) async fn rpc(
    url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    rpc_call(url, method, params)
        .await
        .map_err(RpcFailure::into_message)
}

/// The lamports of one SOL.
pub(super) const LAMPORTS_PER_SOL: f64 = 1e9;

/// Lamports as SOL, for a person to read.
#[allow(
    clippy::cast_precision_loss,
    reason = "an amount shown, not computed with"
)]
pub(super) fn in_sol(lamports: u64) -> String {
    format!("{:.9}", lamports as f64 / LAMPORTS_PER_SOL)
}

/// How a sent transfer is waited for: how often the RPC is asked, and for
/// how long before the signature is handed over to be checked by hand. A
/// blockhash lasts 150 blocks, about a minute, so the wait outlasts it and
/// most transfers end as landed or as expired, not as unknown.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pace {
    pub(super) every: std::time::Duration,
    pub(super) at_most: std::time::Duration,
}

pub(super) const PACE: Pace = Pace {
    every: std::time::Duration::from_millis(1500),
    at_most: std::time::Duration::from_secs(120),
};

/// Where a signed transfer handed to the RPC ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Delivery {
    /// On the chain, confirmed.
    Confirmed,
    /// On the chain, and failed there, with the chain's reason.
    Failed(String),
    /// The RPC node refused the send before sending it on: nothing went.
    Refused(String),
    /// Its blockhash is past and the chain has no trace of it: it did not
    /// land and no longer can.
    Expired,
    /// Not seen landing, and not known to be unable to.
    Unknown,
}

/// What the chain says of `signature`, when it says anything.
pub(super) async fn landed(url: &str, signature: &str) -> Option<Delivery> {
    let status = rpc(url, "getSignatureStatuses", json!([[signature]]))
        .await
        .ok()?;
    let row = &status["result"]["value"][0];
    if row.is_null() {
        return None;
    }
    if !row["err"].is_null() {
        return Some(Delivery::Failed(row["err"].to_string()));
    }
    matches!(
        row["confirmationStatus"].as_str(),
        Some("confirmed" | "finalized")
    )
    .then_some(Delivery::Confirmed)
}
