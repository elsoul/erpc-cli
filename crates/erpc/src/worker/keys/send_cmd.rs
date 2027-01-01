// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::balance_rpc::{
    Delivery, LAMPORTS_PER_SOL, PACE, Pace, RpcFailure, in_sol, landed, rpc, rpc_call,
};
use super::{
    CliError, Code, Dir, Manifest, Outcome, Report, Zeroizing, failed, json, load, secrets,
};

/// Sends the signed transfer `tx` and follows it to its end.
///
/// `signature` is the transfer's own, taken from `tx` and not from the
/// RPC's answer, so there is something to follow whatever the RPC answers.
/// Only an RPC node's own refusal ([`PREFLIGHT_REFUSALS`]) means nothing was
/// sent. A send that
/// got no answer may have gone out, and saying it had not would have the
/// person send again, under a new blockhash and so as a second transfer:
/// that send is followed like any other, until it lands or until
/// `last_valid_block_height` is past and it no longer can.
pub(super) async fn deliver(
    url: &str,
    tx: &[u8],
    signature: &str,
    last_valid_block_height: Option<u64>,
    pace: Pace,
) -> Delivery {
    use base64::Engine as _;
    let sent = rpc_call(
        url,
        "sendTransaction",
        json!([
            base64::engine::general_purpose::STANDARD.encode(tx),
            { "encoding": "base64", "preflightCommitment": "confirmed" }
        ]),
    )
    .await;
    match sent {
        Err(RpcFailure::Refused(error)) => return Delivery::Refused(error),
        Err(RpcFailure::NoAnswer(error)) => {
            crate::cli::interrupt::say(&t!("worker_keys.send.may_have_gone", signature, error));
        }
        Ok(_) => {}
    }
    let started = std::time::Instant::now();
    while started.elapsed() < pace.at_most {
        tokio::time::sleep(pace.every).await;
        if let Some(end) = landed(url, signature).await {
            return end;
        }
        let Some(last_valid) = last_valid_block_height else {
            continue;
        };
        let height = rpc(
            url,
            "getBlockHeight",
            json!([{ "commitment": "confirmed" }]),
        )
        .await
        .ok()
        .and_then(|v| v["result"].as_u64());
        if height.is_some_and(|height| height > last_valid) {
            // The last block it could be in is confirmed: one more look,
            // for a transfer that landed between the two questions.
            return landed(url, signature).await.unwrap_or(Delivery::Expired);
        }
    }
    Delivery::Unknown
}

/// A Solana legacy transaction message that moves `lamports` from `from` to
/// `to` through the System program: one signer, the destination writable,
/// the program read-only.
pub(super) fn transfer_message(
    from: &[u8; 32],
    to: &[u8; 32],
    blockhash: &[u8; 32],
    lamports: u64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(3 + 1 + 96 + 32 + 1 + 1 + 1 + 2 + 1 + 12);
    // Header: one required signature, no read-only signed, one read-only unsigned.
    m.extend_from_slice(&[1, 0, 1]);
    m.push(3);
    m.extend_from_slice(from);
    m.extend_from_slice(to);
    m.extend_from_slice(&[0_u8; 32]);
    m.extend_from_slice(blockhash);
    m.push(1);
    m.push(2);
    m.extend_from_slice(&[2, 0, 1]);
    m.push(12);
    m.extend_from_slice(&2_u32.to_le_bytes());
    m.extend_from_slice(&lamports.to_le_bytes());
    m
}

struct ChainQuote {
    balance: u64,
    blockhash: [u8; 32],
    last_valid_block_height: Option<u64>,
    fee: u64,
}

async fn quote_transfer(
    url: &str,
    from: &str,
    from_bytes: &[u8; 32],
    to_bytes: &[u8; 32],
) -> Result<ChainQuote, CliError> {
    use base64::Engine as _;
    let network =
        |e: String| CliError::new(Code::Network, t!("worker_keys.send.rpc_failed", error = e));
    let balance = rpc(url, "getBalance", json!([from]))
        .await
        .map_err(network)?["result"]["value"]
        .as_u64()
        .ok_or_else(|| network(t!("worker_keys.balance.no_balance", status = 200)))?;
    let latest = rpc(
        url,
        "getLatestBlockhash",
        json!([{ "commitment": "confirmed" }]),
    )
    .await
    .map_err(network)?;
    let blockhash = latest["result"]["value"]["blockhash"]
        .as_str()
        .and_then(erpc_chain_solana::identity::pubkey_bytes)
        .ok_or_else(|| network(t!("worker_keys.send.no_blockhash")))?;
    let last_valid_block_height = latest["result"]["value"]["lastValidBlockHeight"].as_u64();
    let probe = transfer_message(from_bytes, to_bytes, &blockhash, 1);
    let fee = rpc(
        url,
        "getFeeForMessage",
        json!([
            base64::engine::general_purpose::STANDARD.encode(&probe),
            { "commitment": "confirmed" }
        ]),
    )
    .await
    .ok()
    .and_then(|v| v["result"]["value"].as_u64())
    .unwrap_or(5_000);
    Ok(ChainQuote {
        balance,
        blockhash,
        last_valid_block_height,
        fee,
    })
}

fn settle_delivery(delivery: Delivery, sig: &str) -> Result<bool, CliError> {
    match delivery {
        Delivery::Confirmed => Ok(true),
        Delivery::Unknown => Ok(false),
        Delivery::Refused(error) => Err(failed(t!(
            "worker_keys.send.failed",
            signature = sig,
            error
        ))),
        Delivery::Failed(error) => Err(failed(t!(
            "worker_keys.send.failed_on_chain",
            signature = sig,
            error
        ))),
        Delivery::Expired => Err(failed(t!("worker_keys.send.expired", signature = sig))),
    }
}

/// `erpc worker key send`: SOL out of the trading wallet, to one address,
/// after the person's yes. The key is read here behind the same gate as a
/// run (erpc ai may not), the transfer is signed in memory and sent through
/// the app's own RPC, and the signature is shown.
pub(crate) async fn send(
    json: bool,
    dir: &Dir,
    to: &str,
    sol: Option<f64>,
    all: bool,
    rpc_flag: Option<&str>,
) -> Outcome {
    let run = async || -> Result<Outcome, CliError> {
        let (_, m) = load(dir)?;
        let Some(wallet) = m.wallet.as_ref() else {
            return Err(failed(t!("worker_keys.balance.no_pubkey", app = m.name)));
        };
        let Some(to_bytes) = erpc_chain_solana::identity::pubkey_bytes(to) else {
            return Err(CliError::new(
                Code::Usage,
                t!("worker_keys.send.bad_pubkey", to),
            ));
        };
        if sol.is_none() != all {
            return Err(CliError::new(
                Code::Usage,
                t!("worker_keys.send.amount_needed"),
            ));
        }
        let url = rpc_url(&m, rpc_flag)?;
        let signer = secrets::read_key(&wallet.source, wallet.pubkey.as_deref()).map_err(failed)?;
        let from = signer.pubkey();
        if from == to {
            return Err(CliError::new(Code::Usage, t!("worker_keys.send.same_key")));
        }
        let from_bytes = erpc_chain_solana::identity::pubkey_bytes(&from)
            .ok_or_else(|| failed(t!("worker_keys.send.bad_pubkey", to = from.as_str())))?;
        let quote = quote_transfer(&url, &from, &from_bytes, &to_bytes).await?;
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "an amount typed by the person"
        )]
        let lamports = match sol {
            Some(sol) if sol > 0.0 => (sol * LAMPORTS_PER_SOL).round() as u64,
            Some(_) => {
                return Err(CliError::new(
                    Code::Usage,
                    t!("worker_keys.send.amount_needed"),
                ));
            }
            None => quote.balance.saturating_sub(quote.fee),
        };
        if lamports == 0 || lamports.saturating_add(quote.fee) > quote.balance {
            return Err(failed(t!(
                "worker_keys.send.too_much",
                balance = in_sol(quote.balance),
                amount = in_sol(lamports),
                fee = in_sol(quote.fee)
            )));
        }
        let left = quote.balance - lamports - quote.fee;
        let to = erpc_chain_solana::identity::base58(&to_bytes);
        crate::cli::interrupt::say(&t!(
            "worker_keys.send.ask",
            amount = in_sol(lamports),
            from,
            to,
            fee = in_sol(quote.fee),
            left = in_sol(left)
        ));
        if !crate::account::session::has_terminal() {
            return Err(CliError::new(
                Code::NeedsTerminal,
                t!("worker_keys.send.needs_terminal"),
            ));
        }
        crate::node::common::go_ahead(false, &t!("worker_keys.send.refused"))?;
        let message = transfer_message(&from_bytes, &to_bytes, &quote.blockhash, lamports);
        let signature = signer.sign(&message);
        let mut tx = Vec::with_capacity(1 + 64 + message.len());
        tx.push(1);
        tx.extend_from_slice(&signature);
        tx.extend_from_slice(&message);
        let sig = erpc_chain_solana::identity::base58(&signature);
        let confirmed = settle_delivery(
            deliver(&url, &tx, &sig, quote.last_valid_block_height, PACE).await,
            &sig,
        )?;
        if json {
            crate::print_json(
                &json!({ "from": from, "to": to, "lamports": lamports, "fee": quote.fee, "signature": sig, "confirmed": confirmed }),
            );
            return Ok(Outcome::Done(String::new()));
        }
        let text = if confirmed {
            t!("worker_keys.send.confirmed", signature = sig)
        } else {
            t!(
                "worker_keys.send.not_confirmed",
                signature = sig,
                secs = PACE.at_most.as_secs()
            )
        };
        Ok(Outcome::Done(Report::new().marked("💸", text).text()))
    };
    run().await.unwrap_or_else(Into::into)
}

/// The app's read RPC: `--rpc`, `SOLANA_RPC_ENDPOINT`, or the ERPC edge RPC
/// with `ERPC_API_KEY`, as the template builds it.
pub(super) fn rpc_url(m: &Manifest, flag: Option<&str>) -> Result<Zeroizing<String>, CliError> {
    let setting = |name: &str| -> Result<Option<Zeroizing<String>>, CliError> {
        if let Some(v) = m.vars.get(name) {
            return Ok(Some(Zeroizing::new(v.clone())));
        }
        m.secrets
            .get(name)
            .map(|r| secrets::read(r).map_err(failed))
            .transpose()
    };
    let url = match flag {
        Some(url) => Zeroizing::new(url.to_owned()),
        None => match setting("SOLANA_RPC_ENDPOINT")? {
            Some(url) => url,
            None => match setting("ERPC_API_KEY")? {
                Some(key) => Zeroizing::new(format!(
                    "{}?api-key={}",
                    erpc_core::endpoints::SHARED_RPC_URL,
                    key.as_str()
                )),
                None => {
                    return Err(
                        failed(t!("worker_keys.rpc.none")).hint(t!("worker_keys.rpc.none_hint"))
                    );
                }
            },
        },
    };
    erpc_core::endpoints::ensure_user_supplied_url(&url)
        .map_err(|e| CliError::new(Code::Usage, t!("worker_keys.rpc.unusable", error = e)))?;
    Ok(url)
}
