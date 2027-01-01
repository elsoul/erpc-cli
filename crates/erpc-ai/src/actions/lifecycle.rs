// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, Confirm, Confirmation, NO_ONE_TO_ASK, SecretString, Value, is_settled, json,
    state_of, t, tn,
};

/// A random version 4 UUID, for a session's client request id.
pub(super) fn uuid_v4() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("no randomness for the request id: {e}"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = erpc_wallet::evm::hex(&b);
    let h = &h[2..];
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

pub(super) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The transfer a ready session asks to be signed, refused unless it is
/// EURC on Base with the domain erpc knows.
pub(super) fn transfer_of(
    session: &Value,
) -> Result<(erpc_wallet::eurc::TransferAuthorization, u128), String> {
    use erpc_wallet::eurc::{self, TransferAuthorization, parse_bytes32, parse_decimal};
    use erpc_wallet::evm::Address;
    let s = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_owned();
    let typed = session
        .get("typedData")
        .ok_or("the session has no transfer to sign")?;
    let domain = typed.get("domain").unwrap_or(&Value::Null);
    let contract = s(domain.get("verifyingContract")).to_lowercase();
    if s(domain.get("name")) != eurc::DOMAIN_NAME
        || s(domain.get("version")) != eurc::DOMAIN_VERSION
        || domain.get("chainId").and_then(Value::as_u64) != Some(eurc::CHAIN_ID)
        || contract != eurc::EURC_CONTRACT
        || s(typed.get("primaryType")) != "TransferWithAuthorization"
    {
        return Err(
            "the session asks for something other than a EURC transfer on Base; nothing was signed"
                .to_owned(),
        );
    }
    let m = typed.get("message").unwrap_or(&Value::Null);
    let err = |e: erpc_wallet::evm::WalletError| e.to_string();
    let transfer = TransferAuthorization {
        from: Address::parse(&s(m.get("from"))).map_err(err)?,
        to: Address::parse(&s(m.get("to"))).map_err(err)?,
        value: parse_decimal(&s(m.get("value"))).map_err(err)?,
        valid_after: u64::try_from(parse_decimal(&s(m.get("validAfter"))).map_err(err)?)
            .map_err(|_| "validAfter is out of range")?,
        valid_before: u64::try_from(parse_decimal(&s(m.get("validBefore"))).map_err(err)?)
            .map_err(|_| "validBefore is out of range")?,
        nonce: parse_bytes32(&s(m.get("nonce"))).map_err(err)?,
    };
    let quoted = parse_decimal(&s(session
        .get("quote")
        .and_then(|q| q.get("totalEurcAtomic"))))
    .map_err(err)?;
    Ok((transfer, quoted))
}

/// `create_credit_wallet`: sets up the one wallet top-ups pay from. The
/// configured one stays; else the one erpc made before is found in
/// 1Password and used; only when there is none is a new one made, its key
/// going only to 1Password. Each step that sets one up asks the person
/// first; the model gets the address.
pub(crate) async fn create_credit_wallet(
    input: &Value,
    confirm: Option<&dyn Confirm>,
    wallet: Option<&dyn crate::confirm::CreditWallet>,
) -> Result<Value, String> {
    let wallet = wallet.ok_or("this erpc cannot make a wallet")?;
    if let Ok(address) = wallet.address() {
        return Ok(json!({
            "done": true,
            "already": true,
            "address": address.to_string(),
            "network": "Base",
            "note": "This is the user's wallet for buying credit; erpc keeps one, never more.",
        }));
    }
    if let Some(why) = wallet.existing() {
        return Err(why);
    }
    let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;
    let allow_ai = input
        .get("allowAi")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let ai_line = if allow_ai {
        t!("confirm.wallet.ai_may_pay")
    } else {
        t!("confirm.wallet.ai_may_not")
    };
    if let Some(found) = wallet.find().await? {
        let ask = Confirmation {
            title: t!("confirm.wallet.found_title"),
            lines: vec![
                (t!("confirm.label.address"), found.address.to_string()),
                (
                    t!("confirm.label.vault"),
                    t!("confirm.wallet.vault", vault = found.vault),
                ),
                ("erpc ai".to_owned(), ai_line),
                (t!("confirm.label.why"), t!("confirm.wallet.one_wallet")),
            ],
        };
        if !confirm.confirm(&ask).await {
            return Err("the user said no; nothing was set up".to_owned());
        }
        let address = wallet.adopt(&found, allow_ai).await?;
        return Ok(json!({
            "done": true,
            "found": true,
            "address": address.to_string(),
            "network": "Base",
            "otherWalletItems": found.others,
            "next": "send EURC on Base to this address if it holds too little; buying credit needs no ETH (ERPC pays the gas)",
            "erpcAiMayPay": allow_ai,
        }));
    }
    let vault = input
        .get("vault")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| wallet.vault())
        .ok_or("no ERPC wallet is in 1Password yet; ask the user which 1Password vault to make it in (its id or name; a personal one, such as Private)")?;
    let ask = Confirmation {
        title: t!("confirm.wallet.new_title"),
        lines: vec![
            (t!("confirm.label.key"), t!("confirm.wallet.key")),
            (t!("confirm.label.vault"), t!("confirm.wallet.vault", vault)),
            ("erpc ai".to_owned(), ai_line),
        ],
    };
    if !confirm.confirm(&ask).await {
        return Err("the user said no; no wallet was made".to_owned());
    }
    let address = wallet.create(&vault, allow_ai).await?;
    Ok(json!({
        "done": true,
        "address": address.to_string(),
        "network": "Base",
        "next": "send EURC on Base to this address; buying credit needs no ETH (ERPC pays the gas)",
        "erpcAiMayPay": allow_ai,
    }))
}

/// What the person is asked before a top-up is signed.
pub(super) fn top_up_question(
    credits: u32,
    session: &Value,
    quoted: u128,
    payer: &erpc_wallet::evm::Address,
    to: &erpc_wallet::evm::Address,
) -> Confirmation {
    let q = session.get("quote").unwrap_or(&Value::Null);
    let text = |k: &str| q.get(k).and_then(Value::as_str).unwrap_or("?").to_owned();
    Confirmation {
        title: tn!("confirm.top_up.title", credits, total = text("totalEurc")),
        lines: vec![
            (
                t!("confirm.label.credits"),
                format!("{credits} (€{:.2})", f64::from(credits) / 100.0),
            ),
            (
                t!("confirm.label.subtotal"),
                format!("{} EURC", text("subtotalEurc")),
            ),
            (
                t!("confirm.label.vat"),
                t!(
                    "confirm.top_up.vat",
                    amount = text("vatAmountEurc"),
                    rate = text("vatRate")
                ),
            ),
            (
                t!("confirm.label.total"),
                format!("{} EURC", erpc_wallet::eurc::format_eurc(quoted)),
            ),
            (t!("confirm.label.from"), payer.to_string()),
            (t!("confirm.label.to"), t!("confirm.top_up.to", to)),
            (t!("confirm.label.network"), t!("confirm.top_up.network")),
            (t!("confirm.label.valid_until"), text("quoteExpiresAt")),
        ],
    }
}

/// Follows a submitted session for about a minute, until it is granted or
/// settled otherwise.
pub(super) async fn follow(
    client: &AuthClient,
    token: &SecretString,
    id: &str,
    submitted: erpc_api::gasless::Reply,
) -> erpc_api::gasless::Reply {
    let mut last = submitted;
    // The relay and the grant take a little while: follow it for a minute.
    for _ in 0..20 {
        if is_settled(state_of(&last.body)) || !(200..300).contains(&last.status) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        match erpc_api::gasless::status(client, token, id).await {
            Ok(reply) => last = reply,
            Err(_) => break,
        }
    }
    last
}
