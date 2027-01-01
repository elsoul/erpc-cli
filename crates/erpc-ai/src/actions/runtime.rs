// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AuthClient, Confirm, NO_ONE_TO_ASK, SecretString, Value, follow, json, now_unix, pick,
    top_up_question, transfer_of, uuid_v4,
};

/// `top_up_credit`: buys ERPC Credit with EURC on Base from the configured
/// wallet, after the person says yes to the quote.
pub(crate) async fn top_up_credit(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
    confirm: Option<&dyn Confirm>,
    wallet: Option<&dyn crate::confirm::CreditWallet>,
) -> Result<Value, String> {
    use erpc_api::gasless;
    let credits = input
        .get("amountCredits")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=10_000).contains(n))
        .ok_or("amountCredits is a whole number from 1 to 10,000 (1 Credit = €0.01)")?;
    let wallet = wallet.ok_or("this erpc has no wallet support")?;
    let confirm = confirm.ok_or(NO_ONE_TO_ASK)?;
    let payer = wallet.address()?;

    let request_id = uuid_v4()?;
    let prepared = gasless::prepare(
        client,
        token,
        &request_id,
        credits,
        &payer.to_string().to_lowercase(),
    )
    .await
    .map_err(|e| format!("the top-up was not prepared: {e}"))?;
    let session = prepared.body;
    let state = session
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !(200..300).contains(&prepared.status) || state != "ready" {
        let mut out = pick(&session, &["code", "message", "state"]);
        out["httpStatus"] = json!(prepared.status);
        out["done"] = json!(false);
        return Ok(out);
    }
    let id = session
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cancel = || async {
        let _ = gasless::cancel(client, token, &id).await;
    };
    let (transfer, quoted) = match transfer_of(&session) {
        Ok(t) => t,
        Err(e) => {
            cancel().await;
            return Err(e);
        }
    };
    if let Err(e) = transfer.check(&payer, quoted, now_unix()) {
        cancel().await;
        return Err(format!("{e}; nothing was signed"));
    }
    let ask = top_up_question(credits, &session, quoted, &payer, &transfer.to);
    if !confirm.confirm(&ask).await {
        cancel().await;
        return Err("the user said no; nothing was signed or paid".to_owned());
    }
    let signature = {
        let key = match wallet.key() {
            Ok(key) => key,
            Err(e) => {
                cancel().await;
                return Err(e);
            }
        };
        match transfer.sign(&key, quoted, now_unix()) {
            Ok(sig) => erpc_wallet::evm::hex(&sig),
            Err(e) => {
                cancel().await;
                return Err(format!("{e}; nothing was signed"));
            }
        }
    };
    let what = format!("buy {credits} credits");
    // Once the signature has left this machine, nothing short of a definite
    // answer may be reported as definite: user-api may have taken it before
    // the connection broke or the gateway answered 502. So the submit's
    // answer is sorted into three: accepted, refused outright, or unclear.
    let (submitted, unclear) =
        match classify_submit(gasless::submit(client, token, &id, &signature).await) {
            Submitted::Accepted(reply) => (reply, false),
            Submitted::Refused(reply) => return Ok(refusal(&reply, &id, &what)),
            Submitted::Unclear(why) => {
                // Ask the session before saying anything; and when it cannot be
                // asked, the outcome is unknown, never "not sent": a second
                // top-up on that word would be a second purchase.
                match erpc_api::gasless::status(client, token, &id).await {
                    Ok(reply) => (reply, true),
                    Err(_) => {
                        return Ok(unknown(&id, &what, &format!("no answer came back: {why}")));
                    }
                }
            }
        };
    let mut last = follow(client, token, &id, submitted).await;
    if unclear && cancels_after_unclear_submit(state_of(&last.body)) {
        // `ready` is the state before user-api has a signature: the one
        // this machine sent never arrived. Closing the session makes that
        // final, so a late arrival is refused rather than paid after the
        // person was told nothing happened. In any later state user-api
        // holds the authorisation, and a cancel is not this client's to
        // send: `report` says "unknown" for those instead.
        let _ = gasless::cancel(client, token, &id).await;
        if let Ok(reply) = erpc_api::gasless::status(client, token, &id).await {
            last = reply;
        }
    }
    Ok(report(unclear, &last, &id, &what))
}

/// What user-api's answer to a submit amounts to.
#[derive(Debug)]
pub(super) enum Submitted {
    /// 2xx with a session state: user-api has the signature.
    Accepted(erpc_api::gasless::Reply),
    /// A definite 4xx with user-api's own words (`code` or `message`): the
    /// signature was refused and nothing was paid.
    Refused(erpc_api::gasless::Reply),
    /// Anything else -- no answer, a 5xx, a timeout, a body that cannot be
    /// read, a 2xx without a state -- after which the signature is out of
    /// this machine's hands and its fate is not known.
    Unclear(String),
}

/// Sorts a submit's answer. `erpc_api::gasless` returns every HTTP status
/// but 401 as `Ok`, with `Null` for an unreadable body, so an `Ok` is not
/// an acceptance until it is read.
pub(super) fn classify_submit(
    result: Result<erpc_api::gasless::Reply, erpc_api::ApiError>,
) -> Submitted {
    let reply = match result {
        Ok(reply) => reply,
        Err(e) => return Submitted::Unclear(e.to_string()),
    };
    let has_words = reply.body.get("code").is_some() || reply.body.get("message").is_some();
    let state = state_of(&reply.body);
    // A refusal is one only while the session itself says nothing was taken:
    // no state, or still `ready`, or over without a payment. A 4xx carrying
    // `submitted`, `relayed` or `granted` contradicts its own status and is
    // not a word to buy again on.
    let nothing_taken = matches!(state, "" | "ready" | "expired" | "cancelled");
    match reply.status {
        // `ready` is the state before a signature: a 2xx that still says so
        // has not accepted anything.
        200..=299 if !state.is_empty() && state != "ready" => Submitted::Accepted(reply),
        // 408 and 429 say nothing about what happened to the request itself.
        400..=499 if reply.status != 408 && reply.status != 429 && has_words && nothing_taken => {
            Submitted::Refused(reply)
        }
        status => Submitted::Unclear(format!("HTTP {status} with the session state {state:?}")),
    }
}

/// Whether, after an unclear submit, the session is cancelled: only while
/// it is still `ready`, the state before a signature arrived. In any later
/// state user-api holds the authorisation and may have relayed it, and a
/// cancel could leave the EURC moved with no credit granted.
pub(super) fn cancels_after_unclear_submit(state: &str) -> bool {
    state == "ready"
}

/// The report of a submit user-api refused outright: its words, and that
/// nothing was paid.
pub(super) fn refusal(reply: &erpc_api::gasless::Reply, id: &str, what: &str) -> Value {
    let mut out = pick(&reply.body, &["state", "code", "message"]);
    if out.get("state").is_none() {
        out["state"] = json!("refused");
    }
    out["httpStatus"] = json!(reply.status);
    out["done"] = json!(false);
    out["paid"] = json!(false);
    out["sessionId"] = json!(id);
    out["what"] = json!(what);
    out
}

/// What the person and the model are told once the session has been
/// followed. A settled state is reported as it is, done when granted. An
/// unsettled one is never left bare, since "done: false" reads as "nothing
/// happened" and that is what makes a person buy twice: after an accepted
/// submit it is reported with its state and a message that it is still
/// being processed; after an unclear submit, or whenever the session's
/// state cannot be read, it is "unknown".
pub(super) fn report(
    unclear: bool,
    last: &erpc_api::gasless::Reply,
    id: &str,
    what: &str,
) -> Value {
    let state = state_of(&last.body);
    if is_settled(state) {
        let mut out = pick(&last.body, &["state", "code", "message", "transaction"]);
        out["httpStatus"] = json!(last.status);
        out["done"] = json!(state == "granted");
        out["sessionId"] = json!(id);
        out["what"] = json!(what);
        if state == "stuck" {
            // Settled, but not well: user-api could not finish. The EURC
            // may have moved without the credit, which is ERPC's to put
            // right, not a reason to buy again.
            out["message"] = json!(
                "the session is stuck: the transfer may have been taken without the credit \
                 being granted. Do not buy again; give ERPC support this session id."
            );
        }
        return out;
    }
    if state.is_empty() {
        return unknown(
            id,
            what,
            &format!("no readable state (HTTP {})", last.status),
        );
    }
    if unclear {
        return unknown(
            id,
            what,
            &format!("the session's last known state is {state:?}"),
        );
    }
    json!({
        "state": state,
        "done": false,
        "sessionId": id,
        "what": what,
        "httpStatus": last.status,
        "message": format!(
            "user-api has the signed transfer and the session is still {state}: the \
             credit is not granted yet. Do not buy again; the balance or this session \
             shows when it is."
        ),
    })
}

/// The report for an outcome this machine cannot know.
pub(super) fn unknown(id: &str, what: &str, why: &str) -> Value {
    json!({
        "state": "unknown",
        "done": false,
        "sessionId": id,
        "what": what,
        "message": format!(
            "the signed transfer was sent, and whether it was taken is not known ({why}). \
             Do not buy again until the credit balance or this session shows what happened."
        ),
    })
}

/// The session's `state`, or `""`.
pub(super) fn state_of(body: &Value) -> &str {
    body.get("state")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A state the session will not leave on its own.
pub(super) fn is_settled(state: &str) -> bool {
    matches!(state, "granted" | "stuck" | "expired" | "cancelled")
}
