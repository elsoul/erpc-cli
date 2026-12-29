// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::storage::{self as api, Cadence, StorageError};
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::{Value, json};

use super::{KeyAction, MAX_UNITS, clean, euros};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};

/// `erpc storage key`: no session needed, only the store.
pub(super) fn key_command(json: bool, action: &KeyAction) -> Outcome {
    match action {
        KeyAction::Show => match crate::storage::key::load() {
            Ok((Some(key), kind)) => {
                if json {
                    crate::print_json(
                        &json!({ "keyId": key.id_hex(), "keptIn": crate::storage::key::place(kind) }),
                    );
                    return Outcome::Done(String::new());
                }
                Outcome::Done(format!(
                    "Storage key {}\n  kept in {}",
                    key.id_hex(),
                    crate::storage::key::place(kind)
                ))
            }
            Ok((None, kind)) => {
                if json {
                    crate::print_json(
                        &json!({ "keyId": null, "keptIn": crate::storage::key::place(kind) }),
                    );
                    return Outcome::Done(String::new());
                }
                Outcome::Done(
                    "No storage key yet. The first `erpc storage put` makes one; `erpc storage key import` keeps one made elsewhere."
                        .to_owned(),
                )
            }
            Err(e) => Outcome::Failed(e),
        },
        KeyAction::Export { show } => {
            if !*show {
                return CliError::new(Code::Usage, "the key is printed only with --show")
                    .hint("anyone who sees it can read every file it encrypted; write it down or keep it in a password manager")
                    .into();
            }
            match crate::storage::key::load() {
                Ok((Some(key), _)) => {
                    let hex = key.to_hex();
                    if json {
                        crate::print_json(&json!({ "keyId": key.id_hex(), "key": hex.as_str() }));
                        return Outcome::Done(String::new());
                    }
                    Outcome::Done(format!(
                        "{}\n\nStorage key {}. Keep this somewhere safe and away from this machine;\n`erpc storage key import` takes it back on another one.",
                        hex.as_str(),
                        key.id_hex()
                    ))
                }
                Ok((None, _)) => {
                    Outcome::Failed("there is no storage key to export yet".to_owned())
                }
                Err(e) => Outcome::Failed(e),
            }
        }
        KeyAction::Import => {
            let mut line = zeroize::Zeroizing::new(String::new());
            if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                crate::cli::interrupt::say(
                    "Paste the storage key (64 hex digits) and press Enter:",
                );
            }
            if let Err(e) = std::io::stdin().read_line(&mut line) {
                return Outcome::Failed(format!("could not read the key: {e}"));
            }
            let key = match crate::storage::crypt::MasterKey::from_hex(&line) {
                Ok(k) => k,
                Err(e) => return CliError::new(Code::Usage, e).into(),
            };
            drop(line);
            match crate::storage::key::import(&key) {
                Ok(kind) => {
                    if json {
                        crate::print_json(
                            &json!({ "keyId": key.id_hex(), "keptIn": crate::storage::key::place(kind) }),
                        );
                        return Outcome::Done(String::new());
                    }
                    Outcome::Done(format!(
                        "Storage key {} is kept in {}.",
                        key.id_hex(),
                        crate::storage::key::place(kind)
                    ))
                }
                Err(e) => Outcome::Failed(e),
            }
        }
    }
}

pub(super) async fn resize(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    gb: u64,
    yes: bool,
) -> Result<Outcome, StorageError> {
    let units = match units_for(gb) {
        Ok(units) => u32::try_from(units).unwrap_or(u32::MAX),
        Err(e) => return Ok(CliError::new(Code::Usage, e).into()),
    };
    let reply = api::subscription(client, token).await?;
    let Some(plan) = reply.get("subscription").filter(|s| !s.is_null()) else {
        return Ok(
            CliError::new(Code::Failed, "this account has no storage plan")
                .hint("buy one with `erpc storage buy 5`")
                .into(),
        );
    };
    if plan.get("billing").and_then(Value::as_str) != Some("card") {
        return Ok(CliError::new(
            Code::Failed,
            "a plan paid from ERPC Credit cannot be resized; only a plan paid by card can",
        )
        .into());
    }
    let now_gb = plan.get("capacityGB").and_then(Value::as_u64).unwrap_or(0);
    if now_gb == gb {
        return Ok(Outcome::Done(format!("The plan is {gb} GB already.")));
    }
    let monthly = plan
        .get("unitAmountCents")
        .and_then(Value::as_f64)
        .map(|cents| format!(" (€{:.2} a period)", cents * f64::from(units) / 100.0))
        .unwrap_or_default();
    if !yes {
        crate::cli::interrupt::say(&if gb > now_gb {
            format!(
                "Resize the plan from {now_gb} GB to {gb} GB{monthly}. The card is charged the prorated difference now."
            )
        } else {
            format!(
                "Resize the plan from {now_gb} GB to {gb} GB{monthly}, from the next invoice. The current period is not credited."
            )
        });
    }
    if let Err(e) = crate::node::common::go_ahead(yes, "the plan was not changed") {
        return Ok(e.into());
    }
    let done = api::upgrade_plan(client, token, units).await?;
    let message = done.get("message").cloned().unwrap_or(Value::Null);
    if json {
        crate::print_json(&message);
        return Ok(Outcome::Done(String::new()));
    }
    let note = message
        .get("note")
        .and_then(Value::as_str)
        .map(clean)
        .unwrap_or_default();
    Ok(Outcome::Done(format!(
        "The plan is now {gb} GB{}. {note}",
        if message.get("capacityApplied").and_then(Value::as_bool) == Some(false) {
            " from the next invoice"
        } else {
            ""
        }
    )))
}

/// The units `gb` buys, or why it cannot be bought.
pub(super) fn units_for(gb: u64) -> Result<u64, String> {
    if gb == 0 || !gb.is_multiple_of(api::GB_PER_UNIT) {
        return Err(format!(
            "storage is sold in steps of {} GB: 5, 10, 15, …",
            api::GB_PER_UNIT
        ));
    }
    let units = gb / api::GB_PER_UNIT;
    if units > MAX_UNITS {
        return Err(format!(
            "one plan holds at most {} GB",
            MAX_UNITS * api::GB_PER_UNIT
        ));
    }
    Ok(units)
}

/// The price of one unit for `cadence`, in cents, from user-api's
/// catalogue: never a number written into this binary, so the quote is the
/// price that is charged.
pub(super) async fn unit_price_cents(
    client: &AuthClient,
    token: &SecretString,
    cadence: Cadence,
) -> Result<u64, StorageError> {
    let catalog =
        erpc_api::account::read(client, token, erpc_api::account::PLAN_CATALOG_URL).await?;
    let field = match cadence {
        Cadence::Monthly => "monthlyPeriodCents",
        Cadence::Annual => "annualPeriodCents",
    };
    catalog
        .get("plans")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|p| p.get("productFamily").and_then(Value::as_str) == Some("storage"))
        .and_then(|p| p.get(field))
        .and_then(Value::as_u64)
        .filter(|cents| *cents > 0)
        .ok_or_else(|| {
            erpc_api::ApiError::Malformed("the plan catalogue has no storage price".to_owned())
                .into()
        })
}

pub(super) async fn buy(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    gb: u64,
    annual: bool,
    region: Option<&str>,
    yes: bool,
) -> Result<Outcome, StorageError> {
    let units = match units_for(gb) {
        Ok(units) => units,
        Err(why) => return Ok(CliError::new(Code::Usage, why).into()),
    };
    let held = api::subscription(client, token).await?;
    if held.get("subscription").is_some_and(|s| !s.is_null()) {
        return Err(StorageError::PlanExists(String::new()));
    }
    let cadence = if annual {
        Cadence::Annual
    } else {
        Cadence::Monthly
    };
    let total = unit_price_cents(client, token, cadence).await? * units;
    let period = if annual { "year" } else { "month" };
    let quote = format!(
        "Buy {gb} GB of ERPC Global Storage ({units} unit{}), region {}.\n  €{} now from ERPC Credit, then €{} every {period} until it is ended.",
        if units == 1 { "" } else { "s" },
        region.unwrap_or("chosen by ERPC"),
        euros(total),
        euros(total),
    );
    if !json || !yes {
        crate::cli::interrupt::say(&quote);
    }
    if let Err(e) = crate::node::common::go_ahead(yes, "nothing was bought") {
        return Ok(e.into());
    }
    let units = u32::try_from(units).unwrap_or(1);
    let reply = api::start_plan(client, token, units, cadence, region).await?;
    if json {
        crate::print_json(&json!({
            "bought": { "gb": gb, "units": units, "cadence": cadence.as_str(), "chargedCents": total },
            "userProductId": reply.get("userProductId").cloned().unwrap_or(Value::Null),
            "limitBytes": reply.get("storageLimitBytes").cloned().unwrap_or(Value::Null),
        }));
        return Ok(Outcome::Done(String::new()));
    }
    let mut out = format!("Bought {gb} GB. `erpc storage usage` shows it.");
    for key in ["firstDebitWarning", "assignWarning"] {
        if let Some(warning) = reply.get(key).and_then(Value::as_str) {
            out.push_str("\nwarning: ");
            out.push_str(&clean(warning));
        }
    }
    Ok(Outcome::Done(out))
}
