// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{RPC_METHODS, Value, json, pick};

pub(super) fn card_subscriptions(reply: &Value) -> Value {
    let subscriptions: Vec<Value> = reply
        .get("message")
        .and_then(Value::as_array)
        .map(|subs| {
            subs.iter()
                .map(|sub| {
                    let mut out = pick(
                        sub,
                        &[
                            "status",
                            "cancel_at_period_end",
                            "cancel_at",
                            "current_period_end",
                            "trial_end",
                            "currency",
                        ],
                    );
                    let items: Vec<Value> = sub
                        .pointer("/items/data")
                        .and_then(Value::as_array)
                        .map(|items| {
                            items
                                .iter()
                                .map(|item| {
                                    let mut entry = pick(item, &["quantity", "current_period_end"]);
                                    let price = item.get("price").unwrap_or(&Value::Null);
                                    entry["price"] = pick(
                                        price,
                                        &["nickname", "lookup_key", "unit_amount", "currency"],
                                    );
                                    entry["price"]["interval"] = price
                                        .pointer("/recurring/interval")
                                        .cloned()
                                        .unwrap_or(Value::Null);
                                    entry
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    out["items"] = Value::Array(items);
                    out
                })
                .collect()
        })
        .unwrap_or_default();
    json!({ "subscriptions": subscriptions, "unit_amount": "in the currency's smallest unit (cents)" })
}

pub(super) fn rpc_usage(reply: &Value) -> Value {
    let m = reply.get("message").unwrap_or(&Value::Null);
    let mut out = pick(m, &["yearMonth", "totalCount", "totalCredits"]);
    let methods = m.get("methods").and_then(Value::as_array);
    out["methodCount"] = json!(methods.map_or(0, Vec::len));
    out["topMethods"] = Value::Array(
        methods
            .map(|all| all.iter().take(RPC_METHODS).cloned().collect())
            .unwrap_or_default(),
    );
    out
}

pub(super) fn ai_usage(reply: &Value) -> Value {
    pick(
        reply.get("message").unwrap_or(&Value::Null),
        &[
            "ai_plan",
            "remaining_tokens",
            "max_tokens",
            "consumed_tokens",
            "bonus",
            "pack_balance",
            "sub_quota",
            "sub_used",
            "next_reset_at",
            "suspended",
            "auto_buy_enabled",
        ],
    )
}

/// Now, in Unix seconds.
pub(super) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}
