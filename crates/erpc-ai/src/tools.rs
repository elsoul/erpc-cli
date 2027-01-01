// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! What the assistant may look up, read from user-api: the signed-in
//! account's credits, subscriptions, usage and services, what ERPC offers --
//! servers and their stock by region, plan prices, how each region is
//! answering ([`crate::services`]) -- public X posts and linked X accounts
//! ([`crate::x_search`], [`crate::x_accounts`], [`crate::x_actions`]), and
//! the text of a skill. The tools that change the account or publish to X are
//! in [`crate::actions`], [`crate::x_accounts`] and [`crate::x_actions`];
//! each asks the person first, whatever a skill or the model says.
//!
//! Each tool passes on the fields it names and nothing else. The replies
//! hold more than the model needs, and some of it -- Stripe objects, ids --
//! is not the model's business; a field user-api adds later stays out
//! until a tool names it.

use erpc_api::{ApiError, account, ai};

use erpc_auth::AuthClient;

use erpc_core::i18n::Lang;

use secrecy::SecretString;

use serde_json::{Map, Value, json};

/// The money note every description ends with.
macro_rules! credits {
    () => {
        " Amounts named ...Cents are ERPC Credits: 1 Credit is 1 euro cent (EUR 1 = 100 Credits)."
    };
}

/// The tools, as the chat endpoint takes them.
#[must_use]
pub fn definitions() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "description": tool.description,
                "input_schema": input_schema(tool.name),
            })
        })
        .collect()
}

/// What a tool takes: nothing, for most.
fn input_schema(name: &str) -> Value {
    let kind = json!({
        "type": "string",
        "enum": account::Server::ALL.map(account::Server::name),
    });
    let (properties, required) = match name {
        "server_catalog" => (
            json!({
                "kind": kind,
                "bare_metal_type": {
                    "type": "string",
                    "enum": account::BARE_METAL_TYPES,
                    "description": "Bare metal only. APP: apps, bots, testnet validators. MV: Solana mainnet validators. RPC: Solana RPC nodes. UT: 48 cores and more. LG: large. all: every one.",
                },
            }),
            json!(["kind"]),
        ),
        "server_stock" => (
            json!({
                "kind": kind,
                "region": { "type": "string", "enum": crate::services::REGIONS },
            }),
            json!(["kind"]),
        ),
        "plan_prices" => (
            json!({ "family": { "type": "string", "enum": crate::services::PLAN_FAMILIES } }),
            json!(["family"]),
        ),
        "service_health" => (
            json!({ "service": { "type": "string", "enum": ["rpc", "grpc", "shreds"] } }),
            json!(["service"]),
        ),
        "hourly_catalog" => (
            json!({ "family": { "type": "string", "enum": hourly_family_names() } }),
            json!([]),
        ),
        "start_hourly_product" => (
            json!({
                "family": { "type": "string", "enum": hourly_family_names() },
                "fields": {
                    "type": "object",
                    "description": "The start's fields, as hourly_catalog lists them for the family: productId from the catalogue, and region, ip and the rest as the user chose them. A gpu takes no productId: tier, region and provisioningModel as one of its plans lists them, and maxRunDurationMinutes.",
                },
            }),
            json!(["family", "fields"]),
        ),
        "end_hourly_product" => crate::actions::end_hourly_product_schema(),
        "extend_gpu" => crate::gpu::extend_gpu_schema(),
        "create_credit_wallet" => (
            json!({
                "vault": { "type": "string", "description": "The 1Password vault id to keep it in, if the user named one; otherwise the one erpc login uses." },
                "allowAi": { "type": "boolean", "description": "Whether erpc ai may ask to pay from it (each payment still asks). Default true." },
            }),
            json!([]),
        ),
        "top_up_credit" => (
            json!({ "amountCredits": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Credits to buy; 1 Credit = €0.01, VAT is added." } }),
            json!(["amountCredits"]),
        ),
        "point_udp_line" => crate::actions::point_udp_line_schema(),
        "secure_vps" => (
            json!({ "userVpsId": { "type": "integer", "description": "userVpsId from my_services or the start's result." } }),
            json!(["userVpsId"]),
        ),
        "restrict_ssh" => (
            json!({
                "userVpsId": { "type": "integer" },
                "extraAddresses": { "type": "array", "items": { "type": "string" }, "description": "Other IP addresses the user named to allow too; theirs is added by erpc." },
                "open": { "type": "boolean", "description": "true takes the allow list away instead." },
            }),
            json!(["userVpsId"]),
        ),
        "wait_until_ready" => (
            json!({
                "family": { "type": "string", "enum": ["vps", "gpu"] },
                "userVpsId": { "type": "integer", "description": "For a vps: userVpsId from the start's result." },
                "userGpuInstanceId": { "type": "integer", "description": "For a gpu: userGpuInstanceId from the start's result." },
            }),
            json!(["family"]),
        ),
        "ask_choice" => crate::ask::input_schema(),
        "run_command" => crate::commands::input_schema(),
        "remember" | "forget" => crate::memory::input_schema(name),
        "x_search" => crate::x_search::input_schema(),
        "read_skill" => {
            let names: Vec<&str> = erpc_skills::all().iter().map(|s| s.name).collect();
            (
                json!({ "name": { "type": "string", "enum": names } }),
                json!(["name"]),
            )
        }
        other => x_tool_schema(other),
    };
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn hourly_family_names() -> Vec<&'static str> {
    erpc_api::hourly::FAMILIES.iter().map(|f| f.name).collect()
}

fn x_tool_schema(name: &str) -> (Value, Value) {
    match name {
        "x_set_default_account" | "x_unlink_account" => {
            crate::x_accounts::account_selector_schema()
        }
        "x_get_post" => crate::x_actions::get_post_schema(),
        "x_get_posts" => crate::x_actions::get_posts_schema(),
        "x_get_user_posts" => crate::x_actions::get_user_posts_schema(),
        "x_get_user" => crate::x_actions::get_user_schema(),
        "x_create_post" => crate::x_actions::create_post_schema(),
        "x_delete_post" | "x_like_post" | "x_unlike_post" | "x_repost_post" | "x_unrepost_post" => {
            crate::x_actions::target_post_write_schema()
        }
        _ => (json!({}), json!([])),
    }
}

/// One tool.
struct Tool {
    name: &'static str,
    description: &'static str,
}

mod lifecycle;
mod operations;
mod setup;

use lifecycle::{ai_usage, card_subscriptions, rpc_usage, unix_now};
use operations::RPC_METHODS;
#[cfg(test)]
pub(crate) use operations::UNKNOWN_LABEL;
pub use operations::{Helpers, label, run};
#[cfg(test)]
use operations::{credit_balance, read_skill};
pub(crate) use operations::{pick, read};
use setup::TOOLS;

/// The tools' names.
#[cfg(test)]
pub(crate) fn names() -> impl Iterator<Item = &'static str> {
    TOOLS.iter().map(|t| t.name)
}

#[cfg(test)]
mod tests {
    use erpc_core::i18n::Lang;
    use serde_json::json;

    #[tokio::test]
    async fn no_x_write_or_link_runs_without_someone_to_ask() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let account = || json!({ "account": "@alice" });
        let post = || json!({ "account": "@alice", "post_id": "1" });
        let links = crate::x_accounts::NO_TERMINAL_CONFIRM;
        let writes = crate::x_actions::NO_TERMINAL_FOR_WRITE;
        for (name, input, refusal) in [
            ("x_link_account", json!({}), links),
            ("x_set_default_account", account(), links),
            ("x_unlink_account", account(), links),
            (
                "x_create_post",
                json!({ "account": "@alice", "text": "hello" }),
                writes,
            ),
            ("x_delete_post", post(), writes),
            ("x_like_post", post(), writes),
            ("x_unlike_post", post(), writes),
            ("x_repost_post", post(), writes),
            ("x_unrepost_post", post(), writes),
        ] {
            let helpers = super::Helpers {
                confirm: None,
                wallet: None,
                servers: None,
                memory: None,
                shell: None,
                allowed: None,
                starts: None,
                browser: None,
            };
            let refused = super::run(name, &input, &client, &token, helpers)
                .await
                .expect_err(name);
            assert!(refused.contains(refusal), "{name}: {refused}");
        }
    }

    #[test]
    fn every_tool_is_defined_once_with_an_empty_input() {
        let defs = super::definitions();
        let mut names: Vec<&str> = defs.iter().filter_map(|d| d["name"].as_str()).collect();
        assert_eq!(names.len(), super::TOOLS.len());
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), super::TOOLS.len(), "names are unique");
        for def in &defs {
            assert_eq!(def["input_schema"]["type"], "object");
            assert!(
                def.get("type").is_none(),
                "a custom tool, never a server tool"
            );
        }
        assert_eq!(
            super::label("credit_balance", Lang::Ja),
            "クレジット残高を確認しています"
        );
        assert_eq!(super::label("credit_balance", Lang::Zh), "正在查看积分余额");
        assert_eq!(
            super::label("credit_balance", Lang::Ru),
            "Смотрю баланс кредитов"
        );
        assert_eq!(super::label("no_such_tool", Lang::En), "Looking it up");
    }

    #[test]
    fn a_skill_is_read_by_a_name_it_lists() {
        let defs = super::definitions();
        let def = defs
            .iter()
            .find(|d| d["name"] == "read_skill")
            .expect("defined");
        let names = def["input_schema"]["properties"]["name"]["enum"]
            .as_array()
            .expect("names");
        assert_eq!(names.len(), erpc_skills::all().len());
        let text = super::read_skill(&json!({ "name": "solana-validator-mainnet" }));
        assert!(text.is_ok_and(|t| t.starts_with("# ")));
        assert!(super::read_skill(&json!({ "name": "../base" })).is_err());
        assert!(super::read_skill(&json!({})).is_err());
    }

    #[test]
    fn only_the_named_fields_of_the_balance_reach_the_model() {
        let reply = json!({ "success": true, "message": {
            "balance": { "balanceCents": 1234, "stripeCustomerId": "cus_secret" },
            "hourlyResources": [{ "productName": "VPS", "hourlyCents": 5, "priceId": "price_x", "subscriptionItemId": "si_x" }],
            "creditMonthlyResources": [],
            "balanceForecast": { "state": "ok", "upcomingCharges": [{ "x": 1 }] },
            "alertLevel": "none",
            "meterPushFailures24h": 0,
        }});
        let out = super::credit_balance(&reply);
        let text = out.to_string();
        assert_eq!(out["balance"]["balanceCents"], 1234);
        assert_eq!(out["hourlyResources"][0]["productName"], "VPS");
        for hidden in [
            "cus_secret",
            "price_x",
            "si_x",
            "upcomingCharges",
            "meterPushFailures24h",
        ] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }

    #[test]
    fn a_subscription_passes_on_its_terms_and_nothing_from_stripe_besides() {
        let reply = json!({ "success": true, "message": [{
            "id": "sub_1", "customer": "cus_1", "status": "active",
            "metadata": { "password": "hunter2" },
            "default_payment_method": { "card": { "last4": "4242" } },
            "items": { "data": [{ "id": "si_1", "quantity": 1, "price": {
                "id": "price_1", "nickname": "ERPC Pro", "unit_amount": 4900, "currency": "eur",
                "recurring": { "interval": "month" } } }] },
        }]});
        let out = super::card_subscriptions(&reply);
        let text = out.to_string();
        let item = &out["subscriptions"][0]["items"][0];
        assert_eq!(item["price"]["nickname"], "ERPC Pro");
        assert_eq!(item["price"]["interval"], "month");
        for hidden in ["hunter2", "4242", "cus_1", "sub_1", "si_1", "price_1"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }

    #[test]
    fn rpc_usage_keeps_the_top_methods_and_says_how_many_there_were() {
        let methods: Vec<_> = (0..40)
            .map(|n| json!({ "method": format!("m{n}"), "credits": 40 - n }))
            .collect();
        let reply = json!({ "message": { "yearMonth": "2026-10", "totalCount": 9, "totalCredits": 8, "methods": methods }});
        let out = super::rpc_usage(&reply);
        assert_eq!(out["methodCount"], 40);
        assert_eq!(
            out["topMethods"].as_array().map(Vec::len),
            Some(super::RPC_METHODS)
        );
        assert_eq!(out["topMethods"][0]["method"], "m0");
    }
}
