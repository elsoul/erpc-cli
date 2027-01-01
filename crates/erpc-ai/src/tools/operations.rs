// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, AuthClient, Lang, Map, SecretString, TOOLS, Value, account, ai, ai_usage,
    card_subscriptions, rpc_usage, unix_now,
};

/// The label of a tool erpc does not know.
pub(crate) const UNKNOWN_LABEL: &str = "tools.unknown";

/// What the console shows while `name` runs, in `lang`: `tools.<name>` in
/// the catalog.
#[must_use]
pub fn label(name: &str, lang: Lang) -> String {
    let key = if TOOLS.iter().any(|t| t.name == name) {
        format!("tools.{name}")
    } else {
        UNKNOWN_LABEL.to_owned()
    };
    crate::i18n::CATALOG.text(lang, &key, &[])
}

/// What the session lends the tools: someone to ask, the wallet, the
/// servers, the memory. Each is absent where the front end has none.
#[derive(Clone, Copy, Default)]
pub struct Helpers<'a> {
    /// Asks the person before anything changes.
    pub confirm: Option<&'a dyn crate::confirm::Confirm>,
    /// Pays credit top-ups.
    pub wallet: Option<&'a dyn crate::confirm::CreditWallet>,
    /// Logs in to the user's servers.
    pub servers: Option<&'a dyn crate::servers::Servers>,
    /// What is remembered between conversations.
    pub memory: Option<&'a crate::memory::Memory>,
    /// Runs commands on the user's computer.
    pub shell: Option<&'a dyn crate::commands::Shell>,
    /// The commands the person allowed until the console ends.
    pub allowed: Option<&'a crate::commands::Allowed>,
    /// The hourly starts whose outcome is not known, until the console ends.
    pub starts: Option<&'a crate::starts::OpenStarts>,
    /// Opens pages in the person's browser.
    pub browser: Option<&'a dyn crate::dashboard::Browser>,
}

/// The most RPC methods passed on: the reply lists every one.
pub(super) const RPC_METHODS: usize = 15;

/// Runs a tool and returns what the model is given: JSON text, or why it
/// could not be read.
///
/// # Errors
///
/// Returns a sentence for the model when the tool is unknown or user-api
/// does not answer.
pub async fn run(
    name: &str,
    input: &Value,
    client: &AuthClient,
    token: &SecretString,
    helpers: Helpers<'_>,
) -> Result<String, String> {
    use crate::{actions, services};
    let Helpers {
        confirm,
        wallet,
        servers,
        memory,
        shell,
        allowed,
        starts,
        browser,
    } = helpers;
    let value = match name {
        "hourly_catalog" => actions::hourly_catalog(client, token, input).await?,
        "start_hourly_product" => {
            // With nowhere to keep its key, a start that gets no answer
            // could be bought twice: it is not made.
            let starts = starts.ok_or(
                "this erpc cannot keep a start's purchase key: start it in \
                 `erpc ai`",
            )?;
            actions::start_hourly_product(client, token, input, confirm, starts).await?
        }
        "end_hourly_product" => actions::end_hourly_product(client, token, input, confirm).await?,
        "extend_gpu" => crate::gpu::extend_gpu(client, token, input, confirm).await?,
        "point_udp_line" => actions::point_udp_line(client, token, input, confirm).await?,
        "top_up_credit" => actions::top_up_credit(client, token, input, confirm, wallet).await?,
        "create_credit_wallet" => actions::create_credit_wallet(input, confirm, wallet).await?,
        "ask_choice" => crate::ask::ask_choice(input, confirm).await?,
        "run_command" => crate::commands::run_command(input, confirm, shell, allowed).await?,
        "remember" => crate::memory::remember(memory, input, unix_now())?,
        "forget" => crate::memory::forget(memory, input)?,
        "wait_until_ready" => crate::ready::wait_until_ready(client, token, input).await?,
        "secure_vps" => crate::servers::secure_vps(client, token, input, confirm, servers).await?,
        "restrict_ssh" => {
            crate::servers::restrict_ssh(client, token, input, confirm, servers).await?
        }
        "read_skill" => return read_skill(input),
        "my_services" => services::my_services(client, token).await?,
        "open_dashboard" => crate::dashboard::open_dashboard(browser),
        "server_catalog" => services::server_catalog(client, token, input).await?,
        "server_stock" => services::server_stock(client, token, input).await?,
        "plan_prices" => services::plan_prices(client, token, input).await?,
        "service_health" => services::service_health(client, token, input).await?,
        "credit_balance" => {
            credit_balance(&read(client, token, account::CREDIT_SNAPSHOT_URL).await?)
        }
        "credit_history" => {
            credit_history(&read(client, token, account::CREDIT_SUMMARY_URL).await?)
        }
        "card_subscriptions" => {
            card_subscriptions(&read(client, token, account::SUBSCRIPTIONS_URL).await?)
        }
        "rpc_usage" => rpc_usage(&read(client, token, account::RPC_USAGE_URL).await?),
        "ai_usage" => ai_usage(&read(client, token, ai::USAGE_URL).await?),
        "x_search" => crate::x_search::run(client, token, input).await?,
        other => run_x_tool(other, input, client, token, confirm, browser).await?,
    };
    serde_json::to_string(&value).map_err(|e| e.to_string())
}

pub(super) async fn run_x_tool(
    name: &str,
    input: &Value,
    client: &AuthClient,
    token: &SecretString,
    confirm: Option<&dyn crate::confirm::Confirm>,
    browser: Option<&dyn crate::dashboard::Browser>,
) -> Result<Value, String> {
    use crate::x_actions::TargetPostMutation;
    match name {
        "x_list_accounts" => crate::x_accounts::list_accounts(client, token, input).await,
        "x_link_account" => {
            crate::x_accounts::link_account(client, token, input, confirm, browser).await
        }
        "x_set_default_account" => {
            crate::x_accounts::set_default_account(client, token, input, confirm).await
        }
        "x_unlink_account" => {
            crate::x_accounts::unlink_account(client, token, input, confirm).await
        }
        "x_get_post" => crate::x_actions::get_post(client, token, input).await,
        "x_get_posts" => crate::x_actions::get_posts(client, token, input).await,
        "x_get_user_posts" => crate::x_actions::get_user_posts(client, token, input).await,
        "x_get_user" => crate::x_actions::get_user(client, token, input).await,
        "x_create_post" => crate::x_actions::create_post(client, token, input, confirm).await,
        "x_delete_post" => {
            crate::x_actions::mutate_target_post(
                TargetPostMutation::Delete,
                client,
                token,
                input,
                confirm,
            )
            .await
        }
        "x_like_post" => {
            crate::x_actions::mutate_target_post(
                TargetPostMutation::Like,
                client,
                token,
                input,
                confirm,
            )
            .await
        }
        "x_unlike_post" => {
            crate::x_actions::mutate_target_post(
                TargetPostMutation::Unlike,
                client,
                token,
                input,
                confirm,
            )
            .await
        }
        "x_repost_post" => {
            crate::x_actions::mutate_target_post(
                TargetPostMutation::Repost,
                client,
                token,
                input,
                confirm,
            )
            .await
        }
        "x_unrepost_post" => {
            crate::x_actions::mutate_target_post(
                TargetPostMutation::Unrepost,
                client,
                token,
                input,
                confirm,
            )
            .await
        }
        other => Err(format!("there is no tool named {other}")),
    }
}

/// A skill's text, by the name in `input`.
pub(super) fn read_skill(input: &Value) -> Result<String, String> {
    let name = input
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    erpc_skills::get(name)
        .map(|skill| skill.body.to_owned())
        .ok_or_else(|| format!("there is no skill named {name:?}"))
}

/// Reads a reply, with the error as the model should read it.
pub(crate) async fn read(
    client: &AuthClient,
    token: &SecretString,
    url: &str,
) -> Result<Value, String> {
    account::read(client, token, url)
        .await
        .map_err(|e| match e {
            ApiError::Unauthorized => {
                "the session was refused; the user should run `erpc login`".to_owned()
            }
            other => format!("user-api did not answer: {other}"),
        })
}

/// The named fields of an object, in that order; the rest is left out.
pub(crate) fn pick(value: &Value, fields: &[&str]) -> Value {
    let mut out = Map::new();
    for field in fields {
        if let Some(v) = value.get(*field) {
            out.insert((*field).to_owned(), v.clone());
        }
    }
    Value::Object(out)
}

/// `pick` over each element of an array field.
pub(super) fn pick_each(value: &Value, field: &str, fields: &[&str]) -> Value {
    Value::Array(
        value
            .get(field)
            .and_then(Value::as_array)
            .map(|items| items.iter().map(|item| pick(item, fields)).collect())
            .unwrap_or_default(),
    )
}

pub(super) fn credit_balance(reply: &Value) -> Value {
    let m = reply.get("message").unwrap_or(&Value::Null);
    let mut out = pick(
        m,
        &[
            "alertLevel",
            "burnRateCentsPerHour",
            "timeToZeroHours",
            "quoteTimestamp",
        ],
    );
    out["balance"] = pick(
        m.get("balance").unwrap_or(&Value::Null),
        &[
            "balanceCents",
            "lifetimePurchasedCents",
            "lifetimeConsumedCents",
            "balanceUpdatedAtIso",
        ],
    );
    out["hourlyResources"] = pick_each(
        m,
        "hourlyResources",
        &[
            "productType",
            "userProductId",
            "productName",
            "status",
            "hourlyCents",
            "suspendedAtIso",
            "scheduledCancelAtIso",
            "endHourlyEligible",
            "endHourlyBlockedReason",
            "isBundleChild",
        ],
    );
    let monthly: Vec<Value> = m
        .get("creditMonthlyResources")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    let mut entry = pick(
                        item,
                        &[
                            "productType",
                            "productName",
                            "status",
                            "monthlyCents",
                            "tier",
                        ],
                    );
                    entry["funding"] = pick(
                        item.get("funding").unwrap_or(&Value::Null),
                        &[
                            "state",
                            "nextDebitAtIso",
                            "requiredCents",
                            "shortfallCents",
                            "suspendedAtIso",
                        ],
                    );
                    entry
                })
                .collect()
        })
        .unwrap_or_default();
    out["creditMonthlyResources"] = Value::Array(monthly);
    let forecast = m.get("balanceForecast").unwrap_or(&Value::Null);
    let mut summary = pick(
        forecast,
        &[
            "state",
            "horizonEndIso",
            "horizonHourlyChargesCents",
            "horizonCreditMonthlyChargesCents",
            "horizonShortfallCents",
            "horizonTopUpCents",
        ],
    );
    summary["firstShortfall"] = forecast.get("firstShortfall").map_or(Value::Null, |s| {
        pick(s, &["source", "productType", "atIso", "shortfallCents"])
    });
    out["balanceForecast"] = summary;
    out
}

pub(super) fn credit_history(reply: &Value) -> Value {
    pick(reply, &["bucket", "createdAtFrom", "createdAtTo", "data"])
}
