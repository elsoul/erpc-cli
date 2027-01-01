// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! ERPC GPU for the assistant: an NVIDIA GPU machine rented by the hour from
//! ERPC Credit, for training and fine-tuning models.
//!
//! It is started and ended as the hourly family `gpu`. What sets it apart
//! from the other hourly products is said to the person before they say yes:
//! it runs for the time asked and ends by itself, a budget is the most it may
//! cost, a Spot one can be stopped at any moment, and its disk is deleted
//! when it ends. Adding to its time is here too, and asks first.

use erpc_api::{ApiError, gpu, hourly};

use erpc_auth::AuthClient;

use secrecy::SecretString;

use serde_json::{Map, Value, json};

use crate::confirm::{Confirm, Confirmation};

use crate::i18n::t;

use crate::tools::{pick, read};

/// The regions a GPU is sold in, as a person is told them. One this table
/// does not have is named by user-api's own word for it.
const REGIONS: &[(&str, &str)] = &[
    ("europe", "Europe (Netherlands)"),
    ("us", "US (Iowa)"),
    ("tokyo", "Asia (Tokyo)"),
];

/// What names the plan a start is priced by.
const PLAN_FIELDS: [&str; 3] = ["tier", "region", "provisioningModel"];

/// What is passed on of a GPU: its id (which waiting for it, adding to its
/// time and ending it take), what it is, its state, what it has cost and may
/// cost, when it ends, where it is logged in to, until when room for it is
/// looked for while it is being set up, and why one that did not start did
/// not. Nothing of the machine under it.
pub(crate) const INSTANCE_FIELDS: &[&str] = &[
    "userGpuInstanceId",
    "status",
    "tier",
    "region",
    "provisioningModel",
    "hourlyCents",
    "spentEurCents",
    "maxBudgetEurCents",
    "maxRunDurationMinutes",
    "expiresAt",
    "remainingSeconds",
    "sshHost",
    "createdAt",
    "activatedAt",
    "terminalReason",
    "capacityWaitUntil",
];

/// The shortest and the longest a GPU may be asked to run, in minutes:
/// user-api refuses a start outside them.
const MIN_MINUTES: u64 = 30;

const MAX_MINUTES: u64 = 1440;

/// What the model is told of a GPU start's fields, with the catalogue.
pub(crate) const START_NOTE: &str = "tier, region and provisioningModel as one plan lists them. \
     maxRunDurationMinutes is how long it runs before it ends by itself, in minutes, 30 to 1440. \
     maxBudgetEurCents is the most it may cost, in euro cents, and at least one hour's price: \
     give it only when the user names a budget, otherwise it is the price of the time asked. \
     The cost is the minutes divided by 60 and rounded up to whole hours, times the price per \
     hour: 30 minutes costs a whole hour, so never name an amount for less than one hour. Say \
     gpu and regionName to the user, not tier and region. spot costs less and can be stopped at any moment; on_demand is not \
     stopped early. Its disk is deleted when it ends.";

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or_default()
}

/// A region as a person is told it.
fn region_name(region: &str) -> &str {
    REGIONS
        .iter()
        .find(|(code, _)| *code == region)
        .map_or(region, |(_, name)| name)
}

/// A tier as a person reads it: `l4_24gb` is `NVIDIA L4 24GB`.
fn tier_name(tier: &str) -> String {
    format!("NVIDIA {}", tier.replace('_', " ").to_uppercase())
}

fn model_name(model: &str) -> &str {
    match model {
        "spot" => "Spot",
        "on_demand" => "On-demand",
        other => other,
    }
}

/// What a GPU is called: `ERPC GPU (NVIDIA L4 24GB), Spot`.
fn product_name(of: &Value) -> String {
    format!(
        "ERPC GPU ({}), {}",
        tier_name(text(of, "tier")),
        model_name(text(of, "provisioningModel"))
    )
}

/// Euros from whole cents, as a person reads them: `€1.56`.
fn euros(cents: u64) -> String {
    format!("€{}.{:02}", cents / 100, cents % 100)
}

/// Minutes as a person reads them: `2 h 30 min`.
fn duration(minutes: u64) -> String {
    match (minutes / 60, minutes % 60) {
        (0, m) => t!("confirm.gpu.minutes", m),
        (h, 0) => t!("confirm.gpu.hours", h),
        (h, m) => t!("confirm.gpu.hours_minutes", h, m),
    }
}

/// Whether a GPU is being set up, running or on its way out: one that has
/// ended, was stopped or failed is no longer the account's to use.
pub(crate) fn is_live(row: &Value) -> bool {
    matches!(text(row, "status"), "provisioning" | "active" | "stopping")
}

/// A catalogue plan as the model is given it: what its start takes, the
/// names to say, and the price per hour. Every GPU plan is the same
/// product, so its `productId` tells nothing apart and is left out.
pub(crate) fn catalog_plan(plan: &Value) -> Value {
    let mut out = pick(plan, &PLAN_FIELDS);
    out["gpu"] = json!(tier_name(text(plan, "tier")));
    out["regionName"] = json!(region_name(text(plan, "region")));
    if let Some(cents) = plan.get("hourlyCents").and_then(Value::as_f64) {
        out["eurPerHour"] = json!(cents / 100.0);
    }
    out
}

/// A GPU start, as the person is asked about it and as it is sent.
#[derive(Debug, PartialEq)]
pub(crate) struct Start<'a> {
    /// The catalogue's plan for the tier, region and Spot or on demand
    /// asked for: where the price is read.
    pub(crate) plan: &'a Value,
    hourly_cents: u64,
    minutes: u64,
    budget_cents: u64,
}

mod setup;

pub(crate) use setup::{extend_gpu, extend_gpu_schema, instance_of};
#[cfg(test)]
use setup::{extend_question, extended};

#[cfg(test)]
mod tests {
    use erpc_api::hourly::Reply;
    use erpc_core::i18n::Lang;
    use serde_json::{Value, json};

    use super::{
        INSTANCE_FIELDS, Start, catalog_plan, extend_question, extended, instance_of, is_live,
    };
    use crate::i18n::speaking;

    fn plans() -> Vec<Value> {
        vec![
            json!({ "productId": "prod_gpu", "priceId": "gpu_l4_spot_europe_v1", "hourlyCents": 78,
                    "tier": "l4_24gb", "region": "europe", "provisioningModel": "spot" }),
            json!({ "productId": "prod_gpu", "priceId": "gpu_l4_on_demand_europe_v1", "hourlyCents": 128,
                    "tier": "l4_24gb", "region": "europe", "provisioningModel": "on_demand" }),
            json!({ "productId": "prod_gpu", "priceId": "gpu_l4_spot_tokyo_v1", "hourlyCents": 90,
                    "tier": "l4_24gb", "region": "tokyo", "provisioningModel": "spot" }),
        ]
    }

    fn fields(value: Value) -> serde_json::Map<String, Value> {
        match value {
            Value::Object(fields) => fields,
            other => panic!("a start's fields are an object, not {other}"),
        }
    }

    #[test]
    fn a_start_is_priced_by_the_plan_of_its_tier_region_and_model() {
        let plans = plans();
        // Every plan has the same productId: only the three together tell
        // which price is paid.
        let asked = fields(json!({
            "tier": "l4_24gb", "region": "europe", "provisioningModel": "on_demand",
            "maxRunDurationMinutes": 60,
        }));
        let start = Start::read(&plans, &asked).expect("on sale");
        assert_eq!(start.plan["priceId"], json!("gpu_l4_on_demand_europe_v1"));
        // One that is not in the catalogue is not on sale, whatever the
        // model was told before.
        let gone = fields(json!({
            "tier": "h100_80gb", "region": "tokyo", "provisioningModel": "spot",
            "maxRunDurationMinutes": 60,
        }));
        let refused = Start::read(&plans, &gone).expect_err("not on sale");
        assert!(refused.contains("no GPU is on sale"), "{refused}");
        // A start that names no plan matches none, not the first.
        let unnamed = fields(json!({ "maxRunDurationMinutes": 60 }));
        assert!(Start::read(&plans, &unnamed).is_err());
    }

    #[test]
    fn why_a_gpu_did_not_start_and_how_long_it_looks_for_room_are_passed_on() {
        let row = json!({
            "userGpuInstanceId": 101, "status": "failed",
            "terminalReason": "capacity_unavailable",
            "capacityWaitUntil": "2026-12-11T12:00:00.000Z",
            "machineName": "vm-1",
        });
        let said = instance_of(&json!({ "instance": row })).expect("an instance");
        assert_eq!(said["terminalReason"], json!("capacity_unavailable"));
        assert_eq!(said["capacityWaitUntil"], json!("2026-12-11T12:00:00.000Z"));
        assert!(said.get("machineName").is_none());
        // my_services lists a GPU by the same fields.
        assert!(INSTANCE_FIELDS.contains(&"terminalReason"));
        assert!(INSTANCE_FIELDS.contains(&"capacityWaitUntil"));
        // A row without them passes on none: nothing is invented.
        let plain =
            instance_of(&json!({ "instance": { "userGpuInstanceId": 101 } })).expect("an instance");
        assert!(plain.get("terminalReason").is_none());
        assert!(plain.get("capacityWaitUntil").is_none());
    }

    #[test]
    fn a_budget_below_one_hour_of_the_gpu_is_refused_and_the_amount_that_passes_is_said() {
        let plans = plans();
        let named = |cents: u64| {
            fields(json!({
                "tier": "l4_24gb", "region": "europe", "provisioningModel": "spot",
                "maxRunDurationMinutes": 60, "maxBudgetEurCents": cents,
            }))
        };
        // One hour is €0.78 (78 cents): a cent less is refused with the
        // amount that is enough; exactly one hour passes.
        let refused = Start::read(&plans, &named(77)).expect_err("below an hour");
        assert!(refused.contains("€0.78"), "{refused}");
        assert!(refused.contains("77"), "{refused}");
        assert!(Start::read(&plans, &named(0)).is_err());
        assert!(Start::read(&plans, &named(78)).is_ok());
    }

    #[test]
    fn a_run_time_outside_30_to_1440_minutes_is_refused_and_the_ends_pass() {
        let plans = plans();
        let minutes = |m: u64| {
            fields(json!({
                "tier": "l4_24gb", "region": "europe", "provisioningModel": "spot",
                "maxRunDurationMinutes": m,
            }))
        };
        for outside in [0, 1, 29, 1441, 100_000] {
            let refused = Start::read(&plans, &minutes(outside)).expect_err("outside the range");
            assert!(
                refused.contains("30") && refused.contains("1440"),
                "{outside}: {refused}"
            );
        }
        for inside in [30, 31, 1439, 1440] {
            assert!(Start::read(&plans, &minutes(inside)).is_ok(), "{inside}");
        }
    }

    #[test]
    fn the_budget_sent_is_the_budget_shown() {
        let plans = plans();
        // No budget named: the price of the hours asked, a started hour
        // counted whole (150 minutes are 3 hours at €0.78).
        let asked = fields(json!({
            "tier": "l4_24gb", "region": "europe", "provisioningModel": "spot",
            "maxRunDurationMinutes": 150,
        }));
        let start = Start::read(&plans, &asked).expect("on sale");
        let shown = start.lines();
        assert!(
            shown.iter().any(|(_, value)| value.contains("€2.34")),
            "{shown:?}"
        );
        assert_eq!(
            start.body(Value::Object(asked.clone()))["maxBudgetEurCents"],
            json!(234)
        );
        // A budget the user named is the one shown and sent.
        let mut named = asked;
        named.insert("maxBudgetEurCents".to_owned(), json!(500));
        let start = Start::read(&plans, &named).expect("on sale");
        assert!(
            start
                .lines()
                .iter()
                .any(|(_, value)| value.contains("€5.00"))
        );
        assert_eq!(
            start.body(Value::Object(named.clone()))["maxBudgetEurCents"],
            json!(500)
        );
        // Minutes or cents that are not whole numbers are refused here.
        named.insert("maxRunDurationMinutes".to_owned(), json!("two hours"));
        assert!(Start::read(&plans, &named).is_err());
    }

    #[test]
    fn the_person_is_told_what_a_gpu_costs_how_long_it_runs_and_what_is_lost() {
        let plans = plans();
        let spot = fields(json!({
            "tier": "l4_24gb", "region": "tokyo", "provisioningModel": "spot",
            "maxRunDurationMinutes": 120,
        }));
        let start = Start::read(&plans, &spot).expect("on sale");
        let product = start.product();
        assert_eq!(product, "ERPC GPU (NVIDIA L4 24GB), Spot");
        let title = start.title(&product);
        assert!(title.contains("2 h"), "{title}");
        let said: Vec<String> = start.lines().into_iter().map(|(_, value)| value).collect();
        let said = said.join("\n");
        // The region by its name, not by user-api's word for it.
        assert!(said.contains("Asia (Tokyo)"), "{said}");
        assert!(!said.contains("tokyo"), "{said}");
        assert!(said.contains("€0.90 per hour"), "{said}");
        assert!(said.contains("ends by itself"), "{said}");
        assert!(said.contains("stopped at any moment"), "{said}");
        assert!(said.contains("disk is deleted"), "{said}");
        // On demand is not stopped early, so that is not said of it.
        let on_demand = fields(json!({
            "tier": "l4_24gb", "region": "europe", "provisioningModel": "on_demand",
            "maxRunDurationMinutes": 30,
        }));
        let start = Start::read(&plans, &on_demand).expect("on sale");
        assert_eq!(start.product(), "ERPC GPU (NVIDIA L4 24GB), On-demand");
        let said: Vec<String> = start.lines().into_iter().map(|(_, value)| value).collect();
        let said = said.join("\n");
        assert!(!said.contains("stopped at any moment"), "{said}");
        assert!(said.contains("30 min"), "{said}");
        assert!(said.contains("disk is deleted"), "{said}");
    }

    #[test]
    fn a_gpu_start_asks_in_the_language_of_the_run() {
        let plans = plans();
        let asked = fields(json!({
            "tier": "l4_24gb", "region": "europe", "provisioningModel": "spot",
            "maxRunDurationMinutes": 90,
        }));
        let start = Start::read(&plans, &asked).expect("on sale");
        for (lang, time) in [
            (Lang::Ja, "1 時間 30 分"),
            (Lang::Ru, "1 ч 30 мин"),
            (Lang::Zh, "1 小时 30 分钟"),
        ] {
            let (title, lines) = speaking(lang, || (start.title("GPU"), start.lines()));
            assert!(title.contains(time), "{lang:?}: {title}");
            assert!(!title.contains("Start "), "{lang:?}: {title}");
            // Every line has its words in that language: none falls back
            // to the key.
            for (label, value) in lines {
                assert!(!label.contains("confirm."), "{lang:?}: {label}");
                assert!(!value.contains("confirm."), "{lang:?}: {value}");
            }
        }
    }

    #[test]
    fn the_region_user_api_returns_is_told_by_its_name() {
        for (region, name) in [
            ("europe", "Europe (Netherlands)"),
            ("us", "US (Iowa)"),
            ("tokyo", "Asia (Tokyo)"),
        ] {
            let plan = catalog_plan(&json!({
                "tier": "l4_24gb", "region": region, "provisioningModel": "spot",
                "hourlyCents": 78,
            }));
            assert_eq!(plan["regionName"], json!(name), "{region}");
        }
    }

    #[test]
    fn the_model_is_given_a_plan_by_what_its_start_takes_and_the_names_to_say() {
        let plan = catalog_plan(&plans()[2]);
        assert_eq!(
            plan,
            json!({
                "tier": "l4_24gb", "region": "tokyo", "provisioningModel": "spot",
                "gpu": "NVIDIA L4 24GB", "regionName": "Asia (Tokyo)", "eurPerHour": 0.9,
            })
        );
        // A region this version has no name for keeps user-api's word.
        let new = catalog_plan(&json!({ "tier": "x_1gb", "region": "mars-1" }));
        assert_eq!(new["regionName"], json!("mars-1"));
    }

    #[test]
    fn only_a_gpu_being_set_up_running_or_stopping_is_the_accounts_now() {
        for (status, live) in [
            ("provisioning", true),
            ("active", true),
            ("stopping", true),
            ("terminated", false),
            ("preempted", false),
            ("failed", false),
        ] {
            assert_eq!(is_live(&json!({ "status": status })), live, "{status}");
        }
    }

    fn running() -> Value {
        json!({
            "userGpuInstanceId": 101, "status": "active", "tier": "a100_40gb",
            "region": "us", "provisioningModel": "on_demand", "hourlyCents": 514,
            "maxBudgetEurCents": 1028, "expiresAt": "2026-12-11T12:00:00.000Z",
        })
    }

    #[test]
    fn more_time_is_asked_for_with_the_price_the_end_now_and_the_budget() {
        let ask = extend_question(&running(), 101, 60, None);
        assert!(ask.title.contains("1 h"), "{}", ask.title);
        assert!(ask.title.contains("NVIDIA A100 40GB"), "{}", ask.title);
        let said: Vec<&str> = ask.lines.iter().map(|(_, value)| value.as_str()).collect();
        let said = said.join("\n");
        assert!(said.contains("gpu 101"), "{said}");
        assert!(said.contains("US (Iowa)"), "{said}");
        assert!(said.contains("€5.14 per hour"), "{said}");
        assert!(said.contains("2026-12-11T12:00:00.000Z"), "{said}");
        assert!(said.contains("€10.28"), "{said}");
        // A raised budget is shown as what it was and what it becomes.
        let ask = extend_question(&running(), 101, 60, Some(1542));
        let said: Vec<&str> = ask.lines.iter().map(|(_, value)| value.as_str()).collect();
        let said = said.join("\n");
        assert!(said.contains("€10.28") && said.contains("€15.42"), "{said}");
    }

    #[test]
    fn what_was_added_is_passed_on_without_the_machine_under_it() {
        let mut instance = running();
        instance["machineName"] = json!("vm-1");
        instance["priceId"] = json!("gpu_a100_on_demand_us_v1");
        instance["sshHost"] = json!("erpc@203.0.113.9");
        let added = extended(&Reply {
            status: 200,
            body: json!({
                "success": true, "workflowId": "wf-1", "workflowSignalDelivered": true,
                "clampedAdditionalMinutes": 45, "instance": instance,
            }),
        });
        assert_eq!(added["done"], json!(true));
        // Less than asked can be added: the model is told how much was.
        assert_eq!(added["clampedAdditionalMinutes"], json!(45));
        assert_eq!(added["gpu"]["sshHost"], json!("erpc@203.0.113.9"));
        assert!(added["gpu"].get("machineName").is_none());
        assert!(added["gpu"].get("priceId").is_none());
        assert!(added.get("workflowId").is_none());
        // A refusal keeps user-api's code, which says what would pass.
        let refused = extended(&Reply {
            status: 409,
            body: json!({
                "success": false, "code": "GPU_BUDGET_CAP_EXCEEDED",
                "message": "Extended GPU duration requires maxBudgetEurCents to be at least 1542 cents (current effective cap is 1028 cents).",
            }),
        });
        assert_eq!(refused["done"], json!(false));
        assert_eq!(refused["code"], json!("GPU_BUDGET_CAP_EXCEEDED"));
    }

    #[tokio::test]
    async fn no_time_is_added_without_someone_to_ask() {
        let client = erpc_auth::AuthClient::new().expect("client");
        let token = secrecy::SecretString::from("not-sent");
        let ask = json!({ "userGpuInstanceId": 101, "additionalMinutes": 60 });
        assert_eq!(
            super::extend_gpu(&client, &token, &ask, None).await,
            Err(crate::actions::NO_ONE_TO_ASK.to_owned())
        );
        // No minutes, or none at all, is refused before anything is read.
        let none = json!({ "userGpuInstanceId": 101, "additionalMinutes": 0 });
        assert!(
            super::extend_gpu(&client, &token, &none, None)
                .await
                .unwrap_err()
                .contains("additionalMinutes")
        );
    }
}
