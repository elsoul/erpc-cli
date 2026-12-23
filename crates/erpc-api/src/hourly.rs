// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Hourly products, paid from ERPC Credit: the catalogue of what can be
//! started and its price per hour, and starting and ending one.
//!
//! Each family is one start route and the end route that stops what it
//! starts. The routes and the fields each takes are fixed here, so a call
//! can only reach a route this table names and only carry the fields that
//! route reads: what the values are is user-api's to check.

use erpc_auth::AuthClient;
use erpc_auth::credential::Audience;
use secrecy::SecretString;
use serde_json::{Map, Value};

use crate::ApiError;

/// The hourly catalogue: per family, its routes and each plan's price per
/// hour.
pub const CATALOG_URL: &str = "https://user-api.erpc.global/v3/billing/hourly-catalog";

const BASE: &str = "https://user-api.erpc.global";

/// One family of hourly products.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Family {
    /// The name the catalogue uses.
    pub name: &'static str,
    /// The route that starts one.
    pub start_path: &'static str,
    /// The route that ends one.
    pub end_path: &'static str,
    /// The fields the start route requires.
    pub required: &'static [&'static str],
    /// The fields it also takes.
    pub optional: &'static [&'static str],
    /// The field the end route names the product by.
    pub end_id: &'static str,
}

const fn family(
    name: &'static str,
    start_path: &'static str,
    end_path: &'static str,
    required: &'static [&'static str],
    optional: &'static [&'static str],
    end_id: &'static str,
) -> Family {
    Family {
        name,
        start_path,
        end_path,
        required,
        optional,
        end_id,
    }
}

/// Every family, as user-api's routes define them.
pub const FAMILIES: &[Family] = &[
    family(
        "erpc",
        "/v3/erpc/start-hourly",
        "/v3/erpc/end-hourly",
        &["productId"],
        &[],
        "userErpcPlanHourlyId",
    ),
    family(
        "ai",
        "/v3/ai/start-hourly",
        "/v3/ai/end-hourly",
        &["productId"],
        &[],
        "userSlvAiPlanHourlyId",
    ),
    family(
        "vps",
        "/v3/vps/start-hourly",
        "/v3/vps/end-hourly",
        &["productId", "region"],
        &[],
        "userVpsId",
    ),
    family(
        "baremetal",
        "/v3/baremetal/start-hourly",
        "/v3/baremetal/end-hourly",
        &["productId", "region"],
        &[],
        "userBareMetalId",
    ),
    // A GPU is one product sold as a tier in a region, Spot or on demand, so
    // its start names those and no productId. It runs for the minutes given
    // and ends by itself; `maxBudgetEurCents` is the most it may cost.
    family(
        "gpu",
        "/v3/gpu/start-hourly",
        "/v3/gpu/end-hourly",
        &[
            "tier",
            "region",
            "provisioningModel",
            "maxRunDurationMinutes",
        ],
        &["maxBudgetEurCents"],
        "userGpuInstanceId",
    ),
    family(
        "grpc",
        "/v3/grpc/start-hourly",
        "/v3/grpc/end-hourly",
        &["productId", "ip"],
        &[],
        "userGrpcId",
    ),
    family(
        "grpc-bundle",
        "/v3/grpc/start-hourly-bundle",
        "/v3/grpc/end-hourly",
        &["productId"],
        &[],
        "userGrpcId",
    ),
    family(
        "geyser-grpc",
        "/v3/geyser-grpc/start-hourly",
        "/v3/geyser-grpc/end-hourly",
        &["productId", "region", "whitelistIp"],
        &[],
        "geyserGrpcId",
    ),
    family(
        "shreds-shared",
        "/v3/shreds-shared/start-hourly",
        "/v3/shreds-shared/end-hourly",
        &["productId", "ip"],
        &[],
        "userShredsId",
    ),
    family(
        "shreds-bundle",
        "/v3/shreds-shared/start-hourly-bundle",
        "/v3/shreds-shared/end-hourly",
        &["productId"],
        &[],
        "userShredsId",
    ),
    family(
        "direct-shreds",
        "/v3/direct-shreds/start-hourly",
        "/v3/direct-shreds/end-hourly",
        &["productId", "region", "serverType"],
        &["blockEngineRegion", "whitelistIps", "destPorts"],
        "directShredsId",
    ),
    family(
        "epic-shreds-direct",
        "/v3/epic-shreds-direct/start-hourly",
        "/v3/epic-shreds-direct/end-hourly",
        &["destination"],
        &[],
        "userEpicShredsDirectId",
    ),
    family(
        "user-unlimited",
        "/v3/user-unlimited/start-hourly",
        "/v3/user-unlimited/end-hourly",
        &["productId", "region"],
        &[],
        "userUnlimitedId",
    ),
    family(
        "rpc-index",
        "/v3/rpc-index/start-hourly",
        "/v3/rpc-index/end-hourly",
        &["productId", "region"],
        &["validatorType"],
        "rpcIndexId",
    ),
    family(
        "bundle",
        "/v3/bundle/start-hourly",
        "/v3/bundle/end-hourly",
        &["productId", "region"],
        // It also reads `grpcWhitelistIp` and `shredsWhitelistIp`, only to
        // refuse a start that names an address.
        &["grpcPlan", "shredsPlan"],
        "userBundleId",
    ),
    family(
        "stream-bundle",
        "/v3/bundle/start-hourly-stream",
        "/v3/bundle/end-hourly",
        &["productId", "region"],
        &[
            "grpcPlan",
            "shredsPlan",
            "dedicatedServerType",
            "grpcWhitelistIp",
            "shredsWhitelistIp",
            "dedicatedBlockEngineRegion",
            "dedicatedWhitelistIps",
            "dedicatedDestPorts",
        ],
        "userBundleId",
    ),
    // UDP Forwarding's start routes take no body: each family has one plan,
    // and the catalogue lists Premium only for accounts it is on sale to.
    family(
        "udp-forwarding",
        "/v3/udp-forwarding/start-hourly",
        "/v3/udp-forwarding/end-hourly",
        &[],
        &[],
        "subscriptionId",
    ),
    family(
        "udp-forwarding-premium",
        "/v3/udp-forwarding-premium/start-hourly",
        "/v3/udp-forwarding-premium/end-hourly",
        &[],
        &[],
        "subscriptionId",
    ),
];

/// The family whose end route stops a product of the credit snapshot's
/// `productType` (`hourlyResources[].productType`).
#[must_use]
pub fn for_product_type(product_type: &str) -> Option<&'static Family> {
    let name = match product_type {
        "vps" => "vps",
        "bare_metal" => "baremetal",
        "gpu" => "gpu",
        "grpc" => "grpc",
        "shreds" => "shreds-shared",
        "unlimited" => "user-unlimited",
        "direct_shreds" => "direct-shreds",
        "geyser_grpc" => "geyser-grpc",
        "rpc_index" => "rpc-index",
        "bundle" => "bundle",
        "epic_shreds_direct" => "epic-shreds-direct",
        "erpc_plan" => "erpc",
        "slv_ai_plan" => "ai",
        "one_hop_direct" => "udp-forwarding",
        "udp_forwarding_premium" => "udp-forwarding-premium",
        _ => return None,
    };
    find(name)
}

/// The family named `name`.
#[must_use]
pub fn find(name: &str) -> Option<&'static Family> {
    FAMILIES.iter().find(|f| f.name == name)
}

impl Family {
    /// The start body from `fields`: the required ones present, nothing
    /// the route does not take.
    ///
    /// # Errors
    ///
    /// Says which field is missing or not this route's.
    pub fn start_body(&self, fields: &Map<String, Value>) -> Result<Value, String> {
        for key in fields.keys() {
            if !self.required.contains(&key.as_str()) && !self.optional.contains(&key.as_str()) {
                return Err(format!(
                    "{} does not take {key}; it takes {}",
                    self.name,
                    self.required
                        .iter()
                        .chain(self.optional)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        for key in self.required {
            if fields.get(*key).is_none_or(Value::is_null) {
                return Err(format!("{} needs {key}", self.name));
            }
        }
        Ok(Value::Object(fields.clone()))
    }
}

/// What user-api answered a start or an end: the status and the reply.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The reply, or `null` when it was not JSON.
    pub body: Value,
}

async fn post(
    client: &AuthClient,
    access_token: &SecretString,
    path: &str,
    body: &Value,
    idempotency_key: Option<&str>,
) -> Result<Reply, ApiError> {
    let url = format!("{BASE}{path}");
    let bytes = serde_json::to_vec(body).map_err(|e| ApiError::Malformed(e.to_string()))?;
    let (status, text) = client
        .post_with_token(
            Audience::AuthApi,
            &url,
            access_token,
            bytes,
            idempotency_key,
        )
        .await?;
    if status == 401 {
        return Err(ApiError::Unauthorized);
    }
    Ok(Reply {
        status,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
    })
}

/// Starts a product of `family` with `body` (from [`Family::start_body`]).
/// `idempotency_key` names the purchase: the same key sent again is answered
/// with what its first request started, and another key buys another one. A
/// start whose answer did not say what became of it is sent again with its key.
///
/// # Errors
///
/// [`ApiError::Unauthorized`] for a refused session, or the transport's
/// error. A refusal user-api answers (no credit, no stock, no card
/// authorisation) is a [`Reply`] with its status.
pub async fn start(
    client: &AuthClient,
    access_token: &SecretString,
    family: &Family,
    body: &Value,
    idempotency_key: &str,
) -> Result<Reply, ApiError> {
    let (path, key) = start_call(family, idempotency_key);
    post(client, access_token, path, body, key).await
}

/// The route a start of `family` goes to and the key it carries: every one
/// does, and a route that reads none leaves it.
const fn start_call<'a>(family: &'a Family, key: &'a str) -> (&'a str, Option<&'a str>) {
    (family.start_path, Some(key))
}

/// Ends the product of `family` user-api knows as `id`.
///
/// # Errors
///
/// As [`start`].
pub async fn end(
    client: &AuthClient,
    access_token: &SecretString,
    family: &Family,
    id: &Value,
) -> Result<Reply, ApiError> {
    let mut body = Map::new();
    body.insert(family.end_id.to_owned(), id.clone());
    post(
        client,
        access_token,
        family.end_path,
        &Value::Object(body),
        None,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{FAMILIES, find};
    use serde_json::{Map, json};

    #[test]
    fn every_route_is_user_apis_and_every_family_is_found_by_name() {
        for f in FAMILIES {
            assert!(
                f.start_path.starts_with("/v3/") && f.start_path.contains("/start-hourly"),
                "{}",
                f.name
            );
            assert!(
                f.end_path.starts_with("/v3/") && f.end_path.ends_with("/end-hourly"),
                "{}",
                f.name
            );
            assert_eq!(find(f.name), Some(f));
            assert_eq!(
                super::start_call(f, "key"),
                (f.start_path, Some("key")),
                "{}",
                f.name
            );
        }
        assert_eq!(find("nope"), None);
        assert_eq!(
            super::for_product_type("bare_metal").map(|f| f.name),
            Some("baremetal")
        );
        assert_eq!(super::for_product_type("storage"), None);
    }

    #[test]
    fn a_start_body_has_the_required_fields_and_nothing_else() {
        let vps = find("vps").expect("vps");
        let ok = json!({ "productId": "prod_x", "region": "frankfurt" });
        assert_eq!(
            vps.start_body(ok.as_object().expect("object")),
            Ok(ok.clone())
        );
        let missing = json!({ "productId": "prod_x" });
        assert!(
            vps.start_body(missing.as_object().expect("object"))
                .is_err()
        );
        let extra = json!({ "productId": "prod_x", "region": "frankfurt", "price": 0 });
        assert!(vps.start_body(extra.as_object().expect("object")).is_err());
        // A Bundle's addresses are registered after its start, which user-api
        // refuses with one in it.
        let bundle = find("bundle").expect("bundle");
        assert!(bundle.start_body(ok.as_object().expect("object")).is_ok());
        for address in ["grpcWhitelistIp", "shredsWhitelistIp"] {
            let mut named = ok.clone();
            named[address] = json!("203.0.113.10");
            assert!(
                bundle
                    .start_body(named.as_object().expect("object"))
                    .is_err_and(|why| why.contains(address))
            );
        }
    }

    #[test]
    fn a_dedicated_node_start_takes_what_its_route_reads_and_never_an_identity() {
        // user-api generates the node's validator identity and refuses a
        // start that names one, so the start is refused here before it is
        // sent, and the catalogue does not offer the field. A Dedicated gRPC
        // server is running already: its start names the address allowed to
        // reach it and chooses no validator type.
        for (name, ok) in [
            (
                "geyser-grpc",
                json!({ "productId": "prod_x", "region": "frankfurt", "whitelistIp": "203.0.113.10" }),
            ),
            (
                "rpc-index",
                json!({ "productId": "prod_x", "region": "frankfurt", "validatorType": "agave" }),
            ),
        ] {
            let family = find(name).expect(name);
            assert_eq!(
                family.start_body(ok.as_object().expect("object")),
                Ok(ok.clone()),
                "{name}"
            );
            let mut identity = ok;
            identity["identityPubkey"] = json!("x");
            let refused = family
                .start_body(identity.as_object().expect("object"))
                .expect_err(name);
            assert!(
                refused.contains("does not take identityPubkey"),
                "{refused}"
            );
        }
        let grpc = find("geyser-grpc").expect("geyser-grpc");
        let open = json!({ "productId": "prod_x", "region": "frankfurt" });
        assert_eq!(
            grpc.start_body(open.as_object().expect("object")),
            Err("geyser-grpc needs whitelistIp".to_owned())
        );
        let mut typed = open;
        typed["whitelistIp"] = json!("203.0.113.10");
        typed["validatorType"] = json!("agave");
        assert!(
            grpc.start_body(typed.as_object().expect("object"))
                .is_err_and(|why| why.contains("validatorType"))
        );
    }

    #[test]
    fn a_gpu_start_names_a_tier_a_region_and_its_time_and_never_a_product_id() {
        let gpu = find("gpu").expect("gpu");
        assert_eq!(gpu.start_path, "/v3/gpu/start-hourly");
        assert_eq!(gpu.end_id, "userGpuInstanceId");
        assert_eq!(super::for_product_type("gpu"), Some(gpu));
        let ok = json!({
            "tier": "l4_24gb",
            "region": "europe",
            "provisioningModel": "spot",
            "maxRunDurationMinutes": 120,
            "maxBudgetEurCents": 156,
        });
        assert_eq!(
            gpu.start_body(ok.as_object().expect("object")),
            Ok(ok.clone())
        );
        // user-api's start route is strict: a productId is refused there, so
        // it is refused here before anything is sent.
        let mut named = ok.clone();
        named["productId"] = json!("prod_x");
        assert!(gpu.start_body(named.as_object().expect("object")).is_err());
        // With no time given it would have no end of its own.
        let mut untimed = ok;
        untimed
            .as_object_mut()
            .expect("object")
            .remove("maxRunDurationMinutes");
        assert_eq!(
            gpu.start_body(untimed.as_object().expect("object")),
            Err("gpu needs maxRunDurationMinutes".to_owned())
        );
    }

    #[test]
    fn a_start_that_requires_nothing_is_an_empty_body_that_takes_no_field() {
        for name in ["udp-forwarding", "udp-forwarding-premium"] {
            let udp = find(name).expect(name);
            assert_eq!(udp.start_body(&Map::new()), Ok(json!({})), "{name}");
            let stray = json!({ "subscriptionId": 7 });
            assert!(
                udp.start_body(stray.as_object().expect("object")).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn both_udp_forwarding_families_are_found_by_name_and_by_product_type() {
        let premium = find("udp-forwarding-premium").expect("premium");
        assert_eq!(
            premium.start_path,
            "/v3/udp-forwarding-premium/start-hourly"
        );
        assert_eq!(premium.end_path, "/v3/udp-forwarding-premium/end-hourly");
        assert_eq!(premium.end_id, "subscriptionId");
        assert_eq!(
            super::for_product_type("one_hop_direct").map(|f| f.name),
            Some("udp-forwarding")
        );
        assert_eq!(
            super::for_product_type("udp_forwarding_premium").map(|f| f.name),
            Some("udp-forwarding-premium")
        );
    }
}
