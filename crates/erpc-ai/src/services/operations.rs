// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{AuthClient, SecretString, Value, account, arg, json, pick};

/// How each region has answered `service` over the last 30 days.
pub(crate) async fn service_health(
    client: &AuthClient,
    token: &SecretString,
    input: &Value,
) -> Result<Value, String> {
    let service = arg(input, "service").unwrap_or_default();
    if !["rpc", "grpc", "shreds"].contains(&service) {
        return Err("service must be one of rpc, grpc, shreds".to_owned());
    }
    let reply = account::read_query(
        client,
        token,
        account::HEALTH_URL,
        &[("service", service), ("window", "30d")],
    )
    .await
    .map_err(|e| format!("user-api did not answer: {e}"))?;
    let m = reply.get("message").unwrap_or(&Value::Null);
    let regions: Vec<Value> = m
        .get("regions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|region| {
            let buckets = region
                .get("buckets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let (mut probes, mut ok, mut latency, mut timed) = (0.0, 0.0, 0.0, 0.0);
            for b in &buckets {
                let n = b.get("probeCount").and_then(Value::as_f64).unwrap_or(0.0);
                probes += n;
                ok += n * b.get("successRate").and_then(Value::as_f64).unwrap_or(0.0);
                if let Some(ms) = b.get("avgLatencyMs").and_then(Value::as_f64) {
                    latency += n * ms;
                    timed += n;
                }
            }
            let mut out = pick(region, &["region", "currentStatus"]);
            out["successRate"] = if probes > 0.0 {
                json!((ok / probes * 10_000.0).round() / 10_000.0)
            } else {
                Value::Null
            };
            out["avgLatencyMs"] = if timed > 0.0 {
                json!((latency / timed).round())
            } else {
                Value::Null
            };
            out
        })
        .collect();
    Ok(json!({
        "service": service,
        "window": "30d",
        "generatedAt": m.get("generatedAt"),
        "regions": regions,
    }))
}
