// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::api_client::Api;
use super::catalog::{how_chosen, plan, reason};
use super::confirm::{AsWorker, Named, end_answerer, failed, worker};
use super::shared_rpc::{Server, existing, nearest_region};
use super::start_answer::StartRecord;
use super::start_record::{Sent, elsewhere_may_do, refused_hint, start_on_record};
use super::{
    CliError, Code, Confirm, Duration, Env, REGIONS, Resource, ResourceKind, Say, Spec, Start,
    Value, account, json,
};

/// Starts a new hourly VPS, once its price is answered (by the person, or
/// by `--yes`, which says it), and returns it as erpc.toml records it,
/// before it is ready: the caller puts it on record at once, then [`wait`]
/// and [`secure`] make it a server. Its request goes through `record`, so
/// that a start that gets no answer is sent again with the same key.
pub(crate) async fn buy(
    api: &Api,
    region: Option<&str>,
    asked_plan: Option<&str>,
    scope: &str,
    say: &Say,
    record: &mut dyn StartRecord,
) -> Result<Resource, CliError> {
    let region_asked = region.is_some();
    let region = match region {
        Some(r) if REGIONS.contains(&r) => r.to_owned(),
        Some(r) => {
            return Err(CliError::new(
                Code::Usage,
                t!(
                    "worker_vps.buy.bad_region",
                    region = r,
                    regions = REGIONS.join(", ")
                ),
            ));
        }
        None => nearest_region().to_owned(),
    };
    let chosen = plan(api, "vps", asked_plan).await?;
    let (product, cents) = (chosen.id.clone(), chosen.cents);
    let named = worker(&Spec::of_title(&chosen.name));
    say.line(&t!(
        "worker_vps.buy.buying",
        name = named.as_str(),
        product,
        how = how_chosen(asked_plan),
        price = format!("{:.4}", cents / 100.0),
        region,
        why = if region_asked {
            t!("worker_vps.buy.region_asked")
        } else {
            t!("worker_vps.buy.region_nearest")
        }
    ));
    // What `erpc ai`'s start asks names the product by its own name: here
    // it is said as the ERPC Worker it is.
    let confirm = AsWorker {
        inner: api.confirm_start()?,
        named: Named::Start {
            product: &chosen.name,
            worker: named,
        },
    };
    let confirm: &dyn Confirm = &confirm;
    let wanted = Start {
        key: String::new(),
        family: "vps".to_owned(),
        product: product.clone(),
        region: Some(region.clone()),
        ip: None,
    };
    let input = json!({ "family": "vps", "fields": { "productId": product, "region": region } });
    let sent = start_on_record(&wanted, "userVpsId", record, say, async |key| {
        erpc_ai::actions::start_hourly_product_with_key(
            &api.client,
            &api.token,
            &input,
            Some(confirm),
            key,
        )
        .await
    })
    .await?;
    let id = match sent {
        Sent::Made { id, .. } => id,
        // Refused, and its request is off the record but for `stays`
        // (`start_on_record`).
        Sent::Refused { started, stays } => {
            let error = failed(t!(
                "worker_vps.buy.not_started",
                status = started["httpStatus"],
                reason = reason(&started)
            ));
            let own =
                elsewhere_may_do(&started).then(|| t!("worker_vps.buy.other_region_hint", scope));
            return Err(match refused_hint(&started, stays.as_deref(), own) {
                Some(hint) => error.hint(hint),
                None => error,
            });
        }
    };
    say.line(&t!("worker_vps.buy.started", id));
    Ok(Resource {
        kind: ResourceKind::Vps,
        id,
        region: Some(region),
        hourly: true,
    })
}

/// The id of VPS `resource`.
pub(super) fn vps_id(resource: &Resource) -> Result<i64, CliError> {
    resource
        .id
        .parse()
        .map_err(|_| failed(t!("worker_vps.vps.bad_id", id = resource.id)))
}

/// Waits, up to five minutes, for VPS `resource` (one just bought, or one
/// on record from a deploy that stopped before it was ready) to be up. It
/// asks nothing, so it can run beside a build; at a terminal the two share
/// one spinner with tips ([`crate::worker::tips`]).
pub(crate) async fn wait(api: &Api, resource: &Resource, say: &Say) -> Result<(), CliError> {
    let id = vps_id(resource)?;
    let _waiting = crate::worker::tips::busy(say, t!("worker_vps.ready.waiting", id));
    let ready = erpc_ai::ready::wait_until_ready(
        &api.client,
        &api.token,
        &json!({ "family": "vps", "userVpsId": id }),
    )
    .await
    .map_err(|e| failed(t!("worker_vps.ready.failed", id, reason = e)))?;
    if ready["ready"] == json!(false) {
        return Err(failed(t!(
            "worker_vps.ready.failed",
            id,
            reason = ready["status"]
                .as_str()
                .map_or_else(|| t!("worker_vps.no_reason"), ToOwned::to_owned)
        )));
    }
    Ok(())
}

/// Once VPS `resource` is up ([`wait`]): makes it key-only, which shows
/// its host key and asks the person, or says it under `--yes`. Nothing
/// else may be printing then.
pub(crate) async fn secure(api: &Api, resource: &Resource) -> Result<Server, CliError> {
    let id = vps_id(resource)?;
    let mut server = existing(api, id, resource.hourly).await?;
    if server.resource.region.is_none() {
        server.resource.region.clone_from(&resource.region);
    }
    Ok(server)
}

/// Ends the hourly VPS `env` runs on, as `erpc worker delete
/// --release-server` asks: on its `--yes` (`yes`), else after the person's
/// yes.
pub(crate) async fn end(env: &Env, say: &Say, yes: bool) -> Result<Value, CliError> {
    let resource = env
        .resource
        .as_ref()
        .filter(|r| r.hourly)
        .ok_or_else(|| failed(t!("worker_vps.end.not_hourly")))?;
    let id: i64 = resource
        .id
        .parse()
        .map_err(|_| failed(t!("worker_vps.vps.bad_id", id = resource.id)))?;
    let product_type = match resource.kind {
        ResourceKind::BareMetal => "bare_metal",
        _ => "vps",
    };
    let kind = resource.kind.as_str();
    let api = Api::open().await?.releasing(yes);
    say.line(&t!("worker_vps.end.ending", kind, id));
    // What `erpc ai`'s end asks names an ERPC Worker by its product's name:
    // here it is said as the ERPC Worker it is.
    let answerer = end_answerer(api.confirm(), product_type, id);
    let ended = erpc_ai::actions::end_hourly_product(
        &api.client,
        &api.token,
        &json!({ "productType": product_type, "userProductId": id }),
        answerer.as_ref().map(|a| a as &dyn Confirm),
    )
    .await
    .map_err(failed)?;
    if ended["done"] != json!(true) {
        return Err(failed(t!(
            "worker_vps.end.failed",
            kind,
            id,
            answer = ended
        )));
    }
    Ok(ended)
}

/// How many looks at the account a VPS on record must be missing from,
/// and how far apart they are, before it is called missing: together
/// longer than user-api may take to list a VPS just bought
/// ([`erpc_ai::ready::UNLISTED`]) and than the credit snapshot is cached
/// ([`account::CREDIT_SNAPSHOT_CACHE`]), which the build checks.
pub(super) const GONE_WINDOW: (u32, Duration) = (6, Duration::from_secs(15));
const _: () = {
    let (looks, every) = GONE_WINDOW;
    let span = every.as_secs() * (looks as u64 - 1);
    assert!(span > erpc_ai::ready::UNLISTED.as_secs());
    assert!(span > account::CREDIT_SNAPSHOT_CACHE.as_secs());
};

/// What one look at the account shows of a VPS on record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seen {
    /// Among the account's VPSs, whatever their status, or charged for.
    There,
    /// Neither listed nor charged for.
    Missing,
}

/// An id as user-api writes it, a number or a string of one.
pub(super) fn id_in(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

/// The VPSs a credit snapshot charges for by the hour, by id; `None` when
/// it has no list, or a VPS row whose id cannot be read: that could be the
/// one looked for, so the look says nothing.
pub(super) fn vps_charged_in(snapshot: &Value) -> Option<Vec<i64>> {
    let mut ids = Vec::new();
    for row in snapshot["message"]["hourlyResources"].as_array()? {
        if row["productType"].as_str() == Some("vps") {
            ids.push(id_in(&row["userProductId"])?);
        }
    }
    Some(ids)
}

/// VPS `id` as one look shows it: there when the account's VPS status
/// (`list`, a `/v3/vps/status` reply, which lists a pending VPS too) has
/// it or the account is charged for it by the hour (`charged`, from
/// [`vps_charged_in`]). `None` when the reply has no list, or a row
/// without an id: that says nothing.
pub(super) fn seen(list: &Value, charged: &[i64], id: i64) -> Option<Seen> {
    let rows = list.get("data")?.as_array()?;
    // By its id, a number or a string of one; a row whose id cannot be
    // read could be this VPS, so the look says nothing.
    let mut listed = false;
    for row in rows {
        listed |= row.get("userVpsId").and_then(id_in)? == id;
    }
    let charged = charged.contains(&id);
    Some(if listed || charged {
        Seen::There
    } else {
        Seen::Missing
    })
}

/// What `looks` looks, `every` apart, find: missing only when every look
/// does; there as soon as one finds it; not known (`None`) as soon as one
/// cannot be read. `waiting` is called once, before the first wait.
pub(super) async fn missing_throughout<F, Fut>(
    looks: u32,
    every: Duration,
    mut look: F,
    waiting: impl FnOnce(),
) -> Option<Seen>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Seen, CliError>>,
{
    let mut waiting = Some(waiting);
    for n in 0..looks {
        if n > 0 {
            if let Some(say) = waiting.take() {
                say();
            }
            tokio::time::sleep(every).await;
        }
        match look().await {
            Ok(Seen::There) => return Some(Seen::There),
            Ok(Seen::Missing) => {}
            Err(_) => return None,
        }
    }
    Some(Seen::Missing)
}
