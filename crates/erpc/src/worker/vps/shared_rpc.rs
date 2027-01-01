// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::api_client::Api;
use super::confirm::failed;
use super::start_record::{Verdict, account_keys, asked, usable};
use super::*;

/// What choosing the account's key asks of the outside: user-api for the
/// account's keys, and the shared RPC about one of them. The real one is
/// [`Api`]; a test brings its own, which answers from a script and keeps
/// what it was asked.
pub(crate) trait KeySource {
    /// The account's dashboard, as user-api answers it.
    async fn dashboard(&self) -> Result<Value, CliError>;

    /// What the shared RPC makes of `key`.
    async fn takes(&self, key: zeroize::Zeroizing<String>) -> Verdict;
}

impl KeySource for Api {
    async fn dashboard(&self) -> Result<Value, CliError> {
        self.read(account::DASHBOARD_URL).await
    }

    async fn takes(&self, key: zeroize::Zeroizing<String>) -> Verdict {
        asked(key).await
    }
}

/// Which of the account's keys one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountKey {
    /// The one its dashboard gives as the account's API key.
    Primary,
    /// Another of its active keys.
    Other,
}

impl AccountKey {
    /// As `--json` names it.
    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Other => "other",
        }
    }
}

/// What trying the account's keys from this machine came to. It holds a
/// key, and has no `Debug` to print one with.
pub(crate) enum Tried {
    /// A key to use ([`usable`]).
    Usable {
        key: zeroize::Zeroizing<String>,
        /// Whether the shared RPC accepted it. When not, it accepted none
        /// of the account's keys, and this is the first it could not be
        /// asked about: a call made with it tells, and a caller that keeps
        /// the key for later has nothing to go by.
        accepted: bool,
        /// Whether it is the account's primary key.
        which: AccountKey,
    },
    /// It refused every one of them.
    ///
    /// That is this machine's answer, and may not be a server's. A key can
    /// be limited to the addresses it is used from, and one limited to a
    /// server's address is refused here though it works there. Only the
    /// status is read, so a 401 or 403 from anything between this machine
    /// and the RPC reads as a refusal too.
    Refused {
        /// The first of the account's keys: its primary one, when it has
        /// one.
        primary: zeroize::Zeroizing<String>,
        /// How many keys were tried.
        tried: usize,
    },
}

/// The account's keys for the shared RPC, tried from this machine in
/// order, with one `getHealth` each, until one is accepted ([`usable`]).
/// An account can have several, and its primary one can have run out (a
/// key can be given an end date) while another works, so the primary key
/// is not taken on trust.
///
/// # Errors
///
/// user-api's, when the dashboard cannot be read, and that the account
/// has no key. That every key was refused is not an error here, nor that
/// none was accepted and one could not be asked about: what either means
/// depends on where the key is going to be used, so each caller says
/// ([`Tried`]).
pub(crate) async fn keys_tried(from: &impl KeySource) -> Result<Tried, CliError> {
    let reply = from.dashboard().await?;
    let message = &reply["message"];
    let keys = account_keys(message);
    let Some(first) = keys.first().cloned() else {
        return Err(failed(t!("worker_vps.no_api_key")).hint(t!("worker_vps.no_api_key_hint")));
    };
    Ok(match usable(&keys, |key| from.takes(key)).await {
        Some((key, accepted)) => {
            // The primary key is the one the dashboard gives as the
            // account's; the first of an account that has none is another.
            let which = if message["apiKey"].as_str() == Some(key.as_str()) {
                AccountKey::Primary
            } else {
                AccountKey::Other
            };
            Tried::Usable {
                key,
                accepted,
                which,
            }
        }
        None => Tried::Refused {
            primary: first,
            tried: keys.len(),
        },
    })
}

/// That the shared RPC refused all `tried` keys of the account, from this
/// machine, as an error. It carries a count and never a key; the caller
/// adds the hint, which says the way out for what it was doing.
pub(crate) fn keys_refused(tried: usize) -> CliError {
    failed(t!("worker_vps.keys_refused", count = tried))
}

/// The account's API key for a call made from this machine (`erpc rpc
/// call`, `erpc webhook`): of its keys, the first the shared RPC accepts,
/// or, when it accepts none, the first it could not be asked about
/// ([`keys_tried`]): the call itself, which comes next, tells what the
/// key is worth. A key this machine is refused with is of no use to a
/// call made from here, so every key refused is an error.
pub(crate) async fn shared_api_key(
    from: &impl KeySource,
) -> Result<zeroize::Zeroizing<String>, CliError> {
    match keys_tried(from).await? {
        Tried::Usable { key, .. } => Ok(key),
        Tried::Refused { tried, .. } => {
            Err(keys_refused(tried).hint(t!("worker_vps.keys_refused_hint")))
        }
    }
}

/// The signed-in account's keys for the shared RPC, tried from this
/// machine ([`keys_tried`]), for `erpc worker secret put --from-account`.
pub(crate) async fn account_keys_tried() -> Result<Tried, CliError> {
    let api = Api::open().await?;
    keys_tried(&api).await
}

/// A server the worker will run on.
pub(crate) struct Server {
    pub(crate) target: Target,
    pub(crate) resource: Resource,
}

/// The account's VPSs that are running, as (id, address, region, spec).
pub(crate) async fn running(api: &Api) -> Result<Vec<(i64, String, String, Spec)>, CliError> {
    let reply = api
        .read(erpc_ai::ready::vps_status_url().map_err(failed)?)
        .await?;
    Ok(reply["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["status"].as_str() == Some("on"))
        .filter_map(|row| {
            Some((
                row["userVpsId"].as_i64()?,
                row["ip"].as_str()?.to_owned(),
                row["region"].as_str().unwrap_or("").to_owned(),
                running_spec(row),
            ))
        })
        .collect())
}

/// The spec of a running server's `row` (one of the account's VPS status
/// rows): from its product's name, the row's `product`, read as
/// [`Spec::of_title`] reads it; never the name itself.
pub(super) fn running_spec(row: &Value) -> Spec {
    row["product"]
        .as_str()
        .map(Spec::of_title)
        .unwrap_or_default()
}

/// VPS `id` of the account, made key-only when erpc has not done so yet:
/// one login with its password, which puts the key in and turns password
/// logins off, after a yes from the person or from `--yes`. A server erpc
/// made key-only before is asked nothing.
pub(crate) async fn existing(api: &Api, id: i64, hourly: bool) -> Result<Server, CliError> {
    let reply = api
        .read(erpc_ai::ready::vps_status_url().map_err(failed)?)
        .await?;
    let row =
        erpc_ai::ready::vps_row(&reply, id).ok_or_else(|| failed(t!("worker_vps.vps.none", id)))?;
    let ip = row["ip"]
        .as_str()
        .ok_or_else(|| failed(t!("worker_vps.vps.no_address", id)))?
        .to_owned();
    let region = row["region"].as_str().map(ToOwned::to_owned);
    // Billed by the hour when it was just started so, or when the credit
    // snapshot lists it among the hourly resources, as ending one reads it.
    let hourly = hourly
        || api
            .read(account::CREDIT_SNAPSHOT_URL)
            .await
            .is_ok_and(|snapshot| {
                snapshot["message"]["hourlyResources"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|r| {
                        r["productType"].as_str() == Some("vps")
                            && r["userProductId"].as_i64() == Some(id)
                    })
            });
    let servers = crate::ai::vps_access::SshServers;
    // The login is asked only of a server erpc has not made key-only yet;
    // for one it has, nobody need be there to answer.
    let confirm = if servers.secured(id, &ip) {
        &api.confirm as &dyn Confirm
    } else {
        api.confirm_login()?
    };
    let secured = erpc_ai::servers::secure_vps(
        &api.client,
        &api.token,
        &json!({ "userVpsId": id }),
        Some(confirm),
        Some(&servers),
    )
    .await
    .map_err(failed)?;
    if secured["done"] != json!(true) {
        return Err(failed(t!("worker_vps.vps.not_key_only", id)));
    }
    let target = crate::ai::vps_access::pinned_target(&ip).map_err(failed)?;
    Ok(Server {
        target,
        resource: Resource {
            kind: ResourceKind::Vps,
            id: id.to_string(),
            region,
            hourly,
        },
    })
}

/// The region nearest this machine, by its time zone; Frankfurt when the
/// zone says nothing.
pub(crate) fn nearest_region() -> &'static str {
    let zone = std::env::var("TZ")
        .ok()
        .filter(|z| !z.is_empty())
        .or_else(|| {
            std::fs::read_link("/etc/localtime").ok().and_then(|p| {
                let text = p.to_string_lossy().into_owned();
                text.split_once("zoneinfo/").map(|(_, z)| z.to_owned())
            })
        });
    region_for_zone(zone.as_deref().unwrap_or(""))
}

/// The region nearest a machine in time zone `zone`.
pub(crate) fn region_for_zone(zone: &str) -> &'static str {
    let city = zone.rsplit('/').next().unwrap_or(zone);
    match zone.split('/').next().unwrap_or("") {
        "Asia" => match city {
            "Tokyo" | "Seoul" | "Pyongyang" | "Sakhalin" | "Vladivostok" => "tokyo",
            "Dubai" | "Riyadh" | "Tehran" | "Baku" | "Tbilisi" | "Yerevan" | "Qatar" | "Kuwait" => {
                "frankfurt"
            }
            _ => "singapore",
        },
        "Australia" | "Pacific" | "Antarctica" => "sydney",
        "America" | "US" | "Canada" | "Atlantic" => "ny",
        "Europe" | "Africa" => match city {
            "London" | "Dublin" | "Lisbon" | "Belfast" | "Guernsey" | "Isle_of_Man" | "Jersey" => {
                "london"
            }
            "Amsterdam" | "Brussels" | "Luxembourg" => "amsterdam",
            _ => "frankfurt",
        },
        "Japan" => "tokyo",
        _ => "frankfurt",
    }
}
