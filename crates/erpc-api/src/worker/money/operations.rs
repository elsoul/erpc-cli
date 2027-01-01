// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AdoptSlot, ApiError, Audience, AuthClient, DETAIL_MAX, Deleting, Ended, EnvDetail, Refusal,
    Repointed, RepointedLine, RepointedLineWire, RepointedWire, Resolved, SLOW_TIMEOUT,
    SecretString, Serialize, ServerPrices, Slot, StartKey, StartServer, Value, WorkerError,
    Written, encode, env_in, env_url, one_line, reply, token, written_env,
};

impl Refusal {
    /// The open start the refusal is about, on [`super::super::Code::StartPending`],
    /// [`super::super::Code::StartUnsettled`] and [`super::super::Code::PurchaseUnavailable`]. Cleaned:
    /// safe to print.
    #[must_use]
    pub fn start_id(&self) -> Option<String> {
        self.data
            .get("startId")
            .and_then(Value::as_str)
            .and_then(|s| one_line(s, DETAIL_MAX))
    }

    /// Whether the start may have bought something and is to be sent again
    /// with the same key or retried, on [`super::super::Code::StartPending`].
    #[must_use]
    pub fn retry(&self) -> bool {
        self.data.get("retry").and_then(Value::as_bool) == Some(true)
    }

    /// The price of one hour now, in cents, on [`super::super::Code::PriceChanged`]
    /// (`data.hourlyCents`); `None` when the refusal does not say (a server
    /// paid by contract, or an answer of another shape).
    #[must_use]
    pub fn hourly_cents(&self) -> Option<u64> {
        self.data
            .get("hourlyCents")
            .and_then(Value::as_u64)
            .filter(|cents| *cents > 0)
    }

    /// The reason the refusal gives (`data.reason`), cleaned to the letters,
    /// digits, `_`, `-` and `.` the account uses: safe to print.
    #[must_use]
    pub fn reason(&self) -> Option<String> {
        self.data.get("reason").and_then(Value::as_str).map(token)
    }

    /// How many servers and lines are left to end, on
    /// [`super::super::Code::EndInProgress`].
    #[must_use]
    pub fn remaining(&self) -> Option<u64> {
        self.data.get("remaining").and_then(Value::as_u64)
    }

    /// How many lines cannot be pointed elsewhere, on [`super::super::Code::EndRefused`]
    /// with reason `lines_pointed`.
    #[must_use]
    pub fn not_repointable(&self) -> Option<u64> {
        self.data.get("notRepointable").and_then(Value::as_u64)
    }

    /// How long to wait before sending the same request again, in seconds,
    /// on [`super::super::Code::RepointIncomplete`], [`super::super::Code::RateLimited`],
    /// [`super::super::Code::WorkerDeployInProgress`] and a delete's
    /// [`super::super::Code::EndRefused`] while another operation holds the
    /// environment; `None` when waiting does not help (or the refusal does
    /// not say).
    #[must_use]
    pub fn retry_after(&self) -> Option<u64> {
        self.data.get("retryAfter").and_then(Value::as_u64)
    }

    /// What a repoint did to each line before it stopped, on
    /// [`super::super::Code::RepointIncomplete`].
    #[must_use]
    pub fn repoint_lines(&self) -> Vec<RepointedLine> {
        self.data
            .get("lines")
            .and_then(Value::as_array)
            .map(|lines| {
                lines
                    .iter()
                    .filter_map(|l| serde_json::from_value::<RepointedLineWire>(l.clone()).ok())
                    .map(RepointedLine::from)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The billing address fields the account is missing, on
    /// [`super::super::Code::BillingAddressRequired`]. Cleaned: safe to print.
    #[must_use]
    pub fn missing_fields(&self) -> Vec<String> {
        self.data
            .get("missingFields")
            .and_then(Value::as_array)
            .map(|f| f.iter().filter_map(Value::as_str).map(token).collect())
            .unwrap_or_default()
    }
}

/// A route under an environment.
#[derive(Debug, Clone, Copy)]
pub(super) enum Route<'a> {
    ServerStart,
    ServerPrices,
    LineStart,
    Starts,
    Retry(&'a str),
    Resolve(&'a str),
    AppState(&'a Slot),
    Switch,
    ServerEnd,
    LineEnd(&'a str),
    Repoint,
}

/// The URL of `route` under environment `env` of `app`, every id and slot
/// in it checked first.
pub(super) fn route_url(app: &str, env: &str, route: Route<'_>) -> Result<String, WorkerError> {
    let path = match route {
        Route::ServerStart => "server/start".to_owned(),
        Route::ServerPrices => "server/prices".to_owned(),
        Route::LineStart => "lines/start".to_owned(),
        Route::Starts => "starts".to_owned(),
        Route::Retry(id) => format!("starts/{}/retry", path_id(id)?),
        Route::Resolve(id) => format!("starts/{}/resolve", path_id(id)?),
        Route::AppState(slot) => format!("servers/{}/app-state", slot_segment(slot)?),
        Route::Switch => "server/switch".to_owned(),
        Route::ServerEnd => "server/end".to_owned(),
        Route::LineEnd(id) => format!("lines/{}/end", path_id(id)?),
        Route::Repoint => "lines/repoint".to_owned(),
    };
    Ok(format!("{}/{path}", env_url(app, env)?))
}

/// An id the account gave, as it goes into a path: a lowercase UUID.
pub(in crate::worker) fn path_id(id: &str) -> Result<&str, WorkerError> {
    let b = id.as_bytes();
    let ok = b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        });
    if ok { Ok(id) } else { Err(WorkerError::Id) }
}

/// The path segment of a slot.
pub(super) const fn slot_segment(slot: &Slot) -> Result<&'static str, WorkerError> {
    match slot {
        Slot::Active => Ok("active"),
        Slot::Incoming => Ok("incoming"),
        Slot::Outgoing => Ok("outgoing"),
        Slot::Other(_) => Err(WorkerError::Id),
    }
}

/// The body of a request that takes none: `{}`, which the account's check
/// of the content type still wants.
pub(super) fn empty() -> Value {
    Value::Object(serde_json::Map::new())
}

/// The body that records whether the app runs on a server.
pub(super) fn app_state_body(running: bool) -> Value {
    serde_json::json!({ "appRunning": running })
}

/// The body that ends server `server_id` in `slot`.
pub(super) fn end_server_body(slot: &Slot, server_id: &str) -> Result<Value, WorkerError> {
    Ok(serde_json::json!({ "slot": slot_segment(slot)?, "serverId": path_id(server_id)? }))
}

/// The body that points the lines at the server in `slot`.
pub(super) fn repoint_body(slot: AdoptSlot) -> Value {
    serde_json::json!({ "slot": slot })
}

pub(super) async fn post_slow<B: Serialize>(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    body: &B,
    key: Option<&StartKey>,
) -> Result<(u16, String), WorkerError> {
    Ok(client
        .post_with_token_waiting(
            Audience::AuthApi,
            url,
            access_token,
            encode(body)?,
            key.map(StartKey::as_str),
            SLOW_TIMEOUT,
        )
        .await
        .map_err(ApiError::from)?)
}

/// Reads the answer to an end: 202 is an end under way, with no record.
pub(super) fn ended(status: u16, text: &str) -> Result<Ended, WorkerError> {
    if status == 202 {
        return Ok(Ended::Pending);
    }
    written_env(status, text).map(|w| Ended::Done(Box::new(w.record)))
}

/// Reads the answer to a delete that ends what it holds.
pub(super) fn deleting(status: u16, text: &str) -> Result<Deleting, WorkerError> {
    if status == 202 {
        return Ok(Deleting::Pending);
    }
    reply(status, text).map(|w| Deleting::Deleted(w.record))
}

/// Reads the answer to a resolve.
pub(super) fn resolved(status: u16, text: &str) -> Result<Resolved, WorkerError> {
    let w: Written<Value> = reply(status, text)?;
    match w.record.get("outcome").and_then(Value::as_str) {
        Some("released") => Ok(Resolved::Released),
        Some("committed") => {
            let env = w.record.get("env").cloned().ok_or_else(|| {
                ApiError::Malformed("a committed start without its env".to_owned())
            })?;
            let env = env_in(&env)?;
            Ok(Resolved::Committed {
                env: Box::new(env),
                created: w.created,
            })
        }
        _ => Err(ApiError::Malformed("a resolve that says neither outcome".to_owned()).into()),
    }
}

/// Reads the answer to a repoint.
pub(super) fn repointed(status: u16, text: &str) -> Result<Repointed, WorkerError> {
    let w: Written<RepointedWire> = reply(status, text)?;
    let env = env_in(&w.record.env)?;
    Ok(Repointed {
        env,
        lines: w
            .record
            .lines
            .into_iter()
            .map(RepointedLine::from)
            .collect(),
    })
}

/// Starts a server for the environment `env` of `app`, paid for by the
/// hour, under `key`, which the caller has kept before calling.
///
/// # Errors
///
/// [`super::super::Code::PurchaseUnavailable`] when the start may have bought one:
/// send the same key again, or [`retry_start`](super::retry_start), never a new key.
/// [`super::super::Code::StartPending`]: with [`Refusal::retry`], this start may
/// have bought one (send the same key again, or [`retry_start`](super::retry_start)); without
/// it, another start is open and this key bought nothing (settle that one
/// first). [`super::super::Code::StartUnsettled`] (by its [`Refusal::reason`]) and
/// [`super::super::Code::StartEnded`]: the key is never sent to a start again, nor
/// the start retried unless the reason says so. [`super::super::Code::SlotOccupied`] when the
/// environment has a server in use and one coming in.
/// [`super::super::Code::RevisionConflict`] when [`StartServer::expected_revision`]
/// is not the environment's revision: nothing was bought.
/// [`super::super::Code::InvalidRequest`] for cores the environment does not offer.
/// [`super::super::Code::InsufficientCredit`], [`super::super::Code::PaymentAuthRequired`],
/// [`super::super::Code::BillingAddressRequired`], [`super::super::Code::PurchaseRefused`],
/// [`super::super::Code::OutOfStock`] and [`super::super::Code::RegionDown`] when nothing was bought.
/// [`super::super::Code::RateLimited`] says nothing about a start already made.
/// [`WorkerError`] otherwise.
pub async fn start_server(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    key: &StartKey,
    body: &StartServer,
) -> Result<Written<EnvDetail>, WorkerError> {
    let url = route_url(app, env, Route::ServerStart)?;
    let (status, text) = post_slow(client, access_token, &url, body, Some(key)).await?;
    written_env(status, &text)
}

/// The sizes a server start takes for the environment `env` of `app` now,
/// each with its price by the hour, and, asked with the server `adopt`
/// (its kind and number), what taking it in does to its price
/// ([`ServerPrices::adopt`]). Reads only: nothing is bought.
///
/// # Errors
///
/// [`super::super::Code::WorkerNotFound`] or [`super::super::Code::EnvNotFound`] when there is no such
/// app or environment, [`super::super::Code::ResourceNotFound`] when `adopt` is
/// not the person's, and [`WorkerError`] otherwise.
pub async fn server_prices(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    adopt: Option<(super::super::ServerKind, u64)>,
) -> Result<ServerPrices, WorkerError> {
    let url = prices_url(app, env, adopt)?;
    let (status, text) = super::super::get(client, access_token, &url).await?;
    reply::<ServerPrices>(status, &text).map(|w| w.record)
}

/// The URL [`server_prices`] reads, with the server asked about, if any.
pub(super) fn prices_url(
    app: &str,
    env: &str,
    adopt: Option<(super::super::ServerKind, u64)>,
) -> Result<String, WorkerError> {
    let url = route_url(app, env, Route::ServerPrices)?;
    Ok(match adopt {
        Some((kind, id)) => format!("{url}?adoptKind={}&adoptId={id}", kind.as_str()),
        None => url,
    })
}
