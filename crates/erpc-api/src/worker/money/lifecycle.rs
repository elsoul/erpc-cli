// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AdoptSlot, ApiError, Audience, AuthClient, Deleting, Ended, EnvDetail, OpenStart, Repointed,
    Resolved, RetryStart, Route, SLOW_TIMEOUT, SecretString, Slot, StartKey, StartLine, StartsWire,
    WorkerError, Written, app_state_body, deleting, empty, end_server_body, ended, env_url,
    open_starts, post_slow, reply, repoint_body, repointed, resolved, route_url, written_env,
};

/// Starts a data line for the environment `env` of `app`, paid for by the
/// hour, under `key`, which the caller has kept before calling.
///
/// # Errors
///
/// As [`start_server`](super::start_server), and [`super::super::Code::LimitExceeded`] when the environment
/// has 8 lines with its open starts, [`super::super::Code::UdpPremiumNotOnSale`] and
/// [`super::super::Code::UnsupportedForAccount`] when the line is not sold to it.
pub async fn start_line(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    key: &StartKey,
    body: &StartLine,
) -> Result<Written<EnvDetail>, WorkerError> {
    let url = route_url(app, env, Route::LineStart)?;
    let (status, text) = post_slow(client, access_token, &url, body, Some(key)).await?;
    written_env(status, &text)
}

/// The environment's starts that are still open.
///
/// # Errors
///
/// [`super::super::Code::WorkerNotFound`] or [`super::super::Code::EnvNotFound`] when there is no such
/// app or environment, and [`WorkerError`] otherwise.
pub async fn list_starts(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
) -> Result<Vec<OpenStart>, WorkerError> {
    let url = route_url(app, env, Route::Starts)?;
    let (status, text) = super::super::get(client, access_token, &url).await?;
    reply::<StartsWire>(status, &text).map(|w| open_starts(w.record))
}

/// Sends the open start `id` again, as the same start: with `body`, the
/// address and region a line's was started with ([`StartLine::retry`]).
///
/// # Errors
///
/// [`super::super::Code::StartUnsettled`], read as that code says for a retry,
/// which depends on whether the start was still open; among them `released`,
/// when the start is known to have bought nothing (a new start may be made,
/// with a new key). [`super::super::Code::StartNotFound`] when there is no such
/// start; and otherwise as [`start_server`](super::start_server).
pub async fn retry_start(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    id: &str,
    body: &RetryStart,
) -> Result<Written<EnvDetail>, WorkerError> {
    let url = route_url(app, env, Route::Retry(id))?;
    let (status, text) = post_slow(client, access_token, &url, body, None).await?;
    written_env(status, &text)
}

/// Settles the start `id`, open for over an hour: puts what it bought on
/// record, or closes it when it bought nothing. Nothing is bought.
///
/// # Errors
///
/// [`super::super::Code::StartUnsettled`] with [`Refusal::reason`](super::Refusal::reason) when it cannot be
/// settled now, read as [`super::super::Code::StartUnsettled`] says for a resolve:
/// most reasons mean the same resolve is sent again later, which buys
/// nothing; `start_mismatch` does not clear by waiting.
/// [`super::super::Code::StartNotFound`] when the start is not open: for a start
/// sent here after it could not be settled, that does not mean nothing was
/// bought (see [`super::super::Code::StartUnsettled`]). [`WorkerError`] otherwise.
pub async fn resolve_start(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    id: &str,
) -> Result<Resolved, WorkerError> {
    let url = route_url(app, env, Route::Resolve(id))?;
    let (status, text) = post_slow(client, access_token, &url, &empty(), None).await?;
    resolved(status, &text)
}

/// Records whether the app runs on the server in `slot`. At most one slot
/// runs it: the account refuses `true` while another does.
///
/// # Errors
///
/// [`super::super::Code::AppRunningElsewhere`] when another slot runs it,
/// [`super::super::Code::ServerNotFound`] when the slot has no server, and
/// [`WorkerError`] otherwise.
pub async fn set_app_running(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    slot: &Slot,
    running: bool,
) -> Result<EnvDetail, WorkerError> {
    let url = route_url(app, env, Route::AppState(slot))?;
    let (status, text) =
        super::super::post(client, access_token, &url, &app_state_body(running)).await?;
    written_env(status, &text).map(|w| w.record)
}

/// Makes the server coming in the one in use, and the one in use the one
/// going out: only while the one coming in runs the app and the one in
/// use does not.
///
/// # Errors
///
/// [`super::super::Code::SwitchNotReady`] otherwise, and [`WorkerError`] when the
/// request fails or is refused for another reason.
pub async fn switch_server(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
) -> Result<EnvDetail, WorkerError> {
    let url = route_url(app, env, Route::Switch)?;
    let (status, text) = super::super::post(client, access_token, &url, &empty()).await?;
    written_env(status, &text).map(|w| w.record)
}

/// Ends the server `server_id` in `slot` and takes it off the environment:
/// the end of its hourly billing. The caller does not send it while a
/// repoint of the environment's lines is under way ([`repoint_lines`]).
///
/// # Errors
///
/// [`super::super::Code::EndRefused`] with [`Refusal::reason`](super::Refusal::reason) when it is not ended:
/// `server_changed` (another server is in that slot now), `not_hourly`
/// (cancel it from the dashboard, then end it again), `lines_pointed`
/// (lines still point at it while the environment has another server:
/// repoint them, or end those that cannot be, first), `not_endable` and
/// others. [`WorkerError`] otherwise.
pub async fn end_server(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    slot: &Slot,
    server_id: &str,
) -> Result<Ended, WorkerError> {
    let url = route_url(app, env, Route::ServerEnd)?;
    let body = end_server_body(slot, server_id)?;
    let (status, text) = post_slow(client, access_token, &url, &body, None).await?;
    ended(status, &text)
}

/// Ends the line `line_id` and takes it off the environment; a line bought
/// as part of a Bundle is taken off without being ended.
///
/// # Errors
///
/// [`super::super::Code::EndRefused`] with [`Refusal::reason`](super::Refusal::reason) when it is not ended,
/// [`super::super::Code::LineNotFound`] when the environment has no such line, and
/// [`WorkerError`] otherwise.
pub async fn end_line(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    line_id: &str,
) -> Result<Ended, WorkerError> {
    let url = route_url(app, env, Route::LineEnd(line_id))?;
    let (status, text) = post_slow(client, access_token, &url, &empty(), None).await?;
    ended(status, &text)
}

/// Points every line of the environment at the server in `slot`. The
/// caller does not send it while an end of one of the environment's
/// servers is under way ([`end_server`]). The
/// account reads that server's address itself. A line already pointing
/// there is left as it is, so the same request sent again goes on where
/// one stopped.
///
/// # Errors
///
/// [`super::super::Code::RepointIncomplete`] when lines are left to move
/// ([`Refusal::repoint_lines`](super::Refusal::repoint_lines); send it again after
/// [`Refusal::retry_after`](super::Refusal::retry_after) seconds, or not at all when that is `None`),
/// [`super::super::Code::RepointNotReady`] when nothing was changed
/// ([`Refusal::reason`](super::Refusal::reason): `server_not_ready`, `server_gone`,
/// `app_running_elsewhere`), [`super::super::Code::RateLimited`], and [`WorkerError`]
/// otherwise.
pub async fn repoint_lines(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    slot: AdoptSlot,
) -> Result<Repointed, WorkerError> {
    let url = route_url(app, env, Route::Repoint)?;
    let (status, text) = post_slow(client, access_token, &url, &repoint_body(slot), None).await?;
    repointed(status, &text)
}

/// The URL that deletes the record at `url` at `expected_revision`, ending
/// what it holds first.
pub(super) fn ending_url(url: &str, expected_revision: u64) -> String {
    format!("{url}?expectedRevision={expected_revision}&endServers=true")
}

pub(super) async fn delete_ending(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    expected_revision: u64,
) -> Result<Deleting, WorkerError> {
    let (status, text) = client
        .delete_with_token_waiting(
            Audience::AuthApi,
            &ending_url(url, expected_revision),
            access_token,
            SLOW_TIMEOUT,
        )
        .await
        .map_err(ApiError::from)?;
    deleting(status, &text)
}

/// Ends every server and line of the app `app`, one at a time, then
/// deletes its record. A line bought as part of a Bundle
/// ([`super::super::Line::bundle_part`]) is taken off instead, without being
/// ended, whatever its state, and never stops the delete. Nothing is ended
/// unless all the rest can be.
///
/// # Errors
///
/// [`super::super::Code::EndInProgress`] when this request ended as many as one may
/// ([`Refusal::remaining`](super::Refusal::remaining) are left): send it again at
/// [`Refusal::current_revision`](super::Refusal::current_revision). [`super::super::Code::EndRefused`] with reason
/// `operation_in_progress` while another operation holds the environment:
/// some may be ended already; send it again after [`Refusal::retry_after`](super::Refusal::retry_after),
/// at [`Refusal::current_revision`](super::Refusal::current_revision). [`super::super::Code::ServersNotEndable`] when one
/// cannot be ended (with reason `not_hourly` when one is not paid by the
/// hour: cancel it from the dashboard first), and otherwise as
/// [`super::super::delete_app`].
pub async fn delete_app_ending_servers(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    expected_revision: u64,
) -> Result<Deleting, WorkerError> {
    delete_ending(
        client,
        access_token,
        &super::super::app_url(app)?,
        expected_revision,
    )
    .await
}

/// Ends every server and line of the environment `env` of `app` (a line
/// bought as part of a Bundle taken off instead, without being ended), one
/// at a time, then deletes its record. As [`delete_app_ending_servers`].
///
/// # Errors
///
/// As [`delete_app_ending_servers`], and as [`super::super::delete_env`].
pub async fn delete_env_ending_servers(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    expected_revision: u64,
) -> Result<Deleting, WorkerError> {
    delete_ending(client, access_token, &env_url(app, env)?, expected_revision).await
}
