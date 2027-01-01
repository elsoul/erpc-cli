// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    AdoptLine, AdoptServer, AuthClient, Deleted, EnvDetail, PutEnv, SecretString, WorkerError,
    Written, delete, env_url, post, put, reply, written_env,
};

/// Makes the environment `env` of `app` (expected revision 0) or replaces
/// its record: its facts and its deploy (see [`PutEnv::deployed`]). Its
/// servers and lines are not touched.
///
/// Not for an environment read in an older format than [`FACTS_FORMAT`](super::FACTS_FORMAT)
/// ([`EnvDetail::facts_format`]): what was read of it has no server and no
/// lines, though the record may have them, and how the account carries
/// them over is not something this client controls.
///
/// # Errors
///
/// [`Code::AlreadyExists`](super::Code::AlreadyExists) or [`Code::RevisionConflict`](super::Code::RevisionConflict) when the record is
/// not where `body` expects it, [`Code::InvalidRequest`](super::Code::InvalidRequest) and
/// [`Code::ResourceNotFound`](super::Code::ResourceNotFound) for a fact the account does not take,
/// [`WorkerError::NewerFormat`] when the record comes back in a newer format
/// than this version reads (the write may already have been applied), and
/// [`WorkerError`] when the request fails or is refused otherwise.
pub async fn put_env(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    body: &PutEnv,
) -> Result<Written<EnvDetail>, WorkerError> {
    let (status, text) = put(client, access_token, &env_url(app, env)?, body).await?;
    written_env(status, &text)
}

/// Deletes the environment `env` of `app`'s record. Nothing it runs on is
/// stopped or ended, and the record is not deleted while a server or a line
/// is on it.
///
/// # Errors
///
/// [`Code::StartPending`](super::Code::StartPending) while it holds a start not yet settled,
/// [`Code::ServersAttached`](super::Code::ServersAttached) while a server or a line is on record, whatever
/// its state, [`Code::RevisionConflict`](super::Code::RevisionConflict) when it moved since
/// `expected_revision`, [`Code::WorkerNotFound`](super::Code::WorkerNotFound) or [`Code::EnvNotFound`](super::Code::EnvNotFound)
/// when there is no such app or environment, and [`WorkerError`] when the
/// request fails or is refused otherwise.
pub async fn delete_env(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    expected_revision: u64,
) -> Result<Deleted, WorkerError> {
    let (status, text) =
        delete(client, access_token, &env_url(app, env)?, expected_revision).await?;
    reply(status, &text).map(|w| w.record)
}

/// Takes a server the account already has into the environment `env` of
/// `app`. The same request sent again is a success; nothing is started or
/// paid for.
///
/// # Errors
///
/// [`Code::ResourceNotFound`](super::Code::ResourceNotFound) when the server is not this account's,
/// [`Code::AlreadyAttached`](super::Code::AlreadyAttached), [`Code::SlotOccupied`](super::Code::SlotOccupied) and
/// [`Code::AppRunningElsewhere`](super::Code::AppRunningElsewhere) when it cannot go where asked,
/// [`WorkerError::NewerFormat`] when the environment comes back in a newer
/// format than this version reads (the server may already have been taken
/// in), and [`WorkerError`] when the request fails or is refused otherwise.
pub async fn adopt_server(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    body: &AdoptServer,
) -> Result<Written<EnvDetail>, WorkerError> {
    let url = format!("{}/server/adopt", env_url(app, env)?);
    let (status, text) = post(client, access_token, &url, body).await?;
    written_env(status, &text)
}

/// Takes a data line the account already has into the environment `env` of
/// `app`. The same request sent again is a success; nothing is started or
/// paid for.
///
/// # Errors
///
/// [`Code::ResourceNotFound`](super::Code::ResourceNotFound) when the line is not this account's,
/// [`Code::AlreadyAttached`](super::Code::AlreadyAttached) when another environment has it,
/// [`Code::NotAdoptable`](super::Code::NotAdoptable) when the account does not take it into an
/// environment ([`Refusal::reason`](super::Refusal::reason) `bundle_part`: part of a Bundle),
/// [`Code::LimitExceeded`](super::Code::LimitExceeded) when the environment has as many lines as it
/// may, [`WorkerError::NewerFormat`] when the environment comes back in a
/// newer format than this version reads (the line may already have been
/// taken in), and [`WorkerError`] when the request fails or is refused
/// otherwise.
pub async fn adopt_line(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
    body: &AdoptLine,
) -> Result<Written<EnvDetail>, WorkerError> {
    let url = format!("{}/lines/adopt", env_url(app, env)?);
    let (status, text) = post(client, access_token, &url, body).await?;
    written_env(status, &text)
}
