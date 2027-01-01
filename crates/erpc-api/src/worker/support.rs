// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    APPS_URL, ApiError, App, Audience, AuthClient, Code, Deserialize, DeserializeOwned, EnvDetail,
    FACTS_FORMAT, MESSAGE_MAX, PutApp, Refusal, SecretString, Serialize, Value, WorkerError,
    Written, one_line,
};

/// What deleting an app or an environment answers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct Deleted {
    /// The app or environment.
    pub name: String,
    /// Whether it was deleted.
    pub deleted: bool,
}

/// The rule an app name follows: up to 32 characters, a lowercase letter
/// first, then lowercase letters and digits, single dashes between them.
pub(super) const NAME_RULE: &str = "up to 32 characters: a lowercase letter, then lowercase letters, digits \
                         and single dashes, not ending in a dash";

pub(super) fn is_slug(name: &str, max: usize) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > max || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut dash = false;
    for &b in &bytes[1..] {
        match b {
            b'-' if dash => return false,
            b'-' => dash = true,
            b'a'..=b'z' | b'0'..=b'9' => dash = false,
            _ => return false,
        }
    }
    !dash
}

/// Whether `name` can name an app: up to 32 characters.
#[must_use]
pub fn is_app_name(name: &str) -> bool {
    is_slug(name, 32)
}

/// Whether `name` can name an environment: up to 16 characters.
#[must_use]
pub fn is_env_name(name: &str) -> bool {
    is_slug(name, 16)
}

pub(super) fn app_url(app: &str) -> Result<String, WorkerError> {
    if !is_app_name(app) {
        return Err(WorkerError::Name {
            what: "app",
            name: app.to_owned(),
            rule: NAME_RULE,
        });
    }
    Ok(format!("{APPS_URL}/{app}"))
}

pub(super) fn env_url(app: &str, env: &str) -> Result<String, WorkerError> {
    let app = app_url(app)?;
    if !is_env_name(env) {
        return Err(WorkerError::Name {
            what: "environment",
            name: env.to_owned(),
            rule: "up to 16 characters: a lowercase letter, then lowercase letters, digits and \
                   single dashes, not ending in a dash",
        });
    }
    Ok(format!("{app}/envs/{env}"))
}

/// The message of a reply, cut to one printable line.
pub(super) fn message_of(body: &Value) -> Option<String> {
    one_line(body.get("message").and_then(Value::as_str)?, MESSAGE_MAX)
}

/// Reads a reply: `data` of a success, with whether it was a 201, or the
/// refusal. A 401 is an ended session, unless it says the account is
/// closed.
pub(super) fn reply<T: DeserializeOwned>(
    status: u16,
    text: &str,
) -> Result<Written<T>, WorkerError> {
    let body: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    if (200..300).contains(&status) {
        let data = body
            .get("data")
            .filter(|_| body.get("success").and_then(Value::as_bool) != Some(false))
            .cloned()
            .ok_or_else(|| ApiError::Malformed("a success without data".to_owned()))?;
        let record =
            serde_json::from_value(data).map_err(|e| ApiError::Malformed(e.to_string()))?;
        return Ok(Written {
            created: status == 201,
            record,
        });
    }
    let code = body.get("code").and_then(Value::as_str).map(Code::from);
    if status == 401 && code != Some(Code::AccountClosed) {
        return Err(ApiError::Unauthorized.into());
    }
    Err(Refusal {
        status,
        code,
        message: message_of(&body),
        data: body.get("data").cloned().unwrap_or(Value::Null),
    }
    .into())
}

/// Reads a reply that is an environment's record: as [`reply`], except that
/// a success with facts in a format newer than [`FACTS_FORMAT`] is
/// [`WorkerError::NewerFormat`], before its facts are read at all (they may
/// not even parse). `after_write` says the reply answered a write.
pub(super) fn env_reply(
    status: u16,
    text: &str,
    after_write: bool,
) -> Result<Written<EnvDetail>, WorkerError> {
    if (200..300).contains(&status)
        && let Ok(body) = serde_json::from_str::<Value>(text)
        && let Some(found) = body
            .get("data")
            .and_then(|data| data.get("factsFormat"))
            .and_then(Value::as_u64)
        && found > u64::from(FACTS_FORMAT)
    {
        return Err(WorkerError::NewerFormat { found, after_write });
    }
    reply(status, text)
}

/// Reads an environment's record carried inside a reply's `data` (a
/// settled start's, a repoint's), with the same check of its format as
/// [`env_reply`]. Each of those replies answers a write.
pub(super) fn env_in(record: &Value) -> Result<EnvDetail, WorkerError> {
    if let Some(found) = record.get("factsFormat").and_then(Value::as_u64)
        && found > u64::from(FACTS_FORMAT)
    {
        return Err(WorkerError::NewerFormat {
            found,
            after_write: true,
        });
    }
    EnvDetail::deserialize(record).map_err(|e| ApiError::Malformed(e.to_string()).into())
}

pub(super) fn encode<T: Serialize>(body: &T) -> Result<Vec<u8>, WorkerError> {
    serde_json::to_vec(body).map_err(|e| ApiError::Malformed(e.to_string()).into())
}

pub(super) async fn get(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
) -> Result<(u16, String), WorkerError> {
    Ok(client
        .get_with_token(Audience::AuthApi, url, access_token)
        .await
        .map_err(ApiError::from)?)
}

pub(super) async fn put<B: Serialize>(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    body: &B,
) -> Result<(u16, String), WorkerError> {
    Ok(client
        .put_with_token(Audience::AuthApi, url, access_token, encode(body)?)
        .await
        .map_err(ApiError::from)?)
}

pub(super) async fn post<B: Serialize>(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    body: &B,
) -> Result<(u16, String), WorkerError> {
    Ok(client
        .post_with_token(Audience::AuthApi, url, access_token, encode(body)?, None)
        .await
        .map_err(ApiError::from)?)
}

/// The URL that deletes the record at `url` if it is still at
/// `expected_revision`.
pub(super) fn delete_url(url: &str, expected_revision: u64) -> String {
    format!("{url}?expectedRevision={expected_revision}")
}

pub(super) async fn delete(
    client: &AuthClient,
    access_token: &SecretString,
    url: &str,
    expected_revision: u64,
) -> Result<(u16, String), WorkerError> {
    let url = delete_url(url, expected_revision);
    Ok(client
        .delete_with_token(Audience::AuthApi, &url, access_token, None)
        .await
        .map_err(ApiError::from)?)
}

/// Reads the reply to a read of an environment.
pub(super) fn read_env(status: u16, text: &str) -> Result<EnvDetail, WorkerError> {
    env_reply(status, text, false).map(|w| w.record)
}

/// Reads the reply to a write that answers with an environment: `put_env`,
/// `adopt_server`, `adopt_line`.
pub(super) fn written_env(status: u16, text: &str) -> Result<Written<EnvDetail>, WorkerError> {
    env_reply(status, text, true)
}

/// The account's apps, each with its environments and without secrets.
/// The list is whole, in one reply: an account has at most 100 apps (one
/// more is refused with [`Code::LimitExceeded`], limit `worker`), an app at
/// most 16 environments, and an environment at most 8 lines.
///
/// # Errors
///
/// [`WorkerError`] when the request fails or is refused.
pub async fn list_apps(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<Vec<App>, WorkerError> {
    let (status, text) = get(client, access_token, APPS_URL).await?;
    reply(status, &text).map(|w| w.record)
}

/// The app `app`, with its environments and its secrets' records.
///
/// # Errors
///
/// [`Code::WorkerNotFound`] when the account has no such app, and
/// [`WorkerError`] when the request fails or is refused otherwise.
pub async fn get_app(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
) -> Result<App, WorkerError> {
    let (status, text) = get(client, access_token, &app_url(app)?).await?;
    reply(status, &text).map(|w| w.record)
}

/// Makes the app `app` (expected revision 0) or changes it.
///
/// # Errors
///
/// [`Code::AlreadyExists`] or [`Code::RevisionConflict`] when the record is
/// not where `body` expects it, and [`WorkerError`] when the request fails
/// or is refused otherwise.
pub async fn put_app(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    body: &PutApp,
) -> Result<Written<App>, WorkerError> {
    let (status, text) = put(client, access_token, &app_url(app)?, body).await?;
    reply(status, &text)
}

/// Deletes the app `app`'s record: its environments, secrets and seals
/// with it.
/// Nothing it runs on is stopped or ended, and the record is not deleted
/// while a server or a line is on it.
///
/// # Errors
///
/// [`Code::StartPending`] while an environment holds a start not yet
/// settled, [`Code::ServersAttached`] while an environment still has a
/// server or a line on record, whatever its state, [`Code::RevisionConflict`]
/// when the app moved since `expected_revision`, [`Code::WorkerNotFound`]
/// when there is no such app, and [`WorkerError`] when the request fails or
/// is refused otherwise. An `expected_revision` of 0 does not mean
/// "whatever it is at": it matches no app, so it is a conflict when the app
/// is there.
pub async fn delete_app(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    expected_revision: u64,
) -> Result<Deleted, WorkerError> {
    let (status, text) = delete(client, access_token, &app_url(app)?, expected_revision).await?;
    reply(status, &text).map(|w| w.record)
}

/// The environment `env` of `app`, whole: its facts, servers, lines with
/// their endpoints, and last deploy.
///
/// # Errors
///
/// [`Code::WorkerNotFound`] or [`Code::EnvNotFound`] when there is no such
/// app or environment, [`WorkerError::NewerFormat`] when its facts are in a
/// format newer than this version reads, and [`WorkerError`] when the
/// request fails or is refused otherwise.
pub async fn get_env(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    env: &str,
) -> Result<EnvDetail, WorkerError> {
    let (status, text) = get(client, access_token, &env_url(app, env)?).await?;
    read_env(status, &text)
}
