// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ApiError, Audience, AuthClient, Deserialize, PutSecret, Refusal, RegisteredKey, SEAL_KEYS_URL,
    SealKey, SealedSecret, SecretString, SecretSummary, Secrets, Value, WorkerError, Written,
    app_url, fmt, get, path_id, post, put, reply,
};

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSecret")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("seal_mode", &self.seal_mode)
            .field("sender_seal_key_id", &self.sender_seal_key_id)
            .field("set_via", &self.set_via)
            .field("updated_at", &self.updated_at)
            .field("enc", &"<redacted>")
            .field("ct", &"<redacted>")
            .finish()
    }
}

/// An app's secrets sealed to one key: what a deploy opens.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Seals {
    /// The key they are sealed to.
    pub seal_key_id: String,
    /// The account's number.
    pub user_id: u64,
    /// The app's id, which the seals' associated data names.
    pub worker_id: String,
    /// The app.
    pub app: String,
    /// The secrets sealed to the key.
    #[serde(default)]
    pub secrets: Vec<SealedSecret>,
    /// The secrets with no seal to this key.
    #[serde(default)]
    pub missing: Vec<String>,
}

impl Refusal {
    /// The version the secret is at, on [`super::super::Code::RevisionConflict`]
    /// for a secret: for a name deleted, the version it was deleted at.
    #[must_use]
    pub fn current_version(&self) -> Option<u64> {
        self.data.get("currentVersion").and_then(Value::as_u64)
    }

    /// The keys that could not be used, on [`super::super::Code::SealKeyUnusable`].
    /// Each is kept only when it has the form of an id: safe to print.
    #[must_use]
    pub fn seal_key_ids(&self) -> Vec<String> {
        self.data
            .get("sealKeyIds")
            .and_then(Value::as_array)
            .map(|ids| {
                ids.iter()
                    .filter_map(Value::as_str)
                    .filter(|id| path_id(id).is_ok())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// The URL of an app's secrets.
pub(super) fn secrets_url(app: &str) -> Result<String, WorkerError> {
    Ok(format!("{}/secrets", app_url(app)?))
}

/// The URL that deletes secret `name` of `app` at `expected_version`.
pub(super) fn delete_secret_url(
    app: &str,
    name: &str,
    expected_version: u64,
) -> Result<String, WorkerError> {
    Ok(format!(
        "{}?expectedVersion={expected_version}",
        secret_url(app, name)?
    ))
}

/// The URL of an app's seals to the key `seal_key_id`.
pub(super) fn seals_url(app: &str, seal_key_id: &str) -> Result<String, WorkerError> {
    Ok(format!(
        "{}/seals?sealKeyId={}",
        app_url(app)?,
        path_id(seal_key_id)?
    ))
}

/// The URL that revokes the key `id`.
pub(super) fn revoke_url(id: &str) -> Result<String, WorkerError> {
    Ok(format!("{SEAL_KEYS_URL}/{}/revoke", path_id(id)?))
}

/// The body that registers a public key, with the name the machine gives
/// itself.
pub(super) fn register_body(public_key: &str, label: Option<&str>) -> Value {
    serde_json::json!({ "publicKey": public_key, "label": label })
}

/// The URL of secret `name` of `app`, once `name` can name one: a capital
/// letter or `_`, then capital letters, digits and `_`, up to 128
/// characters. Which names the account keeps for itself is checked where
/// the secret is declared; only what may go into a path is checked here.
pub(super) fn secret_url(app: &str, name: &str) -> Result<String, WorkerError> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 128
        && matches!(b[0], b'A'..=b'Z' | b'_')
        && b.iter()
            .all(|c| matches!(c, b'A'..=b'Z' | b'0'..=b'9' | b'_'));
    if !ok {
        return Err(WorkerError::Name {
            what: "secret",
            name: name.to_owned(),
            rule: "up to 128 characters: a capital letter or `_`, then capital letters, digits \
                   and `_`",
        });
    }
    Ok(format!("{}/secrets/{name}", app_url(app)?))
}

/// The app's secrets, by name and version, and the keys approved to seal
/// to.
///
/// # Errors
///
/// [`super::super::Code::WorkerNotFound`] when there is no such app, and
/// [`WorkerError`] otherwise.
pub async fn list_secrets(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
) -> Result<Secrets, WorkerError> {
    let (status, text) = get(client, access_token, &secrets_url(app)?).await?;
    reply(status, &text).map(|w| w.record)
}

/// Puts the secret `name` of `app`: its value sealed to each key.
///
/// # Errors
///
/// [`super::super::Code::RevisionConflict`] with [`super::super::Refusal::current_version`]
/// when the secret is not at the version expected: seal again for one
/// more than that, the same ciphertext cannot be sent again.
/// [`super::super::Code::SealKeyUnusable`] when a key is revoked or not the
/// account's, [`super::super::Code::LimitExceeded`] at 64 secrets, and
/// [`WorkerError`] otherwise.
pub async fn put_secret(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    name: &str,
    body: &PutSecret,
) -> Result<Written<SecretSummary>, WorkerError> {
    let (status, text) = put(client, access_token, &secret_url(app, name)?, body).await?;
    reply(status, &text)
}

/// Deletes the secret `name` of `app` at `expected_version`, its seals with
/// it. Its version stays the account's: the name made again is sealed for
/// one more.
///
/// # Errors
///
/// [`super::super::Code::SecretNotFound`] when it is not there,
/// [`super::super::Code::RevisionConflict`] when it moved, and [`WorkerError`]
/// otherwise.
pub async fn delete_secret(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    name: &str,
    expected_version: u64,
) -> Result<super::super::Deleted, WorkerError> {
    let url = delete_secret_url(app, name, expected_version)?;
    let (status, text) = client
        .delete_with_token(Audience::AuthApi, &url, access_token, None)
        .await
        .map_err(ApiError::from)?;
    reply(status, &text).map(|w| w.record)
}

/// The app's secrets sealed to the key `seal_key_id`, this machine's.
///
/// # Errors
///
/// [`super::super::Code::SealKeyNotFound`] when the key is not the account's or is
/// revoked, and [`WorkerError`] otherwise.
pub async fn read_seals(
    client: &AuthClient,
    access_token: &SecretString,
    app: &str,
    seal_key_id: &str,
) -> Result<Seals, WorkerError> {
    let (status, text) = get(client, access_token, &seals_url(app, seal_key_id)?).await?;
    reply(status, &text).map(|w| w.record)
}

/// The account's sealing keys, revoked ones included.
///
/// # Errors
///
/// [`WorkerError`] when the request fails or is refused.
pub async fn list_seal_keys(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<Vec<SealKey>, WorkerError> {
    let (status, text) = get(client, access_token, SEAL_KEYS_URL).await?;
    reply(status, &text).map(|w| w.record)
}

/// Registers this machine's public key, pending until it is approved in the
/// dashboard. A key registered already is answered as it is, revoked or
/// not.
///
/// # Errors
///
/// [`super::super::Code::LimitExceeded`] at 8 pending keys,
/// [`super::super::Code::InvalidRequest`] for a key not of the form, and
/// [`WorkerError`] otherwise.
pub async fn register_seal_key(
    client: &AuthClient,
    access_token: &SecretString,
    public_key: &str,
    label: Option<&str>,
) -> Result<Written<RegisteredKey>, WorkerError> {
    let body = register_body(public_key, label);
    let (status, text) = post(client, access_token, SEAL_KEYS_URL, &body).await?;
    reply(status, &text)
}

/// Revokes the key `id`, for good: what was sealed to it is deleted.
///
/// # Errors
///
/// [`super::super::Code::SealKeyNotFound`] when it is not the account's, and
/// [`WorkerError`] otherwise.
pub async fn revoke_seal_key(
    client: &AuthClient,
    access_token: &SecretString,
    id: &str,
) -> Result<RegisteredKey, WorkerError> {
    let (status, text) = post(
        client,
        access_token,
        &revoke_url(id)?,
        &Value::Object(serde_json::Map::new()),
    )
    .await?;
    reply(status, &text).map(|w| w.record)
}
