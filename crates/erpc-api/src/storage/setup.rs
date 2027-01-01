// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    ACCESS_KEYS_URL, AccessKey, ApiError, Audience, AuthClient, DELETE_URL, DOWNLOAD_URL,
    Deserialize, LIST_URL, ListPage, MULTIPART_COMPLETE_URL, MULTIPART_CREATE_URL,
    MULTIPART_PART_URL, SUBSCRIPTION_URL, SYNC_URL, SecretString, StorageError, TRANSFER_TIMEOUT,
    USAGE_URL, Usage, Value, classify, encode, get, json, post, with_query,
};

/// A key just made, with the secret user-api shows this once only.
#[derive(Debug)]
#[non_exhaustive]
pub struct NewAccessKey {
    /// The key as it will be listed.
    pub key: AccessKey,
    /// Its secret.
    pub secret: SecretString,
}

/// What a storage access key may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// Everything, deleting included. For pruning.
    ReadWrite,
    /// Add, and read; delete only lock files. For scheduled backups.
    AppendOnly,
    /// Read only. For restoring.
    ReadOnly,
}

impl Permission {
    /// The name user-api uses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadWrite => "read_write",
            Self::AppendOnly => "append_only",
            Self::ReadOnly => "read_only",
        }
    }
}

/// How often a plan is paid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cadence {
    /// Every month.
    Monthly,
    /// Once a year.
    Annual,
}

impl Cadence {
    /// The name user-api uses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Monthly => "monthly",
            Self::Annual => "annual",
        }
    }
}

/// An upload under way: where its parts go.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Upload {
    /// The upload's id.
    pub upload_id: String,
    /// The object it becomes.
    pub key: String,
    /// The region it goes to.
    pub region: String,
}

/// A part user-api has stored.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Part {
    /// Its number, from 1.
    pub part_number: u32,
    /// Its tag, which completing the upload names it by.
    pub etag: String,
}

/// Starts an upload of `file_size` bytes to `path`. user-api refuses one
/// that would not fit.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn upload_start(
    client: &AuthClient,
    access_token: &SecretString,
    path: &str,
    file_size: u64,
    region: Option<&str>,
    content_type: Option<&str>,
) -> Result<Upload, StorageError> {
    let mut body = json!({ "path": path, "fileSize": file_size });
    if let Some(region) = region {
        body["region"] = json!(region);
    }
    if let Some(content_type) = content_type {
        body["contentType"] = json!(content_type);
    }
    let value = post(client, access_token, MULTIPART_CREATE_URL, &body, None).await?;
    serde_json::from_value(value).map_err(|e| ApiError::Malformed(e.to_string()).into())
}

/// Sends part `part_number` of `upload`.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn upload_part(
    client: &AuthClient,
    access_token: &SecretString,
    upload: &Upload,
    part_number: u32,
    bytes: Vec<u8>,
) -> Result<Part, StorageError> {
    let number = part_number.to_string();
    let url = with_query(
        MULTIPART_PART_URL,
        &[
            ("uploadId", Some(&upload.upload_id)),
            ("key", Some(&upload.key)),
            ("partNumber", Some(&number)),
            ("region", Some(&upload.region)),
        ],
    )?;
    let (status, text) = client
        .post_bytes_with_token(
            Audience::AuthApi,
            &url,
            access_token,
            bytes,
            TRANSFER_TIMEOUT,
        )
        .await
        .map_err(ApiError::from)?;
    let value = classify(status, &text)?;
    serde_json::from_value(value).map_err(|e| ApiError::Malformed(e.to_string()).into())
}

/// Puts `parts` together into the file.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn upload_finish(
    client: &AuthClient,
    access_token: &SecretString,
    upload: &Upload,
    parts: &[Part],
) -> Result<(), StorageError> {
    let body = json!({
        "uploadId": upload.upload_id,
        "key": upload.key,
        "region": upload.region,
        "parts": parts.iter().map(|p| json!({ "partNumber": p.part_number, "etag": p.etag })).collect::<Vec<_>>(),
    });
    post(client, access_token, MULTIPART_COMPLETE_URL, &body, None)
        .await
        .map(drop)
}

/// Opens the file at `path` for reading, from byte `from` on when given.
/// The caller reads the body; a refusal has been turned into its error.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused, and
/// [`ApiError::Malformed`] when a range was asked for and the whole file
/// came back.
pub async fn download(
    client: &AuthClient,
    access_token: &SecretString,
    path: &str,
    region: Option<&str>,
    from: Option<u64>,
) -> Result<erpc_auth::client::Streamed, StorageError> {
    let url = with_query(DOWNLOAD_URL, &[("path", Some(path)), ("region", region)])?;
    let streamed = client
        .get_streaming(
            Audience::AuthApi,
            &url,
            access_token,
            from,
            TRANSFER_TIMEOUT,
        )
        .await
        .map_err(ApiError::from)?;
    match streamed.status {
        200 if from.is_none_or(|f| f == 0) => Ok(streamed),
        206 if from.is_some() => Ok(streamed),
        200 | 206 => Err(ApiError::Malformed(
            "the download did not start where it was asked to".to_owned(),
        )
        .into()),
        status => {
            let text = streamed.text().await;
            classify(status, &text)?;
            Err(ApiError::Status(status).into())
        }
    }
}

/// Reads the usage.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn usage(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<Usage, StorageError> {
    let value = get(client, access_token, USAGE_URL).await?;
    serde_json::from_value(value).map_err(|e| ApiError::Malformed(e.to_string()).into())
}

/// Reads the plan held, as user-api returns it.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn subscription(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<Value, StorageError> {
    get(client, access_token, SUBSCRIPTION_URL).await
}

/// Reads one page of files under `prefix`, starting at `cursor`.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn list(
    client: &AuthClient,
    access_token: &SecretString,
    prefix: Option<&str>,
    region: Option<&str>,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> Result<ListPage, StorageError> {
    let limit = limit.map(|l| l.to_string());
    let url = with_query(
        LIST_URL,
        &[
            ("prefix", prefix),
            ("region", region),
            ("limit", limit.as_deref()),
            ("cursor", cursor),
        ],
    )?;
    let value = get(client, access_token, &url).await?;
    serde_json::from_value(value).map_err(|e| ApiError::Malformed(e.to_string()).into())
}

/// Deletes the file at `path`.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn delete(
    client: &AuthClient,
    access_token: &SecretString,
    path: &str,
    region: Option<&str>,
) -> Result<(), StorageError> {
    let mut body = json!({ "path": path });
    if let Some(region) = region {
        body["region"] = json!(region);
    }
    let (status, text) = client
        .delete_with_token(
            Audience::AuthApi,
            DELETE_URL,
            access_token,
            Some(encode(&body)?),
        )
        .await
        .map_err(ApiError::from)?;
    classify(status, &text).map(drop)
}

/// Recounts the usage from what is stored, in `region` or all of them.
///
/// # Errors
///
/// [`StorageError::SyncThrottled`] within ten minutes of the last one, and
/// [`StorageError`] when the request fails or is refused.
pub async fn sync(
    client: &AuthClient,
    access_token: &SecretString,
    region: Option<&str>,
) -> Result<Value, StorageError> {
    let body = region.map_or_else(|| json!({}), |r| json!({ "region": r }));
    post(client, access_token, SYNC_URL, &body, None).await
}

/// Lists the active storage access keys.
///
/// # Errors
///
/// [`StorageError`] when the request fails or is refused.
pub async fn access_keys(
    client: &AuthClient,
    access_token: &SecretString,
) -> Result<Vec<AccessKey>, StorageError> {
    let value = get(client, access_token, ACCESS_KEYS_URL).await?;
    let list = value.get("data").cloned().unwrap_or(value);
    serde_json::from_value(list).map_err(|e| ApiError::Malformed(e.to_string()).into())
}
