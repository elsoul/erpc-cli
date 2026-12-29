// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::storage::{self as api, StorageError};
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::json;

use super::{bytes, clean};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};

/// The bytes in one uploaded part: user-api passes a part through in one
/// request, and every part but the last must be the same size.
pub(super) const PART: usize = 32 * 1024 * 1024;

/// How many times a part, or a download, is tried before giving up.
pub(super) const ATTEMPTS: u32 = 4;

/// The plan's region, which listing and transfers use unless told
/// otherwise: asking about one region costs one operation, about all of
/// them five. `None` when it cannot be read; user-api then picks.
pub(super) async fn plan_region(client: &AuthClient, token: &SecretString) -> Option<String> {
    api::usage(client, token)
        .await
        .ok()
        .map(|u| u.region)
        .filter(|r| !r.is_empty())
}

/// Whether a failure is worth trying again: the network, or the server
/// having trouble, never a refusal.
pub(super) fn transient(e: &StorageError) -> bool {
    match e {
        StorageError::Api(erpc_api::ApiError::Http(_)) => true,
        StorageError::Api(
            erpc_api::ApiError::Status(s) | erpc_api::ApiError::Refused { status: s, .. },
        ) => *s >= 500,
        _ => false,
    }
}

pub(super) async fn pause(attempt: u32) {
    tokio::time::sleep(std::time::Duration::from_secs(2u64.pow(attempt))).await;
}

/// A line on stderr while a transfer runs, when someone is watching.
pub(super) fn progress(done: u64, total: u64, verb: &str) {
    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        crate::cli::interrupt::say(&format!("  {verb} {} of {}", bytes(done), bytes(total)));
    }
}

struct PreparedPut {
    remote: String,
    plain_len: u64,
    size: u64,
    source: Box<dyn std::io::Read>,
}

fn prepare_put(
    file: &std::path::Path,
    remote: Option<&str>,
    encrypt: bool,
) -> Result<PreparedPut, Outcome> {
    let usage_err = |m: String| Err(CliError::new(Code::Usage, m).into());
    let meta = match std::fs::metadata(file) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return usage_err(format!("{} is not a file", file.display())),
        Err(e) => return usage_err(format!("cannot read {}: {e}", file.display())),
    };
    let remote = match remote {
        Some(r) => r.to_owned(),
        None => match file.file_name().and_then(|n| n.to_str()) {
            Some(name) => name.to_owned(),
            None => {
                return usage_err(
                    "name the file's path in storage: erpc storage put <file> <path>".to_owned(),
                );
            }
        },
    };
    if remote.is_empty() || remote.chars().count() > 1000 || remote.chars().any(char::is_control) {
        return usage_err("a path in storage is 1 to 1000 printable characters".to_owned());
    }
    let plain_len = meta.len();
    let (size, key_note) = if encrypt {
        let (key, kind, made) = match crate::storage::key::load_or_create() {
            Ok(k) => k,
            Err(e) => {
                return Err(CliError::new(Code::Failed, format!("no storage key: {e}"))
                    .hint("or upload it unencrypted with --no-encrypt")
                    .into());
            }
        };
        let note = made.then(|| {
            format!(
                "A new storage encryption key was made and kept in {}.\n  Without it the encrypted files cannot be read: keep a copy with `erpc storage key export --show`.",
                crate::storage::key::place(kind)
            )
        });
        (
            crate::storage::crypt::sealed_len(plain_len),
            Some((key, note)),
        )
    } else {
        if plain_len == 0 {
            return usage_err("an empty file is not uploaded".to_owned());
        }
        (plain_len, None)
    };
    let opened = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) => return usage_err(format!("cannot read {}: {e}", file.display())),
    };
    let source: Box<dyn std::io::Read> = match &key_note {
        Some((key, _)) => match crate::storage::crypt::Sealer::new(opened, key) {
            Ok(sealer) => Box::new(sealer),
            Err(e) => return Err(CliError::new(Code::Failed, e.to_string()).into()),
        },
        None => Box::new(opened),
    };
    if let Some((_, Some(note))) = &key_note {
        crate::cli::interrupt::say(note);
    }
    Ok(PreparedPut {
        remote,
        plain_len,
        size,
        source,
    })
}

pub(super) async fn put(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    file: &std::path::Path,
    remote: Option<&str>,
    region: Option<&str>,
    encrypt: bool,
) -> Result<Outcome, StorageError> {
    use std::io::Read as _;
    let PreparedPut {
        remote,
        plain_len,
        size,
        mut source,
    } = match prepare_put(file, remote, encrypt) {
        Ok(prepared) => prepared,
        Err(outcome) => return Ok(outcome),
    };
    let region = match region {
        Some(r) => Some(r.to_owned()),
        None => plan_region(client, token).await,
    };
    let upload = api::upload_start(
        client,
        token,
        &remote,
        size,
        region.as_deref(),
        Some(if encrypt {
            "application/octet-stream"
        } else {
            content_type(&remote)
        }),
    )
    .await?;
    let parts = match upload_parts(client, token, file, &upload, &mut *source, size).await? {
        Ok(parts) => parts,
        Err(err) => return Ok(err.into()),
    };
    // Anything still to read means the file grew while it was read.
    if source.read(&mut [0u8; 1]).map_or(true, |n| n > 0) {
        return Ok(CliError::new(
            Code::Failed,
            format!(
                "{} changed while it was being uploaded; nothing was stored",
                file.display()
            ),
        )
        .into());
    }
    api::upload_finish(client, token, &upload, &parts).await?;
    if json {
        crate::print_json(&json!({
            "path": remote,
            "region": upload.region,
            "bytes": plain_len,
            "storedBytes": size,
            "encrypted": encrypt,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(format!(
        "Uploaded {} to {} ({}, {}{})",
        file.display(),
        clean(&remote),
        clean(&upload.region),
        bytes(plain_len),
        if encrypt {
            ", encrypted"
        } else {
            ", not encrypted"
        }
    )))
}

/// A Content-Type for an unencrypted file, from its name.
fn content_type(name: &str) -> &'static str {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "json" => "application/json",
        "txt" | "log" => "text/plain",
        "gz" | "tgz" => "application/gzip",
        "zst" => "application/zstd",
        "tar" => "application/x-tar",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

async fn upload_parts(
    client: &AuthClient,
    token: &SecretString,
    file: &std::path::Path,
    upload: &api::Upload,
    source: &mut dyn std::io::Read,
    size: u64,
) -> Result<Result<Vec<api::Part>, CliError>, StorageError> {
    let mut parts = Vec::new();
    let mut sent: u64 = 0;
    let mut number: u32 = 0;
    while sent < size {
        let want = usize::try_from((size - sent).min(PART as u64)).unwrap_or(PART);
        let mut chunk = vec![0u8; want];
        let mut filled = 0;
        while filled < want {
            match source.read(&mut chunk[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Ok(Err(CliError::new(
                        Code::Failed,
                        format!("reading {}: {e}", file.display()),
                    )));
                }
            }
        }
        if filled != want {
            return Ok(Err(CliError::new(
                Code::Failed,
                format!(
                    "{} changed while it was being uploaded; nothing was stored",
                    file.display()
                ),
            )));
        }
        number += 1;
        let mut attempt = 0;
        let part = loop {
            match api::upload_part(client, token, upload, number, chunk.clone()).await {
                Ok(part) => break part,
                Err(e) if transient(&e) && attempt + 1 < ATTEMPTS => {
                    attempt += 1;
                    pause(attempt).await;
                }
                Err(e) => return Err(e),
            }
        };
        parts.push(part);
        sent += want as u64;
        progress(sent, size, "sent");
    }
    Ok(Ok(parts))
}
