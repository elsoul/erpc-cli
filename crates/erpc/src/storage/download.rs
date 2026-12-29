// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_api::storage::{self as api, StorageError};
use erpc_auth::AuthClient;
use secrecy::SecretString;
use serde_json::json;

use super::{ATTEMPTS, bytes, clean, pause, plan_region, progress, transient};
use crate::account::commands::Outcome;
use crate::cli::error::{CliError, Code};

/// How `get` treats what is there.
#[derive(Clone, Copy)]
pub(super) struct GetFlags {
    /// Replace a local file.
    pub(super) force: bool,
    /// Take a file erpc did not encrypt.
    pub(super) plain: bool,
}

/// Why a file that is not erpc's encrypted format is refused.
pub(super) const NOT_SEALED: &str = "the file is not encrypted by erpc: it was uploaded with --no-encrypt, \
     or something else was put in its place; pass --plain to download it as it is";

/// Where a download is written as it arrives: straight to the file, or
/// through the decryption.
pub(super) enum Sink<'k> {
    /// Not yet known: the first bytes decide. The key, or why there is
    /// none; and whether a file erpc did not encrypt is taken.
    Undecided(
        Vec<u8>,
        Result<&'k crate::storage::crypt::MasterKey, &'k str>,
        bool,
        tempfile::NamedTempFile,
    ),
    Plain(tempfile::NamedTempFile),
    Sealed(crate::storage::crypt::Opener<'k, tempfile::NamedTempFile>),
}

impl Sink<'_> {
    pub(super) fn write(self, data: &[u8]) -> Result<Self, String> {
        match self {
            Self::Undecided(mut head, key, plain, file) => {
                head.extend_from_slice(data);
                if head.len() < crate::storage::crypt::MAGIC.len() {
                    return Ok(Self::Undecided(head, key, plain, file));
                }
                let next = if crate::storage::crypt::is_sealed(&head) {
                    Self::Sealed(crate::storage::crypt::Opener::new(file, key?))
                } else if plain {
                    Self::Plain(file)
                } else {
                    return Err(NOT_SEALED.to_owned());
                };
                next.write_now(&head)
            }
            other => other.write_now(data),
        }
    }

    fn write_now(mut self, data: &[u8]) -> Result<Self, String> {
        use std::io::Write as _;
        match &mut self {
            Self::Plain(file) => file.write_all(data).map_err(|e| e.to_string())?,
            Self::Sealed(opener) => opener.write_all(data).map_err(|e| e.to_string())?,
            Self::Undecided(..) => unreachable!("decided before writing"),
        }
        Ok(self)
    }

    /// The finished file, and whether it was decrypted.
    pub(super) fn finish(self) -> Result<(tempfile::NamedTempFile, bool), String> {
        use std::io::Write as _;
        match self {
            Self::Undecided(head, _, plain, mut file) => {
                if !plain {
                    return Err(NOT_SEALED.to_owned());
                }
                file.write_all(&head).map_err(|e| e.to_string())?;
                Ok((file, false))
            }
            Self::Plain(file) => Ok((file, false)),
            Self::Sealed(opener) => Ok((opener.finish().map_err(|e| e.to_string())?, true)),
        }
    }
}

fn resolve_get_target(
    remote: &str,
    local: Option<&std::path::Path>,
    force: bool,
) -> Result<(std::path::PathBuf, tempfile::NamedTempFile), Outcome> {
    let target = match local {
        Some(path) => path.to_owned(),
        None => match remote
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        {
            Some(name) => std::path::PathBuf::from(name),
            None => {
                return Err(CliError::new(
                    Code::Usage,
                    "say where to write it: erpc storage get <path> <file>",
                )
                .into());
            }
        },
    };
    if target.exists() && !force {
        return Err(
            CliError::new(Code::Failed, format!("{} exists already", target.display()))
                .hint("pass --force to replace it, or name another file")
                .into(),
        );
    }
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => std::path::PathBuf::from("."),
    };
    // Written to a temporary file beside the target -- 0600, removed if
    // anything fails -- and renamed into place only when complete and, if
    // encrypted, verified to the last chunk.
    let temp = match tempfile::NamedTempFile::new_in(&dir) {
        Ok(t) => t,
        Err(e) => {
            return Err(CliError::new(
                Code::Failed,
                format!("cannot write in {}: {e}", dir.display()),
            )
            .into());
        }
    };
    Ok((target, temp))
}

pub(super) async fn get(
    client: &AuthClient,
    token: &SecretString,
    json: bool,
    remote: &str,
    local: Option<&std::path::Path>,
    region: Option<&str>,
    flags: GetFlags,
) -> Result<Outcome, StorageError> {
    let force = flags.force;
    let (target, temp) = match resolve_get_target(remote, local, force) {
        Ok(pair) => pair,
        Err(outcome) => return Ok(outcome),
    };
    let key = match crate::storage::key::load() {
        Ok((Some(key), _)) => Ok(key),
        Ok((None, _)) => Err(
            "the file is encrypted and this machine has no storage key; \
             `erpc storage key import` the one it was encrypted with"
                .to_owned(),
        ),
        Err(e) => Err(format!(
            "the file is encrypted, and the storage key could not be read: {e}"
        )),
    };
    let region = match region {
        Some(r) => Some(r.to_owned()),
        None => plan_region(client, token).await,
    };
    let sink = Sink::Undecided(
        Vec::new(),
        key.as_ref().map_err(String::as_str),
        flags.plain,
        temp,
    );
    let sink = match receive_download(client, token, remote, region.as_deref(), sink).await? {
        Ok(sink) => sink,
        Err(err) => return Ok(err.into()),
    };
    let (temp, decrypted) = match sink.finish() {
        Ok(done) => done,
        Err(e) => return Ok(CliError::new(Code::Failed, format!("{}: {e}", clean(remote))).into()),
    };
    if let Err(e) = temp.as_file().sync_all() {
        return Ok(CliError::new(
            Code::Failed,
            format!("could not write {}: {e}", target.display()),
        )
        .into());
    }
    let kept = if force {
        temp.persist(&target).map(drop)
    } else {
        temp.persist_noclobber(&target).map(drop)
    };
    if let Err(e) = kept {
        return Ok(CliError::new(
            Code::Failed,
            format!("could not write {}: {}", target.display(), e.error),
        )
        .into());
    }
    let size = std::fs::metadata(&target)
        .map(|m| m.len())
        .unwrap_or_default();
    if json {
        crate::print_json(&json!({
            "path": remote,
            "file": target.display().to_string(),
            "bytes": size,
            "decrypted": decrypted,
        }));
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(format!(
        "Downloaded {} to {} ({}{})",
        clean(remote),
        target.display(),
        bytes(size),
        if decrypted { ", decrypted" } else { "" }
    )))
}

async fn receive_download<'k>(
    client: &AuthClient,
    token: &SecretString,
    remote: &str,
    region: Option<&str>,
    mut sink: Sink<'k>,
) -> Result<Result<Sink<'k>, CliError>, StorageError> {
    let mut received: u64 = 0;
    let mut total: Option<u64> = None;
    let mut attempt = 0;
    loop {
        let from = (received > 0).then_some(received);
        let mut stream = match api::download(client, token, remote, region, from).await {
            Ok(s) => s,
            Err(e) if transient(&e) && attempt + 1 < ATTEMPTS => {
                attempt += 1;
                pause(attempt).await;
                continue;
            }
            Err(e) => return Err(e),
        };
        if total.is_none() {
            total = stream.content_length();
        }
        let broke = loop {
            match stream.next_chunk().await {
                Ok(Some(data)) => {
                    received += data.len() as u64;
                    sink = match sink.write(&data) {
                        Ok(s) => s,
                        Err(e) => {
                            return Ok(Err(CliError::new(
                                Code::Failed,
                                format!("{}: {e}", clean(remote)),
                            )));
                        }
                    };
                    if let Some(t) = total
                        && received % (8 * 1024 * 1024) < data.len() as u64
                    {
                        progress(received, t, "received");
                    }
                }
                Ok(None) => break false,
                Err(_) => break true,
            }
        };
        if !broke {
            break;
        }
        attempt += 1;
        if attempt >= ATTEMPTS {
            return Ok(Err(CliError::new(
                Code::Network,
                format!("the download of {} kept breaking off", clean(remote)),
            )));
        }
        pause(attempt).await;
    }
    if let Some(t) = total
        && received != t
    {
        return Ok(Err(CliError::new(
            Code::Network,
            format!("{} came back incomplete", clean(remote)),
        )));
    }
    Ok(Ok(sink))
}
