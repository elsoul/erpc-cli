// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use erpc_api::storage::{self as api, Permission};
use erpc_auth::AuthClient;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::json;
use zeroize::Zeroizing;

use super::{
    ADMIN_KEY, Done, Failure, Host, PASSWORD, add_restic_key, done, host_path, remove_restic_key,
};
use crate::account::account_secret;
use crate::cli::error::{CliError, Code};
use crate::storage::restic::{self, Credentials};

pub(crate) fn random_secret() -> Result<Zeroizing<String>, String> {
    use std::fmt::Write as _;
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|e| format!("no randomness: {e}"))?;
    let mut hex = Zeroizing::new(String::with_capacity(64));
    for b in bytes.iter() {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// The session `erpc login` holds, for making access keys.
pub(crate) async fn signed_in() -> Result<(AuthClient, SecretString), Failure> {
    let client = AuthClient::new().map_err(|e| Failure(crate::cli::error::classify(&e)))?;
    match crate::storage::access_token(&client).await {
        Ok(token) => Ok((client, token)),
        Err(outcome) => {
            Err(Failure(outcome.error().unwrap_or_else(|| {
                CliError::new(Code::NotSignedIn, "not signed in")
            })))
        }
    }
}

/// The account's admin access key, when one is kept.
pub(crate) fn kept_admin_key() -> Result<Option<(String, SecretString)>, Failure> {
    let (Some(kept), _) = ADMIN_KEY.read()? else {
        return Ok(None);
    };
    let (id, secret) = kept
        .split_once(':')
        .ok_or("the kept backup admin access key is not <id>:<secret>")?;
    Ok(Some((id.to_owned(), SecretString::from(secret.to_owned()))))
}

/// The account's admin access key, made and kept first if there is none.
pub(super) async fn admin_key(
    client: &AuthClient,
    token: &SecretString,
) -> Result<(String, SecretString), Failure> {
    if let Some(kept) = kept_admin_key()? {
        return Ok(kept);
    }
    let made = api::create_access_key(
        client,
        token,
        Some("erpc backup admin"),
        Permission::ReadWrite,
    )
    .await?;
    let joined = Zeroizing::new(format!(
        "{}:{}",
        made.key.access_key_id,
        made.secret.expose_secret()
    ));
    if let Err(e) = ADMIN_KEY.write(&joined) {
        let _ = api::revoke_access_key(client, token, made.key.id).await;
        return Err(e.into());
    }
    Ok((made.key.access_key_id, made.secret))
}

/// Whether `credentials` open the repository: restic's exit code for
/// `cat config`.
pub(crate) fn probe(program: &Path, credentials: &Credentials) -> Result<restic::Ran, String> {
    let mut command = restic::command(program, credentials);
    command.args(["cat", "config", "--no-lock"]);
    restic::quiet(command)
}

/// The account's side of backups, ready: its admin key, its master
/// password, and the repository they open.
pub(crate) struct Account {
    /// The admin key with the master password.
    pub(crate) admin: Credentials,
    /// Where the master password is kept.
    pub(crate) kind: erpc_auth::store::StoreKind,
    /// Whether the repository was made just now.
    pub(crate) made_repository: bool,
    /// Whether the master password was kept just now.
    pub(crate) kept_password: bool,
}

/// Makes and keeps what the account needs for backups when it is not
/// there yet: the admin key, the master password (the one in
/// `password_file`, for a repository made before), and the repository.
pub(crate) async fn account(
    program: &Path,
    client: &AuthClient,
    token: &SecretString,
    password_file: Option<&Path>,
) -> Result<Account, Failure> {
    let (admin_id, admin_secret) = admin_key(client, token).await?;

    // The master password: the kept one, the one given, or a new one.
    let (kept, kind) = PASSWORD.read()?;
    let given = match password_file {
        Some(path) => Some(Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("could not read {}: {e}", path.display()))?
                .trim()
                .to_owned(),
        )),
        None => None,
    };
    let password = match (kept.as_ref(), given) {
        (Some(kept), Some(given)) if kept.as_str() != given.as_str() => {
            return Err(Failure(
                CliError::new(
                    Code::Failed,
                    format!(
                        "a different backup repository password is kept already, in {}",
                        PASSWORD.place(kind)
                    ),
                )
                .hint("erpc does not replace it: backups made with it would become unreadable"),
            ));
        }
        (Some(kept), _) => kept.clone(),
        (None, Some(given)) if given.is_empty() => {
            return Err(Failure::from("the password file is empty"));
        }
        (None, Some(given)) => given,
        (None, None) => random_secret()?,
    };
    let admin = Credentials {
        key_id: admin_id,
        key_secret: admin_secret,
        password: SecretString::from(password.to_string()),
    };

    let mut made_repository = false;
    let probed = probe(program, &admin)?;
    match probed.code() {
        0 => {}
        restic::exit::NO_REPOSITORY => {
            if kept.is_none() {
                PASSWORD.write(&password)?;
            }
            let mut command = restic::command(program, &admin);
            command.arg("init");
            let ran = restic::quiet(command)?;
            if !ran.status.success() {
                return Err(
                    format!("restic could not make the repository: {}", ran.reason()).into(),
                );
            }
            made_repository = true;
        }
        restic::exit::WRONG_PASSWORD => {
            return Err(Failure(
                CliError::new(
                    Code::Failed,
                    "there is a backup repository already, and this password does not open it",
                )
                .hint(
                    "if `slv backup` made it, run `erpc backup init --password-file ~/.slv/restic-password`",
                ),
            ));
        }
        _ => {
            return Err(
                format!("restic could not reach the repository: {}", probed.reason()).into(),
            );
        }
    }
    let kind = if kept.is_none() && !made_repository {
        PASSWORD.write(&password)?
    } else {
        kind
    };
    Ok(Account {
        admin,
        kind,
        made_repository,
        kept_password: kept.is_none(),
    })
}

pub(super) async fn init(json: bool, password_file: Option<&Path>) -> Done {
    let program = restic::ensure().await?;
    let (client, token) = signed_in().await?;
    let Account {
        admin,
        kind,
        made_repository,
        ..
    } = account(&program, &client, &token, password_file).await?;

    // This machine's own key, unless the one it has still works.
    let name = crate::account::session::host_label();
    let old = Host::load()?;
    if let Some(host) = &old
        && probe(&program, &host.credentials)?.status.success()
    {
        return Ok(done(
            json,
            &json!({ "host": host.name, "repository": "ready", "machine": "ready" }),
            format!(
                "Backups are set up on {} already.\n  repository password  {}\n  this machine         {}",
                host.name,
                PASSWORD.place(kind),
                host_path()?.display()
            ),
        ));
    }
    let made = api::create_access_key(
        &client,
        &token,
        Some(&format!("erpc backup {name}")),
        Permission::AppendOnly,
    )
    .await?;
    let host_password = random_secret()?;
    let restic_key = match add_restic_key(&program, &admin, &name, &host_password) {
        Ok(id) => id,
        Err(e) => {
            let _ = api::revoke_access_key(&client, &token, made.key.id).await;
            return Err(e.into());
        }
    };
    let host = Host {
        name: name.clone(),
        credentials: Credentials {
            key_id: made.key.access_key_id,
            key_secret: made.secret,
            password: SecretString::from(host_password.to_string()),
        },
        restic_key,
    };
    // Checked before it is written, so a failure leaves the file as it was.
    let kept = probe(&program, &host.credentials)
        .and_then(|checked| {
            if checked.status.success() {
                Ok(())
            } else {
                Err(format!(
                    "this machine's new key does not open the repository: {}",
                    checked.reason()
                ))
            }
        })
        .and_then(|()| account_secret::write_private(&host_path()?, &host.render(), true));
    if let Err(e) = kept {
        // Nothing half-made is left behind to count against the ten keys.
        let _ = remove_restic_key(&program, &admin, &host.restic_key);
        let _ = api::revoke_access_key(&client, &token, made.key.id).await;
        return Err(e.into());
    }
    retire_old_host(&program, &client, &token, &admin, old, &host.restic_key).await;
    Ok(done(
        json,
        &json!({
            "host": name,
            "repository": if made_repository { "made" } else { "ready" },
            "machine": "ready",
            "resticKey": host.restic_key,
        }),
        format!(
            "Backups are set up on {name}.\n  repository           {}\n  repository password  {}\n  this machine         {} (an append-only key)\n\n\
             Keep a copy of the repository password away from this machine:\n  erpc backup password --show\n\
             Then back up with `erpc backup run`.\n\n\
             This machine also holds the erpc session and the account's backup admin key, so whoever \
             takes it over can delete backups. The append-only key protects them only on a machine \
             that holds neither.",
            if made_repository {
                "made now"
            } else {
                "already there"
            },
            PASSWORD.place(kind),
            host_path()?.display(),
        ),
    ))
}

pub(super) async fn retire_old_host(
    program: &Path,
    client: &AuthClient,
    token: &SecretString,
    admin: &Credentials,
    old: Option<Host>,
    new_restic_key: &str,
) {
    if let Some(old) = old {
        if old.restic_key != new_restic_key {
            let _ = remove_restic_key(program, admin, &old.restic_key);
        }
        if let Ok(keys) = api::access_keys(client, token).await
            && let Some(row) = keys
                .iter()
                .find(|k| k.access_key_id == old.credentials.key_id)
        {
            let _ = api::revoke_access_key(client, token, row.id).await;
        }
    }
}
