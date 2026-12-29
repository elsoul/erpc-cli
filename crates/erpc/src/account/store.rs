// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! Builds the concrete [`erpc_auth::CredentialStore`] for this host.
//!
//! Built in `erpc` rather than in `erpc-auth` because choosing a concrete
//! backend needs the machine's own facts -- where `op` is, what this host is
//! called -- and the library should not go looking for them.

use std::sync::Arc;

use erpc_auth::store::{StoreError, StoreKind};

use super::session;

/// Every store this build can use, behind one object.
///
/// Shared so that the command bodies are written once rather than once per
/// backend, and `Send + Sync` so that a session read can wait for the
/// store on the blocking pool rather than on the command's task.
///
/// # Errors
///
/// Returns [`StoreError::Unavailable`] when the chosen backend is not
/// usable here: `op` missing for a 1Password store, or no vault chosen
/// for it by `vault`, the configuration or `ERPC_CREDENTIAL_VAULT`.
pub(crate) fn store_for(
    kind: StoreKind,
    vault: Option<&str>,
) -> Result<Arc<dyn erpc_auth::CredentialStore + Send + Sync>, StoreError> {
    use erpc_auth::store::one_password::{Mode, OnePassword, OpCli};
    match kind {
        StoreKind::File => {
            let dir = session::state_dir().map_err(|reason| StoreError::Unavailable {
                kind: StoreKind::File,
                reason,
            })?;
            Ok(Arc::new(erpc_auth::store::file::FileStore::new(
                dir.join("credentials.toml"),
            )))
        }
        StoreKind::OsKeychain => Ok(Arc::new(erpc_auth::store::keychain::OsKeychain::new())),
        StoreKind::OnePasswordDesktop | StoreKind::OnePasswordServiceAccount => {
            let mode = if kind == StoreKind::OnePasswordDesktop {
                Mode::Desktop
            } else {
                Mode::ServiceAccount
            };
            let runner = OpCli::from_env(mode, |n| std::env::var_os(n))?;
            // The environment overrides the vault `erpc login` recorded, so
            // CI can point one run elsewhere without editing the file.
            let vault = std::env::var("ERPC_CREDENTIAL_VAULT")
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| vault.map(ToOwned::to_owned))
                .ok_or_else(|| StoreError::Unavailable {
                    kind,
                    reason: "no 1Password vault is chosen; run `erpc login` and pick one, pass \
                             --vault, or set ERPC_CREDENTIAL_VAULT"
                        .to_owned(),
                })?;
            Ok(Arc::new(OnePassword::new(
                runner,
                mode,
                vault,
                session::host_label(),
            )))
        }
    }
}
