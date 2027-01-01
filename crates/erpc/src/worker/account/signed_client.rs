// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::oidc_exchange::{SessionAccess, federation_session_from_env};
use super::*;

/// The signed-in session, for the account's worker routes.
pub(crate) struct Signed {
    pub(super) client: AuthClient,
    pub(super) access: SessionAccess,
}

impl Signed {
    /// Signs in with the stored session.
    /// In a test: never this machine's own sign-in (its config, its
    /// credential store), nor the ERPC account. Whatever a test drives up to
    /// here stops as not signed in.
    #[cfg(test)]
    #[allow(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "the same signature as the real one"
    )]
    pub(crate) async fn open() -> Result<Self, CliError> {
        Err(CliError::new(
            Code::NotSignedIn,
            "a test does not open this machine's ERPC sign-in".to_owned(),
        ))
    }

    #[cfg(not(test))]
    pub(crate) async fn open() -> Result<Self, CliError> {
        let client = AuthClient::new().map_err(|e| CliError::new(Code::Network, e.to_string()))?;
        let access = crate::ai::StoreAccess::open(client.clone()).map_err(|o| {
            o.error()
                .unwrap_or_else(|| CliError::new(Code::NotSignedIn, t!("worker_vps.no_session")))
        })?;
        // Signed in at all: asked now, so that a missing sign-in is said
        // before anything else is done.
        access
            .access_token()
            .await
            .map_err(|e| CliError::new(Code::NotSignedIn, e).hint(t!("worker_vps.login_hint")))?;
        Ok(Self {
            client,
            access: SessionAccess::Stored(access),
        })
    }

    /// Opens an in-memory CI WIF `worker.deploy` session when configured via
    /// environment variables, otherwise falls back to [`Self::open`].
    pub(crate) async fn open_for_deploy() -> Result<Self, CliError> {
        if let Some((token, uid)) = federation_session_from_env().await? {
            let client =
                AuthClient::new().map_err(|e| CliError::new(Code::Network, e.to_string()))?;
            return Ok(Self {
                client,
                access: SessionAccess::Federation { token, uid },
            });
        }
        Self::open().await
    }

    /// Whether this session is an ephemeral CI workload identity federation
    /// credential (`erpcwif_`).
    pub(crate) const fn is_federation(&self) -> bool {
        matches!(self.access, SessionAccess::Federation { .. })
    }

    /// A token for one request. The session renews it when it has to, so a
    /// request made after a prompt waited is not sent with an expired one.
    pub(super) async fn token(&self) -> Result<SecretString, WorkerError> {
        match &self.access {
            SessionAccess::Stored(access) => {
                access.access_token().await.map_err(WorkerError::Session)
            }
            SessionAccess::Federation { token, .. } => Ok(token.clone()),
        }
    }

    /// The account's sealing keys, revoked ones included.
    pub(crate) async fn seal_keys(
        &self,
    ) -> Result<Vec<erpc_api::worker::seal::SealKey>, WorkerError> {
        erpc_api::worker::seal::list_seal_keys(&self.client, &self.token().await?).await
    }

    /// Registers `public_key` as one of the account's sealing keys, or
    /// finds it registered already.
    pub(crate) async fn register_seal_key(
        &self,
        public_key: &str,
    ) -> Result<account::Written<erpc_api::worker::seal::RegisteredKey>, WorkerError> {
        erpc_api::worker::seal::register_seal_key(
            &self.client,
            &self.token().await?,
            public_key,
            None,
        )
        .await
    }

    /// Revokes the account's sealing key `id`, for good.
    pub(crate) async fn revoke_seal_key(
        &self,
        id: &str,
    ) -> Result<erpc_api::worker::seal::RegisteredKey, WorkerError> {
        erpc_api::worker::seal::revoke_seal_key(&self.client, &self.token().await?, id).await
    }

    /// Makes the record of the app named `name`.
    pub(crate) async fn make_app(
        &self,
        name: &str,
        body: &account::PutApp,
    ) -> Result<account::Written<account::App>, WorkerError> {
        account::put_app(&self.client, &self.token().await?, name, body).await
    }

    /// The sizes a server start takes for environment `env` of app `name`,
    /// each with its price by the hour.
    pub(crate) async fn server_prices(
        &self,
        name: &str,
        env: &str,
        adopt: Option<(account::ServerKind, u64)>,
    ) -> Result<account::money::ServerPrices, WorkerError> {
        account::money::server_prices(&self.client, &self.token().await?, name, env, adopt).await
    }

    /// The account's credit and what spends it, when they can be read. The
    /// answer can be a minute old.
    pub(crate) async fn credit(&self) -> Option<crate::worker::charges::Credit> {
        let token = self.token().await.ok()?;
        let snapshot =
            erpc_api::account::read(&self.client, &token, erpc_api::account::CREDIT_SNAPSHOT_URL)
                .await
                .ok()?;
        crate::worker::charges::credit_of(&snapshot["message"])
    }

    /// Deletes the record of environment `env` of app `name`, at
    /// `revision`: refused while it holds a server, a line or an open start.
    pub(crate) async fn delete_env(
        &self,
        name: &str,
        env: &str,
        revision: u64,
    ) -> Result<account::Deleted, WorkerError> {
        account::delete_env(&self.client, &self.token().await?, name, env, revision).await
    }

    /// The first login of server `server` of environment `env` of app
    /// `name`: read once, for that login.
    pub(crate) async fn server_first_login(
        &self,
        name: &str,
        env: &str,
        server: &str,
    ) -> Result<account::login::FirstLogin, WorkerError> {
        account::login::first_login(&self.client, &self.token().await?, name, env, server).await
    }

    /// The starts of environment `env` of app `name` still open.
    pub(crate) async fn open_starts(
        &self,
        name: &str,
        env: &str,
    ) -> Result<Vec<account::money::OpenStart>, WorkerError> {
        account::money::list_starts(&self.client, &self.token().await?, name, env).await
    }

    /// Starts a server for environment `env` of app `name`, paid for by the
    /// hour, under `key`, which the caller has kept before.
    pub(crate) async fn start_server(
        &self,
        name: &str,
        env: &str,
        key: &account::money::StartKey,
        body: &account::money::StartServer,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        account::money::start_server(&self.client, &self.token().await?, name, env, key, body).await
    }

    /// Starts a data line for environment `env` of app `name`, paid for
    /// by the hour, under `key`, which the caller has kept before.
    pub(crate) async fn start_line(
        &self,
        name: &str,
        env: &str,
        key: &account::money::StartKey,
        body: &account::money::StartLine,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        account::money::start_line(&self.client, &self.token().await?, name, env, key, body).await
    }

    /// The account's own id, which its pins are kept under.
    pub(super) async fn uid(&self) -> Result<String, CliError> {
        if let SessionAccess::Federation { uid, .. } = &self.access {
            return Ok(uid.clone());
        }
        let token = self.token().await.map_err(|e| {
            CliError::new(Code::NotSignedIn, e.to_string()).hint(t!("worker_vps.login_hint"))
        })?;
        erpc_api::get_user(&self.client, &token)
            .await
            .map(|u| u.uid)
            .map_err(|e| uid_failed(&e))
    }
}

/// A failed read of the account's own id, with the exit status of its
/// kind: a session refused as not signed in, with the login hint; a
/// sign-in with no ERPC account behind it as failed; anything else as the
/// network.
pub(super) fn uid_failed(e: &erpc_api::ApiError) -> CliError {
    match e {
        erpc_api::ApiError::Unauthorized => {
            CliError::new(Code::NotSignedIn, e.to_string()).hint(t!("worker_vps.login_hint"))
        }
        erpc_api::ApiError::NoAccount => CliError::new(Code::Failed, e.to_string()),
        _ => CliError::new(Code::Network, e.to_string()),
    }
}
