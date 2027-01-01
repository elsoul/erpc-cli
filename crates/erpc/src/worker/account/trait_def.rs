// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{AccessTarget, CliError, EnvDetail, IssuedAccess, Value, WorkerError, account};

/// What erpc asks of the ERPC account for an environment kept there. The
/// signed-in session is the one that reaches it; a test brings a stand-in.
pub(crate) trait Account {
    /// The account's own id.
    async fn uid(&self) -> Result<String, CliError>;
    /// Whether the account lets this sign-in end what environment `env` of
    /// the app named `name` runs on once it is kept there: answered by
    /// reading the environment's open starts, a route of the same group as
    /// those that end servers and lines. An app or environment not there
    /// yet is an answer too: the route is open.
    async fn may_manage(&self, name: &str, env: &str) -> Result<(), WorkerError>;
    /// The app named `name`.
    async fn app(&self, name: &str) -> Result<account::App, WorkerError>;
    /// Makes or changes the app named `name`.
    async fn put_app(
        &self,
        name: &str,
        body: &account::PutApp,
    ) -> Result<account::Written<account::App>, WorkerError>;
    /// The environment `env` of the app named `name`.
    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError>;
    /// Replaces the environment's record, expecting it at the revision
    /// `body` names.
    async fn put_env(
        &self,
        name: &str,
        env: &str,
        body: &account::PutEnv,
    ) -> Result<account::Written<EnvDetail>, WorkerError>;
    /// What taking server `id` of `kind` into environment `env` of the app
    /// named `name` does to its price; `None` when the account does not say.
    async fn adopt_price(
        &self,
        name: &str,
        env: &str,
        kind: account::ServerKind,
        id: u64,
    ) -> Result<Option<(String, account::money::AdoptPrice)>, WorkerError>;
    /// Takes a server the account already has into it.
    async fn adopt_server(
        &self,
        name: &str,
        env: &str,
        body: &account::AdoptServer,
    ) -> Result<account::Written<EnvDetail>, WorkerError>;
    /// Takes a line the account already has into it.
    async fn adopt_line(
        &self,
        name: &str,
        env: &str,
        body: &account::AdoptLine,
    ) -> Result<account::Written<EnvDetail>, WorkerError>;
    /// Deletes the record of the app named `name`, expecting it at
    /// `revision`: its environments, secrets and seals with it. Nothing is
    /// ended, and the account refuses while an environment of it still has
    /// a server, a line or an open start on record.
    async fn delete_app(&self, name: &str, revision: u64) -> Result<account::Deleted, WorkerError>;
    /// Ends every server and line of the environment (a line bought as part
    /// of a Bundle is taken off instead, not ended), then deletes its
    /// record, expecting it at `revision`.
    async fn delete_env_ending(
        &self,
        name: &str,
        env: &str,
        revision: u64,
    ) -> Result<account::money::Deleting, WorkerError>;
    /// Records whether the app runs on the server in `slot`.
    async fn set_app_running(
        &self,
        name: &str,
        env: &str,
        slot: &account::Slot,
        running: bool,
    ) -> Result<EnvDetail, WorkerError>;
    /// How many starts of the environment are still open: bought, or
    /// perhaps bought, and not on its record yet.
    async fn open_starts(&self, name: &str, env: &str) -> Result<usize, WorkerError>;
    /// Ends the server `server_id` in `slot` and takes it off the
    /// environment's record (`POST …/server/end`).
    async fn end_server(
        &self,
        name: &str,
        env: &str,
        slot: &account::Slot,
        server_id: &str,
    ) -> Result<account::money::Ended, WorkerError>;

    /// Whether this session is an ephemeral CI workload identity federation
    /// credential (`erpcwif_`).
    fn is_federation(&self) -> bool {
        false
    }

    /// Mints a new `[access]` credential generation under a deploy lease.
    async fn issue_access(
        &self,
        _name: &str,
        _env: &str,
        _target: &AccessTarget,
    ) -> Result<IssuedAccess, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    /// Commits `generation` under `lease_id` once the release runs with it.
    async fn commit_access(
        &self,
        _name: &str,
        _env: &str,
        _target: &AccessTarget,
        _generation: u64,
        _lease_id: &str,
    ) -> Result<Value, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    /// Releases the deploy lease for `generation` without promoting it.
    #[allow(
        clippy::too_many_arguments,
        reason = "matches erpc_api::worker::access::abandon_access"
    )]
    async fn abandon_access(
        &self,
        _name: &str,
        _env: &str,
        _target: &AccessTarget,
        _generation: u64,
        _lease_id: &str,
        _revoke_issued: bool,
    ) -> Result<Value, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    /// Retires active `[access]` credentials after `[access]` is disabled.
    async fn retire_access(
        &self,
        _name: &str,
        _env: &str,
        _target: &AccessTarget,
    ) -> Result<Value, WorkerError> {
        unreachable!("not asked of this stand-in")
    }
}
