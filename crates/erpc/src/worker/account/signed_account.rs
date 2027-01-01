// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::signed_client::Signed;
use super::trait_def::Account;
use super::*;

impl Account for Signed {
    async fn uid(&self) -> Result<String, CliError> {
        Self::uid(self).await
    }

    async fn may_manage(&self, name: &str, env: &str) -> Result<(), WorkerError> {
        match account::money::list_starts(&self.client, &self.token().await?, name, env).await {
            Ok(_) => Ok(()),
            Err(WorkerError::Refused(r))
                if matches!(
                    r.code,
                    Some(account::Code::WorkerNotFound | account::Code::EnvNotFound)
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn app(&self, name: &str) -> Result<account::App, WorkerError> {
        account::get_app(&self.client, &self.token().await?, name).await
    }

    async fn put_app(
        &self,
        name: &str,
        body: &account::PutApp,
    ) -> Result<account::Written<account::App>, WorkerError> {
        account::put_app(&self.client, &self.token().await?, name, body).await
    }

    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError> {
        account::get_env(&self.client, &self.token().await?, name, env).await
    }

    async fn put_env(
        &self,
        name: &str,
        env: &str,
        body: &account::PutEnv,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        account::put_env(&self.client, &self.token().await?, name, env, body).await
    }

    async fn adopt_price(
        &self,
        name: &str,
        env: &str,
        kind: account::ServerKind,
        id: u64,
    ) -> Result<Option<(String, account::money::AdoptPrice)>, WorkerError> {
        self.server_prices(name, env, Some((kind, id)))
            .await
            .map(|prices| prices.adopt.map(|adopt| (prices.currency, adopt)))
    }

    async fn adopt_server(
        &self,
        name: &str,
        env: &str,
        body: &account::AdoptServer,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        account::adopt_server(&self.client, &self.token().await?, name, env, body).await
    }

    async fn adopt_line(
        &self,
        name: &str,
        env: &str,
        body: &account::AdoptLine,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        account::adopt_line(&self.client, &self.token().await?, name, env, body).await
    }

    async fn delete_app(&self, name: &str, revision: u64) -> Result<account::Deleted, WorkerError> {
        account::delete_app(&self.client, &self.token().await?, name, revision).await
    }

    async fn delete_env_ending(
        &self,
        name: &str,
        env: &str,
        revision: u64,
    ) -> Result<account::money::Deleting, WorkerError> {
        let token = self.token().await?;
        account::money::delete_env_ending_servers(&self.client, &token, name, env, revision).await
    }

    async fn set_app_running(
        &self,
        name: &str,
        env: &str,
        slot: &account::Slot,
        running: bool,
    ) -> Result<EnvDetail, WorkerError> {
        let token = self.token().await?;
        account::money::set_app_running(&self.client, &token, name, env, slot, running).await
    }

    async fn open_starts(&self, name: &str, env: &str) -> Result<usize, WorkerError> {
        account::money::list_starts(&self.client, &self.token().await?, name, env)
            .await
            .map(|starts| starts.len())
    }

    async fn end_server(
        &self,
        name: &str,
        env: &str,
        slot: &account::Slot,
        server_id: &str,
    ) -> Result<account::money::Ended, WorkerError> {
        let token = self.token().await?;
        account::money::end_server(&self.client, &token, name, env, slot, server_id).await
    }

    fn is_federation(&self) -> bool {
        Self::is_federation(self)
    }

    async fn issue_access(
        &self,
        name: &str,
        env: &str,
        target: &AccessTarget,
    ) -> Result<IssuedAccess, WorkerError> {
        let token = self.token().await?;
        account::access::issue_access(&self.client, &token, name, env, target).await
    }

    async fn commit_access(
        &self,
        name: &str,
        env: &str,
        target: &AccessTarget,
        generation: u64,
        lease_id: &str,
    ) -> Result<Value, WorkerError> {
        let token = self.token().await?;
        account::access::commit_access(
            &self.client,
            &token,
            name,
            env,
            target,
            generation,
            lease_id,
        )
        .await
    }

    async fn abandon_access(
        &self,
        name: &str,
        env: &str,
        target: &AccessTarget,
        generation: u64,
        lease_id: &str,
        revoke_issued: bool,
    ) -> Result<Value, WorkerError> {
        let token = self.token().await?;
        account::access::abandon_access(
            &self.client,
            &token,
            name,
            env,
            target,
            generation,
            lease_id,
            revoke_issued,
        )
        .await
    }

    async fn retire_access(
        &self,
        name: &str,
        env: &str,
        target: &AccessTarget,
    ) -> Result<Value, WorkerError> {
        let token = self.token().await?;
        account::access::retire_access(&self.client, &token, name, env, target).await
    }
}

/// An account's refusal or failure, said, for the app named `name`.
pub(crate) fn worker_error(name: &str, app: &App, e: &WorkerError) -> CliError {
    let code = match e {
        WorkerError::Refused(r) if r.code == Some(account::Code::WorkerNotFound) => {
            return CliError::new(Code::Failed, t!("worker_account.no_app", app = name));
        }
        WorkerError::Refused(r) if r.code == Some(account::Code::EnvNotFound) => {
            return CliError::new(
                Code::Failed,
                t!("worker_account.no_env", env = app.env.as_str()),
            );
        }
        WorkerError::Api(erpc_api::ApiError::Unauthorized) | WorkerError::Session(_) => {
            return CliError::new(Code::NotSignedIn, e.to_string())
                .hint(t!("worker_vps.login_hint"));
        }
        WorkerError::Api(_) => Code::Network,
        _ => Code::Failed,
    };
    CliError::new(code, e.to_string())
}

/// The environment `app.env` of the app named `name`, as the account keeps
/// it, with the app's id.
pub(super) async fn read(
    api: &impl Account,
    app: &App,
    name: &str,
) -> Result<(String, EnvDetail), CliError> {
    let record = api
        .app(name)
        .await
        .map_err(|e| worker_error(name, app, &e))?;
    let env = api
        .env(name, &app.env)
        .await
        .map_err(|e| worker_error(name, app, &e))?;
    current_format(app, &env)?;
    Ok((record.id, env))
}

/// Refuses an environment the account keeps in an older form than this
/// erpc reads: its server and lines were in the old facts, which are not
/// read, so it would read as one without them.
pub(crate) fn current_format(app: &App, env: &EnvDetail) -> Result<(), CliError> {
    if env.facts_format < account::FACTS_FORMAT {
        return Err(CliError::new(
            Code::Failed,
            t!("worker_account.older_format", env = app.env.as_str()),
        ));
    }
    Ok(())
}

/// The server facts of `env` as erpc.toml would hold them, to reach the
/// server with: no server or line by number, since the account names
/// none. Addresses the account sent that do not read as one are left out
/// of the allow list.
pub(crate) fn facts_env(env: &EnvDetail) -> Env {
    let cidrs = |list: &[String]| -> Vec<Cidr> {
        list.iter()
            .filter_map(|c| Cidr::parse_any(c).ok())
            .collect()
    };
    Env {
        account: true,
        host: env.facts.host.clone(),
        ssh_user: env.facts.ssh_user.clone(),
        ssh_port: env.facts.ssh_port,
        host_key: env.facts.host_key.clone(),
        firewall: Firewall {
            ssh_allow: cidrs(&env.facts.firewall.ssh_allow),
            app_allow: cidrs(&env.facts.firewall.app_allow),
        },
        ..Env::default()
    }
}

// ---------------------------------------------------------------- status

/// A server of the environment, as `status --json` gives it.
pub(super) fn server_json(s: &Server) -> Value {
    json!({
        "id": shown(&s.id),
        "slot": s.slot.as_str(),
        "cores": s.cores,
        "memoryGb": s.memory_gb,
        "region": s.region.as_deref().map(shown),
        "hourly": s.hourly,
        "hourlyCents": s.hourly_cents,
        "appRunning": s.app_running,
        "state": s.state.as_str(),
    })
}

/// A line of the environment, as `status --json` gives it.
pub(super) fn line_json(l: &Line) -> Value {
    json!({
        "id": shown(&l.id),
        "kind": l.kind.as_str(),
        "hourly": l.hourly,
        "bundlePart": l.bundle_part,
        "pending": l.pending,
        "state": l.state.as_str(),
        "endpoint": l.endpoint.as_deref().map(shown),
    })
}
