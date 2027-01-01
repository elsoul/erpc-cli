// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::deploying::{Deploying, Unwritten, put_waiting};
use super::lines::lines_in_use;
use super::{
    ALLOW_MAX, AccessPolicy, Account, Anchor, App, CliError, Code, Deployed, DeployedApp, Kept,
    PolicySync, PutEnv, WorkerError, access_target, account, failed, kept, policy_of,
    record_carried,
};

impl<'a, A: Account> Deploying<'a, A> {
    /// The deploy of an environment `held` keeps, through `api`.
    pub(crate) fn new(api: &'a A, name: &'a str, held: &Kept, pins: std::path::PathBuf) -> Self {
        Self {
            api,
            name,
            record: held.record.clone(),
            trusted: Anchor::of(&held.app_id, &held.record),
            app_id: held.app_id.clone(),
            uid: held.uid.clone(),
            pins,
            recorded: false,
            retire_access_on_deploy: false,
            warnings: Vec::new(),
        }
    }

    /// Writes `body`, built on the last record, and keeps what the account
    /// answers as the record. A write that changes how the server is
    /// reached is trusted, and pinned, only when the answer reaches it the
    /// way this machine wrote it.
    pub(super) async fn put(&mut self, app: &App, body: PutEnv) -> Result<(), Unwritten> {
        let sent = Anchor::of_facts(&self.app_id, &body.facts, self.trusted.server.clone());
        let answer = put_waiting(self.api, self.name, &app.env, &body)
            .await
            .map_err(|e| Unwritten::of(&e))?;
        let now = Anchor::of(&self.app_id, &answer);
        self.record = answer;
        if now != sent {
            return Err(Unwritten::Differs);
        }
        if now != self.trusted {
            self.trusted = now.clone();
            // The account took the write: a pin that could not follow is
            // said, and asked about next time, not taken for a write lost.
            if !self.api.is_federation()
                && let Err(error) = kept::pin(
                    &self.pins,
                    &kept::pin_key(&self.uid, self.name, &app.env),
                    &now,
                )
            {
                self.warnings
                    .push(t!("worker_deploy_account.pin_not_updated", error));
            }
        }
        Ok(())
    }

    /// Records the account's list of who may reach the app, as this deploy
    /// put it on the server, as the one this machine last saw: the
    /// firewall commands show what changed since. Said, not failed, when
    /// it cannot be written.
    pub(crate) fn saw_app_list(&mut self, app: &App) {
        if self.api.is_federation() {
            return;
        }
        let key = kept::pin_key(&self.uid, self.name, &app.env);
        if let Err(error) = kept::see_app(&self.pins, &key, &self.record.facts.firewall.app_allow) {
            self.warnings
                .push(t!("worker_deploy_account.seen_not_updated", error));
        }
    }

    /// Step 5: who may reach SSH, as the firewall now lets them in, each
    /// with its prefix length ([`allow_list`]), written to the account's
    /// record (nothing else the deploy reads changes).
    pub(crate) async fn write_firewall(
        &mut self,
        app: &App,
        ssh_allow: &[String],
    ) -> Result<(), String> {
        if self.api.is_federation() {
            return Ok(());
        }
        // Entries erpc does not read are never dropped from the account
        // without a word: a deploy is stopped before it builds anything
        // ([`ready`]), and this write refused all the same.
        let unread = crate::worker::firewall::Unread::of(&self.record);
        if !unread.ssh.is_empty() {
            return Err(t!(
                "worker_deploy_account.unread_not_written",
                entries = unread
                    .ssh
                    .iter()
                    .map(|e| kept::shown(e))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let now: Vec<erpc_worker::net::Cidr> = ssh_allow
            .iter()
            .filter_map(|e| erpc_worker::net::Cidr::parse_any(e).ok())
            .collect();
        let ssh =
            crate::worker::firewall::written_text(&self.record.facts.firewall.ssh_allow, &now);
        let app_allow = self.record.facts.firewall.app_allow.clone();
        self.write_lists(app, &ssh, &app_allow)
            .await
            .map_err(|u| u.deploy_said(&app.env))?;
        // The app's list is on the server as the account keeps it: the one
        // this machine last put there, for the firewall commands.
        self.saw_app_list(app);
        Ok(())
    }

    /// Who may reach SSH and who may reach the app, each address with its
    /// prefix length, written to the account's record as `erpc worker
    /// firewall` changed them; nothing else changes.
    pub(crate) async fn write_lists(
        &mut self,
        app: &App,
        ssh_allow: &[String],
        app_allow: &[String],
    ) -> Result<(), Unwritten> {
        if ssh_allow.len() > ALLOW_MAX || app_allow.len() > ALLOW_MAX {
            return Err(Unwritten::TooLong);
        }
        let mut facts = self.record.facts.clone();
        facts.firewall = account::Firewall::new(ssh_allow.to_vec(), app_allow.to_vec());
        if facts == self.record.facts {
            return Ok(());
        }
        let body = PutEnv::new(self.record.revision, facts).keeping_deploy(&self.record);
        self.put(app, body).await
    }

    /// Before the key is handed over: the record is read again and must
    /// still be the one trusted, to be reached ([`kept::reachable`]); then
    /// the account records that the app runs, when it names a server in
    /// use, and its answer must still be the one trusted. Anything else, or
    /// a record the account does not take, hands nothing over.
    pub(crate) async fn record_runs(&mut self, app: &App) -> Result<(), CliError> {
        self.record_runs_for(app, PolicySync::Unchanged)
            .await
            .map(drop)
    }

    /// [`Self::record_runs`], also syncing `facts.access` according to
    /// `policy_sync` before any `[access]` credentials are minted, and
    /// returning the server's previous `facts.access` policy as read.
    pub(crate) async fn record_runs_for(
        &mut self,
        app: &App,
        policy_sync: PolicySync,
    ) -> Result<Option<AccessPolicy>, CliError> {
        let env = app.env.as_str();
        let changed = || {
            failed(t!("worker_deploy_account.changed_before_hand_over", env)).hint(t!(
                "worker_deploy_account.changed_before_hand_over_hint",
                scope = app.scope()
            ))
        };
        let fresh = self.api.env(self.name, env).await.map_err(|e| {
            let error = e.to_string();
            let said = t!("worker_deploy_account.not_reread", env, error);
            match e {
                WorkerError::Api(erpc_api::ApiError::Unauthorized) | WorkerError::Session(_) => {
                    CliError::new(Code::NotSignedIn, said).hint(t!("worker_vps.login_hint"))
                }
                WorkerError::Api(_) => CliError::new(Code::Network, said),
                _ => failed(said),
            }
        })?;
        // What the deploy began with must still hold: reached, as trusted,
        // and a record it can carry. Said as nothing handed over: the
        // release is on the server already.
        let not_handed = |e: CliError| {
            let message = t!("worker_deploy_account.not_handed_over", why = e.message);
            CliError { message, ..e }
        };
        kept::reachable(app, &fresh, Some(&self.trusted)).map_err(not_handed)?;
        record_carried(app, &fresh).map_err(not_handed)?;
        lines_in_use(app, &fresh).map_err(not_handed)?;
        if Anchor::of(&self.app_id, &fresh) != self.trusted {
            return Err(changed());
        }
        let previous_access = fresh.facts.access.clone();
        self.record = fresh;
        match policy_sync {
            PolicySync::Unchanged | PolicySync::Federation => {}
            PolicySync::Human(Some(desired)) => {
                let desired_policy = Some(policy_of(&desired));
                if self.record.facts.access != desired_policy {
                    let mut facts = self.record.facts.clone();
                    facts.access = desired_policy;
                    let body =
                        PutEnv::new(self.record.revision, facts).keeping_deploy(&self.record);
                    self.put(app, body)
                        .await
                        .map_err(|u| failed(u.deploy_said(env)))?;
                }
            }
            PolicySync::Human(None) => {
                if self.record.facts.access.is_some() {
                    self.retire_access_on_deploy = true;
                }
            }
        }
        if !kept::has_server_in_use(&self.record) {
            return Ok(previous_access);
        }
        let record = kept::record_running(self.api, app, self.name, true)
            .await
            .map_err(|u| {
                let said = CliError::new(
                    u.error.code,
                    t!(
                        "worker_deploy_account.not_recorded",
                        env,
                        error = u.error.message.as_str()
                    ),
                );
                let maybe = u
                    .unknown
                    .then(|| t!("worker_account.may_say_running", scope = app.scope()));
                match (u.error.hint, maybe) {
                    (Some(hint), Some(maybe)) => {
                        said.hint(format!("{hint}{}{maybe}", t!("worker_account.hint_sep")))
                    }
                    (Some(hint), None) | (None, Some(hint)) => said.hint(hint),
                    (None, None) => said,
                }
            })?;
        self.recorded = true;
        if Anchor::of(&self.app_id, &record) != self.trusted {
            self.record = record;
            return Err(changed());
        }
        self.record = record;
        Ok(previous_access)
    }

    /// Best-effort rollback of `facts.access` to `previous` when a human deploy
    /// updated `facts.access` before activation and then failed before the new
    /// release became active.
    pub(super) async fn restore_access_best_effort(
        &mut self,
        app: &App,
        previous: Option<AccessPolicy>,
    ) {
        self.retire_access_on_deploy = false;
        if self.api.is_federation() || self.record.facts.access == previous {
            return;
        }
        let mut facts = self.record.facts.clone();
        facts.access = previous;
        let body = PutEnv::new(self.record.revision, facts).keeping_deploy(&self.record);
        if let Err(u) = self.put(app, body).await {
            self.warnings.push(format!(
                "failed to restore previous [access] policy after failed deploy ({})",
                u.deploy_said(&app.env)
            ));
        }
    }

    /// Once the app runs: the deploy of `release`, and what it shipped,
    /// put on the account's record. When `[access]` was disabled on a human
    /// deploy, clears `facts.access` and calls `retire_access` (best-effort).
    pub(crate) async fn write_deploy(
        &mut self,
        app: &App,
        release: &str,
        shipped: DeployedApp,
    ) -> Result<(), String> {
        let should_retire = self.retire_access_on_deploy && !self.api.is_federation();
        let mut facts = self.record.facts.clone();
        if should_retire {
            facts.access = None;
        }
        let deployed = Deployed::new(release, erpc_ops::run::utc_now());
        let body = PutEnv::new(self.record.revision, facts).with_deploy(deployed, shipped);
        let put_result = self
            .put(app, body)
            .await
            .map_err(|u| u.deploy_said(&app.env));
        if should_retire && put_result.is_ok() {
            self.retire_access_on_deploy = false;
            let target = access_target(&self.record);
            if let Err(e) = self.api.retire_access(self.name, &app.env, &target).await {
                self.warnings.push(format!(
                    "disabled [access], but retiring old credentials failed ({e})"
                ));
            }
        }
        put_result
    }
}

/// Steps 8 of a deploy, in order: for an environment kept in the account
/// (`account`), and unless the deploy only prepares (`prepares`), the
/// account records that the app runs ([`Deploying::record_runs`]); only
/// then is `hand` run, which hands the key and the secrets over. A record
/// refused or a record changed hands nothing over.
pub(crate) async fn record_then_hand_over<A: Account, T>(
    account: Option<&mut Deploying<'_, A>>,
    app: &App,
    prepares: bool,
    hand: impl FnOnce() -> Result<T, CliError>,
) -> Result<T, CliError> {
    if !prepares && let Some(account) = account {
        account.record_runs(app).await?;
    }
    hand()
}
