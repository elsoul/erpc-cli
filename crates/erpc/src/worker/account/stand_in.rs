// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The account, stood in for in memory, for tests here and of the commands
//! that reach it.

use std::cell::RefCell;

use serde_json::{Value, json};

use super::*;

/// The account, in memory: one app and its environment, and the
/// answers a write of the app's state gets, in turn.
pub(crate) struct Fake {
    pub(crate) env: RefCell<EnvDetail>,
    pub(crate) answers: RefCell<Vec<WorkerError>>,
    pub(crate) written: RefCell<Vec<bool>>,
    /// Every write of the app's state, and whatever a test adds, in
    /// the order they came.
    pub(crate) log: RefCell<Vec<String>>,
    /// Another sign-in's host, written over the next put as it lands.
    pub(crate) meddle: RefCell<Option<String>>,
    /// The next delete answers that an end is under way.
    pub(crate) pending: RefCell<bool>,
    /// The environment was deleted.
    pub(crate) gone: RefCell<bool>,
    /// Failures the next reads of the environment answer, in turn.
    pub(crate) reads: RefCell<Vec<WorkerError>>,
    /// What the next ends of a server answer, in turn, each with the
    /// environment as it is after it (`None`: as it was); with none
    /// left, the server is ended and taken off, as the account does.
    #[allow(clippy::type_complexity, reason = "a test's script of answers")]
    pub(crate) ends: RefCell<
        Vec<(
            Result<account::money::Ended, WorkerError>,
            Option<EnvDetail>,
        )>,
    >,
    /// A failure the read of the environment with this number (1 for
    /// the first) answers.
    pub(crate) fail_read: RefCell<Option<(usize, WorkerError)>>,
    /// How many reads of the environment were made.
    pub(crate) read_count: RefCell<usize>,
    /// The environment as it is from the read with this number on,
    /// as when another sign-in changes it.
    pub(crate) changes_at: RefCell<Option<(usize, EnvDetail)>>,
    /// How many starts of the environment are open, read in turn
    /// (the last one stays).
    pub(crate) open: RefCell<Vec<usize>>,
    /// The app's environments by name, this one among them until it is
    /// deleted: by default it has another, so its record stays.
    pub(crate) app_envs: RefCell<Vec<&'static str>>,
    /// What the next deletes of the app answer, in turn.
    pub(crate) app_answers: RefCell<Vec<WorkerError>>,
    /// The app's record was deleted.
    pub(crate) app_gone: RefCell<bool>,
    /// The id of the app by that name once the environment is deleted,
    /// as when another app took the name meanwhile.
    pub(crate) app_id_after: RefCell<Option<&'static str>>,
    /// Whether this stand-in acts as a federated CI `worker.deploy`
    /// credential.
    pub(crate) federation: RefCell<bool>,
    /// Scripted responses for `issue_access`, popped in order.
    pub(crate) access_issues: RefCell<Vec<Result<IssuedAccess, WorkerError>>>,
    /// Scripted responses for `commit_access`, popped in order (empty = Ok).
    pub(crate) access_commits: RefCell<Vec<Result<Value, WorkerError>>>,
    /// Scripted responses for `abandon_access`, popped in order (empty = Ok).
    pub(crate) access_abandons: RefCell<Vec<Result<Value, WorkerError>>>,
    /// Scripted responses for `retire_access`, popped in order (empty = Ok).
    pub(crate) access_retires: RefCell<Vec<Result<Value, WorkerError>>>,
}

impl Fake {
    pub(crate) fn new(env: EnvDetail) -> Self {
        Self {
            env: RefCell::new(env),
            answers: RefCell::new(Vec::new()),
            written: RefCell::new(Vec::new()),
            log: RefCell::new(Vec::new()),
            meddle: RefCell::new(None),
            pending: RefCell::new(false),
            gone: RefCell::new(false),
            reads: RefCell::new(Vec::new()),
            ends: RefCell::new(Vec::new()),
            fail_read: RefCell::new(None),
            read_count: RefCell::new(0),
            changes_at: RefCell::new(None),
            open: RefCell::new(vec![0]),
            app_envs: RefCell::new(vec!["prod", "staging"]),
            app_answers: RefCell::new(Vec::new()),
            app_gone: RefCell::new(false),
            app_id_after: RefCell::new(None),
            federation: RefCell::new(false),
            access_issues: RefCell::new(Vec::new()),
            access_commits: RefCell::new(Vec::new()),
            access_abandons: RefCell::new(Vec::new()),
            access_retires: RefCell::new(Vec::new()),
        }
    }
}

pub(crate) fn refused(status: u16, code: &str, data: Value) -> WorkerError {
    WorkerError::Refused(account::Refusal {
        status,
        code: Some(account::Code::from(code)),
        message: None,
        data,
    })
}

#[allow(
    clippy::unused_async_trait_impl,
    reason = "the stand-in answers at once; the account it stands in for is awaited"
)]
impl Account for Fake {
    async fn uid(&self) -> Result<String, CliError> {
        Ok("user-100001".to_owned())
    }

    async fn app(&self, name: &str) -> Result<account::App, WorkerError> {
        if *self.app_gone.borrow() {
            return Err(refused(404, "worker_not_found", Value::Null));
        }
        // The environment deleted is no longer among the app's.
        let this = self.env.borrow().name.clone();
        let envs: Vec<Value> = self
            .app_envs
            .borrow()
            .iter()
            .filter(|e| !(*self.gone.borrow() && **e == this))
            .map(|e| json!({ "name": e, "revision": 1 }))
            .collect();
        let id = match *self.app_id_after.borrow() {
            Some(other) if *self.gone.borrow() => other,
            _ => "6f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b13",
        };
        Ok(
            serde_json::from_value(json!({ "id": id, "name": name, "chain": "solana",
                "template": null, "wallet": null, "revision": 1, "envs": envs }))
            .expect("an app"),
        )
    }

    async fn env(&self, _: &str, _: &str) -> Result<EnvDetail, WorkerError> {
        *self.read_count.borrow_mut() += 1;
        let mut changes = self.changes_at.borrow_mut();
        if changes
            .as_ref()
            .is_some_and(|(n, _)| *n == *self.read_count.borrow())
        {
            *self.env.borrow_mut() = changes.take().expect("a change").1;
        }
        let mut fail = self.fail_read.borrow_mut();
        if fail
            .as_ref()
            .is_some_and(|(n, _)| *n == *self.read_count.borrow())
        {
            return Err(fail.take().expect("a failure").1);
        }
        let mut reads = self.reads.borrow_mut();
        if !reads.is_empty() {
            return Err(reads.remove(0));
        }
        if *self.gone.borrow() {
            return Err(refused(404, "env_not_found", Value::Null));
        }
        Ok(self.env.borrow().clone())
    }

    async fn put_env(
        &self,
        _: &str,
        _: &str,
        body: &account::PutEnv,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        self.log.borrow_mut().push("put_env".to_owned());
        let mut answers = self.answers.borrow_mut();
        if !answers.is_empty() {
            return Err(answers.remove(0));
        }
        // As the account does: an address is taken only with its prefix
        // length.
        if body
            .facts
            .firewall
            .ssh_allow
            .iter()
            .chain(&body.facts.firewall.app_allow)
            .any(|a| !a.contains('/') || (a.contains(':') && a.contains('.')))
        {
            // Nor does it take an IPv6 address written with dots.
            return Err(refused(400, "invalid_request", Value::Null));
        }
        let mut env = self.env.borrow_mut();
        if body.expected_revision != env.revision {
            return Err(refused(409, "revision_conflict", Value::Null));
        }
        env.revision += 1;
        env.facts = body.facts.clone();
        // A put replaces the whole environment: what it leaves out is
        // cleared, as the account does.
        env.deployed.clone_from(&body.deployed);
        env.deployed_app.clone_from(&body.deployed_app);
        if let Some(meddled) = self.meddle.borrow_mut().take() {
            env.facts.host = Some(meddled);
        }
        Ok(account::Written::new(false, env.clone()))
    }

    async fn may_manage(&self, _: &str, _: &str) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn put_app(
        &self,
        _: &str,
        _: &account::PutApp,
    ) -> Result<account::Written<account::App>, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    async fn adopt_price(
        &self,
        _: &str,
        _: &str,
        _: account::ServerKind,
        _: u64,
    ) -> Result<Option<(String, account::money::AdoptPrice)>, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    async fn adopt_server(
        &self,
        _: &str,
        _: &str,
        _: &account::AdoptServer,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    async fn adopt_line(
        &self,
        _: &str,
        _: &str,
        _: &account::AdoptLine,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        unreachable!("not asked of this stand-in")
    }

    async fn delete_app(&self, name: &str, revision: u64) -> Result<account::Deleted, WorkerError> {
        self.log
            .borrow_mut()
            .push(format!("delete app at {revision}"));
        let mut answers = self.app_answers.borrow_mut();
        if !answers.is_empty() {
            return Err(answers.remove(0));
        }
        *self.app_gone.borrow_mut() = true;
        Ok(serde_json::from_value(json!({ "name": name, "deleted": true })).expect("deleted"))
    }

    async fn delete_env_ending(
        &self,
        name: &str,
        _: &str,
        revision: u64,
    ) -> Result<account::money::Deleting, WorkerError> {
        self.log
            .borrow_mut()
            .push(format!("delete env at {revision}"));
        let mut answers = self.answers.borrow_mut();
        if !answers.is_empty() {
            return Err(answers.remove(0));
        }
        if self.pending.replace(false) {
            self.env.borrow_mut().revision += 1;
            return Ok(account::money::Deleting::Pending);
        }
        *self.gone.borrow_mut() = true;
        Ok(account::money::Deleting::Deleted(
            serde_json::from_value(json!({ "name": name, "deleted": true })).expect("deleted"),
        ))
    }

    async fn set_app_running(
        &self,
        _: &str,
        _: &str,
        _: &account::Slot,
        running: bool,
    ) -> Result<EnvDetail, WorkerError> {
        self.written.borrow_mut().push(running);
        self.log.borrow_mut().push(format!("record {running}"));
        let mut answers = self.answers.borrow_mut();
        if answers.is_empty() {
            // Every change moves the revision, as the account's does.
            let mut env = self.env.borrow_mut();
            env.revision += 1;
            for server in &mut env.servers {
                if server.slot == account::Slot::Active {
                    server.app_running = running;
                }
            }
            Ok(env.clone())
        } else {
            Err(answers.remove(0))
        }
    }

    async fn open_starts(&self, _: &str, _: &str) -> Result<usize, WorkerError> {
        let mut open = self.open.borrow_mut();
        Ok(if open.len() > 1 {
            open.remove(0)
        } else {
            open.first().copied().unwrap_or(0)
        })
    }

    async fn end_server(
        &self,
        _: &str,
        _: &str,
        slot: &account::Slot,
        server_id: &str,
    ) -> Result<account::money::Ended, WorkerError> {
        self.log.borrow_mut().push(format!("end {server_id}"));
        let mut ends = self.ends.borrow_mut();
        if !ends.is_empty() {
            let (answer, after) = ends.remove(0);
            if let Some(after) = after {
                *self.env.borrow_mut() = after;
            }
            return answer;
        }
        // The account keeps the address in the facts: erpc clears it.
        let mut env = self.env.borrow_mut();
        env.servers
            .retain(|s| !(s.slot == *slot && s.id == server_id));
        env.revision += 1;
        Ok(account::money::Ended::Done(Box::new(env.clone())))
    }

    fn is_federation(&self) -> bool {
        *self.federation.borrow()
    }

    async fn issue_access(
        &self,
        _: &str,
        _: &str,
        target: &AccessTarget,
    ) -> Result<IssuedAccess, WorkerError> {
        let tag = match target {
            AccessTarget::Server { server_id } => format!("server({server_id})"),
            AccessTarget::SelfHosted => "self_hosted".to_owned(),
        };
        self.log.borrow_mut().push(format!("issue_lease {tag}"));
        let mut issues = self.access_issues.borrow_mut();
        if !issues.is_empty() {
            return issues.remove(0);
        }
        let endpoint = ["https", "edge.erpc.global"].join("://");
        let ai_base = ["https", "ai-gateway.example.net"].join("://");
        Ok(IssuedAccess {
            generation: 1,
            lease_id: "lease-default".to_owned(),
            allowed_cidrs: vec!["203.0.113.10/32".to_owned()],
            ai: Some(erpc_api::worker::access::IssuedAiAccess {
                token: Zeroizing::new("minted-ai-token".to_owned()),
                base_url: ai_base,
                monthly_cap_tokens: 1_000_000,
            }),
            rpc: Some(erpc_api::worker::access::IssuedRpcAccess {
                api_key: Zeroizing::new("minted-rpc-key".to_owned()),
                solana_rpc_endpoint: Zeroizing::new(endpoint),
            }),
        })
    }

    async fn commit_access(
        &self,
        _: &str,
        _: &str,
        _: &AccessTarget,
        generation: u64,
        lease_id: &str,
    ) -> Result<Value, WorkerError> {
        self.log
            .borrow_mut()
            .push(format!("commit_access gen={generation} lease={lease_id}"));
        let mut commits = self.access_commits.borrow_mut();
        if !commits.is_empty() {
            return commits.remove(0);
        }
        Ok(json!({ "committed": true }))
    }

    async fn abandon_access(
        &self,
        _: &str,
        _: &str,
        _: &AccessTarget,
        generation: u64,
        lease_id: &str,
        revoke_issued: bool,
    ) -> Result<Value, WorkerError> {
        self.log.borrow_mut().push(format!(
            "abandon_access gen={generation} lease={lease_id} revoke={revoke_issued}"
        ));
        let mut abandons = self.access_abandons.borrow_mut();
        if !abandons.is_empty() {
            return abandons.remove(0);
        }
        Ok(json!({ "abandoned": true }))
    }

    async fn retire_access(
        &self,
        _: &str,
        _: &str,
        target: &AccessTarget,
    ) -> Result<Value, WorkerError> {
        let tag = match target {
            AccessTarget::Server { server_id } => format!("server({server_id})"),
            AccessTarget::SelfHosted => "self_hosted".to_owned(),
        };
        self.log.borrow_mut().push(format!("retire_lease {tag}"));
        let mut retires = self.access_retires.borrow_mut();
        if !retires.is_empty() {
            return retires.remove(0);
        }
        Ok(json!({ "retired": true }))
    }
}
