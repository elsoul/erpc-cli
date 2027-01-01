// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{ALLOW_MAX, Account, Anchor, EnvDetail, PutEnv, WorkerError, account};

/// Why a write to the account's record did not go as sent, for the caller
/// to say: what a deploy says is [`Unwritten::deploy_said`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unwritten {
    /// The account refused it, and said why: nothing was written.
    Refused(String),
    /// Another sign-in wrote the record since it was read: nothing was
    /// written over.
    Conflict,
    /// The answer was lost on the way, could not be read, or the account
    /// failed on its side: it may have been written.
    Lost(String),
    /// Written, and the account's answer reaches the server another way
    /// than was sent: nothing new was trusted.
    Differs,
    /// A list longer than the account keeps: nothing was sent.
    TooLong,
    /// Not signed in, or the sign-in could not be renewed: nothing was
    /// sent.
    NotSignedIn(String),
}

impl Unwritten {
    /// What a deploy of environment `env` says of it.
    pub(crate) fn deploy_said(&self, env: &str) -> String {
        match self {
            Self::Refused(error) | Self::Lost(error) | Self::NotSignedIn(error) => error.clone(),
            Self::Conflict => t!("worker_deploy_account.changed_meanwhile", env),
            Self::Differs => t!("worker_deploy_account.answer_differs", env),
            Self::TooLong => t!("worker_deploy_account.allow_too_long", max = ALLOW_MAX),
        }
    }

    /// `e`, as what it says of a write.
    pub(crate) fn of(e: &WorkerError) -> Self {
        match e {
            WorkerError::Refused(r) if r.code == Some(account::Code::RevisionConflict) => {
                Self::Conflict
            }
            WorkerError::Refused(r) if r.status >= 500 => Self::Lost(e.to_string()),
            WorkerError::Api(erpc_api::ApiError::Status(status)) if *status >= 500 => {
                Self::Lost(e.to_string())
            }
            WorkerError::Api(erpc_api::ApiError::Http(_) | erpc_api::ApiError::Malformed(_))
            | WorkerError::NewerFormat {
                after_write: true, ..
            } => Self::Lost(e.to_string()),
            WorkerError::Api(erpc_api::ApiError::Unauthorized) | WorkerError::Session(_) => {
                Self::NotSignedIn(e.to_string())
            }
            other => Self::Refused(other.to_string()),
        }
    }
}

/// An environment kept in the account, as a deploy goes through it: the
/// record the account last answered with, what this machine trusts of it,
/// and where this machine's pin is.
pub(crate) struct Deploying<'a, A> {
    /// How to reach the account.
    pub(crate) api: &'a A,
    /// The app's name.
    pub(crate) name: &'a str,
    /// The record the account last answered with.
    pub(crate) record: EnvDetail,
    /// What this machine trusts of the record: as pinned, then as this
    /// deploy wrote it.
    pub(crate) trusted: Anchor,
    /// The app's id in the account.
    pub(crate) app_id: String,
    /// The account's own id.
    pub(crate) uid: String,
    /// This machine's pins.
    pub(crate) pins: std::path::PathBuf,
    /// Whether this deploy recorded that the app runs.
    pub(crate) recorded: bool,
    /// Whether `[access]` was disabled on a human deploy and should be
    /// cleared in `facts` and retired once activation succeeds.
    pub(crate) retire_access_on_deploy: bool,
    /// What is said at the end besides: a pin that could not be written.
    pub(crate) warnings: Vec<String>,
}

/// The busy answers a put is sent again after, at most.
pub(super) const BUSY_TRIES: u32 = 3;

/// [`Account::put_env`], sent again after the wait the account asks for
/// when it answers that it is busy.
pub(super) async fn put_waiting(
    api: &impl Account,
    name: &str,
    env: &str,
    body: &PutEnv,
) -> Result<EnvDetail, WorkerError> {
    let mut tries = 0;
    loop {
        tries += 1;
        match api.put_env(name, env, body).await {
            Ok(written) => return Ok(written.record),
            Err(WorkerError::Refused(r))
                if r.code == Some(account::Code::RateLimited) && tries < BUSY_TRIES =>
            {
                let wait = r.retry_after().unwrap_or(6).min(30);
                tokio::time::sleep(core::time::Duration::from_secs(wait)).await;
            }
            Err(e) => return Err(e),
        }
    }
}
