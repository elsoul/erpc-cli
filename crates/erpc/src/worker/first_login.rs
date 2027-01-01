// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The first login to a server `erpc worker server start` started for an
//! environment kept in the ERPC account, before `erpc worker deploy`
//! reaches it.
//!
//! What it reads is the record: a server in use with no host key on it,
//! and no address on it but the server's own. Before the deploy goes on,
//! this:
//!
//! 1. Asks only at a terminal (`--yes` is not enough, and `--json` asks
//!    nobody): the first login fixes which host key this machine and the
//!    account trust, as trusting a record does.
//! 2. Waits for the account to say the server is ready and for its SSH to
//!    answer, within a limit; a wait that runs out says to run the deploy
//!    again, and ends nothing.
//! 3. Asks, naming the address, the host key the server offers and the key
//!    erpc logs in with.
//! 4. Reads the record again, and goes on only when it names the same
//!    server at the same address, still ready and with no host key.
//! 5. Reads the server's first login from the account, once (each read
//!    takes one of the writes the account allows, and is a line in its
//!    audit history), and logs
//!    in with its password once, to put the person's key on the server and
//!    turn password logins off ([`crate::ai::vps_access`]). An earlier attempt
//!    that got as far as the key is taken up from the key, without the
//!    password; one that finished is not logged in to again.
//! 6. Writes the address, the host key and the login name to the account's
//!    record, expecting it at the revision read, and only once password
//!    logins are off. This machine does not trust the record yet: the
//!    deploy then asks, as for any record it has not trusted, showing all
//!    that the account now has of the server.
//!
//! The password is never printed, and is held only for that login.

use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use std::net::Ipv4Addr;

use erpc_ai::servers::{Prepared, Secured};
use erpc_api::worker::login::{FirstLogin, PasswordStatus};
use erpc_api::worker::{self as account, Code as AccountCode, EnvDetail, PutEnv, WorkerError};
use secrecy::SecretString;

use crate::cli::error::{CliError, Code};
use crate::node::common::Say;
use crate::worker::App;
use crate::worker::account as kept;

/// How long the wait for the server is paused between reads.
const PAUSE: Duration = Duration::from_secs(15);

/// How many reads the wait for the server takes at most: about ten
/// minutes, longer while SSH is slow to answer a scan.
const WAIT_TRIES: u32 = 40;

/// How many writes of the record are sent at most: the first, and again
/// after the account was busy or the record changed under the write (the
/// server and its address being the same).
const WRITE_TRIES: u32 = 3;

/// The SSH port erpc logs in on.
const PORT: u16 = 22;

/// A future the SSH side gives.
pub(crate) type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Why the SSH side could not get ready to log in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotReady {
    /// SSH does not answer yet: waited for.
    Yet(String),
    /// A reason to stop: a host key other than the one pinned at an
    /// earlier attempt, or no key of the person's to log in with.
    Stop(String),
}

/// The SSH side of the first login. The real one is
/// [`crate::ai::vps_access::AccountLogins`]; a test brings a stand-in.
pub(crate) trait Logins {
    /// The host key `ip` offers and the key erpc would log in with, and
    /// whether an earlier first login of `server` at `ip` got as far as
    /// the key. The login name is not known yet: it is left empty.
    fn prepare<'a>(&'a self, server: &'a str, ip: &'a str) -> Fut<'a, Result<Prepared, NotReady>>;

    /// The host key and login name erpc pinned for the machine offering
    /// `host_key` at `ip` when it made it key-only, if it did, whichever way
    /// it was reached.
    fn done(&self, ip: &str, host_key: &str) -> Option<(String, String)>;

    /// The first login: the key put in place, then password logins off and
    /// checked refused. `password` is the server's, or why there is none.
    fn secure<'a>(
        &'a self,
        prepared: &'a Prepared,
        server: &'a str,
        password: Result<&'a SecretString, &'a str>,
    ) -> Fut<'a, Result<Secured, String>>;
}

/// What the first login asks of the ERPC account. The signed-in session is
/// the one that reaches it; a test brings a stand-in.
pub(crate) trait Reading {
    /// Environment `env` of the app named `name`.
    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError>;
    /// Replaces the environment's record, expecting it at the revision
    /// `body` names.
    async fn put_env(
        &self,
        name: &str,
        env: &str,
        body: &PutEnv,
    ) -> Result<account::Written<EnvDetail>, WorkerError>;
    /// The first login of server `server` of the environment.
    async fn first_login(
        &self,
        name: &str,
        env: &str,
        server: &str,
    ) -> Result<FirstLogin, WorkerError>;
}

impl Reading for kept::Signed {
    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError> {
        kept::Account::env(self, name, env).await
    }

    async fn put_env(
        &self,
        name: &str,
        env: &str,
        body: &PutEnv,
    ) -> Result<account::Written<EnvDetail>, WorkerError> {
        kept::Account::put_env(self, name, env, body).await
    }

    async fn first_login(
        &self,
        name: &str,
        env: &str,
        server: &str,
    ) -> Result<FirstLogin, WorkerError> {
        self.server_first_login(name, env, server).await
    }
}

fn failed(message: String) -> CliError {
    CliError::new(Code::Failed, message)
}

/// The server in use of `record`, when it is to be logged in to first: one on
/// its way to ready or ready (`available`, `provisioning` or `active`), with
/// no host key on record, and no address on record other than the server's
/// own. `None` for every other record, which the deploy goes on with as
/// before: one suspended or held for maintenance is said as such there.
fn to_log_in(record: &EnvDetail) -> Option<&account::Server> {
    let server = record
        .servers
        .iter()
        .find(|s| s.slot == account::Slot::Active)?;
    let fits = matches!(
        server.state.as_str(),
        "available" | "provisioning" | "active"
    ) && record.facts.host_key.is_none()
        && record
            .facts
            .host
            .as_deref()
            .is_none_or(|host| Some(host) == server.address.as_deref());
    fits.then_some(server)
}

/// The address of `server`, when the account says it is ready and gives
/// one that is an IPv4 address.
fn ready_at(server: &account::Server) -> Option<Ipv4Addr> {
    if server.ready != Some(true) {
        return None;
    }
    server.address.as_deref()?.parse().ok()
}

/// Who answers the question.
#[derive(Clone, Copy)]
pub(crate) struct Asking {
    /// `--json`: nobody is asked.
    pub(crate) json: bool,
    /// A terminal to ask at.
    pub(crate) terminal: bool,
}

/// The first login of environment `app.env` of the app named `name`, when
/// its server in use has no host key on the account's record ([`to_log_in`]);
/// nothing for any other record. Through `api` and `logins`; `pause` is the wait between reads.
pub(crate) async fn run_with(
    api: &impl Reading,
    logins: &impl Logins,
    (app, name): (&App, &str),
    asking: Asking,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
    pause: Duration,
) -> Result<(), CliError> {
    let env = app.env.as_str();
    let record = api
        .env(name, env)
        .await
        .map_err(|e| kept::worker_error(name, app, &e))?;
    let Some(server) = to_log_in(&record) else {
        return Ok(());
    };
    if asking.json || !asking.terminal {
        return Err(CliError::new(
            Code::NeedsTerminal,
            t!("worker_first_login.needs_terminal", env),
        )
        .hint(t!(
            "worker_first_login.needs_terminal_hint",
            scope = app.scope()
        )));
    }
    let say = Say { quiet: false };
    let id = server.id.clone();
    let (ip, prepared) = wait_ready(api, logins, (app, name), record, &id, pause, &say).await?;
    let done = logins.done(&ip.to_string(), &prepared.host_key);
    // One erpc made key-only before (on this machine, through either way)
    // is not logged in to again: only recorded.
    let question = if done.is_some() {
        t!(
            "worker_first_login.question_done",
            env,
            ip = ip.to_string(),
            fingerprint = kept::shown(&prepared.fingerprint)
        )
    } else {
        t!(
            "worker_first_login.question",
            env,
            ip = ip.to_string(),
            fingerprint = kept::shown(&prepared.fingerprint),
            key = kept::shown(&prepared.login_key)
        )
    };
    if !confirm(&question).map_err(failed)? {
        return Err(CliError::new(
            Code::Declined,
            t!("worker_first_login.declined"),
        ));
    }
    // Read again after the yes: the server asked about, at the address
    // asked about, still ready and still with no host key on record.
    let record = api
        .env(name, env)
        .await
        .map_err(|e| kept::worker_error(name, app, &e))?;
    let same = to_log_in(&record).filter(|s| s.id == id).and_then(ready_at) == Some(ip);
    if !same {
        return Err(failed(t!("worker_first_login.changed", env))
            .hint(t!("worker_first_login.again_hint", scope = app.scope())));
    }
    let logged_in = done.is_none();
    let (host_key, user) = if let Some(done) = done {
        done
    } else {
        let login = read_login(api, (app, name), &id).await?;
        let user = login
            .login_name()
            .ok_or_else(|| failed(t!("worker_first_login.odd_name", env)))?
            .to_owned();
        let prepared = Prepared {
            user: user.clone(),
            ..prepared
        };
        let why = no_password(&login);
        let password = login.password().ok_or(why.as_str());
        logins
            .secure(&prepared, &id, password)
            .await
            .map_err(|why| {
                failed(t!(
                    "worker_first_login.not_secured",
                    env,
                    why = kept::shown(&why)
                ))
                .hint(t!("worker_first_login.settled_hint", scope = app.scope()))
            })?;
        (prepared.host_key, user)
    };
    write_facts(api, (app, name), record, (&id, ip), (&host_key, &user)).await?;
    // Not trusted here: what the account answered may not be what was
    // written. The deploy asks, showing what the account has.
    say.line(&if logged_in {
        t!("worker_first_login.done", env, ip = ip.to_string())
    } else {
        t!("worker_first_login.recorded", env, ip = ip.to_string())
    });
    Ok(())
}

#[cfg(test)]
mod tests;
mod wait_write;

pub(crate) use wait_write::{before_deploy, surely_not_written};
use wait_write::{no_password, read_login, wait_ready, write_facts};
