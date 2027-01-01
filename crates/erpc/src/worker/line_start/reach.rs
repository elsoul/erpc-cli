// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Duration, EnvDetail, Kept, LineKind, PathBuf, StartKey, StartLine, StartOf,
    WorkerError, Written, account, kept,
};

/// A start still open in the account that may be a line's: a line's with
/// its kind and plan, or one of a kind this version does not know, with
/// none. A server's is never one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenLine {
    pub(crate) id: String,
    pub(crate) kind: Option<account::LineKind>,
    pub(crate) product_id: Option<String>,
}

/// A plan of the hourly catalogue: its product id, its price by the hour
/// in cents of a euro, and its name.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Plan {
    pub(crate) id: String,
    pub(crate) cents: f64,
    pub(crate) name: String,
}

/// What a line start reaches: the account, the hourly catalogue and the
/// terminal. The real one is [`Live`]; a test brings a stand-in.
pub(crate) trait Reach {
    /// The account's own id, which what is kept here is filed under.
    async fn uid(&self) -> Result<String, CliError>;
    /// The environment's record.
    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError>;
    /// The environment's starts still open that may be a line's.
    async fn open_lines(&self, name: &str, env: &str) -> Result<Vec<OpenLine>, WorkerError>;
    /// Starts a line there under `key`, kept before.
    async fn start(
        &self,
        name: &str,
        env: &str,
        key: &StartKey,
        body: &StartLine,
    ) -> Result<Written<EnvDetail>, WorkerError>;
    /// The plan of the hourly catalogue for a line of `kind`: `asked`, or
    /// the cheapest.
    async fn plan(&self, kind: LineKind, asked: Option<&str>) -> Result<Plan, CliError>;
    /// The plan `id` of the hourly catalogue for a line of `kind`, when the
    /// catalogue offers it: `None` when it does not; an error when the
    /// catalogue cannot be read.
    async fn offered(&self, kind: LineKind, id: &str) -> Result<Option<Plan>, CliError>;
    /// Asks `question` at the terminal.
    fn confirm(&self, question: &str) -> Result<bool, String>;
    /// A new start's key.
    fn new_key(&self) -> Result<StartKey, CliError>;
    /// Waits `pause` before the record is read again.
    async fn pause(&self, pause: Duration);
}

/// The ERPC account, the hourly catalogue user-api serves, and the
/// terminal.
pub(crate) struct Live<'a> {
    pub(crate) signed: &'a kept::Signed,
    pub(crate) api: &'a crate::worker::vps::Api,
}

impl Reach for Live<'_> {
    async fn uid(&self) -> Result<String, CliError> {
        kept::Account::uid(self.signed).await
    }

    async fn env(&self, name: &str, env: &str) -> Result<EnvDetail, WorkerError> {
        kept::Account::env(self.signed, name, env).await
    }

    async fn open_lines(&self, name: &str, env: &str) -> Result<Vec<OpenLine>, WorkerError> {
        Ok(self
            .signed
            .open_starts(name, env)
            .await?
            .into_iter()
            .filter_map(|s| {
                let kind = match s.of {
                    StartOf::Server => return None,
                    StartOf::Line(kind) => Some(kind),
                    _ => None,
                };
                Some(OpenLine {
                    id: s.id,
                    kind,
                    product_id: s.product_id,
                })
            })
            .collect())
    }

    async fn start(
        &self,
        name: &str,
        env: &str,
        key: &StartKey,
        body: &StartLine,
    ) -> Result<Written<EnvDetail>, WorkerError> {
        self.signed.start_line(name, env, key, body).await
    }

    async fn plan(&self, kind: LineKind, asked: Option<&str>) -> Result<Plan, CliError> {
        crate::worker::vps::line_plan(self.api, kind, asked).await
    }

    async fn offered(&self, kind: LineKind, id: &str) -> Result<Option<Plan>, CliError> {
        crate::worker::vps::offered_line_plan(self.api, kind, id).await
    }

    fn confirm(&self, question: &str) -> Result<bool, String> {
        crate::node::common::confirm(question)
    }

    fn new_key(&self) -> Result<StartKey, CliError> {
        crate::worker::server::new_key()
    }

    async fn pause(&self, pause: Duration) {
        tokio::time::sleep(pause).await;
    }
}

// ----------------------------------------------- what a first deploy owes

/// The kinds of line a run's own yes agreed to: the first deploy's line
/// questions, right after the server's price ([`Owing::agree`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Agreed(u8);

impl Agreed {
    pub(super) const fn bit(kind: LineKind) -> u8 {
        match kind {
            LineKind::Grpc => 1,
            LineKind::Shreds => 2,
            LineKind::Udp => 4,
            LineKind::Unlimited => 8,
        }
    }

    /// The same, and `kind` too.
    #[must_use]
    pub(crate) const fn with(self, kind: LineKind) -> Self {
        Self(self.0 | Self::bit(kind))
    }

    /// Whether this run's yes agreed to a line of `kind`.
    #[must_use]
    pub(crate) const fn has(self, kind: LineKind) -> bool {
        self.0 & Self::bit(kind) != 0
    }
}

/// A data line started after a server, as the server's question shows it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Priced {
    pub(crate) kind: LineKind,
    /// Its plan's price of one hour, in cents.
    pub(crate) cents: f64,
    /// Whether an earlier run left it owed, and this one does not name it.
    pub(crate) left: bool,
}

/// Lines of a kind each, at their plans.
pub(crate) type Planned = Vec<(LineKind, Plan)>;

/// The lines a first deploy asks for, read before anything is made or
/// bought: each one's plan of the hourly catalogue (one it does not offer
/// is refused then), and what this machine keeps of the environment's
/// lines.
#[derive(Debug)]
pub(crate) struct Owing {
    pub(super) store: PathBuf,
    pub(super) pin: String,
    pub(super) env: String,
    /// The lines asked before the server is bought, each at its plan now:
    /// those this run names, then (unless `fresh`) those kept here owed for
    /// the kinds it does not name, with what is kept of each.
    pub(super) asked: Vec<(LineKind, Plan, Option<Kept>)>,
    /// The kinds of every line kept here for the environment.
    pub(super) kept: Vec<LineKind>,
    /// The starts kept here for the environment under a key.
    pub(super) started: Vec<(LineKind, Kept)>,
    /// Whether `erpc.toml` had nothing for the environment: what is kept
    /// owed for it here is let go, but for the lines asked.
    pub(super) fresh: bool,
}
