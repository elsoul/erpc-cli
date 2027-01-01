// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{Deserialize, EnvDetail, LineKind, Serialize, StartLine, Value, token};

impl StartLine {
    /// A line of `kind` on plan `product_id`, letting in `ip` (gRPC,
    /// Shreds) or in `region` (Unlimited RPC).
    #[must_use]
    pub fn new(
        kind: LineKind,
        product_id: impl Into<String>,
        ip: Option<String>,
        region: Option<String>,
    ) -> Self {
        Self {
            kind,
            product_id: product_id.into(),
            ip,
            region,
        }
    }

    /// What a retry of this start sends: the address and region it was
    /// started with.
    #[must_use]
    pub fn retry(&self) -> RetryStart {
        RetryStart {
            ip: self.ip.clone(),
            region: self.region.clone(),
        }
    }
}

/// The body of a retry: for a line, the address and region it was started
/// with; for a server, nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct RetryStart {
    /// The address of a gRPC or Shreds line's start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// The region of an Unlimited RPC's start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// What a start was for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartOf {
    /// A server.
    Server,
    /// A data line of this kind.
    Line(LineKind),
    /// Something this version does not know, by the account's word,
    /// cleaned: kept, so that a start in the list is never missed.
    Other(String),
}

/// A start of the environment that is still open: the account has not yet
/// seen what it bought put on record, nor seen that it bought nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenStart {
    /// Its id: what [`retry_start`](super::retry_start) and [`resolve_start`](super::resolve_start) name.
    pub id: String,
    /// What it was for.
    pub of: StartOf,
    /// The cores of a server's start.
    pub cores: Option<u16>,
    /// The region it was started in.
    pub region: Option<String>,
    /// The plan of a line's start.
    pub product_id: Option<String>,
    /// When it was made.
    pub created_at: Option<String>,
    /// Whether it has been open for over an hour, after which
    /// [`resolve_start`](super::resolve_start) settles it.
    pub stale: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StartWire {
    pub(super) id: String,
    pub(super) target: String,
    #[serde(default)]
    pub(super) kind: Option<LineKind>,
    #[serde(default)]
    pub(super) cores: Option<u16>,
    #[serde(default)]
    pub(super) region: Option<String>,
    #[serde(default)]
    pub(super) product_id: Option<String>,
    #[serde(default)]
    pub(super) created_at: Option<String>,
    #[serde(default)]
    pub(super) stale: bool,
}

#[derive(Deserialize)]
pub(super) struct StartsWire {
    pub(super) starts: Vec<StartWire>,
}

/// The starts of a list, every one of them: one whose purpose this
/// version cannot tell (a target it does not know, a line without its
/// kind) is kept as [`StartOf::Other`], since a start missed is a start
/// that could be bought again.
pub(super) fn open_starts(wire: StartsWire) -> Vec<OpenStart> {
    wire.starts
        .into_iter()
        .map(|s| {
            let of = match (s.target.as_str(), s.kind) {
                ("server", _) => StartOf::Server,
                ("line", Some(kind)) => StartOf::Line(kind),
                (target, _) => StartOf::Other(token(target)),
            };
            OpenStart {
                id: s.id,
                of,
                cores: s.cores,
                region: s.region,
                product_id: s.product_id,
                created_at: s.created_at,
                stale: s.stale,
            }
        })
        .collect()
}

/// How a start that had been open for over an hour was settled.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Resolved {
    /// It had bought what it was for, which is now on record in the
    /// environment. `created` is whether this request put it there.
    Committed {
        /// The environment after.
        env: Box<EnvDetail>,
        /// Whether this request put it on record.
        created: bool,
    },
    /// It had bought nothing, and is closed. A new start may be made, with
    /// a new key.
    Released,
}

/// What an end answered.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Ended {
    /// Ended and taken off (a line bought as part of a Bundle only taken
    /// off): the environment after.
    Done(Box<EnvDetail>),
    /// The end is under way and not finished; the environment keeps it on
    /// record until it is. Send the same end again later.
    Pending,
}

/// What a delete that ends what it holds answered.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Deleting {
    /// Everything was ended, but for the lines bought as part of a Bundle,
    /// which were taken off without being ended, and the record deleted.
    Deleted(super::super::Deleted),
    /// An end is under way and not finished. Send the same delete again
    /// later, at the revision the record then has.
    Pending,
}

/// What a repoint did to one line.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepointedLine {
    /// The line's id in the environment.
    pub id: String,
    /// Its kind.
    pub kind: LineKind,
    /// `repointed`, `already` (it pointed there), `skipped`, and on a
    /// refusal ([`Refusal::repoint_lines`](super::Refusal::repoint_lines)) also `pending` (not reached by
    /// this request) and `failed`. Cleaned: safe to print.
    pub outcome: String,
    /// Why it was skipped or failed. Cleaned: safe to print.
    pub reason: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RepointedLineWire {
    pub(super) id: String,
    pub(super) kind: LineKind,
    pub(super) outcome: String,
    #[serde(default)]
    pub(super) reason: Option<String>,
}

impl From<RepointedLineWire> for RepointedLine {
    fn from(w: RepointedLineWire) -> Self {
        Self {
            id: w.id,
            kind: w.kind,
            outcome: token(&w.outcome),
            reason: w.reason.as_deref().map(token),
        }
    }
}

/// What a repoint answered: every line points at the server asked for, or
/// was left as it is for the reason given.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Repointed {
    /// The environment after: its lines' endpoints are the ones the app is
    /// to be given now.
    pub env: EnvDetail,
    /// What was done to each line.
    pub lines: Vec<RepointedLine>,
}

#[derive(Deserialize)]
pub(super) struct RepointedWire {
    pub(super) env: Value,
    pub(super) lines: Vec<RepointedLineWire>,
}
