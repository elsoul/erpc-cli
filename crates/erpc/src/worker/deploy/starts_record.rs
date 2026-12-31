// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Puts `line` in `env` in place of any line of its kind, and saves.
pub(super) fn keep(env: &mut Env, line: Line, record: &EnvRecord<'_>) -> Result<(), CliError> {
    let id = line.id.clone();
    let kind = line.kind;
    env.lines.retain(|l| l.kind != kind);
    env.lines.push(line);
    env.lines.sort_by_key(|l| l.kind);
    record.save(env, None).map_err(|e| {
        failed(t!("worker_deploy.line.not_kept", id, error = e))
            .hint(t!("worker_deploy.line.not_kept_hint"))
    })
}

/// Puts `start`, the request of a start of `of`, on `env`'s record
/// (`[env.<name>.starting]`, or the 1Password item's `starting`), the way
/// a bought VPS or line is written: before the request leaves, so that a
/// start that gets no answer is sent again with its key.
pub(super) fn begin_start(
    env: &mut Env,
    of: StartOf,
    start: &Start,
    record: &EnvRecord<'_>,
) -> Result<(), String> {
    env.starting.insert(of, start.clone());
    let saved = record.save(env, None);
    if saved.is_err() {
        env.starting.remove(&of);
    }
    saved
}

/// How a start's request is taken off `env`'s record by hand. erpc has no
/// flag that drops one: only the account shows whether it went through.
pub(super) fn remove_said(lang: Lang, of: StartOf, env: &Env, env_name: &str) -> String {
    let slot = of.as_str();
    if env.inventory.is_some() {
        said_in!(lang, t!("worker_deploy.start.remove_item", slot))
    } else {
        said_in!(
            lang,
            t!("worker_deploy.start.remove_toml", slot, env = env_name)
        )
    }
}

/// How a start left on record is carried on with, or cleared by hand.
pub(super) fn clear_hint(lang: Lang, of: StartOf, env: &Env, env_name: &str) -> String {
    let remove = remove_said(lang, of, env, env_name);
    said_in!(lang, t!("worker_deploy.start.carry_on_or_clear", remove))
}

/// What to do about a request that stays on `env`'s record after a run:
/// that it stays, and the way on. For an answer that left the outcome
/// open, the same command sends the same request again; where the answer
/// did not speak for it, also where to look and how to take the request
/// off by hand once nothing was started. For a purchase that exists and is
/// on no record, nothing is sent again: it is looked up, taken up or
/// ended, and the request then removed by hand.
pub(super) fn stays_hint(
    why: Stays,
    of: StartOf,
    env: &Env,
    env_name: &str,
    scope: &str,
) -> String {
    let remove = remove_said(crate::cli::i18n::lang(), of, env, env_name);
    let server = of == StartOf::Server;
    // `status` reaches the environment's server: with none on record yet
    // there is only the dashboard to look at.
    let look = || {
        if env.host.is_some() {
            t!("worker_deploy.start.look_status", scope)
        } else {
            t!("worker_deploy.start.look")
        }
    };
    match why {
        Stays::Unanswered => t!("worker_deploy.start.again_hint"),
        Stays::InProgress => {
            t!(
                "worker_deploy.start.in_progress_hint",
                look = look(),
                remove
            )
        }
        Stays::NotKnown => t!("worker_deploy.start.not_known_hint", look = look(), remove),
        Stays::Exists if server => t!("worker_deploy.start.exists_server_hint", scope, remove),
        Stays::Exists => t!("worker_deploy.start.exists_line_hint", remove),
        Stays::Unnamed if server => t!("worker_deploy.start.unnamed_server_hint", scope, remove),
        Stays::Unnamed => t!("worker_deploy.start.unnamed_line_hint", remove),
    }
}

/// The request of a new VPS's start, on the environment's record.
pub(super) struct ServerStart<'a> {
    /// The environment as it is on record, the request included.
    pub(super) env: Env,
    pub(super) record: &'a EnvRecord<'a>,
    /// Whether the environment was on no record before this run: one the
    /// request alone put there leaves with it when user-api refuses.
    pub(super) fresh: bool,
    /// The app and environment, as a hint's command names them.
    pub(super) scope: &'a str,
}

impl StartRecord for ServerStart<'_> {
    fn pending(&self) -> Option<Start> {
        self.env.starting.get(&StartOf::Server).cloned()
    }

    fn begin(&mut self, start: &Start) -> Result<(), String> {
        begin_start(&mut self.env, StartOf::Server, start, self.record)
    }

    fn settle(&mut self) -> Result<(), String> {
        if self.env.starting.remove(&StartOf::Server).is_none() {
            return Ok(());
        }
        if self.fresh && erpc_worker::inventory::stripped(&self.env) == self.env {
            self.record.forget(&self.env)
        } else {
            self.record.save(&self.env, None)
        }
    }

    fn stays_hint(&self, why: Stays) -> String {
        let env_name = self.record.env;
        stays_hint(why, StartOf::Server, &self.env, env_name, self.scope)
    }

    fn other_hint(&self) -> String {
        let lang = crate::cli::i18n::lang();
        clear_hint(lang, StartOf::Server, &self.env, self.record.env)
    }
}

/// The request of a line's start, and the line it makes, on the
/// environment's record.
pub(super) struct LineStart<'a> {
    pub(super) kind: LineKind,
    pub(super) env: &'a mut Env,
    pub(super) record: &'a EnvRecord<'a>,
    pub(super) on_record: &'a RefCell<Vec<String>>,
    /// The app and environment, as a hint's command names them.
    pub(super) scope: &'a str,
}

impl StartRecord for LineStart<'_> {
    fn pending(&self) -> Option<Start> {
        self.env.starting.get(&StartOf::line(self.kind)).cloned()
    }

    fn begin(&mut self, start: &Start) -> Result<(), String> {
        begin_start(self.env, StartOf::line(self.kind), start, self.record)
    }

    fn settle(&mut self) -> Result<(), String> {
        if self
            .env
            .starting
            .remove(&StartOf::line(self.kind))
            .is_none()
        {
            return Ok(());
        }
        self.record.save(self.env, None)
    }

    fn stays_hint(&self, why: Stays) -> String {
        let (of, env_name) = (StartOf::line(self.kind), self.record.env);
        stays_hint(why, of, self.env, env_name, self.scope)
    }

    fn other_hint(&self) -> String {
        let lang = crate::cli::i18n::lang();
        clear_hint(lang, StartOf::line(self.kind), self.env, self.record.env)
    }
}

impl LineRecord for LineStart<'_> {
    /// On record the moment user-api names it, its endpoint to come: a
    /// deploy that stops after that leaves it for the next to take up.
    /// Its request is answered, and leaves the record in the same write.
    fn named(&mut self, id: &str) -> Result<(), CliError> {
        let pending = Line {
            kind: self.kind,
            id: id.to_owned(),
            endpoint: String::new(),
            hourly: true,
            sources: Vec::new(),
        };
        self.env.starting.remove(&StartOf::line(self.kind));
        keep(self.env, pending, self.record)?;
        self.on_record.borrow_mut().push(line_name(self.kind, id));
        Ok(())
    }
}

/// The starts on `env`'s record that got no answer and that this command,
/// which asks for the lines `asked`, does not carry on with: the server's
/// (a VPS bought by this run has left the record by now), and the lines of
/// kinds it does not ask for. They are left as they are, and said.
pub(super) fn starts_left<'a>(
    env: &'a Env,
    asked: &[(LineKind, Option<&str>)],
) -> Vec<(StartOf, &'a Start)> {
    env.starting
        .iter()
        .filter(|(of, _)| !asked.iter().any(|(kind, _)| StartOf::line(*kind) == **of))
        .map(|(of, start)| (*of, start))
        .collect()
}

/// What is said of each start in `left`, in `lang`.
pub(super) fn starts_left_said(
    lang: Lang,
    left: &[(StartOf, &Start)],
    env: &Env,
    env_name: &str,
) -> Vec<String> {
    left.iter()
        .map(|(of, start)| {
            let what = vps::purchase_name(start);
            let clear = clear_hint(lang, *of, env, env_name);
            said_in!(lang, t!("worker_deploy.start.left", what, clear))
        })
        .collect()
}

/// A data line as it is named to the operator: `gRPC line 100002`.
pub(super) fn line_name(kind: LineKind, id: &str) -> String {
    line_name_in(crate::cli::i18n::lang(), kind, id)
}

/// [`line_name`] in `lang`.
pub(super) fn line_name_in(lang: Lang, kind: LineKind, id: &str) -> String {
    let kind = kind.label();
    said_in!(lang, t!("worker_deploy.line.name", kind, id))
}

/// What [`server`] found or made.
pub(super) struct Found {
    pub(super) server: Waiting,
    /// The environment had no server on record.
    pub(super) new_env: bool,
    /// It was bought just now, its price answered by the person or by
    /// `--yes`.
    pub(super) bought: bool,
}

/// The server, or the VPS to wait for before it is one.
pub(super) enum Waiting {
    Ready(Server),
    /// Bought, or taken up, and on record; not yet ready.
    Vps(Api, Resource),
}

impl Waiting {
    /// Waits for a VPS to be up, asking nothing: it runs beside the build.
    pub(super) async fn wait(&self, say: &Say) -> Result<(), CliError> {
        match self {
            Self::Ready(_) => Ok(()),
            Self::Vps(api, resource) => vps::wait(api, resource, say).await,
        }
    }

    /// The server, once a VPS is up: making it key-only asks about its
    /// host key, so this runs once the build has stopped printing.
    pub(super) async fn secured(self) -> Result<Server, CliError> {
        match self {
            Self::Ready(server) => Ok(server),
            Self::Vps(api, resource) => vps::secure(&api, &resource).await,
        }
    }

    /// Where it goes, as the go-ahead names it: the address, or the VPS
    /// before it has one.
    pub(super) fn named(&self) -> String {
        match self {
            Self::Ready(server) => format!("{}@{}", server.target.user, server.target.host),
            Self::Vps(_, resource) => server_named(&resource.id),
        }
    }
}

/// An ERPC server, as a message names it by its id.
pub(super) fn server_named(id: impl std::fmt::Display) -> String {
    t!("worker_deploy.vps.named", id)
}

/// The line to say before the go-ahead, when there is one to ask: every
/// server but a VPS bought just now, whose price was the question (asked,
/// or answered by `--yes`).
pub(super) fn go_ahead_line(
    server: &Waiting,
    bought: bool,
    name: &str,
    worker: &str,
) -> Option<String> {
    (!bought).then(|| t!("worker_deploy.target", name, to = server.named(), worker))
}
