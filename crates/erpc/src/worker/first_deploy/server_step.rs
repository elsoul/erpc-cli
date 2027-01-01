// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::owing_step::{let_go_left, owed, resume_needs_terminal, sized_start, start_owing};
use super::sizing::after_started;
use super::{
    Account, AccountCode, Agreed, App, CliError, Code, EnvDetail, First, LineKind, Lines, Live,
    Manifest, Next, Owing, PathBuf, Picked, Priced, Reach, Region, Say, Size, Way, Where,
    WorkerError, and_hint, failed, keep_in_account, kept, names_something, region, udp_or_forget,
    way, why_said,
};

impl Reach for Live {
    fn ready(&self, app: &App, at: &Where) -> Result<(PathBuf, Manifest), CliError> {
        crate::worker::deploy::ready_to_start(app, at)
    }

    async fn sign_in(&self) -> Result<(), CliError> {
        if self.signed.get().is_none() {
            let _ = self.signed.set(kept::Signed::open().await?);
        }
        Ok(())
    }

    async fn record(&self, app: &App, name: &str) -> Result<Option<EnvDetail>, CliError> {
        match Account::env(self.signed()?, name, &app.env).await {
            Ok(record) => Ok(Some(record)),
            Err(WorkerError::Refused(r))
                if matches!(
                    r.code,
                    Some(AccountCode::WorkerNotFound | AccountCode::EnvNotFound)
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(kept::worker_error(name, app, &e)),
        }
    }

    async fn pick(&self, offer: String) -> Result<Picked, CliError> {
        let api = crate::worker::vps::Api::open().await?;
        crate::worker::deploy::pick(&api, offer).await
    }

    async fn start(
        &self,
        app: &App,
        m: &Manifest,
        asked: (Region<'_>, bool, Size<'_>, &[Priced]),
        agreed: impl FnOnce() -> Result<(), CliError>,
    ) -> Result<String, CliError> {
        crate::worker::server::for_deploy(self.signed()?, app, m, asked, agreed).await
    }

    async fn plan_cores(&self, plan: &str) -> Result<(String, Option<u16>), CliError> {
        let api = crate::worker::vps::Api::open().await?;
        crate::worker::vps::plan_cores(&api, plan).await
    }

    async fn stock(&self) -> Result<Vec<(u16, &'static str)>, CliError> {
        let api = crate::worker::vps::Api::open().await?;
        crate::worker::vps::stock(&api).await
    }

    async fn owing(
        &self,
        (app, name): (&App, &str),
        lines: &[(LineKind, Option<String>)],
        fresh: bool,
    ) -> Result<Owing, CliError> {
        crate::worker::line_start::owing(self.signed()?, (app, name), lines, fresh).await
    }

    fn confirm(&self, question: &str) -> Result<bool, String> {
        crate::node::common::confirm(question)
    }

    async fn kept_server(&self, app: &App, name: &str) -> Result<bool, CliError> {
        crate::worker::server::kept_to_send_again(self.signed()?, app, name).await
    }

    async fn kept_kinds(&self, app: &App, name: &str) -> Result<Vec<(LineKind, bool)>, CliError> {
        crate::worker::line_start::kinds_kept_for(self.signed()?, (app, name)).await
    }
}

/// The deploy's first step: [`Next`] says what follows, with the lines
/// its deploy starts once its server is logged in to (those this run's own
/// yes agreed to are not asked again). Refused before anything is written
/// or bought when a first deploy cannot go through.
pub(crate) async fn first(json: bool, app: &App, at: &Where, yes: bool) -> Result<Next, CliError> {
    let Ok((_, m)) = crate::worker::load(&app.dir) else {
        // Said by the deploy, as before.
        return Ok(Next::without_lines(First::AsBefore));
    };
    let asking = (json, crate::account::session::has_terminal());
    Box::pin(first_with(&Live::default(), app, (at, yes), &m, asking)).await
}

/// [`first`] through `reach`, for `m` as `erpc.toml` has it, under
/// `--json` or not, at a terminal or not (`asking`).
pub(super) async fn first_with(
    reach: &impl Reach,
    app: &App,
    (at, yes): (&Where, bool),
    m: &Manifest,
    (json, terminal): (bool, bool),
) -> Result<Next, CliError> {
    let env = app.env.as_str();
    match way(m.env.get(env), at, (json, terminal)) {
        Way::AsBefore => Ok(Next::without_lines(First::AsBefore)),
        Way::Said(why) => {
            Say { quiet: false }.line(&format!(
                "note: {}",
                t!("worker_first_deploy.as_before", env, why = why_said(why))
            ));
            Ok(Next::without_lines(First::AsBefore))
        }
        Way::NeedsTerminal => Err(CliError::new(
            Code::NeedsTerminal,
            t!("worker_first_deploy.needs_terminal", env),
        )
        .hint(t!(
            "worker_first_deploy.needs_terminal_hint",
            scope = app.scope()
        ))),
        Way::New { asked } => new_server(reach, app, (at, yes), asked).await,
        Way::Resume => resume(reach, app, (at, yes), m, (json, terminal)).await,
    }
}

/// A new server for an environment `erpc.toml` has nothing for: what the
/// deploy needs here checked, the sign-in, the server picked (unless
/// `asked` for with `--new-server`), then started in the account, with
/// `account = true` written after the yes.
pub(super) async fn new_server(
    reach: &impl Reach,
    app: &App,
    (at, yes): (&Where, bool),
    asked: bool,
) -> Result<Next, CliError> {
    let region = region(at)?;
    let (path, m) = reach.ready(app, at)?;
    // What the account keeps of the app is checked for a server started
    // there only: one picked at the terminal is deployed to as before.
    if asked {
        crate::worker::deploy_account::deployed_app(&m)?;
    }
    reach.sign_in().await?;
    if !asked {
        let near = match region {
            Region::Asked(r) | Region::Else(r) => r,
        };
        let offer = t!("worker_first_deploy.new_option", region = near);
        if let Picked::Server(id) = reach.pick(offer).await? {
            return Ok(Next::without_lines(First::Picked(id)));
        }
        crate::worker::deploy_account::deployed_app(&m)?;
    }
    // Each line's plan read, before anything is made or bought; a line
    // start kept here from an earlier environment of these names refuses.
    let owing = reach.owing((app, &m.name), &at.lines, true).await?;
    owing.refuse_kept_starts(&m.name)?;
    let agreed_now = core::cell::Cell::new(Agreed::default());
    let written = core::cell::Cell::new(false);
    // After the server's yes: each line's price asked, the lines kept,
    // owed, then erpc.toml written.
    let agreed = || {
        if !written.get() {
            agreed_now.set(owing.agree(&|q| reach.confirm(q), yes)?);
            keep_in_account(&path, app, &m.name)?;
            written.set(true);
        }
        Ok(())
    };
    let started = sized_start(
        reach,
        app,
        (&m, at.plan.as_deref()),
        (region, yes, yes, &owing.prices()),
        &agreed,
    )
    .await;
    let text = match started {
        Ok(text) => text,
        // Once erpc.toml keeps it in the account, a stop says the deploy
        // goes on from there.
        Err(e) if written.get() => return Err(and_hint(e, kept_now(app, at))),
        Err(e) => return Err(e),
    };
    // A start this machine kept that went through before this run sends
    // nothing and asks nothing: erpc.toml is made to say so now, and the
    // lines asked are kept, to be asked when they are started.
    if !written.get() {
        owing.keep(false)?;
    }
    keep_in_account(&path, app, &m.name)?;
    Say { quiet: false }.line(&text);
    Ok(Next {
        first: First::Started,
        lines: Some(Lines {
            named: Vec::new(),
            agreed: agreed_now.get(),
            yes,
        }),
    })
}

/// What a stop says once `erpc.toml` keeps the environment in the account:
/// the deploy goes on from there, at the `--plan` asked.
pub(super) fn kept_now(app: &App, at: &Where) -> String {
    let (env, scope) = (app.env.as_str(), app.scope());
    match at.plan.as_deref() {
        Some(plan) => t!(
            "worker_first_deploy.kept_now_plan_hint",
            env,
            plan = crate::storage::clean(plan),
            scope
        ),
        None => t!("worker_first_deploy.kept_now_hint", env, scope),
    }
}

/// An environment `erpc.toml` keeps in the account: started for as a new
/// one is when the account's record names no server, no address, no line
/// and no deploy, or, with `--new-server`, when the account has no record
/// of it; its lines started before the deploy when the record names a
/// server and no deploy, and a line is asked or kept on this machine for
/// it; refused as before when it has none and nothing asked for a new
/// server; as before otherwise.
pub(super) async fn resume(
    reach: &impl Reach,
    app: &App,
    (at, yes): (&Where, bool),
    m: &Manifest,
    (json, terminal): (bool, bool),
) -> Result<Next, CliError> {
    let mut start = at.clone();
    after_started(&mut start);
    // What a deploy there does not take goes on as before, unread, to be
    // refused there; a UDP Forwarding line's options among them, and
    // `--udp-any-source`, which that deploy checks against the record.
    if udp_or_forget(at) || crate::worker::deploy_account::refuse_options(&start, app).is_err() {
        return Ok(Next::without_lines(First::AsBefore));
    }
    let region = region(at)?;
    reach.sign_in().await?;
    let env = app.env.as_str();
    let record = reach.record(app, &m.name).await?;
    // Its server there, never deployed to (a first deploy that stopped
    // after its start, or one moved in), nothing else for a server asked:
    // the lines asked, and those kept here, are started before the deploy.
    if let Some(record) = &record
        && let Some(next) = owed(reach, app, (at, yes), m, (record, json || !terminal)).await?
    {
        return Ok(next);
    }
    match record {
        Some(record) if names_something(&record) => {
            return Ok(Next::without_lines(First::AsBefore));
        }
        // A first deploy that stopped made the records before it wrote
        // `account = true`: none at all is another account's, or deleted,
        // and is refused as before, unless a new server is asked for.
        None if !at.new_vps => {
            return Err(failed(t!(
                "worker_first_deploy.no_record",
                app = m.name.as_str(),
                env
            ))
            .hint(t!(
                "worker_first_deploy.no_record_hint",
                scope = app.scope()
            )));
        }
        // A record naming nothing, or none and a new server asked for.
        Some(_) | None => {}
    }
    if json || !terminal {
        return Err(resume_needs_terminal(app));
    }
    // Nothing on this command line picked a new server: the prices are
    // asked, and --yes takes only the size named.
    let yes_price = yes && at.new_vps;
    loop {
        // Every line to be started asked before the server is bought, those
        // kept here owed too; a line start kept here refuses first.
        let owing = reach.owing((app, &m.name), &at.lines, false).await?;
        owing.refuse_kept_starts(&m.name)?;
        let checked = Where {
            kept: Some(m.clone()),
            lines: owing.kinds().into_iter().map(|k| (k, None)).collect(),
            ..start.clone()
        };
        let (_, m) = reach.ready(app, &checked)?;
        crate::worker::deploy_account::deployed_app(&m)?;
        match start_owing(reach, app, (at, yes, yes_price), (&m, region), &owing).await {
            // The credit covers the server, and not what an earlier run
            // left with it: gone on with without that, when the person says
            // so.
            Err(short) if crate::worker::server::covered_without_left(&short) => {
                let_go_left(reach, app, (&m, yes_price), &owing, short)?;
            }
            done => return done,
        }
    }
}
