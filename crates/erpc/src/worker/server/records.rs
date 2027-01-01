// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::credit_check::{Making, read_failed};
use super::pricing::{Asked, By, Region, Size};
use super::start_flow::start_with;
use super::{
    App, Buying, CliError, Code, FILE, Facts, Outcome, Path, Priced, PutApp, PutEnv, Say, StartKey,
    Value, WorkerError, failed, kept, kept_start, new_key,
};

/// The records a run made in the account, those it found there aside: the
/// app's, by its id, and the environment's, by its revision.
#[derive(Default)]
pub(super) struct Made {
    pub(super) app: Option<String>,
    pub(super) env: Option<u64>,
    /// Whether a write that failed may have made one all the same: its
    /// answer did not come, or could not be read.
    pub(super) unsure: bool,
}

impl Made {
    pub(super) const fn anything(&self) -> bool {
        self.app.is_some() || self.env.is_some() || self.unsure
    }

    /// Notes a write that failed with `e`.
    pub(super) fn failed(&mut self, e: WorkerError) -> WorkerError {
        self.unsure |= !crate::worker::first_login::surely_not_written(&e);
        e
    }
}

/// Takes what a run made out of the account again: the environment's record
/// at the revision it was made at, and the app's while it holds nothing, so
/// that one another run took up meanwhile stays (the account refuses to
/// delete a record that holds a server, a line or an open start). Said only
/// when a record of this run's may be left.
pub(super) async fn unmake(api: &impl Buying, app: &App, name: &str, made: &Made) {
    let say = Say { quiet: false };
    // Whether the app's record went, and with it all that was under it.
    let unmade = async {
        if let Some(revision) = made.env {
            api.delete_env(name, &app.env, revision).await?;
        }
        if let Some(id) = &made.app {
            let now = api.app(name).await?;
            if now.id == *id && now.envs.is_empty() && now.secrets.is_empty() {
                api.delete_app(name, now.revision).await?;
                return Ok(true);
            }
        }
        Ok(false)
    };
    let gone = match unmade.await {
        Ok(gone) => gone,
        // Taken up, or taken out, by another run meanwhile.
        Err(WorkerError::Refused(r)) if r.status == 404 || r.status == 409 => false,
        Err(_) => {
            say.line(&t!("worker_server.not_unmade", app = name));
            return;
        }
    };
    if made.unsure && !gone {
        say.line(&t!(
            "worker_server.maybe_made",
            app = name,
            env = app.env.as_str()
        ));
    }
}

/// Makes the records the account does not have: the app's (when
/// `has_app` is false) and the environment's, which holds nothing yet.
/// Each costs nothing, and is noted in `made`.
pub(super) async fn make(
    api: &impl Buying,
    app: &App,
    name: &str,
    making: &Making<'_>,
    has_app: bool,
    made: &mut Made,
) -> Result<u64, CliError> {
    let env = app.env.as_str();
    if !has_app {
        let body = PutApp::new(
            0,
            making.chain,
            making.template.map(str::to_owned),
            making.wallet.clone(),
        );
        let written = api
            .put_app(name, &body)
            .await
            .map_err(|e| made.failed(e))
            .map_err(|e| read_failed(name, app, &e, &t!("worker_server.what_app", app = name)))?;
        // Answered as made before when another run made the same meanwhile.
        if written.created {
            made.app = Some(written.record.id);
        }
    }
    let written = api
        .put_env(name, env, &PutEnv::new(0, Facts::default()))
        .await
        .map_err(|e| made.failed(e))
        .map_err(|e| read_failed(name, app, &e, &t!("worker_server.what_env", env)))?;
    let revision = written.record.revision;
    if written.created {
        made.env = Some(revision);
    }
    Ok(revision)
}

/// The refusal of a start with nobody to say yes.
pub(super) fn nobody() -> CliError {
    CliError::new(Code::NeedsTerminal, t!("worker_server.needs_yes"))
        .hint(t!("worker_server.needs_yes_hint"))
}

/// The start, through `api` ([`start_with`]), and the records it made taken
/// out again when it stopped before `agreed` was done: from then on they
/// are what `erpc.toml` says the account keeps.
pub(crate) async fn run_with(
    api: &impl Buying,
    app: &App,
    name: &str,
    store: &Path,
    how: (&Making<'_>, &Asked<'_>),
    asks: (
        impl FnMut(&str) -> Result<bool, String>,
        impl FnOnce() -> Result<(), CliError>,
    ),
    make_key: impl FnMut() -> Result<StartKey, CliError>,
) -> Result<(Value, String), CliError> {
    let mut made = Made::default();
    let out = start_with(api, app, (name, store), how, asks, make_key, &mut made).await;
    if out.is_err() && made.anything() {
        unmake(api, app, name, &made).await;
    }
    out
}

/// The refusal of an environment `erpc.toml` keeps.
pub(super) fn kept_in_erpc_toml(
    m: &erpc_worker::manifest::Manifest,
    app: &App,
) -> Result<(), CliError> {
    if kept::kept_there(m, &app.env) {
        Ok(())
    } else {
        Err(CliError::new(
            Code::Usage,
            t!("worker_server.in_erpc_toml", env = app.env.as_str()),
        )
        .hint(t!("worker_server.in_erpc_toml_hint", scope = app.scope())))
    }
}

pub(super) async fn run(
    json: bool,
    app: &App,
    (cores, region, yes): (u16, &str, bool),
) -> Result<(Value, String), CliError> {
    let (_, m) = crate::worker::load(&app.dir)?;
    kept_in_erpc_toml(&m, app)?;
    let signed = kept::Signed::open().await?;
    let store = crate::account::session::beside_config(FILE).map_err(failed)?;
    let asked = Asked {
        cores: Some(cores),
        unread: None,
        region: Region::Asked(region),
        yes,
        json,
        terminal: crate::account::session::has_terminal(),
        by: By::ServerStart,
        lines: &[],
    };
    let making = Making {
        chain: m.chain.as_str(),
        template: m.template.as_deref(),
        wallet: crate::worker::move_account::wallet_of(&m)?,
    };
    run_with(
        &signed,
        app,
        &m.name,
        &store,
        (&making, &asked),
        (crate::node::common::confirm, || Ok(())),
        new_key,
    )
    .await
}

/// The start the first `erpc worker deploy` makes, through the signed-in
/// `signed`, for environment `app.env` of `m`: in `region`, at the
/// cheapest size the account offers (a start kept here is sent again as
/// it was kept), after a yes at the terminal (`yes` says the price on
/// stderr instead), which shows what the data `lines` started after it add.
/// `agreed` runs after the yes, before the start is sent. What the account
/// then keeps of the environment, said.
pub(crate) async fn for_deploy(
    signed: &kept::Signed,
    app: &App,
    m: &erpc_worker::manifest::Manifest,
    asked: (Region<'_>, bool, Size<'_>, &[Priced]),
    agreed: impl FnOnce() -> Result<(), CliError>,
) -> Result<String, CliError> {
    let store = crate::account::session::beside_config(FILE).map_err(failed)?;
    let asks = (crate::node::common::confirm, agreed);
    deploy_with(signed, &store, (app, m), asked, asks).await
}

/// [`for_deploy`] through `api`, its starts kept in `store`, the price asked
/// with `confirm`.
pub(crate) async fn deploy_with(
    api: &impl Buying,
    store: &Path,
    (app, m): (&App, &erpc_worker::manifest::Manifest),
    (region, yes, size, lines): (Region<'_>, bool, Size<'_>, &[Priced]),
    (confirm, agreed): (
        impl FnMut(&str) -> Result<bool, String>,
        impl FnOnce() -> Result<(), CliError>,
    ),
) -> Result<String, CliError> {
    let (cores, unread) = match size {
        Size::Cheapest => (None, None),
        Size::Cores(cores) => (Some(cores), None),
        Size::Unread(plan) => (None, Some(plan)),
    };
    let asked = Asked {
        cores,
        unread,
        region,
        yes,
        json: false,
        terminal: true,
        by: By::Deploy,
        lines,
    };
    let making = Making {
        chain: m.chain.as_str(),
        template: m.template.as_deref(),
        wallet: crate::worker::move_account::wallet_of(m)?,
    };
    run_with(
        api,
        app,
        &m.name,
        store,
        (&making, &asked),
        (confirm, agreed),
        new_key,
    )
    .await
    .map(|(_, text)| text)
}

/// Whether a start this machine kept for environment `app.env` of the app
/// named `name`, through the signed-in `signed`, is one the account said
/// to send again under its key.
pub(crate) async fn kept_to_send_again(
    signed: &kept::Signed,
    app: &App,
    name: &str,
) -> Result<bool, CliError> {
    let uid = Buying::uid(signed).await?;
    let store = crate::account::session::beside_config(FILE).map_err(failed)?;
    kept_resendable(&store, &kept::pin_key(&uid, name, &app.env))
}

/// Whether the start kept in `store` under `file_key` is one the account
/// said to send again under its key.
pub(super) fn kept_resendable(store: &Path, file_key: &str) -> Result<bool, CliError> {
    let saved =
        kept_start(store, file_key).map_err(|error| failed(t!("worker_server.not_read", error)))?;
    Ok(saved.is_some_and(|s| s.resend))
}

/// `erpc worker server start`.
pub(crate) async fn start(json: bool, app: &App, cores: u16, region: &str, yes: bool) -> Outcome {
    match run(json, app, (cores, region, yes)).await {
        Ok((answer, text)) => crate::worker::remote::done(json, &answer, text),
        Err(e) => e.into(),
    }
}
