// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::sizing::{after_started, not_free, offered, worker_cored};
use super::{
    Agreed, App, CliError, Code, EnvDetail, First, Lines, Manifest, Next, Owing, Priced, Reach,
    Region, Say, Size, Where, and_hint, failed,
};

/// Asks whether the deploy goes on without the lines an earlier run left,
/// which the credit does not cover beside the server (`short`): a yes lets
/// them go here. `short` comes back when the app needs one of them, when
/// nobody is to be asked (`yes`), and on a no.
pub(super) fn let_go_left(
    reach: &impl Reach,
    app: &App,
    (m, yes): (&Manifest, bool),
    owing: &Owing,
    short: CliError,
) -> Result<(), CliError> {
    let lines = owing.prices();
    let kinds = crate::worker::server::kinds_said(&lines, true).unwrap_or_default();
    let named: Vec<&str> = lines
        .iter()
        .filter(|line| !line.left)
        .map(|line| line.kind.setting())
        .collect();
    if let Some(setting) = m.missing_besides(&named).first() {
        let needed = t!("worker_first_deploy.left_needed", kinds, setting);
        return Err(and_hint(short, needed));
    }
    let question = format!(
        "{}\n{}",
        short.message,
        t!("worker_first_deploy.left_question", kinds)
    );
    if yes || !reach.confirm(&question).map_err(failed)? {
        let hint = t!("worker_first_deploy.left_hint", kinds, scope = app.scope());
        return Err(and_hint(short, hint));
    }
    owing.forget_left()
}

/// The start of the server of an environment kept in the account, with the
/// lines `owing` has for it.
pub(super) async fn start_owing(
    reach: &impl Reach,
    app: &App,
    (at, yes, yes_price): (&Where, bool, bool),
    (m, region): (&Manifest, Region<'_>),
    owing: &Owing,
) -> Result<Next, CliError> {
    let agreed_now = core::cell::Cell::new(Agreed::default());
    let agreed_once = core::cell::Cell::new(false);
    let agreed = || {
        if !agreed_once.get() {
            agreed_now.set(owing.agree(&|q| reach.confirm(q), yes_price)?);
            agreed_once.set(true);
        }
        Ok(())
    };
    let text = sized_start(
        reach,
        app,
        (m, at.plan.as_deref()),
        (region, yes_price, yes, &owing.prices()),
        &agreed,
    )
    .await?;
    // A start that went through before this run asked nothing: the lines
    // asked are kept, to be asked when they are started.
    if !agreed_once.get() {
        owing.keep(false)?;
    }
    Say { quiet: false }.line(&text);
    Ok(Next {
        first: First::Started,
        lines: Some(Lines {
            named: Vec::new(),
            agreed: agreed_now.get(),
            yes: yes_price,
        }),
    })
}

/// [`First::Owed`] for an environment kept in the account whose `record`
/// names a server and no deploy, with nothing else for a server asked and
/// a line asked or kept here: at a terminal only (`nobody` when there is
/// none, or `--json`), once what refuses the deploy is checked (the
/// record's lines included, as the deploy reads them), the lines asked
/// kept here. `None` when the run is not owed lines.
pub(super) async fn owed(
    reach: &impl Reach,
    app: &App,
    (at, yes): (&Where, bool),
    m: &Manifest,
    (record, nobody): (&EnvDetail, bool),
) -> Result<Option<Next>, CliError> {
    if record.servers.is_empty()
        || record.deployed.is_some()
        || at.new_vps
        || at.region.is_some()
        || at.plan.is_some()
    {
        return Ok(None);
    }
    // Whether a line is asked or kept here, read only; nothing more before
    // the terminal is known to be there. One that is asked needs it; a start
    // kept that bought a line not on the record is never asked, and asks
    // for none.
    let kept = reach.kept_kinds(app, &m.name).await?;
    if at.lines.is_empty() && kept.is_empty() {
        return Ok(None);
    }
    if nobody && (!at.lines.is_empty() || kept.iter().any(|(_, asked)| *asked)) {
        return Err(owed_needs_terminal(app));
    }
    let owing = reach.owing((app, &m.name), &at.lines, false).await?;
    if owing.kinds().is_empty() {
        return Ok(None);
    }
    let mut start = at.clone();
    after_started(&mut start);
    let checked = Where {
        kept: Some(m.clone()),
        lines: owing.kinds().into_iter().map(|k| (k, None)).collect(),
        ..start
    };
    let (_, m) = reach.ready(app, &checked)?;
    crate::worker::deploy_account::deployed_app(&m)?;
    crate::worker::deploy_account::refuse_record(app, record)?;
    // The record's lines as the deploy that follows reads them: a deploy
    // it would refuse for them starts no line first.
    crate::worker::deploy_account::refuse_lines(app, &as_deployed(record), m.run.port)?;
    owing.keep(false)?;
    // A run again: --yes says a line's price only with --new-server, which
    // this path is never taken with.
    Ok(Some(Next {
        first: First::Owed,
        lines: Some(Lines {
            named: at.lines.clone(),
            agreed: Agreed::default(),
            yes: yes && at.new_vps,
        }),
    }))
}

/// `record` as the deploy that follows reads it, to check its lines with,
/// written nowhere: a server in use whose first login is still to come
/// ([`crate::worker::first_login::before_deploy`], after this) has its
/// address on its row and none in the facts yet, and that login writes it
/// there, as the lines' start reads it already.
pub(super) fn as_deployed(record: &EnvDetail) -> std::borrow::Cow<'_, EnvDetail> {
    if record.facts.host.is_some() {
        return std::borrow::Cow::Borrowed(record);
    }
    let address = record
        .servers
        .iter()
        .find(|s| s.slot == erpc_api::worker::Slot::Active)
        .and_then(|s| s.address.as_deref())
        .map(|a| a.trim().to_owned());
    let mut read = record.clone();
    read.facts.host = address;
    std::borrow::Cow::Owned(read)
}

/// The refusal of a deploy whose record names a server and no deploy, with
/// a line to ask, with nobody at a terminal, or under `--json`.
pub(super) fn owed_needs_terminal(app: &App) -> CliError {
    CliError::new(
        Code::NeedsTerminal,
        t!(
            "worker_first_deploy.owed_needs_terminal",
            env = app.env.as_str()
        ),
    )
    .hint(t!(
        "worker_first_deploy.resume_needs_terminal_hint",
        scope = app.scope()
    ))
}

/// The refusal of a run again that starts something with nobody at a
/// terminal to log in once, or under `--json`.
pub(super) fn resume_needs_terminal(app: &App) -> CliError {
    CliError::new(
        Code::NeedsTerminal,
        t!(
            "worker_first_deploy.resume_needs_terminal",
            env = app.env.as_str()
        ),
    )
    .hint(t!(
        "worker_first_deploy.resume_needs_terminal_hint",
        scope = app.scope()
    ))
}

/// The start of the first deploy's server: of the cheapest size, or of
/// `--plan`'s (`plan`), offered another when it is not free now. `yes`
/// answers the price; `only_named` (`--yes`) offers no other size or
/// region; `lines` are the data lines started after it, each with its
/// price. One offered that the credit does not cover is said, and the next
/// offered: it may cost less. The size named, when it is free, is not
/// followed by others for that: a bigger one costs more, and another region
/// the same. A stop of `agreed` (a line's price declined, say) stops it,
/// whatever size it was for.
pub(super) async fn sized_start(
    reach: &impl Reach,
    app: &App,
    (m, plan): (&Manifest, Option<&str>),
    (region, yes, only_named, lines): (Region<'_>, bool, bool, &[Priced]),
    agreed: &dyn Fn() -> Result<(), CliError>,
) -> Result<String, CliError> {
    let stopped = core::cell::Cell::new(false);
    let agreed = || agreed().inspect_err(|_| stopped.set(true));
    let Some(plan) = plan else {
        return reach
            .start(app, m, (region, yes, Size::Cheapest, lines), agreed)
            .await;
    };
    let (_, cores) = reach.plan_cores(plan).await?;
    // A name erpc does not read: refused with the sizes the account offers,
    // once read, before anything is bought.
    let Some(cores) = cores else {
        return reach
            .start(app, m, (region, yes, Size::Unread(plan), lines), agreed)
            .await;
    };
    // A start kept here to send again skips the stock read and what is
    // offered in its place: run_with sends it again while the account
    // lists it open, else makes a new start of the size named, asked.
    if reach.kept_server(app, &m.name).await? {
        return reach
            .start(app, m, (region, yes, Size::Cores(cores), lines), agreed)
            .await;
    }
    let here = match region {
        Region::Asked(r) | Region::Else(r) => r,
    };
    // What is free now; read or not, the start may still find it gone.
    let free = reach.stock().await.ok();
    let none_free = || not_free((cores, here), free.as_deref(), app);
    let near = crate::worker::vps::nearest_region();
    let (named_free, others) = offered(cores, (here, near), free.as_deref());
    let say = Say { quiet: false };
    if named_free {
        match reach
            .start(app, m, (region, yes, Size::Cores(cores), lines), agreed)
            .await
        {
            // Out of stock though listed free: said, then the next.
            Err(e) if crate::worker::server::out_of_stock(&e) => {
                say.line(&format!("note: {}", e.message));
            }
            done => return done,
        }
    }
    // Never another than named under --yes.
    if only_named {
        return Err(none_free());
    }
    // The stop of the start the credit fell least short of.
    let mut short: Option<(f64, CliError)> = None;
    for (c, r) in others {
        say.line(&t!(
            "worker_first_deploy.plan_instead",
            worker = worker_cored(cores),
            region = here,
            other = worker_cored(c),
            other_region = r
        ));
        match reach
            .start(
                app,
                m,
                (Region::Asked(r), false, Size::Cores(c), lines),
                agreed,
            )
            .await
        {
            // Declined, or a size the account does not start: the next.
            Err(e) if !stopped.get() && matches!(e.code, Code::Declined | Code::Usage) => {}
            Err(e) if crate::worker::server::out_of_stock(&e) => {
                say.line(&format!("note: {}", e.message));
            }
            Err(e) => {
                let Some(needed) = crate::worker::server::needed_credit(&e) else {
                    return Err(e);
                };
                say.line(&format!("note: {}", e.message));
                if short.as_ref().is_none_or(|(least, _)| needed < *least) {
                    short = Some((needed, e));
                }
            }
            done => return done,
        }
    }
    let none_free = none_free();
    Err(match short {
        // Its hint is how credit is added.
        Some((_, mut short)) => {
            short.message = format!("{}\n{}", none_free.message, short.message);
            short
        }
        None => none_free,
    })
}
