// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::starts_record::{keep, line_name, line_name_in};
use super::udp_preflight::others_udp_ports;
use super::*;

/// Takes lines `ids` off `env`'s record, as the operator asked, and
/// returns them; an id not on record changes nothing and is a usage error.
/// erpc then no longer knows of them: one that still runs is charged until
/// it is ended in the dashboard.
pub(crate) fn take_lines(env: &mut Env, ids: &[String]) -> Result<Vec<Line>, CliError> {
    if let Some(id) = ids
        .iter()
        .find(|id| !env.lines.iter().any(|l| &l.id == *id))
    {
        return Err(CliError::new(
            Code::Usage,
            t!("worker_deploy.line.not_on_record", id),
        ));
    }
    let (gone, kept) = env.lines.drain(..).partition(|l| ids.contains(&l.id));
    env.lines = kept;
    Ok(gone)
}

/// What is said of lines taken off the record with `--forget-line`.
pub(crate) fn say_forgotten(lines: &[Line]) -> Option<String> {
    (!lines.is_empty()).then(|| {
        let names: Vec<String> = lines.iter().map(|l| line_name(l.kind, &l.id)).collect();
        let names = names.join(", ");
        tn!("worker_deploy.line.forgotten", lines.len(), names)
    })
}

/// The line of `kind` `env` has on record, and what to do about it. One
/// that is gone leaves the record here.
pub(super) async fn line_next(
    api: &Api,
    kind: LineKind,
    env: &mut Env,
    record: &EnvRecord<'_>,
    say: &Say,
) -> Result<(Option<Line>, LineNext), CliError> {
    let known = env.lines.iter().find(|l| l.kind == kind).cloned();
    // Whether it exists comes from what the account is charged for; the
    // status list says only whether it is set up yet.
    let next = match &known {
        Some(line) => {
            let listed = vps::line_row(api, kind, &line.id).await?.is_some();
            let charged = vps::is_charged(&vps::charged(api).await?, line);
            LineNext::of(
                kind,
                Some((line.hourly, line.is_pending())),
                listed,
                charged,
            )
        }
        None => LineNext::of(kind, None, false, false),
    };
    if next == LineNext::Forget
        && let Some(gone) = &known
    {
        let name = line_name(kind, &gone.id);
        say.line(&t!("worker_deploy.line.gone", name));
        env.lines.retain(|l| l.kind != kind);
        record.save(env, None).map_err(failed)?;
    }
    Ok((known, next))
}

/// Why a line on record is not taken up yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaitWhy {
    /// Charged, not listed: being set up.
    SettingUp,
    /// Listed, not among the charges yet: the credit snapshot is cached
    /// for up to a minute.
    NotYetCharged,
    /// Not billed by the hour, and not listed: erpc cannot tell, and does
    /// not guess.
    Unbilled,
    /// Started, never seen with its endpoint, and shown by neither: right
    /// after a start both can be behind, so erpc does not take it for gone.
    NotSeenYet,
}

impl WaitWhy {
    pub(super) fn says(self) -> String {
        match self {
            Self::SettingUp => t!("worker_deploy.wait.setting_up"),
            Self::NotYetCharged => t!("worker_deploy.wait.not_yet_charged"),
            Self::Unbilled => t!("worker_deploy.wait.unbilled"),
            Self::NotSeenYet => t!("worker_deploy.wait.not_seen_yet"),
        }
    }
}

/// What a deploy does about a line it is asked for. Whether a line on
/// record still exists is decided by what the account is charged for (the
/// credit snapshot); the status list decides only whether it is ready to
/// take up. A line not billed by the hour is never dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineNext {
    /// Take up the one on record.
    TakeUp,
    /// Refuse, and buy nothing: buying another could charge for two.
    Wait(WaitWhy),
    /// The one on record is neither charged nor listed: it is gone. It
    /// leaves the record, and one is bought, its price asked or, under
    /// `--yes`, said.
    Forget,
    /// None on record: buy one, its price asked or, under `--yes`, said.
    Buy,
}

impl LineNext {
    /// `on_record` is the line on record, as (billed by the hour, pending:
    /// its endpoint never seen); `None` when there is none.
    pub(super) const fn of(
        kind: LineKind,
        on_record: Option<(bool, bool)>,
        listed: bool,
        charged: bool,
    ) -> Self {
        let Some((hourly, pending)) = on_record else {
            return Self::Buy;
        };
        // The account bills a UDP Forwarding line from its purchase,
        // pointed or not, and taking it up is what points it at the server:
        // one on record that user-api lists is taken up whether or not the
        // charges show it yet.
        if matches!(kind, LineKind::Udp) && pending && listed {
            return Self::TakeUp;
        }
        if vps::is_gone((hourly, pending), listed, charged) {
            return Self::Forget;
        }
        match (hourly, listed, charged) {
            (false, true, _) | (true, true, true) => Self::TakeUp,
            (false, false, _) => Self::Wait(WaitWhy::Unbilled),
            (true, false, true) => Self::Wait(WaitWhy::SettingUp),
            (true, true, false) => Self::Wait(WaitWhy::NotYetCharged),
            (true, false, false) => Self::Wait(WaitWhy::NotSeenYet),
        }
    }
}

/// Addresses as a message lists them; for none, that user-api names none.
pub(super) fn sources_said(sources: &[Ipv4Addr]) -> String {
    if sources.is_empty() {
        t!("worker_deploy.line.udp_no_address")
    } else {
        sources
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Reads again where the UDP Forwarding line on record sends from, and
/// keeps the record current: ERPC may move a line, and the firewall lets
/// in what the record says. One that is pending has nothing to read yet; a
/// read that fails (a source that is not an IPv4 address is one), or a
/// line user-api no longer lists, is said, and the record kept. `session`
/// is asked for only when there is a line to read. An environment kept in
/// the ERPC account has none to read here: its line is the account's, read
/// with its record before the deploy began, and user-api knows it by no
/// number of its own.
pub(super) async fn refresh_udp_sources<S>(
    session: impl FnOnce() -> S,
    env: &mut Env,
    record: &EnvRecord<'_>,
    say: &Say,
) -> Result<(), CliError>
where
    S: core::future::Future<Output = Result<Api, CliError>>,
{
    let Some(line) = env
        .lines
        .iter()
        .find(|l| l.kind == LineKind::Udp && !l.is_pending() && !env.account)
        .cloned()
    else {
        return Ok(());
    };
    let (id, kept) = (line.id.clone(), sources_said(&line.sources));
    let read = match session().await {
        Ok(api) => vps::udp_sources_now(&api, &id).await,
        Err(e) => Err(e),
    };
    match read {
        Ok(Some(sources)) if sources != line.sources => {
            let now = sources_said(&sources);
            say.line(&t!(
                "worker_deploy.line.udp_sources_changed",
                id,
                before = kept,
                now
            ));
            keep(env, Line { sources, ..line }, record)
        }
        Ok(Some(_)) => Ok(()),
        Ok(None) => {
            say.line(&format!(
                "warning: {}",
                t!("worker_deploy.line.udp_not_listed", id, sources = kept)
            ));
            Ok(())
        }
        Err(e) => {
            say.line(&format!(
                "warning: {}",
                t!(
                    "worker_deploy.line.udp_sources_unread",
                    id,
                    error = e.message,
                    sources = kept
                )
            ));
            Ok(())
        }
    }
}

/// The UDP ports the server's other workers receive on, asked of its
/// firewall. A server that does not answer is said, and the check goes
/// without it: the line's port is still checked against SSH's and the
/// app's own.
pub(super) fn others_udp(target: &Target, id: &UnitId, say: &Say) -> Vec<(String, u16)> {
    let shown = open(target).and_then(|session| ctl(&session, id, Verb::FirewallShow, None));
    match shown {
        Ok(shown) if shown["openings"].is_object() => others_udp_ports(&shown, id.as_str()),
        Ok(_) | Err(_) => {
            say.line(&format!(
                "warning: {}",
                t!("worker_deploy.line.udp_ports_unread")
            ));
            Vec::new()
        }
    }
}

/// Whether the account is charged for the pending UDP Forwarding line
/// `line` now, when the credit snapshot can be read; `None` when it cannot
/// (no session, or user-api did not answer).
pub(super) async fn pending_udp_charged(line: &Line) -> Option<bool> {
    let api = Api::open().await.ok()?;
    let charged = vps::charged(&api).await.ok()?;
    Some(vps::is_charged(&charged, line))
}

/// What the deploy's summary says of UDP Forwarding line `line`, in
/// `lang`. Pointed at the server: its port, and what the firewall lets in
/// there (its sources; any IPv4 address when user-api names none and
/// `any_source` was asked; nothing otherwise, with how to open it).
/// Pending, it sends nothing yet and may be charged all the same:
/// `charged` is what the credit snapshot says, when it could be read.
pub(super) fn udp_line_said(
    lang: Lang,
    line: &Line,
    any_source: bool,
    charged: Option<bool>,
    scope: &str,
) -> String {
    let name = line_name_in(lang, line.kind, &line.id);
    let Some(port) = vps::udp_port(line) else {
        return match charged {
            Some(true) => said_in!(
                lang,
                t!("worker_deploy.done.udp_pending_charged", name, scope)
            ),
            Some(false) => said_in!(
                lang,
                t!("worker_deploy.done.udp_pending_uncharged", name, scope)
            ),
            None => said_in!(lang, t!("worker_deploy.done.udp_pending", name, scope)),
        };
    };
    if line.sources.is_empty() && !any_source {
        return if line.hourly {
            said_in!(
                lang,
                t!(
                    "worker_deploy.done.udp_line_closed_hourly",
                    name,
                    port,
                    scope
                )
            )
        } else {
            said_in!(
                lang,
                t!("worker_deploy.done.udp_line_closed", name, port, scope)
            )
        };
    }
    let from = if line.sources.is_empty() {
        said_in!(lang, t!("worker_deploy.done.udp_any"))
    } else {
        let sources = sources_said(&line.sources);
        said_in!(lang, t!("worker_deploy.done.udp_from", sources))
    };
    if line.hourly {
        said_in!(
            lang,
            t!(
                "worker_deploy.done.udp_line_hourly",
                name,
                port,
                from,
                scope
            )
        )
    } else {
        said_in!(lang, t!("worker_deploy.done.udp_line", name, port, from))
    }
}
