// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    CliError, Env, Ipv4Addr, Line, LineKind, Opening, Rules, UdpOpening, Value, WafConfig, failed,
};

/// Why an opening `erpc.toml` asks for was not put in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    /// No WAF runs on the server: its port is not opened to whatever else
    /// might listen there.
    NoWaf,
    /// The WAF on the server runs rules that are not `erpc.toml`'s: its
    /// port is not opened wider under them.
    OtherRules,
    /// The server does not say which rules its WAF runs (an agent from
    /// before it reported them), so they are not taken for `erpc.toml`'s.
    UnsaidRules,
    /// The WAF on the server does not run the agent installed there (an
    /// earlier one started it, or the server could not tell), so what it
    /// runs is not taken for `erpc.toml`'s rules until a deploy has
    /// restarted it.
    EarlierAgent,
    /// The WAF on the server was started before its config or its unit
    /// there last changed, or a deploy that was writing them was ended
    /// before it restarted it (or the server could not tell when), so what it
    /// runs is not known to be the config the server reports, under the
    /// unit there, and is not taken for `erpc.toml`'s rules until a
    /// deploy has restarted it.
    BeforeConfig,
    /// As [`Why::BeforeConfig`], kept so by something at the path of the
    /// note a deploy leaves while it writes the WAF's files that cannot be
    /// removed ([`crate::worker::waf::Rules::NoteKept`]): a deploy opens
    /// the port, and outside one it is held, until root removes that path.
    NoteKept,
}

impl Why {
    /// Its name in `--json`.
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::NoWaf => "no_waf",
            Self::OtherRules => "other_rules",
            Self::UnsaidRules => "unreported_rules",
            Self::EarlierAgent => "earlier_agent",
            Self::BeforeConfig => "before_config",
            Self::NoteKept => "note_kept",
        }
    }

    /// What is said of the server's rules where a port was left as it is
    /// because of them; nothing for a port held closed for want of a WAF.
    pub(super) fn rules_said(self) -> String {
        match self {
            Self::NoWaf => String::new(),
            Self::OtherRules => t!("worker_firewall.rules_other"),
            Self::UnsaidRules => t!("worker_firewall.rules_unsaid"),
            Self::EarlierAgent => t!("worker_firewall.rules_earlier"),
            Self::BeforeConfig => t!("worker_firewall.rules_before_config"),
            Self::NoteKept => t!("worker_firewall.rules_note_kept"),
        }
    }
}

/// An opening `erpc.toml` asks for that was not put in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// The opening asked for.
    pub(crate) opening: Opening,
    /// Why it waits.
    pub(crate) why: Why,
}

/// What a sync does with the port of an app behind a WAF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decision {
    /// The opening to put in force; none closes the port.
    pub(crate) apply: Option<Opening>,
    /// What `erpc.toml` asks for and is left for a deploy, with why.
    pub(crate) held: Option<Held>,
}

/// Whether going from `in_force` to `wanted` lets nobody in who is not let
/// in now: the port closed, or the same port to addresses that are each,
/// as written, among the ones in force. An address inside a network in
/// force is not "as written" one of them, and counts as new. The limit on
/// new connections is not looked at: it is the firewall's, not who is let
/// in.
pub(super) fn narrows(wanted: Option<&Opening>, in_force: Option<&Opening>) -> bool {
    match (wanted, in_force) {
        (None, _) => true,
        (Some(wanted), Some(now)) => {
            wanted.port == now.port && wanted.allow.iter().all(|a| now.allow.contains(a))
        }
        (Some(_), None) => false,
    }
}

/// What to do with the port of an app behind a WAF: `wanted` is the
/// opening `erpc.toml` asks for (none when `firewall.app_allow` lists
/// nobody), `waf` the config its `[waf]` makes, `on_server` the server's
/// WAF as its agent reports it, and `in_force` the worker's opening in
/// force there (none when its port is closed).
///
/// The rule it keeps: while the rules the server's WAF runs are not the
/// ones `erpc.toml` now makes, the WAF's port is never open to more than
/// it is now.
///
/// - No WAF runs there: the port is closed, and what is wanted held until
///   a deploy has started one.
/// - One runs the config `erpc.toml` makes: what is wanted is applied.
/// - One runs another config, the server does not say which, or the one
///   that runs is not the agent installed there or was started before
///   its config or its unit last changed, so that the config reported is
///   not what it runs: a change
///   that only narrows ([`narrows`]) is applied at once, so that closing
///   the port, or taking an address off, always works. It keeps the limit
///   on new connections that is in force: the one `erpc.toml` gives is a
///   part of its rules, which are not there yet, and may be the looser. A
///   deploy applies that one once they are ([`open_as_asked`]).
///   Any other change leaves the opening in force as it is, and what is
///   wanted is held until a deploy has put `erpc.toml`'s rules in place.
pub(crate) fn decide(
    wanted: Option<Opening>,
    waf: &WafConfig,
    on_server: &Value,
    in_force: Option<&Opening>,
) -> Decision {
    let (apply, why) = match crate::worker::waf::rules(on_server, waf) {
        Rules::Asked => (wanted.clone(), None),
        Rules::NotRunning => (None, Some(Why::NoWaf)),
        Rules::Other
        | Rules::Unsaid
        | Rules::EarlierAgent
        | Rules::BeforeConfig
        | Rules::NoteKept
            if narrows(wanted.as_ref(), in_force) =>
        {
            let narrowed = wanted.as_ref().zip(in_force).map(|(wanted, now)| Opening {
                limit: now.limit,
                ..wanted.clone()
            });
            (narrowed, None)
        }
        Rules::Other => (in_force.cloned(), Some(Why::OtherRules)),
        Rules::Unsaid => (in_force.cloned(), Some(Why::UnsaidRules)),
        Rules::EarlierAgent => (in_force.cloned(), Some(Why::EarlierAgent)),
        Rules::BeforeConfig => (in_force.cloned(), Some(Why::BeforeConfig)),
        Rules::NoteKept => (in_force.cloned(), Some(Why::NoteKept)),
    };
    Decision {
        apply,
        held: why.zip(wanted).map(|(why, opening)| Held { opening, why }),
    }
}

/// The opening in force for `worker` on the server, by the agent's
/// `firewall-show`: the one it kept when the last change was confirmed.
/// None when the worker's port is closed.
///
/// # Errors
///
/// When the answer does not say. Without it a port could be opened wider
/// than it is, so the sync stops and the port is left as it is.
pub(super) fn in_force(shown: &Value, worker: &str) -> Result<Option<Opening>, CliError> {
    let unknown = || failed(t!("worker_firewall.in_force_unknown", worker));
    let openings = shown["openings"].as_object().ok_or_else(unknown)?;
    match openings.get(worker) {
        None | Some(Value::Null) => Ok(None),
        Some(kept) => serde_json::from_value(kept.clone())
            .map(Some)
            .map_err(|_| unknown()),
    }
}

/// What a sync is asked besides what is on record.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ask<'a> {
    /// Open the UDP Forwarding line's port to any IPv4 address when
    /// user-api names none it sends from (`deploy --udp-any-source`).
    pub(crate) udp_any_source: bool,
    /// The app and environment, as a hint's command names them.
    pub(crate) scope: &'a str,
}

impl<'a> Ask<'a> {
    /// What `firewall allow`, `deny` and `sync` ask: the record and nothing
    /// more. Opening a UDP port to any address is for a deploy to be told.
    pub(crate) const fn from_record(scope: &'a str) -> Self {
        Self {
            udp_any_source: false,
            scope,
        }
    }
}

/// The UDP Forwarding line on record that has its port, which is once it
/// is pointed at the server, with that port.
pub(super) fn udp_line(env: &Env) -> Option<(&Line, u16)> {
    let line = env
        .lines
        .iter()
        .find(|l| l.kind == LineKind::Udp && !l.is_pending())?;
    Some((line, crate::worker::vps::udp_port(line)?))
}

/// The UDP part of the worker's opening: the port of the line on record,
/// to the addresses it sends from. A line that names none opens nothing,
/// unless `any_source`: an empty list is never read as "everyone".
pub(crate) fn udp_opening(env: &Env, any_source: bool) -> Option<UdpOpening> {
    let (line, port) = udp_line(env)?;
    if line.sources.is_empty() && !any_source {
        return None;
    }
    Some(UdpOpening {
        port,
        allow: line.sources.clone(),
        any_source: line.sources.is_empty(),
    })
}

/// The TCP part of `opening`: none when it opens no TCP port (port 0,
/// for a worker that opens its UDP port alone), else it without its UDP
/// port. What a WAF's rules decide, and what is said of the app's port.
pub(super) fn tcp_part(opening: Option<&Opening>) -> Option<Opening> {
    opening.filter(|o| o.port != 0).map(|o| Opening {
        udp: None,
        ..o.clone()
    })
}

/// IPv4 addresses as a message lists them.
pub(super) fn senders(allow: &[Ipv4Addr]) -> String {
    allow
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the firewall does about the UDP Forwarding line's port, as a step
/// says it: open to the line's addresses, open to any as asked, closed for
/// want of an address (with how to open it), or no line at all.
pub(crate) fn say_udp(env: &Env, ask: Ask<'_>) -> String {
    let Some((line, port)) = udp_line(env) else {
        return t!("worker_firewall.udp_closed");
    };
    // For an environment kept in the ERPC account, the account names where
    // the line sends from, and a deploy there takes --udp-any-source alone.
    match (line.sources.is_empty(), ask.udp_any_source, env.account) {
        (false, _, _) => t!(
            "worker_firewall.udp_open",
            port,
            addresses = senders(&line.sources)
        ),
        (true, true, false) => t!("worker_firewall.udp_open_any", port),
        (true, true, true) => t!("worker_firewall.udp_open_any_account", port),
        (true, false, false) => t!("worker_firewall.udp_unnamed", port, scope = ask.scope),
        (true, false, true) => t!(
            "worker_firewall.udp_unnamed_account",
            port,
            scope = ask.scope
        ),
    }
}
