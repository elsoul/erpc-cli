// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! An app's WAF, as `erpc worker` handles it: what `[waf]` in erpc.toml
//! will do, for `check`; putting it in front of the app, or taking it
//! away, at the end of a `deploy`; and how it is, for `status` and
//! `firewall list`.
//!
//! The WAF is an HTTP proxy the server runs in front of the app
//! ([`erpc_worker::waf`]). `[waf]` names its port; every other key has a
//! default, so what is in force is read from the config the table makes
//! and not from the table.
//!
//! A deploy puts it in place once the release is active and healthy: the
//! agent's `waf-apply` is handed the config, writes it with the proxy's
//! unit, and answers when the proxy listens. Only then is its port made
//! what erpc.toml asks in the server's firewall, wherever the firewall
//! step left it otherwise: [`crate::worker::firewall::sync`] keeps the port
//! closed while no WAF listens there, and no wider than it is, with the
//! limit on new connections it has, while the WAF there runs rules that
//! are not erpc.toml's ([`rules`]). `erpc worker api` and the health check
//! do not pass through it: they reach the app on loopback, which is the
//! operator's way in.

use erpc_core::i18n::Lang;
use erpc_worker::manifest::Manifest;
use erpc_worker::net::Cidr;
use erpc_worker::server::Opening;
use erpc_worker::waf::WafConfig;
use serde_json::{Value, json};

use crate::cli::error::CliError;
use crate::node::common::Say;
use crate::worker::deploy::said_in;
use crate::worker::firewall::{Server, Synced};
use crate::worker::remote::failed;

/// The rules the proxy counts what it blocked by, as its stats name them
/// ([`erpc_worker::waf::Blocked`]). They are said as they are in every
/// language: they are the names `--json` has too.
const RULES: [&str; 12] = [
    "method",
    "path",
    "denied",
    "not_allowed",
    "probe",
    "rate",
    "body",
    "malformed",
    "banned",
    "connections",
    "upgrade",
    "body_timeout",
];

/// Of [`RULES`], the ones that close a connection unanswered: no request
/// was read, so they are not among the requests the proxy counts.
const CONNECTION_RULES: [&str; 2] = ["banned", "connections"];

/// `list` as a line names addresses.
pub(crate) fn addresses(list: &[Cidr]) -> String {
    list.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// How the rules of the WAF on a server stand to the ones erpc.toml makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rules {
    /// No WAF runs there: the server has none, or one that is not active.
    NotRunning,
    /// One runs, with the config erpc.toml makes.
    Asked,
    /// One runs with another config, or with one that does not read.
    Other,
    /// One runs, and the server does not say with which config, or not
    /// which agent's proxy it is: its agent is from before it reported
    /// them. Not taken for erpc.toml's.
    Unsaid,
    /// One runs, and not as the agent installed on the server: an earlier
    /// agent started it, or the server could not tell which did. The
    /// config the server reports is the file as the installed agent reads
    /// it, which is not what such a proxy runs. Not taken for erpc.toml's.
    EarlierAgent,
    /// One runs, and was started before its config file or its unit on
    /// the server last changed, or a deploy that was writing them was
    /// ended there before it restarted it (the server says
    /// `before_config` for both), or the server could not tell when it was
    /// started. The config the server reports is the file as it is now,
    /// which such a proxy is not known to have read, under the unit as it
    /// is now, which it is not known to run under. Not taken for
    /// erpc.toml's.
    BeforeConfig,
    /// As [`Rules::BeforeConfig`], because of something at the path of
    /// the note an apply leaves while it writes the WAF's files that no
    /// apply can remove (the server says `before_config` and names it in
    /// `note_error`): every deploy restarts the WAF, and it counts as
    /// started before its files again at once, until root removes that
    /// path. Not taken for erpc.toml's.
    NoteKept,
}

/// How the rules the server's WAF runs stand to `wanted`, the config
/// erpc.toml makes ([`Manifest::waf_config`]). `waf` is what the agent's
/// `status` and `firewall-show` report of the WAF: its `config` is the
/// file its `waf-apply` wrote, as the agent installed there reads and
/// checks it; its `binary` says whether the proxy that runs is that
/// agent (`installed`), another (`other`), or could not be told
/// (`unknown`); and its `started` says whether the proxy was started
/// after its files last changed, that file and its unit (`after_config`),
/// before one of them did (`before_config`), or could not be told
/// (`unknown`).
///
/// They are erpc.toml's only when all three hold: the proxy runs the
/// agent installed, so that the config reported is read as the proxy
/// reads it; it was started after its files last changed, so that the
/// config reported is the one it was started with; and that config is
/// `wanted`, compared as values, every key of them: the same port with
/// other paths, methods or limits is another config. A proxy an earlier
/// agent started is its own case whatever the file says, and so is one
/// started before one of its files last changed. Where the server could
/// not tell which agent the proxy runs it is the first of those cases,
/// and where it could not tell when the proxy was started, the second:
/// a deploy restarts it either way. An agent that reports no `config`,
/// no `binary` or no `started` is from before it reported them.
pub(crate) fn rules(waf: &Value, wanted: &WafConfig) -> Rules {
    if waf["active"] != json!(true) {
        return Rules::NotRunning;
    }
    let (Some(reported), Some(binary), Some(started)) =
        (waf.get("config"), waf.get("binary"), waf.get("started"))
    else {
        return Rules::Unsaid;
    };
    if binary != "installed" {
        return Rules::EarlierAgent;
    }
    if started != "after_config" {
        return if waf["note_error"].is_string() {
            Rules::NoteKept
        } else {
            Rules::BeforeConfig
        };
    }
    match serde_json::from_value::<WafConfig>(reported.clone()) {
        Ok(in_force) if in_force == *wanted => Rules::Asked,
        _ => Rules::Other,
    }
}

/// What `status` and `firewall list` say where the server has a WAF whose
/// rules are not the ones erpc.toml now makes, with the deploy that makes
/// them so. None when they are, when no WAF runs there (which is said as
/// that), and when the server has none.
pub(crate) fn out_of_step(m: &Manifest, env: &str, waf: &Value, scope: &str) -> Option<String> {
    if waf.is_null() {
        return None;
    }
    let Some(wanted) = m.waf_config(env) else {
        return Some(t!("worker_waf.status.not_asked", scope));
    };
    // One that does not run is said as that, and so is a config that does
    // not read (no port), each with the same deploy.
    let read = waf["port"].is_u64();
    match rules(waf, &wanted) {
        Rules::Other if read => Some(t!("worker_waf.status.other_rules", scope)),
        Rules::EarlierAgent if read => Some(t!("worker_waf.status.earlier_agent", scope)),
        Rules::BeforeConfig if read => Some(t!("worker_waf.status.before_config", scope)),
        Rules::Unsaid => Some(t!("worker_waf.status.unsaid_rules", scope)),
        // A deploy does not end it, so it is said whatever else is.
        Rules::NoteKept => Some(t!("worker_waf.status.note_kept", error = note_said(waf))),
        Rules::NotRunning
        | Rules::Asked
        | Rules::Other
        | Rules::EarlierAgent
        | Rules::BeforeConfig => None,
    }
}

/// What `erpc worker status` says of the WAF, a line each: how it is
/// ([`said`]), or that erpc.toml asks for one the server does not have
/// ([`absent`]); then, when the rules it runs are not erpc.toml's, that
/// ([`out_of_step`]). Nothing for an app with no `[waf]` on a server with
/// no WAF.
pub(crate) fn status_lines(m: &Manifest, env: &str, waf: &Value, scope: &str) -> Vec<String> {
    said(waf, scope)
        .or_else(|| m.waf.is_some().then(|| absent(scope)))
        .into_iter()
        .chain(out_of_step(m, env, waf, scope))
        .collect()
}

/// The same for `--json`, as `waf_rules`: null when the server has no WAF
/// for the worker, else `erpc_toml`, `other`, `earlier_agent` (the proxy
/// does not run the agent installed, or the server could not tell),
/// `before_config` (the proxy was started before its config or its unit
/// last changed, or the server could not tell when), `note_kept` (counted
/// so for good, by a note on the server that no apply can remove,
/// [`Rules::NoteKept`]), `unreported` (an agent
/// that does not say which config it runs, which agent runs it, or
/// whether it was started after its config), `not_running`, or
/// `not_in_erpc_toml` when erpc.toml has no `[waf]` any more.
pub(crate) fn rules_named(m: &Manifest, env: &str, waf: &Value) -> Value {
    if waf.is_null() {
        return Value::Null;
    }
    let Some(wanted) = m.waf_config(env) else {
        return json!("not_in_erpc_toml");
    };
    json!(match rules(waf, &wanted) {
        Rules::NotRunning => "not_running",
        Rules::Asked => "erpc_toml",
        Rules::Other => "other",
        Rules::EarlierAgent => "earlier_agent",
        Rules::BeforeConfig => "before_config",
        Rules::NoteKept => "note_kept",
        Rules::Unsaid => "unreported",
    })
}

/// What the server says of a note no apply can remove (`note_error`, in
/// `status` and in `waf-apply`'s answer): its path and why, on one line
/// and with nothing a terminal acts on.
fn note_said(said: &Value) -> String {
    said["note_error"]
        .as_str()
        .map_or_else(String::new, crate::storage::clean)
}

/// How the worker's WAF is, in one line, from what the agent's `status`
/// and `firewall-show` report as `waf`: where it listens and forwards to,
/// since when, and what it has counted since. None when the server has no
/// WAF for the worker.
///
/// The agent has checked what it reports, and it is checked again here,
/// where it is printed: the state is one of systemd's words, the address
/// an address, `since` a time ([`erpc_worker::waf::is_timestamp`]), each
/// count a number, each rule one of [`RULES`]; anything else is `?`. Why a
/// config does not read is the one free text, and is printed on its
/// line without a control character ([`crate::storage::clean`]).
pub(crate) fn said(waf: &Value, scope: &str) -> Option<String> {
    if waf.is_null() {
        return None;
    }
    let state = waf["state"]
        .as_str()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        .unwrap_or("unknown");
    let Some(port) = waf["port"].as_u64() else {
        let error = waf["config_error"]
            .as_str()
            .map_or_else(|| "it has none".to_owned(), crate::storage::clean);
        return Some(t!("worker_waf.status.unread", state, error, scope));
    };
    if waf["active"] != json!(true) {
        return Some(t!("worker_waf.status.down", state, port, scope));
    }
    let upstream = waf["upstream"]
        .as_str()
        .filter(|address| address.parse::<core::net::SocketAddr>().is_ok())
        .unwrap_or("?");
    let counted = &waf["stats"];
    if !counted.is_object() {
        return Some(t!("worker_waf.status.no_counts", port, upstream));
    }
    let count = |name: &str| counted[name].as_u64().unwrap_or(0);
    // A request that was answered with a refusal is one of the requests; a
    // connection closed unanswered (a banned address, one over its
    // connection limit) never became one, so the two are said apart and
    // the requests add up.
    let by = |connection: bool| -> u64 {
        RULES
            .iter()
            .filter(|rule| CONNECTION_RULES.contains(rule) == connection)
            .filter_map(|rule| counted["blocked"][rule].as_u64())
            .sum()
    };
    Some(t!(
        "worker_waf.status.listening",
        port,
        upstream,
        since = counted["since"]
            .as_str()
            .filter(|since| erpc_worker::waf::is_timestamp(since))
            .unwrap_or("?"),
        requests = count("requests"),
        forwarded = count("forwarded"),
        blocked = by(false),
        refused = by(true),
        errors = count("upstream_errors"),
        banned = count("banned_now")
    ))
}

/// What the WAF blocked since it started, by rule, leaving out the rules
/// that blocked nothing. None when it has written no stats.
pub(crate) fn blocked_by_rule(waf: &Value) -> Option<String> {
    let stats = &waf["stats"];
    if !stats.is_object() {
        return None;
    }
    let rules: Vec<String> = RULES
        .iter()
        .filter_map(|rule| {
            let count = stats["blocked"][rule].as_u64().filter(|n| *n > 0)?;
            Some(format!("{rule} {count}"))
        })
        .collect();
    Some(if rules.is_empty() {
        t!("worker_waf.status.nothing_blocked")
    } else {
        t!("worker_waf.status.blocked", rules = rules.join(", "))
    })
}

/// What is said where erpc.toml asks for a WAF and the server has none.
pub(crate) fn absent(scope: &str) -> String {
    t!("worker_waf.status.absent", scope)
}

mod settle;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use settle::Settled;
pub(crate) use settle::{Deploy, described, prepared};
#[cfg(test)]
use settle::{applied_said, summary};
