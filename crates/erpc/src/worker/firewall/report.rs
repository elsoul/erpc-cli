// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::decide::{Held, Why, senders, tcp_part};
use super::sync_ops::{Synced, kept};
use super::{CliError, Manifest, NewConnections, Outcome, UnitId, Value, addresses, failed, json};

/// What the worker's port is now, in the sentence that says the firewall
/// is in force: the app's own, or behind a WAF the WAF's, open, or closed
/// because nobody is listed. A port that was held is not said here: that
/// is an error of its own ([`held_back`]).
pub(super) fn port_said(m: &Manifest, synced: &Synced) -> String {
    let waf_port = m.waf.as_ref().map(|waf| waf.port);
    let tcp = match (waf_port, &tcp_part(synced.opening.as_ref())) {
        (None, None) => t!("worker_firewall.app_closed"),
        (None, Some(o)) => t!(
            "worker_firewall.app_open",
            port = o.port,
            addresses = addresses(&o.allow)
        ),
        (Some(_), Some(o)) => t!(
            "worker_firewall.waf_open",
            port = o.port,
            addresses = addresses(&o.allow)
        ),
        (Some(port), None) if synced.in_account => t!("worker_firewall.waf_closed_account", port),
        (Some(port), None) => t!("worker_firewall.waf_closed", port),
    };
    match synced.opening.as_ref().and_then(|o| o.udp.as_ref()) {
        Some(udp) if udp.any_source => {
            let udp = t!("worker_firewall.udp_from_any", port = udp.port);
            format!("{tcp}; {udp}")
        }
        Some(udp) => {
            let udp = t!(
                "worker_firewall.udp_from",
                port = udp.port,
                addresses = senders(&udp.allow)
            );
            format!("{tcp}; {udp}")
        }
        None => tcp,
    }
}

/// The failure `allow`, `deny` and `sync` end with when the opening
/// erpc.toml asks for was held: the rest of the firewall is in force, the
/// WAF's port is not what was asked, and a script must be able to tell
/// that from success. It says what the port is now and why, and names the
/// deploy that puts erpc.toml's rules in place and opens it.
pub(super) fn held_back(worker: &str, synced: &Synced, held: &Held, scope: &str) -> CliError {
    let ssh = synced
        .ssh_allow
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let (port, addresses) = (held.opening.port, addresses(&held.opening.allow));
    match held.why {
        Why::NoWaf => failed(t!(
            "worker_firewall.held_no_waf",
            port,
            addresses,
            worker,
            ssh
        ))
        .hint(t!("worker_firewall.held_no_waf_hint", scope)),
        why @ (Why::OtherRules
        | Why::UnsaidRules
        | Why::EarlierAgent
        | Why::BeforeConfig
        | Why::NoteKept) => {
            let held = failed(t!(
                "worker_firewall.held_other_rules",
                port,
                addresses,
                rules = why.rules_said(),
                now = kept(port, tcp_part(synced.opening.as_ref()).as_ref()),
                worker,
                ssh
            ));
            held.hint(match why {
                Why::EarlierAgent => t!("worker_firewall.held_earlier_hint", scope),
                // A deploy does not end this; root removing the path does.
                Why::NoteKept => t!(
                    "worker_firewall.held_note_hint",
                    path = erpc_worker::server::waf_note_path(worker),
                    scope
                ),
                _ => t!("worker_firewall.held_other_rules_hint", scope),
            })
        }
    }
}

/// A limit on new connections, as it is named beside another.
pub(super) fn limit_named(limit: Option<NewConnections>) -> String {
    limit.map_or_else(
        || t!("worker_firewall.limit_none"),
        |limit| {
            t!(
                "worker_firewall.limit_is",
                per_second = limit.per_second,
                burst = limit.burst
            )
        },
    )
}

/// What `allow`, `deny` and `sync` say when nothing was held: the firewall
/// in force; and under it, where a narrowing left the WAF's port with a
/// limit on new connections that is not erpc.toml's
/// ([`Synced::limit_kept`]), a line that says so and names the deploy
/// that applies erpc.toml's. That is no failure: the narrowing did what
/// was asked.
pub(super) fn in_force_said(worker: &str, m: &Manifest, synced: &Synced, scope: &str) -> String {
    let mut text = t!(
        "worker_firewall.in_force",
        worker,
        ssh = synced
            .ssh_allow
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        app = port_said(m, synced)
    );
    if let (Some((now, asked)), Some(o)) = (synced.limit_kept(), tcp_part(synced.opening.as_ref()))
    {
        let kept = t!(
            "worker_firewall.limit_kept",
            port = o.port,
            now = limit_named(now),
            asked = limit_named(asked),
            scope
        );
        text.push_str("\nwarning: ");
        text.push_str(&kept);
    }
    text
}

/// What `allow`, `deny` and `sync` did, for `--json`: `opening`, the
/// worker's opening now in force; `held` and `held_because`, the opening
/// asked for and why it waits; and `new_connections_kept`, null unless
/// the limit in force on a WAF's port is not the one erpc.toml gives
/// ([`Synced::limit_kept`]), then both, as `in_force` and `erpc_toml`,
/// each null for no limit.
pub(super) fn reported(worker: &str, synced: &Synced) -> Value {
    json!({
        "worker": worker,
        "ssh_allow": synced.ssh_allow,
        "opening": synced.opening,
        "held": synced.held.as_ref().map(|held| &held.opening),
        "held_because": synced.held.as_ref().map(|held| held.why.name()),
        "new_connections_kept": synced.limit_kept().map(|(in_force, erpc_toml)| {
            json!({ "in_force": in_force, "erpc_toml": erpc_toml })
        }),
    })
}

/// [`reported`], for `allow` and `deny` that changed erpc.toml's list:
/// the same, with `changed` true. It is true whether or not all of the
/// change is in force on the server yet (`held`), since erpc.toml has it
/// by then; an `allow` or `deny` with nothing to change says false
/// ([`unchanged`]). `sync`, which changes no list, has no such field.
pub(super) fn reported_change(worker: &str, synced: &Synced) -> Value {
    let mut body = reported(worker, synced);
    body["changed"] = json!(true);
    body
}

/// What `allow`, `deny` and `sync` end with: the firewall in force
/// ([`in_force_said`]), or, when the WAF's port was held, a failure that
/// says so ([`held_back`]) and carries the same facts for `--json`
/// ([`reported`]).
pub(super) fn report(
    json: bool,
    id: &UnitId,
    m: &Manifest,
    synced: &Synced,
    scope: &str,
) -> Result<Outcome, CliError> {
    report_as(json, id, m, synced, scope, reported(id.as_str(), synced))
}

/// [`report`], with `body` as the facts for `--json`.
pub(super) fn report_as(
    json: bool,
    id: &UnitId,
    m: &Manifest,
    synced: &Synced,
    scope: &str,
    body: Value,
) -> Result<Outcome, CliError> {
    if let Some(held) = &synced.held {
        return Err(held_back(id.as_str(), synced, held, scope).details(body));
    }
    if json {
        crate::print_json(&body);
        return Ok(Outcome::Done(String::new()));
    }
    Ok(Outcome::Done(crate::cli::ui::decorate(
        &in_force_said(id.as_str(), m, synced, scope),
        "🛡️",
    )))
}
