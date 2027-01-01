// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::delete_guards::Removal;
use super::release_types::{Released, ends_server};
use super::{App, CliError, Code, Env, Line, Resource, ResourceKind, Say, Value, json, load_env};

/// The warning that the host key of a server ended may still be pinned at
/// a first login (`vps_hosts.json`), and why (`error`): with the address
/// whose entry to remove, when it is known.
pub(crate) fn pin_left(error: &str, host: Option<&str>) -> String {
    let said = match host {
        Some(host) => t!(
            "worker_remote.delete.pin_left_at",
            error,
            host = crate::storage::clean(host)
        ),
        None => t!("worker_remote.delete.pin_left", error),
    };
    format!("warning: {said}")
}

/// The host key of a server ended that could not be forgotten: why
/// (`hosts_error` under `--json`), and the address whose entry it would
/// be, when that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinLeft {
    pub(crate) error: String,
    pub(crate) host: Option<String>,
}

impl PinLeft {
    /// The warning that says it ([`pin_left`]).
    pub(crate) fn said(&self) -> String {
        pin_left(&self.error, self.host.as_deref())
    }

    /// Why, for `hosts_error`.
    pub(crate) fn error(left: Option<&Self>) -> Option<&str> {
        left.map(|l| l.error.as_str())
    }
}

/// `e`, a failure after the host key of a server ended was to be
/// forgotten, with the pin it left (`left`), when it left one: said on
/// standard error (`say`), and `hosts_error` in its details for `--json`,
/// beside what they hold.
pub(crate) fn with_pin_left(mut e: CliError, left: Option<&PinLeft>, say: &Say) -> CliError {
    let Some(left) = left else {
        return e;
    };
    say.line(&left.said());
    match &mut e.details {
        Some(Value::Object(fields)) => {
            fields.insert("hosts_error".to_owned(), json!(left.error));
        }
        Some(_) => {}
        None => e.details = Some(json!({ "hosts_error": left.error })),
    }
    e
}

/// The server `released` ended, as its pins are known ([`ended_server`]):
/// none when it ended none (a plain delete, a server missing from the
/// account and only taken off the record, an end that failed), whatever
/// else failed.
pub(super) fn ended_pins<'a>(
    env: &'a Env,
    released: &Released,
) -> Option<crate::ai::vps_access::Ended<'a>> {
    released.server.as_ref()?;
    ended_server(env)
}

/// The server on record for `env`, as its pins are known once it is
/// ended: its VPS id, and its address and host key.
pub(super) fn ended_server(env: &Env) -> Option<crate::ai::vps_access::Ended<'_>> {
    let resource = env.resource.as_ref()?;
    let vps_id = if resource.kind == ResourceKind::BareMetal {
        None
    } else {
        resource.id.parse().ok()
    };
    Some(crate::ai::vps_access::Ended {
        vps_id,
        at: env.host.as_deref().zip(env.host_key.as_deref()),
        ..crate::ai::vps_access::Ended::default()
    })
}

/// What a failed delete tells a script: what it ended and dropped, and,
/// when what is left was written (`on_record`), the lines it forgot and
/// what stays on record. Null where the write failed: nothing changed.
pub(super) fn failure_details(
    removal: &Removal,
    released: &Released,
    forgotten: &[Line],
    on_record: Option<&Env>,
) -> Value {
    let mut details = what_was_released(released);
    details.extend(json_fields(json!({
        "removal": removal.as_str(),
        "lines_forgotten": on_record.map(|_| ids(forgotten)),
        "on_record": on_record,
    })));
    Value::Object(details)
}

/// What a release ended, dropped and took off the record, as a delete's
/// JSON says it, done or not.
pub(super) fn what_was_released(released: &Released) -> serde_json::Map<String, Value> {
    json_fields(json!({
        "server_ended": released.server.clone().unwrap_or(Value::Null),
        "lines_ended": released.lines,
        "lines_dropped": released.dropped,
    }))
}

/// The fields of a JSON object written with `json!`.
pub(super) fn json_fields(object: Value) -> serde_json::Map<String, Value> {
    match object {
        Value::Object(fields) => fields,
        _ => serde_json::Map::new(),
    }
}

/// The yes a delete goes on with, and the account the person agreed the
/// server is missing from: the only way a server leaves the record unended
/// ([`server_end`]). A server missing from the account signed in to
/// (`missing`: that account and the server) is taken off the record
/// unended only on the yes of a person who can be asked (`can_ask`: at a
/// terminal, not under `--json`) to a question that names the account,
/// since only they can tell whether it has ended or is another account's:
/// `--yes` does not answer it, and with nobody to ask nothing is done. Any
/// other delete asks as it always did (`go_ahead`), and its server is
/// ended as before.
pub(super) fn agreed<'a>(
    missing: Option<(&'a str, &Resource)>,
    can_ask: bool,
    ask: impl FnOnce(&str) -> Result<bool, CliError>,
    go_ahead: impl FnOnce() -> Result<(), CliError>,
) -> Result<Option<&'a str>, CliError> {
    let Some((account, server)) = missing else {
        return go_ahead().map(|()| None);
    };
    let (kind, id) = (server.kind.as_str(), server.id.as_str());
    if !can_ask {
        return Err(CliError::new(
            Code::NeedsTerminal,
            t!(
                "worker_remote.delete.missing_needs_person",
                kind,
                id,
                account
            ),
        )
        .hint(t!("worker_remote.delete.missing_needs_person_hint")));
    }
    if ask(&t!("worker_remote.delete.missing_ask", kind, id, account))? {
        Ok(Some(account))
    } else {
        Err(CliError::new(
            Code::Declined,
            t!(
                "tui.picker.said_no_to",
                refused = t!("worker_remote.delete.refused")
            ),
        ))
    }
}

/// The hourly ERPC server a plain delete forgets while it still runs and
/// is charged; none on a release, which ends it or fails.
pub(super) fn server_left_running(env: &Env, release_server: bool) -> Option<&Resource> {
    env.resource
        .as_ref()
        .filter(|r| !release_server && r.hourly && !r.id.is_empty())
}

/// The ids of `lines`.
pub(super) fn ids(lines: &[Line]) -> Vec<&str> {
    lines.iter().map(|l| l.id.as_str()).collect()
}

/// What `delete` asks before it takes lines off the record.
pub(super) fn forget_prompt(lines: &[Line]) -> Option<String> {
    (!lines.is_empty()).then(|| {
        let names: Vec<String> = lines
            .iter()
            .map(|l| t!("worker_remote.line_label", kind = l.kind.label(), id = l.id))
            .collect();
        tn!(
            "worker_remote.forget_prompt",
            lines.len(),
            lines = names.join(", ")
        )
    })
}

/// What ssh says when it could not connect at all, rather than a command
/// failing on the server.
pub(super) const NOT_CONNECTED: [&str; 6] = [
    "ssh: connect to host",
    "Could not resolve hostname",
    "Network is unreachable",
    "No route to host",
    "Connection timed out",
    "Connection refused",
];

/// `e`, or, when ssh could not reach the server at all, an error that says
/// so in erpc's words and how to take a server that is gone (an ended VPS)
/// off the record, instead of ssh's own line.
pub(super) fn unreached(app: &App, e: CliError) -> CliError {
    if !NOT_CONNECTED.iter().any(|m| e.message.contains(m)) {
        return e;
    }
    let Ok((_, m)) = load_env(app) else {
        return e;
    };
    let Some(env) = m.env.get(&app.env) else {
        return e;
    };
    let host = env.host.as_deref().unwrap_or_default();
    let vps = env
        .resource
        .as_ref()
        .filter(|r| !r.id.is_empty())
        .map_or_else(String::new, |r| {
            t!("worker_remote.unreached.which", id = r.id)
        });
    CliError::new(
        Code::Network,
        t!("worker_remote.unreached.message", host, vps),
    )
    .hint(unreached_hint(env, &[], &app.scope()))
}

/// The way out when the server cannot be reached: `--forget`, with
/// `--release-server` whenever anything charged by the hour is on record,
/// so that following it never forgets what is still charged beyond the
/// lines the operator asked to forget (`forgotten`), which it repeats.
pub(super) fn unreached_hint(env: &Env, forgotten: &[Line], scope: &str) -> String {
    let charged = ends_server(env) || env.lines.iter().any(|l| l.hourly);
    let mut command = if charged {
        "--release-server --forget".to_owned()
    } else {
        "--forget".to_owned()
    };
    for line in forgotten {
        command.push_str(" --forget-line ");
        command.push_str(&line.id);
    }
    let command = format!("erpc worker delete {command}{scope}");
    let mut hint = if charged {
        t!("worker_remote.unreached.charged", command)
    } else {
        t!("worker_remote.unreached.plain", command)
    };
    if env.backup.is_some() {
        hint.push_str(&t!(
            "worker_remote.unreached.backup",
            command = format!("erpc worker backup off{scope}")
        ));
    }
    hint
}
