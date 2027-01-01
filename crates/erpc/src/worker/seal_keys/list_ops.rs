// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::show_ops::{Marked, is_fingerprint, is_public_id, marked, status_said};
use super::{
    CliError, Code, Record, SealAccount, SealKey, SealKeyStatus, Trusted, Value, account_error,
    failed, fingerprint, json, kept, public_key_text,
};

/// `erpc worker seal list`, through `api`: the account's sealing keys, this
/// machine's marked. What the account says is printed as text.
pub(crate) async fn list_with(
    api: &impl SealAccount,
    ours: Option<&Record>,
    trusted_here: &[Trusted],
) -> Result<(Value, String), CliError> {
    let keys = api.seal_keys().await.map_err(|e| account_error(&e))?;
    // Trust is of a key's bytes, under whatever id the account lists them.
    let trusted = |k: &SealKey| {
        computed(k).is_some_and(|(pk, _)| trusted_here.iter().any(|t| t.public_key == pk))
    };
    // Trusted here, and no longer listed by the account under any id.
    let unlisted: Vec<&Trusted> = trusted_here
        .iter()
        .filter(|t| {
            !keys.iter().any(|k| {
                computed(k).is_some_and(|(pk, _)| pk == t.public_key)
                    || (k.status == SealKeyStatus::Revoked
                        && k.public_key.is_none()
                        && (t.id == k.id || t.fingerprint == k.fingerprint))
            })
        })
        .collect();
    if keys.is_empty() && unlisted.is_empty() {
        return Ok((json!([]), t!("worker_seal_keys.none")));
    }
    let mut text = vec![t!("worker_seal_keys.list_title")];
    let mut answer = Vec::new();
    for k in &keys {
        let label = k.label.as_deref().map(kept::shown);
        let id = kept::shown(&k.id);
        let listed = if is_fingerprint(&k.fingerprint) {
            k.fingerprint.clone()
        } else {
            kept::shown(&k.fingerprint)
        };
        // The fingerprint shown is the one this machine computes from the
        // key's bytes; one the account lists otherwise is said beside it.
        let (print, differs) = match computed(k) {
            Some((_, print)) => {
                let differs = print != k.fingerprint;
                (print, differs)
            }
            None => (listed.clone(), false),
        };
        let Marked {
            mut marks,
            this,
            other_bytes,
            trusts,
        } = marked(k, ours, trusted_here, trusted(k));
        if differs {
            marks.push_str(&t!("worker_seal_keys.row_listed_otherwise", listed));
        }
        text.push(t!(
            "worker_seal_keys.row",
            fingerprint = print,
            id,
            status = status_said(&k.status),
            label = label.as_deref().unwrap_or("-"),
            this = marks
        ));
        answer.push(json!({
            "id": id,
            "fingerprint": print,
            "listed_fingerprint": listed,
            "label": label,
            "status": kept::shown(k.status.as_str()),
            "created_at": k.created_at.as_deref().map(kept::shown),
            "approved_at": k.approved_at.as_deref().map(kept::shown),
            "revoked_at": k.revoked_at.as_deref().map(kept::shown),
            "listed": true,
            "this_machine": this,
            "this_machines_id_other_bytes": other_bytes,
            "trusted_here": trusts,
        }));
    }
    for t in unlisted {
        let label = t.label.as_deref().map(kept::shown);
        text.push(t!(
            "worker_seal_keys.row_unlisted",
            fingerprint = t.fingerprint,
            id = kept::shown(&t.id),
            label = label.as_deref().unwrap_or("-")
        ));
        answer.push(json!({
            "id": kept::shown(&t.id),
            "fingerprint": t.fingerprint,
            "listed_fingerprint": null,
            "label": label,
            "status": null,
            "created_at": null,
            "approved_at": null,
            "revoked_at": null,
            "listed": false,
            "this_machine": false,
            "trusted_here": true,
        }));
    }
    Ok((Value::Array(answer), text.join("\n")))
}

/// `input` as a fingerprint in its form, `SHA256:` and 43 characters; the
/// prefix may be left out, and space around it is not counted, as the
/// dashboard takes one.
pub(super) fn fingerprint_given(input: &str) -> Option<String> {
    let input = input.trim();
    let print = if input.starts_with("SHA256:") {
        input.to_owned()
    } else {
        format!("SHA256:{input}")
    };
    is_fingerprint(&print).then_some(print)
}

/// The public key and the fingerprint this machine computes of the
/// account's `key`, from its bytes: none for a revoked key, whose bytes the
/// account no longer says, or bytes not in their form.
pub(super) fn computed(key: &SealKey) -> Option<(String, String)> {
    let text = key.public_key.as_deref()?;
    let bytes = crate::worker::seal::public_key(text).ok()?;
    Some((public_key_text(&bytes), fingerprint(&bytes)))
}

/// Whether `key` may be this machine's own, by `record`, for what is said
/// of it, never for what is trusted: its id is the one recorded, or its
/// bytes are this machine's (a key registered by a run whose answer was
/// lost has no id recorded), or, revoked with no bytes, its fingerprint is.
pub(super) fn may_be_this_machines(key: &SealKey, record: Option<&Record>) -> bool {
    record.is_some_and(|r| {
        r.seal_key_id.as_deref() == Some(key.id.as_str())
            || computed(key).is_some_and(|(pk, _)| pk == r.public_key)
            || (key.public_key.is_none() && key.fingerprint == r.fingerprint)
    })
}

/// Whether the account lists the id of `key` more than once in `keys`: a
/// listing this machine cannot act on by that id.
pub(super) fn id_listed_twice(keys: &[SealKey], key: &SealKey) -> bool {
    keys.iter().filter(|k| k.id == key.id).count() > 1
}

/// The account's key whose bytes have the fingerprint `print`, as this
/// machine computes it, with its public key: what the account says the
/// fingerprint is does not count. Refused: a key the account lists as
/// revoked, or in a state that is neither waiting nor approved, whatever
/// bytes it still gives; two keys with those bytes; an id not in its form
/// or listed twice; a key whose bytes have that fingerprint but that the
/// account lists with another; and a key listed with that fingerprint but
/// other bytes.
pub(super) fn by_print<'k>(
    keys: &'k [SealKey],
    print: &str,
) -> Result<(&'k SealKey, String), CliError> {
    let found: Vec<(&SealKey, String)> = keys
        .iter()
        .filter_map(|k| {
            computed(k)
                .filter(|(_, p)| p == print)
                .map(|(pk, _)| (k, pk))
        })
        .collect();
    match found.as_slice() {
        [(key, _)] if key.status == SealKeyStatus::Revoked => Err(failed(t!(
            "worker_seal_keys.trust_revoked",
            fingerprint = print
        ))),
        [(key, _)] if !matches!(key.status, SealKeyStatus::Pending | SealKeyStatus::Approved) => {
            Err(failed(t!(
                "worker_seal_keys.trust_not_usable",
                fingerprint = print,
                status = status_said(&key.status)
            )))
        }
        [(key, _)] if !is_public_id(&key.id) => {
            Err(failed(t!("worker_seal_keys.answer_unreadable")))
        }
        [(key, _)] if id_listed_twice(keys, key) => Err(failed(t!(
            "worker_seal_keys.id_twice",
            id = kept::shown(&key.id)
        ))),
        // What the dashboard shows must be what is trusted, and no other
        // row may claim the fingerprint for other bytes.
        [(key, public_key)]
            if key.fingerprint != print
                || keys.iter().any(|k| {
                    k.fingerprint == print
                        && computed(k).map(|(pk, _)| pk).as_ref() != Some(public_key)
                }) =>
        {
            Err(failed(t!(
                "worker_seal_keys.listing_differs",
                fingerprint = print
            )))
        }
        [(key, public_key)] => Ok((key, public_key.clone())),
        [] => match keys.iter().find(|k| k.fingerprint == print) {
            Some(k) if k.status == SealKeyStatus::Revoked => Err(failed(t!(
                "worker_seal_keys.trust_revoked",
                fingerprint = print
            ))),
            Some(_) => Err(failed(t!(
                "worker_seal_keys.listing_differs",
                fingerprint = print
            ))),
            None => Err(
                failed(t!("worker_seal_keys.no_such_key", fingerprint = print))
                    .hint(t!("worker_seal_keys.no_such_key_hint")),
            ),
        },
        _ => Err(failed(t!(
            "worker_seal_keys.two_with_print",
            fingerprint = print
        ))),
    }
}

/// Who asks for a change of what is trusted or revoked.
#[derive(Debug, Clone)]
pub(crate) struct Asking {
    /// `--yes`, where a command takes it.
    pub(crate) yes: bool,
    /// `--json`: nobody is asked.
    pub(crate) json: bool,
    /// A terminal to ask at.
    pub(crate) terminal: bool,
    /// What the secret gate says of this process: a person, not an AI tool.
    pub(crate) person: Result<(), String>,
}

/// Refuses trust with nobody there to give it: under `--json`, with no
/// terminal, or past a secret gate that does not take this process for a
/// person. Asked before anything is reached.
pub(super) fn may_trust(asking: &Asking) -> Result<(), CliError> {
    if asking.json || !asking.terminal {
        return Err(CliError::new(
            Code::NeedsTerminal,
            t!("worker_seal_keys.trust_needs_person"),
        )
        .hint(t!("worker_seal_keys.trust_needs_person_hint")));
    }
    if let Err(why) = &asking.person {
        return Err(failed(why.clone()));
    }
    Ok(())
}

/// What trusting `public_key` (id `id`) would do to `here`, the keys
/// trusted on this machine: nothing, for bytes trusted already under any
/// id; a refusal, for an id trusted with other bytes; else add it.
pub(super) enum Trusting {
    Already,
    Differs(String),
    New,
}

pub(super) fn trusting(here: &[Trusted], id: &str, public_key: &str) -> Trusting {
    if here.iter().any(|t| t.public_key == public_key) {
        return Trusting::Already;
    }
    match here.iter().find(|t| t.id == id) {
        Some(t) => Trusting::Differs(t.fingerprint.clone()),
        None => Trusting::New,
    }
}
