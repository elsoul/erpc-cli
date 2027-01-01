// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::list_ops::{
    Asking, Trusting, by_print, computed, fingerprint_given, id_listed_twice, may_be_this_machines,
    may_trust, trusting,
};
use super::show_ops::{is_fingerprint, is_public_id, status_said};
use super::{
    CliError, Code, Path, SealAccount, SealKey, SealKeyStatus, Trusted, Value, WorkerError,
    account_error, change_trusted, failed, json, kept, recorded, trusted,
};

/// `erpc worker seal trust <FINGERPRINT>`, through `api`: another
/// machine's key, found in the account by the fingerprint this machine
/// computes from the key's bytes, trusted here after a yes at a terminal.
/// Never with `--yes`, never under `--json`, never by an AI tool, and never
/// from what the account says of the key's approval. What is trusted is
/// the key's bytes: decided again under the record's lock when it is
/// written.
pub(crate) async fn trust_with(
    api: &impl SealAccount,
    path: &Path,
    tag: &str,
    input: &str,
    asking: &Asking,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(Value, String), CliError> {
    let Some(print) = fingerprint_given(input) else {
        return Err(CliError::new(
            Code::Usage,
            t!(
                "worker_seal_keys.not_a_fingerprint",
                given = kept::shown(input)
            ),
        ));
    };
    may_trust(asking)?;
    let keys = api.seal_keys().await.map_err(|e| account_error(&e))?;
    let (key, public_key) = by_print(&keys, &print)?;
    let label = key.label.as_deref().map(kept::shown);
    let said = |already: bool, own: bool| {
        json!({
            "trusted": true,
            "id": key.id,
            "fingerprint": print,
            "label": label,
            "status": kept::shown(key.status.as_str()),
            "already": already,
            "this_machine": own,
        })
    };
    let ours = recorded(path, tag).map_err(failed)?;
    if ours.as_ref().is_some_and(|r| r.public_key == public_key) {
        return Ok((
            said(true, true),
            t!("worker_seal_keys.trust_own", fingerprint = print),
        ));
    }
    // This machine's own id with other bytes is no key to trust.
    if ours.is_some_and(|r| r.seal_key_id.as_deref() == Some(key.id.as_str())) {
        return Err(failed(t!(
            "worker_seal_keys.answer_differs",
            fingerprint = print
        )));
    }
    let differs = |was: String| {
        failed(t!(
            "worker_seal_keys.trusted_differs",
            id = key.id,
            fingerprint = was
        ))
    };
    match trusting(&trusted(path, tag).map_err(failed)?, &key.id, &public_key) {
        Trusting::Already => {
            return Ok((
                said(true, false),
                t!("worker_seal_keys.trusted_already", fingerprint = print),
            ));
        }
        Trusting::Differs(was) => return Err(differs(was)),
        Trusting::New => {}
    }
    let question = t!(
        "worker_seal_keys.trust_question",
        fingerprint = print,
        id = key.id,
        label = label.as_deref().unwrap_or("-"),
        status = status_said(&key.status)
    );
    if !confirm(&question).map_err(failed)? {
        return Err(CliError::new(
            Code::Declined,
            t!("worker_seal_keys.not_trusted"),
        ));
    }
    let entry = Trusted {
        id: key.id.clone(),
        public_key: public_key.clone(),
        fingerprint: print.clone(),
        label: label.clone(),
    };
    // Decided again under the lock: another run may have trusted these
    // bytes, or this id with other bytes, while the person was asked.
    let outcome = change_trusted(path, tag, |list| {
        let outcome = trusting(list, &entry.id, &entry.public_key);
        if matches!(outcome, Trusting::New) {
            list.push(entry);
        }
        Ok(outcome)
    })
    .map_err(failed)?;
    match outcome {
        Trusting::Already => Ok((
            said(true, false),
            t!("worker_seal_keys.trusted_already", fingerprint = print),
        )),
        Trusting::Differs(was) => Err(differs(was)),
        Trusting::New => Ok((
            said(false, false),
            t!("worker_seal_keys.trusted_now", fingerprint = print),
        )),
    }
}

/// Whether `input` names the key with `id` and fingerprint `print`: its id,
/// or its fingerprint (the prefix may be left out).
pub(super) fn names(input: &str, id: &str, print: &str) -> bool {
    let input = input.trim();
    input == id || fingerprint_given(input).is_some_and(|p| p == print)
}

/// Drops from `list` every key that is any of `gone` by id, fingerprint or
/// bytes: one key the account listed under two ids goes with either.
pub(super) fn drop_all(list: &mut Vec<Trusted>, gone: &[(String, Option<String>, String)]) {
    list.retain(|t| {
        !gone.iter().any(|(id, public_key, print)| {
            t.id == *id
                || t.fingerprint == *print
                || public_key.as_deref() == Some(t.public_key.as_str())
        })
    });
}

/// `erpc worker seal untrust <KEY>`: another machine's key is no longer
/// trusted here, by its fingerprint or id, under any id it is trusted by.
/// Only this machine's record changes.
pub(crate) fn untrust_with(
    path: &Path,
    tag: &str,
    input: &str,
) -> Result<(Value, String), CliError> {
    let here = trusted(path, tag).map_err(failed)?;
    let gone: Vec<(String, Option<String>, String)> = here
        .iter()
        .filter(|t| names(input, &t.id, &t.fingerprint))
        .map(|t| {
            (
                t.id.clone(),
                Some(t.public_key.clone()),
                t.fingerprint.clone(),
            )
        })
        .collect();
    let Some((_, _, print)) = gone.first().cloned() else {
        return Err(failed(t!(
            "worker_seal_keys.not_trusted_here",
            key = kept::shown(input)
        ))
        .hint(t!("worker_seal_keys.not_trusted_here_hint")));
    };
    change_trusted(path, tag, |list| {
        drop_all(list, &gone);
        Ok(())
    })
    .map_err(failed)?;
    Ok((
        json!({ "untrusted": true, "fingerprint": print }),
        t!("worker_seal_keys.untrusted", fingerprint = print),
    ))
}

/// The one key of `keys` that `input` names, by id or by fingerprint
/// (`print_of` gives a key's), with its id in its form.
pub(super) fn named_key<'k>(
    keys: &'k [SealKey],
    input: &str,
    print_of: impl Fn(&SealKey) -> String,
) -> Result<&'k SealKey, CliError> {
    let found: Vec<&SealKey> = keys
        .iter()
        .filter(|k| names(input, &k.id, &print_of(k)))
        .collect();
    match found.as_slice() {
        [one] if !is_public_id(&one.id) => Err(failed(t!("worker_seal_keys.answer_unreadable"))),
        [one] if id_listed_twice(keys, one) => Err(failed(t!(
            "worker_seal_keys.id_twice",
            id = kept::shown(&one.id)
        ))),
        [one] => Ok(one),
        [] => Err(failed(t!(
            "worker_seal_keys.no_such_key_named",
            key = kept::shown(input)
        ))
        .hint(t!("worker_seal_keys.no_such_key_hint"))),
        _ => Err(failed(t!(
            "worker_seal_keys.two_named",
            key = kept::shown(input)
        ))),
    }
}

/// `erpc worker seal revoke <KEY>`, through `api`: a key of the account,
/// by its id or fingerprint, revoked there for good after a yes (`--yes`,
/// or at a terminal); what was sealed to it goes with it. No longer trusted
/// here either, under any id, once the account says it is revoked.
pub(crate) async fn revoke_with(
    api: &impl SealAccount,
    path: &Path,
    tag: &str,
    input: &str,
    asking: &Asking,
    confirm: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<(Value, String), CliError> {
    let keys = api.seal_keys().await.map_err(|e| account_error(&e))?;
    let print_of = |k: &SealKey| computed(k).map_or_else(|| k.fingerprint.clone(), |(_, p)| p);
    let key = named_key(&keys, input, print_of)?;
    let print = print_of(key);
    let print = if is_fingerprint(&print) {
        print
    } else {
        kept::shown(&print)
    };
    let gone = vec![(
        key.id.clone(),
        computed(key).map(|(pk, _)| pk),
        print.clone(),
    )];
    let forget_here = || {
        change_trusted(path, tag, |list| {
            drop_all(list, &gone);
            Ok(())
        })
        .map_err(failed)
    };
    let own = may_be_this_machines(key, recorded(path, tag).map_err(failed)?.as_ref());
    if key.status == SealKeyStatus::Revoked {
        forget_here()?;
        return Ok((
            json!({ "revoked": true, "id": key.id, "fingerprint": print, "already": true, "this_machine": own }),
            t!("worker_seal_keys.revoked_already", fingerprint = print),
        ));
    }
    let label = key.label.as_deref().map(kept::shown);
    let mut question = t!(
        "worker_seal_keys.revoke_question",
        fingerprint = print,
        id = key.id,
        label = label.as_deref().unwrap_or("-")
    );
    if own {
        question = format!("{question} {}", t!("worker_seal_keys.revoke_own_note"));
    }
    if asking.yes {
        if own && !asking.json {
            crate::node::common::Say { quiet: false }.line(&format!(
                "warning: {}",
                t!("worker_seal_keys.revoke_own_note")
            ));
        }
    } else {
        if asking.json || !asking.terminal {
            return Err(CliError::new(
                Code::NeedsTerminal,
                t!("worker_seal_keys.revoke_needs_yes", fingerprint = print),
            )
            .hint(t!("worker_seal_keys.revoke_needs_yes_hint")));
        }
        if !confirm(&question).map_err(failed)? {
            return Err(CliError::new(
                Code::Declined,
                t!("worker_seal_keys.not_revoked"),
            ));
        }
    }
    let answered = api.revoke(&key.id).await.map_err(|e| {
        let said = account_error(&e);
        if answer_lost(&e) {
            said.hint(t!("worker_seal_keys.revoke_lost_hint"))
        } else {
            said
        }
    })?;
    if answered.key.id != key.id || answered.key.status != SealKeyStatus::Revoked {
        return Err(failed(t!(
            "worker_seal_keys.revoke_unconfirmed",
            fingerprint = print
        ))
        .hint(t!("worker_seal_keys.revoke_unconfirmed_hint")));
    }
    forget_here()?;
    let mut text = vec![t!("worker_seal_keys.revoked_now", fingerprint = print)];
    if own {
        text.push(format!("warning: {}", t!("worker_seal_keys.revoked_note")));
    }
    Ok((
        json!({ "revoked": true, "id": key.id, "fingerprint": print, "already": false, "this_machine": own }),
        text.join("\n"),
    ))
}

/// Whether `e` may follow a request the account carried out: its answer
/// lost on the way, unreadable, or a failure on the account's side. A
/// request refused as such, or never sent, is not.
pub(super) fn answer_lost(e: &WorkerError) -> bool {
    match e {
        WorkerError::Refused(r) => r.status >= 500,
        WorkerError::Api(erpc_api::ApiError::Status(status)) => *status >= 500,
        WorkerError::Api(erpc_api::ApiError::Http(_) | erpc_api::ApiError::Malformed(_)) => true,
        _ => false,
    }
}
