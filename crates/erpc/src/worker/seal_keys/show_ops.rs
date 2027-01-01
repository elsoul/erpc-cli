// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::list_ops::{computed, may_be_this_machines};
use super::{
    AccountCode, CliError, Keeper, Path, Record, SealAccount, SealKey, SealKeyStatus, SecretKey,
    Trusted, USER_ID_MAX, Value, WorkerError, account_error, failed, halves, json, kept, recorded,
    vault_of, write, write_held,
};

/// Whether `id` is in the form the account gives its ids in.
pub(super) fn is_public_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// Whether `print` is a fingerprint in its form: `SHA256:` and 43
/// characters of unpadded standard base64.
pub(super) fn is_fingerprint(print: &str) -> bool {
    print.strip_prefix("SHA256:").is_some_and(|b64| {
        b64.len() == 43
            && b64
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// Whether the account's `key` is this machine's: the same fingerprint,
/// and the same bytes unless it is revoked (a revoked key's are not said).
pub(super) fn is_ours(key: &SealKey, record: &Record) -> bool {
    key.fingerprint == record.fingerprint
        && match &key.public_key {
            Some(k) => *k == record.public_key,
            None => key.status == SealKeyStatus::Revoked,
        }
}

/// This machine's key for the account `tag` stands for: as recorded and
/// read back, or, with none recorded, taken up again from its store or
/// made and kept, and recorded, under the record's lock. Says in `notes`
/// what the person should know.
pub(super) fn this_machines(
    keeper: &mut impl Keeper,
    path: &Path,
    tag: &str,
    notes: &mut Vec<String>,
) -> Result<(Record, Option<String>), CliError> {
    if let Some(record) = recorded(path, tag).map_err(failed)? {
        let kept = keeper.read(&record.kept).map_err(failed)?;
        let (public_key, print) = halves(&kept).map_err(failed)?;
        if public_key != record.public_key || print != record.fingerprint {
            return Err(
                failed(t!("worker_seal_keys.kept_differs", reference = record.kept)).hint(t!(
                    "worker_seal_keys.kept_differs_hint",
                    path = path.display()
                )),
            );
        }
        if keeper.asked() {
            notes.push(t!(
                "worker_seal_keys.store_ignored",
                reference = record.kept
            ));
        }
        let shared = vault_of(&record.kept);
        if let Some(vault) = &shared {
            notes.push(t!("worker_seal_keys.shared_vault", vault));
        }
        return Ok((record, shared));
    }
    erpc_core::private_file::locked(path, || {
        // Another run may have kept and recorded one meanwhile.
        if let Some(record) = recorded(path, tag)? {
            let shared = vault_of(&record.kept);
            return Ok((record, shared));
        }
        keeper.ready()?;
        let (reference, text) = if let Some(found) = keeper.there(tag)? {
            found
        } else {
            let key = SecretKey::generate().map_err(|e| e.to_string())?;
            let text = key.to_text();
            (keeper.keep(tag, &text)?, text)
        };
        let (public_key, fingerprint) = halves(&text)?;
        let record = Record {
            kept: reference,
            public_key,
            fingerprint,
            seal_key_id: None,
            user_id: None,
        };
        write_held(path, tag, &record)?;
        Ok((record, keeper.shared()))
    })
    .map_err(failed)
    .inspect(|(_, shared)| {
        if let Some(vault) = shared {
            notes.push(t!("worker_seal_keys.shared_vault", vault));
        }
    })
}

/// Registers `record`'s key in the account, and records the account's id
/// of it, once the answer is checked to be this machine's key and in its
/// form. Whether this register made it.
pub(super) async fn register(
    api: &impl SealAccount,
    path: &Path,
    tag: &str,
    mut record: Record,
) -> Result<(Record, SealKey, bool), CliError> {
    let answered = api
        .register(&record.public_key)
        .await
        .map_err(|e| match &e {
            WorkerError::Refused(r) if r.code == Some(AccountCode::LimitExceeded) => {
                failed(t!("worker_seal_keys.too_many")).hint(t!("worker_seal_keys.too_many_hint"))
            }
            _ => account_error(&e),
        })?;
    let key = answered.record.key;
    let user_id = answered.record.user_id;
    if !is_ours(&key, &record) {
        return Err(failed(t!(
            "worker_seal_keys.answer_differs",
            fingerprint = record.fingerprint
        )));
    }
    if !is_public_id(&key.id) || !(1..=USER_ID_MAX).contains(&user_id) {
        return Err(failed(t!("worker_seal_keys.answer_unreadable")));
    }
    record.seal_key_id = Some(key.id.clone());
    record.user_id = Some(user_id);
    write(path, tag, &record).map_err(failed)?;
    Ok((record, key, answered.created))
}

/// What a key's status calls for, in a line.
pub(super) fn status_said(status: &SealKeyStatus) -> String {
    match status {
        SealKeyStatus::Pending => t!("worker_seal_keys.pending"),
        SealKeyStatus::Approved => t!("worker_seal_keys.approved"),
        SealKeyStatus::Revoked => t!("worker_seal_keys.revoked"),
        other => t!(
            "worker_seal_keys.other_status",
            status = kept::shown(other.as_str())
        ),
    }
}

/// `erpc worker seal show`, through `api` and `keeper`: this machine's
/// key, kept and registered first when it is not yet, and what the account
/// says of it.
pub(crate) async fn show_with(
    api: &impl SealAccount,
    keeper: &mut impl Keeper,
    path: &Path,
    tag: &str,
) -> Result<(Value, String), CliError> {
    let mut notes = Vec::new();
    let (record, shared) = this_machines(keeper, path, tag, &mut notes)?;
    let (record, key, now) = match record.seal_key_id.clone() {
        None => register(api, path, tag, record).await?,
        Some(id) => {
            let keys = api.seal_keys().await.map_err(|e| account_error(&e))?;
            let Some(key) = keys.into_iter().find(|k| k.id == id) else {
                return Err(failed(t!("worker_seal_keys.not_listed", id)).hint(t!(
                    "worker_seal_keys.not_listed_hint",
                    path = path.display()
                )));
            };
            if !is_ours(&key, &record) {
                return Err(failed(t!(
                    "worker_seal_keys.answer_differs",
                    fingerprint = record.fingerprint
                )));
            }
            (record, key, false)
        }
    };
    let id = key.id.as_str();
    let mut text = vec![
        t!(
            "worker_seal_keys.this_machine",
            fingerprint = record.fingerprint
        ),
        t!(
            "worker_seal_keys.as_listed",
            id,
            status = status_said(&key.status)
        ),
        t!("worker_seal_keys.kept_at", reference = record.kept),
    ];
    if now {
        text.push(t!("worker_seal_keys.registered_now"));
    }
    for note in notes {
        text.push(format!("note: {note}"));
    }
    match key.status {
        SealKeyStatus::Pending => text.push(format!(
            "hint: {}",
            t!(
                "worker_seal_keys.approve_hint",
                fingerprint = record.fingerprint
            )
        )),
        SealKeyStatus::Revoked => {
            text.push(format!("warning: {}", t!("worker_seal_keys.revoked_note")));
        }
        _ => {}
    }
    let answer = json!({
        "fingerprint": record.fingerprint,
        "public_key": record.public_key,
        "id": key.id,
        "status": kept::shown(key.status.as_str()),
        "kept": record.kept,
        "registered_now": now,
        "shared_vault": shared,
    });
    Ok((answer, text.join("\n")))
}

/// How a key of the account's list is marked.
pub(super) struct Marked {
    /// What the row says after it.
    pub(super) marks: String,
    /// It may be this machine's own key ([`may_be_this_machines`]).
    pub(super) this: bool,
    /// It is listed under this machine's id with other bytes.
    pub(super) other_bytes: bool,
    /// It is trusted here: by its bytes, or, revoked with none, by its id
    /// or fingerprint.
    pub(super) trusts: bool,
}

/// How `k` is marked, by this machine's record `ours` and the keys
/// `trusted_here` (`by_bytes` whether its bytes are among them). This
/// machine's id listed with other bytes is not its key: said so, never
/// marked as this machine's. A key listed as revoked gives no bytes: it is
/// matched to what is trusted here by its id or fingerprint.
pub(super) fn marked(
    k: &SealKey,
    ours: Option<&Record>,
    trusted_here: &[Trusted],
    by_bytes: bool,
) -> Marked {
    let other_bytes = ours.is_some_and(|r| {
        r.seal_key_id.as_deref() == Some(k.id.as_str())
            && computed(k).is_some_and(|(pk, _)| pk != r.public_key)
    });
    let this = !other_bytes && may_be_this_machines(k, ours);
    let revoked_here = k.status == SealKeyStatus::Revoked
        && k.public_key.is_none()
        && trusted_here
            .iter()
            .any(|t| t.id == k.id || t.fingerprint == k.fingerprint);
    let marks = if other_bytes {
        t!("worker_seal_keys.row_this_id_other_bytes")
    } else if this {
        t!("worker_seal_keys.row_this")
    } else if by_bytes {
        t!("worker_seal_keys.row_trusted")
    } else if revoked_here {
        t!("worker_seal_keys.row_revoked_trusted")
    } else {
        String::new()
    };
    Marked {
        marks,
        this,
        other_bytes,
        trusts: by_bytes || revoked_here,
    }
}
