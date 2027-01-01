// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Context, Decision, Keypair, Kind, OpRunner, Operation, Profile, SEAL_SERVICE, SecretRef, Store,
    Zeroizing, create_item_in, evaluate, is_key_account, item, json, keeps_field_id, one_tagged,
    op, op_in, read_key_in, reference, seal_account, seal_tag,
};

/// Refuses the 1Password item `id` in `vault` unless it keeps the field
/// id [`SEAL_SERVICE`] ([`keeps_field_id`]).
pub(super) fn field_kept(runner: &impl OpRunner, vault: &str, id: &str) -> Result<(), String> {
    let got = op_in(
        runner,
        &["item", "get", id, "--vault", vault, "--format", "json"],
        None,
        &t!("worker_secrets.doing.check_seal"),
    )?;
    if keeps_field_id(&got, SEAL_SERVICE) {
        Ok(())
    } else {
        Err(t!(
            "worker_secrets.seal_field_moved",
            reference = format!("op://{vault}/{id}"),
            field = SEAL_SERVICE
        ))
    }
}

/// The sealing key kept for `tag` in `store`, with its reference, when one
/// is there: a key kept before this machine's record of it was written,
/// taken up again rather than made twice. In 1Password, found by the item's
/// tag for the account; two such items are refused, not chosen between.
pub(crate) fn seal_key_there(
    store: &Store,
    tag: &str,
) -> Result<Option<(SecretRef, Zeroizing<String>)>, String> {
    let account = seal_account(tag);
    let raw = match store {
        Store::OnePassword { vault } => {
            match seal_item_there(&crate::node::common::op_runner()?, vault, tag)? {
                None => return Ok(None),
                Some(raw) => raw,
            }
        }
        Store::Keychain => {
            if item::read(SEAL_SERVICE, &account)?.is_none() {
                return Ok(None);
            }
            format!("keychain:{SEAL_SERVICE}/{account}")
        }
        Store::Keystore { .. } => {
            if !crate::worker::keystore::has(SEAL_SERVICE, &account)? {
                return Ok(None);
            }
            format!("keystore:{SEAL_SERVICE}/{account}")
        }
    };
    let made = reference(&raw)?;
    let key = read_seal_key(&made)?;
    Ok(Some((made, key)))
}

/// The reference to the sealing key kept for `tag` in the 1Password vault
/// `vault`, through `runner`, when an item tagged for the account is there:
/// two such items are refused, and so is one that does not keep the field
/// id [`SEAL_SERVICE`], so one refused when it was made is not taken up
/// later either.
pub(super) fn seal_item_there(
    runner: &impl OpRunner,
    vault: &str,
    tag: &str,
) -> Result<Option<String>, String> {
    let listed = op_in(
        runner,
        &[
            "item",
            "list",
            "--vault",
            vault,
            "--tags",
            &seal_tag(tag),
            "--format",
            "json",
        ],
        None,
        &t!("worker_secrets.doing.find_seal"),
    )?;
    let Some(id) = one_tagged(&listed, &seal_tag(tag))? else {
        return Ok(None);
    };
    field_kept(runner, vault, &id)?;
    Ok(Some(format!("op://{vault}/{id}/{SEAL_SERVICE}")))
}

/// Keeps `key` in a new item of the 1Password vault `vault`, through
/// `runner`, tagged for the account `tag` stands for, in the field
/// [`SEAL_SERVICE`]; refused when the item made does not keep that field
/// id. Returns the reference.
pub(super) fn put_seal_item(
    runner: &impl OpRunner,
    vault: &str,
    tag: &str,
    key: &str,
) -> Result<String, String> {
    let mut fields = Zeroizing::new(format!(
        "[{{\"id\":\"{SEAL_SERVICE}\",\"label\":\"{SEAL_SERVICE}\",\"type\":\"CONCEALED\",\"value\":\""
    ));
    fields.push_str(key);
    fields.push_str("\"}]");
    let head = json!({
        "title": format!("erpc worker sealing key {tag}"),
        "category": "API_CREDENTIAL",
        "tags": ["erpc", "erpc/worker/seal", seal_tag(tag)],
    });
    let id = create_item_in(
        runner,
        vault,
        &head,
        &fields,
        &t!("worker_secrets.doing.keep_seal"),
    )?;
    // The field is named by the id erpc gave it: an item that does not keep
    // that id could be read as a setting by another.
    field_kept(runner, vault, &id)?;
    Ok(format!("op://{vault}/{id}/{SEAL_SERVICE}"))
}

/// Keeps `key`, this machine's sealing key for the ERPC account `tag`
/// stands for (its 32 bytes as unpadded base64url), in `store`, and returns
/// its reference after reading it back. In the keystore it is filed as a
/// sealing key, which opens as nothing else; in 1Password, in the field
/// [`SEAL_SERVICE`] of an item tagged for the account. Nothing kept there
/// already is written over: [`seal_key_there`] is asked first.
pub(crate) fn put_seal_key(store: &Store, tag: &str, key: &str) -> Result<SecretRef, String> {
    let account = seal_account(tag);
    let made = match store {
        Store::OnePassword { vault } => reference(&put_seal_item(
            &crate::node::common::op_runner()?,
            vault,
            tag,
            key,
        )?)?,
        Store::Keychain => {
            if item::read(SEAL_SERVICE, &account)?.is_some() {
                return Err(t!(
                    "worker_secrets.seal_exists",
                    reference = format!("keychain:{SEAL_SERVICE}/{account}")
                ));
            }
            item::write(SEAL_SERVICE, &account, key)?;
            reference(&format!("keychain:{SEAL_SERVICE}/{account}"))?
        }
        Store::Keystore { by_default } => {
            if crate::worker::keystore::has(SEAL_SERVICE, &account)? {
                return Err(t!(
                    "worker_secrets.seal_exists",
                    reference = format!("keystore:{SEAL_SERVICE}/{account}")
                ));
            }
            crate::worker::keystore::write(SEAL_SERVICE, &account, Kind::Seal, key, *by_default)?;
            reference(&format!("keystore:{SEAL_SERVICE}/{account}"))?
        }
    };
    if *read_seal_key(&made)? != *key {
        return Err(t!("worker_secrets.seal_not_read_back", reference = made));
    }
    Ok(made)
}

/// This machine's sealing key, as kept at `reference`, which must be a
/// place a sealing key is kept ([`SecretRef::is_seal_entry`]): no other
/// reference is read as one. In the keystore it is read as a sealing key,
/// so an entry of another kind is not taken for one.
pub(crate) fn read_seal_key(reference: &SecretRef) -> Result<Zeroizing<String>, String> {
    if !reference.is_seal_entry() {
        return Err(t!("worker_secrets.not_a_seal_place", reference));
    }
    read_as(reference, Kind::Seal)
}

/// The secret a reference points at: a `[secrets]` setting, or a URL
/// `bench` was given by reference. Never a trading key: an entry filed as
/// one (an account ending in `.wallet`) is refused by its name, and a
/// keystore entry written as one by what is sealed in it. A key is read
/// by [`read_key`].
pub(crate) fn read(reference: &SecretRef) -> Result<Zeroizing<String>, String> {
    if reference.is_key_entry() {
        return Err(t!("worker_secrets.key_not_a_setting", reference));
    }
    // A machine's sealing key: filed under its own service, or, in
    // 1Password, the item this machine recorded it in.
    if reference.is_seal_entry() || crate::worker::seal_keys::holds_a_seal_key(reference) {
        return Err(t!("worker_secrets.seal_not_a_setting", reference));
    }
    read_as(reference, Kind::Secret)
}

/// The value a reference points at, read as a `kind`. The keystore holds
/// the kind of each entry and opens it as no other; 1Password and the
/// keychain do not know one.
pub(super) fn read_as(reference: &SecretRef, kind: Kind) -> Result<Zeroizing<String>, String> {
    match reference {
        SecretRef::OnePassword(r) => op(
            &["read", "--no-newline", &r.to_string()],
            None,
            &t!("worker_secrets.doing.read", reference = r),
        ),
        SecretRef::Keychain { service, account } => item::read(service, account)?
            .ok_or_else(|| t!("worker_secrets.nothing_kept", reference)),
        SecretRef::Keystore { service, account } => {
            crate::worker::keystore::read(service, account, kind)?
                .ok_or_else(|| t!("worker_secrets.nothing_kept", reference))
        }
    }
}

/// What became of a value whose reference left erpc.toml.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fate {
    /// It stays where it is kept: erpc deletes nothing from 1Password or
    /// the keychain.
    Kept,
    /// Its keystore entry was removed.
    Deleted,
    /// This machine's keystore had no such entry.
    Absent,
    /// It stays in the keystore: this setting of the app names it too.
    Shared(String),
    /// It stays in the keystore: it is a trading key's entry.
    Key,
    /// It stays where it is: it is a machine's sealing key.
    Seal,
    /// Its keystore entry could not be removed, for this reason.
    NotDeleted(String),
}

/// Removes the value `reference` names once `m`'s `[secrets]` no longer
/// has `name`, when it is a keystore entry nothing else in `m` names. A
/// trading key's entry is never removed by erpc, whatever names it: the
/// wallet's own, and any entry filed as one, `<app>.wallet` in any case
/// (`<app>.WALLET` is the same file where case is ignored).
pub(crate) fn forget(
    m: &erpc_worker::manifest::Manifest,
    name: &str,
    reference: &SecretRef,
) -> Fate {
    let SecretRef::Keystore { service, account } = reference else {
        return Fate::Kept;
    };
    if m.wallet.as_ref().is_some_and(|w| w.source == *reference) {
        return Fate::Shared("wallet.source".to_owned());
    }
    if is_key_account(account) {
        return Fate::Key;
    }
    if reference.is_seal_entry() {
        return Fate::Seal;
    }
    if let Some((other, _)) = m
        .secrets
        .iter()
        .find(|(other, r)| other.as_str() != name && *r == reference)
    {
        return Fate::Shared(format!("secrets.{other}"));
    }
    match crate::worker::keystore::remove(service, account) {
        Ok(true) => Fate::Deleted,
        Ok(false) => Fate::Absent,
        Err(e) => Fate::NotDeleted(e),
    }
}

/// Where this process runs, as the secret gate reads it.
pub(crate) fn context() -> Context {
    Context::from_env(
        crate::account::session::has_terminal(),
        false,
        std::env::vars(),
    )
}

/// Whether the secret gate lets a process in `context` read a trading key:
/// a person's wallet that erpc ai may not ask for. Where the key is kept
/// is no part of the question.
pub(crate) fn gate(context: Context) -> Result<(), String> {
    match evaluate(
        Profile::HumanWallet { allow_ai: false },
        Operation::Resolve,
        &context,
    ) {
        Decision::Allow(_) => Ok(()),
        Decision::Deny(why) => Err(t!("worker_secrets.gate_denied", why)),
    }
}

/// Whether the secret gate lets this process read a trading key. Asked
/// before anything slow, so a refusal does not come at the end of a build.
pub(crate) fn may_read_key() -> Result<(), String> {
    gate(context())
}

/// The trading key a reference points at, checked against `pubkey` when
/// erpc.toml states one. Asks the secret gate first.
pub(crate) fn read_key(reference: &SecretRef, pubkey: Option<&str>) -> Result<Keypair, String> {
    read_key_in(context(), reference, pubkey)
}
