// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Keypair, Kind, OpRunner, SERVICE, SecretRef, Store, Value, Zeroizing, is_key_account, item,
    json, read, read_as,
};

/// The first half of [`ready_for`], for a deploy that reads neither the
/// key nor a secret (`--prepare`): that each entry `m` names in the
/// keystore is here and was kept as what it is named as. The keystore is
/// not opened, so nothing is asked and a locked keystore is no obstacle:
/// the deploy that hands the key over opens it. Whether `m` names any.
pub(crate) fn kept_for(m: &erpc_worker::manifest::Manifest) -> Result<bool, String> {
    let mut any = false;
    let named = m
        .secrets
        .values()
        .map(|reference| (reference, Kind::Secret))
        .chain(m.wallet.iter().map(|w| (&w.source, Kind::Key)));
    for (reference, kind) in named {
        if let SecretRef::Keystore { service, account } = reference {
            if !crate::worker::keystore::kept_as(service, account, kind)? {
                return Err(t!("worker_secrets.nothing_kept", reference));
            }
            any = true;
        }
    }
    Ok(any)
}

/// Runs `op`, and returns its standard output when it succeeds. A spinner
/// turns while it waits on the 1Password app.
pub(super) fn op(
    args: &[&str],
    stdin: Option<&str>,
    doing: &str,
) -> Result<Zeroizing<String>, String> {
    op_in(&crate::node::common::op_runner()?, args, stdin, doing)
}

/// [`op`] through `runner`.
pub(super) fn op_in(
    runner: &impl OpRunner,
    args: &[&str],
    stdin: Option<&str>,
    doing: &str,
) -> Result<Zeroizing<String>, String> {
    let spinner = crate::node::common::op_waiting(doing);
    let out = runner.run(args, stdin).map_err(|e| e.to_string());
    if let Some(spinner) = spinner {
        spinner.done();
    }
    let out = out?;
    if out.success {
        Ok(Zeroizing::new(out.stdout))
    } else {
        let no_reason = t!("worker_secrets.no_reason");
        Err(t!(
            "worker_secrets.op_failed",
            doing,
            why = crate::node::common::op_why(&out.stderr, &no_reason)
        ))
    }
}

/// Makes a 1Password item from `head` (its title, category and tags) and
/// `fields`, the JSON of its fields with the secret already in it, and
/// returns its id.
pub(super) fn create_item(
    vault: &str,
    head: &Value,
    fields: &str,
    doing: &str,
) -> Result<String, String> {
    create_item_in(
        &crate::node::common::op_runner()?,
        vault,
        head,
        fields,
        doing,
    )
}

/// What `op item create` answers, read for its id only: the answer may
/// carry the secret, which no other copy is made of.
#[derive(serde::Deserialize)]
pub(super) struct Created {
    pub(super) id: Option<String>,
}

/// [`create_item`] through `runner`.
pub(super) fn create_item_in(
    runner: &impl OpRunner,
    vault: &str,
    head: &Value,
    fields: &str,
    doing: &str,
) -> Result<String, String> {
    // Built around the fields rather than through a serializer, so the one
    // copy of the secret in the template is the one that is wiped.
    let mut template = Zeroizing::new(String::new());
    template.push_str(head.to_string().trim_end_matches('}'));
    template.push_str(",\"fields\":");
    template.push_str(fields);
    template.push('}');
    let created = op_in(
        runner,
        &["item", "create", "-", "--vault", vault, "--format", "json"],
        Some(&template),
        doing,
    )?;
    let created: Created =
        serde_json::from_str(&created).map_err(|_| t!("worker_secrets.answer_not_json"))?;
    created.id.ok_or_else(|| t!("worker_secrets.no_id"))
}

pub(super) fn head(app: &str, what: &str) -> Value {
    json!({
        "title": format!("erpc worker {app} {what}"),
        "category": "API_CREDENTIAL",
        "tags": ["erpc", format!("erpc/worker/{app}")],
    })
}

pub(super) fn reference(raw: &str) -> Result<SecretRef, String> {
    SecretRef::parse(raw).map_err(|e| t!("worker_secrets.no_reference", error = e))
}

/// Whether `store` may keep a setting of app `app` called `name`. Asked
/// before the value is, so a refusal does not cost it.
///
/// The keychain and the keystore file a setting as `<app>.<NAME>` and the
/// trading key as `<app>.wallet`. A setting called `WALLET`, in any case,
/// would be the key's entry wherever names are compared without case (the
/// default file systems of macOS and Windows, a keychain that folds case),
/// and keeping it would write over the key. 1Password files by item id.
pub(crate) fn may_keep(store: &Store, app: &str, name: &str) -> Result<(), String> {
    match store {
        Store::Keychain | Store::Keystore { .. } if is_key_account(&format!("{app}.{name}")) => {
            Err(t!("worker_secrets.name_is_wallet", name, app))
        }
        Store::OnePassword { .. } | Store::Keychain | Store::Keystore { .. } => Ok(()),
    }
}

/// Keeps `secret` as app `app`'s `name`, and returns its reference, after
/// reading it back.
pub(crate) fn put(
    store: &Store,
    app: &str,
    name: &str,
    secret: &Zeroizing<String>,
) -> Result<SecretRef, String> {
    may_keep(store, app, name)?;
    let made = match store {
        Store::OnePassword { vault } => {
            let value =
                Zeroizing::new(serde_json::to_string(secret.as_str()).map_err(|e| e.to_string())?);
            let mut fields = Zeroizing::new(String::from(
                "[{\"id\":\"credential\",\"label\":\"credential\",\"type\":\"CONCEALED\",\"value\":",
            ));
            fields.push_str(&value);
            fields.push_str("}]");
            let id = create_item(
                vault,
                &head(app, name),
                &fields,
                &t!("worker_secrets.doing.keep_secret"),
            )?;
            reference(&format!("op://{vault}/{id}/credential"))?
        }
        Store::Keychain => {
            let account = format!("{app}.{name}");
            item::write(SERVICE, &account, secret)?;
            reference(&format!("keychain:{SERVICE}/{account}"))?
        }
        Store::Keystore { by_default } => {
            let account = format!("{app}.{name}");
            crate::worker::keystore::write(SERVICE, &account, Kind::Secret, secret, *by_default)?;
            reference(&format!("keystore:{SERVICE}/{account}"))?
        }
    };
    if read(&made)?.as_str() != secret.as_str() {
        return Err(t!("worker_secrets.not_read_back", reference = made));
    }
    Ok(made)
}

/// Keeps `keypair` as app `app`'s trading key, and returns its reference,
/// after reading it back.
pub(crate) fn put_key(store: &Store, app: &str, keypair: &Keypair) -> Result<SecretRef, String> {
    let pubkey = keypair.pubkey();
    let made = match store {
        Store::OnePassword { vault } => {
            let mut fields = Zeroizing::new(String::from(
                "[{\"id\":\"keypair\",\"label\":\"keypair\",\"type\":\"CONCEALED\",\"value\":\"",
            ));
            fields.push_str(&keypair.to_json());
            fields.push_str("\"},");
            fields.push_str(
                &json!({ "id": "pubkey", "label": "pubkey", "type": "STRING", "value": pubkey })
                    .to_string(),
            );
            fields.push(']');
            let id = create_item(
                vault,
                &head(app, "wallet"),
                &fields,
                &t!("worker_secrets.doing.keep_key"),
            )?;
            reference(&format!("op://{vault}/{id}/keypair"))?
        }
        Store::Keychain => {
            let account = format!("{app}.wallet");
            if item::read(SERVICE, &account)?.is_some() {
                return Err(t!(
                    "worker_secrets.key_exists",
                    app,
                    service = SERVICE,
                    account
                ));
            }
            item::write(SERVICE, &account, &keypair.to_json())?;
            reference(&format!("keychain:{SERVICE}/{account}"))?
        }
        Store::Keystore { by_default } => {
            let account = format!("{app}.wallet");
            // A key that is there may be a funded wallet's only copy: it
            // is never written over, and said before anything is asked.
            if crate::worker::keystore::has(SERVICE, &account)? {
                return Err(t!(
                    "worker_secrets.keystore_key_exists",
                    app,
                    reference = format!("keystore:{SERVICE}/{account}"),
                    file =
                        crate::cli::ui::tidy(&crate::worker::keystore::file_of(SERVICE, &account)?)
                ));
            }
            crate::worker::keystore::write(
                SERVICE,
                &account,
                Kind::Key,
                &keypair.to_json(),
                *by_default,
            )?;
            reference(&format!("keystore:{SERVICE}/{account}"))?
        }
    };
    // Read as the key it is, and not past the gate: this is what was
    // written a moment ago, from a key this process holds already.
    let back = Keypair::parse_json(&read_as(&made, Kind::Key)?).map_err(|e| e.to_string())?;
    if back.pubkey() != pubkey {
        return Err(t!("worker_secrets.key_not_read_back", reference = made));
    }
    Ok(made)
}

/// The entry this machine's sealing key for the ERPC account `tag` stands
/// for is kept in, in the keychain and the keystore.
pub(crate) fn seal_account(tag: &str) -> String {
    format!("{tag}.seal")
}

/// The 1Password tag this machine's sealing key items carry, per account.
pub(super) fn seal_tag(tag: &str) -> String {
    format!("erpc/worker/seal/{tag}")
}

/// The one item of `listed`, the JSON `op item list` answers, that carries
/// the tag `tag` itself: some `op` versions list items whose tag only
/// begins with it. None when no item does; two are refused, not chosen
/// between.
pub(super) fn one_tagged(listed: &str, tag: &str) -> Result<Option<String>, String> {
    let items: Vec<Value> =
        serde_json::from_str(listed).map_err(|_| t!("worker_secrets.answer_not_json"))?;
    // An item listed with no tags cannot be told apart: refused, not
    // passed over, so a second key is never made beside one.
    if items.iter().any(|i| !i["tags"].is_array()) {
        return Err(t!("worker_secrets.seal_untagged"));
    }
    let tagged: Vec<&Value> = items
        .iter()
        .filter(|i| {
            i["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|t| t.as_str() == Some(tag)))
        })
        .collect();
    // A tagged item with no id in its form is one this machine cannot
    // read: refused, so a second key is never made beside it.
    let ids: Vec<&str> = tagged.iter().filter_map(|i| i["id"].as_str()).collect();
    if ids.len() != tagged.len() {
        return Err(t!("worker_secrets.answer_not_json"));
    }
    match ids.as_slice() {
        [] => Ok(None),
        [id] => Ok(Some((*id).to_owned())),
        _ => Err(t!("worker_secrets.seal_twice", tag)),
    }
}

/// Whether the item `got`, as `op item get` answers it, keeps the field id
/// `field`: a reference to the sealing key names that id, and what refuses
/// such a reference as a setting reads it.
pub(super) fn keeps_field_id(got: &str, field: &str) -> bool {
    // Read for the fields' ids only: the answer may carry the concealed
    // value, which no other copy is made of.
    #[derive(serde::Deserialize)]
    struct Item {
        fields: Vec<Field>,
    }
    #[derive(serde::Deserialize)]
    struct Field {
        id: Option<String>,
    }
    serde_json::from_str::<Item>(got)
        .is_ok_and(|item| item.fields.iter().any(|f| f.id.as_deref() == Some(field)))
}
