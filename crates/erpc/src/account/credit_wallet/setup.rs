// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Why no new wallet may be made, if one is set up. Either setting means a
/// wallet was set up, perhaps half way: its key may hold funds, so it is
/// never pointed away from.
pub(super) fn existing() -> Option<String> {
    if let Some(existing) = setting("credit_wallet_address") {
        return Some(format!(
            "a wallet is set up already ({existing}); erpc does not replace one"
        ));
    }
    setting("credit_wallet").map(|_| {
        "a wallet's key is set up already (credit_wallet) but not its address; erpc does not \
         replace one. Set its address with `erpc config set credit_wallet_address 0x…`"
            .to_owned()
    })
}

/// Makes a new wallet in `vault`, stores its key there, and points the
/// config at it. Refuses when a wallet is configured already, when one erpc
/// made is in 1Password already (it is the one to use: [`adopt`]), when the
/// vault holds an item of the same title, or under a service account.
pub(crate) fn create(vault: &str, allow_ai: bool) -> Result<Address, String> {
    if let Some(why) = existing() {
        return Err(why);
    }
    if std::env::var_os("OP_SERVICE_ACCOUNT_TOKEN").is_some() {
        return Err(
            "a person's wallet is not made through a 1Password service account; sign in to 1Password as yourself"
                .to_owned(),
        );
    }
    // An id or a name; never one that reads as an option to `op`.
    if vault.is_empty()
        || vault.starts_with('-')
        || !vault
            .chars()
            .all(|c| c.is_alphanumeric() || " -_".contains(c))
    {
        return Err("the vault is its 1Password id or its name".to_owned());
    }
    let runner = crate::node::common::op_runner()?;
    // One wallet per person: a second would split their EURC.
    if let Some(found) = find(&runner)? {
        return Err(format!(
            "an ERPC wallet is in 1Password already ({}, vault {}); erpc sets that one up \
             rather than make another",
            found.address, found.vault
        ));
    }
    let (reference, address) = store(&runner, vault)?;
    point_config(&reference, address, allow_ai)?;
    Ok(address)
}

pub(super) fn run<R: OpRunner>(
    runner: &R,
    args: &[&str],
    stdin: Option<&str>,
    what: &str,
) -> Result<String, String> {
    let out = runner
        .run(args, stdin)
        .map_err(|e| format!("1Password could not {what}: {e}"))?;
    if out.success {
        Ok(out.stdout)
    } else {
        Err(format!("1Password could not {what}"))
    }
}

/// The id of `vault`, named by its id or its name: the reference the
/// config keeps names vaults by id only, so this is settled before
/// anything is stored.
pub(super) fn vault_id<R: OpRunner>(runner: &R, vault: &str) -> Result<String, String> {
    let got = run(
        runner,
        &["vault", "get", vault, "--format", "json"],
        None,
        &format!("find the vault {vault:?}"),
    )?;
    let got: Value =
        serde_json::from_str(&got).map_err(|_| "1Password's vault details were unreadable")?;
    let id = got["id"].as_str().unwrap_or_default();
    if id.len() == 26
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        Ok(id.to_owned())
    } else {
        Err(format!(
            "1Password gave no usable id for the vault {vault:?}"
        ))
    }
}

/// Makes the key, stores it in `vault` (an id or a name) as a new item,
/// and reads it back; returns the item's reference and the address.
pub(super) fn store<R: OpRunner>(runner: &R, vault: &str) -> Result<(String, Address), String> {
    let vault = vault_id(runner, vault)?;
    let vault = vault.as_str();
    let listed = run(
        runner,
        &["item", "list", "--vault", vault, "--format", "json"],
        None,
        "list the vault",
    )?;
    let listed: Vec<Value> =
        serde_json::from_str(&listed).map_err(|_| "1Password's listing was unreadable")?;
    if let Some(item) = listed.iter().find(|i| i["title"] == ITEM_TITLE) {
        let id = item["id"].as_str().unwrap_or_default();
        return Err(format!(
            "the vault already has an item \"{ITEM_TITLE}\" (op://{vault}/{id}/private_key), \
             perhaps from an earlier try. To use it: `erpc config set credit_wallet \
             op://{vault}/{id}/private_key` and `erpc config set credit_wallet_address` with its \
             address field. Or remove it from 1Password first, if it holds no funds"
        ));
    }
    let key = EvmKey::generate().map_err(|e| e.to_string())?;
    let address = key.address();
    let secret = key.secret_hex();
    // Built around the secret rather than through a serializer, so the one
    // copy of the template is the one that is wiped. Hex needs no escaping.
    let mut template = Zeroizing::new(String::new());
    let head =
        json!({ "title": ITEM_TITLE, "category": "API_CREDENTIAL", "tags": ["erpc", WALLET_TAG] })
            .to_string();
    template.push_str(head.trim_end_matches('}'));
    template.push_str(",\"fields\":[{\"id\":\"private_key\",\"label\":\"private_key\",\"type\":\"CONCEALED\",\"value\":\"");
    template.push_str(&secret);
    template.push_str("\"},");
    template.push_str(
        &json!({ "id": "address", "label": "address", "type": "STRING", "value": address.to_string() })
            .to_string(),
    );
    template.push_str("]}");
    drop(secret);
    let created = run(
        runner,
        &["item", "create", "-", "--vault", vault, "--format", "json"],
        Some(&template),
        "store the wallet",
    )?;
    drop(template);
    let created: Value =
        serde_json::from_str(&created).map_err(|_| "1Password's new item was unreadable")?;
    let id = created["id"]
        .as_str()
        .ok_or("1Password's new item has no id")?;
    let reference = format!("op://{vault}/{id}/private_key");
    // Read the key back before the config points at it. The item stays
    // either way: it is named, so a failure here is not a dead end.
    let kept = format!(
        "the item stays in 1Password as {reference} (address {address}); the config was not \
         changed. Check the item, then point the config at it with `erpc config set \
         credit_wallet {reference}` and `erpc config set credit_wallet_address {address}`"
    );
    let mut back = run(
        runner,
        &["read", "--no-newline", &reference],
        None,
        "read the wallet back",
    )
    .map_err(|e| format!("{e}; {kept}"))?;
    let same = EvmKey::from_hex(&back).map(|k| k.address() == address);
    back.zeroize();
    if same != Ok(true) {
        return Err(format!(
            "the key 1Password gave back is not the one stored; {kept}"
        ));
    }
    Ok((reference, address))
}

/// `erpc wallet create`: sets up the one wallet. The configured one stays;
/// else the one erpc made before, found in 1Password, is used; only when
/// there is none is a new one made, in `vault`.
pub(crate) fn create_command(json_out: bool, vault: Option<&str>, allow_ai: bool) -> Outcome {
    let said = |address: Address, how: &str, text: String| {
        if json_out {
            crate::print_json(
                &json!({ "address": address.to_string(), "wallet": how, "ai": allow_ai }),
            );
            Outcome::Done(String::new())
        } else {
            Outcome::Done(text)
        }
    };
    let ai_line = if allow_ai {
        "may ask to pay from it; every payment still asks you"
    } else {
        "may not use it (`erpc config set credit_wallet_ai on` allows it)"
    };
    if let (Some(_), Some(address)) = (setting("credit_wallet"), setting("credit_wallet_address"))
        && let Ok(address) = Address::parse(&address)
    {
        return said(
            address,
            "configured",
            format!("The credit wallet is set up already.\n  address  {address}"),
        );
    }
    if let Some(why) = existing() {
        return Outcome::Failed(why);
    }
    let found = match crate::node::common::op_runner().and_then(|runner| find(&runner)) {
        Ok(found) => found,
        Err(e) => return Outcome::Failed(e),
    };
    if let Some(found) = found {
        return match adopt(&found, allow_ai) {
            Ok(address) => said(
                address,
                "found",
                format!(
                    "Using the ERPC wallet already in 1Password (vault {}).\n  address  {address}\n  erpc ai  {ai_line}{}",
                    found.vault,
                    if found.others > 0 {
                        format!(
                            "\n  note     {} more ERPC wallet item(s) are in 1Password; this is the first one made",
                            found.others
                        )
                    } else {
                        String::new()
                    }
                ),
            ),
            Err(e) => Outcome::Failed(e),
        };
    }
    let Some(vault) = vault
        .map(ToOwned::to_owned)
        .or_else(|| setting("credential_vault"))
    else {
        return Outcome::Usage(
            "no ERPC wallet is in 1Password yet; say which vault to make it in: --vault <id or name> (a personal one, such as Private)".to_owned(),
        );
    };
    match create(&vault, allow_ai) {
        Ok(address) => said(
            address,
            "made",
            format!(
                "A new Base wallet is in 1Password (vault {vault}, item \"{ITEM_TITLE}\").\n  address  {address}\n  erpc ai  {ai_line}\nSend EURC on Base to that address; buying credit needs no ETH (ERPC pays the gas)."
            ),
        ),
        Err(e) => Outcome::Failed(e),
    }
}

/// `erpc wallet show`.
pub(crate) fn show_command(json_out: bool) -> Outcome {
    let address = setting("credit_wallet_address");
    let ai = setting("credit_wallet_ai").as_deref() == Some("on");
    if json_out {
        crate::print_json(
            &json!({ "address": address, "ai": ai, "configured": setting("credit_wallet").is_some() }),
        );
        return Outcome::Done(String::new());
    }
    match address {
        Some(address) => Outcome::Done(format!(
            "credit wallet  {address} (Base)\nerpc ai        {}",
            if ai {
                "may ask to pay from it"
            } else {
                "may not use it"
            }
        )),
        None => Outcome::Done(
            "No credit wallet is set up: `erpc wallet create` makes one in 1Password.".to_owned(),
        ),
    }
}
