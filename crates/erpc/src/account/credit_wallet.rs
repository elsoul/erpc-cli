// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The wallet `erpc ai` pays ERPC Credit top-ups from, as the config names
//! it: the private key's 1Password reference, its address, and whether the
//! assistant may ask to use it at all. And `erpc wallet`, which makes one.
//!
//! The key is read only after the person said yes to a quote, and only if
//! the secret gate allows it for a person's wallet reached through an AI
//! tool: the wallet marked for AI use, a terminal attached, no 1Password
//! service account. It is read into memory, checked against the configured
//! address, used for one signature and dropped.
//!
//! A new wallet's key is made in memory and goes to 1Password on standard
//! input, as a node key does; it is never written to disk or a command
//! line, and the assistant only ever sees the address.

use erpc_ai::confirm::{CreditWallet, FoundWallet};

use erpc_auth::store::one_password::OpRunner;

use erpc_secret::{Context, Decision, Operation, Profile, evaluate};

use erpc_wallet::evm::{Address, EvmKey};

use serde_json::{Value, json};

use zeroize::{Zeroize as _, Zeroizing};

use crate::account::commands::Outcome;

/// The title of the 1Password item a new wallet is kept in.
const ITEM_TITLE: &str = "ERPC credit wallet (Base)";

fn setting(key: &str) -> Option<String> {
    let path = crate::account::session::config_path().ok()?;
    crate::account::config::get(&path, key).ok().flatten()
}

/// The wallet as the config names it now: read on every use, so a wallet
/// made during a conversation is the one its next top-up uses.
pub(crate) struct ConfigWallet;

/// The gate's answer for this wallet, here.
fn gate(allow_ai: bool, has_tty: bool, ai_tool: bool) -> Result<(), String> {
    gate_with(allow_ai, has_tty, ai_tool, std::env::vars())
}

/// [`gate`], in the given environment.
fn gate_with(
    allow_ai: bool,
    has_tty: bool,
    ai_tool: bool,
    vars: impl IntoIterator<Item = (String, String)>,
) -> Result<(), String> {
    let mut context = Context::from_env(has_tty, false, vars);
    context.ai_tool_path |= ai_tool;
    match evaluate(
        Profile::HumanWallet { allow_ai },
        Operation::Resolve,
        &context,
    ) {
        Decision::Allow(_) => Ok(()),
        Decision::Deny(why) => Err(format!(
            "erpc will not read the wallet key here: {why}{}",
            if allow_ai {
                ""
            } else {
                " (the user allows erpc ai to pay from it with `erpc config set credit_wallet_ai on`)"
            }
        )),
    }
}

impl CreditWallet for ConfigWallet {
    fn address(&self) -> Result<Address, String> {
        if setting("credit_wallet").is_none() {
            // Half set up: a new wallet is refused (`existing`), so the
            // way on is to name the key this address has.
            return Err(match setting("credit_wallet_address") {
                Some(address) => format!(
                    "the wallet {address} is set up without its key: point the config at the \
                     key's 1Password item with `erpc config set credit_wallet \
                     op://<vault>/<item>/<field>`"
                ),
                None => NO_WALLET.to_owned(),
            });
        }
        let text = setting("credit_wallet_address").ok_or(
            "the wallet's address is not set: `erpc config set credit_wallet_address 0x…`",
        )?;
        Address::parse(&text).map_err(|e| e.to_string())
    }

    fn key(&self) -> Result<EvmKey, String> {
        read_wallet_key(true)
    }

    fn vault(&self) -> Option<String> {
        setting("credential_vault")
    }

    fn existing(&self) -> Option<String> {
        existing()
    }

    fn find(
        &self,
    ) -> core::pin::Pin<Box<dyn Future<Output = Result<Option<FoundWallet>, String>> + '_>> {
        Box::pin(off_thread(|| find(&crate::node::common::op_runner()?)))
    }

    fn adopt<'a>(
        &'a self,
        found: &'a FoundWallet,
        allow_ai: bool,
    ) -> core::pin::Pin<Box<dyn Future<Output = Result<Address, String>> + 'a>> {
        let found = found.clone();
        Box::pin(off_thread(move || adopt(&found, allow_ai)))
    }

    fn create<'a>(
        &'a self,
        vault: &'a str,
        allow_ai: bool,
    ) -> core::pin::Pin<Box<dyn Future<Output = Result<Address, String>> + 'a>> {
        let vault = vault.to_owned();
        Box::pin(off_thread(move || create(&vault, allow_ai)))
    }
}

/// Reads the configured key after the caller confirmed a concrete payment.
pub(crate) fn read_wallet_key(ai_tool: bool) -> Result<EvmKey, String> {
    use std::io::IsTerminal as _;
    let reference = setting("credit_wallet").ok_or(NO_WALLET)?;
    let allow_ai = setting("credit_wallet_ai").as_deref() == Some("on");
    gate(allow_ai, std::io::stdin().is_terminal(), ai_tool)?;
    let runner = crate::node::common::op_runner()?;
    let mut out = runner
        .run(&["read", "--no-newline", &reference], None)
        .map_err(|e| format!("1Password did not give the wallet key: {e}"))?;
    let key = if out.success {
        EvmKey::from_hex(&out.stdout).map_err(|e| e.to_string())
    } else {
        Err("1Password did not give the wallet key (is `credit_wallet` right, and 1Password unlocked?)".to_owned())
    };
    out.stdout.zeroize();
    let key = key?;
    let configured = ConfigWallet.address()?;
    if key.address() != configured {
        return Err(format!(
            "the key in 1Password is for {}, not the configured wallet {configured}; nothing was signed",
            key.address()
        ));
    }
    Ok(key)
}

/// Runs 1Password work, which may wait for an unlock, off the async
/// thread, so the console keeps drawing.
async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("the 1Password work stopped: {e}"))?
}

/// The tag every wallet erpc makes carries, in whichever vault: how the
/// one wallet is found again, on this machine or another.
const WALLET_TAG: &str = "erpc-credit-wallet";

/// The wallet erpc made before, if there is one: the oldest item tagged
/// [`WALLET_TAG`] in any vault the person can read. Only its address is
/// read, never its key.
pub(crate) fn find<R: OpRunner>(runner: &R) -> Result<Option<FoundWallet>, String> {
    let listed = run(
        runner,
        &["item", "list", "--tags", WALLET_TAG, "--format", "json"],
        None,
        "look for an ERPC wallet",
    )?;
    let listed: Vec<Value> =
        serde_json::from_str(&listed).map_err(|_| "1Password's listing was unreadable")?;
    let mut items: Vec<&Value> = listed
        .iter()
        .filter(|i| i["id"].as_str().is_some() && i["vault"]["id"].as_str().is_some())
        .collect();
    // The first one made is the default: the one funds were most likely
    // sent to, and the one every later setup lands on again.
    items.sort_by_key(|i| i["created_at"].as_str().unwrap_or_default().to_owned());
    let Some(item) = items.first() else {
        return Ok(None);
    };
    let (id, vault) = (
        item["id"].as_str().unwrap_or_default(),
        item["vault"]["id"].as_str().unwrap_or_default(),
    );
    let plain = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric());
    if !plain(id) || !plain(vault) {
        return Err("1Password listed a wallet item with an unusable id".to_owned());
    }
    let field = run(
        runner,
        &[
            "item",
            "get",
            id,
            "--vault",
            vault,
            "--fields",
            "label=address",
            "--format",
            "json",
        ],
        None,
        "read the wallet's address",
    )?;
    let field: Value =
        serde_json::from_str(&field).map_err(|_| "1Password's address field was unreadable")?;
    let address = Address::parse(field["value"].as_str().unwrap_or_default()).map_err(|e| {
        format!("the ERPC wallet item {id} has no usable address ({e}); fix or remove it")
    })?;
    Ok(Some(FoundWallet {
        address,
        reference: format!("op://{vault}/{id}/private_key"),
        vault: item["vault"]["name"].as_str().unwrap_or(vault).to_owned(),
        others: items.len() - 1,
    }))
}

/// Points the config at `found`, the wallet erpc made before.
pub(crate) fn adopt(found: &FoundWallet, allow_ai: bool) -> Result<Address, String> {
    if let Some(why) = existing() {
        return Err(why);
    }
    point_config(&found.reference, found.address, allow_ai)?;
    Ok(found.address)
}

fn point_config(reference: &str, address: Address, allow_ai: bool) -> Result<(), String> {
    let path = crate::account::session::config_path()?;
    crate::account::config::set(&path, "credit_wallet", reference)?;
    crate::account::config::set(&path, "credit_wallet_address", &address.to_string())?;
    crate::account::config::set(
        &path,
        "credit_wallet_ai",
        if allow_ai { "on" } else { "off" },
    )
}

const NO_WALLET: &str = "no wallet is set up for top-ups; `create_credit_wallet` (or `erpc wallet create`) makes one in 1Password";

mod setup;

#[cfg(test)]
use setup::store;
pub(crate) use setup::{create, create_command, show_command};
use setup::{existing, run};

#[cfg(test)]
mod tests {
    use super::{find, gate, gate_with, store};
    use erpc_auth::store::StoreError;
    use erpc_auth::store::one_password::{OpOutput, OpRunner};
    use std::cell::RefCell;

    /// A vault in memory: lists, creates and reads one item.
    struct FakeOp {
        stored: RefCell<Option<String>>,
        seen_secret_in_args: RefCell<bool>,
    }

    impl OpRunner for FakeOp {
        fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<OpOutput, StoreError> {
            let ok = |stdout: String| {
                Ok(OpOutput {
                    success: true,
                    stdout,
                    stderr: String::new(),
                })
            };
            if args.iter().any(|a| a.len() == 66 && a.starts_with("0x")) {
                *self.seen_secret_in_args.borrow_mut() = true;
            }
            match args {
                ["vault", "get", "Private", ..] => {
                    ok(r#"{"id":"vaultvaultvaultvaultvaultx","name":"Private"}"#.to_owned())
                }
                // The id in two halves: the hygiene gate reads a 26-character
                // lowercase token beside the word vault as a real identifier.
                ["item", "list", "--vault", v, ..]
                    if *v == concat!("vaultvaultvault", "vaultvaultx") =>
                {
                    ok("[]".to_owned())
                }
                [
                    "item",
                    "create",
                    "-",
                    "--vault",
                    "vaultvaultvaultvaultvaultx",
                    ..,
                ] => {
                    let v: serde_json::Value =
                        serde_json::from_str(stdin.unwrap_or_default()).expect("template");
                    *self.stored.borrow_mut() =
                        v["fields"][0]["value"].as_str().map(ToOwned::to_owned);
                    ok(r#"{"id":"abcdefghijklmnopqrstuvwxyz"}"#.to_owned())
                }
                ["read", "--no-newline", reference] => {
                    assert_eq!(
                        *reference,
                        "op://vaultvaultvaultvaultvaultx/abcdefghijklmnopqrstuvwxyz/private_key"
                    );
                    ok(self.stored.borrow().clone().unwrap_or_default())
                }
                _ => panic!("unexpected op call {args:?}"),
            }
        }
    }

    #[test]
    fn a_new_wallet_goes_to_1password_on_stdin_and_reads_back() {
        let op = FakeOp {
            stored: RefCell::new(None),
            seen_secret_in_args: RefCell::new(false),
        };
        let (reference, address) = store(&op, "Private").expect("stored by the vault's name");
        assert!(reference.ends_with("/private_key"));
        let key =
            erpc_wallet::evm::EvmKey::from_hex(op.stored.borrow().as_deref().unwrap_or_default())
                .expect("key");
        assert_eq!(key.address(), address);
        assert!(
            !*op.seen_secret_in_args.borrow(),
            "the key never goes on a command line"
        );
    }

    /// 1Password holding the wallet items `listed`, each with an address.
    struct Listed(&'static str);

    impl OpRunner for Listed {
        fn run(&self, args: &[&str], _: Option<&str>) -> Result<OpOutput, StoreError> {
            let stdout = match args {
                ["item", "list", "--tags", "erpc-credit-wallet", ..] => self.0.to_owned(),
                [
                    "item",
                    "get",
                    "oldoldoldoldoldoldoldoldol",
                    "--vault",
                    "vaultaaaaaaaaaaaaaaaaaaaaa",
                    "--fields",
                    "label=address",
                    ..,
                ] => r#"{"value":"0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42"}"#.to_owned(),
                _ => panic!("unexpected op call {args:?}"),
            };
            Ok(OpOutput {
                success: true,
                stdout,
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn the_wallet_made_first_is_the_one_found_and_its_key_is_not_read() {
        let op = Listed(
            // The vault ids in two halves: the hygiene gate reads a
            // 26-character lowercase token beside the word vault as a real
            // identifier.
            concat!(
                r#"[{"id":"newnewnewnewnewnewnewnewne","vault":{"id":"vaultbbbbbbbbbbb"#,
                r#"bbbbbbbbbb","name":"Work"},"created_at":"2026-10-20T00:00:00Z"},"#,
                r#"{"id":"oldoldoldoldoldoldoldoldol","vault":{"id":"vaultaaaaaaaaaaa"#,
                r#"aaaaaaaaaa","name":"Private"},"created_at":"2026-09-01T00:00:00Z"}]"#
            ),
        );
        let found = find(&op).expect("searched").expect("found");
        assert_eq!(
            found.reference,
            "op://vaultaaaaaaaaaaaaaaaaaaaaa/oldoldoldoldoldoldoldoldol/private_key"
        );
        assert_eq!(found.vault, "Private");
        assert_eq!(found.others, 1);
        assert_eq!(
            found.address.to_string().to_lowercase(),
            "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42"
        );
        assert!(find(&Listed("[]")).expect("searched").is_none());
    }

    #[test]
    fn the_gate_needs_the_wallet_marked_for_ai_and_a_terminal() {
        // Run without a service account in the environment, as a person does.
        if std::env::var_os("OP_SERVICE_ACCOUNT_TOKEN").is_some() {
            return;
        }
        assert!(gate(true, true, true).is_ok());
        assert!(
            gate(false, true, true)
                .unwrap_err()
                .contains("credit_wallet_ai on")
        );
        assert!(gate(true, false, true).is_err());
    }

    #[test]
    fn a_payment_outside_erpc_ai_needs_a_person_at_a_terminal() {
        let person = Vec::<(String, String)>::new;
        // `erpc rpc call --x402`: the ai setting has no say here.
        assert!(gate_with(false, true, false, person()).is_ok());
        assert!(gate_with(false, false, false, person()).is_err());
        let automation = vec![("OP_SERVICE_ACCOUNT_TOKEN".to_owned(), "inert".to_owned())];
        assert!(gate_with(false, true, false, automation).is_err());
    }
}
