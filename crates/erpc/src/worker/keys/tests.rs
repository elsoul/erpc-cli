// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

/// A made-up 1Password vault id, of the shape a real one has.
const OP_VAULT: &str = "abcdefghijklmnopqrstuvwxyz";
use erpc_auth::store::keystore::Kind;
use erpc_chain_solana::identity::Keypair;

use serde_json::json;
use zeroize::Zeroizing;

use super::{read_key_file, wipe_file};
use crate::cli::error::CliError;
use crate::worker::secrets;
use crate::worker::vps::fake::Scripted;

/// An app directory with `manifest` as its erpc.toml.
fn app(tag: &str, manifest: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("erpc-w-plain-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("dir");
    std::fs::write(root.join("erpc.toml"), manifest).expect("toml");
    root
}

fn dir_of(root: &std::path::Path) -> crate::worker::Dir {
    crate::worker::Dir::at(root)
}

fn done(outcome: crate::account::commands::Outcome) -> String {
    match outcome {
        crate::account::commands::Outcome::Done(text) => text,
        other => panic!("not done: {:?}", other.error()),
    }
}

/// The key the scripted account gives, and the shared RPC takes.
const ACCOUNT_KEY: &str = "the-accounts-rpc-key";

/// What a test gives `secret put` in place of this machine, the person
/// at it and the account: the store, what the person types, and an
/// account whose user-api and RPC answer from a script. It keeps what
/// it was asked.
struct Given {
    store: Result<super::Store, String>,
    types: Option<&'static str>,
    account: Scripted,
    stores: std::cell::RefCell<Vec<(Option<super::StoreFlag>, Option<String>)>>,
    typed: std::cell::RefCell<Vec<String>>,
}

/// What a [`Given`] was asked: how many times for the store, the names
/// the person was asked to type a value for, how many times user-api
/// was read, and the keys the shared RPC was asked about.
#[derive(Debug, Default, PartialEq, Eq)]
struct Asked {
    stores: usize,
    typed: Vec<String>,
    account_reads: usize,
    keys_tried: Vec<String>,
}

impl Given {
    /// The thread's keystore, a person who types nothing, and an
    /// account with one key, which the shared RPC takes.
    fn keystore() -> Self {
        Self {
            store: Ok(super::Store::Keystore { by_default: false }),
            types: None,
            account: Scripted::account(&json!({ "apiKey": ACCOUNT_KEY })),
            stores: std::cell::RefCell::new(Vec::new()),
            typed: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn asked(&self) -> Asked {
        Asked {
            stores: self.stores.borrow().len(),
            typed: self.typed.borrow().clone(),
            account_reads: self.account.reads.get(),
            keys_tried: self.account.asked(),
        }
    }
}

impl super::Sources for Given {
    fn store(
        &self,
        flag: Option<super::StoreFlag>,
        vault: Option<&str>,
    ) -> Result<super::Store, String> {
        self.stores
            .borrow_mut()
            .push((flag, vault.map(ToOwned::to_owned)));
        self.store.clone()
    }

    fn typed(&self, name: &str) -> Result<Zeroizing<String>, CliError> {
        self.typed.borrow_mut().push(name.to_owned());
        self.types
            .map(|value| Zeroizing::new(value.to_owned()))
            .ok_or_else(|| super::failed("the test has nobody typing"))
    }

    fn account(&self) -> impl Future<Output = Result<super::Tried, CliError>> {
        crate::worker::vps::keys_tried(&self.account)
    }
}

/// What is kept under `reference`, read back from the store.
fn kept_at(reference: &erpc_worker::manifest::SecretRef) -> Zeroizing<String> {
    secrets::read(reference).expect("read back")
}

const PUT_KEPT_IN_KEYSTORE: &str = "kept in the encrypted keystore on this machine";

/// What is said of a value that is the account's primary key, and of
/// one that is another of its keys.
const FROM_THE_PRIMARY_KEY: &str = "Its value is the signed-in account's primary RPC API key, \
                                        read from the account and shown to nobody.";
const FROM_ANOTHER_KEY: &str = "Its value is one of the signed-in account's other RPC API \
                                    keys, not its primary one, read from the account and shown \
                                    to nobody.";

/// `erpc worker secret put ERPC_API_KEY --from-account` for the app at
/// `root`, with `--replace` or without.
async fn put_account(
    given: &Given,
    root: &std::path::Path,
    replace: bool,
) -> Result<super::PutSecret, CliError> {
    super::put_from(
        given,
        &dir_of(root),
        "ERPC_API_KEY",
        (None, None),
        replace,
        super::Value::Account,
    )
    .await
}

/// The same, where the command is to keep nothing: its error.
async fn not_kept(given: &Given, root: &std::path::Path, replace: bool) -> CliError {
    match put_account(given, root, replace).await {
        Ok(_) => panic!("unexpectedly kept"),
        Err(e) => e,
    }
}

/// An account with `keys`, the first its primary one, of which the
/// shared RPC makes `verdicts`: it takes a key that none is given for.
fn account_of(keys: &[&str], verdicts: &[(&'static str, crate::worker::vps::Verdict)]) -> Given {
    let mut account = Scripted::account(&json!({ "apiKey": keys[0], "activeApiKeys": keys }));
    for (key, verdict) in verdicts {
        account = account.with(key, *verdict);
    }
    Given {
        account,
        ..Given::keystore()
    }
}

#[tokio::test]
async fn a_generated_secret_is_64_hex_characters_shown_to_nobody_and_new_each_time() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _keystore = set_up(&desk);
    let root = app("put-generated", "name = \"bot\"\nchain = \"solana\"\n");
    let given = Given::keystore();
    let put = async |replace| {
        super::put_from(
            &given,
            &dir_of(&root),
            "API_TOKEN",
            (Some(super::StoreFlag::Keystore), None),
            replace,
            super::Value::Generated,
        )
        .await
        .expect("kept")
    };
    let first = put(false).await;
    let source = "keystore:erpc-worker/bot.API_TOKEN";
    assert_eq!(first.reference.to_string(), source);
    let value = kept_at(&first.reference);
    // 32 random bytes, as lowercase hexadecimal.
    assert_eq!(value.len(), 64, "64 characters");
    assert!(
        value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "lowercase hexadecimal"
    );
    let mut shown = vec![first.body().to_string()];
    assert_eq!(
        first.body(),
        json!({
            "name": "API_TOKEN", "source": source, "replaced": null,
            "from": "generated", "account_key": null,
        })
    );
    let said = first.text();
    assert_eq!(
        said,
        format!(
            "API_TOKEN ← {source}, {PUT_KEPT_IN_KEYSTORE}\nIts value was made here: 64 random \
                 hexadecimal characters, shown to nobody."
        )
    );
    shown.push(said);
    assert!(
        std::fs::read_to_string(root.join("erpc.toml"))
            .expect("toml")
            .contains(&format!("API_TOKEN = \"{source}\"")),
    );
    // Made again in its place: another value, of the same shape.
    let second = put(true).await;
    let again = kept_at(&second.reference);
    assert_eq!(again.len(), 64);
    assert_ne!(again.as_str(), value.as_str(), "a new value each time");
    assert_eq!(
        second.body(),
        json!({
            "name": "API_TOKEN", "source": source, "replaced": source,
            "from": "generated", "account_key": null,
        })
    );
    shown.push(second.body().to_string());
    shown.push(second.text());
    // Neither value is in anything the command says.
    for said in &shown {
        assert!(!said.contains(value.as_str()), "{said}");
        assert!(!said.contains(again.as_str()), "{said}");
    }
    // The store was chosen from the flags, and nothing else was asked:
    // nobody typed, and neither user-api nor the RPC was reached.
    assert_eq!(
        *given.stores.borrow(),
        vec![(Some(super::StoreFlag::Keystore), None); 2]
    );
    assert_eq!(
        given.asked(),
        Asked {
            stores: 2,
            ..Asked::default()
        }
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_secret_from_the_account_is_the_key_the_account_gives_shown_to_nobody() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    use crate::worker::vps::Verdict;
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _keystore = set_up(&desk);
    let root = app("put-account", "name = \"bot\"\nchain = \"solana\"\n");
    // An account whose primary key has run out, and whose second works.
    let given = Given {
        account: Scripted::account(&json!({
            "apiKey": "a-key-that-ended",
            "activeApiKeys": ["a-key-that-ended", ACCOUNT_KEY],
        }))
        .with("a-key-that-ended", Verdict::Refused),
        ..Given::keystore()
    };
    let Ok(kept) = put_account(&given, &root, false).await else {
        panic!("not kept");
    };
    let source = "keystore:erpc-worker/bot.ERPC_API_KEY";
    // Exactly the key the account gave, and the one the RPC takes:
    // not the account's primary one, which is said.
    assert_eq!(kept_at(&kept.reference).as_str(), ACCOUNT_KEY);
    let body = kept.body();
    assert_eq!(
        body,
        json!({
            "name": "ERPC_API_KEY", "source": source, "replaced": null,
            "from": "account", "account_key": "other",
        })
    );
    let said = kept.text();
    assert_eq!(
        said,
        format!("ERPC_API_KEY ← {source}, {PUT_KEPT_IN_KEYSTORE}\n{FROM_ANOTHER_KEY}")
    );
    for said in [said, body.to_string()] {
        assert!(!said.contains(ACCOUNT_KEY), "{said}");
        assert!(!said.contains("a-key-that-ended"), "{said}");
    }
    // The account was read once, and nobody was asked to type.
    assert_eq!(
        given.asked(),
        Asked {
            stores: 1,
            typed: Vec::new(),
            account_reads: 1,
            keys_tried: vec!["a-key-that-ended".to_owned(), ACCOUNT_KEY.to_owned()],
        }
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// `--from-account` keeps a key the shared RPC accepted, and says which
/// of the account's keys it is, in the text and as `account_key`.
#[tokio::test]
async fn a_key_kept_from_the_account_is_said_to_be_the_primary_one_or_another() {
    use crate::cli::i18n::speaking;
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    use crate::worker::vps::Verdict;
    use erpc_core::i18n::Lang;
    use futures_util::FutureExt as _;
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _keystore = set_up(&desk);
    let root = app("put-account-which", "name = \"bot\"\nchain = \"solana\"\n");
    let source = "keystore:erpc-worker/bot.ERPC_API_KEY";
    // The primary key accepted: kept, and no other is asked about.
    let primary = || account_of(&[ACCOUNT_KEY, "another-key"], &[]);
    // The primary key not to be asked about, and the second accepted:
    // the second is kept, though the first was not refused.
    let away = "not-to-be-asked-about";
    let other = || account_of(&[away, ACCOUNT_KEY], &[(away, Verdict::Unknown)]);
    for (given, which, sentence, tried) in [
        (
            primary(),
            "primary",
            FROM_THE_PRIMARY_KEY,
            vec![ACCOUNT_KEY],
        ),
        (other(), "other", FROM_ANOTHER_KEY, vec![away, ACCOUNT_KEY]),
    ] {
        // Each in place of what the round before kept (--replace).
        let Ok(kept) = put_account(&given, &root, true).await else {
            panic!("{which}: not kept");
        };
        assert_eq!(kept_at(&kept.reference).as_str(), ACCOUNT_KEY, "{which}");
        let body = kept.body();
        assert_eq!(body["from"], "account", "{which}");
        assert_eq!(body["account_key"], which);
        let said = kept.text();
        assert_eq!(
            said,
            format!("ERPC_API_KEY ← {source}, {PUT_KEPT_IN_KEYSTORE}\n{sentence}")
        );
        for said in [said, body.to_string()] {
            for key in [ACCOUNT_KEY, "another-key", away] {
                assert!(!said.contains(key), "{said}");
            }
        }
        assert_eq!(given.asked().keys_tried, tried, "{which}");
    }
    // Said in the language of the run, and the two apart.
    for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
        let said = |given: Given| {
            speaking(lang, || {
                let put = put_account(&given, &root, true).now_or_never();
                let Some(Ok(kept)) = put else {
                    panic!("{lang:?}: not kept");
                };
                kept.text()
            })
        };
        let (of_primary, of_other) = (said(primary()), said(other()));
        assert_ne!(of_primary, of_other, "{lang:?}");
        for (said, english) in [
            (&of_primary, FROM_THE_PRIMARY_KEY),
            (&of_other, FROM_ANOTHER_KEY),
        ] {
            assert_ne!(said.lines().last(), Some(english), "{lang:?}");
            assert!(!said.contains('{'), "{said}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// No key accepted, and one the shared RPC could not be asked about:
/// `--from-account` keeps nothing, and says to run it again.
#[tokio::test]
async fn an_account_the_shared_rpc_could_not_be_asked_about_keeps_nothing() {
    use crate::cli::error::Code;
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    use crate::worker::vps::Verdict;
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    let manifest = "name = \"bot\"\nchain = \"solana\"\n";
    let root = app("put-account-unasked", manifest);
    let scope = dir_of(&root).scope();
    let unasked = format!(
        "error: the shared RPC could not be asked about the account's API keys just now (it \
             took none, and for one at least it gave no answer, or one that says nothing of the \
             key), so nothing was kept\nhint: run the same command again in a while; or keep the \
             key you mean by hand with `erpc worker secret put ERPC_API_KEY{scope}`, typed unseen \
             or piped in"
    );
    // An account alone with its primary key; and one whose primary
    // key is refused beside another that could not be asked about.
    let (only, ended, second) = ("the-only-key", "a-key-that-ended", "the-second-key");
    for (keys, verdicts) in [
        (vec![only], vec![(only, Verdict::Unknown)]),
        (
            vec![ended, second],
            vec![(ended, Verdict::Refused), (second, Verdict::Unknown)],
        ),
    ] {
        let given = account_of(&keys, &verdicts);
        let e = not_kept(&given, &root, false).await;
        assert_eq!(e.text(), unasked);
        assert_eq!(e.code, Code::Failed);
        // No key is in what is said, and none was kept: no entry, and
        // erpc.toml as it was.
        let said = format!("{} {}", e.text(), e.json());
        for key in &keys {
            assert!(!said.contains(key), "{said}");
        }
        assert!(
            !keystore
                .entry_path("erpc-worker", "bot.ERPC_API_KEY")
                .expect("named")
                .exists()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("erpc.toml")).expect("toml"),
            manifest
        );
        // Every key was asked about, once, before it gave up.
        assert_eq!(given.asked().account_reads, 1);
        assert_eq!(given.asked().keys_tried, keys);
    }
    // The command the hint names is one erpc takes.
    let words = format!("erpc worker secret put ERPC_API_KEY{scope}");
    assert!(
        <crate::Cli as clap::Parser>::try_parse_from(words.split_whitespace()).is_ok(),
        "{words}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// `--from-account --replace` that keeps nothing leaves what was kept
/// before as it was, and the command its hint names carries
/// `--replace`: without, following the hint would be refused.
#[tokio::test]
async fn from_account_replace_that_keeps_nothing_leaves_the_old_value_and_hints_at_replace() {
    use crate::cli::i18n::speaking;
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    use crate::worker::vps::Verdict;
    use erpc_core::i18n::Lang;
    use futures_util::FutureExt as _;
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    let store = super::Store::Keystore { by_default: false };
    let before = Zeroizing::new("the-key-kept-before".to_owned());
    let reference = secrets::put(&store, "bot", "ERPC_API_KEY", &before).expect("kept");
    let manifest =
        format!("name = \"bot\"\nchain = \"solana\"\n[secrets]\nERPC_API_KEY = \"{reference}\"\n");
    let root = app("put-account-replace", &manifest);
    let file = keystore
        .entry_path("erpc-worker", "bot.ERPC_API_KEY")
        .expect("named");
    let sealed = std::fs::read(&file).expect("the entry");
    let command = format!(
        "erpc worker secret put ERPC_API_KEY --replace{}",
        dir_of(&root).scope()
    );
    let key = "the-accounts-key";
    for (verdict, message) in [
        (Verdict::Refused, "the shared RPC takes none of the account"),
        (Verdict::Unknown, "the shared RPC could not be asked about"),
    ] {
        let given = || account_of(&[key], &[(key, verdict)]);
        let e = not_kept(&given(), &root, true).await;
        assert!(e.message.starts_with(message), "{}", e.message);
        let hint = e.hint.clone().expect("a hint");
        assert!(hint.contains(&format!("`{command}`")), "{hint}");
        // The value kept before is as it was, and so is erpc.toml.
        assert_eq!(std::fs::read(&file).expect("the entry"), sealed);
        assert_eq!(kept_at(&reference).as_str(), before.as_str());
        assert_eq!(
            std::fs::read_to_string(root.join("erpc.toml")).expect("toml"),
            manifest
        );
        let said = format!("{} {}", e.text(), e.json());
        assert!(!said.contains(key), "{said}");
        assert!(!said.contains(before.as_str()), "{said}");
        // Said in the language of the run, with the same command.
        for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
            let there = speaking(lang, || not_kept(&given(), &root, true).now_or_never())
                .expect("the doubles answer at once");
            assert_ne!(there.message, e.message, "{lang:?}");
            assert_ne!(there.hint, e.hint, "{lang:?}");
            let said = there.text();
            assert!(said.contains(&format!("`{command}`")), "{said}");
            assert!(!said.contains('{'), "{said}");
        }
    }
    // The command the hint names is one erpc takes.
    assert!(
        <crate::Cli as clap::Parser>::try_parse_from(command.split_whitespace()).is_ok(),
        "{command}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Every key of the account refused from this machine: `--from-account`
/// keeps nothing, and says how the key is kept by hand.
#[tokio::test]
async fn an_account_whose_keys_this_machine_is_refused_with_keeps_nothing_and_names_the_way_out() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    use crate::worker::vps::Verdict;
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    let manifest = "name = \"bot\"\nchain = \"solana\"\n";
    let root = app("put-account-refused", manifest);
    let given = Given {
        account: Scripted::account(&json!({
            "apiKey": "for-the-server-only",
            "activeApiKeys": ["a-key-that-ended", "for-the-server-only"],
        }))
        .with("for-the-server-only", Verdict::Refused)
        .with("a-key-that-ended", Verdict::Refused),
        ..Given::keystore()
    };
    let e = super::put_from(
        &given,
        &dir_of(&root),
        "ERPC_API_KEY",
        (None, None),
        false,
        super::Value::Account,
    )
    .await
    .err()
    .expect("refused");
    let scope = dir_of(&root).scope();
    assert_eq!(
        e.text(),
        format!(
            "error: the shared RPC takes none of the account's API keys from this machine (2 \
                 tried)\nhint: the keys were tried from this machine, where a key limited to \
                 other addresses (the server's, say) is refused though it works from those: \
                 keep such a key by hand with `erpc worker secret put ERPC_API_KEY{scope}`, typed \
                 unseen or piped in; a key can also have an end date, and the account's RPC plan \
                 can have ended, which the ERPC dashboard shows"
        )
    );
    // The command the hint names is one erpc takes.
    let words = format!("erpc worker secret put ERPC_API_KEY{scope}");
    assert!(
        <crate::Cli as clap::Parser>::try_parse_from(words.split_whitespace()).is_ok(),
        "{words}"
    );
    // Neither key is in what is said, and neither was kept: no entry,
    // and erpc.toml as it was.
    let said = format!("{} {}", e.text(), e.json());
    for key in ["for-the-server-only", "a-key-that-ended"] {
        assert!(!said.contains(key), "{said}");
    }
    assert!(
        !keystore
            .entry_path("erpc-worker", "bot.ERPC_API_KEY")
            .expect("named")
            .exists()
    );
    assert_eq!(
        std::fs::read_to_string(root.join("erpc.toml")).expect("toml"),
        manifest
    );
    assert_eq!(given.asked().account_reads, 1);
    assert_eq!(
        given.asked().keys_tried,
        ["for-the-server-only", "a-key-that-ended"]
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_typed_secret_is_what_the_person_gave_asked_for_once() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _keystore = set_up(&desk);
    let root = app("put-typed", "name = \"bot\"\nchain = \"solana\"\n");
    let given = Given {
        types: Some("typed-by-the-person"),
        ..Given::keystore()
    };
    let kept = super::put_from(
        &given,
        &dir_of(&root),
        "X_TOKEN",
        (None, None),
        false,
        super::Value::Typed,
    )
    .await
    .expect("kept");
    let source = "keystore:erpc-worker/bot.X_TOKEN";
    assert_eq!(kept_at(&kept.reference).as_str(), "typed-by-the-person");
    let body = kept.body();
    assert_eq!(
        body,
        json!({
            "name": "X_TOKEN", "source": source, "replaced": null,
            "from": "typed", "account_key": null,
        })
    );
    // Nothing is said of where a typed value came from.
    let said = kept.text();
    assert_eq!(said, format!("X_TOKEN ← {source}, {PUT_KEPT_IN_KEYSTORE}"));
    for said in [said, body.to_string()] {
        assert!(!said.contains("typed-by-the-person"), "{said}");
    }
    assert_eq!(
        given.asked(),
        Asked {
            stores: 1,
            typed: vec!["X_TOKEN".to_owned()],
            ..Asked::default()
        }
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_name_set_already_is_refused_before_a_value_is_typed_made_or_read() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    let store = super::Store::Keystore { by_default: false };
    let first = Zeroizing::new("the-value-kept-first".to_owned());
    let reference = secrets::put(&store, "bot", "API_TOKEN", &first).expect("kept");
    let manifest =
        format!("name = \"bot\"\nchain = \"solana\"\n[secrets]\nAPI_TOKEN = \"{reference}\"\n");
    let root = app("put-already", &manifest);
    let file = keystore
        .entry_path("erpc-worker", "bot.API_TOKEN")
        .expect("named");
    let sealed = std::fs::read(&file).expect("the entry");
    for value in [
        super::Value::Typed,
        super::Value::Generated,
        super::Value::Account,
    ] {
        let given = Given {
            types: Some("another-value"),
            ..Given::keystore()
        };
        let e = super::put_from(
            &given,
            &dir_of(&root),
            "API_TOKEN",
            (None, None),
            false,
            value,
        )
        .await
        .err()
        .expect("refused");
        assert_eq!(
            e.text(),
            format!(
                "error: API_TOKEN is set already ({reference})\nhint: pass --replace to keep \
                     a new value in its place"
            ),
            "{value:?}"
        );
        // Refused before the store is chosen, a value typed or made,
        // or anything asked of the account: what was kept is as it was.
        assert_eq!(given.asked(), Asked::default(), "{value:?}");
        assert_eq!(std::fs::read(&file).expect("the entry"), sealed);
        assert_eq!(kept_at(&reference).as_str(), first.as_str());
        assert_eq!(
            std::fs::read_to_string(root.join("erpc.toml")).expect("toml"),
            manifest
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// What `secret put` says is chosen by `--json`: the JSON with it, the
/// text without.
#[test]
fn secret_put_says_json_under_json_and_text_otherwise() {
    use crate::account::commands::{Outcome, Said};
    use erpc_worker::manifest::SecretRef;
    crate::cli::ui::force_drawn(false);
    let kept = || super::PutSecret {
        name: "X_TOKEN".to_owned(),
        reference: SecretRef::parse("keychain:erpc-worker/bot.X_TOKEN").expect("a reference"),
        old: None,
        came: super::Came::Generated,
        store: super::Store::Keychain,
        cautions: crate::cli::ui::Report::new(),
    };
    let (body, text) = (kept().body(), kept().text());
    assert_eq!(body["from"], "generated");
    assert!(
        text.starts_with("X_TOKEN ← keychain:erpc-worker/bot.X_TOKEN, kept in "),
        "{text}"
    );
    assert_eq!(kept().said(true), Said::Json(body));
    assert_eq!(kept().said(false), Said::Text(text.clone()));
    // Text is handed on, to be printed where every outcome is.
    let Outcome::Done(handed_on) = Said::Text(text.clone()).done() else {
        panic!("not done");
    };
    assert_eq!(handed_on, text);
}

/// The store opens before a value is asked for: a keystore that does
/// not open costs nobody a value they typed.
#[tokio::test]
async fn a_value_is_not_asked_for_before_the_store_opens() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    let manifest = "name = \"bot\"\nchain = \"solana\"\n";
    let root = app("put-locked", manifest);
    let put = async |given: &Given, value| {
        super::put_from(given, &dir_of(&root), "X_TOKEN", (None, None), false, value).await
    };
    let typing = || Given {
        types: Some("typed-by-the-person"),
        ..Given::keystore()
    };
    // A keystore that is there (it holds another app's secret), locked,
    // with nobody at a terminal to open it.
    let store = super::Store::Keystore { by_default: false };
    let other = Zeroizing::new("kept-before".to_owned());
    secrets::put(&store, "other-app", "X_TOKEN", &other).expect("kept");
    desk.lock();
    desk.terminal.set(false);
    for value in [super::Value::Typed, super::Value::Generated] {
        let given = typing();
        let Err(e) = put(&given, value).await else {
            panic!("{value:?}: kept");
        };
        assert!(
            e.message.contains("`erpc worker secret unlock`"),
            "{value:?}: {}",
            e.message
        );
        // The store was chosen, and nobody was asked for a value.
        let chosen = Asked {
            stores: 1,
            ..Asked::default()
        };
        assert_eq!(given.asked(), chosen, "{value:?}");
        assert!(
            !keystore
                .entry_path("erpc-worker", "bot.X_TOKEN")
                .expect("named")
                .exists()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("erpc.toml")).expect("toml"),
            manifest
        );
    }
    // Once it opens, the value is asked for, and kept.
    desk.terminal.set(true);
    desk.will_type(&[PASSPHRASE]);
    let given = typing();
    let Ok(kept) = put(&given, super::Value::Typed).await else {
        panic!("not kept");
    };
    assert_eq!(kept_at(&kept.reference).as_str(), "typed-by-the-person");
    assert_eq!(given.asked().typed, ["X_TOKEN"]);
    let _ = std::fs::remove_dir_all(&root);
}

/// A generated value is random over its whole length: of sixteen made,
/// no position holds the same character in all.
///
/// A position holds one of 16 characters, so sixteen values that are
/// random agree at a given position once in 16^15 runs, and at any of
/// the 64 positions less often than once in 10^16 runs.
#[test]
fn a_generated_value_is_random_at_every_position() {
    let values: Vec<_> = (0..16)
        .map(|_| super::generate().expect("random"))
        .collect();
    for value in &values {
        assert_eq!(value.len(), 64);
    }
    for at in 0..64 {
        let first = values[0].as_bytes()[at];
        assert!(
            values.iter().any(|value| value.as_bytes()[at] != first),
            "position {at} holds the same character in all sixteen"
        );
    }
}

/// `--from-account` asks user-api for the account's keys and the
/// shared RPC about them, one request a key. None of it is sent for a
/// command that is going to be refused.
#[tokio::test]
async fn the_account_is_read_only_once_nothing_else_can_refuse_the_command() {
    use crate::cli::error::Code;
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _keystore = set_up(&desk);
    let store = super::Store::Keystore { by_default: false };
    let kept = Zeroizing::new("kept-before".to_owned());
    let set = secrets::put(&store, "bot", "SET_ALREADY", &kept).expect("kept");
    let root = app(
        "put-order",
        &format!(
            "name = \"bot\"\nchain = \"solana\"\n[vars]\nIN_VARS = \"plain\"\n\
                 [secrets]\nSET_ALREADY = \"{set}\"\n"
        ),
    );
    let put = async |given: &Given, dir: &std::path::Path, name: &str| {
        super::put_from(
            given,
            &dir_of(dir),
            name,
            (None, None),
            false,
            super::Value::Account,
        )
        .await
    };
    let refused = async |given: &Given, dir: &std::path::Path, name: &str| {
        let e = put(given, dir, name).await.err().expect("refused");
        // Not one request, to user-api or to the RPC.
        let asked = given.asked();
        assert_eq!(asked.account_reads, 0, "{name}: {}", e.text());
        assert!(asked.keys_tried.is_empty(), "{name}: {}", e.text());
        e
    };
    // A name that cannot be a setting's.
    let e = refused(&Given::keystore(), &root, "lower-case").await;
    assert_eq!(e.code, Code::Usage);
    assert!(e.message.starts_with("lower-case: "), "{}", e.message);
    // No erpc.toml where --dir says.
    let nowhere = root.join("no-app").join("erpc.toml");
    let e = refused(&Given::keystore(), &nowhere, "ERPC_API_KEY").await;
    assert!(e.message.contains("erpc.toml"), "{}", e.message);
    // A name [vars] has, and one set already, without --replace.
    let e = refused(&Given::keystore(), &root, "IN_VARS").await;
    assert!(
        e.message.starts_with("IN_VARS is in [vars]"),
        "{}",
        e.message
    );
    let e = refused(&Given::keystore(), &root, "SET_ALREADY").await;
    assert!(
        e.message.starts_with("SET_ALREADY is set already"),
        "{}",
        e.message
    );
    // A store that cannot be used as asked.
    let no_store = Given {
        store: Err("--vault is for --store 1password".to_owned()),
        ..Given::keystore()
    };
    let e = refused(&no_store, &root, "ERPC_API_KEY").await;
    assert_eq!(e.message, "--vault is for --store 1password");
    // A name the store cannot keep: it would be the trading key's entry.
    let e = refused(&Given::keystore(), &root, "WALLET").await;
    assert_eq!(e.code, Code::Usage);
    // The keystore locked, with nobody at a terminal to open it.
    desk.lock();
    desk.terminal.set(false);
    let e = refused(&Given::keystore(), &root, "ERPC_API_KEY").await;
    assert!(
        e.message.contains("`erpc worker secret unlock`"),
        "{}",
        e.message
    );
    // With all of that in order, the account is read, once.
    desk.terminal.set(true);
    desk.will_type(&[PASSPHRASE]);
    let given = Given::keystore();
    let put = put(&given, &root, "ERPC_API_KEY").await.expect("kept");
    assert_eq!(kept_at(&put.reference).as_str(), ACCOUNT_KEY);
    assert_eq!(
        given.asked(),
        Asked {
            stores: 1,
            typed: Vec::new(),
            account_reads: 1,
            keys_tried: vec![ACCOUNT_KEY.to_owned()],
        }
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn off_a_terminal_secret_list_and_rm_read_as_they_always_have() {
    crate::cli::ui::force_drawn(false);
    let root = app(
        "secrets",
        "name = \"bot\"\nchain = \"solana\"\n[run]\nrequires = [\"API_TOKEN\"]\n\
             [secrets]\nX_TOKEN = \"keychain:svc/acct\"\n",
    );
    assert_eq!(
        done(super::list(false, &dir_of(&root))),
        "X_TOKEN  keychain:svc/acct\nmissing: API_TOKEN (run.requires)"
    );
    assert_eq!(
        done(super::remove(false, &dir_of(&root), "X_TOKEN")),
        "X_TOKEN is no longer in erpc.toml. Its value is still kept at keychain:svc/acct; delete \
             it there if nothing else uses it."
    );
    let scope = dir_of(&root).scope();
    assert_eq!(
        done(super::list(false, &dir_of(&root))),
        format!(
            "No secrets yet; `erpc worker secret put <NAME>{scope}` keeps one.\n\
                 missing: API_TOKEN (run.requires)"
        )
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn off_a_terminal_a_kept_key_reads_as_it_always_has() {
    crate::cli::ui::force_drawn(false);
    let kept = super::Kept {
        app: "bot".into(),
        pubkey: "PK".into(),
        source: erpc_worker::manifest::SecretRef::parse("keychain:svc/acct").expect("ref"),
        store: super::Store::Keychain,
        warning: super::Report::new(),
    };
    let store = super::Store::Keychain.describe();
    let again = super::Kept {
        app: kept.app.clone(),
        pubkey: kept.pubkey.clone(),
        source: kept.source.clone(),
        store: super::Store::Keychain,
        warning: super::Report::new(),
    };
    assert_eq!(
        done(kept.report(false, "made", None)),
        format!(
            "Trading key made for bot: PK\nKept in {store} as keychain:svc/acct; erpc.toml's \
                 [wallet] names it.\nFund only what the bot needs: it is a hot wallet."
        )
    );
    // At a terminal, the same result is drawn.
    crate::cli::ui::force_drawn(true);
    let drawn = done(again.report(false, "made", None));
    let drawn = console::strip_ansi_codes(&drawn);
    assert!(
        drawn.starts_with("✅ Trading key made for bot: PK\n"),
        "{drawn}"
    );
    assert!(drawn.contains("🔥 Fund only what the bot needs"), "{drawn}");
    crate::cli::ui::force_drawn(false);
}

#[test]
fn a_key_kept_in_the_keystore_says_what_to_back_up() {
    use crate::worker::keystore::fake::{FakeDesk, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::nobody();
    let (_home, keystore) = set_up(&desk);
    let m = erpc_worker::manifest::Manifest::parse(&format!(
        "name = \"bot\"\nchain = \"solana\"\n\
             [env.prod]\ninventory = {{ vault = \"{OP_VAULT}\" }}\n"
    ))
    .expect("manifest");
    let store = super::Store::Keystore { by_default: true };
    let kept = super::Kept {
        app: "bot".into(),
        pubkey: "PK".into(),
        source: erpc_worker::manifest::SecretRef::parse("keystore:erpc-worker/bot.wallet")
            .expect("ref"),
        warning: super::key_cautions(&m, &store),
        store,
    };
    let place = crate::cli::ui::tidy(keystore.dir());
    assert_eq!(
        done(kept.report(false, "made", None)),
        format!(
            "Trading key made for bot: PK\nKept in the encrypted keystore on this machine as \
                 keystore:erpc-worker/bot.wallet; erpc.toml's [wallet] names it.\nFund only what \
                 the bot needs: it is a hot wallet.\nwarning: This key's only copy is its \
                 encrypted file in {place}. Back that directory up and keep its passphrase: \
                 without both, the wallet is gone.\nwarning: this app's servers are kept in \
                 1Password, and the keystore is only on this machine: another machine will not \
                 be able to start it. Pass --store 1password to keep it where they are."
        )
    );
    // A key kept elsewhere has no such file to back up.
    assert_eq!(
        super::key_cautions(&m, &super::Store::Keychain).text(),
        format!("warning: {}", t!("worker_keys.portability"))
    );
    let plain = erpc_worker::manifest::Manifest::parse("name = \"bot\"\nchain = \"solana\"\n")
        .expect("manifest");
    assert_eq!(
        super::key_cautions(&plain, &super::Store::Keychain).text(),
        ""
    );
    assert_eq!(
        super::portability(&plain, &super::Store::Keystore { by_default: false }).text(),
        ""
    );
}

#[test]
fn key_show_names_the_keystore_file_and_says_when_it_is_not_here() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    let root = app(
        "show-keystore",
        "name = \"bot\"\nchain = \"solana\"\n[wallet]\n\
             source = \"keystore:erpc-worker/bot.wallet\"\n\
             pubkey = \"7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\"\n",
    );
    let file = crate::cli::ui::tidy(
        &keystore
            .entry_path("erpc-worker", "bot.wallet")
            .expect("named"),
    );
    // As on a machine that did not keep the key: said, and nothing is
    // asked for.
    assert_eq!(
        done(super::show(false, &dir_of(&root))),
        format!(
            "bot  7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\n  kept at \
                 keystore:erpc-worker/bot.wallet\nwarning: this machine's keystore has no such \
                 entry ({file}): the key was kept on another machine, and this one cannot start \
                 the app with it"
        )
    );
    assert_eq!(desk.asked(), 0);
    crate::worker::keystore::write("erpc-worker", "bot.wallet", Kind::Key, "the key", false)
        .expect("kept");
    desk.lock();
    // Here, locked: shown without the passphrase.
    assert_eq!(
        done(super::show(false, &dir_of(&root))),
        format!(
            "bot  7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\n  kept at \
                 keystore:erpc-worker/bot.wallet\n  its keystore file is {file}"
        )
    );
    assert_eq!(desk.asked(), 2);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn secret_rm_deletes_a_keystore_entry_and_leaves_the_key() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    for (account, kind, value) in [
        ("bot.X_TOKEN", Kind::Secret, "tok-1"),
        ("bot.wallet", Kind::Key, "the key"),
        ("bot.SHARED", Kind::Secret, "tok-2"),
    ] {
        crate::worker::keystore::write("erpc-worker", account, kind, value, true).expect("kept");
    }
    let root = app(
        "rm-keystore",
        "name = \"bot\"\nchain = \"solana\"\n[secrets]\n\
             X_TOKEN = \"keystore:erpc-worker/bot.X_TOKEN\"\n\
             A_TOKEN = \"keystore:erpc-worker/bot.SHARED\"\n\
             B_TOKEN = \"keystore:erpc-worker/bot.SHARED\"\n\
             [wallet]\nsource = \"keystore:erpc-worker/bot.wallet\"\n",
    );
    let file = |account: &str| keystore.entry_path("erpc-worker", account).expect("named");
    // Locked, and with nobody at a terminal: removing asks for nothing.
    desk.lock();
    desk.terminal.set(false);
    assert_eq!(
        done(super::remove(false, &dir_of(&root), "X_TOKEN")),
        "X_TOKEN is no longer in erpc.toml.\nIts value was deleted from the keystore \
             (keystore:erpc-worker/bot.X_TOKEN)."
    );
    assert!(!file("bot.X_TOKEN").exists());
    // An entry another setting names stays until the last one goes.
    assert_eq!(
        done(super::remove(false, &dir_of(&root), "A_TOKEN")),
        "A_TOKEN is no longer in erpc.toml.\nIts value stays in the keystore under \
             keystore:erpc-worker/bot.SHARED: secrets.B_TOKEN names it too."
    );
    assert!(file("bot.SHARED").is_file());
    assert!(done(super::remove(false, &dir_of(&root), "B_TOKEN")).contains("was deleted from"));
    assert!(!file("bot.SHARED").exists());
    let left = std::fs::read_to_string(root.join("erpc.toml")).expect("toml");
    assert!(!left.contains("TOKEN"), "{left}");
    assert!(
        left.contains("source = \"keystore:erpc-worker/bot.wallet\""),
        "{left}"
    );
    assert!(file("bot.wallet").is_file());
    assert_eq!(desk.asked(), 2);
    let _ = std::fs::remove_dir_all(&root);
}

/// The erpc.toml of a second directory, with no `[wallet]`, that names
/// the app's key under `[secrets]`: every command that reads the file
/// refuses it, so the key is neither handed over as a setting nor
/// removed as one.
#[tokio::test]
async fn a_setting_cannot_name_or_take_the_place_of_the_trading_key() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, keystore) = set_up(&desk);
    let store = super::Store::Keystore { by_default: true };
    let key = Keypair::generate().expect("random");
    let source = secrets::put_key(&store, "bot", &key).expect("kept");
    let file = keystore
        .entry_path("erpc-worker", "bot.wallet")
        .expect("named");
    let sealed = std::fs::read(&file).expect("the key's entry");
    let unchanged = || {
        assert_eq!(std::fs::read(&file).expect("the key's entry"), sealed);
    };
    for (tag, line) in [
        ("copy", "KEY_COPY = \"keystore:erpc-worker/bot.wallet\""),
        ("upper", "WALLET = \"keystore:erpc-worker/bot.WALLET\""),
    ] {
        let text = format!("name = \"bot\"\nchain = \"solana\"\n[secrets]\n{line}\n");
        let root = app(&format!("key-as-setting-{tag}"), &text);
        let name = line.split(' ').next().expect("a name");
        // However the value would come: typed, made here, or read
        // from the account. Nothing is asked for any of them.
        let given = Given::keystore();
        let put = async |value| {
            super::put_from(&given, &dir_of(&root), name, (None, None), true, value)
                .await
                .err()
        };
        for refusal in [
            super::remove(false, &dir_of(&root), name).error(),
            super::list(false, &dir_of(&root)).error(),
            put(super::Value::Typed).await,
            put(super::Value::Generated).await,
            put(super::Value::Account).await,
        ] {
            let e = refusal.expect("refused").text();
            assert!(
                e.contains(&format!("secrets.{name}: keystore:erpc-worker/bot.")),
                "{e}"
            );
            assert!(e.contains("is an entry filed as a trading key"), "{e}");
            assert!(e.contains("named under [wallet]"), "{e}");
        }
        assert_eq!(given.asked(), Asked::default());
        assert_eq!(
            std::fs::read_to_string(root.join("erpc.toml")).expect("toml"),
            text
        );
        unchanged();
        let _ = std::fs::remove_dir_all(&root);
    }
    // Nothing was asked of the keystore for any of it, and the key
    // is still the one that was kept.
    assert_eq!(desk.asked(), 2);
    assert_eq!(source.to_string(), "keystore:erpc-worker/bot.wallet");
}

#[test]
fn key_new_on_an_app_with_a_wallet_says_so_and_succeeds() {
    crate::cli::ui::force_drawn(false);
    let already = super::Already {
        app: "bot".into(),
        pubkey: Some("PK".into()),
        source: erpc_worker::manifest::SecretRef::parse("keychain:svc/acct").expect("ref"),
    };
    let root = std::path::Path::new("/srv/apps/bot");
    // Done, not a failure: the command exits 0.
    let text = done(already.report(false, &dir_of(root)));
    assert_eq!(
        text,
        format!(
            "bot already has a wallet; nothing was made\n  pubkey   PK\n  kept at  \
                 keychain:svc/acct\nhint: `erpc worker key show --dir {}` shows it\n\
                 hint: to replace it, remove [wallet] from erpc.toml first",
            root.display()
        )
    );
}

#[test]
fn key_new_through_the_command_keeps_an_existing_wallet_untouched() {
    crate::cli::ui::force_drawn(false);
    // An app with a wallet: `key new` returns before a store is chosen
    // or written, leaves erpc.toml as it is, and succeeds.
    let manifest = "name = \"bot\"\nchain = \"solana\"\n[wallet]\n\
                        source = \"keychain:svc/acct\"\npubkey = \"7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU\"\n";
    let root = app("already", manifest);
    let text = done(super::new(false, &dir_of(&root), None, None));
    assert!(
        text.starts_with("bot already has a wallet; nothing was made\n"),
        "{text}"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("erpc.toml")).expect("toml"),
        manifest
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn off_a_terminal_import_reads_as_it_always_has() {
    crate::cli::ui::force_drawn(false);
    let file = std::path::Path::new("/tmp/k.json");
    assert_eq!(
        super::wipe_note(file, Some(&Ok(()))).text(),
        "Wiped /tmp/k.json."
    );
    assert_eq!(
        super::wipe_note(file, Some(&Err("busy".into()))).text(),
        "warning: could not wipe /tmp/k.json: busy"
    );
    assert_eq!(
        super::wipe_note(file, None).text(),
        "/tmp/k.json is still on disk. Delete it once you have checked the key in the store \
             (`--wipe` does it for you)."
    );
    let already = super::Already {
        app: "bot".into(),
        pubkey: Some("PK".into()),
        source: erpc_worker::manifest::SecretRef::parse("keychain:svc/acct").expect("ref"),
    };
    let root = std::path::Path::new("/srv/apps/bot");
    let e = already.refusal(&dir_of(root));
    assert_eq!(
        e.text(),
        format!(
            "error: bot has a wallet already (PK in keychain:svc/acct); nothing was made\n\
             hint: `erpc worker key show --dir {}` shows it; remove [wallet] from erpc.toml first \
             to replace it",
            root.display()
        )
    );
}

#[test]
fn a_key_file_is_read_checked_and_wiped() {
    let dir = std::env::temp_dir().join(format!("erpc-w-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("throwaway.json");
    let made = erpc_chain_solana::identity::Keypair::generate().expect("random");
    std::fs::write(&file, made.to_json().as_bytes()).expect("write");
    assert_eq!(read_key_file(&file).expect("read").pubkey(), made.pubkey());
    wipe_file(&file).expect("wipe");
    assert!(!file.exists());
    std::fs::write(&file, "[1,2,3]").expect("write");
    assert!(read_key_file(&file).is_err());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_kept_key_is_said_in_the_chosen_language() {
    use erpc_core::i18n::Lang;
    let say = || t!("worker_keys.kept.made", app = "bot", pubkey = "PK");
    let english = say();
    for lang in [Lang::Ja, Lang::Ru] {
        let said = crate::cli::i18n::speaking(lang, say);
        assert_ne!(said, english);
        assert!(!said.contains('{'), "{said}");
        assert!(said.contains("bot") && said.contains("PK"), "{said}");
    }
}
