// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::cell::RefCell;

use erpc_api::worker::Refusal;

use super::*;

/// The account, in memory: its keys, and how it answers a register.
#[derive(Default)]
struct Fake {
    keys: RefCell<Vec<SealKey>>,
    /// A refusal the next register answers.
    refuse: RefCell<Option<WorkerError>>,
    /// Answer a register with another key's bytes.
    swap: bool,
    /// Answer a register with this id, or this account number.
    id: Option<String>,
    user_id: Option<u64>,
    registered: RefCell<u32>,
    /// What a revoke answers instead of the key it revoked.
    revoke_answer: RefCell<Option<RegisteredKey>>,
    /// Revoke, and lose the answer on the way.
    revoke_lost: RefCell<bool>,
}

fn key(id: &str, public_key: Option<&str>, fingerprint: &str, status: &str) -> SealKey {
    serde_json::from_value(json!({
        "id": id, "publicKey": public_key, "fingerprint": fingerprint,
        "label": null, "status": status
    }))
    .expect("a key")
}

fn registered(k: &SealKey, user_id: u64) -> RegisteredKey {
    serde_json::from_value(json!({
        "id": k.id, "publicKey": k.public_key, "fingerprint": k.fingerprint,
        "status": k.status.as_str(), "userId": user_id
    }))
    .expect("registered")
}

#[allow(
    clippy::unused_async_trait_impl,
    reason = "the stand-in answers at once"
)]
impl SealAccount for Fake {
    async fn seal_keys(&self) -> Result<Vec<SealKey>, WorkerError> {
        Ok(self.keys.borrow().clone())
    }

    async fn register(&self, public_key: &str) -> Result<Written<RegisteredKey>, WorkerError> {
        *self.registered.borrow_mut() += 1;
        if let Some(e) = self.refuse.borrow_mut().take() {
            return Err(e);
        }
        let user_id = self.user_id.unwrap_or(100_001);
        let mut keys = self.keys.borrow_mut();
        let bytes = crate::worker::seal::public_key(public_key).expect("a public key");
        if let Some(k) = keys.iter().find(|k| k.fingerprint == fingerprint(&bytes)) {
            return Ok(Written::new(false, registered(k, user_id)));
        }
        let (said, print) = if self.swap {
            let other = SecretKey::derive(b"another machine").expect("a key");
            let other = other.public().expect("public");
            (public_key_text(&other), fingerprint(&other))
        } else {
            (public_key.to_owned(), fingerprint(&bytes))
        };
        let id = self
            .id
            .clone()
            .unwrap_or_else(|| format!("3f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b{:02}", keys.len() + 13));
        let k = key(&id, Some(&said), &print, "pending");
        keys.push(k.clone());
        Ok(Written::new(true, registered(&k, user_id)))
    }

    async fn revoke(&self, id: &str) -> Result<RegisteredKey, WorkerError> {
        if let Some(answer) = self.revoke_answer.borrow_mut().take() {
            return Ok(answer);
        }
        if *self.revoke_lost.borrow() {
            return Err(WorkerError::Api(erpc_api::ApiError::Malformed(
                "cut off".to_owned(),
            )));
        }
        let mut keys = self.keys.borrow_mut();
        let k = keys.iter_mut().find(|k| k.id == id).ok_or_else(|| {
            WorkerError::Refused(Refusal {
                status: 404,
                code: Some(AccountCode::from("seal_key_not_found")),
                message: None,
                data: Value::Null,
            })
        })?;
        k.status = SealKeyStatus::Revoked;
        k.public_key = None;
        Ok(registered(k, 100_001))
    }
}

/// A store, in memory.
#[derive(Default)]
struct Memory {
    kept: RefCell<BTreeMap<String, String>>,
    readied: u32,
    asked: bool,
}

impl Keeper for Memory {
    fn ready(&mut self) -> Result<(), String> {
        self.readied += 1;
        Ok(())
    }

    fn there(&self, tag: &str) -> Result<Option<(String, Zeroizing<String>)>, String> {
        let reference = format!("keystore:erpc-worker-seal/{tag}.seal");
        Ok(self
            .kept
            .borrow()
            .get(&reference)
            .map(|k| (reference.clone(), Zeroizing::new(k.clone()))))
    }

    fn keep(&self, tag: &str, key: &str) -> Result<String, String> {
        let reference = format!("keystore:erpc-worker-seal/{tag}.seal");
        self.kept
            .borrow_mut()
            .insert(reference.clone(), key.to_owned());
        Ok(reference)
    }

    fn read(&self, reference: &str) -> Result<Zeroizing<String>, String> {
        self.kept
            .borrow()
            .get(reference)
            .map(|k| Zeroizing::new(k.clone()))
            .ok_or_else(|| format!("nothing kept at {reference}"))
    }

    fn shared(&self) -> Option<String> {
        None
    }

    fn asked(&self) -> bool {
        self.asked
    }
}

const TAG: &str = "0123456789abcdef";
/// Made-up 1Password ids, built so no bare one is in the source.
const VAULT: &str = concat!("abcdefghijklm", "nopqrstuvwxyz");
const ITEM: &str = concat!("abcdefghijklm", "nopqrstuvwxy0");
const ITEM_ELSE: &str = concat!("abcdefghijklm", "nopqrstuvwxy1");

fn path_in(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join(FILE)
}

#[tokio::test]
async fn a_first_show_makes_keeps_records_and_registers_the_key_and_a_second_reads_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let mut store = Memory::default();
    let (answer, text) = show_with(&api, &mut store, &path, TAG)
        .await
        .expect("shown");
    assert_eq!(answer["registered_now"], true);
    assert_eq!(answer["status"], "pending");
    assert_eq!(answer["shared_vault"], Value::Null);
    let fp = answer["fingerprint"]
        .as_str()
        .expect("a fingerprint")
        .to_owned();
    assert!(is_fingerprint(&fp), "{fp}");
    assert!(text.contains(&fp) && text.contains("dashboard"), "{text}");
    // The record names where the key is, and never the key.
    let record = recorded(&path, TAG).expect("readable").expect("recorded");
    let kept = store.kept.borrow().values().next().cloned().expect("kept");
    assert!(
        !std::fs::read_to_string(&path)
            .expect("read")
            .contains(&kept)
    );
    assert!(record.seal_key_id.as_deref().is_some_and(is_public_id));
    assert_eq!(record.user_id, Some(100_001));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Again: read back and listed, nothing made or registered; a store
    // asked for is said to be set aside.
    store.asked = true;
    let (again, text) = show_with(&api, &mut store, &path, TAG)
        .await
        .expect("shown");
    assert_eq!(again["registered_now"], false);
    assert_eq!(again["fingerprint"], fp.as_str());
    assert!(text.contains("note:"), "{text}");
    assert_eq!(*api.registered.borrow(), 1);
    assert_eq!(store.readied, 1);
    assert_eq!(store.kept.borrow().len(), 1);
}

#[tokio::test]
async fn a_register_that_stopped_goes_on_with_the_same_key() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    *api.refuse.borrow_mut() = Some(WorkerError::Api(erpc_api::ApiError::Unauthorized));
    let mut store = Memory::default();
    let e = show_with(&api, &mut store, &path, TAG)
        .await
        .expect_err("stopped");
    assert_eq!(e.code, Code::NotSignedIn);
    let before = recorded(&path, TAG).expect("readable").expect("recorded");
    assert_eq!(before.seal_key_id, None);
    show_with(&api, &mut store, &path, TAG)
        .await
        .expect("shown");
    let after = recorded(&path, TAG).expect("readable").expect("recorded");
    assert_eq!(after.public_key, before.public_key);
    assert_eq!(store.kept.borrow().len(), 1);
    // A key kept with no record of it (the record lost) is taken up
    // again, not made twice, and found registered already.
    std::fs::remove_file(&path).expect("removed");
    let (answer, _) = show_with(&api, &mut store, &path, TAG)
        .await
        .expect("shown");
    assert_eq!(answer["public_key"], before.public_key.as_str());
    assert_eq!(answer["registered_now"], false);
    assert_eq!(store.kept.borrow().len(), 1);
}

#[tokio::test]
async fn an_answer_with_another_key_or_out_of_its_form_is_not_taken() {
    for api in [
        Fake {
            swap: true,
            ..Fake::default()
        },
        Fake {
            id: Some("300003\u{1b}[2K".to_owned()),
            ..Fake::default()
        },
        Fake {
            user_id: Some(0),
            ..Fake::default()
        },
        Fake {
            user_id: Some(USER_ID_MAX + 1),
            ..Fake::default()
        },
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let path = path_in(&dir);
        let e = show_with(&api, &mut Memory::default(), &path, TAG)
            .await
            .expect_err("refused");
        assert!(!e.message.contains('\u{1b}'), "{}", e.message);
        let record = recorded(&path, TAG).expect("readable").expect("recorded");
        assert_eq!(record.seal_key_id, None);
        assert_eq!(record.user_id, None);
    }
}

#[tokio::test]
async fn a_key_revoked_already_is_said_as_revoked() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let mut store = Memory::default();
    // Kept here, its record lost, and revoked in the account meanwhile.
    let made = SecretKey::derive(b"this machine").expect("a key");
    let public = made.public().expect("public");
    store.keep(TAG, &made.to_text()).expect("kept");
    let api = Fake::default();
    api.keys.borrow_mut().push(key(
        "3f1c2b9e-4d3a-4e8b-9a71-2c5d8e0f4b99",
        None,
        &fingerprint(&public),
        "revoked",
    ));
    let (answer, text) = show_with(&api, &mut store, &path, TAG)
        .await
        .expect("shown");
    assert_eq!(answer["status"], "revoked");
    assert!(
        text.contains("warning:") && text.contains("revoked"),
        "{text}"
    );
}

#[tokio::test]
async fn eight_keys_waiting_is_said_with_the_way_out() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    *api.refuse.borrow_mut() = Some(WorkerError::Refused(Refusal {
        status: 422,
        code: Some(AccountCode::from("limit_exceeded")),
        message: None,
        data: Value::Null,
    }));
    let e = show_with(&api, &mut Memory::default(), &path, TAG)
        .await
        .expect_err("refused");
    assert!(e.hint.unwrap_or_default().contains("dashboard"));
}

#[tokio::test]
async fn a_kept_key_that_is_not_the_one_recorded_is_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let mut store = Memory::default();
    show_with(&api, &mut store, &path, TAG)
        .await
        .expect("shown");
    let other = SecretKey::derive(b"another machine")
        .expect("a key")
        .to_text();
    for value in store.kept.borrow_mut().values_mut() {
        value.clone_from(&other);
    }
    let e = show_with(&api, &mut store, &path, TAG)
        .await
        .expect_err("refused");
    assert!(e.message.contains("not the key"), "{}", e.message);
}

#[tokio::test]
async fn the_list_marks_this_machines_key_and_shows_what_the_account_says_as_text() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    show_with(&api, &mut Memory::default(), &path, TAG)
        .await
        .expect("shown");
    let mut other = key(
        "3f1c2b9e\u{1b}[2K",
        None,
        "SHA256:\nThis machine's sealing key: SHA256:x",
        "approved",
    );
    other.label = Some("laptop\u{1b}[31m".to_owned());
    api.keys.borrow_mut().push(other);
    let ours = recorded(&path, TAG).expect("readable");
    let (answer, text) = list_with(&api, ours.as_ref(), &[]).await.expect("listed");
    assert_eq!(answer[0]["this_machine"], true);
    assert_eq!(answer[1]["this_machine"], false);
    assert!(!text.contains('\u{1b}'), "{text}");
    assert_eq!(text.lines().count(), 3, "{text}");
    let (_, empty) = list_with(&Fake::default(), None, &[])
        .await
        .expect("listed");
    assert!(empty.contains("no sealing key"), "{empty}");
}

#[test]
fn a_1password_item_recorded_here_holds_a_seal_key_by_any_field_in_any_case() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let (vault, item) = (VAULT, ITEM);
    let named = |field: &str| {
        SecretRef::parse(&format!("op://{vault}/{item}/{field}")).expect("a reference")
    };
    assert!(!item_recorded_at(&path, &named("erpc-worker-seal")));
    let record = Record {
        kept: named("erpc-worker-seal").to_string(),
        public_key: String::new(),
        fingerprint: String::new(),
        seal_key_id: None,
        user_id: None,
    };
    write(&path, TAG, &record).expect("written");
    for field in ["erpc-worker-seal", "ERPC-WORKER-SEAL", "credential"] {
        assert!(item_recorded_at(&path, &named(field)), "{field}");
    }
    let elsewhere = SecretRef::parse(&format!("op://{vault}/{ITEM_ELSE}/x")).expect("a reference");
    assert!(!item_recorded_at(&path, &elsewhere));
}

#[test]
fn a_sealing_key_kept_in_the_keystore_is_found_again_and_read_as_nothing_else() {
    use crate::worker::keystore::fake::{FakeDesk, PASSPHRASE, set_up};
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, _store) = set_up(&desk);
    let store = Store::Keystore { by_default: false };
    assert!(
        secrets::seal_key_there(&store, TAG)
            .expect("asked")
            .is_none()
    );
    let made = SecretKey::derive(b"this machine").expect("a key").to_text();
    let reference = secrets::put_seal_key(&store, TAG, &made).expect("kept");
    assert_eq!(
        reference.to_string(),
        format!("keystore:erpc-worker-seal/{TAG}.seal")
    );
    let (again, read) = secrets::seal_key_there(&store, TAG)
        .expect("asked")
        .expect("there");
    assert_eq!(again, reference);
    assert_eq!(read.as_str(), made.as_str());
    // Nothing kept there is written over.
    assert!(secrets::put_seal_key(&store, TAG, &made).is_err());
    // Not a setting, and not a trading key.
    assert!(secrets::read(&reference).is_err());
    assert!(secrets::read_key(&reference, None).is_err());
    // And nothing that is not a sealing key's place is read as one.
    let setting = SecretRef::parse("keystore:erpc-worker/bot.API_TOKEN").expect("a ref");
    assert!(secrets::read_seal_key(&setting).is_err());
    for sealed in [
        format!("op://{VAULT}/{ITEM}/ERPC-Worker-Seal"),
        format!("keychain:seal.erpc-worker-seal/{TAG}"),
    ] {
        let r = SecretRef::parse(&sealed).expect("a reference");
        let e = secrets::read(&r).expect_err("refused");
        assert!(e.contains("sealing key"), "{sealed}: {e}");
    }
}

/// Another machine's key in the account: its id, public key and
/// fingerprint.
fn another(api: &Fake, label: &str) -> (String, String, String) {
    let other = SecretKey::derive(label.as_bytes()).expect("a key");
    let public = other.public().expect("public");
    let id = format!(
        "4a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c{:02}",
        api.keys.borrow().len() + 10
    );
    let mut k = key(
        &id,
        Some(&public_key_text(&public)),
        &fingerprint(&public),
        "approved",
    );
    k.label = Some(label.to_owned());
    api.keys.borrow_mut().push(k);
    (id, public_key_text(&public), fingerprint(&public))
}

fn at_a_terminal() -> Asking {
    Asking {
        yes: false,
        json: false,
        terminal: true,
        person: Ok(()),
    }
}

fn refuse(_: &str) -> Result<bool, String> {
    panic!("nobody is asked")
}

#[tokio::test]
async fn a_key_is_trusted_by_its_fingerprint_at_a_terminal_only_after_a_yes() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (id, public_key, print) = another(&api, "laptop");
    // Not under --json, not with no terminal, not past a refusing gate.
    for asking in [
        Asking {
            json: true,
            ..at_a_terminal()
        },
        Asking {
            terminal: false,
            ..at_a_terminal()
        },
        Asking {
            person: Err("an AI tool".to_owned()),
            ..at_a_terminal()
        },
    ] {
        assert!(
            trust_with(&api, &path, TAG, &print, &asking, refuse)
                .await
                .is_err()
        );
    }
    // A no: nothing trusted.
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(false))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    assert!(trusted(&path, TAG).expect("readable").is_empty());
    // A yes, with the fingerprint given without its prefix: trusted,
    // with the bytes as read here.
    let bare = print.trim_start_matches("SHA256:");
    let (answer, _) = trust_with(
        &api,
        &path,
        TAG,
        &format!(" {bare} "),
        &at_a_terminal(),
        |q| {
            assert!(q.contains("laptop") && q.contains(&id), "{q}");
            Ok(true)
        },
    )
    .await
    .expect("trusted");
    assert_eq!(answer["already"], false);
    let here = trusted(&path, TAG).expect("readable");
    assert_eq!(here.len(), 1);
    assert_eq!(here[0].public_key, public_key);
    // Again: trusted already, nobody asked.
    let (again, _) = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect("trusted");
    assert_eq!(again["already"], true);
    // The list marks it.
    let (listed, _) = list_with(&api, None, &here).await.expect("listed");
    assert_eq!(listed[0]["trusted_here"], true);
}

#[tokio::test]
async fn a_key_is_found_by_the_fingerprint_computed_here_not_the_one_the_account_says() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (_, _, print) = another(&api, "laptop");
    // Another row claims that fingerprint for other bytes: the listing
    // is not to be trusted, and nothing is, nobody asked.
    let (_, _, other) = another(&api, "desktop");
    api.keys.borrow_mut()[1].fingerprint = print.clone();
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert!(e.message.contains("differ"), "{}", e.message);
    assert!(trusted(&path, TAG).expect("readable").is_empty());
    // That row gone, the key with those bytes is found and trusted.
    api.keys.borrow_mut().pop();
    let (answer, _) = trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
        .await
        .expect("trusted");
    assert_eq!(answer["label"], "laptop");
    assert_ne!(other, print);
    // Not a fingerprint, or none in the account: said so.
    let e = trust_with(&api, &path, TAG, "laptop", &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert_eq!(e.code, Code::Usage);
    let missing = format!("SHA256:{}", "A".repeat(43));
    assert!(
        trust_with(&api, &path, TAG, &missing, &at_a_terminal(), refuse)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn this_machines_own_key_needs_no_trust_and_a_revoked_one_is_not_trusted() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (shown, _) = show_with(&api, &mut Memory::default(), &path, TAG)
        .await
        .expect("shown");
    let own = shown["fingerprint"]
        .as_str()
        .expect("a fingerprint")
        .to_owned();
    let (answer, _) = trust_with(&api, &path, TAG, &own, &at_a_terminal(), refuse)
        .await
        .expect("its own");
    assert_eq!(answer["this_machine"], true);
    assert!(trusted(&path, TAG).expect("readable").is_empty());
    let (id, _, print) = another(&api, "laptop");
    api.revoke(&id).await.expect("revoked");
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert!(e.message.contains("revoked"), "{}", e.message);
}

#[tokio::test]
async fn a_key_is_untrusted_here_by_its_fingerprint_or_id() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (id, _, print) = another(&api, "laptop");
    trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
        .await
        .expect("trusted");
    untrust_with(&path, TAG, &id).expect("untrusted");
    assert!(trusted(&path, TAG).expect("readable").is_empty());
    assert!(untrust_with(&path, TAG, &print).is_err());
}

#[tokio::test]
async fn a_key_is_revoked_after_a_yes_and_is_no_longer_trusted_here() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (id, _, print) = another(&api, "laptop");
    trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
        .await
        .expect("trusted");
    // Nobody to ask and no --yes: refused, nothing sent.
    let e = revoke_with(
        &api,
        &path,
        TAG,
        &id,
        &Asking {
            terminal: false,
            ..at_a_terminal()
        },
        refuse,
    )
    .await
    .expect_err("refused");
    assert_eq!(e.code, Code::NeedsTerminal);
    assert_eq!(api.keys.borrow()[0].status, SealKeyStatus::Approved);
    // A no at a terminal: nothing sent.
    let e = revoke_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(false))
        .await
        .expect_err("declined");
    assert_eq!(e.code, Code::Declined);
    // A yes: revoked in the account, and no longer trusted here.
    let (answer, _) = revoke_with(&api, &path, TAG, &print, &at_a_terminal(), |q| {
        assert!(q.contains("laptop"), "{q}");
        Ok(true)
    })
    .await
    .expect("revoked");
    assert_eq!(answer["revoked"], true);
    assert_eq!(api.keys.borrow()[0].status, SealKeyStatus::Revoked);
    assert!(trusted(&path, TAG).expect("readable").is_empty());
    // Again: revoked already, said so, nobody asked.
    let (again, _) = revoke_with(&api, &path, TAG, &id, &at_a_terminal(), refuse)
        .await
        .expect("revoked");
    assert_eq!(again["already"], true);
}

#[tokio::test]
async fn revoking_this_machines_own_key_says_what_it_takes_away() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (shown, _) = show_with(&api, &mut Memory::default(), &path, TAG)
        .await
        .expect("shown");
    let own = shown["fingerprint"]
        .as_str()
        .expect("a fingerprint")
        .to_owned();
    let (answer, text) = revoke_with(
        &api,
        &path,
        TAG,
        &own,
        &Asking {
            yes: true,
            terminal: false,
            ..at_a_terminal()
        },
        refuse,
    )
    .await
    .expect("revoked");
    assert_eq!(answer["this_machine"], true);
    assert!(text.contains("warning:"), "{text}");
}

#[test]
fn a_1password_reference_names_its_vault_as_shared() {
    assert_eq!(
        vault_of(&format!("op://{VAULT}/{ITEM}/erpc-worker-seal")).as_deref(),
        Some(VAULT)
    );
    assert_eq!(
        vault_of("keystore:erpc-worker-seal/0123456789abcdef.seal"),
        None
    );
}

/// A key of another machine in the account, listed as `status`, with
/// its bytes.
fn listed(api: &Fake, seed: &str, id: &str, status: &str) -> (String, String) {
    let other = SecretKey::derive(seed.as_bytes()).expect("a key");
    let public = other.public().expect("public");
    let k = key(
        id,
        Some(&public_key_text(&public)),
        &fingerprint(&public),
        status,
    );
    api.keys.borrow_mut().push(k);
    (public_key_text(&public), fingerprint(&public))
}

const ID_X: &str = "5b2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c01";
const ID_Y: &str = "5b2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c02";

#[tokio::test]
async fn a_key_listed_as_revoked_or_not_usable_is_not_trusted_whatever_bytes_it_gives() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    for status in ["revoked", "suspended"] {
        let api = Fake::default();
        let (_, print) = listed(&api, "laptop", ID_X, status);
        let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
            .await
            .expect_err("refused");
        assert!(!e.message.is_empty());
        assert!(trusted(&path, TAG).expect("readable").is_empty());
    }
}

#[tokio::test]
async fn trust_is_of_the_bytes_under_any_id_and_untrust_drops_them_under_every_id() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", ID_X, "approved");
    trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
        .await
        .expect("trusted");
    // The account now lists the same bytes under another id.
    api.keys.borrow_mut()[0].id = ID_Y.to_owned();
    let (again, _) = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect("trusted already");
    assert_eq!(again["already"], true);
    let here = trusted(&path, TAG).expect("readable");
    let (listed_now, _) = list_with(&api, None, &here).await.expect("listed");
    assert_eq!(listed_now[0]["trusted_here"], true);
    untrust_with(&path, TAG, &print).expect("untrusted");
    let here = trusted(&path, TAG).expect("readable");
    assert!(here.is_empty());
    let (listed_now, _) = list_with(&api, None, &here).await.expect("listed");
    assert_eq!(listed_now[0]["trusted_here"], false);
}

#[tokio::test]
async fn an_id_trusted_with_other_bytes_is_refused_even_when_another_run_wrote_it_meanwhile() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", ID_X, "approved");
    // While the person is asked, another run trusts the same id with
    // other bytes: decided again under the lock, and refused.
    let other = SecretKey::derive(b"desktop")
        .expect("a key")
        .public()
        .expect("public");
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| {
        change_trusted(&path, TAG, |list| {
            list.push(Trusted {
                id: ID_X.to_owned(),
                public_key: public_key_text(&other),
                fingerprint: fingerprint(&other),
                label: None,
            });
            Ok(())
        })?;
        Ok(true)
    })
    .await
    .expect_err("refused");
    assert!(e.message.contains("other bytes"), "{}", e.message);
    assert_eq!(trusted(&path, TAG).expect("readable").len(), 1);
    // And the account listing that id with other bytes than trusted
    // takes the mark off.
    let here = trusted(&path, TAG).expect("readable");
    let (listed_now, _) = list_with(&api, None, &here).await.expect("listed");
    assert_eq!(listed_now[0]["trusted_here"], false);
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert!(e.message.contains("other bytes"), "{}", e.message);
}

#[tokio::test]
async fn this_machines_id_with_other_bytes_is_not_trusted_as_its_own_but_warned_of() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    show_with(&api, &mut Memory::default(), &path, TAG)
        .await
        .expect("shown");
    let own_id = api.keys.borrow()[0].id.clone();
    // The account lists another machine's bytes under this machine's id.
    let other = SecretKey::derive(b"desktop")
        .expect("a key")
        .public()
        .expect("public");
    {
        let mut keys = api.keys.borrow_mut();
        keys[0].public_key = Some(public_key_text(&other));
        keys[0].fingerprint = fingerprint(&other);
    }
    let print = fingerprint(&other);
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert!(e.message.contains("not this machine's"), "{}", e.message);
    let (answer, _) = revoke_with(
        &api,
        &path,
        TAG,
        &own_id,
        &Asking {
            yes: true,
            ..at_a_terminal()
        },
        refuse,
    )
    .await
    .expect("revoked");
    // Revoking it is warned of as this machine's: what is said errs
    // toward the warning, what is trusted does not.
    assert_eq!(answer["this_machine"], true);
}

#[tokio::test]
async fn two_keys_with_one_fingerprint_an_id_out_of_form_and_terminal_control_are_refused_or_escaped()
 {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    // Two rows, the same bytes.
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", ID_X, "approved");
    listed(&api, "laptop", ID_Y, "approved");
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert!(e.message.contains("more than one"), "{}", e.message);
    assert!(
        revoke_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
            .await
            .is_err()
    );
    // An id holding terminal control.
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", "5b2b3c4d\u{1b}[2K", "approved");
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert!(!e.message.contains('\u{1b}'), "{}", e.message);
    // A label holding terminal control is shown as text in both
    // questions.
    let api = Fake::default();
    listed(&api, "laptop", ID_X, "approved");
    api.keys.borrow_mut()[0].label = Some("lap\u{1b}[31mtop\u{202e}".to_owned());
    let print = api.keys.borrow()[0].fingerprint.clone();
    trust_with(&api, &path, TAG, &print, &at_a_terminal(), |q| {
        assert!(!q.contains('\u{1b}') && !q.contains('\u{202e}'), "{q}");
        Ok(false)
    })
    .await
    .expect_err("declined");
    revoke_with(&api, &path, TAG, &print, &at_a_terminal(), |q| {
        assert!(!q.contains('\u{1b}') && !q.contains('\u{202e}'), "{q}");
        Ok(false)
    })
    .await
    .expect_err("declined");
}

#[tokio::test]
async fn a_revoke_the_account_does_not_confirm_leaves_the_key_trusted_and_says_so() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    for wrong in ["another id", "not revoked"] {
        let api = Fake::default();
        let (_, print) = listed(&api, "laptop", ID_X, "approved");
        trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
            .await
            .ok();
        let mut answer = registered(&api.keys.borrow()[0], 100_001);
        if wrong == "another id" {
            // Revoked, as the account would answer it, but another key.
            answer.key.id = ID_Y.to_owned();
            answer.key.status = SealKeyStatus::Revoked;
            answer.key.public_key = None;
        }
        *api.revoke_answer.borrow_mut() = Some(answer);
        let e = revoke_with(
            &api,
            &path,
            TAG,
            &print,
            &Asking {
                yes: true,
                ..at_a_terminal()
            },
            refuse,
        )
        .await
        .expect_err("not confirmed");
        assert!(e.message.contains("may have"), "{wrong}: {}", e.message);
        assert!(e.hint.unwrap_or_default().contains("seal list"));
        assert_eq!(trusted(&path, TAG).expect("readable").len(), 1, "{wrong}");
    }
}

#[tokio::test]
async fn a_key_kept_in_1password_is_said_as_shared_on_every_run() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let made = SecretKey::derive(b"this machine").expect("a key");
    let (public_key, print) = halves(&made.to_text()).expect("halves");
    let reference = format!("op://{VAULT}/{ITEM}/erpc-worker-seal");
    let mut store = Memory::default();
    store
        .kept
        .borrow_mut()
        .insert(reference.clone(), made.to_text().to_string());
    write(
        &path,
        TAG,
        &Record {
            kept: reference,
            public_key,
            fingerprint: print,
            seal_key_id: None,
            user_id: None,
        },
    )
    .expect("recorded");
    let api = Fake::default();
    for _ in 0..2 {
        let (answer, text) = show_with(&api, &mut store, &path, TAG)
            .await
            .expect("shown");
        assert_eq!(answer["shared_vault"], VAULT);
        assert!(text.contains("note:") && text.contains(VAULT), "{text}");
    }
}

#[tokio::test]
async fn a_key_the_account_lists_with_a_fingerprint_its_bytes_do_not_have_is_not_trusted() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let elsewhere = SecretKey::derive(b"desktop")
        .expect("a key")
        .public()
        .expect("public");
    let listed_print = fingerprint(&elsewhere);
    for status in ["approved", "pending"] {
        let api = Fake::default();
        let (_, print) = listed(&api, "laptop", ID_X, status);
        api.keys.borrow_mut()[0]
            .fingerprint
            .clone_from(&listed_print);
        // By the fingerprint its bytes have, and by the one listed:
        // refused either way, nobody asked, nothing recorded.
        for typed in [&print, &listed_print] {
            let e = trust_with(&api, &path, TAG, typed, &at_a_terminal(), refuse)
                .await
                .expect_err("refused");
            assert!(e.message.contains("differ"), "{status}: {}", e.message);
            assert!(trusted(&path, TAG).expect("readable").is_empty());
        }
        // The list shows the fingerprint of its bytes, and what the
        // account lists beside it.
        let (answer, text) = list_with(&api, None, &[]).await.expect("listed");
        assert_eq!(answer[0]["fingerprint"], print.as_str());
        assert_eq!(answer[0]["listed_fingerprint"], listed_print.as_str());
        assert!(
            text.contains(&print) && text.contains(&format!("lists it as {listed_print}")),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_revoke_drops_trust_under_every_id_the_bytes_were_trusted_by() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let yes = Asking {
        yes: true,
        ..at_a_terminal()
    };
    // Trusted under one id; the account lists the bytes under another.
    for by_print in [false, true] {
        let api = Fake::default();
        let (_, print) = listed(&api, "laptop", ID_X, "approved");
        trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
            .await
            .expect("trusted");
        api.keys.borrow_mut()[0].id = ID_Y.to_owned();
        let named = if by_print {
            print.clone()
        } else {
            ID_Y.to_owned()
        };
        revoke_with(&api, &path, TAG, &named, &yes, refuse)
            .await
            .expect("revoked");
        let here = trusted(&path, TAG).expect("readable");
        assert!(here.is_empty(), "{by_print}");
    }
    // Listed as revoked already: dropped here too, the account not asked.
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", ID_X, "approved");
    trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
        .await
        .expect("trusted");
    {
        let mut keys = api.keys.borrow_mut();
        keys[0].status = SealKeyStatus::Revoked;
        keys[0].public_key = None;
    }
    let (answer, _) = revoke_with(&api, &path, TAG, ID_X, &yes, refuse)
        .await
        .expect("revoked already");
    assert_eq!(answer["already"], true);
    assert!(trusted(&path, TAG).expect("readable").is_empty());
}

#[tokio::test]
async fn a_key_registered_by_a_run_whose_answer_was_lost_is_warned_of_as_this_machines() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    show_with(&api, &mut Memory::default(), &path, TAG)
        .await
        .expect("shown");
    // The record without the account's id, as a run whose answer was
    // lost leaves it.
    let mut record = recorded(&path, TAG).expect("readable").expect("a record");
    record.seal_key_id = None;
    write(&path, TAG, &record).expect("written");
    let id = api.keys.borrow()[0].id.clone();
    let (listed_now, text) = list_with(&api, Some(&record), &[]).await.expect("listed");
    assert_eq!(listed_now[0]["this_machine"], true, "{text}");
    // Trust stays strict: these bytes are this machine's own, never
    // trusted as another's.
    let (own, _) = trust_with(
        &api,
        &path,
        TAG,
        &record.fingerprint,
        &at_a_terminal(),
        refuse,
    )
    .await
    .expect("its own");
    assert_eq!(own["this_machine"], true);
    assert!(trusted(&path, TAG).expect("readable").is_empty());
    let (answer, _) = revoke_with(
        &api,
        &path,
        TAG,
        &id,
        &Asking {
            yes: true,
            ..at_a_terminal()
        },
        refuse,
    )
    .await
    .expect("revoked");
    assert_eq!(answer["this_machine"], true);
}

#[tokio::test]
async fn a_key_trusted_here_the_account_no_longer_lists_is_shown_and_an_id_listed_twice_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", ID_X, "approved");
    trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
        .await
        .expect("trusted");
    api.keys.borrow_mut().clear();
    let here = trusted(&path, TAG).expect("readable");
    let (answer, text) = list_with(&api, None, &here).await.expect("listed");
    assert_eq!(answer[0]["listed"], false);
    assert_eq!(answer[0]["trusted_here"], true);
    assert!(
        text.contains(&print) && text.contains("no longer listed"),
        "{text}"
    );
    // Untrusting by an id it is not trusted under says how to.
    let e = untrust_with(&path, TAG, ID_Y).expect_err("not trusted");
    assert!(e.hint.unwrap_or_default().contains("fingerprint"));
    // One id listed twice, with other bytes: neither trusted nor revoked.
    let api = Fake::default();
    let (_, print) = listed(&api, "tablet", ID_Y, "approved");
    listed(&api, "phone", ID_Y, "approved");
    let e = trust_with(&api, &path, TAG, &print, &at_a_terminal(), refuse)
        .await
        .expect_err("refused");
    assert!(e.message.contains("more than one key"), "{}", e.message);
    let e = revoke_with(
        &api,
        &path,
        TAG,
        &print,
        &Asking {
            yes: true,
            ..at_a_terminal()
        },
        refuse,
    )
    .await
    .expect_err("refused");
    assert!(e.message.contains("more than one key"), "{}", e.message);
    assert_eq!(trusted(&path, TAG).expect("readable").len(), 1);
}

#[tokio::test]
async fn a_revoke_whose_answer_is_lost_says_it_may_have_been_revoked() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", ID_X, "approved");
    *api.revoke_lost.borrow_mut() = true;
    let e = revoke_with(
        &api,
        &path,
        TAG,
        &print,
        &Asking {
            yes: true,
            ..at_a_terminal()
        },
        refuse,
    )
    .await
    .expect_err("lost");
    assert!(e.hint.unwrap_or_default().contains("may have been revoked"));
}

#[tokio::test]
async fn a_key_listed_revoked_already_under_another_id_is_dropped_by_fingerprint_or_that_id() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let yes = Asking {
        yes: true,
        ..at_a_terminal()
    };
    for by_print in [true, false] {
        let api = Fake::default();
        let (_, print) = listed(&api, "laptop", ID_X, "approved");
        trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
            .await
            .expect("trusted");
        // Listed revoked, with no bytes, under another id.
        {
            let mut keys = api.keys.borrow_mut();
            keys[0].id = ID_Y.to_owned();
            keys[0].status = SealKeyStatus::Revoked;
            keys[0].public_key = None;
        }
        // The list says it is revoked and still trusted here.
        let here = trusted(&path, TAG).expect("readable");
        let (rows, text) = list_with(&api, None, &here).await.expect("listed");
        assert_eq!(rows.as_array().map(Vec::len), Some(1), "{text}");
        assert_eq!(rows[0]["trusted_here"], true, "{text}");
        assert!(text.contains("revoked, still trusted here"), "{text}");
        let named = if by_print {
            print.clone()
        } else {
            ID_Y.to_owned()
        };
        revoke_with(&api, &path, TAG, &named, &yes, refuse)
            .await
            .expect("revoked already");
        let here = trusted(&path, TAG).expect("readable");
        assert!(here.is_empty(), "{by_print}");
    }
    // The trusted id, listed with other bytes, revoked by that id:
    // dropped by the id alone.
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", ID_X, "approved");
    trust_with(&api, &path, TAG, &print, &at_a_terminal(), |_| Ok(true))
        .await
        .expect("trusted");
    let other = SecretKey::derive(b"desktop")
        .expect("a key")
        .public()
        .expect("public");
    {
        let mut keys = api.keys.borrow_mut();
        keys[0].public_key = Some(public_key_text(&other));
        keys[0].fingerprint = fingerprint(&other);
    }
    revoke_with(&api, &path, TAG, ID_X, &yes, refuse)
        .await
        .expect("revoked");
    assert!(trusted(&path, TAG).expect("readable").is_empty());
}

#[tokio::test]
async fn a_revoke_by_an_id_holding_terminal_control_is_refused() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    let (_, print) = listed(&api, "laptop", "5b2b3c4d\u{1b}[2K", "approved");
    let e = revoke_with(
        &api,
        &path,
        TAG,
        &print,
        &Asking {
            yes: true,
            ..at_a_terminal()
        },
        refuse,
    )
    .await
    .expect_err("refused");
    assert!(!e.message.contains('\u{1b}'), "{}", e.message);
    assert_eq!(api.keys.borrow()[0].status, SealKeyStatus::Approved);
}

#[tokio::test]
async fn the_list_marks_this_machines_key_by_id_bytes_or_revoked_fingerprint_but_not_other_bytes() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = path_in(&dir);
    let api = Fake::default();
    show_with(&api, &mut Memory::default(), &path, TAG)
        .await
        .expect("shown");
    let record = recorded(&path, TAG).expect("readable").expect("a record");
    // Revoked, with no bytes and no id recorded: by its fingerprint.
    let mut no_id = record.clone();
    no_id.seal_key_id = None;
    {
        let mut keys = api.keys.borrow_mut();
        keys[0].status = SealKeyStatus::Revoked;
        keys[0].public_key = None;
    }
    let (rows, text) = list_with(&api, Some(&no_id), &[]).await.expect("listed");
    assert_eq!(rows[0]["this_machine"], true, "{text}");
    // This machine's id with another machine's bytes: not its key.
    let other = SecretKey::derive(b"desktop")
        .expect("a key")
        .public()
        .expect("public");
    {
        let mut keys = api.keys.borrow_mut();
        keys[0].status = SealKeyStatus::Approved;
        keys[0].public_key = Some(public_key_text(&other));
        keys[0].fingerprint = fingerprint(&other);
    }
    let (rows, text) = list_with(&api, Some(&record), &[]).await.expect("listed");
    assert_eq!(rows[0]["this_machine"], false, "{text}");
    assert_eq!(rows[0]["this_machines_id_other_bytes"], true, "{text}");
    assert!(text.contains("not this machine's key"), "{text}");
}
