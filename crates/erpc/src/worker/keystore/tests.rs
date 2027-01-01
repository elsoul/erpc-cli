// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_auth::store::keystore::Kind;
use erpc_auth::store::keystore::unlock::UnlockError;

use super::fake::{FakeDesk, PASSPHRASE, set_up, store};
use super::{Desk as _, Make, lock_at, master, unlock_at};
use crate::account::commands::Outcome;
use crate::cli::error::Code;

const SERVICE: &str = "erpc-worker";

fn done(outcome: Outcome) -> String {
    match outcome {
        Outcome::Done(text) => text,
        other => panic!("not done: {:?}", other.error()),
    }
}

fn refused(outcome: Outcome) -> crate::cli::error::CliError {
    outcome.error().expect("a failure")
}

#[test]
fn what_this_process_opened_serves_its_later_reads_of_that_keystore_only() {
    let (_home, ours) = store();
    let (_other_home, theirs) = store();
    let master = ours.create(PASSPHRASE).expect("made");
    let other = theirs.create(PASSPHRASE).expect("made");
    assert!(super::held(&master.id()).is_none());
    super::hold(&master);
    assert_eq!(super::held(&master.id()).map(|m| m.id()), Some(master.id()));
    // Asked for by another keystore's key, it is not handed over.
    assert!(super::held(&other.id()).is_none());
    super::let_go();
    assert!(super::held(&master.id()).is_none());
}

#[test]
fn the_first_write_makes_the_keystore_after_saying_what_it_is() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    assert!(store.master_path().is_file());
    // Told what it is, what to back up, and the alternative, before
    // the passphrase was asked for twice.
    let said = desk.said();
    for needle in [
        "an encrypted file on this machine",
        "Back that directory up and remember the passphrase",
        "erpc login --store 1password-desktop",
        "no keychain that outlasts a reboot",
    ] {
        assert!(said.contains(needle), "{needle} in {said}");
    }
    assert_eq!(desk.asked(), 2);
    // The unlock is kept, and said to be, with until when.
    assert!(desk.is_unlocked());
    assert!(said.contains("3 days"), "{said}");
    assert!(said.contains("erpc worker secret lock"), "{said}");
    // Unlocked, the next read and write ask nothing.
    assert_eq!(
        super::read(SERVICE, "bot.API_TOKEN", Kind::Secret)
            .expect("reads")
            .expect("there")
            .as_str(),
        "s3cret-value"
    );
    super::write(SERVICE, "bot.OTHER", Kind::Secret, "another", true).expect("kept");
    assert_eq!(desk.asked(), 2);
    // Asked for by name, the reason given is not the fallback's.
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _kept = set_up(&desk);
    super::write(
        SERVICE,
        "bot.API_TOKEN",
        Kind::Secret,
        "s3cret-value",
        false,
    )
    .expect("kept");
    assert!(
        !desk.said().contains("outlasts a reboot"),
        "{}",
        desk.said()
    );
    assert!(desk.said().contains("an encrypted file on this machine"));
}

#[test]
fn a_new_passphrase_that_is_short_or_mistyped_makes_nothing() {
    let desk = FakeDesk::typing(&["too short"]);
    let (_home, store) = set_up(&desk);
    let e = super::write(SERVICE, "bot.wallet", Kind::Key, "the key", false).expect_err("refused");
    assert!(e.contains("12 characters or more"), "{e}");
    // Refused at once, not after typing it again.
    assert_eq!(desk.asked(), 1);
    desk.will_type(&[PASSPHRASE, "correct horse batterY"]);
    let e = super::write(SERVICE, "bot.wallet", Kind::Key, "the key", false).expect_err("refused");
    assert!(e.contains("the two passphrases differ"), "{e}");
    assert!(!store.dir().exists(), "nothing was made");
    assert!(!desk.is_unlocked());
    assert!(!super::has(SERVICE, "bot.wallet").expect("named"));
}

#[test]
fn with_nobody_at_a_terminal_no_keystore_is_made() {
    let desk = FakeDesk::nobody();
    let (_home, store) = set_up(&desk);
    for by_default in [true, false] {
        let e = super::write(SERVICE, "bot.wallet", Kind::Key, "the key", by_default)
            .expect_err("refused");
        assert!(e.contains("chosen at a terminal"), "{e}");
    }
    let e = super::open_now(Make::ByDefault).expect_err("refused");
    assert!(e.contains("chosen at a terminal"), "{e}");
    assert!(!store.dir().exists());
    assert_eq!(desk.asked(), 0);
    // A read of what is not there asks nothing, and is not an error.
    assert!(
        super::read(SERVICE, "bot.wallet", Kind::Key)
            .expect("reads")
            .is_none()
    );
}

#[test]
fn locked_with_nobody_at_a_terminal_names_secret_unlock() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _kept = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    desk.lock();
    desk.terminal.set(false);
    let e = super::read(SERVICE, "bot.API_TOKEN", Kind::Secret).expect_err("locked");
    assert!(e.contains("the keystore is locked"), "{e}");
    assert!(e.contains("`erpc worker secret unlock`"), "{e}");
    let e = super::write(SERVICE, "bot.OTHER", Kind::Secret, "another", true).expect_err("locked");
    assert!(e.contains("`erpc worker secret unlock`"), "{e}");
    let e = super::open_now(Make::No).expect_err("locked");
    assert!(e.contains("`erpc worker secret unlock`"), "{e}");
    assert_eq!(desk.asked(), 2, "nothing was asked of nobody");
    // On a system that keeps no unlock, unlocking first is no way out,
    // and is not named as one.
    desk.keeps.set(false);
    let e = super::read(SERVICE, "bot.API_TOKEN", Kind::Secret).expect_err("locked");
    assert!(!e.contains("secret unlock"), "{e}");
    assert!(e.contains("run this at a terminal"), "{e}");
}

#[test]
fn unlocked_a_secret_is_read_with_nobody_at_a_terminal() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _kept = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    desk.terminal.set(false);
    assert!(desk.is_unlocked());
    assert_eq!(
        super::read(SERVICE, "bot.API_TOKEN", Kind::Secret)
            .expect("reads")
            .expect("there")
            .as_str(),
        "s3cret-value"
    );
}

#[test]
fn a_locked_keystore_asks_for_its_passphrase_three_times_at_most() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    desk.lock();
    // Wrong, wrong, right: opened, and unlocked again.
    desk.will_type(&["wrong passphrase 1", "wrong passphrase 2", PASSPHRASE]);
    assert_eq!(
        super::read(SERVICE, "bot.API_TOKEN", Kind::Secret)
            .expect("reads")
            .expect("there")
            .as_str(),
        "s3cret-value"
    );
    assert_eq!(desk.asked(), 5);
    assert!(desk.is_unlocked());
    assert!(desk.said().contains("does not open the keystore"));
    // Wrong three times: refused, nothing unlocked, and not asked a
    // fourth time.
    desk.lock();
    desk.will_type(&["wrong 1", "wrong 2", "wrong 3", PASSPHRASE]);
    let e = super::read(SERVICE, "bot.API_TOKEN", Kind::Secret).expect_err("refused");
    assert!(e.contains("does not open the keystore"), "{e}");
    assert_eq!(desk.asked(), 8);
    assert!(!desk.is_unlocked());
    // Neither the refusal nor what was said repeats what was typed.
    assert!(!e.contains("wrong 3"), "{e}");
    assert!(!desk.said().contains("wrong passphrase 1"));
    assert!(master(&store, desk.as_ref(), Make::No).is_ok());
}

#[test]
fn where_no_unlock_is_kept_each_command_asks_and_says_nothing_of_one() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    desk.keeps.set(false);
    let _kept = set_up(&desk);
    super::write(
        SERVICE,
        "bot.API_TOKEN",
        Kind::Secret,
        "s3cret-value",
        false,
    )
    .expect("kept");
    assert!(!desk.is_unlocked());
    assert!(!desk.said().contains("unlocked"), "{}", desk.said());
    // The next command asks again.
    desk.will_type(&[PASSPHRASE]);
    assert!(
        super::read(SERVICE, "bot.API_TOKEN", Kind::Secret)
            .expect("reads")
            .is_some()
    );
    assert_eq!(desk.asked(), 3);
}

#[test]
fn an_unlock_that_cannot_be_kept_is_said_and_the_command_goes_on() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    *desk.refuses.borrow_mut() = Some(UnlockError::NotHeld);
    let _kept = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true)
        .expect("kept all the same");
    assert!(!desk.is_unlocked());
    let said = desk.said();
    assert!(said.contains("could not be kept"), "{said}");
    assert!(
        said.contains("holds none of your kernel keyrings"),
        "{said}"
    );
    assert!(said.contains("asks for the passphrase again"), "{said}");
    desk.will_type(&[PASSPHRASE]);
    assert!(
        super::read(SERVICE, "bot.API_TOKEN", Kind::Secret)
            .expect("reads")
            .is_some()
    );
}

#[test]
fn unlock_asks_keeps_and_says_until_when() {
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    // No keystore yet: nothing to unlock, and none is made.
    let e = refused(unlock_at(false, &store, desk.as_ref()));
    assert_eq!(e.code, Code::Failed);
    assert!(
        e.text()
            .contains("there is no keystore on this machine yet")
    );
    assert!(!store.dir().exists());
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    // Unlocked by that write already: said, and nothing asked.
    let text = done(unlock_at(false, &store, desk.as_ref()));
    assert!(
        text.starts_with("The keystore is unlocked already"),
        "{text}"
    );
    assert_eq!(desk.asked(), 2);
    desk.lock();
    desk.will_type(&[PASSPHRASE]);
    let text = done(unlock_at(false, &store, desk.as_ref()));
    assert_eq!(
        text,
        "Keystore unlocked until this machine restarts, or until your kernel keyring has \
             gone 3 days unused.\nhint: `erpc worker secret lock` locks it again"
    );
    assert!(desk.is_unlocked());
    // A wrong passphrase, three times: nothing is unlocked.
    desk.lock();
    desk.will_type(&["wrong 1", "wrong 2", "wrong 3"]);
    let e = refused(unlock_at(false, &store, desk.as_ref()));
    assert!(
        e.text().contains("does not open the keystore"),
        "{}",
        e.text()
    );
    assert!(!desk.is_unlocked());
}

#[test]
fn unlock_fails_where_it_cannot_ask_or_cannot_keep() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    desk.lock();
    // Nobody at a terminal.
    desk.terminal.set(false);
    let e = refused(unlock_at(false, &store, desk.as_ref()));
    assert_eq!(e.code, Code::NeedsTerminal);
    assert_eq!(
        e.text(),
        "error: the keystore's passphrase is typed at a terminal, and nobody is at one\n\
             hint: run it in a terminal: the passphrase is not read from a pipe, an argument \
             or the environment"
    );
    assert_eq!(desk.asked(), 2);
    // The kernel keyring refuses: the passphrase was right, and the
    // command still failed, since nothing is unlocked.
    desk.terminal.set(true);
    *desk.refuses.borrow_mut() = Some(UnlockError::Kernel("QuotaExceeded".to_owned()));
    desk.will_type(&[PASSPHRASE]);
    let e = refused(unlock_at(false, &store, desk.as_ref()));
    assert_eq!(e.code, Code::Failed);
    assert!(
        e.text().contains("the unlock could not be kept"),
        "{}",
        e.text()
    );
    assert!(e.text().contains("QuotaExceeded"), "{}", e.text());
    assert!(!desk.is_unlocked());
    // A system with no kernel keyring: said before anything is asked.
    *desk.refuses.borrow_mut() = None;
    desk.keeps.set(false);
    let asked = desk.asked();
    let e = refused(unlock_at(false, &store, desk.as_ref()));
    assert!(e.text().contains("no kernel keyring"), "{}", e.text());
    assert_eq!(desk.asked(), asked);
}

#[test]
fn lock_drops_the_unlock_and_the_next_read_asks() {
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    // No keystore: nothing to lock, and not a failure.
    let text = done(lock_at(false, &store, desk.as_ref()));
    assert!(
        text.starts_with("There is no keystore on this machine"),
        "{text}"
    );
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    assert!(desk.is_unlocked());
    assert_eq!(
        done(lock_at(false, &store, desk.as_ref())),
        "Keystore locked: the next command that needs it asks for the passphrase."
    );
    assert!(!desk.is_unlocked());
    assert_eq!(
        done(lock_at(false, &store, desk.as_ref())),
        "The keystore was not unlocked."
    );
    // Locked: a read asks again, and with nobody to ask, fails.
    desk.will_type(&[PASSPHRASE]);
    assert!(
        super::read(SERVICE, "bot.API_TOKEN", Kind::Secret)
            .expect("reads")
            .is_some()
    );
    assert_eq!(desk.asked(), 3);
    // A keyring that cannot be reached is a failure: the unlock may
    // still be there.
    *desk.refuses.borrow_mut() = Some(UnlockError::NotHeld);
    let e = refused(lock_at(false, &store, desk.as_ref()));
    assert!(
        e.text().contains("could not drop the unlock"),
        "{}",
        e.text()
    );
    assert!(desk.is_unlocked());
    // Where nothing is ever kept, there is nothing to drop.
    *desk.refuses.borrow_mut() = None;
    desk.keeps.set(false);
    let text = done(lock_at(false, &store, desk.as_ref()));
    assert!(
        text.starts_with("Nothing is kept unlocked on this system"),
        "{text}"
    );
}

#[test]
fn lock_drops_the_unlocks_of_other_keystores_too() {
    const OTHERS: &str = "Unlocks kept for other erpc keystores were dropped as well";
    crate::cli::ui::force_drawn(false);
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, here) = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    // Two more unlocks: keystores under another ERPC_HOME, say, which
    // this command cannot name.
    let elsewhere: Vec<_> = (0..2)
        .map(|_| {
            let (home, other) = store();
            let master = other.create(PASSPHRASE).expect("made");
            desk.keep(&master).expect("kept");
            (home, master)
        })
        .collect();
    assert_eq!(desk.unlocks.borrow().len(), 3);
    assert_eq!(
        done(lock_at(false, &here, desk.as_ref())),
        format!(
            "Keystore locked: the next command that needs it asks for the passphrase.\n\
                 {OTHERS}: 2 (a keystore under another ERPC_HOME, or one whose files are gone)."
        )
    );
    assert!(!desk.is_unlocked());
    // This one locked already, another's unlock still kept.
    desk.keep(&elsewhere[0].1).expect("kept");
    let text = done(lock_at(false, &here, desk.as_ref()));
    assert!(
        text.starts_with(&format!("The keystore was not unlocked.\n{OTHERS}: 1 (")),
        "{text}"
    );
    assert!(!desk.is_unlocked());
    // A keystore whose master.json is gone: its unlock has no key id
    // left to be dropped by, and goes all the same.
    desk.will_type(&[PASSPHRASE]);
    master(&here, desk.as_ref(), Make::No).expect("unlocked");
    assert!(desk.is_unlocked());
    let kept = std::fs::read(here.master_path()).expect("master.json");
    std::fs::remove_file(here.master_path()).expect("removed");
    let text = done(lock_at(false, &here, desk.as_ref()));
    assert!(
        text.starts_with("There is no keystore on this machine"),
        "{text}"
    );
    assert!(text.contains(&format!("\n{OTHERS}: 1 (")), "{text}");
    assert!(!desk.is_unlocked());
    // One whose master.json cannot be read: what is kept is dropped,
    // and the file is said.
    std::fs::write(here.master_path(), b"not a keystore file").expect("written");
    desk.keep(&elsewhere[1].1).expect("kept");
    let text = done(lock_at(false, &here, desk.as_ref()));
    assert!(text.starts_with("warning: "), "{text}");
    assert!(
        text.contains("is not a keystore file erpc can read"),
        "{text}"
    );
    assert!(text.contains(&format!("\n{OTHERS}: 1 (")), "{text}");
    assert!(!desk.is_unlocked());
    // With nothing to drop, it is the failure it was.
    let e = refused(lock_at(false, &here, desk.as_ref()));
    assert!(
        e.text().contains("is not a keystore file erpc can read"),
        "{}",
        e.text()
    );
    // Back as it was, nothing else is said when only this one is kept.
    std::fs::write(here.master_path(), kept).expect("restored");
    desk.will_type(&[PASSPHRASE]);
    master(&here, desk.as_ref(), Make::No).expect("unlocked");
    assert_eq!(
        done(lock_at(false, &here, desk.as_ref())),
        "Keystore locked: the next command that needs it asks for the passphrase."
    );
}

#[test]
fn the_echo_stays_off_from_the_first_prompt_until_the_last_attempt_is_checked() {
    // The desk itself refuses a prompt with the echo on, and an unlock
    // kept with it still off: every test that asks checks that much.
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    let held = || (desk.hushes.get(), desk.hushed.get());
    // A new keystore: both prompts and the making of it under one hold.
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    assert_eq!(held(), (1, 0));
    // Wrong, wrong, right: one hold over the three prompts and the two
    // checks between them, where the next attempt is typed ahead.
    desk.lock();
    desk.will_type(&["wrong 1", "wrong 2", PASSPHRASE]);
    let before = desk.said_hushed.borrow().len();
    master(&store, desk.as_ref(), Make::No).expect("opens");
    assert_eq!(held(), (2, 0));
    // "It is asked for again", twice, with the echo off; then, with it
    // back on, that the keystore stays unlocked.
    assert_eq!(desk.said_hushed.borrow()[before..], [true, true, false]);
    // Every way out gives it back. Three wrong attempts.
    desk.lock();
    desk.will_type(&["wrong 1", "wrong 2", "wrong 3"]);
    master(&store, desk.as_ref(), Make::No).expect_err("refused");
    assert_eq!(held(), (3, 0));
    // A prompt that fails, after one that did not.
    desk.will_type(&["wrong 1"]);
    let e = master(&store, desk.as_ref(), Make::No).expect_err("no answer");
    assert_eq!(e, "asked more than the test answers");
    assert_eq!(held(), (4, 0));
    // `secret unlock` asks the same way.
    desk.answers.borrow_mut().clear();
    desk.will_type(&["wrong 1", PASSPHRASE]);
    let taken = desk.hushes.get();
    done(unlock_at(false, &store, desk.as_ref()));
    assert_eq!(held(), (taken + 1, 0));
    // A new passphrase that is too short, or typed two ways.
    for answers in [&["too short"][..], &[PASSPHRASE, "correct horse batterY"]] {
        let desk = FakeDesk::typing(answers);
        let _kept = set_up(&desk);
        super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "x", true).expect_err("refused");
        assert_eq!((desk.hushes.get(), desk.hushed.get()), (1, 0));
    }
    // Where nothing is asked, nothing is held.
    let desk = FakeDesk::nobody();
    let _kept = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "x", true).expect_err("nobody");
    assert_eq!(desk.hushes.get(), 0);
}

#[test]
fn a_key_is_not_read_as_a_secret_nor_a_secret_as_a_key() {
    use erpc_core::i18n::Lang;
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    super::write(SERVICE, "bot.hand", Kind::Key, "the key", true).expect("kept");
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "tok-1", true).expect("kept");
    // Unlocked, and with nobody at a terminal: what a script meets.
    desk.terminal.set(false);
    assert!(desk.is_unlocked());
    let as_secret = || super::read(SERVICE, "bot.hand", Kind::Secret).expect_err("refused");
    let as_key = || super::read(SERVICE, "bot.API_TOKEN", Kind::Key).expect_err("refused");
    // Asked with no read, the answer is the one a read gives.
    assert_eq!(
        super::kept_as(SERVICE, "bot.hand", Kind::Secret),
        Err(as_secret())
    );
    assert_eq!(
        super::kept_as(SERVICE, "bot.API_TOKEN", Kind::Key),
        Err(as_key())
    );
    assert_eq!(super::kept_as(SERVICE, "bot.hand", Kind::Key), Ok(true));
    assert_eq!(super::kept_as(SERVICE, "bot.OTHER", Kind::Key), Ok(false));
    assert_eq!(
        as_secret(),
        "erpc-worker/bot.hand is kept as a trading key: erpc reads it only as the key \
             [wallet] names, for a person at a terminal, and never as a secret"
    );
    assert_eq!(
        as_key(),
        "erpc-worker/bot.API_TOKEN is kept as a secret, and is read as nothing else: what \
             names it as a trading key or a sealing key names the wrong entry"
    );
    // Each as what it is.
    for (account, kind, value) in [
        ("bot.hand", Kind::Key, "the key"),
        ("bot.API_TOKEN", Kind::Secret, "tok-1"),
    ] {
        assert_eq!(
            super::read(SERVICE, account, kind)
                .expect("reads")
                .expect("there")
                .as_str(),
            value
        );
    }
    // A name the keystore holds in another spelling is one file with
    // it where case is ignored: not written, removed or read, and said
    // before anything is asked.
    desk.lock();
    let spelled =
        || super::write(SERVICE, "bot.HAND", Kind::Secret, "x", true).expect_err("refused");
    let file = store.entry_path(SERVICE, "bot.hand").expect("named");
    assert_eq!(
        spelled(),
        format!(
            "erpc-worker/bot.HAND cannot be told apart from {}, which the keystore holds: \
                 where a file system ignores case the two are one file. Nothing was read, \
                 written or removed",
            file.display()
        )
    );
    assert_eq!(super::remove(SERVICE, "bot.HAND").err(), Some(spelled()));
    assert_eq!(super::has(SERVICE, "bot.HAND").err(), Some(spelled()));
    assert_eq!(
        super::read(SERVICE, "bot.HAND", Kind::Secret).err(),
        Some(spelled())
    );
    assert!(file.is_file());
    // In the operator's language.
    desk.terminal.set(true);
    desk.will_type(&[PASSPHRASE]);
    master(&store, desk.as_ref(), Make::No).expect("unlocked");
    for said in [&as_secret as &dyn Fn() -> String, &as_key, &spelled] {
        let english = said();
        for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
            let text = crate::cli::i18n::speaking(lang, said);
            assert_ne!(text, english, "{lang:?}");
            assert!(text.contains("erpc-worker/bot."));
            assert!(!text.contains('{'));
        }
    }
}

#[test]
fn an_unlock_of_another_keystore_does_not_open_this_one() {
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let _kept = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    // The unlock a desk holds is another keystore's master key.
    let (_other_home, other) = store();
    let theirs = other.create(PASSPHRASE).expect("made");
    desk.lock();
    desk.keep(&theirs).expect("kept");
    desk.terminal.set(false);
    let e = super::read(SERVICE, "bot.API_TOKEN", Kind::Secret).expect_err("locked");
    assert!(e.contains("the keystore is locked"), "{e}");
}

#[test]
fn a_damaged_keystore_is_said_in_the_operators_language() {
    use erpc_core::i18n::Lang;
    let desk = FakeDesk::typing(&[PASSPHRASE, PASSPHRASE]);
    let (_home, store) = set_up(&desk);
    super::write(SERVICE, "bot.API_TOKEN", Kind::Secret, "s3cret-value", true).expect("kept");
    let path = store.entry_path(SERVICE, "bot.API_TOKEN").expect("named");
    std::fs::copy(
        &path,
        store.entry_path(SERVICE, "bot.OTHER").expect("named"),
    )
    .expect("copy");
    let read = || super::read(SERVICE, "bot.OTHER", Kind::Secret).expect_err("refused");
    let english = read();
    assert!(
        english.contains("erpc-worker/bot.OTHER does not open"),
        "{english}"
    );
    for lang in [Lang::Ja, Lang::Zh, Lang::Ru] {
        let said = crate::cli::i18n::speaking(lang, read);
        assert_ne!(said, english, "{lang:?}");
        assert!(said.contains("erpc-worker/bot.OTHER"), "{said}");
        assert!(!said.contains('{'), "{said}");
    }
    // The time an unlock lasts is counted in each language's own way.
    let spans = |lang| {
        crate::cli::i18n::speaking(lang, || {
            [60, 3_600, 7_200, 86_400, 259_200, 432_000, 90_000]
                .map(super::span)
                .join(" | ")
        })
    };
    assert_eq!(
        spans(Lang::En),
        "1 minute | 1 hour | 2 hours | 1 day | 3 days | 5 days | 25 hours"
    );
    assert_eq!(
        spans(Lang::Ru),
        "1 минуту | 1 час | 2 часа | 1 день | 3 дня | 5 дней | 25 часов"
    );
}
