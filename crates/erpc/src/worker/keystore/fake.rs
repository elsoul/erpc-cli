// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! A desk for tests: what it is asked, what it answers, what it is told,
//! and an unlock kept in memory.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use erpc_auth::store::keystore::unlock::UnlockError;
use erpc_auth::store::keystore::{Keystore, Master};
use zeroize::Zeroizing;

/// The passphrase the test keystores are made with.
pub(crate) const PASSPHRASE: &str = "correct horse battery";

pub(crate) struct FakeDesk {
    pub(crate) terminal: Cell<bool>,
    pub(crate) keeps: Cell<bool>,
    /// What `keep` answers instead of keeping.
    pub(crate) refuses: RefCell<Option<UnlockError>>,
    pub(crate) answers: RefCell<VecDeque<String>>,
    pub(crate) asked: RefCell<Vec<String>>,
    pub(crate) said: RefCell<Vec<String>>,
    /// The unlocks kept: this keystore's, and any other's.
    pub(crate) unlocks: RefCell<Vec<Master>>,
    /// How many holds on the echo there are now: none, or one.
    pub(crate) hushed: Rc<Cell<usize>>,
    /// How many holds on the echo were taken.
    pub(crate) hushes: Cell<usize>,
    /// Whether the echo was held off each time something was said.
    pub(crate) said_hushed: RefCell<Vec<bool>>,
}

/// A hold on a [`FakeDesk`]'s echo.
struct Quiet(Rc<Cell<usize>>);

impl Drop for Quiet {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

impl FakeDesk {
    /// A person at a terminal who will type `answers`, on a system
    /// that keeps an unlock.
    pub(crate) fn typing(answers: &[&str]) -> std::rc::Rc<Self> {
        std::rc::Rc::new(Self {
            terminal: Cell::new(true),
            keeps: Cell::new(true),
            refuses: RefCell::new(None),
            answers: RefCell::new(answers.iter().map(|a| (*a).to_owned()).collect()),
            asked: RefCell::new(Vec::new()),
            said: RefCell::new(Vec::new()),
            unlocks: RefCell::new(Vec::new()),
            hushed: Rc::new(Cell::new(0)),
            hushes: Cell::new(0),
            said_hushed: RefCell::new(Vec::new()),
        })
    }

    /// Nobody at a terminal.
    pub(crate) fn nobody() -> std::rc::Rc<Self> {
        let desk = Self::typing(&[]);
        desk.terminal.set(false);
        desk
    }

    pub(crate) fn will_type(&self, answers: &[&str]) {
        self.answers
            .borrow_mut()
            .extend(answers.iter().map(|a| (*a).to_owned()));
    }

    pub(crate) fn said(&self) -> String {
        self.said.borrow().join("\n")
    }

    pub(crate) fn asked(&self) -> usize {
        self.asked.borrow().len()
    }

    pub(crate) fn lock(&self) {
        self.unlocks.borrow_mut().clear();
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        !self.unlocks.borrow().is_empty()
    }
}

impl super::Desk for FakeDesk {
    fn terminal(&self) -> bool {
        self.terminal.get()
    }

    fn hush(&self) -> super::Hush {
        assert_eq!(self.hushed.get(), 0, "one hold on the echo at a time");
        self.hushes.set(self.hushes.get() + 1);
        self.hushed.set(1);
        super::Hush::holding(Quiet(self.hushed.clone()))
    }

    fn ask(&self, prompt: &str) -> Result<Zeroizing<String>, String> {
        assert!(self.terminal.get(), "asked with nobody at a terminal");
        // Every line asked for here is a passphrase.
        assert_eq!(self.hushed.get(), 1, "asked with the echo on");
        self.asked.borrow_mut().push(prompt.to_owned());
        self.answers
            .borrow_mut()
            .pop_front()
            .map(Zeroizing::new)
            .ok_or_else(|| "asked more than the test answers".to_owned())
    }

    fn say(&self, text: &str) {
        self.said.borrow_mut().push(text.to_owned());
        self.said_hushed.borrow_mut().push(self.hushed.get() > 0);
    }

    fn keeps(&self) -> bool {
        self.keeps.get()
    }

    fn kept(&self, key_id: &str) -> Option<Master> {
        self.unlocks
            .borrow()
            .iter()
            .find(|m| m.id() == key_id)
            .cloned()
    }

    fn keep(&self, master: &Master) -> Result<(), UnlockError> {
        assert_eq!(self.hushed.get(), 0, "the echo is back on by now");
        if !self.keeps.get() {
            return Err(UnlockError::Unsupported);
        }
        if let Some(refusal) = self.refuses.borrow().clone() {
            return Err(refusal);
        }
        let mut unlocks = self.unlocks.borrow_mut();
        unlocks.retain(|m| m.id() != master.id());
        unlocks.push(master.clone());
        Ok(())
    }

    fn forget_all(&self, _here: Option<&str>) -> Result<usize, UnlockError> {
        if let Some(refusal) = self.refuses.borrow().clone() {
            return Err(refusal);
        }
        Ok(self.unlocks.borrow_mut().drain(..).count())
    }

    fn idle_secs(&self) -> Option<u64> {
        self.keeps.get().then_some(259_200)
    }
}

/// A keystore in a directory of its own, made with few iterations so
/// the tests are quick. Not made yet: the first write makes it.
pub(crate) fn store() -> (tempfile::TempDir, Keystore) {
    let home = tempfile::tempdir().expect("a directory");
    let store = Keystore::with_iterations(
        home.path().join("keystore"),
        core::num::NonZeroU32::new(1_000).expect("not zero"),
    );
    (home, store)
}

/// Sets this thread's commands up with a new keystore directory and
/// `desk`; the directory lasts as long as what is returned.
pub(crate) fn set_up(desk: &std::rc::Rc<FakeDesk>) -> (tempfile::TempDir, Keystore) {
    let (home, store) = store();
    super::testing(store.clone(), desk.clone());
    (home, store)
}
