// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! `erpc ai`: the terminal front end of an [`erpc_ai::session::Session`].
//!
//! This file only renders events and reads lines. What a turn does lives in
//! the session, so the gateway and a browser UI behave the same way.

pub(crate) mod conversations;
pub(crate) mod memory;
#[cfg(test)]
pub(crate) mod skill_check;
pub(crate) mod skills;
pub(crate) mod vps_access;

use std::fmt::Write as _;
use std::io::{IsTerminal as _, Read as _, Write as _};

use erpc_ai::session::{Access, Session, SessionEvent, Turn};
use erpc_auth::credential::CredKey;
use erpc_auth::{AuthClient, session as auth_session};
use secrecy::SecretString;

use crate::account::commands::Outcome;
use crate::account::session;

/// A current access token from the store `erpc login` chose.
///
/// Read from the store once and kept in memory until it is about to
/// expire. Reading the store every turn cost one or two `op` calls with
/// 1Password -- seconds each -- before every answer.
pub(crate) struct StoreAccess {
    client: AuthClient,
    store: std::sync::Arc<dyn erpc_auth::CredentialStore + Send + Sync>,
    key: CredKey,
    state_dir: std::path::PathBuf,
    cached: std::sync::Mutex<Option<erpc_auth::Credential>>,
}

impl StoreAccess {
    pub(crate) fn open(client: AuthClient) -> Result<Self, Outcome> {
        let path = session::config_path().map_err(Outcome::Failed)?;
        let config = crate::account::config::load(&path).map_err(Outcome::Failed)?;
        let selection = session::plan_store(None, config.credential_store);
        let store = crate::store_for(selection.kind, config.credential_vault.as_deref())
            .map_err(|e| Outcome::from(crate::cli::error::classify(&e)))?;
        Ok(Self {
            client,
            store,
            key: CredKey::new(session::LOGIN_AUDIENCE, session::local_account()),
            state_dir: session::state_dir().map_err(Outcome::Failed)?,
            cached: std::sync::Mutex::new(None),
        })
    }
}

impl Access for StoreAccess {
    async fn access_token(&self) -> Result<SecretString, String> {
        let now = crate::account::commands::now();
        if let Ok(cached) = self.cached.lock()
            && let Some(credential) = cached.as_ref()
            && !credential.needs_refresh(now)
        {
            return Ok(credential.access_token.clone());
        }
        let credential = auth_session::current_session(
            &self.client,
            &self.store,
            &self.key,
            &self.state_dir,
            now,
        )
        .await
        .map_err(|e| e.to_string())?;
        let token = credential.access_token.clone();
        if let Ok(mut cached) = self.cached.lock() {
            *cached = Some(credential);
        }
        Ok(token)
    }
}

/// Which conversation the console opens on.
pub(crate) enum Start {
    /// A new one.
    Fresh,
    /// A saved one: this id, or one picked from a list.
    Resume(Option<String>),
    /// The one answered last; a new one when there is none.
    Latest,
}

/// The retired command remains reserved so old invocations stay local.
pub(crate) const NODE_CHECK_COMMAND: &str = "/node-check";

pub(crate) fn is_node_check_command(text: &str) -> bool {
    text.split_whitespace().next() == Some(NODE_CHECK_COMMAND)
}

/// Keep this operator command outside every assistant conversation.
const SECURITY_CHECK_COMMAND: &str = "/security-check";

pub(crate) fn security_check_reply(text: &str) -> Option<String> {
    (text.split_whitespace().next() == Some(SECURITY_CHECK_COMMAND)).then(|| {
        if cfg!(feature = "security-check-pilot") {
            t!("node_check.console_only")
        } else {
            t!("tui.unknown_command", command = SECURITY_CHECK_COMMAND)
        }
    })
}

/// Runs `erpc ai`, bare `erpc`, and `erpc resume`. `size` puts every turn
/// on one model size; none, and each turn's words decide it.
pub(crate) async fn run(
    json: bool,
    message: Option<String>,
    start: Start,
    size: Option<erpc_api::ai::Size>,
) -> Outcome {
    // A question on the command line, or piped in: one answer, then done.
    let one_shot = match message {
        Some(text) => Some(text),
        None if !std::io::stdin().is_terminal() => {
            let mut text = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut text) {
                return Outcome::Failed(t!("ai.question_unreadable", error = e));
            }
            Some(text)
        }
        None => None,
    };
    if one_shot.as_deref().is_some_and(is_node_check_command) {
        return Outcome::Usage(t!("node_check.retired"));
    }
    if let Some(reply) = one_shot.as_deref().and_then(security_check_reply) {
        return Outcome::Usage(reply);
    }

    let client = match AuthClient::new() {
        Ok(client) => client,
        Err(e) => return crate::cli::error::classify(&e).into(),
    };
    let access = match StoreAccess::open(client.clone()) {
        Ok(access) => access,
        Err(outcome) => return outcome,
    };
    let mut system = erpc_ai::prompt::system(&crate::command_reference());
    // What is remembered goes last, so the blocks before it stay cached
    // when it changes.
    if let Some(remembered) = crate::ai::memory::store().ok().and_then(|m| m.prompt()) {
        system.push(remembered);
    }

    if let Some(text) = one_shot {
        let mut session = equipped(Session::new(access, client, system));
        session.set_size(size);
        // Asked at the terminal only when a person is there to answer: a
        // question piped in, or --json, has no one to say yes.
        // So is a browser opened: a question piped in, from a script, or
        // with --json, has no one to look at it.
        if !json && std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
            session = session
                .with_confirm(Box::new(TerminalConfirm::default()))
                .with_browser(Box::new(LocalBrowser::default()));
        }
        // Continuing a conversation: the answer goes on from it, and is
        // saved to it.
        if matches!(start, Start::Resume(None)) {
            return Outcome::Usage(t!("ai.pick_needs_console"));
        }
        // `-c` with nothing saved yet starts the conversation the next
        // `-c` continues.
        let continuing = matches!(start, Start::Latest);
        let record = match saved_conversation(start) {
            Ok(None) if continuing => match crate::ai::conversations::Record::new() {
                Ok(record) => Some(record),
                Err(e) => return Outcome::Failed(e),
            },
            Ok(None) => None,
            Ok(Some(saved)) => {
                if let Err(e) = saved.resume(&mut session) {
                    return Outcome::Failed(t!("ai.conversation_broken", id = saved.id, error = e));
                }
                match crate::ai::conversations::Record::continuing(&saved) {
                    Ok(record) => Some(record),
                    Err(e) => return Outcome::Failed(e),
                }
            }
            Err(e) => return Outcome::Failed(e),
        };
        let outcome = once(&mut session, json, text.trim()).await;
        match crate::ai::conversations::keep_asked(
            &session,
            record,
            crate::ai::conversations::Record::new,
        ) {
            // On stderr, so stdout carries the answer and nothing else.
            Ok(Some(id)) => crate::cli::interrupt::say(&t!("ai.to_continue", id)),
            Ok(None) => {}
            Err(e) => return Outcome::Failed(e),
        }
        return outcome;
    }
    if json {
        return Outcome::Usage(t!("ai.json_needs_question"));
    }
    if !std::io::stdout().is_terminal() {
        return Outcome::Usage(t!("ai.needs_terminal"));
    }
    // Which conversation to continue is settled before the screen is taken.
    let saved = match start {
        Start::Resume(None) => match pick_conversation() {
            Ok(saved) => Some(saved),
            Err(outcome) => return outcome,
        },
        start => match saved_conversation(start) {
            Ok(saved) => saved,
            Err(e) => return Outcome::Failed(e),
        },
    };
    let look = crate::cli::tui::Look::detect();
    let mut terminal = ratatui::init();
    // ratatui's panic hook restores the terminal and reports a failure to do
    // so with `eprintln!`, which panics once the terminal is gone. A panic in a
    // panic hook aborts before the hooks behind it run, so the park goes in
    // front again.
    crate::cli::interrupt::park_first_on_panic();
    let outcome = console(&mut terminal, look, access, client, system, saved, size).await;
    // Not `ratatui::restore`, which reports its own failure with
    // `eprintln!`. Once the terminal has closed that panics, a release build
    // aborts, and a session rotation the splash started goes with it.
    let _ = ratatui::try_restore();
    outcome
}

/// The saved conversation `start` names: none for a new one, or when
/// there is no latest one yet. Not for picking one from a list.
fn saved_conversation(start: Start) -> Result<Option<crate::ai::conversations::Saved>, String> {
    match start {
        Start::Fresh | Start::Resume(None) => Ok(None),
        Start::Resume(Some(id)) => crate::ai::conversations::load(&id).map(Some),
        Start::Latest => crate::ai::conversations::list()?
            .first()
            .map(|latest| crate::ai::conversations::load(&latest.id))
            .transpose(),
    }
}

/// The session, paying credit top-ups from the configured wallet when
/// there is one, and logging in to the user's VPSs with their key.
fn equipped(session: Session<StoreAccess>) -> Session<StoreAccess> {
    let session = session
        .with_wallet(Box::new(crate::account::credit_wallet::ConfigWallet))
        .with_servers(Box::new(crate::ai::vps_access::SshServers))
        .with_shell(crate::cli::long_commands::assistants_shell());
    match crate::ai::memory::store() {
        Ok(memory) => session.with_memory(memory),
        Err(_) => session,
    }
}

/// This computer's browser, where there is one to open: not over SSH, and
/// on Linux only with a display. Given only to a session someone is
/// watching at a terminal.
struct LocalBrowser {
    /// Reads the environment `browser::decide` judges, so a test can
    /// describe a machine without being on one.
    var: fn(&str) -> Option<std::ffi::OsString>,
}

impl Default for LocalBrowser {
    fn default() -> Self {
        Self {
            var: |name| std::env::var_os(name),
        }
    }
}

impl erpc_ai::dashboard::Browser for LocalBrowser {
    fn open(&self, url: &str) -> Result<(), String> {
        crate::cli::browser::decide(false, self.var).map_err(|why| why.to_string())?;
        crate::cli::browser::open(url)
    }
}

mod confirm;
mod turn;

pub(crate) use confirm::TerminalConfirm;
use confirm::console;
#[cfg(test)]
use confirm::{picked, says_yes};
#[cfg(test)]
use turn::{age, padded, tokens};
use turn::{connect, not_signed_in, once, pick_conversation, plan_line, store_name};

#[cfg(test)]
mod tests;
