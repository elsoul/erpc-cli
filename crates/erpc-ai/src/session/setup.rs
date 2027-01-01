// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    Access, AuthClient, Future, OpenStarts, Retry, RunState, Session, SessionEvent, Size, Turn,
    Value, json, mask_tool_results, retry_after_refusal, t,
};

impl<A: Access> Session<A> {
    /// A new, empty conversation. `system` is the system prompt, from
    /// [`crate::prompt::system`].
    pub const fn new(access: A, client: AuthClient, system: Vec<String>) -> Self {
        Self {
            access,
            client,
            system,
            history: Vec::new(),
            settled: false,
            sizes_refused: false,
            size: None,
            confirm: None,
            wallet: None,
            servers: None,
            shell: None,
            browser: None,
            allowed: crate::commands::Allowed::new(),
            starts: OpenStarts::new(),
            archived: Vec::new(),
            memory: None,
            compact_not_before: 0,
            turn_token: None,
        }
    }

    /// The same session, paying credit top-ups from `wallet`.
    #[must_use]
    pub fn with_wallet(mut self, wallet: Box<dyn crate::confirm::CreditWallet>) -> Self {
        self.wallet = Some(wallet);
        self
    }

    /// The same session, remembering facts in `memory`.
    #[must_use]
    pub fn with_memory(mut self, memory: crate::memory::Memory) -> Self {
        self.memory = Some(memory);
        self
    }

    /// The same session, logging in to the user's servers through
    /// `servers`.
    #[must_use]
    pub fn with_servers(mut self, servers: Box<dyn crate::servers::Servers>) -> Self {
        self.servers = Some(servers);
        self
    }

    /// The same session, running commands through `shell`.
    #[must_use]
    pub fn with_shell(mut self, shell: Box<dyn crate::commands::Shell>) -> Self {
        self.shell = Some(shell);
        self
    }

    /// The same session, opening pages through `browser`.
    #[must_use]
    pub fn with_browser(mut self, browser: Box<dyn crate::dashboard::Browser>) -> Self {
        self.browser = Some(browser);
        self
    }

    /// The same session, asking `confirm` before a tool changes the account.
    #[must_use]
    pub fn with_confirm(mut self, confirm: Box<dyn crate::confirm::Confirm>) -> Self {
        self.confirm = Some(confirm);
        self
    }

    /// Puts every turn from the next one on `size`, or, with none, back on
    /// the size each turn's words decide. A change costs the next turn its
    /// prompt cache: the whole conversation is read again at the new size.
    /// It lasts until it is changed again, a new conversation included.
    pub const fn set_size(&mut self, size: Option<Size>) {
        self.size = size;
    }

    /// The size the person chose; none when each turn's words decide it.
    #[must_use]
    pub const fn size(&self) -> Option<Size> {
        self.size
    }

    /// Whether the service turned the model sizes down: from then on only
    /// its recommended model is asked for, and a size chosen is not.
    #[must_use]
    pub const fn sizes_refused(&self) -> bool {
        self.sizes_refused
    }

    /// The policy for a turn whose question is `text`: the size the person
    /// chose, or the one the words decide, and the service's recommended
    /// model once it has turned the sizes down.
    pub(super) fn turn_policy(&self, text: &str) -> crate::policy::TurnPolicy {
        let mut policy = match self.size {
            Some(size) if !self.sizes_refused => crate::policy::chosen(size),
            _ => crate::policy::policy(text, self.settled || self.sizes_refused),
        };
        if self.sizes_refused {
            policy.model = erpc_api::ai::FALLBACK_MODEL;
        }
        policy
    }

    /// After the service turned down the model `policy` asked for, for the
    /// question `text`: moves the session and `policy` on to what is asked
    /// next. Returns whether to ask again, and the size the person chose
    /// that was turned down, to tell them.
    pub(super) fn on_not_offered(
        &mut self,
        text: &str,
        policy: &mut crate::policy::TurnPolicy,
    ) -> (bool, Option<Size>) {
        match retry_after_refusal(self.size, policy.model) {
            Retry::Large(size) => {
                self.size = None;
                *policy = crate::policy::chosen(Size::Large);
                (true, Some(size))
            }
            Retry::Recommended => {
                // A size the person chose goes with the sizes, and they
                // are told.
                let chosen = self.size.take();
                self.sizes_refused = true;
                *policy = self.turn_policy(text);
                (true, chosen)
            }
            Retry::Nothing => (false, None),
        }
    }

    /// What the tools are lent, with `confirm` to ask the person.
    pub(super) fn helpers<'a>(
        &'a self,
        confirm: Option<&'a dyn crate::confirm::Confirm>,
    ) -> crate::tools::Helpers<'a> {
        crate::tools::Helpers {
            confirm,
            wallet: self.wallet.as_deref(),
            servers: self.servers.as_deref(),
            memory: self.memory.as_ref(),
            shell: self.shell.as_deref(),
            allowed: Some(&self.allowed),
            starts: Some(&self.starts),
            browser: self.browser.as_deref(),
        }
    }

    /// Forgets the conversation so far.
    pub fn reset(&mut self) {
        self.history.clear();
        self.archived.clear();
        self.settled = false;
        self.compact_not_before = 0;
        self.allowed.clear();
    }

    /// The messages summarised away so far, oldest first.
    #[must_use]
    pub fn archived(&self) -> &[Value] {
        &self.archived
    }

    /// Picks up the messages a saved conversation had summarised away.
    pub fn set_archived(&mut self, archived: Vec<Value>) {
        self.archived = archived;
    }

    /// The conversation as the model is sent it, whether it has reached
    /// the main model, and the starts whose outcome is not known: what
    /// [`Self::restore`] needs to pick it up again.
    #[must_use]
    pub fn snapshot(&self) -> (&[Value], bool, &OpenStarts) {
        (&self.history, self.settled, &self.starts)
    }

    /// Picks up a conversation saved from [`Self::snapshot`], its tool
    /// results masked as new ones are. It is told that a start with no
    /// answer can be sent again as the same purchase, so its `starts` come
    /// with it.
    ///
    /// # Errors
    ///
    /// Refuses a history that is not turns of a user then an assistant,
    /// ending with the assistant: the next message would be sent after it,
    /// and the model refuses anything else.
    pub fn restore(
        &mut self,
        history: Vec<Value>,
        settled: bool,
        starts: OpenStarts,
    ) -> Result<(), String> {
        let roles_alternate = history.iter().enumerate().all(|(i, message)| {
            let want = if i.is_multiple_of(2) {
                "user"
            } else {
                "assistant"
            };
            message.get("role").and_then(Value::as_str) == Some(want)
                && message.get("content").is_some()
        });
        if !roles_alternate || !history.len().is_multiple_of(2) {
            return Err(t!("session.not_continuable"));
        }
        self.history = history;
        // One saved before results were masked may hold secrets in them,
        // and it is sent again with the next question.
        for message in &mut self.history {
            mask_tool_results(message);
        }
        self.settled = settled;
        self.starts = starts;
        self.allowed.clear();
        Ok(())
    }

    /// A guess at the user's next message, to fetch apart from the session:
    /// none before the first answer, or when no turn has had a token.
    #[must_use]
    pub fn next_message(&self) -> Option<crate::next::NextMessage> {
        Some(crate::next::NextMessage {
            client: self.client.clone(),
            token: self.turn_token.clone()?,
            model: if self.sizes_refused {
                erpc_api::ai::FALLBACK_MODEL
            } else {
                erpc_api::ai::QUICK_MODEL
            },
            prompt: crate::next::prompt(&self.history)?,
        })
    }

    /// How many messages the conversation holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.history.len()
    }

    /// Whether the conversation is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.history.is_empty()
    }

    /// Sends `text` and emits the answer as it arrives.
    ///
    /// `abort` stops the turn when it completes first. A turn that ends
    /// without an answer leaves the history when it called no tools, so a
    /// stopped question is not answered later as if it had been asked. One
    /// that did call tools keeps them, with a note that it stopped: a tool
    /// may have changed something (started a paid service, changed a
    /// server), and the next turn must know.
    pub async fn send(
        &mut self,
        text: &str,
        abort: impl Future<Output = ()>,
        emit: &mut dyn FnMut(SessionEvent),
    ) -> Turn {
        emit(SessionEvent::Status {
            state: RunState::Running,
            label: None,
        });
        tokio::pin!(abort);
        if crate::compact::due(&self.history, self.compact_not_before)
            && self.compact(&mut abort, emit).await.is_none()
        {
            emit(SessionEvent::Aborted { reason: None });
            emit(SessionEvent::Status {
                state: RunState::Idle,
                label: None,
            });
            return Turn::Aborted;
        }
        let before = self.history.len();
        self.history
            .push(json!({ "role": "user", "content": text }));
        let turn = self.run(text, abort, emit).await;
        if turn != Turn::Answered {
            self.close_unanswered(before, turn == Turn::Aborted);
        }
        emit(SessionEvent::Status {
            state: RunState::Idle,
            label: None,
        });
        turn
    }

    /// Leaves the history whole after a turn with no answer: without its
    /// question when no tool ran, otherwise with the tool calls up to their
    /// last results and a note that the turn stopped there.
    pub(super) fn close_unanswered(&mut self, before: usize, stopped: bool) {
        // The last complete point: the question, or a message of results.
        // An assistant message after it may hold calls never answered.
        let end = (before + 1..self.history.len())
            .rev()
            .find(|&i| self.history[i].get("role").and_then(Value::as_str) == Some("user"))
            .map_or(before, |i| i + 1);
        if end <= before + 1 {
            self.history.truncate(before);
            return;
        }
        self.history.truncate(end);
        let why = if stopped {
            "the user stopped it"
        } else {
            "it failed"
        };
        self.history.push(json!({
            "role": "assistant",
            "content": format!(
                "(This turn ended before an answer: {why}. The tool calls above did run, as \
                 their results say. Do not carry on with it unless the user asks.)"
            ),
        }));
    }
}
