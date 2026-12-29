// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl App {
    pub(super) fn new(look: Look, intro: Intro) -> Self {
        Self {
            size: None,
            look,
            intro,
            entries: Vec::new(),
            input: String::new(),
            cursor: 0,
            queue: VecDeque::new(),
            busy: None,
            leaving: false,
            top: None,
            max_top: 0,
            page: 10,
            recall: Vec::new(),
            recall_at: None,
            picker: None,
            next: None,
            edits: 0,
        }
    }

    /// Answers `/model`: shows the size, or puts the waiting session on
    /// one. Once the service has turned the sizes down there is none to
    /// show or choose; while a turn runs, a change waits.
    pub(super) fn on_size<A: Access>(
        &mut self,
        session: Option<&mut Session<A>>,
        asked: SizeAsked,
    ) {
        let refused = session
            .as_ref()
            .is_some_and(|session| session.sizes_refused());
        match (
            size_reply(asked, refused, session.is_some(), self.size),
            session,
        ) {
            (SizeReply::Put(size), Some(session)) => {
                session.set_size(size);
                self.size = size;
                self.note(Tone::Info, size_set(size));
            }
            (SizeReply::Say(tone, text), _) => self.note(tone, text),
            // `size_reply` puts only a waiting session on a size.
            (SizeReply::Put(_), None) => {}
        }
    }

    pub(super) fn note(&mut self, tone: Tone, text: impl Into<String>) {
        self.entries.push(Entry::Note(tone, text.into()));
        self.top = None;
    }

    /// Shows what is asked and the options to pick from in place of the
    /// box.
    pub(super) fn ask(&mut self, asking: Asking) {
        let picker = match asking {
            Asking::YesNo(ask, reply) => {
                self.show_ask(ask);
                Picker::yes_no(reply)
            }
            Asking::Allow(ask, reply) => {
                self.show_ask(ask);
                Picker::allow(reply)
            }
            Asking::Choice(question, reply) => {
                self.note(Tone::Question, question.question.clone());
                Picker::choice(&question, reply)
            }
        };
        self.picker = Some(picker);
    }

    /// What a tool asks, as an entry in the conversation.
    pub(super) fn show_ask(&mut self, ask: Confirmation) {
        self.entries.push(Entry::Ask {
            title: ask.title,
            rows: ask.lines,
        });
        self.top = None;
    }

    /// A key while something is asked: it moves through the options, or
    /// picks and sends the answer.
    pub(super) fn answer(&mut self, code: KeyCode) {
        let Some(picker) = self.picker.as_mut() else {
            return;
        };
        if let Some(decided) = picker.key(code)
            && let Some(picker) = self.picker.take()
        {
            let (said, text) = picker.send(decided);
            let tone = match said {
                Said::Yes | Said::Always => Tone::Done,
                Said::Picked => Tone::Picked,
                Said::No | Said::OwnWords => Tone::Info,
            };
            self.note(tone, text);
        }
    }

    /// Shows `guess` in the empty box, unless the box changed since it was
    /// asked for at `edits`, or an answer is being written.
    pub(super) fn offer(&mut self, guess: String, edits: u64) {
        if edits == self.edits
            && self.input.is_empty()
            && self.busy.is_none()
            && self.picker.is_none()
        {
            self.next = Some(guess);
        }
    }

    pub(super) fn restart(&mut self) {
        self.next = None;
        self.entries.clear();
        self.top = None;
        self.note(Tone::Info, t!("tui.restarted"));
    }

    /// Shows a saved conversation as it was: each question, and the text of
    /// each answer.
    pub(super) fn replay(&mut self, history: &[serde_json::Value], id: &str) {
        use serde_json::Value;
        let mut skip_ack = false;
        for message in history {
            // The summary stands in for turns shown above it already, and
            // its acknowledgement says nothing.
            if std::mem::take(&mut skip_ack) {
                continue;
            }
            if message
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|t| t.starts_with(erpc_ai::compact::SUMMARY_PREFIX))
            {
                skip_ack = true;
                continue;
            }
            let text = match message.get("content") {
                Some(Value::String(text)) => text.clone(),
                Some(Value::Array(blocks)) => blocks
                    .iter()
                    .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(""),
                _ => continue,
            };
            match message.get("role").and_then(Value::as_str) {
                Some("user") if !text.is_empty() => self.entries.push(Entry::User(text)),
                Some("assistant") => self.entries.push(Entry::Answer { text, footer: None }),
                _ => {}
            }
        }
        self.note(Tone::Info, t!("tui.continuing", id));
    }

    /// Starts a turn: the session goes into the future and comes back out
    /// when the turn ends.
    pub(super) fn start<A: Access + 'static>(
        &mut self,
        mut session: Session<A>,
        text: String,
        tx: mpsc::UnboundedSender<SessionEvent>,
    ) -> Running<A> {
        self.entries.push(Entry::User(text.clone()));
        self.next = None;
        let (abort_tx, abort_rx) = oneshot::channel::<()>();
        self.busy = Some(Busy {
            started: Instant::now(),
            first_word: None,
            abort: Some(abort_tx),
        });
        self.top = None;
        Box::pin(async move {
            // A dropped sender is not a request to stop.
            let abort = async move {
                if abort_rx.await.is_err() {
                    core::future::pending::<()>().await;
                }
            };
            let turn = session
                .send(&text, abort, &mut |event| {
                    let _ = tx.send(event);
                })
                .await;
            (session, turn)
        })
    }

    /// Stops the answer being written, and drops what was queued behind it.
    pub(super) fn stop(&mut self) -> bool {
        let Some(busy) = self.busy.as_mut() else {
            return false;
        };
        if let Some(abort) = busy.abort.take() {
            let _ = abort.send(());
        }
        self.queue.clear();
        true
    }

    /// Whether the console closes now. While a turn runs it does not: the
    /// turn is stopped as Ctrl-C stops it, which waits for what the person
    /// agreed to, such as a start that was sent, and the conversation is
    /// saved with what came of it. Asked again, it closes at once.
    pub(super) fn leave(&mut self) -> bool {
        if self.leaving || !self.stop() {
            return true;
        }
        self.leaving = true;
        self.note(Tone::Info, t!("tui.leaving"));
        false
    }

    /// Whether the console closes now that a turn has ended and was `saved`.
    /// One that could not be saved is said in the console, which stays open
    /// for it.
    pub(super) fn leaves_after(&mut self, saved: Result<(), String>) -> bool {
        match saved {
            Ok(()) => self.leaving,
            Err(why) => {
                self.leaving = false;
                self.note(Tone::Warn, why);
                false
            }
        }
    }

    pub(super) fn on_session(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::TextDelta { text } => {
                if let Some(busy) = self.busy.as_mut() {
                    let started = busy.started;
                    busy.first_word.get_or_insert_with(|| started.elapsed());
                }
                if let Some(Entry::Answer { text: answer, .. }) = self.entries.last_mut() {
                    answer.push_str(&text);
                } else {
                    self.entries.push(Entry::Answer { text, footer: None });
                }
            }
            SessionEvent::Usage {
                input_tokens,
                cache_read_tokens,
                output_tokens,
            } => {
                let mut parts = Vec::new();
                if let Some(busy) = &self.busy {
                    if let Some(first) = busy.first_word {
                        let seconds = format!("{:.1}", first.as_secs_f64());
                        parts.push(t!("tui.footer.first_word", seconds));
                    }
                    let seconds = format!("{:.1}", busy.started.elapsed().as_secs_f64());
                    parts.push(t!("tui.footer.seconds", seconds));
                }
                // The size, when the person chose one: what the answer cost
                // depends on it.
                if let Some(size) = self.size {
                    parts.push(size.name().to_owned());
                }
                if let (Some(input), Some(output)) = (input_tokens, output_tokens) {
                    parts.push(t!("tui.footer.tokens", input, output));
                }
                if let Some(cached) = cache_read_tokens.filter(|c| *c > 0) {
                    parts.push(t!("tui.footer.cached", cached));
                }
                if let Some(Entry::Answer { footer, .. }) = self.entries.last_mut() {
                    *footer = Some(parts.join(" · "));
                }
            }
            SessionEvent::Refusal { explanation, .. } => {
                let text = match explanation {
                    Some(why) => t!("tui.declined_because", why),
                    None => t!("tui.declined"),
                };
                self.note(Tone::Warn, text);
            }
            SessionEvent::ToolUseStart { name, args, .. } => {
                let label = erpc_ai::tools::label(&name, crate::cli::i18n::lang());
                match args.get("fact").and_then(serde_json::Value::as_str) {
                    Some(fact) if name == "remember" => {
                        self.note(Tone::Info, format!("{label}: {fact}"));
                    }
                    _ if name == "run_command" => {
                        let command = erpc_ai::commands::shown_input(&args).unwrap_or_default();
                        self.note(Tone::Info, format!("$ {command}"));
                    }
                    _ => self.note(Tone::Info, format!("{label}…")),
                }
            }
            SessionEvent::ToolResult {
                ok: false, content, ..
            } => self.note(Tone::Warn, content),
            // The link erpc built, when no browser opened, besides what the
            // model says of it.
            SessionEvent::ToolResult {
                ok: true, content, ..
            } => {
                if let Some(url) = erpc_ai::dashboard::unopened(&content) {
                    self.note(Tone::Info, t!("tui.open_dashboard", url));
                }
            }
            SessionEvent::Error { message } => self.note(Tone::Error, message),
            SessionEvent::SizeRefused { size } => {
                self.size = None;
                self.note(Tone::Warn, t!("tui.size.refused", size));
            }
            SessionEvent::Compacted { .. } => {
                self.note(Tone::Info, t!("tui.compacted"));
            }
            SessionEvent::Aborted { .. } => {
                self.note(Tone::Warn, t!("tui.stopped"));
            }
            _ => {}
        }
    }
}
