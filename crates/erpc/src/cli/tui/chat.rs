// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The console: the conversation above, a box to type in fixed below, and
//! the state of the answer being written between them.
//!
//! The session runs inside this loop rather than on a task of its own. A
//! turn is a future that owns the session while it runs and hands it back
//! when it ends, and the loop polls it alongside the keyboard. Its events
//! come through a channel, so drawing never waits on the network and the
//! box can be typed in while an answer is being written.

use std::collections::VecDeque;
use std::pin::Pin;
use std::time::{Duration, Instant};

use crossterm::event::{
    DisableBracketedPaste, EnableBracketedPaste, Event, EventStream, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers, KeyboardEnhancementFlags, PopKeyboardEnhancementFlags,
    PushKeyboardEnhancementFlags,
};
use erpc_ai::confirm::{Allow, Answer, Confirm, Confirmation, Question};
use erpc_ai::session::{Access, Session, SessionEvent, Turn};
use erpc_api::ai::Size;
use futures_util::StreamExt as _;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph};
use ratatui::{DefaultTerminal, Frame};
use tokio::sync::{mpsc, oneshot};
use unicode_width::UnicodeWidthChar as _;

use super::markdown::Markdown;
use super::picker::{Picker, Said};
use super::{Look, mark};
use crate::ai::conversations::Record;

/// Who is signed in and where, for the top of the conversation.
pub(crate) struct Intro {
    /// The account, as it should be shown.
    pub account: String,
    /// Where the session is kept.
    pub store: String,
    /// The configured chain, if any.
    pub chain: Option<String>,
    /// The AI plan and what is left of it, when it could be read.
    pub plan: Option<String>,
}

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// The most rows the box grows to before it scrolls.
const MAX_INPUT_ROWS: usize = 6;
/// The commands.
const COMMANDS: &[&str] = &["/new", "/model", "/help", "/exit"];

type Running<A> = Pin<Box<dyn Future<Output = (Session<A>, Turn)>>>;
/// A guess at the next message being fetched, and the count of edits to the
/// box when it was asked for.
type Guessing = (u64, Pin<Box<dyn Future<Output = Option<String>>>>);
/// A tool asking the person, and where the answer goes.
enum Asking {
    YesNo(Confirmation, oneshot::Sender<bool>),
    /// A yes or no that can also allow the same until the console ends.
    Allow(Confirmation, oneshot::Sender<Allow>),
    Choice(Question, oneshot::Sender<Answer>),
}

/// Asks through the console: the question goes to the screen loop, which
/// shows it and sends back what the person picked.
struct ConsoleConfirm(mpsc::UnboundedSender<Asking>);

impl Confirm for ConsoleConfirm {
    fn confirm<'a>(&'a self, ask: &'a Confirmation) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            if self.0.send(Asking::YesNo(ask.clone(), reply)).is_err() {
                return false;
            }
            // The console gone, or the turn stopped, is a no.
            answer.await.unwrap_or(false)
        })
    }

    fn allow<'a>(&'a self, ask: &'a Confirmation) -> Pin<Box<dyn Future<Output = Allow> + 'a>> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            if self.0.send(Asking::Allow(ask.clone(), reply)).is_err() {
                return Allow::No;
            }
            answer.await.unwrap_or(Allow::No)
        })
    }

    fn choose<'a>(&'a self, question: &'a Question) -> Pin<Box<dyn Future<Output = Answer> + 'a>> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            if self
                .0
                .send(Asking::Choice(question.clone(), reply))
                .is_err()
            {
                return Answer::OwnWords;
            }
            answer.await.unwrap_or(Answer::OwnWords)
        })
    }
}

/// One thing in the conversation.
enum Entry {
    User(String),
    Answer {
        text: String,
        footer: Option<String>,
    },
    Note(Tone, String),
    /// What a tool asks before it changes the account: a title, then each
    /// label and value.
    Ask {
        title: String,
        rows: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone, Copy)]
enum Tone {
    Info,
    Warn,
    Error,
    /// A question the model asks, to pick an answer to.
    Question,
    /// A yes.
    Done,
    /// What was picked.
    Picked,
}

/// The answer being written.
struct Busy {
    started: Instant,
    first_word: Option<Duration>,
    abort: Option<oneshot::Sender<()>>,
}

/// What a key asks the loop to do.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Send(String),
    Reset,
    /// `/model`: show the size, or put the conversation on one.
    Size(SizeAsked),
    Quit,
}

/// Runs the console until the operator leaves.
///
/// # Errors
///
/// Returns an error when the terminal cannot be read or drawn to.
pub(crate) async fn run<A: Access + 'static>(
    terminal: &mut DefaultTerminal,
    session: Session<A>,
    look: Look,
    intro: Intro,
    record: &mut Record,
) -> std::io::Result<()> {
    // Shift+Enter can only be told apart from Enter where the terminal
    // reports modifiers; where it does not, Alt+Enter and Ctrl+J still work.
    let enhanced = matches!(
        crossterm::terminal::supports_keyboard_enhancement(),
        Ok(true)
    );
    let mut out = std::io::stdout();
    if enhanced {
        crossterm::execute!(
            out,
            PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
        )?;
    }
    crossterm::execute!(out, EnableBracketedPaste)?;
    let mut app = App::new(look, intro);
    app.size = session.size();
    if app.size.is_some() {
        app.note(Tone::Info, size_set(app.size));
    }
    let (history, _, _) = session.snapshot();
    if !history.is_empty() {
        let whole: Vec<serde_json::Value> =
            session.archived().iter().chain(history).cloned().collect();
        app.replay(&whole, record.id());
    }
    let (asks, asked) = mpsc::unbounded_channel();
    let session = session.with_confirm(Box::new(ConsoleConfirm(asks)));
    let result = run_loop(terminal, session, app, record, asked).await;
    let _ = crossterm::execute!(out, DisableBracketedPaste);
    if enhanced {
        let _ = crossterm::execute!(out, PopKeyboardEnhancementFlags);
    }
    result
}

async fn run_loop<A: Access + 'static>(
    terminal: &mut DefaultTerminal,
    session: Session<A>,
    mut app: App,
    record: &mut Record,
    mut asked: mpsc::UnboundedReceiver<Asking>,
) -> std::io::Result<()> {
    let mut idle = Some(session);
    let mut running: Option<Running<A>> = None;
    let mut guessing: Option<Guessing> = None;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(80));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        terminal.draw(|frame| app.render(frame))?;
        let mut actions = Vec::new();
        tokio::select! {
            _ = tick.tick(), if app.busy.is_some() => {}
            event = events.next() => match event {
                Some(Ok(event)) => actions.extend(app.on_event(&event)),
                Some(Err(e)) => return Err(e),
                None => return Ok(()),
            },
            Some(event) = rx.recv() => app.on_session(event),
            Some(asking) = asked.recv() => app.ask(asking),
            guess = async {
                match guessing.as_mut() {
                    Some((_, guess)) => guess.await,
                    None => core::future::pending().await,
                }
            },
                if guessing.is_some() =>
            {
                if let (Some((at, _)), Some(guess)) = (guessing.take(), guess) {
                    app.offer(guess, at);
                }
            }
            (session, turn) = async {
                match running.as_mut() {
                    Some(turn) => turn.await,
                    None => core::future::pending().await,
                }
            },
                if running.is_some() =>
            {
                running = None;
                while let Ok(event) = rx.try_recv() {
                    app.on_session(event);
                }
                app.busy = None;
                // A question the stopped turn left is no longer asked.
                app.picker = None;
                // Saved after every turn, so leaving loses nothing: one
                // stopped part way keeps the tool calls it made.
                if app.leaves_after(record.keep(&session)) {
                    return Ok(());
                }
                // A guess at what comes next, asked for apart from the
                // session so the box is never kept waiting for it; only
                // after an answer, with nothing typed or waiting to go.
                if turn == Turn::Answered
                    && app.queue.is_empty()
                    && app.input.is_empty()
                    && let Some(next) = session.next_message()
                {
                    guessing = Some((app.edits, Box::pin(next.fetch())));
                }
                idle = Some(session);
                if let Some(next) = app.queue.pop_front() {
                    actions.push(Action::Send(next));
                }
            }
        }
        // Typing makes a guess still on its way pointless.
        if guessing.as_ref().is_some_and(|(at, _)| *at != app.edits) {
            guessing = None;
        }
        for action in actions {
            if matches!(action, Action::Send(_) | Action::Reset) {
                guessing = None;
            }
            match action {
                Action::Quit => {
                    if app.leave() {
                        return Ok(());
                    }
                }
                Action::Reset => {
                    if let Some(session) = idle.as_mut() {
                        session.reset();
                        match Record::new() {
                            Ok(fresh) => *record = fresh,
                            Err(e) => app.note(Tone::Warn, e),
                        }
                        app.restart();
                    } else {
                        app.note(Tone::Warn, t!("tui.wait_first"));
                    }
                }
                Action::Size(asked) => app.on_size(idle.as_mut(), asked),
                Action::Send(text) => match idle.take() {
                    Some(session) => running = Some(app.start(session, text, tx.clone())),
                    None => app.queue.push_back(text),
                },
            }
        }
    }
}

struct App {
    /// The size the person put the conversation on; none when each turn's
    /// words decide it.
    size: Option<Size>,
    look: Look,
    intro: Intro,
    entries: Vec<Entry>,
    input: String,
    /// Where the cursor is in `input`, in bytes.
    cursor: usize,
    /// Messages sent while an answer was being written, in order.
    queue: VecDeque<String>,
    busy: Option<Busy>,
    /// The person asked to leave while a turn ran: the console closes once
    /// the turn has stopped and is saved.
    leaving: bool,
    /// The first row shown when scrolled back; `None` follows the end.
    top: Option<usize>,
    /// The last row the conversation can be scrolled to, from the last draw.
    max_top: usize,
    /// How far a page scrolls, from the last draw.
    page: usize,
    /// What was sent, for Up and Down.
    recall: Vec<String>,
    recall_at: Option<usize>,
    /// A question waiting for the person to pick, in place of the box.
    picker: Option<Picker>,
    /// The message the person is likely to send next, shown in the empty
    /// box for Tab to take.
    next: Option<String>,
    /// How many times the box's text has changed, so a guess asked for
    /// before the person typed is not shown after.
    edits: u64,
}

mod commands;
mod input;
mod layout;
mod render;
mod state;

use commands::{SizeAsked, SizeReply, command_about, help, size_asked, size_reply, size_set};
#[cfg(test)]
use layout::wrap;
use layout::{ask_lines, dim, framed, input_rows, push_wrapped};

#[cfg(test)]
mod tests;
