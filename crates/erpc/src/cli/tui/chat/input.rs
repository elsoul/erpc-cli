// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl App {
    pub(super) fn on_event(&mut self, event: &Event) -> Option<Action> {
        let before = self.input.clone();
        let action = self.on_input(event);
        // Any change to the box hides the guess, and outdates one on its
        // way.
        if self.input != before {
            self.edits += 1;
            self.next = None;
        }
        action
    }

    pub(super) fn on_input(&mut self, event: &Event) -> Option<Action> {
        match event {
            // While a tool waits, only its answer is taken; Ctrl still works,
            // and so does scrolling: a question taller than the screen (a
            // long post) must be readable from its title before it is
            // answered.
            Event::Key(key)
                if key.kind != KeyEventKind::Release
                    && self.picker.is_some()
                    && !key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                let shift = key.modifiers.contains(KeyModifiers::SHIFT);
                match key.code {
                    KeyCode::PageUp => self.scroll_up(self.page),
                    KeyCode::PageDown => self.scroll_down(self.page),
                    KeyCode::Up if shift => self.scroll_up(3),
                    KeyCode::Down if shift => self.scroll_down(3),
                    code => self.answer(code),
                }
                None
            }
            Event::Key(key) if key.kind != KeyEventKind::Release => self.on_key(*key),
            Event::Paste(text) if self.picker.is_none() => {
                self.insert(&text.replace("\r\n", "\n").replace('\r', "\n"));
                None
            }
            _ => None,
        }
    }

    pub(super) fn on_key(&mut self, key: KeyEvent) -> Option<Action> {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return self.on_control_key(key.code);
        }
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        match key.code {
            KeyCode::Char(c) => {
                self.insert(c.encode_utf8(&mut [0; 4]));
                None
            }
            KeyCode::Enter
                if key
                    .modifiers
                    .intersects(KeyModifiers::SHIFT | KeyModifiers::ALT) =>
            {
                self.insert("\n");
                None
            }
            KeyCode::Enter => self.submit(),
            KeyCode::Backspace => {
                if let Some(prev) = self.input[..self.cursor].chars().next_back() {
                    self.cursor -= prev.len_utf8();
                    self.input.remove(self.cursor);
                }
                None
            }
            KeyCode::Delete => {
                if self.cursor < self.input.len() {
                    self.input.remove(self.cursor);
                }
                None
            }
            KeyCode::Left => {
                if let Some(prev) = self.input[..self.cursor].chars().next_back() {
                    self.cursor -= prev.len_utf8();
                }
                None
            }
            KeyCode::Right => {
                if let Some(next) = self.input[self.cursor..].chars().next() {
                    self.cursor += next.len_utf8();
                }
                None
            }
            KeyCode::Home => {
                self.cursor = self.line_start();
                None
            }
            KeyCode::End => {
                self.cursor = self.line_end();
                None
            }
            KeyCode::Up if shift => {
                self.scroll_up(3);
                None
            }
            KeyCode::Down if shift => {
                self.scroll_down(3);
                None
            }
            KeyCode::Up if !self.input.contains('\n') => {
                let at = self.recall_at.unwrap_or(self.recall.len());
                if let Some(at) = at.checked_sub(1) {
                    self.recall_at = Some(at);
                    self.set_input(self.recall[at].clone());
                }
                None
            }
            KeyCode::Down if !self.input.contains('\n') => {
                if let Some(at) = self.recall_at {
                    if at + 1 < self.recall.len() {
                        self.recall_at = Some(at + 1);
                        self.set_input(self.recall[at + 1].clone());
                    } else {
                        self.recall_at = None;
                        self.set_input(String::new());
                    }
                }
                None
            }
            KeyCode::PageUp => {
                self.scroll_up(self.page);
                None
            }
            KeyCode::PageDown => {
                self.scroll_down(self.page);
                None
            }
            KeyCode::Esc => {
                self.stop();
                None
            }
            KeyCode::Tab => {
                self.complete();
                None
            }
            _ => None,
        }
    }

    /// Tab: the command being typed, or in the empty box the guess at the
    /// next message, for the person to edit or send.
    pub(super) fn complete(&mut self) {
        if let Some((name, _)) = self.suggestions().first() {
            self.set_input((*name).to_owned());
        } else if self.input.is_empty()
            && let Some(next) = self.next.take()
        {
            self.set_input(next);
        }
    }

    /// Keys held with Ctrl, which edit the box like a shell line does.
    pub(super) fn on_control_key(&mut self, code: KeyCode) -> Option<Action> {
        match code {
            KeyCode::Char('c') => {
                if self.stop() {
                    None
                } else if self.input.is_empty() {
                    Some(Action::Quit)
                } else {
                    self.set_input(String::new());
                    None
                }
            }
            KeyCode::Char('d') => {
                (self.input.is_empty() && self.busy.is_none()).then_some(Action::Quit)
            }
            KeyCode::Char('j') => {
                self.insert("\n");
                None
            }
            KeyCode::Char('a') => {
                self.cursor = self.line_start();
                None
            }
            KeyCode::Char('e') => {
                self.cursor = self.line_end();
                None
            }
            KeyCode::Char('u') => {
                let start = self.line_start();
                self.input.replace_range(start..self.cursor, "");
                self.cursor = start;
                None
            }
            KeyCode::Char('w') => {
                let before = &self.input[..self.cursor];
                let kept = before.trim_end().len();
                let start = before[..kept]
                    .rfind(char::is_whitespace)
                    .map_or(0, |i| i + 1);
                self.input.replace_range(start..self.cursor, "");
                self.cursor = start;
                None
            }
            _ => None,
        }
    }

    pub(super) fn submit(&mut self) -> Option<Action> {
        let text = self.input.trim().to_owned();
        if text.is_empty() {
            return None;
        }
        self.set_input(String::new());
        if crate::ai::is_node_check_command(&text) {
            self.note(Tone::Warn, t!("node_check.retired"));
            return None;
        }
        if let Some(reply) = crate::ai::security_check_reply(&text) {
            self.note(Tone::Warn, reply);
            return None;
        }
        self.recall.push(text.clone());
        self.recall_at = None;
        match text.as_str() {
            "/exit" | "/quit" => Some(Action::Quit),
            "/new" | "/clear" => Some(Action::Reset),
            "/help" => {
                let help = help();
                self.note(Tone::Info, help);
                None
            }
            // Before the arm below: `/model xlarge` has a space in it, and
            // would go to the assistant as a message.
            command if command == "/model" || command.starts_with("/model ") => {
                match size_asked(&command["/model".len()..]) {
                    Ok(asked) => Some(Action::Size(asked)),
                    Err(why) => {
                        self.note(Tone::Warn, why);
                        None
                    }
                }
            }
            command if command.starts_with('/') && !command.contains(char::is_whitespace) => {
                self.note(Tone::Warn, t!("tui.unknown_command", command));
                None
            }
            _ => Some(Action::Send(text)),
        }
    }

    pub(super) fn set_input(&mut self, text: String) {
        self.cursor = text.len();
        self.input = text;
    }

    pub(super) fn insert(&mut self, text: &str) {
        self.input.insert_str(self.cursor, text);
        self.cursor += text.len();
    }

    pub(super) fn line_start(&self) -> usize {
        self.input[..self.cursor].rfind('\n').map_or(0, |i| i + 1)
    }

    pub(super) fn line_end(&self) -> usize {
        self.input[self.cursor..]
            .find('\n')
            .map_or(self.input.len(), |i| self.cursor + i)
    }

    pub(super) fn scroll_up(&mut self, rows: usize) {
        let from = self.top.unwrap_or(self.max_top);
        self.top = Some(from.saturating_sub(rows));
    }

    pub(super) fn scroll_down(&mut self, rows: usize) {
        if let Some(top) = self.top {
            let top = top + rows;
            self.top = (top < self.max_top).then_some(top);
        }
    }

    /// The commands matching what has been typed, while a command is being
    /// typed.
    pub(super) fn suggestions(&self) -> Vec<(&'static str, String)> {
        if !self.input.starts_with('/') || self.input.contains(char::is_whitespace) {
            return Vec::new();
        }
        COMMANDS
            .iter()
            .filter(|name| name.starts_with(self.input.as_str()))
            .map(|name| (*name, command_about(name)))
            .collect()
    }
}
