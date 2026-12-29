// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{COMMANDS, Size, Tone};

/// What a command does, in the language of the run.
pub(super) fn command_about(name: &str) -> String {
    match name {
        "/new" => t!("tui.commands.new"),
        "/model" => t!("tui.commands.model"),
        "/help" => t!("tui.commands.help"),
        _ => t!("tui.commands.exit"),
    }
}

/// What `/model` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SizeAsked {
    /// To be told the size in use: `/model` alone.
    Shown,
    /// To put the conversation on a size; none for `auto`.
    Put(Option<Size>),
}

/// What `/model` with `arg` after it asks for.
pub(super) fn size_asked(arg: &str) -> Result<SizeAsked, String> {
    match arg.trim() {
        "" => Ok(SizeAsked::Shown),
        "auto" => Ok(SizeAsked::Put(None)),
        name => name
            .parse::<Size>()
            .map(|size| SizeAsked::Put(Some(size)))
            .map_err(|_| t!("tui.size.unknown", size = name)),
    }
}

/// What the console says when the conversation is put on `size`.
pub(super) fn size_set(size: Option<Size>) -> String {
    match size {
        Some(Size::Xlarge) => t!("tui.size.xlarge"),
        Some(size) => t!("tui.size.set", size = size.name()),
        None => t!("tui.size.auto"),
    }
}

/// What the console does about `/model`.
#[derive(Debug)]
pub(super) enum SizeReply {
    /// Put the waiting session on this size (none: `auto`), and say so.
    Put(Option<Size>),
    /// Change nothing, and say this.
    Say(Tone, String),
}

/// What the console does about `asked`: `sizes_refused` says the service
/// turned the sizes down, `waiting` that a session waits for the next
/// message (no turn is running), and `current` is the size in use.
pub(super) fn size_reply(
    asked: SizeAsked,
    sizes_refused: bool,
    waiting: bool,
    current: Option<Size>,
) -> SizeReply {
    match asked {
        _ if sizes_refused => SizeReply::Say(Tone::Warn, t!("tui.size.unavailable")),
        SizeAsked::Shown => SizeReply::Say(Tone::Info, size_shown(current)),
        SizeAsked::Put(size) if waiting => SizeReply::Put(size),
        SizeAsked::Put(_) => SizeReply::Say(Tone::Warn, t!("tui.wait_first")),
    }
}

/// The size in use and the ones to pick from, for `/model` alone.
pub(super) fn size_shown(size: Option<Size>) -> String {
    let current = size.map_or("auto", Size::name);
    format!(
        "{}\n{}",
        t!("tui.size.current", size = current),
        t!("tui.size.choices")
    )
}

/// The commands and the keys, for `/help`.
pub(super) fn help() -> String {
    let mut lines: Vec<String> = COMMANDS
        .iter()
        .map(|name| format!("{name:<7} {}", command_about(name)))
        .collect();
    lines.push(String::new());
    lines.push(t!("tui.help.keys"));
    lines.join("\n")
}
