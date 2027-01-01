// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::{
    EligibleServer, Item, Line, Look, Posture, ReportFailure, Style, Todo, View, billing, grouped,
};

/// The report for `server`: its title, the counts, the three groups and
/// the charge (or why there is none), drawn as `look` says. `evidence`,
/// when given, follows under its own heading.
pub(in crate::node) fn render(
    server: &EligibleServer,
    posture: &Posture,
    model: &Result<billing::Receipt, ReportFailure>,
    request: &str,
    look: Look,
    evidence: Option<&str>,
) -> String {
    let ranked = model.as_ref().map_or(&[][..], billing::Receipt::findings);
    let view = View::of(posture, ranked);
    let bold = look.style(Style::new().bold());
    let mut out = Vec::new();
    let name = match server.region {
        Some(region) => format!("{} ({region})", server.rental.canonical_id()),
        None => server.rental.canonical_id(),
    };
    let title = t!("node_check.view_title", server = name);
    out.extend(
        hanging(&title, "", "  ", look.width)
            .into_iter()
            .map(|line| bold.apply_to(line).to_string()),
    );
    out.push(String::new());
    let counts = [
        tn!("node_check.view_count_look", view.look.len()),
        tn!("node_check.view_count_fine", view.fine.len()),
        tn!("node_check.view_count_unknown", view.open.len()),
    ]
    .join(" · ");
    out.extend(hanging(&counts, "  ", "  ", look.width));
    if !view.look.is_empty() {
        out.push(String::new());
        out.push(look.heading("⚠", t!("node_check.view_look"), Style::new().yellow()));
        for (index, item) in view.look.iter().enumerate() {
            look.item(&mut out, index + 1, item);
        }
    }
    if !view.fine.is_empty() {
        out.push(String::new());
        out.push(look.heading("✓", t!("node_check.view_fine"), Style::new().green()));
        for line in packed(&view.fine, look.width.saturating_sub(2)) {
            out.extend(hanging(&line, "  ", "    ", look.width));
        }
    }
    if !view.open.is_empty() {
        out.push(String::new());
        out.push(look.heading("?", t!("node_check.view_unknown"), Style::new().cyan()));
        for open in &view.open {
            out.extend(hanging(&open.text, "  ", "    ", look.width));
            out.extend(look.todo(&open.todo, "    "));
        }
    }
    out.push(String::new());
    let footer = match model {
        Ok(receipt) => tn!(
            "node_check.view_charged",
            receipt.charged(),
            charged = grouped(receipt.charged()),
            maximum = grouped(billing::MAXIMUM)
        ),
        Err(failure) => failure.message(request),
    };
    for line in footer.lines() {
        out.extend(hanging(line, "", "", look.width));
    }
    if let Some(evidence) = evidence {
        out.push(String::new());
        out.push(bold.apply_to(t!("node_check.view_details")).to_string());
        out.push(evidence.to_owned());
    }
    out.join("\n")
}

impl Look {
    /// A group's heading: its mark first when marks are drawn.
    pub(super) fn heading(self, mark: &str, text: String, style: Style) -> String {
        let text = if self.marks {
            format!("{mark} {text}")
        } else {
            text
        };
        self.style(style.bold()).apply_to(text).to_string()
    }

    /// A numbered result, its lines and what to do, each lined up with the
    /// result's words.
    pub(super) fn item(self, out: &mut Vec<String>, number: usize, item: &Item) {
        let number = format!("{number}.");
        let under = " ".repeat(3 + number.len());
        let bold = self.style(Style::new().bold());
        // The number takes as many columns as the indent under it.
        let mut text = hanging(&item.text, &under, &under, self.width);
        if let Some(first) = text.first_mut() {
            *first = format!("  {} {}", bold.apply_to(&number), &first[under.len()..]);
        }
        out.extend(text);
        for line in &item.lines {
            match line {
                Line::Words(words) => out.extend(hanging(words, &under, &under, self.width)),
                Line::Exact(exact) => out.push(format!("{under}{exact}")),
            }
        }
        for step in &item.todo {
            out.extend(self.todo(step, &under));
        }
    }

    /// What to do, after `→` at `indent`: a command whole, on one line
    /// whatever its length, so that it pastes as it is; words wrapped.
    pub(super) fn todo(self, todo: &Todo, indent: &str) -> Vec<String> {
        let arrow = self.style(Style::new().dim()).apply_to("→");
        match todo {
            Todo::Run(command) => vec![format!(
                "{indent}{arrow} {}",
                self.style(crate::cli::ui::blue()).apply_to(command)
            )],
            Todo::Words(words) => {
                let first = format!("{indent}→ ");
                let rest = format!("{indent}  ");
                hanging(words, &first, &rest, self.width)
                    .into_iter()
                    .enumerate()
                    .map(|(index, line)| {
                        if index == 0 {
                            format!("{indent}{arrow} {}", &line[first.len()..])
                        } else {
                            line
                        }
                    })
                    .collect()
            }
        }
    }
}

pub(super) fn columns(text: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(text)
}

/// Whether `c` takes two columns, as East Asian letters do: a line may
/// break before or after one without a space.
pub(super) fn wide(c: char) -> bool {
    unicode_width::UnicodeWidthChar::width(c) == Some(2)
}

/// `text` in lines that fit `width` columns: `first` before the first,
/// `rest` before each after it. Lines break at a space, or between wide
/// characters, never before closing punctuation, a prolonged sound mark or
/// a small kana, nor after opening punctuation; a word longer than a line
/// stays whole.
pub(super) fn hanging(text: &str, first: &str, rest: &str, width: usize) -> Vec<String> {
    const CLOSING: &str =
        "、。，．：；）」』】・ー！？ぁぃぅぇぉっゃゅょゎァィゥェォッャュョヮヵヶ”";
    const OPENING: &str = "（「『【“";
    // Pieces that stay together, each with whether a space came before it.
    let mut pieces: Vec<(String, bool)> = Vec::new();
    let mut piece = String::new();
    let mut spaced = false;
    let mut before: Option<char> = None;
    for c in text.chars() {
        if c == ' ' {
            if !piece.is_empty() {
                pieces.push((std::mem::take(&mut piece), spaced));
            }
            spaced = true;
            before = None;
            continue;
        }
        if let Some(previous) = before
            && (wide(previous) || wide(c))
            && !CLOSING.contains(c)
            && !OPENING.contains(previous)
        {
            pieces.push((std::mem::take(&mut piece), spaced));
            spaced = false;
        }
        piece.push(c);
        before = Some(c);
    }
    if !piece.is_empty() {
        pieces.push((piece, spaced));
    }
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for (piece, spaced) in pieces {
        let prefix = if lines.is_empty() { first } else { rest };
        let gap = usize::from(spaced && !line.is_empty());
        if !line.is_empty() && columns(prefix) + columns(&line) + gap + columns(&piece) > width {
            lines.push(format!("{prefix}{line}"));
            line = piece;
        } else {
            if gap == 1 {
                line.push(' ');
            }
            line.push_str(&piece);
        }
    }
    let prefix = if lines.is_empty() { first } else { rest };
    lines.push(format!("{prefix}{line}"));
    lines
}

/// The fine results, as many on a line as fit in `width` columns.
pub(super) fn packed(entries: &[String], width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for entry in entries {
        match lines.last_mut() {
            Some(line) if columns(line) + 3 + columns(entry) <= width => {
                line.push_str(" · ");
                line.push_str(entry);
            }
            _ => lines.push(entry.clone()),
        }
    }
    lines
}
