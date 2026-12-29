// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// `rows` inside a rounded frame, or as they are where the frame does not
/// fit in `width`.
pub(super) fn framed(rows: Vec<Vec<Span<'static>>>, width: usize) -> Vec<Line<'static>> {
    let inner = rows
        .iter()
        .map(|spans| Line::from(spans.clone()).width())
        .max()
        .unwrap_or(0);
    let border = Style::new().fg(Color::Cyan).add_modifier(Modifier::DIM);
    let mut out = Vec::new();
    if inner + 4 <= width {
        out.push(Line::from(Span::styled(
            format!("╭{}╮", "─".repeat(inner + 2)),
            border,
        )));
        for spans in rows {
            let pad = inner - Line::from(spans.clone()).width();
            let mut line = vec![Span::styled("│ ", border)];
            line.extend(spans);
            line.push(Span::raw(" ".repeat(pad)));
            line.push(Span::styled(" │", border));
            out.push(Line::from(line));
        }
        out.push(Line::from(Span::styled(
            format!("╰{}╯", "─".repeat(inner + 2)),
            border,
        )));
    } else {
        out.extend(rows.into_iter().map(Line::from));
    }
    out
}

/// A confirmation: a marked, bold title, then the labels dimmed and
/// lined up and the values plain, so the facts read apart from the words
/// around them.
pub(super) fn ask_lines(
    out: &mut Vec<Line<'static>>,
    title: &str,
    rows: &[(String, String)],
    width: usize,
) {
    use unicode_width::UnicodeWidthStr as _;
    push_wrapped(
        out,
        &Span::styled(
            "◆ ",
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        ),
        &[Span::styled(
            title.to_owned(),
            Style::new().add_modifier(Modifier::BOLD),
        )],
        width,
    );
    let label_width = rows
        .iter()
        .map(|(label, _)| label.width())
        .max()
        .unwrap_or(0);
    for (label, value) in rows {
        let pad = " ".repeat(label_width - label.width());
        push_wrapped(
            out,
            &Span::raw("  "),
            &[
                Span::styled(format!("{label}{pad}  "), dim()),
                Span::raw(value.clone()),
            ],
            width,
        );
    }
}

pub(super) fn dim() -> Style {
    Style::new().fg(Color::DarkGray)
}

/// Adds `spans` to `out`, wrapped to `width`, the first row led by `lead`
/// and the rest indented to match.
pub(super) fn push_wrapped(
    out: &mut Vec<Line<'static>>,
    lead: &Span<'static>,
    spans: &[Span<'_>],
    width: usize,
) {
    for (i, row) in wrap(spans, width).into_iter().enumerate() {
        let mut line = vec![if i == 0 {
            lead.clone()
        } else {
            Span::raw("  ")
        }];
        line.extend(row);
        out.push(Line::from(line));
    }
}

/// Wraps styled text to `width` columns. A row breaks at its last space,
/// as English and Russian wrap, or between two characters where either is
/// a wide (CJK) one, as Japanese and Chinese wrap, whichever comes later;
/// never before closing punctuation such as `。` or `）`, nor after an
/// opening one. A word longer than the row breaks anywhere.
pub(super) fn wrap(spans: &[Span<'_>], width: usize) -> Vec<Vec<Span<'static>>> {
    let width = width.max(1);
    let mut rows: Vec<Vec<(char, Style)>> = Vec::new();
    let mut row: Vec<(char, Style)> = Vec::new();
    let mut row_width = 0;
    let cells = spans
        .iter()
        .flat_map(|span| span.content.chars().map(move |c| (c, span.style)));
    for (c, style) in cells {
        let w = c.width().unwrap_or(0);
        if row_width + w > width && !row.is_empty() {
            let last = row.last().map_or(' ', |(ch, _)| *ch);
            if c != ' ' && breaks_between(last, c) {
                rows.push(std::mem::take(&mut row));
            } else if let Some(at) = (1..row.len())
                .rev()
                .find(|&i| row[i].0 == ' ' || breaks_between(row[i - 1].0, row[i].0))
            {
                let rest = row.split_off(at);
                rows.push(std::mem::replace(&mut row, rest));
                // A space the row broke at is not carried over.
                if row.first().is_some_and(|(ch, _)| *ch == ' ') {
                    row.remove(0);
                }
            } else {
                rows.push(std::mem::take(&mut row));
            }
            row_width = row.iter().map(|(ch, _)| ch.width().unwrap_or(0)).sum();
            if row_width + w > width && !row.is_empty() {
                rows.push(std::mem::take(&mut row));
                row_width = 0;
            }
            if c == ' ' && row.is_empty() {
                continue;
            }
        }
        row.push((c, style));
        row_width += w;
    }
    rows.push(row);
    rows.into_iter()
        .map(|row| {
            let mut spans: Vec<Span<'static>> = Vec::new();
            for (c, style) in row {
                match spans.last_mut() {
                    Some(last) if last.style == style => last.content.to_mut().push(c),
                    _ => spans.push(Span::styled(c.to_string(), style)),
                }
            }
            spans
        })
        .collect()
}

/// Whether a row may end after `before` and the next start with `after`
/// with no space between them: beside a wide character, as CJK text does,
/// unless that would start a row with closing punctuation or end one with
/// opening punctuation.
pub(super) fn breaks_between(before: char, after: char) -> bool {
    const NO_START: &str = "、。，．・：；？！）」』】〉》〕｝ー々〜…%％,.:;?!)]}";
    const NO_END: &str = "（「『【〈《〔｛([{";
    let wide = |c: char| c.width().unwrap_or(0) > 1;
    before != ' '
        && (wide(before) || wide(after))
        && !NO_START.contains(after)
        && !NO_END.contains(before)
}

/// The box's text as rows of at most `width` columns, and the row and
/// column of the cursor in them.
pub(super) fn input_rows(
    input: &str,
    cursor: usize,
    width: usize,
) -> (Vec<String>, (usize, usize)) {
    let width = width.max(1);
    let mut rows = vec![String::new()];
    let mut col = 0;
    let mut at = None;
    for (i, c) in input.char_indices() {
        if i == cursor {
            at = Some((rows.len() - 1, col));
        }
        if c == '\n' {
            rows.push(String::new());
            col = 0;
            continue;
        }
        let w = c.width().unwrap_or(0);
        if col + w > width {
            rows.push(String::new());
            col = 0;
        }
        if let Some(row) = rows.last_mut() {
            row.push(c);
        }
        col += w;
    }
    let (row, col) = at.unwrap_or((rows.len() - 1, col));
    // A cursor at the end of a full row sits at the start of the next.
    if col >= width {
        if row + 1 == rows.len() {
            rows.push(String::new());
        }
        return (rows, (row + 1, 0));
    }
    (rows, (row, col))
}
