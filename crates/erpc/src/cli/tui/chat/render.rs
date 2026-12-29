// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl App {
    pub(super) fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        let suggestions = self.suggestions();
        let box_width = usize::from(area.width.saturating_sub(4)).max(4);
        let (rows, _) = input_rows(&self.input, self.cursor, box_width - 2);
        let input_height = match &self.picker {
            Some(picker) => picker.height(),
            None => rows.len().clamp(1, MAX_INPUT_ROWS),
        };
        let [body, hints_above, status, input, hints] = Layout::vertical([
            Constraint::Min(1),
            Constraint::Length(u16::try_from(suggestions.len()).unwrap_or(0)),
            Constraint::Length(1),
            Constraint::Length(u16::try_from(input_height).unwrap_or(1) + 2),
            Constraint::Length(1),
        ])
        .areas(area);

        self.render_conversation(frame, body);
        let suggestion_lines: Vec<Line> = suggestions
            .iter()
            .enumerate()
            .map(|(i, (name, what))| {
                let name_style = if i == 0 {
                    Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::new().fg(Color::Cyan)
                };
                Line::from(vec![
                    Span::raw("  "),
                    Span::styled(format!("{name:<8}"), name_style),
                    Span::styled(what.clone(), dim()),
                ])
            })
            .collect();
        frame.render_widget(Paragraph::new(suggestion_lines), hints_above);
        frame.render_widget(Paragraph::new(self.status_line()), status);
        let hint = if let Some(picker) = &self.picker {
            let block = Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::new().fg(Color::Yellow));
            frame.render_widget(Paragraph::new(picker.lines()).block(block), input);
            picker.hint()
        } else {
            self.render_input(frame, input);
            t!("tui.hint")
        };
        frame.render_widget(Paragraph::new(Span::styled(hint, dim())), hints);

        if !self.look.color {
            for cell in &mut frame.buffer_mut().content {
                cell.fg = Color::Reset;
                cell.bg = Color::Reset;
            }
        }
    }

    pub(super) fn render_conversation(&mut self, frame: &mut Frame, body: Rect) {
        let inner = Rect {
            x: body.x + 1,
            width: body.width.saturating_sub(2),
            ..body
        };
        let lines = self.conversation(usize::from(inner.width));
        let height = usize::from(inner.height);
        self.page = height.saturating_sub(2).max(1);
        self.max_top = lines.len().saturating_sub(height);
        let top = match self.top {
            Some(top) if top < self.max_top => top,
            _ => {
                self.top = None;
                self.max_top
            }
        };
        let shown: Vec<Line> = lines.into_iter().skip(top).take(height).collect();
        frame.render_widget(Paragraph::new(shown), inner);
    }

    pub(super) fn status_line(&self) -> Line<'static> {
        let mut spans = vec![Span::raw(" ")];
        if let Some(busy) = &self.busy {
            let elapsed = busy.started.elapsed();
            #[allow(clippy::cast_possible_truncation)]
            let spin = SPINNER[(elapsed.as_millis() / 80) as usize % SPINNER.len()];
            let doing = if busy.abort.is_none() {
                t!("tui.status.stopping")
            } else if busy.first_word.is_some() {
                t!("tui.status.writing")
            } else {
                t!("tui.status.thinking")
            };
            spans.push(Span::styled(
                format!("{spin} "),
                Style::new().fg(Color::Cyan),
            ));
            spans.push(Span::raw(format!("{doing} {:.1}s", elapsed.as_secs_f64())));
            spans.push(Span::styled(
                if self.picker.is_some() {
                    t!("tui.status.waiting_for_pick")
                } else {
                    t!("tui.status.esc_to_stop")
                },
                dim(),
            ));
        }
        if !self.queue.is_empty() {
            let queued = tn!("tui.status.queued", self.queue.len());
            spans.push(Span::styled(queued, Style::new().fg(Color::Yellow)));
        }
        if self.top.is_some() {
            spans.push(Span::styled(t!("tui.status.scrolled_back"), dim()));
        }
        Line::from(spans)
    }

    pub(super) fn render_input(&self, frame: &mut Frame, area: Rect) {
        let border = if self.busy.is_some() {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new().fg(Color::Cyan)
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(border);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let width = usize::from(inner.width).saturating_sub(2).max(1);
        let (rows, (row, col)) = input_rows(&self.input, self.cursor, width);
        let visible = usize::from(inner.height).max(1);
        let skip = (row + 1).saturating_sub(visible);
        let prompt = Span::styled(
            "› ",
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        );
        let lines: Vec<Line> = if self.input.is_empty() {
            let mut line = vec![prompt];
            match self.guess() {
                Some(guess) => {
                    line.push(Span::styled(guess.to_owned(), dim()));
                    line.push(Span::styled(
                        t!("tui.placeholder.tab"),
                        dim().add_modifier(Modifier::ITALIC),
                    ));
                }
                None => line.push(Span::styled(self.placeholder(), dim())),
            }
            vec![Line::from(line)]
        } else {
            rows.iter()
                .enumerate()
                .skip(skip)
                .take(visible)
                .map(|(i, text)| {
                    let lead = if i == 0 {
                        prompt.clone()
                    } else {
                        Span::raw("  ")
                    };
                    Line::from(vec![lead, Span::raw(text.clone())])
                })
                .collect()
        };
        frame.render_widget(Paragraph::new(lines), inner);
        let x = inner.x + 2 + u16::try_from(col).unwrap_or(0);
        let y = inner.y + u16::try_from(row - skip).unwrap_or(0);
        frame.set_cursor_position(Position::new(x.min(inner.right()), y));
    }

    /// The guess at the next message, while it is shown in the box.
    pub(super) fn guess(&self) -> Option<&str> {
        self.next
            .as_deref()
            .filter(|_| self.input.is_empty() && self.busy.is_none())
    }

    /// What the empty box says when there is no guess to show.
    pub(super) fn placeholder(&self) -> String {
        if self.busy.is_some() {
            t!("tui.placeholder.busy")
        } else {
            t!("tui.placeholder.idle")
        }
    }

    /// The whole conversation, wrapped to `width`.
    pub(super) fn conversation(&self, width: usize) -> Vec<Line<'static>> {
        let mut out = self.intro_lines(width);
        let content = width.saturating_sub(2).max(1);
        for entry in &self.entries {
            out.push(Line::default());
            match entry {
                Entry::User(text) => {
                    let style = Style::new().add_modifier(Modifier::BOLD);
                    for (i, para) in text.split('\n').enumerate() {
                        let lead = if i == 0 {
                            Span::styled(
                                "› ",
                                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                            )
                        } else {
                            Span::raw("  ")
                        };
                        push_wrapped(
                            &mut out,
                            &lead,
                            &[Span::styled(para.to_owned(), style)],
                            content,
                        );
                    }
                }
                Entry::Answer { text, footer } => {
                    let mut markdown = Markdown::default();
                    for (i, para) in text.trim_end().split('\n').enumerate() {
                        let lead = if i == 0 {
                            Span::styled("● ", Style::new().fg(Color::Cyan))
                        } else {
                            Span::raw("  ")
                        };
                        push_wrapped(&mut out, &lead, &markdown.line(para), content);
                    }
                    if let Some(footer) = footer {
                        out.push(Line::from(Span::styled(format!("  {footer}"), dim())));
                    }
                }
                Entry::Ask { title, rows } => ask_lines(&mut out, title, rows, content),
                Entry::Note(tone, text) => {
                    let style = match tone {
                        Tone::Info => dim(),
                        Tone::Warn => Style::new().fg(Color::Yellow),
                        Tone::Error => Style::new().fg(Color::Red),
                        Tone::Question => Style::new().add_modifier(Modifier::BOLD),
                        Tone::Done => Style::new().fg(Color::Green),
                        Tone::Picked => Style::new().fg(Color::Cyan),
                    };
                    for para in text.split('\n') {
                        push_wrapped(
                            &mut out,
                            &Span::raw("  "),
                            &[Span::styled(para.to_owned(), style)],
                            content,
                        );
                    }
                }
            }
        }
        out
    }

    /// The header: the ERPC mark, and beside it who is signed in and
    /// where; then what to try.
    pub(super) fn intro_lines(&self, width: usize) -> Vec<Line<'static>> {
        use unicode_width::UnicodeWidthStr as _;
        let dim_text = |text: &str| Span::styled(text.to_owned(), dim());
        let labels = [
            t!("tui.intro.user"),
            t!("tui.intro.signed_in"),
            t!("tui.intro.chain"),
            t!("tui.intro.plan"),
        ];
        // The values line up after the longest label, and at column 10 at
        // least.
        let column = labels
            .iter()
            .map(|l| l.width() + 2)
            .max()
            .unwrap_or(0)
            .max(10);
        let [user, signed_in, chain_label, plan_label] = labels.map(|text| {
            let pad = column.saturating_sub(text.width());
            Span::styled(format!("{text}{}", " ".repeat(pad)), dim())
        });
        let chain = match &self.intro.chain {
            Some(chain) => vec![Span::raw(chain.clone())],
            None => vec![dim_text(&t!("tui.intro.chain_not_set"))],
        };
        let mut beside: Vec<Vec<Span<'static>>> = vec![
            vec![
                Span::styled("ERPC AI", Style::new().add_modifier(Modifier::BOLD)),
                dim_text(&format!(" v{}", env!("CARGO_PKG_VERSION"))),
            ],
            vec![
                user,
                Span::styled(
                    self.intro.account.clone(),
                    Style::new().add_modifier(Modifier::BOLD),
                ),
            ],
            vec![signed_in, Span::raw(self.intro.store.clone())],
            [vec![chain_label], chain].concat(),
        ];
        if let Some(plan) = &self.intro.plan {
            beside.insert(2, vec![plan_label, Span::raw(plan.clone())]);
        }
        // The mark on the left with the text in its middle rows, or the
        // text alone where there is no mark.
        let mark = mark::rows(self.look);
        let rows: Vec<Vec<Span<'static>>> = if mark.is_empty() {
            beside.into_iter().collect()
        } else {
            // A blank row above and below, so the mark does not touch the
            // frame.
            let mark: Vec<Vec<Span<'static>>> = std::iter::once(Vec::new())
                .chain(mark.into_iter().map(|row| {
                    let mut row = row;
                    row.insert(0, Span::raw(" "));
                    row
                }))
                .chain(std::iter::once(Vec::new()))
                .collect();
            let first = (mark.len() - beside.len()).div_ceil(2);
            let mut beside = beside.into_iter();
            let mark_width = mark::WIDTH + 1;
            mark.into_iter()
                .enumerate()
                .map(|(i, mut row)| {
                    if i >= first
                        && let Some(text) = beside.next()
                    {
                        let drawn = Line::from(row.clone()).width();
                        row.push(Span::raw(" ".repeat(mark_width - drawn + 3)));
                        row.extend(text);
                    }
                    row
                })
                .collect()
        };
        let mut out = framed(rows, width);
        // That the other side is an AI system, before anything is asked,
        // wrapped so a narrow terminal shows all of it.
        out.push(Line::default());
        push_wrapped(
            &mut out,
            &Span::raw("  "),
            &[Span::styled(t!("ai.disclosure"), dim())],
            width.saturating_sub(2),
        );
        out.push(Line::default());
        out.push(Line::from(Span::styled(
            format!("  {}", t!("tui.intro.try")),
            dim(),
        )));
        let tries = [
            t!("tui.intro.try_validator"),
            t!("tui.intro.try_rpc"),
            t!("tui.intro.try_vps"),
        ];
        for text in tries {
            out.push(Line::from(vec![
                Span::styled("  › ", Style::new().fg(Color::Cyan)),
                Span::raw(text),
            ]));
        }
        out
    }
}
