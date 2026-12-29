// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Shows the splash until `connect` finishes and the animation has played
/// (or been skipped with a key). `connect` gives back what the console
/// needs and the account to show.
///
/// # Errors
///
/// Returns an error when the terminal cannot be drawn to.
pub(crate) async fn play<T>(
    terminal: &mut DefaultTerminal,
    look: Look,
    words: &Words<'_>,
    connect: impl Future<Output = Result<(T, String), String>>,
) -> std::io::Result<Played<T>> {
    let sky = Sky::roll(look);
    frames(
        look.animate,
        connect,
        EventStream::new(),
        |moment, now, status| {
            terminal
                .draw(|frame| draw(frame, look, words, moment, now, status, sky))
                .map(drop)
        },
    )
    .await
}

/// [`play`] without the terminal: `show` is handed each frame's moment,
/// time since the start and status, and `events` the keys. Frames come
/// only while `connect` is waiting rather than working, so it must not
/// block the thread.
pub(crate) async fn frames<T>(
    animate: bool,
    connect: impl Future<Output = Result<(T, String), String>>,
    events: impl Stream<Item = std::io::Result<Event>>,
    mut show: impl FnMut(Duration, Duration, Status<'_>) -> std::io::Result<()>,
) -> std::io::Result<Played<T>> {
    let start = Instant::now();
    let mut skipped = !animate;
    let mut connect = std::pin::pin!(connect);
    let mut connected: Option<(T, String, Instant)> = None;
    let mut events = std::pin::pin!(events);
    let mut tick = tokio::time::interval(Duration::from_millis(16));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let now = start.elapsed();
        let moment = if skipped { END } else { now.min(END) };
        let status = match &connected {
            Some((_, label, _)) => Status::SignedIn(label),
            None => Status::Connecting,
        };
        show(moment, now, status)?;

        let hold = if skipped { HOLD / 2 } else { HOLD };
        if moment >= END
            && connected
                .as_ref()
                .is_some_and(|(_, _, at)| at.elapsed() >= hold)
            && let Some((value, _, _)) = connected.take()
        {
            return Ok(Played::Ready(value));
        }

        tokio::select! {
            _ = tick.tick() => {}
            result = &mut connect, if connected.is_none() => match result {
                Ok((value, label)) => connected = Some((value, label, Instant::now())),
                Err(message) => return Ok(Played::Failed(message)),
            },
            Some(Ok(Event::Key(key))) = events.next() => {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                    return Ok(Played::Cancelled);
                }
                skipped = true;
            }
        }
    }
}

/// Draws the splash as it is `moment` into the animation. `now` keeps the
/// things that never stop -- stars, satellites, lights, the spinner --
/// moving after the animation has ended.
pub(super) fn draw(
    frame: &mut Frame,
    look: Look,
    words: &Words<'_>,
    moment: Duration,
    now: Duration,
    status: Status<'_>,
    sky: Sky,
) {
    let area = frame.area();
    let ms = moment.as_secs_f32() * 1000.0;
    let clock = now.as_secs_f32();
    let buf = frame.buffer_mut();
    let status_spans = status_spans(look, words, status, now);

    // Too small for the letters: the name and the status, nothing else.
    if area.width < LOGO_WIDTH + 2 || area.height < HEIGHT {
        let top = area.y + area.height.saturating_sub(2) / 2;
        centered(
            buf,
            area,
            top,
            &[(
                "ERPC".to_owned(),
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            )],
        );
        if area.height > 1 {
            centered(buf, area, top + 1, &status_spans);
        }
        uncolor(buf, look);
        return;
    }

    let top = area.y + (area.height - HEIGHT) / 2;
    // The mark sits to the left of the letters when there is room, and the
    // two are centred together.
    let mark = mark::rows(look);
    let lead = if !mark.is_empty() && area.width >= LOGO_WIDTH + MARK_GAP + MARK_WIDTH + 2 {
        MARK_WIDTH + MARK_GAP
    } else {
        0
    };
    let left = area.x + (area.width - LOGO_WIDTH - lead) / 2 + lead;
    let whole_scene = area.width >= SCENE_WIDTH && area.height >= SCENE_HEIGHT;
    if look.color {
        stars(buf, area, look, ms, clock);
        for meteor in sky.meteors() {
            shooting_star(buf, area, look, top, ms, meteor);
        }
        if sky == Sky::Ufo {
            ufo(buf, area, look, top, ms, clock);
        }
        if whole_scene {
            planet(buf, area, look, top, ms, clock);
            let centre = (
                f32::from(area.x) + f32::from(area.width) / 2.0,
                f32::from(top) + 2.5,
            );
            orbit(buf, area, look, centre, ms, clock);
        }
    }
    if lead > 0 {
        // The mark's top pixel row is empty: drawn a row higher, its base
        // sits level with the foot of the letters' faces rather than their
        // shadows, and its point rises a little above them.
        draw_mark(
            buf,
            look,
            &mark,
            left - lead,
            top.saturating_sub(1),
            lead,
            ms,
        );
    }
    logo(buf, look, left, top, lead, ms);
    tagline(buf, area, look, words, top + 7, ms);
    if look.color {
        rack(buf, area, look, left, top + 8, ms, clock);
    }
    centered(buf, area, top + 10, &status_spans);
    uncolor(buf, look);
}

pub(super) fn status_spans(
    look: Look,
    words: &Words<'_>,
    status: Status<'_>,
    now: Duration,
) -> Vec<(String, Style)> {
    let dim = Style::new().fg(gray(look, 120));
    match status {
        Status::Connecting => {
            #[allow(clippy::cast_possible_truncation)]
            let spin = SPINNER[(now.as_millis() / 80) as usize % SPINNER.len()];
            vec![
                (format!("{spin} "), Style::new().fg(Color::Cyan)),
                (words.connecting.to_owned(), dim),
            ]
        }
        Status::SignedIn(account) => vec![
            ("✓ ".to_owned(), Style::new().fg(Color::Green)),
            (format!("{} ", words.signed_in), dim),
            (
                account.to_owned(),
                Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
            ),
        ],
    }
}

/// Writes `spans` centred on row `y`.
pub(super) fn centered(buf: &mut Buffer, area: Rect, y: u16, spans: &[(String, Style)]) {
    let width: usize = spans
        .iter()
        .map(|(text, _)| Line::from(text.as_str()).width())
        .sum();
    let width = u16::try_from(width).unwrap_or(area.width).min(area.width);
    let mut x = area.x + (area.width - width) / 2;
    for (text, style) in spans {
        x = buf
            .set_stringn(x, y, text, usize::from(area.right() - x), *style)
            .0;
    }
}

/// Puts one symbol at a position that may be off the screen.
pub(super) fn put(buf: &mut Buffer, area: Rect, (x, y): (i32, i32), symbol: &str, style: Style) {
    let (Ok(x), Ok(y)) = (u16::try_from(x), u16::try_from(y)) else {
        return;
    };
    if area.contains(ratatui::layout::Position::new(x, y))
        && let Some(cell) = buf.cell_mut((x, y))
    {
        cell.set_symbol(symbol).set_style(style);
    }
}

/// Without colour, everything drawn keeps its shape and loses its colour.
pub(super) fn uncolor(buf: &mut Buffer, look: Look) {
    if !look.color {
        for cell in &mut buf.content {
            cell.fg = Color::Reset;
            cell.bg = Color::Reset;
        }
    }
}
