// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// The mark, assembling on the same front as the letters, ahead of them.
pub(super) fn draw_mark(
    buf: &mut Buffer,
    look: Look,
    mark: &[Vec<ratatui::text::Span<'static>>],
    left: u16,
    top: u16,
    lead: u16,
    ms: f32,
) {
    let glow = Style::new().fg(mix(look, (200.0, 250.0, 255.0), 1.0, 159));
    for (row, spans) in (0_u16..).zip(mark) {
        for (col, span) in (0_u16..).zip(spans) {
            let behind = front(ms, row, lead) - f32::from(col);
            // A space with no colour behind it is where the mark is empty.
            if behind < 0.0 || (span.content == " " && span.style.bg.is_none()) {
                continue;
            }
            let Some(cell) = buf.cell_mut((left + col, top + row)) else {
                continue;
            };
            cell.reset();
            if behind < 2.0 {
                cell.set_symbol("▓").set_style(glow);
            } else {
                cell.set_symbol(&span.content).set_style(span.style);
            }
        }
    }
}

/// Where the assembling front is, `ms` in, on `row`, counted in columns
/// from the left of whatever is drawn -- the mark, when there is one, and
/// then the letters. Lower rows run a little behind; by the end of the
/// reveal it is past everything.
pub(super) fn front(ms: f32, row: u16, lead: u16) -> f32 {
    let span = f32::from(LOGO_WIDTH + lead);
    (ms / REVEAL_MS).min(1.0) * (span + 14.0) - 4.0 - f32::from(row) * 1.2
}

/// The name, assembling itself from bits, left to right.
pub(super) fn logo(buf: &mut Buffer, look: Look, left: u16, top: u16, lead: u16, ms: f32) {
    for (row, text) in (0_u16..).zip(LOGO) {
        for (col, ch) in (0_u16..).zip(text.chars()) {
            let Some(cell) = buf.cell_mut((left + col, top + row)) else {
                continue;
            };
            let Some((symbol, style)) = letter(look, row, col, ch, ms, lead) else {
                continue;
            };
            cell.reset();
            cell.set_symbol(&symbol).set_style(style);
        }
    }
}

/// One character of the logo, `ms` milliseconds in, or nothing while the
/// assembling front has not reached it.
pub(super) fn letter(
    look: Look,
    row: u16,
    col: u16,
    ch: char,
    ms: f32,
    lead: u16,
) -> Option<(String, Style)> {
    let behind = front(ms, row, lead) - f32::from(lead + col);
    let (row, col) = (f32::from(row), f32::from(col));
    let width = f32::from(LOGO_WIDTH);
    if behind < 0.0 {
        return None;
    }
    if ch == ' ' {
        return Some((" ".to_owned(), Style::new()));
    }
    if behind < 3.0 {
        let glow = Style::new().fg(mix(look, (200.0, 250.0, 255.0), 1.0, 159));
        if behind < 1.6 {
            // Bits, changing every few frames.
            #[allow(clippy::cast_possible_truncation)]
            let seed = hash(col as i32, row as i32, (ms / 45.0) as i32);
            let bit = if seed & 1 == 0 { "0" } else { "1" };
            return Some((bit.to_owned(), glow));
        }
        return Some(("▓".to_owned(), glow));
    }

    let solid = ch == '█';
    // A band of light crosses the letters, on a slant, after the reveal.
    let band = ((ms - REVEAL_MS) / SHIMMER_MS).clamp(0.0, 1.0) * (width + 26.0) - 8.0;
    let light = if ms > REVEAL_MS && ms < REVEAL_MS + SHIMMER_MS && solid {
        (1.0 - ((col + row * 2.0) - band).abs() / 3.0).max(0.0)
    } else {
        0.0
    };
    // White faces with grey shadows; the band of light tints them cyan as
    // it passes.
    let color = if look.truecolor {
        let base = if solid {
            (245.0, 247.0, 250.0)
        } else {
            (72.0, 76.0, 90.0)
        };
        let tint = (110.0, 225.0, 255.0);
        let blend = |from: f32, to: f32| {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let value = (from + (to - from) * light).round().clamp(0.0, 255.0) as u8;
            value
        };
        Color::Rgb(
            blend(base.0, tint.0),
            blend(base.1, tint.1),
            blend(base.2, tint.2),
        )
    } else if light > 0.3 {
        Color::Indexed(159)
    } else if solid {
        Color::Indexed(255)
    } else {
        Color::Indexed(239)
    };
    Some((ch.to_string(), Style::new().fg(color)))
}

/// The tagline types itself out, then the version appears beside it. It is
/// placed where the whole line will sit, so it grows rightwards instead of
/// shifting as it types.
pub(super) fn tagline(
    buf: &mut Buffer,
    area: Rect,
    look: Look,
    words: &Words<'_>,
    y: u16,
    ms: f32,
) {
    let width = |text: &str| Line::from(text).width();
    // The version only where there is room for it as well.
    let version = Some(format!("  v{}", env!("CARGO_PKG_VERSION")))
        .filter(|v| width(words.tagline) + width(v) <= usize::from(area.width))
        .unwrap_or_default();
    let full = width(&format!("{}{version}", words.tagline));
    let full = u16::try_from(full).unwrap_or(area.width).min(area.width);
    let mut x = area.x + (area.width - full) / 2;
    let total = words.tagline.chars().count();
    // A long tagline types faster, so the whole of it is out by the time
    // the band of light has crossed the letters.
    #[allow(clippy::cast_precision_loss)]
    let per_char =
        TAGLINE_CHAR_MS.min((REVEAL_MS + SHIMMER_MS - TAGLINE_AT_MS) / total.max(1) as f32);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let typed = (((ms - TAGLINE_AT_MS) / per_char).max(0.0) as usize).min(total);
    let shown: String = words.tagline.chars().take(typed).collect();
    let room = |x: u16| usize::from(area.right().saturating_sub(x));
    x = buf
        .set_stringn(x, y, &shown, room(x), Style::new().fg(gray(look, 230)))
        .0;
    if typed < total {
        if ms >= TAGLINE_AT_MS {
            buf.set_stringn(x, y, "▌", room(x), Style::new().fg(Color::Cyan));
        }
    } else {
        buf.set_stringn(x, y, &version, room(x), Style::new().fg(gray(look, 110)));
    }
}

/// A row of rack lights under the name, coming on one by one, then
/// flickering with traffic.
pub(super) fn rack(
    buf: &mut Buffer,
    area: Rect,
    look: Look,
    left: u16,
    y: u16,
    ms: f32,
    clock: f32,
) {
    // The rack's own row: the orbit passes behind it, not through it.
    for x in left..(left + LOGO_WIDTH).min(area.right()) {
        if let Some(cell) = buf.cell_mut((x, y)) {
            cell.reset();
        }
    }
    for light in 0..RACK_LIGHTS {
        if ms < RACK_AT_MS + f32::from(light) * RACK_LIGHT_MS {
            continue;
        }
        let period = 0.16 + f32::from(light % 5) * 0.07;
        #[allow(clippy::cast_possible_truncation)]
        let state = hash(i32::from(light), (clock / period) as i32, 3) % 6;
        let color = match state {
            0 => gray(look, 60),
            1..=3 => mix(look, (70.0, 230.0, 140.0), 1.0, 42),
            4 => mix(look, (0.0, 200.0, 255.0), 1.0, 45),
            _ => mix(look, (255.0, 180.0, 60.0), 1.0, 214),
        };
        put(
            buf,
            area,
            (i32::from(left + 1 + light * 2), i32::from(y)),
            "▪",
            Style::new().fg(color),
        );
    }
}

/// `rgb` scaled by `strength`, or `indexed` on a 256-colour terminal.
pub(super) fn mix(look: Look, (r, g, b): (f32, f32, f32), strength: f32, indexed: u8) -> Color {
    if look.truecolor {
        let scale = |c: f32| {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let v = (c * strength).round().clamp(0.0, 255.0) as u8;
            v
        };
        Color::Rgb(scale(r), scale(g), scale(b))
    } else {
        Color::Indexed(indexed)
    }
}

/// A grey of this brightness, from the 24 greys on a 256-colour terminal.
pub(super) fn gray(look: Look, level: u8) -> Color {
    if look.truecolor {
        Color::Rgb(level, level, level)
    } else {
        Color::Indexed(232 + level / 11)
    }
}

/// Starlight: grey with a little blue in it.
pub(super) fn starlight(look: Look, level: u8) -> Color {
    if look.truecolor {
        Color::Rgb(
            level.saturating_sub(15),
            level.saturating_sub(5),
            level.saturating_add(10),
        )
    } else {
        Color::Indexed(232 + level / 11)
    }
}

/// A well-mixed number from a position, so the sky looks random but is
/// the same every time it is drawn.
pub(super) fn hash(a: i32, b: i32, c: i32) -> u32 {
    let mut h = a.cast_unsigned().wrapping_mul(0x9E37_79B1)
        ^ b.cast_unsigned().wrapping_mul(0x85EB_CA77)
        ^ c.cast_unsigned().wrapping_mul(0xC2B2_AE3D);
    h ^= h >> 15;
    h = h.wrapping_mul(0x2C1B_3C6D);
    h ^= h >> 12;
    h
}
