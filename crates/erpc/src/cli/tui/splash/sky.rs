// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Two layers of stars drifting left at different speeds, twinkling.
pub(super) fn stars(buf: &mut Buffer, area: Rect, look: Look, ms: f32, clock: f32) {
    let fade = (ms / FADE_MS).min(1.0);
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            for (layer, speed, per_thousand) in [(0, 1.5, 20), (1, 4.0, 5)] {
                #[allow(clippy::cast_possible_truncation)]
                let drift = (clock * speed) as i32;
                let seed = hash(i32::from(x) + drift, i32::from(y), layer);
                if seed % 1000 >= per_thousand {
                    continue;
                }
                #[allow(clippy::cast_precision_loss)]
                let phase = (seed >> 10) as f32 / 1000.0;
                #[allow(clippy::cast_precision_loss)]
                let rate = 1.2 + ((seed >> 20) & 7) as f32 * 0.4;
                let twinkle = 0.65 + 0.35 * (clock * rate + phase).sin();
                let (symbol, brightness) = match layer {
                    0 => ("·", 120.0),
                    _ if seed.is_multiple_of(7) => ("✦", 235.0),
                    _ => ("•", 190.0),
                };
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let level = (brightness * twinkle * fade) as u8;
                put(
                    buf,
                    area,
                    (i32::from(x), i32::from(y)),
                    symbol,
                    Style::new().fg(starlight(look, level)),
                );
                break;
            }
        }
    }
}

/// A shooting star: across the top of the sky from the right, fast and
/// dipping a little, a gold head with a streak that thins and fades behind
/// it, once. It passes behind the station.
pub(super) fn shooting_star(
    buf: &mut Buffer,
    area: Rect,
    look: Look,
    top: u16,
    ms: f32,
    meteor: &Meteor,
) {
    let progress = (ms - meteor.at_ms) / meteor.ms;
    if !(0.0..=1.0).contains(&progress) {
        return;
    }
    let (width, height) = (f32::from(area.width), f32::from(area.height));
    let from = (
        f32::from(area.x) + width * meteor.from,
        f32::from(area.y) + (height * 0.04).max(1.0) + meteor.drop,
    );
    let distance = width * 0.6;
    // It dips only as far as the open sky above the orbit allows, at most
    // four rows, so it never crosses the name.
    let ceiling = f32::from(top) - ORBIT.1 + 1.0;
    let dip = (ceiling - from.1).clamp(0.0, 4.0) / distance;
    let at = |back: f32| {
        let along = (progress * distance - back).max(0.0);
        #[allow(clippy::cast_possible_truncation)]
        let cell = (
            (from.0 - along).round() as i32,
            (from.1 + along * dip).round() as i32,
        );
        cell
    };
    // Bright at first, fading as it burns out.
    let burn = 1.0 - (progress - 0.7).max(0.0) / 0.3;
    for step in (1..=meteor.tail).rev() {
        let back = f32::from(step);
        if back > progress * distance {
            continue;
        }
        let strength = (1.0 - f32::from(step) / f32::from(meteor.tail + 1)) * burn;
        let symbol = match step {
            1..=3 => "━",
            4..=9 => "─",
            _ => "·",
        };
        // Pale gold by the head, deeper gold down the tail.
        let color = if look.truecolor {
            let warm = |near: f32, far: f32| {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let value = ((far + (near - far) * strength) * strength.sqrt())
                    .round()
                    .clamp(0.0, 255.0) as u8;
                value
            };
            Color::Rgb(warm(255.0, 235.0), warm(230.0, 150.0), warm(150.0, 40.0))
        } else if strength > 0.5 {
            Color::Indexed(220)
        } else {
            Color::Indexed(136)
        };
        put(buf, area, at(back), symbol, Style::new().fg(color));
    }
    let head = if look.truecolor {
        let glow = |c: f32| {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let value = (c * burn).round().clamp(0.0, 255.0) as u8;
            value
        };
        Color::Rgb(glow(255.0), glow(244.0), glow(200.0))
    } else {
        Color::Indexed(230)
    };
    put(
        buf,
        area,
        at(0.0),
        "✦",
        Style::new().fg(head).add_modifier(Modifier::BOLD),
    );
}

/// The UFO, two rows of half blocks: a glass dome over a silver hull.
pub(super) const UFO: [&str; 2] = ["  ▄▆▆▄  ", "▄██████▄"];
/// It comes in from the left, hovers, then is gone to the right, over
/// this long.
pub(super) const UFO_AT_MS: f32 = 200.0;
/// The rim lights' colours: red, amber, cyan, and their 256-colour twins.
pub(super) const UFO_LIGHTS: [(f32, f32, f32, u8); 3] = [
    (255.0, 80.0, 80.0, 203),
    (255.0, 220.0, 60.0, 221),
    (80.0, 230.0, 255.0, 81),
];
pub(super) const UFO_MS: f32 = 1200.0;

/// A UFO: in from the left, a pause above the station with a little
/// wobble and its lights running round the rim, then off to the right far
/// faster than it came.
pub(super) fn ufo(buf: &mut Buffer, area: Rect, look: Look, top: u16, ms: f32, clock: f32) {
    let progress = (ms - UFO_AT_MS) / UFO_MS;
    if !(0.0..=1.0).contains(&progress) {
        return;
    }
    let width = f32::from(area.width);
    // Arrive (eased in), hover, then leave in a dash.
    let across = if progress < 0.35 {
        let p = progress / 0.35;
        0.38 * (1.0 - (1.0 - p).powi(3))
    } else if progress < 0.75 {
        0.38 + (progress - 0.35) * 0.1
    } else {
        let p = (progress - 0.75) / 0.25;
        0.42 + p * p * 0.75
    };
    let left = f32::from(area.x) - 8.0 + across * (width + 8.0);
    let wobble = if (0.35..0.75).contains(&progress) {
        (clock * 9.0).sin().round()
    } else {
        0.0
    };
    // In the sky above the orbit, where the shooting stars go.
    let row = (f32::from(top) - ORBIT.1 - 1.5).max(f32::from(area.y) + 1.0) + wobble;
    #[allow(clippy::cast_possible_truncation)]
    let (left, row) = (left.round() as i32, row.round() as i32);
    let dome = Style::new().fg(mix(look, (140.0, 255.0, 200.0), 1.0, 121));
    let hull = Style::new().fg(mix(look, (190.0, 198.0, 212.0), 1.0, 250));
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let turn = (clock * 12.0) as usize;
    for (dy, line) in (0_i32..).zip(UFO) {
        for (dx, ch) in (0_usize..).zip(line.chars()) {
            if ch == ' ' {
                continue;
            }
            let style = if dy == 0 {
                dome
            } else if (1..=6).contains(&dx) {
                // The rim lights chase each other round.
                let (r, g, b, indexed) = UFO_LIGHTS[(dx + turn) % UFO_LIGHTS.len()];
                if (dx + turn).is_multiple_of(2) {
                    Style::new().fg(mix(look, (r, g, b), 1.0, indexed))
                } else {
                    hull
                }
            } else {
                hull
            };
            let symbol = ch.to_string();
            let dx = i32::try_from(dx).unwrap_or(0);
            put(buf, area, (left + dx, row + dy), &symbol, style);
        }
    }
}

/// True one time in `n`, from the standard library's per-process random
/// keys, which is plenty for deciding whether a star falls.
pub(super) fn one_in(n: u32) -> bool {
    use std::hash::{BuildHasher as _, Hasher as _};
    if n <= 1 {
        return true;
    }
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    hasher.finish().is_multiple_of(u64::from(n))
}

/// The planet's edge, rising from below, with the lights of data centres
/// on its night side.
pub(super) fn planet(buf: &mut Buffer, area: Rect, look: Look, top: u16, ms: f32, clock: f32) {
    let rise = 1.0 - (1.0 - (ms / RISE_MS).min(1.0)).powi(3);
    let horizon = f32::from(top) + 13.0 + (1.0 - rise) * 6.0;
    let middle = f32::from(area.x) + f32::from(area.width) / 2.0;
    let half = f32::from(area.width) / 2.0;
    for x in area.left()..area.right() {
        let across = (f32::from(x) + 0.5 - middle) / half;
        #[allow(clippy::cast_possible_truncation)]
        let edge = (horizon + across * across * 5.0).floor() as i32;
        let glow = 1.0 - across.abs() * 0.5;
        for y in edge.max(i32::from(area.y))..i32::from(area.bottom()) {
            let depth = y - edge;
            let at = (i32::from(x), y);
            if depth == 0 {
                put(
                    buf,
                    area,
                    at,
                    "▁",
                    Style::new().fg(mix(look, (40.0, 150.0, 255.0), glow, 39)),
                );
                continue;
            }
            #[allow(clippy::cast_precision_loss)]
            let shade = (1.0 - depth as f32 * 0.12).max(0.35);
            let ground = Style::new().bg(mix(look, (8.0, 22.0, 58.0), shade, 17));
            let seed = hash(i32::from(x), y, 7);
            #[allow(clippy::cast_precision_loss)]
            let blink = (clock * 1.7 + (seed >> 8) as f32 / 97.0).sin() > -0.4;
            if depth >= 1 && seed % 100 < 5 && rise > 0.5 && blink {
                let light = if seed.is_multiple_of(3) {
                    mix(look, (90.0, 220.0, 255.0), 1.0, 81)
                } else {
                    mix(look, (255.0, 185.0, 80.0), 1.0, 214)
                };
                put(buf, area, at, "·", ground.fg(light));
            } else {
                put(buf, area, at, " ", ground);
            }
        }
    }
}

/// The orbit around the name, traced once, then three satellites going
/// round it with trails of data behind them.
pub(super) fn orbit(
    buf: &mut Buffer,
    area: Rect,
    look: Look,
    centre: (f32, f32),
    ms: f32,
    clock: f32,
) {
    let at = |angle: f32| {
        #[allow(clippy::cast_possible_truncation)]
        let point = (
            (centre.0 + ORBIT.0 * angle.cos()).round() as i32,
            (centre.1 + ORBIT.1 * angle.sin()).round() as i32,
        );
        point
    };
    let traced = (ms / ORBIT_MS).min(1.0) * TAU;
    let path = Style::new().fg(mix(look, (55.0, 80.0, 125.0), 1.0, 60));
    for step in 0..240_u16 {
        let angle = f32::from(step) / 240.0 * TAU;
        if angle > traced {
            break;
        }
        put(buf, area, at(angle - FRAC_PI_2), "·", path);
    }
    if ms < ORBIT_MS * 0.6 {
        return;
    }
    for satellite in 0..3_u8 {
        let angle = clock * 0.8 + f32::from(satellite) * TAU / 3.0;
        for trail in (1..=6_u8).rev() {
            let strength = 1.0 - f32::from(trail) / 7.0;
            put(
                buf,
                area,
                at(angle - f32::from(trail) * 0.045),
                "•",
                Style::new().fg(mix(
                    look,
                    (0.0, 229.0, 255.0),
                    strength,
                    if strength > 0.5 { 45 } else { 24 },
                )),
            );
        }
        put(
            buf,
            area,
            at(angle),
            "◆",
            Style::new()
                .fg(mix(look, (210.0, 250.0, 255.0), 1.0, 195))
                .add_modifier(Modifier::BOLD),
        );
    }
}
