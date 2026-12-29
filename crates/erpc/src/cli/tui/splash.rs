// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! The first thing `erpc` shows: a data centre in orbit. Stars drift past,
//! a planet's edge rises into view with the lights of its data centres on
//! it, satellites circle the name, and the name assembles itself out of
//! bits -- all while the session signs in behind it.
//!
//! Each frame is a function of the time since the start, so a test can draw
//! any moment of it, and skipping it is drawing its last moment. The
//! animation never makes anyone wait: it lasts about as long as signing in
//! does, and a key ends it.

use std::f32::consts::{FRAC_PI_2, TAU};
use std::time::{Duration, Instant};

use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use futures_util::{Stream, StreamExt as _};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::{DefaultTerminal, Frame};

use super::{Look, mark};

/// The name, in block letters. The box-drawing characters are the shadow.
const LOGO: [&str; 6] = [
    "███████╗██████╗ ██████╗  ██████╗",
    "██╔════╝██╔══██╗██╔══██╗██╔════╝",
    "█████╗  ██████╔╝██████╔╝██║     ",
    "██╔══╝  ██╔══██╗██╔═══╝ ██║     ",
    "███████╗██║  ██║██║     ╚██████╗",
    "╚══════╝╚═╝  ╚═╝╚═╝      ╚═════╝",
];
const LOGO_WIDTH: u16 = 32;
/// Columns between the mark and the letters.
const MARK_GAP: u16 = 3;
/// The mark's width, as a column count.
#[allow(clippy::cast_possible_truncation)]
const MARK_WIDTH: u16 = mark::WIDTH as u16;
/// Logo, blank, tagline, rack lights, blank, status.
const HEIGHT: u16 = 11;
/// Room for the orbit and the planet as well.
const SCENE_WIDTH: u16 = 66;
const SCENE_HEIGHT: u16 = 24;
/// The orbit's half-width and half-height, in cells.
const ORBIT: (f32, f32) = (30.0, 6.4);

/// The stars fade in over this long.
const FADE_MS: f32 = 600.0;
/// The orbit is traced over this long.
const ORBIT_MS: f32 = 900.0;
/// The planet rises over this long.
const RISE_MS: f32 = 1500.0;
/// The letters assemble left to right over this long.
const REVEAL_MS: f32 = 1050.0;
/// Then a band of light crosses them.
const SHIMMER_MS: f32 = 800.0;
/// The tagline starts typing here, one character this often.
const TAGLINE_AT_MS: f32 = 750.0;
const TAGLINE_CHAR_MS: f32 = 30.0;
/// The rack lights come on one by one from here, one this often.
const RACK_AT_MS: f32 = 1100.0;
const RACK_LIGHT_MS: f32 = 40.0;
const RACK_LIGHTS: u16 = 16;
/// The last moment of the animation.
pub(crate) const END: Duration = Duration::from_millis(2200);
/// One splash in this many has a UFO pass by.
pub(crate) const UFO_ONE_IN: u32 = 128;
/// One splash in this many has a meteor shower.
pub(crate) const SHOWER_ONE_IN: u32 = 32;
/// Of the rest, one in this many has a single shooting star.
pub(crate) const SHOOTING_STAR_ONE_IN: u32 = 10;

/// What crosses the sky on a splash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sky {
    /// Nothing.
    Clear,
    /// One shooting star.
    Star,
    /// A meteor shower.
    Shower,
    /// A UFO.
    Ufo,
}

impl Sky {
    /// Rolls the dice for this splash. `ERPC_SPLASH_SKY` set to `clear`,
    /// `star` or `shower` picks one instead, to see a rare one on demand.
    #[must_use]
    pub(crate) fn roll(look: Look) -> Self {
        if !look.animate {
            return Self::Clear;
        }
        match std::env::var("ERPC_SPLASH_SKY").as_deref() {
            Ok("ufo") => return Self::Ufo,
            Ok("shower") => return Self::Shower,
            Ok("star") => return Self::Star,
            Ok("clear") => return Self::Clear,
            _ => {}
        }
        if one_in(UFO_ONE_IN) {
            Self::Ufo
        } else if one_in(SHOWER_ONE_IN) {
            Self::Shower
        } else if one_in(SHOOTING_STAR_ONE_IN) {
            Self::Star
        } else {
            Self::Clear
        }
    }

    const fn meteors(self) -> &'static [Meteor] {
        match self {
            Self::Clear | Self::Ufo => &[],
            Self::Star => &[STAR],
            Self::Shower => &SHOWER,
        }
    }
}

/// One meteor's flight.
#[derive(Debug, Clone, Copy)]
struct Meteor {
    /// When it sets off.
    at_ms: f32,
    /// Where along the top it starts, as a fraction of the width.
    from: f32,
    /// How many rows below the top of the sky it starts.
    drop: f32,
    /// How long it takes to cross.
    ms: f32,
    /// How many cells of tail it trails.
    tail: u16,
}

const STAR: Meteor = Meteor {
    at_ms: 250.0,
    from: 0.92,
    drop: 0.0,
    ms: 420.0,
    tail: 18,
};

/// A shower: eight, one after another, from different places.
const SHOWER: [Meteor; 8] = [
    Meteor {
        at_ms: 120.0,
        from: 0.97,
        drop: 0.0,
        ms: 380.0,
        tail: 16,
    },
    Meteor {
        at_ms: 240.0,
        from: 0.80,
        drop: 1.0,
        ms: 330.0,
        tail: 12,
    },
    Meteor {
        at_ms: 330.0,
        from: 1.02,
        drop: 2.0,
        ms: 420.0,
        tail: 18,
    },
    Meteor {
        at_ms: 450.0,
        from: 0.88,
        drop: 0.5,
        ms: 360.0,
        tail: 14,
    },
    Meteor {
        at_ms: 560.0,
        from: 0.70,
        drop: 1.5,
        ms: 320.0,
        tail: 10,
    },
    Meteor {
        at_ms: 650.0,
        from: 0.99,
        drop: 1.0,
        ms: 400.0,
        tail: 16,
    },
    Meteor {
        at_ms: 760.0,
        from: 0.84,
        drop: 2.0,
        ms: 340.0,
        tail: 12,
    },
    Meteor {
        at_ms: 880.0,
        from: 0.93,
        drop: 0.0,
        ms: 380.0,
        tail: 14,
    },
];

/// How long "signed in" stays on screen before the console takes over.
const HOLD: Duration = Duration::from_millis(600);

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// The words on the splash, in the operator's language.
pub(crate) struct Words<'a> {
    /// One line under the name.
    pub tagline: &'a str,
    /// Shown while signing in.
    pub connecting: &'a str,
    /// Shown before the account once signed in.
    pub signed_in: &'a str,
}

/// Where signing in has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status<'a> {
    /// Still going.
    Connecting,
    /// Done, as this account.
    SignedIn(&'a str),
}

/// How the splash ended.
pub(crate) enum Played<T> {
    /// Signed in; the console can start.
    Ready(T),
    /// Signing in failed, for this reason.
    Failed(String),
    /// The operator pressed Ctrl-C.
    Cancelled,
}

mod brand;
mod loop_draw;
mod sky;

use brand::{draw_mark, gray, hash, logo, mix, rack, starlight, tagline};
#[cfg(test)]
use loop_draw::draw;
#[cfg(test)]
pub(crate) use loop_draw::frames;
pub(crate) use loop_draw::play;
use loop_draw::put;
use sky::{one_in, orbit, planet, shooting_star, stars, ufo};

#[cfg(test)]
mod tests;
