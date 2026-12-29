// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use ratatui::Terminal;
use ratatui::backend::TestBackend;

use super::{END, LOGO, Sky, Status, Words, draw};
use crate::cli::tui::Look;

const WORDS: Words<'static> = Words {
    tagline: "Building the Financial Internet for the Agentic Era.",
    connecting: "connecting",
    signed_in: "signed in as",
};
const LOOK: Look = Look {
    color: true,
    truecolor: true,
    animate: true,
};

fn screen(width: u16, height: u16, moment: Duration, status: Status<'_>) -> String {
    screen_saying(&WORDS, width, height, moment, status)
}

fn screen_saying(
    words: &Words<'_>,
    width: u16,
    height: u16,
    moment: Duration,
    status: Status<'_>,
) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("test terminal");
    terminal
        .draw(|f| draw(f, LOOK, words, moment, moment, status, Sky::Clear))
        .expect("draw");
    let buffer = terminal.backend().buffer();
    buffer
        .content
        .chunks(usize::from(buffer.area.width))
        .map(|row| {
            row.iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_last_moment_shows_the_whole_name_the_tagline_and_the_account() {
    let shown = screen(100, 30, END, Status::SignedIn("alice@example.com"));
    for row in LOGO {
        assert!(shown.contains(row), "{row}\n{shown}");
    }
    assert!(
        shown.contains("Building the Financial Internet for the Agentic Era."),
        "{shown}"
    );
    assert!(shown.contains("signed in as alice@example.com"), "{shown}");
    assert!(shown.contains('◆'), "the satellites are out\n{shown}");
}

#[test]
fn a_long_tagline_is_typed_out_by_the_time_the_light_has_crossed() {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let crossed = Duration::from_millis((super::REVEAL_MS + super::SHIMMER_MS) as u64);
    let shown = screen(100, 30, crossed, Status::Connecting);
    assert!(shown.contains(WORDS.tagline), "{shown}");
}

#[test]
fn a_narrow_terminal_keeps_the_tagline_whole_and_leaves_out_the_version() {
    let shown = screen(56, 14, END, Status::Connecting);
    assert!(shown.contains(WORDS.tagline), "{shown}");
    let cut_short = format!("{}  v", WORDS.tagline);
    assert!(!shown.contains(&cut_short), "{shown}");
}

#[test]
fn the_splash_draws_in_chinese_and_russian() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    for lang in [Lang::Zh, Lang::Ru] {
        let (tagline, connecting, signed_in) = speaking(lang, || {
            (
                t!("ai.splash.tagline"),
                t!("ai.splash.connecting"),
                t!("ai.splash.signed_in"),
            )
        });
        let words = Words {
            tagline: &tagline,
            connecting: &connecting,
            signed_in: &signed_in,
        };
        // A wide character's second cell is drawn as a space.
        let squeezed = |text: &str| text.replace(' ', "");
        for (width, height) in [(100, 30), (56, 14)] {
            let shown = screen_saying(&words, width, height, END, Status::Connecting);
            for row in LOGO {
                assert!(shown.contains(row), "{lang:?} {width}\n{shown}");
            }
            let rows: Vec<String> = shown.lines().map(squeezed).collect();
            assert!(
                rows.iter().any(|r| r.contains(&squeezed(&tagline))),
                "{lang:?} {width}: the tagline is whole\n{shown}"
            );
            assert!(
                rows.iter().any(|r| r.contains(&squeezed(&connecting))),
                "{shown}"
            );
            for row in shown.lines() {
                assert_eq!(row.chars().count(), usize::from(width), "{row}");
            }
        }
        let shown = screen_saying(&words, 100, 30, END, Status::SignedIn("alice@example.com"));
        assert!(
            squeezed(&shown).contains(&squeezed(&format!("{signed_in} alice@example.com"))),
            "{shown}"
        );
    }
}

#[test]
fn the_first_moment_shows_no_letters_yet() {
    let shown = screen(100, 30, Duration::ZERO, Status::Connecting);
    assert!(!shown.contains('█'), "{shown}");
    assert!(shown.contains("connecting"), "{shown}");
}

#[test]
fn halfway_through_the_left_is_drawn_and_the_right_is_not() {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let halfway = Duration::from_millis((super::REVEAL_MS / 2.0) as u64);
    let shown = screen(100, 30, halfway, Status::Connecting);
    let first = shown
        .lines()
        .find(|l| l.contains('█'))
        .expect("some letters");
    assert!(!first.contains(LOGO[0]), "{first}");
}

#[test]
fn a_medium_terminal_has_the_name_without_the_orbit() {
    let shown = screen(50, 14, END, Status::Connecting);
    assert!(shown.contains(LOGO[0]), "{shown}");
    assert!(!shown.contains('◆'), "{shown}");
}

#[test]
fn a_small_terminal_gets_the_name_and_the_status() {
    let shown = screen(30, 6, END, Status::Connecting);
    assert!(
        shown.contains("ERPC") && shown.contains("connecting"),
        "{shown}"
    );
    assert!(!shown.contains('█'), "{shown}");
}

#[test]
fn a_shooting_star_crosses_the_sky_while_it_falls_and_is_gone_after() {
    let words = &WORDS;
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    let star_count = |terminal: &Terminal<TestBackend>| {
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .filter(|c| c.symbol() == "✦" && c.modifier.contains(ratatui::style::Modifier::BOLD))
            .count()
    };
    let falling = Duration::from_millis(450);
    terminal
        .draw(|f| {
            draw(
                f,
                LOOK,
                words,
                falling,
                falling,
                Status::Connecting,
                Sky::Star,
            );
        })
        .expect("draw");
    assert_eq!(star_count(&terminal), 1, "the head is drawn while it falls");
    terminal
        .draw(|f| {
            draw(
                f,
                LOOK,
                words,
                falling,
                falling,
                Status::Connecting,
                Sky::Clear,
            );
        })
        .expect("draw");
    assert_eq!(star_count(&terminal), 0, "no star when none falls");
    terminal
        .draw(|f| draw(f, LOOK, words, END, END, Status::Connecting, Sky::Star))
        .expect("draw");
    assert_eq!(star_count(&terminal), 0, "gone by the end");
}

#[test]
fn a_shower_has_several_stars_in_the_sky_at_once() {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    let moment = Duration::from_millis(520);
    terminal
        .draw(|f| {
            draw(
                f,
                LOOK,
                &WORDS,
                moment,
                moment,
                Status::Connecting,
                Sky::Shower,
            );
        })
        .expect("draw");
    let heads = terminal
        .backend()
        .buffer()
        .content
        .iter()
        .filter(|c| c.symbol() == "✦" && c.modifier.contains(ratatui::style::Modifier::BOLD))
        .count();
    assert!(heads >= 3, "{heads} heads");
}

#[test]
fn a_shower_is_rarer_than_a_single_star() {
    const { assert!(super::SHOWER_ONE_IN > super::SHOOTING_STAR_ONE_IN) };
    const { assert!(super::UFO_ONE_IN > super::SHOWER_ONE_IN) };
    let still = Look {
        animate: false,
        ..LOOK
    };
    assert_eq!(Sky::roll(still), Sky::Clear);
}

#[test]
fn a_ufo_hovers_over_the_station_and_is_gone_by_the_end() {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    let hull = |terminal: &Terminal<TestBackend>| {
        terminal.backend().buffer().content.chunks(100).any(|row| {
            row.iter()
                .map(ratatui::buffer::Cell::symbol)
                .collect::<String>()
                .contains("▄██████▄")
        })
    };
    let hovering = Duration::from_millis(800);
    terminal
        .draw(|f| {
            draw(
                f,
                LOOK,
                &WORDS,
                hovering,
                hovering,
                Status::Connecting,
                Sky::Ufo,
            );
        })
        .expect("draw");
    assert!(hull(&terminal), "the UFO is in the sky while it hovers");
    terminal
        .draw(|f| draw(f, LOOK, &WORDS, END, END, Status::Connecting, Sky::Ufo))
        .expect("draw");
    assert!(!hull(&terminal), "and gone by the end");
}
