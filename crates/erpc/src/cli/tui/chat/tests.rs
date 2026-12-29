// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::{Line, Span};

use super::{Action, App, Asking, Intro, input_rows, wrap};
use crate::cli::tui::Look;

fn app() -> App {
    App::new(
        Look {
            color: true,
            truecolor: true,
            animate: true,
        },
        Intro {
            account: "alice@example.com".to_owned(),
            store: "keychain".to_owned(),
            chain: None,
            plan: Some("Developer · 3.2M tokens left".to_owned()),
        },
    )
}

#[test]
fn the_intro_says_erpc_ai_is_an_ai_system_in_full_on_a_narrow_terminal() {
    // 78 is what an 80-column terminal leaves inside the conversation.
    let intro = app().intro_lines(78);
    let rows: Vec<String> = intro
        .iter()
        .map(|l| {
            l.spans
                .iter()
                .map(|s| s.content.as_ref())
                .collect::<String>()
        })
        .collect();
    let at = rows
        .iter()
        .position(|r| r.contains("ERPC AI is an AI system"))
        .expect("the disclosure is shown");
    let count = rows[at..]
        .iter()
        .take_while(|r| !r.trim().is_empty())
        .count();
    for line in &intro[at..at + count] {
        assert!(line.width() <= 78, "every row of the disclosure fits");
    }
    let joined = rows[at..at + count]
        .iter()
        .map(|r| r.trim())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(joined.ends_with("can be wrong."), "{joined}");
}

#[test]
fn the_intro_says_erpc_ai_is_an_ai_system() {
    let intro = app().intro_lines(100);
    let text: Vec<String> = intro
        .iter()
        .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
        .collect();
    assert!(
        text.iter().any(|l| l.contains("ERPC AI is an AI system")),
        "{text:?}"
    );
}

fn key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> Option<Action> {
    app.on_event(&crossterm::event::Event::Key(KeyEvent::new(
        code, modifiers,
    )))
}

#[test]
fn a_question_can_be_scrolled_while_it_waits_for_its_answer() {
    let mut app = app();
    app.max_top = 50;
    app.page = 20;
    let (reply, mut answer) = tokio::sync::oneshot::channel();
    app.ask(Asking::YesNo(
        erpc_ai::confirm::Confirmation {
            title: "Publish this X post as @alice?".to_owned(),
            lines: vec![("post".to_owned(), "word ".repeat(2000))],
        },
        reply,
    ));
    key(&mut app, KeyCode::PageUp, KeyModifiers::NONE);
    assert_eq!(
        app.top,
        Some(30),
        "PageUp scrolls up to the question's title"
    );
    key(&mut app, KeyCode::Up, KeyModifiers::SHIFT);
    assert_eq!(app.top, Some(27));
    key(&mut app, KeyCode::PageDown, KeyModifiers::NONE);
    assert_eq!(app.top, Some(47));
    assert!(answer.try_recv().is_err(), "scrolling does not answer");
    assert!(app.picker.is_some(), "the question still waits");
}

fn typed(app: &mut App, text: &str) {
    for c in text.chars() {
        key(app, KeyCode::Char(c), KeyModifiers::NONE);
    }
}

#[test]
fn a_question_takes_the_keys_and_nothing_is_typed_meanwhile() {
    let ask = erpc_ai::confirm::Confirmation {
        title: "Start VPS hourly?".to_owned(),
        lines: vec![],
    };
    for (pressed, expected) in [
        (&[KeyCode::Up, KeyCode::Enter][..], true),
        (&[KeyCode::Char('y'), KeyCode::Enter], false),
        (&[KeyCode::Esc], false),
        (&[KeyCode::Enter], false),
    ] {
        let mut app = app();
        let (reply, mut answer) = tokio::sync::oneshot::channel();
        app.ask(Asking::YesNo(ask.clone(), reply));
        typed(&mut app, "hello");
        assert!(
            app.input.is_empty(),
            "keys go to the question, not the input"
        );
        assert!(answer.try_recv().is_err(), "other keys do not answer");
        app.picker.as_mut().expect("asked").settle();
        for &code in pressed {
            key(&mut app, code, KeyModifiers::NONE);
        }
        assert_eq!(answer.try_recv(), Ok(expected));
        assert!(app.picker.is_none());
    }
}

#[test]
fn a_confirmation_lines_up_its_labels_and_dims_only_them() {
    let mut out = Vec::new();
    super::ask_lines(
        &mut out,
        "VPS を開始しますか？",
        &[
            ("料金".to_owned(), "€0.07".to_owned()),
            ("クレジット残高".to_owned(), "€12.07".to_owned()),
        ],
        60,
    );
    let text: Vec<String> = out
        .iter()
        .map(|line| line.spans.iter().map(|s| s.content.as_ref()).collect())
        .collect();
    assert_eq!(
        text,
        [
            "◆ VPS を開始しますか？",
            "  料金            €0.07",
            "  クレジット残高  €12.07",
        ]
    );
    let value = out[1].spans.last().expect("value");
    assert_eq!(
        value.style,
        ratatui::style::Style::new(),
        "values are plain"
    );
}

#[test]
fn a_pick_goes_back_and_is_shown_in_the_conversation() {
    let mut app = app();
    let (reply, mut answer) = tokio::sync::oneshot::channel();
    app.ask(Asking::Choice(
        erpc_ai::confirm::Question {
            question: "Which plan?".to_owned(),
            options: vec![("SLV VPS".to_owned(), None), ("VPS Plus".to_owned(), None)],
            multiple: false,
        },
        reply,
    ));
    app.picker.as_mut().expect("asked").settle();
    key(&mut app, KeyCode::Down, KeyModifiers::NONE);
    key(&mut app, KeyCode::Enter, KeyModifiers::NONE);
    assert_eq!(
        answer.try_recv(),
        Ok(erpc_ai::confirm::Answer::Picked(vec![1]))
    );
    assert!(
        matches!(app.entries.last(), Some(super::Entry::Note(_, said)) if said == "→ VPS Plus")
    );
}

fn plain(rows: &[Vec<Span<'_>>]) -> Vec<String> {
    rows.iter()
        .map(|row| row.iter().map(|s| s.content.as_ref()).collect())
        .collect()
}

#[test]
fn retired_node_check_redirects_without_starting_a_menu_or_chat() {
    let mut app = app();
    for old_input in ["/node-check", "/node-check example"] {
        app.set_input(old_input.to_owned());
        assert_eq!(app.submit(), None);
        assert!(app.picker.is_none());
        assert!(app.queue.is_empty());
        assert!(app.recall.is_empty());
        assert!(matches!(
            app.entries.last(),
            Some(super::Entry::Note(super::Tone::Warn, message)) if message.contains("erpc ai --security-check")
        ));
    }
    assert!(!super::help().contains("/node-check"));
    app.set_input("/node-".to_owned());
    assert!(app.suggestions().is_empty());
    app.set_input("What is a node check?".to_owned());
    assert_eq!(
        app.submit(),
        Some(Action::Send("What is a node check?".to_owned()))
    );
    assert!(!crate::command_reference().contains("--node-check"));
}

#[test]
fn security_check_stays_local_in_every_build() {
    let mut app = app();
    for text in ["/security-check", " /security-check\tvps:1\nextra detail "] {
        app.set_input(text.to_owned());
        assert_eq!(app.submit(), None);
        assert!(app.recall.is_empty());
        assert!(app.queue.is_empty());
        assert!(app.picker.is_none());
    }
    let expected = if cfg!(feature = "security-check-pilot") {
        "erpc ai --security-check"
    } else {
        "Unknown command: /security-check"
    };
    assert!(matches!(
        app.entries.last(),
        Some(super::Entry::Note(super::Tone::Warn, message)) if message.contains(expected)
    ));
    for flag in ["--security-check", "--details", "--host-key", "--ssh-user"] {
        assert!(!crate::command_reference().contains(flag), "{flag}");
    }
}

#[test]
fn enter_sends_and_shift_enter_starts_a_new_line() {
    let mut app = app();
    typed(&mut app, "hello");
    key(&mut app, KeyCode::Enter, KeyModifiers::SHIFT);
    typed(&mut app, "there");
    assert_eq!(app.input, "hello\nthere");
    assert_eq!(
        key(&mut app, KeyCode::Enter, KeyModifiers::NONE),
        Some(Action::Send("hello\nthere".to_owned()))
    );
    assert!(app.input.is_empty());
}

#[test]
fn commands_are_not_sent_to_the_model() {
    let mut app = app();
    typed(&mut app, "/new");
    assert_eq!(
        key(&mut app, KeyCode::Enter, KeyModifiers::NONE),
        Some(Action::Reset)
    );
    typed(&mut app, "/he");
    key(&mut app, KeyCode::Tab, KeyModifiers::NONE);
    assert_eq!(app.input, "/help");
    assert_eq!(key(&mut app, KeyCode::Enter, KeyModifiers::NONE), None);
    typed(&mut app, "/nope");
    assert_eq!(key(&mut app, KeyCode::Enter, KeyModifiers::NONE), None);
}

#[test]
fn model_picks_a_size_or_auto_and_never_reaches_the_assistant() {
    use super::SizeAsked;
    use erpc_api::ai::Size;
    let mut app = app();
    for (typed_text, asked) in [
        ("/model xlarge", SizeAsked::Put(Some(Size::Xlarge))),
        ("/model  Large ", SizeAsked::Put(Some(Size::Large))),
        ("/model erpc-ai-medium", SizeAsked::Put(Some(Size::Medium))),
        ("/model auto", SizeAsked::Put(None)),
        ("/model", SizeAsked::Shown),
    ] {
        typed(&mut app, typed_text);
        assert_eq!(
            key(&mut app, KeyCode::Enter, KeyModifiers::NONE),
            Some(Action::Size(asked)),
            "{typed_text}"
        );
    }
    // An unknown size is answered in the console.
    let notes = app.entries.len();
    typed(&mut app, "/model huge");
    assert_eq!(key(&mut app, KeyCode::Enter, KeyModifiers::NONE), None);
    assert_eq!(app.entries.len(), notes + 1);
    typed(&mut app, "/mo");
    key(&mut app, KeyCode::Tab, KeyModifiers::NONE);
    assert_eq!(app.input, "/model");
}

#[test]
fn model_is_answered_by_whether_sizes_are_offered_and_a_turn_is_running() {
    use super::{SizeAsked, SizeReply, size_reply};
    use erpc_api::ai::Size;
    let put = SizeAsked::Put(Some(Size::Xlarge));
    assert!(matches!(
        size_reply(put, false, true, None),
        SizeReply::Put(Some(Size::Xlarge))
    ));
    assert!(matches!(
        size_reply(SizeAsked::Put(None), false, true, Some(Size::Xlarge)),
        SizeReply::Put(None)
    ));
    let said = |reply: SizeReply| match reply {
        SizeReply::Say(_, text) => text,
        SizeReply::Put(size) => panic!("put on {size:?}"),
    };
    // While a turn runs, a change waits; showing the size does not.
    assert_eq!(
        said(size_reply(put, false, false, None)),
        t!("tui.wait_first")
    );
    assert!(
        said(size_reply(
            SizeAsked::Shown,
            false,
            false,
            Some(Size::Large)
        ))
        .contains("large")
    );
    // Once the sizes are turned down, every /model says so.
    for asked in [put, SizeAsked::Put(None), SizeAsked::Shown] {
        assert_eq!(
            said(size_reply(asked, true, true, None)),
            t!("tui.size.unavailable")
        );
    }
}

#[test]
fn tab_takes_the_guess_and_enter_sends_it() {
    let mut app = app();
    assert_eq!(app.guess(), None, "no guess before one is offered");
    app.offer("stop the Developer plan".to_owned(), app.edits);
    assert_eq!(app.guess(), Some("stop the Developer plan"));
    key(&mut app, KeyCode::Tab, KeyModifiers::NONE);
    assert_eq!(app.input, "stop the Developer plan");
    assert_eq!(app.guess(), None, "taken, it is no longer shown");
    typed(&mut app, " now");
    assert_eq!(
        key(&mut app, KeyCode::Enter, KeyModifiers::NONE),
        Some(Action::Send("stop the Developer plan now".to_owned()))
    );
    key(&mut app, KeyCode::Tab, KeyModifiers::NONE);
    assert!(app.input.is_empty(), "a guess is taken once");
}

#[test]
fn typing_hides_the_guess_and_outdates_one_on_its_way() {
    let mut app = app();
    app.offer("yes".to_owned(), app.edits);
    typed(&mut app, "n");
    assert_eq!(app.guess(), None);
    key(&mut app, KeyCode::Backspace, KeyModifiers::NONE);
    assert_eq!(app.guess(), None, "it does not come back");
    key(&mut app, KeyCode::Tab, KeyModifiers::NONE);
    assert!(app.input.is_empty(), "Tab has nothing to take");

    let asked_at = app.edits;
    typed(&mut app, "a");
    key(&mut app, KeyCode::Backspace, KeyModifiers::NONE);
    app.offer("late".to_owned(), asked_at);
    assert_eq!(app.guess(), None, "typed after it was asked for");

    typed(&mut app, "draft");
    app.offer("late".to_owned(), app.edits);
    assert_eq!(app.guess(), None, "not over typed text");
}

#[test]
fn the_fixed_placeholder_stays_without_a_guess_or_while_busy() {
    let mut app = app();
    assert_eq!(
        app.placeholder(),
        "Ask anything about your nodes, account or erpc"
    );
    app.busy = Some(super::Busy {
        started: std::time::Instant::now(),
        first_word: None,
        abort: None,
    });
    app.offer("late".to_owned(), app.edits);
    assert_eq!(app.guess(), None, "not offered while an answer is written");
    app.busy = None;
    app.offer("next".to_owned(), app.edits);
    app.busy = Some(super::Busy {
        started: std::time::Instant::now(),
        first_word: None,
        abort: None,
    });
    assert_eq!(app.guess(), None, "hidden while an answer is written");
    assert!(app.placeholder().starts_with("Type the next message"));
}

#[test]
fn tab_still_completes_a_command_over_a_guess() {
    let mut app = app();
    app.offer("next".to_owned(), app.edits);
    typed(&mut app, "/ne");
    key(&mut app, KeyCode::Tab, KeyModifiers::NONE);
    assert_eq!(app.input, "/new");
}

#[test]
fn ctrl_c_clears_the_box_then_leaves() {
    let mut app = app();
    typed(&mut app, "draft");
    assert_eq!(
        key(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL),
        None
    );
    assert!(app.input.is_empty());
    assert_eq!(
        key(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL),
        Some(Action::Quit)
    );
}

#[test]
fn leaving_during_a_turn_stops_it_and_waits_for_it() {
    let mut app = app();
    assert!(app.leave(), "nothing to wait for");
    let (abort, mut aborted) = tokio::sync::oneshot::channel();
    app.busy = Some(super::Busy {
        started: std::time::Instant::now(),
        first_word: None,
        abort: Some(abort),
    });
    app.queue.push_back("a queued message".to_owned());
    assert!(!app.leave(), "the turn is saved first");
    assert_eq!(aborted.try_recv(), Ok(()));
    assert!(app.leaving && app.queue.is_empty());
    assert!(app.leave(), "asked again, it leaves at once");
    assert!(app.leaves_after(Ok(())), "saved, so it leaves");
    assert!(!app.leaves_after(Err("disk full".to_owned())));
    assert!(!app.leaves_after(Ok(())), "it was not asked to since");
}

#[test]
fn up_recalls_what_was_sent() {
    let mut app = app();
    typed(&mut app, "first");
    key(&mut app, KeyCode::Enter, KeyModifiers::NONE);
    typed(&mut app, "second");
    key(&mut app, KeyCode::Enter, KeyModifiers::NONE);
    key(&mut app, KeyCode::Up, KeyModifiers::NONE);
    assert_eq!(app.input, "second");
    key(&mut app, KeyCode::Up, KeyModifiers::NONE);
    assert_eq!(app.input, "first");
    key(&mut app, KeyCode::Down, KeyModifiers::NONE);
    key(&mut app, KeyCode::Down, KeyModifiers::NONE);
    assert!(app.input.is_empty());
}

#[test]
fn editing_keeps_the_cursor_on_character_boundaries() {
    let mut app = app();
    typed(&mut app, "ノード");
    key(&mut app, KeyCode::Left, KeyModifiers::NONE);
    key(&mut app, KeyCode::Backspace, KeyModifiers::NONE);
    assert_eq!(app.input, "ノド");
    key(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
    assert_eq!(app.input, "ド");
}

#[test]
fn text_wraps_at_spaces_and_japanese_anywhere() {
    let spans = [Span::raw("run the testnet validator")];
    assert_eq!(
        plain(&wrap(&spans, 10)),
        ["run the", "testnet", "validator"]
    );
    let spans = [Span::raw("バリデータを立てる")];
    assert_eq!(plain(&wrap(&spans, 8)), ["バリデー", "タを立て", "る"]);
    // Between wide characters rather than back at an earlier space.
    let spans = [Span::raw("VPS を開始しますか")];
    assert_eq!(plain(&wrap(&spans, 10)), ["VPS を開始", "しますか"]);
    // Closing punctuation stays with what it closes.
    let spans = [Span::raw("会话太长了。请重试")];
    assert_eq!(plain(&wrap(&spans, 10)), ["会话太长", "了。请重试"]);
}

#[test]
fn chinese_wraps_anywhere_and_russian_at_spaces() {
    let spans = [Span::raw("按小时启动服务器")];
    assert_eq!(plain(&wrap(&spans, 6)), ["按小时", "启动服", "务器"]);
    let spans = [Span::raw("启动 VPS Plus 吗")];
    assert_eq!(plain(&wrap(&spans, 10)), ["启动 VPS", "Plus 吗"]);
    let spans = [Span::raw("Запустить продукт с почасовой оплатой")];
    assert_eq!(
        plain(&wrap(&spans, 16)),
        ["Запустить", "продукт с", "почасовой", "оплатой"]
    );
    // A word longer than the row still breaks, inside the row.
    let spans = [Span::raw("перезапускается")];
    assert_eq!(plain(&wrap(&spans, 8)), ["перезапу", "скается"]);
    for row in wrap(&[Span::raw("Ничего из этого (введу свой ответ)")], 12)
    {
        assert!(Line::from(row).width() <= 12);
    }
}

#[test]
fn the_console_speaks_chinese_and_russian() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    for (lang, user, ask_title) in [
        (Lang::Zh, "用户", "按小时启动 VPS？"),
        (Lang::Ru, "пользователь", "Запустить VPS?"),
    ] {
        speaking(lang, || {
            let mut app = app();
            let intro = app.intro_lines(100);
            let text: Vec<String> = intro
                .iter()
                .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
                .collect();
            assert!(text.iter().any(|l| l.contains(user)), "{text:?}");
            // The frame closes on every row, wide characters and all.
            let widths: Vec<usize> = intro.iter().take(10).map(Line::width).collect();
            assert!(
                widths.windows(2).all(|w| w[0] == w[1]),
                "{widths:?} {text:?}"
            );
            let (reply, _answer) = tokio::sync::oneshot::channel();
            app.ask(Asking::YesNo(
                erpc_ai::confirm::Confirmation {
                    title: ask_title.to_owned(),
                    lines: vec![],
                },
                reply,
            ));
            let hint = app.picker.as_ref().expect("asked").hint();
            assert!(!hint.contains("go ahead"), "{hint}");
            typed(&mut app, "x");
            assert!(super::help().contains("/new"));
            assert_ne!(super::command_about("/new"), "start a new conversation");
        });
    }
}

#[test]
fn the_cursor_follows_wide_characters_and_new_lines() {
    assert_eq!(input_rows("ab", 2, 10).1, (0, 2));
    assert_eq!(input_rows("ノード", 3, 10).1, (0, 2));
    assert_eq!(input_rows("a\nb", 4, 10).1, (1, 1));
    let (rows, cursor) = input_rows("abcd", 4, 4);
    assert_eq!((rows.len(), cursor), (2, (1, 0)));
}
