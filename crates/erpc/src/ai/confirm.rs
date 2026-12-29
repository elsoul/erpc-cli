// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Asks on standard error and reads the answer from standard input, for
/// `erpc ai -m` at a terminal, in the language of the run.
#[derive(Default)]
pub(crate) struct TerminalConfirm {
    _private: (),
}

/// Whether a typed line says yes, in any language erpc speaks.
pub(super) fn says_yes(line: &str) -> bool {
    matches!(
        line.trim().to_lowercase().as_str(),
        "y" | "yes" | "はい" | "是" | "是的" | "да" | "д"
    )
}

impl erpc_ai::confirm::Confirm for TerminalConfirm {
    fn confirm<'a>(
        &'a self,
        ask: &'a erpc_ai::confirm::Confirmation,
    ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
        // At a terminal the answer is picked, the cursor on stop; typed
        // only where the answer comes on a pipe.
        if crate::account::session::has_terminal() {
            let text = ask.text();
            let rows = [t!("tui.picker.yes"), t!("tui.picker.no")];
            return Box::pin(async move {
                tokio::task::spawn_blocking(move || {
                    eprintln!();
                    crate::cli::prompt::pick(&text, &rows, Some(1)) == Ok(0)
                })
                .await
                .unwrap_or(false)
            });
        }
        let question = format!("\n{}\n{} ", ask.text(), t!("ai.go_ahead"));
        Box::pin(async move {
            let answer = tokio::task::spawn_blocking(move || {
                let mut err = std::io::stderr();
                let _ = err.write_all(question.as_bytes());
                let _ = err.flush();
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).ok().map(|_| line)
            })
            .await
            .ok()
            .flatten();
            answer.is_some_and(|line| says_yes(&line))
        })
    }

    fn choose<'a>(
        &'a self,
        question: &'a erpc_ai::confirm::Question,
    ) -> core::pin::Pin<Box<dyn Future<Output = erpc_ai::confirm::Answer> + 'a>> {
        let mut text = format!("\n{}\n", question.question);
        for (i, (label, detail)) in question.options.iter().enumerate() {
            let _ = match detail {
                Some(detail) => writeln!(text, "  {}. {label}  {detail}", i + 1),
                None => writeln!(text, "  {}. {label}", i + 1),
            };
        }
        text.push_str(&if question.multiple {
            t!("ai.choose.several")
        } else {
            t!("ai.choose.one")
        });
        text.push(' ');
        let again = format!("{} ", t!("ai.choose.again"));
        let (count, multiple) = (question.options.len(), question.multiple);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut err = std::io::stderr();
                let _ = err.write_all(text.as_bytes());
                loop {
                    let _ = err.flush();
                    let mut line = String::new();
                    match std::io::stdin().read_line(&mut line) {
                        Ok(0) | Err(_) => return erpc_ai::confirm::Answer::OwnWords,
                        Ok(_) => {}
                    }
                    if let Some(answer) = picked(&line, count, multiple) {
                        return answer;
                    }
                    let _ = err.write_all(again.as_bytes());
                }
            })
            .await
            .unwrap_or(erpc_ai::confirm::Answer::OwnWords)
        })
    }
}

/// What a typed line answers: the options its numbers name, `1` being the
/// first, or else the line itself as the person's own words, numbers that
/// name no option included (an amount of their own, say). `None` when it
/// is empty, to ask again.
pub(super) fn picked(line: &str, count: usize, multiple: bool) -> Option<erpc_ai::confirm::Answer> {
    use erpc_ai::confirm::Answer;
    let parts: Vec<&str> = line
        .split([',', ' ', '、'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    let numbers: Option<Vec<usize>> = parts.iter().map(|p| p.parse().ok()).collect();
    let own_words = || Some(Answer::Said(line.trim().to_owned()));
    let Some(numbers) = numbers else {
        return own_words();
    };
    let mut rows = Vec::new();
    for n in numbers {
        if !(1..=count).contains(&n) || rows.contains(&(n - 1)) {
            return own_words();
        }
        rows.push(n - 1);
    }
    if multiple || rows.len() == 1 {
        Some(Answer::Picked(rows))
    } else {
        own_words()
    }
}

/// The splash while signing in, then the console, on one full screen.
pub(super) async fn console(
    terminal: &mut ratatui::DefaultTerminal,
    look: crate::cli::tui::Look,
    access: StoreAccess,
    client: AuthClient,
    system: Vec<String>,
    saved: Option<crate::ai::conversations::Saved>,
    size: Option<erpc_api::ai::Size>,
) -> Outcome {
    use crate::cli::tui::splash::{self, Played, Words};

    let (tagline, connecting, signed_in) = (
        t!("ai.splash.tagline"),
        t!("ai.splash.connecting"),
        t!("ai.splash.signed_in"),
    );
    let words = Words {
        tagline: &tagline,
        connecting: &connecting,
        signed_in: &signed_in,
    };
    // Signing in and reading the account happen under the splash, so the
    // first answer does not wait for them.
    let played = splash::play(terminal, look, &words, async {
        let (user, usage) = connect(&access, &client).await?;
        let label = user.label_for_display();
        Ok(((label.clone(), usage), label))
    })
    .await;
    let (account, usage) = match played {
        Ok(Played::Ready(ready)) => ready,
        Ok(Played::Failed(e)) => return not_signed_in(&e),
        Ok(Played::Cancelled) => return Outcome::Done(String::new()),
        Err(e) => return Outcome::Failed(t!("ai.draw_failed", error = e)),
    };

    let config_path = session::config_path().ok();
    let config = config_path
        .as_deref()
        .and_then(|p| crate::account::config::load(p).ok())
        .unwrap_or_default();
    let intro = crate::cli::tui::chat::Intro {
        account,
        store: store_name(session::plan_store(None, config.credential_store).kind),
        chain: config_path.as_deref().and_then(|p| {
            crate::account::config::get(p, "default_chain")
                .ok()
                .flatten()
        }),
        plan: usage.as_ref().map(plan_line),
    };
    // The console is at a terminal, with someone to see a browser open.
    let mut session = equipped(Session::new(access, client, system))
        .with_browser(Box::new(LocalBrowser::default()));
    session.set_size(size);
    let record = match &saved {
        Some(saved) => {
            if let Err(e) = saved.resume(&mut session) {
                return Outcome::Failed(t!("ai.conversation_broken", id = saved.id, error = e));
            }
            crate::ai::conversations::Record::continuing(saved)
        }
        None => crate::ai::conversations::Record::new(),
    };
    let mut record = match record {
        Ok(record) => record,
        Err(e) => return Outcome::Failed(e),
    };
    match crate::cli::tui::chat::run(terminal, session, look, intro, &mut record).await {
        Ok(()) if record.saved() => Outcome::Done(t!("ai.to_continue", id = record.id())),
        Ok(()) => Outcome::Done(String::new()),
        Err(e) => Outcome::Failed(t!("ai.console_stopped", error = e)),
    }
}
