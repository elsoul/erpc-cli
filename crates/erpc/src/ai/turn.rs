// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Where the session is kept, as a person would say it.
pub(super) fn store_name(kind: erpc_auth::StoreKind) -> String {
    use erpc_auth::StoreKind;
    match kind {
        StoreKind::OnePasswordDesktop => "1Password".to_owned(),
        StoreKind::OnePasswordServiceAccount => t!("ai.store.service_account"),
        // erpc-auth names the keyring in English or Japanese.
        StoreKind::OsKeychain => {
            erpc_auth::store::keychain::describe(crate::cli::i18n::lang()).to_owned()
        }
        StoreKind::File => t!("ai.store.file"),
    }
}

/// Lists saved conversations and asks which to continue.
pub(super) fn pick_conversation() -> Result<crate::ai::conversations::Saved, Outcome> {
    let all = crate::ai::conversations::list().map_err(Outcome::Failed)?;
    if all.is_empty() {
        return Err(Outcome::Failed(t!("conversations.none_yet")));
    }
    let now = crate::account::commands::now();
    let options: Vec<String> = all
        .iter()
        .take(30)
        .map(|saved| {
            format!(
                "{} {}  {}",
                padded(&age(now - saved.updated), 9),
                saved.id,
                saved.title
            )
        })
        .collect();
    let chosen = crate::cli::prompt::pick(&t!("conversations.which"), &options, None)
        .map_err(Outcome::Failed)?;
    let summary = all
        .get(chosen)
        .ok_or_else(|| Outcome::Failed(t!("conversations.nothing_chosen")))?;
    crate::ai::conversations::load(&summary.id).map_err(Outcome::Failed)
}

/// `text` padded with spaces to `columns`, a wide character taking two.
pub(super) fn padded(text: &str, columns: usize) -> String {
    use unicode_width::UnicodeWidthStr as _;
    format!("{text}{}", " ".repeat(columns.saturating_sub(text.width())))
}

/// How long ago, roughly.
pub(super) fn age(seconds: i64) -> String {
    match seconds.max(0) {
        s if s < 60 => t!("conversations.age.just_now"),
        s if s < 3600 => tn!("conversations.age.minutes", s / 60),
        s if s < 86_400 => tn!("conversations.age.hours", s / 3600),
        s => tn!("conversations.age.days", s / 86_400),
    }
}

/// Signs in and reads the account.
/// Signs in, and reads the account and its AI plan side by side. The plan
/// is only shown, so not being able to read it is not a failure.
pub(super) async fn connect(
    access: &StoreAccess,
    client: &AuthClient,
) -> Result<(erpc_api::User, Option<erpc_api::ai::Usage>), String> {
    let token = access.access_token().await?;
    let (user, usage) = tokio::join!(
        erpc_api::get_user(client, &token),
        erpc_api::ai::usage(client, &token)
    );
    Ok((user.map_err(|e| e.to_string())?, usage.ok()))
}

/// The plan as a person would read it: its name, what is left, and
/// whether it is suspended.
pub(super) fn plan_line(usage: &erpc_api::ai::Usage) -> String {
    let (base, hourly) = usage
        .ai_plan
        .strip_suffix("Hourly")
        .map_or((usage.ai_plan.as_str(), false), |base| (base, true));
    let name = match base {
        "free" | "freeAuth" => "Free",
        "developer" => "Developer",
        "business" => "Business",
        "pro" => "Pro",
        other => other,
    };
    let mut line = if hourly {
        t!("ai.plan.hourly", name)
    } else {
        name.to_owned()
    };
    let left = tokens(usage.remaining_tokens);
    let _ = write!(line, " · {}", t!("ai.plan.left", left));
    if usage.suspended {
        let _ = write!(line, " · {}", t!("ai.plan.suspended"));
    }
    line
}

/// A token count, short: 950, 12K, 3.2M.
pub(super) fn tokens(count: f64) -> String {
    let count = count.max(0.0);
    if count >= 1_000_000.0 {
        format!("{:.1}M", count / 1_000_000.0)
    } else if count >= 1_000.0 {
        format!("{:.0}K", count / 1_000.0)
    } else {
        format!("{count:.0}")
    }
}

pub(super) fn not_signed_in(reason: &str) -> Outcome {
    Outcome::NoSession(format!("{reason}\n\n  {}", t!("ai.sign_in_hint")))
}

pub(super) async fn once(session: &mut Session<StoreAccess>, json: bool, text: &str) -> Outcome {
    if text.is_empty() {
        return Outcome::Usage(t!("ai.empty_question"));
    }
    // That the answer comes from an AI system, once, on stderr: stdout
    // carries the answer (or the --json events) and nothing else. Written
    // with `say`, so a stderr nobody reads does not abort the answer.
    crate::cli::interrupt::say(&t!("ai.disclosure"));
    let mut events = Vec::new();
    let mut failure = None;
    // Whether the answer so far ends a line, so a tool's line on stderr
    // starts on one of its own.
    let mut line_ended = true;
    let turn = session
        .send(text, crate::cli::interrupt::ctrl_c(), &mut |event| {
            if json {
                events.push(event);
                return;
            }
            match event {
                SessionEvent::TextDelta { text } => {
                    print!("{text}");
                    let _ = std::io::stdout().flush();
                    line_ended = text.ends_with('\n');
                }
                // On stderr, so stdout carries the answer and nothing else.
                SessionEvent::ToolUseStart { name, args, .. } => {
                    if !line_ended {
                        println!();
                        line_ended = true;
                    }
                    match erpc_ai::commands::shown_input(&args).filter(|_| name == "run_command") {
                        Some(command) => eprintln!("$ {command}"),
                        None => eprintln!(
                            "{}…",
                            erpc_ai::tools::label(&name, crate::cli::i18n::lang())
                        ),
                    }
                }
                // The link erpc built, when no browser opened, besides
                // what the model says of it.
                SessionEvent::ToolResult {
                    ok: true, content, ..
                } => {
                    if let Some(url) = erpc_ai::dashboard::unopened(&content) {
                        eprintln!("{}", t!("ai.open_dashboard", url));
                    }
                }
                SessionEvent::Error { message } => failure = Some(message),
                SessionEvent::SizeRefused { size } => {
                    eprintln!("{}", t!("ai.size_refused", size));
                }
                SessionEvent::Refusal { explanation, .. } => {
                    failure = Some(match explanation {
                        Some(why) => t!("ai.declined_because", why),
                        None => t!("ai.declined"),
                    });
                }
                _ => {}
            }
        })
        .await;
    if json {
        crate::print_json(&serde_json::json!({ "events": events }));
    } else {
        println!();
    }
    match (turn, failure) {
        (Turn::Answered, None) => Outcome::Done(String::new()),
        (Turn::Aborted, _) => Outcome::Failed(t!("ai.stopped")),
        (_, failure) => Outcome::Failed(failure.unwrap_or_default()),
    }
}
