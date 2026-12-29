// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use erpc_ai::session::Access as _;
use erpc_auth::{AuthClient, CredKey, Credential, CredentialStore, StoreError, StoreKind};
use secrecy::SecretString;

use super::{StoreAccess, plan_line, tokens};
use crate::account::session;
use crate::cli::tui::splash::{self, Played, Status};

#[test]
fn over_ssh_the_dashboard_is_not_opened_on_this_machine() {
    use erpc_ai::dashboard::Browser as _;
    // Were the check skipped, this would start the opener; it is made
    // before anything runs, so nothing does.
    let browser = super::LocalBrowser {
        var: |name| (name == "SSH_CONNECTION").then(|| "10.0.0.1 22 10.0.0.2 22".into()),
    };
    let refused = browser
        .open("https://dashboard.erpc.global/en/user")
        .expect_err("no browser over SSH");
    assert!(refused.contains("SSH"), "{refused}");
}

#[test]
fn a_typed_answer_is_numbers_in_range_or_own_words() {
    use erpc_ai::confirm::Answer;
    assert_eq!(
        super::picked("2\n", 3, false),
        Some(Answer::Picked(vec![1]))
    );
    assert_eq!(
        super::picked("3, 1", 3, true),
        Some(Answer::Picked(vec![2, 0]))
    );
    assert_eq!(
        super::picked("1、2", 3, true),
        Some(Answer::Picked(vec![0, 1]))
    );
    assert_eq!(
        super::picked(" tokyo, please\n", 3, false),
        Some(Answer::Said("tokyo, please".to_owned())),
        "words are the person's own answer, not lost"
    );
    assert_eq!(
        super::picked(" \n", 3, true),
        None,
        "an empty line asks again"
    );
    for (line, multiple) in [("3000", false), ("4", true), ("1,2", false), ("1,1", true)] {
        assert_eq!(
            super::picked(line, 3, multiple),
            Some(Answer::Said(line.to_owned())),
            "{line:?} names no option, so it is the person's own answer"
        );
    }
}

fn usage(plan: &str, remaining: f64, suspended: bool) -> erpc_api::ai::Usage {
    erpc_api::ai::Usage {
        ai_plan: plan.to_owned(),
        remaining_tokens: remaining,
        max_tokens: 4_200_000.0,
        suspended,
    }
}

#[test]
fn a_plan_reads_as_its_name_and_what_is_left() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    assert_eq!(
        plan_line(&usage("developer", 3_150_000.0, false)),
        "Developer · 3.1M tokens left"
    );
    assert_eq!(
        speaking(Lang::Ja, || plan_line(&usage("proHourly", 12_000.0, true))),
        "Pro（時間課金） · 残り 12K トークン · 利用停止中"
    );
    assert_eq!(
        plan_line(&usage("freeAuth", 950.0, false)),
        "Free · 950 tokens left"
    );
    assert_eq!(
        speaking(Lang::Zh, || plan_line(&usage("proHourly", 12_000.0, true))),
        "Pro（按小时计费） · 剩余 12K Token · 已暂停"
    );
    assert_eq!(
        speaking(Lang::Ru, || plan_line(&usage("proHourly", 12_000.0, true))),
        "Pro (почасовая оплата) · осталось токенов: 12K · приостановлен"
    );
}

#[test]
fn ages_and_yeses_read_in_every_language() {
    use crate::cli::i18n::speaking;
    use erpc_core::i18n::Lang;
    assert_eq!(super::age(30), "just now");
    assert_eq!(super::age(5 * 60), "5m ago");
    assert_eq!(speaking(Lang::Ja, || super::age(2 * 3600)), "2時間前");
    assert_eq!(speaking(Lang::Zh, || super::age(3 * 86_400)), "3 天前");
    assert_eq!(speaking(Lang::Ru, || super::age(21 * 60)), "21 мин назад");
    assert_eq!(super::padded("3 天前", 9), "3 天前   ");
    for yes in ["y", "Yes", "はい", "是", "Да"] {
        assert!(super::says_yes(&format!("{yes}\n")), "{yes}");
    }
    for no in ["", "n", "no", "нет", "否", "yes please"] {
        assert!(!super::says_yes(no), "{no}");
    }
}

#[test]
fn token_counts_are_short() {
    assert_eq!(tokens(-5.0), "0");
    assert_eq!(tokens(42_000_000.0), "42.0M");
}

/// A store holding a current session that blocks its thread before it
/// hands it over, the way `op` does while the 1Password app waits for
/// approval. It notes when each read ran.
#[derive(Default)]
struct SlowStore {
    reads: Mutex<Vec<(Instant, Instant)>>,
}

impl CredentialStore for SlowStore {
    fn load(&self, _key: &CredKey) -> Result<Option<Credential>, StoreError> {
        let began = Instant::now();
        std::thread::sleep(Duration::from_millis(300));
        self.reads
            .lock()
            .expect("not poisoned")
            .push((began, Instant::now()));
        Ok(Some(Credential {
            access_token: SecretString::from("acc.SLOW.s"),
            refresh_token: SecretString::from("ref.SLOW.s"),
            expires_at: crate::account::commands::now() + 3600,
        }))
    }
    fn save(&self, _key: &CredKey, _cred: &Credential) -> Result<(), StoreError> {
        Ok(())
    }
    fn delete(&self, _key: &CredKey) -> Result<(), StoreError> {
        Ok(())
    }
    fn kind(&self) -> StoreKind {
        StoreKind::OnePasswordDesktop
    }
}

#[tokio::test]
async fn the_splash_keeps_drawing_while_the_store_answers() {
    // With the session in 1Password, the splash drew one frame and
    // then nothing until `op` answered seconds later, by which time
    // the animation was over.
    let dir = tempfile::tempdir().expect("a temporary directory");
    let store = Arc::new(SlowStore::default());
    let access = StoreAccess {
        client: AuthClient::new().expect("a client"),
        store: store.clone(),
        key: CredKey::new(session::LOGIN_AUDIENCE, "alice"),
        state_dir: dir.path().to_owned(),
        cached: Mutex::new(None),
    };

    let mut drawn = Vec::new();
    let played = splash::frames(
        false,
        async {
            access.access_token().await?;
            Ok(((), "alice".to_owned()))
        },
        futures_util::stream::pending(),
        |_, _, status| {
            drawn.push((Instant::now(), status == Status::Connecting));
            Ok(())
        },
    )
    .await
    .expect("drawn");
    assert!(matches!(played, Played::Ready(())));

    let reads = store.reads.lock().expect("not poisoned").clone();
    let [(began, ended)] = reads[..] else {
        panic!("one read, not {}", reads.len());
    };
    let meanwhile = drawn
        .iter()
        .filter(|&&(at, connecting)| connecting && began < at && at < ended)
        .count();
    // About 18 at 60 frames a second; none if the read held the thread.
    assert!(
        meanwhile >= 5,
        "{meanwhile} frames while the store answered"
    );

    // The session is kept, so the first turn does not ask the store again.
    access.access_token().await.expect("the kept token");
    assert_eq!(store.reads.lock().expect("not poisoned").len(), 1);
}

/// A tool call and its result, through the real gateway as the
/// signed-in account: `/v3/ai/chat` takes `tools`, streams back a
/// `tool_use`, and takes the `tool_result` that answers it.
#[tokio::test]
#[ignore = "talks to the ERPC AI gateway as the signed-in account, and uses its tokens"]
async fn a_tool_call_makes_the_round_trip_through_the_gateway() {
    use erpc_api::ai::{self, ChatRequest, Effort};
    use serde_json::{Value, json};

    fn request<'a>(
        system: &'a [String],
        messages: &'a [Value],
        tools: &'a [Value],
    ) -> ChatRequest<'a> {
        ChatRequest {
            system,
            messages,
            model: ai::QUICK_MODEL,
            max_tokens: 512,
            effort: Effort::Low,
            thinking: false,
            tools,
        }
    }

    let client = AuthClient::new().expect("a client");
    let Ok(access) = StoreAccess::open(client.clone()) else {
        panic!("no store; run `erpc login` first");
    };
    let token = access.access_token().await.expect("signed in");
    let tools = [json!({
        "name": "credit_balance",
        "description": "The signed-in account's ERPC credit balance, in credits.",
        "input_schema": {
            "type": "object",
            "properties": { "currency": { "type": "string", "enum": ["credits"] } },
            "required": ["currency"],
            "additionalProperties": false,
        },
    })];
    let system = ["Answer from the tools. Call a tool when it can answer.".to_owned()];
    let mut messages = vec![json!({ "role": "user", "content": "How many credits do I have?" })];
    let first = ai::chat(
        &client,
        &token,
        &request(&system, &messages, &tools),
        &mut |_| {},
    )
    .await
    .expect("the first turn");
    assert_eq!(first.stop_reason.as_deref(), Some("tool_use"), "{first:?}");
    let call = first
        .content
        .iter()
        .find(|b| b["type"] == "tool_use")
        .expect("a tool_use block");
    assert_eq!(call["name"], "credit_balance");
    assert_eq!(call["input"], json!({ "currency": "credits" }));
    assert!(
        first
            .content
            .iter()
            .all(|b| b.get("erpc_partial_input").is_none()),
        "nothing of ours left in the blocks"
    );

    messages.push(json!({ "role": "assistant", "content": first.content.clone() }));
    messages.push(json!({ "role": "user", "content": [{
        "type": "tool_result",
        "tool_use_id": call["id"],
        "content": "73519 credits",
    }]}));
    let second = ai::chat(
        &client,
        &token,
        &request(&system, &messages, &tools),
        &mut |_| {},
    )
    .await
    .expect("the second turn");
    assert_eq!(
        second.stop_reason.as_deref(),
        Some("end_turn"),
        "{second:?}"
    );
    let digits: String = second.text.chars().filter(char::is_ascii_digit).collect();
    assert!(
        digits.contains("73519"),
        "the answer uses the result: {}",
        second.text
    );
}
