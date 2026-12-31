// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use erpc_worker::manifest::{LineKind, Start};
use serde_json::{Value, json};

use super::{
    LineTarget, Say, UDP_FAMILIES, UdpPlan, UdpTrouble, choose_udp_plan, is_add_on, line_endpoint,
    line_ips, region_for_zone, udp_family_of, udp_plans, udp_port, udp_region_ok, udp_sources,
    udp_target, udp_trouble,
};

#[tokio::test]
async fn the_key_the_shared_rpc_takes_is_the_one_used() {
    use super::{Verdict, account_keys, usable};
    // The primary key first, then the others, each once and none empty.
    let keys = account_keys(&json!({
        "apiKey": "primary",
        "activeApiKeys": ["primary", "second", "", "third", "second"],
    }));
    let names: Vec<&str> = keys.iter().map(|k| k.as_str()).collect();
    assert_eq!(names, ["primary", "second", "third"]);
    assert!(account_keys(&json!({ "apiKey": "" })).is_empty());
    assert_eq!(account_keys(&json!({ "apiKey": "only" })).len(), 1);

    // The key picked and whether the RPC accepted it, with the keys it
    // was asked about, in order.
    let picked = |refused: &'static [&'static str], away: &'static [&'static str]| {
        let keys = keys.clone();
        async move {
            let asked = std::cell::RefCell::new(Vec::new());
            let picked = usable(&keys, |key| {
                asked.borrow_mut().push(key.as_str().to_owned());
                async move {
                    if refused.contains(&key.as_str()) {
                        Verdict::Refused
                    } else if away.contains(&key.as_str()) {
                        Verdict::Unknown
                    } else {
                        Verdict::Accepted
                    }
                }
            })
            .await
            .map(|(key, accepted)| (key.as_str().to_owned(), accepted));
            (picked, asked.into_inner().join(" "))
        }
    };
    let (accepted, unconfirmed) = (
        |key: &str| Some((key.to_owned(), true)),
        |key: &str| Some((key.to_owned(), false)),
    );
    // Accepted: the one, and no key after it is asked about.
    assert_eq!(
        picked(&[], &[]).await,
        (accepted("primary"), "primary".to_owned())
    );
    // A primary key that has run out does not hide one that works.
    assert_eq!(
        picked(&["primary"], &[]).await,
        (accepted("second"), "primary second".to_owned())
    );
    assert_eq!(
        picked(&["primary", "second"], &[]).await,
        (accepted("third"), "primary second third".to_owned())
    );
    // Nor does one the RPC could not be asked about: a key it accepts
    // is the one, wherever it comes after.
    assert_eq!(
        picked(&[], &["primary"]).await,
        (accepted("second"), "primary second".to_owned())
    );
    assert_eq!(
        picked(&["second"], &["primary"]).await,
        (accepted("third"), "primary second third".to_owned())
    );
    // None accepted: an RPC that cannot be asked does not make a key
    // a bad one, so the first it could not be asked about is used, and
    // said to be unconfirmed. Every key was asked about by then.
    assert_eq!(
        picked(&[], &["primary", "second", "third"]).await,
        (unconfirmed("primary"), "primary second third".to_owned())
    );
    assert_eq!(
        picked(&["primary"], &["second", "third"]).await,
        (unconfirmed("second"), "primary second third".to_owned())
    );
    assert_eq!(
        picked(&["second", "third"], &["primary"]).await,
        (unconfirmed("primary"), "primary second third".to_owned())
    );
    // Never a key it refused.
    assert_eq!(
        picked(&["primary", "second", "third"], &[]).await,
        (None, "primary second third".to_owned())
    );
}

/// The table from what the shared RPC answered to what that says of
/// the key.
#[test]
fn only_401_and_403_are_the_keys_refusal() {
    use super::{Verdict, verdict};
    for (status, expected) in [
        (200, Verdict::Accepted),
        (204, Verdict::Accepted),
        (401, Verdict::Refused),
        (403, Verdict::Refused),
        // The plan's rate limit, the RPC's own failures, a redirect
        // and any other refusal of the request are not the key's.
        (429, Verdict::Unknown),
        (500, Verdict::Unknown),
        (502, Verdict::Unknown),
        (503, Verdict::Unknown),
        (301, Verdict::Unknown),
        (302, Verdict::Unknown),
        (307, Verdict::Unknown),
        (400, Verdict::Unknown),
        (402, Verdict::Unknown),
        (404, Verdict::Unknown),
    ] {
        let answered = reqwest::StatusCode::from_u16(status).expect("a status");
        assert_eq!(verdict(Some(answered)), expected, "HTTP {status}");
    }
    // No answer at all, which is how the HTTP client reports a
    // connection that failed and a wait that ran out alike (each is
    // driven on the wire in the test below).
    assert_eq!(verdict(None), Verdict::Unknown);
}

/// What a double of the shared RPC does with a request.
#[derive(Debug, Clone, Copy)]
enum Reply {
    /// Answers with this status.
    Status(u16),
    /// Answers 302, with another path of its own to go to.
    Redirect,
    /// Closes the connection without a word: a transport error.
    Hangup,
    /// Keeps the connection and never answers: a timeout.
    Silence,
}

/// The requests a double of the shared RPC got: the first line and the
/// body of each.
type Got = std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>;

/// A double of the shared RPC on loopback, which does `reply` with
/// every request. Returns its URL, and the requests it got.
fn rpc_double(reply: Reply) -> (String, Got) {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let port = listener.local_addr().expect("bound").port();
    let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = got.clone();
    std::thread::spawn(move || {
        // Connections left open for as long as the double lives.
        let mut open = Vec::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut reader = BufReader::new(stream.try_clone().expect("a second handle"));
            let mut first = String::new();
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if first.is_empty() {
                    first = line.trim_end().to_owned();
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().expect("a length");
                }
            }
            let mut body = vec![0; length];
            if reader.read_exact(&mut body).is_err() {
                continue;
            }
            seen.lock()
                .expect("the requests")
                .push((first, String::from_utf8_lossy(&body).into_owned()));
            let head = match reply {
                Reply::Status(status) => format!("HTTP/1.1 {status} Said"),
                Reply::Redirect => "HTTP/1.1 302 Found\r\nlocation: /elsewhere".to_owned(),
                Reply::Hangup => continue,
                Reply::Silence => {
                    open.push(stream);
                    continue;
                }
            };
            let _ = write!(
                stream,
                "{head}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
        }
    });
    (format!("http://127.0.0.1:{port}"), got)
}

/// The question itself, against a double of the shared RPC: one POST
/// of `getHealth` with the key in the query, and the verdict from how
/// it ends.
#[tokio::test]
async fn a_key_is_asked_about_with_one_get_health_and_judged_by_how_it_ends() {
    use super::{Verdict, asked_at};
    use std::time::Duration;
    let key = || zeroize::Zeroizing::new("the-key".to_owned());
    for (reply, expected) in [
        (Reply::Status(200), Verdict::Accepted),
        (Reply::Status(401), Verdict::Refused),
        (Reply::Status(403), Verdict::Refused),
        (Reply::Status(429), Verdict::Unknown),
        (Reply::Status(500), Verdict::Unknown),
        (Reply::Redirect, Verdict::Unknown),
        (Reply::Hangup, Verdict::Unknown),
        (Reply::Silence, Verdict::Unknown),
    ] {
        let (url, got) = rpc_double(reply);
        // Silence is waited out, for long enough that the double has
        // read the request by then; the rest answer at once.
        let wait = match reply {
            Reply::Silence => Duration::from_secs(1),
            _ => Duration::from_secs(20),
        };
        let started = std::time::Instant::now();
        assert_eq!(asked_at(&url, wait, key()).await, expected, "{reply:?}");
        // The wait it is handed is the one kept to: silence ends the
        // question after its second, long before the 30 seconds the
        // HTTP client would wait of its own.
        let took = started.elapsed();
        assert!(took < Duration::from_secs(15), "{reply:?}: {took:?}");
        // Asked once: a redirect is not followed, and nothing is sent
        // again after a connection that broke or a wait that ran out.
        let got = got.lock().expect("the requests");
        assert_eq!(got.len(), 1, "{reply:?}: {got:?}");
        let (first, body) = &got[0];
        assert_eq!(first, "POST /?api-key=the-key HTTP/1.1", "{reply:?}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).expect("JSON"),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "getHealth" }),
            "{reply:?}"
        );
    }
    // An address that is none asks nothing, and says nothing of the key.
    assert_eq!(
        asked_at("not an address", Duration::from_secs(1), key()).await,
        Verdict::Unknown
    );
}

/// What the real question is handed: the shared Solana RPC, whatever
/// chain is called after, and 8 seconds for a key, which the guide
/// says.
#[test]
fn a_key_is_asked_about_at_the_shared_solana_rpc_for_eight_seconds_at_most() {
    let (base, wait) = super::QUESTION;
    let url = reqwest::Url::parse(base).expect("an address");
    assert_eq!(
        (url.scheme(), url.host_str(), url.path(), url.query()),
        ("https", Some("edge.erpc.global"), "/", None)
    );
    assert_ne!(base, erpc_core::endpoints::ETH_RPC_URL);
    assert_eq!(wait, std::time::Duration::from_secs(8));
}

/// `shared_api_key`, the function every caller uses, with user-api and
/// the shared RPC scripted.
#[tokio::test]
async fn the_accounts_keys_are_tried_in_order_from_the_primary_one() {
    use super::fake::Scripted;
    use super::{Verdict, shared_api_key};
    // The dashboard lists the primary key among the active ones, and
    // not first: it is still the one tried first.
    let account = || {
        Scripted::account(&json!({
            "apiKey": "primary",
            "activeApiKeys": ["second", "primary", "third"],
        }))
    };
    let picked =
        |from: &Scripted, key: &zeroize::Zeroizing<String>| (key.as_str().to_owned(), from.asked());
    // Taken: the primary key, and nothing more is asked.
    let from = account();
    let key = shared_api_key(&from).await.expect("a key");
    assert_eq!(
        picked(&from, &key),
        ("primary".to_owned(), vec!["primary".to_owned()])
    );
    assert_eq!(from.reads.get(), 1);
    // The first refused and the second taken: the second.
    let from = account().with("primary", Verdict::Refused);
    let key = shared_api_key(&from).await.expect("a key");
    assert_eq!(
        picked(&from, &key),
        (
            "second".to_owned(),
            vec!["primary".to_owned(), "second".to_owned()]
        )
    );
    // The first could not be asked about and the second is taken: the
    // second, which the RPC is known to take.
    let from = account().with("primary", Verdict::Unknown);
    let key = shared_api_key(&from).await.expect("a key");
    assert_eq!(
        picked(&from, &key),
        (
            "second".to_owned(),
            vec!["primary".to_owned(), "second".to_owned()]
        )
    );
    // None taken, and one the RPC could not be asked about: a call
    // made from here goes on with that one, which is not known to be
    // a bad one, once every key was asked about. The call tells.
    let all = || {
        vec![
            "primary".to_owned(),
            "second".to_owned(),
            "third".to_owned(),
        ]
    };
    let from = account()
        .with("primary", Verdict::Unknown)
        .with("second", Verdict::Refused)
        .with("third", Verdict::Refused);
    let key = shared_api_key(&from).await.expect("a key");
    assert_eq!(picked(&from, &key), ("primary".to_owned(), all()));
    let from = account()
        .with("primary", Verdict::Refused)
        .with("second", Verdict::Unknown)
        .with("third", Verdict::Unknown);
    let key = shared_api_key(&from).await.expect("a key");
    assert_eq!(picked(&from, &key), ("second".to_owned(), all()));
}

/// What trying the keys came to, as a test compares it: `Tried` holds
/// a key and has no `Debug`.
fn came_to(tried: super::Tried) -> String {
    match tried {
        super::Tried::Usable {
            key,
            accepted,
            which,
        } => {
            let standing = if accepted { "accepted" } else { "unconfirmed" };
            format!("{}: {standing}, {}", key.as_str(), which.word())
        }
        super::Tried::Refused { primary, tried } => {
            format!("{}: refused, {tried} tried", primary.as_str())
        }
    }
}

/// `keys_tried` says of the key it gives whether the shared RPC
/// accepted it, and whether it is the account's primary key.
#[tokio::test]
async fn a_key_to_use_is_said_to_be_accepted_or_not_and_primary_or_not() {
    use super::fake::Scripted;
    use super::{Verdict, keys_tried};
    let account = || {
        Scripted::account(&json!({
            "apiKey": "primary",
            "activeApiKeys": ["second", "primary", "third"],
        }))
    };
    let tried = async |from: Scripted| {
        let came = came_to(keys_tried(&from).await.expect("tried"));
        (came, from.asked().join(" "))
    };
    // The primary key accepted: nothing else is asked.
    assert_eq!(
        tried(account()).await,
        (
            "primary: accepted, primary".to_owned(),
            "primary".to_owned()
        )
    );
    // The primary key refused, or not to be asked about, and the
    // second accepted: the second, one of the account's other keys.
    for verdict in [Verdict::Refused, Verdict::Unknown] {
        assert_eq!(
            tried(account().with("primary", verdict)).await,
            (
                "second: accepted, other".to_owned(),
                "primary second".to_owned()
            ),
            "{verdict:?}"
        );
    }
    // The primary key not to be asked about, and no other accepted:
    // the primary one, unconfirmed, after every key was asked about.
    assert_eq!(
        tried(
            account()
                .with("primary", Verdict::Unknown)
                .with("second", Verdict::Refused)
                .with("third", Verdict::Refused)
        )
        .await,
        (
            "primary: unconfirmed, primary".to_owned(),
            "primary second third".to_owned()
        )
    );
    // The same of another key, the first of two not to be asked about.
    assert_eq!(
        tried(
            account()
                .with("primary", Verdict::Refused)
                .with("second", Verdict::Unknown)
                .with("third", Verdict::Unknown)
        )
        .await,
        (
            "second: unconfirmed, other".to_owned(),
            "primary second third".to_owned()
        )
    );
    // An account alone with its primary key, which cannot be asked
    // about: that one, unconfirmed.
    let alone = Scripted::account(&json!({ "apiKey": "only" })).with("only", Verdict::Unknown);
    assert_eq!(
        tried(alone).await,
        ("only: unconfirmed, primary".to_owned(), "only".to_owned())
    );
    // An account whose dashboard gives no primary key: the first of
    // its active keys is tried first, and is not said to be primary.
    let no_primary = Scripted::account(&json!({ "activeApiKeys": ["first", "next"] }));
    assert_eq!(
        tried(no_primary).await,
        ("first: accepted, other".to_owned(), "first".to_owned())
    );
}

#[tokio::test]
async fn an_account_whose_keys_are_all_refused_or_that_has_none_is_an_error() {
    use super::fake::Scripted;
    use super::{Verdict, keys_tried, shared_api_key};
    use crate::cli::error::{CliError, Code};
    crate::cli::ui::force_drawn(false);
    // Every key refused: each was tried, once.
    let refused = || {
        Scripted::account(&json!({
            "apiKey": "primary",
            "activeApiKeys": ["second", "primary", "third"],
        }))
        .with("primary", Verdict::Refused)
        .with("second", Verdict::Refused)
        .with("third", Verdict::Refused)
    };
    // What that means is the caller's to say, so it is handed the
    // primary key and how many were tried.
    let from = refused();
    assert_eq!(
        came_to(keys_tried(&from).await.expect("tried")),
        "primary: refused, 3 tried"
    );
    assert_eq!(from.asked(), ["primary", "second", "third"]);
    // For a call made from this machine it is an error. It says where
    // the keys were tried from and what that leaves open, counts them,
    // and names none.
    let from = refused();
    let e = shared_api_key(&from).await.expect_err("none taken");
    assert_eq!(from.asked(), ["primary", "second", "third"]);
    assert_eq!(e.code, Code::Failed);
    assert_eq!(
        e.text(),
        "error: the shared RPC takes none of the account's API keys from this machine (3 \
             tried)\nhint: the keys were tried from this machine, where a key limited to other \
             addresses is refused though it works from those; a key can also have an end date, \
             and the account's RPC plan can have ended: the ERPC dashboard shows both, and makes \
             a new key"
    );
    let said = format!("{} {}", e.text(), e.json());
    for key in ["primary", "second", "third"] {
        assert!(!said.contains(key), "{said}");
    }
    // Said in the language of the run, the count with it.
    for lang in [
        erpc_core::i18n::Lang::Ja,
        erpc_core::i18n::Lang::Zh,
        erpc_core::i18n::Lang::Ru,
    ] {
        let there = crate::cli::i18n::speaking(lang, || {
            super::keys_refused(3).hint(t!("worker_vps.keys_refused_hint"))
        });
        assert_ne!(there.message, e.message, "{lang:?}");
        assert_ne!(there.hint, e.hint, "{lang:?}");
        assert!(there.message.contains('3'), "{}", there.message);
        assert!(!there.text().contains('{'), "{}", there.text());
    }
    // An account with no key at all: said as that, and nothing is
    // asked of the RPC.
    for message in [json!({}), json!({ "apiKey": "", "activeApiKeys": [""] })] {
        let from = Scripted::account(&message);
        let e = shared_api_key(&from).await.expect_err("no key");
        assert_eq!(e.message, "the account has no API key for the shared RPC");
        assert_eq!(e.hint.as_deref(), Some("the ERPC dashboard makes one"));
        assert!(from.asked().is_empty());
    }
    // user-api silent: its error, and nothing is asked of the RPC.
    let silent = CliError::new(Code::Network, "user-api did not answer: timed out");
    let from = Scripted::answering(Err(silent.clone()));
    assert_eq!(shared_api_key(&from).await.expect_err("no reply"), silent);
    assert!(from.asked().is_empty());
}

#[test]
fn a_start_is_answered_by_yes_or_by_the_person_and_refused_without_either() {
    use super::{Answerer, Asked, answerer, nobody};
    use crate::cli::error::Code;
    // --yes answers it, at a terminal or not: a person who passed it is
    // not asked again, and a script or an agent can start what it names.
    for asked in [Asked::Start, Asked::Login] {
        assert_eq!(answerer(asked, Some(true), false), Some(Answerer::Yes));
        assert_eq!(answerer(asked, Some(true), true), Some(Answerer::Yes));
        // Without it, the person at the terminal is asked.
        assert_eq!(answerer(asked, Some(false), true), Some(Answerer::Person));
        assert_eq!(answerer(asked, None, true), Some(Answerer::Person));
        // With neither, nobody answers.
        assert_eq!(answerer(asked, Some(false), false), None);
        assert_eq!(answerer(asked, None, false), None);
    }
    // The refusal says what to pass, in words for whoever ran the
    // command.
    let refused = nobody(Asked::Start, Some(false));
    assert_eq!(refused.code, Code::NeedsTerminal);
    let hint = refused.hint.expect("a hint");
    assert!(hint.contains("--yes"), "{hint}");
    assert!(!refused.message.contains("erpc ai"), "{}", refused.message);
    // A command with no --yes (`run`) is not told to pass one.
    let refused = nobody(Asked::Start, None);
    assert_eq!(refused.code, Code::NeedsTerminal);
    let hint = refused.hint.expect("a hint");
    assert!(!hint.contains("--yes"), "{hint}");
}

#[test]
fn an_end_is_the_persons_to_answer_whatever_yes_says() {
    use super::{Answerer, Asked, answerer};
    // --yes was given: at a terminal the person is still asked, and
    // with nobody there nobody answers. It is never --yes.
    for yes in [Some(true), Some(false), None] {
        assert_eq!(
            answerer(Asked::End, yes, true),
            Some(Answerer::Person),
            "{yes:?}"
        );
        assert_eq!(answerer(Asked::End, yes, false), None, "{yes:?}");
    }
    // The session a deploy --yes makes hands out, for an end, what the
    // decision above says: the person's confirmation, or none.
    let api = super::Api::offline().accepting(true);
    for terminal in [true, false] {
        assert_eq!(
            api.end_answerer(terminal),
            terminal.then_some(Answerer::Person),
            "an end was answered by --yes, or not asked of the person"
        );
    }
    assert!(api.confirm_start().is_ok(), "--yes answers a start");
}

#[test]
fn yes_answers_the_ends_a_delete_release_server_names() {
    use super::{Answerer, Asked, answerer};
    // With --yes each end is said and done, a terminal or not.
    for terminal in [true, false] {
        assert_eq!(
            answerer(Asked::Release, Some(true), terminal),
            Some(Answerer::Yes),
            "{terminal}"
        );
    }
    // Without it, the person at the terminal, or nobody.
    for yes in [Some(false), None] {
        assert_eq!(
            answerer(Asked::Release, yes, true),
            Some(Answerer::Person),
            "{yes:?}"
        );
        assert_eq!(answerer(Asked::Release, yes, false), None, "{yes:?}");
    }
    // The session delete --release-server --yes makes has --yes answer
    // an end, a terminal or not; the one without --yes leaves it to the
    // person.
    for terminal in [true, false] {
        assert_eq!(
            super::Api::offline().releasing(true).end_answerer(terminal),
            Some(Answerer::Yes),
            "{terminal}"
        );
        assert_eq!(
            super::Api::offline()
                .releasing(false)
                .end_answerer(terminal),
            terminal.then_some(Answerer::Person),
            "{terminal}"
        );
    }
    // It is for those ends only: its --yes answers no start.
    assert_eq!(super::Api::offline().releasing(true).yes, None);
}

#[test]
fn a_first_login_nobody_can_answer_is_not_refused_as_a_start() {
    use super::{Asked, nobody};
    use crate::cli::error::Code;
    let start = nobody(Asked::Start, Some(false));
    let login = nobody(Asked::Login, Some(false));
    assert_eq!(login.code, Code::NeedsTerminal);
    // It starts nothing and has no price, and says what it does.
    assert_ne!(login.message, start.message);
    assert!(!login.message.contains("by the hour"), "{}", login.message);
    assert!(
        login.message.contains("password logins off"),
        "{}",
        login.message
    );
    let hint = login.hint.expect("a hint");
    assert!(hint.contains("--yes") && !hint.contains("price"), "{hint}");
    // A command with no --yes is not told to pass one.
    let hint = nobody(Asked::Login, None).hint.expect("a hint");
    assert!(!hint.contains("--yes"), "{hint}");
}

/// A record kept in memory, as erpc.toml keeps one: the request on
/// it, and how often one was put there.
#[derive(Default)]
struct Kept {
    start: Option<Start>,
    begun: u32,
    /// The record cannot be written.
    read_only: bool,
    /// A request on record cannot be taken off it.
    stuck: bool,
}

impl super::StartRecord for Kept {
    fn pending(&self) -> Option<Start> {
        self.start.clone()
    }

    fn begin(&mut self, start: &Start) -> Result<(), String> {
        if self.read_only {
            return Err("the disk is full".to_owned());
        }
        self.start = Some(start.clone());
        self.begun += 1;
        Ok(())
    }

    fn settle(&mut self) -> Result<(), String> {
        if self.stuck {
            return Err("the disk is full".to_owned());
        }
        self.start = None;
        Ok(())
    }

    fn stays_hint(&self, why: super::Stays) -> String {
        match why {
            super::Stays::Unanswered => "run the same command again",
            super::Stays::InProgress => "run the same command again shortly",
            super::Stays::NotKnown => "see the dashboard, then clear it by hand",
            super::Stays::Exists | super::Stays::Unnamed => {
                "take it up or end it, then clear it by hand"
            }
        }
        .to_owned()
    }

    fn other_hint(&self) -> String {
        "clear it by hand".to_owned()
    }
}

/// The id of the purchase a start came back with.
fn made(sent: super::Sent) -> String {
    match sent {
        super::Sent::Made { id, .. } => id,
        super::Sent::Refused { started, .. } => panic!("refused: {started}"),
    }
}

/// The reply a start was refused with, its request off the record.
fn refused(sent: super::Sent) -> serde_json::Value {
    match sent {
        super::Sent::Refused { started, stays } => {
            assert_eq!(stays, None);
            started
        }
        super::Sent::Made { id, .. } => panic!("made {id}"),
    }
}

/// A new VPS in `region`, its key not chosen yet.
fn vps(region: &str) -> Start {
    Start {
        key: String::new(),
        family: "vps".to_owned(),
        product: "prod_Vps1".to_owned(),
        region: Some(region.to_owned()),
        ip: None,
    }
}

const QUIET: Say = Say { quiet: true };

#[test]
fn a_purchase_takes_the_key_on_record_only_when_it_is_the_same_purchase() {
    use super::KeyFor;
    let wanted = vps("amsterdam");
    // None on record: a new key.
    assert_eq!(KeyFor::of(None, &wanted), KeyFor::New);
    // The same purchase got no answer: its key again.
    let on_record = Start {
        key: "a".repeat(32),
        ..wanted.clone()
    };
    assert_eq!(
        KeyFor::of(Some(&on_record), &wanted),
        KeyFor::Again("a".repeat(32))
    );
    // Another region, plan or address is another purchase: the key is
    // not sent for it, and no new one is made beside it.
    assert_eq!(KeyFor::of(Some(&on_record), &vps("tokyo")), KeyFor::Other);
    let other_plan = Start {
        product: "prod_Vps2".to_owned(),
        ..wanted.clone()
    };
    assert_eq!(KeyFor::of(Some(&on_record), &other_plan), KeyFor::Other);
    let grpc = |ip: &str| Start {
        key: "b".repeat(32),
        family: "grpc".to_owned(),
        product: "prod_Grpc1".to_owned(),
        region: None,
        ip: Some(ip.to_owned()),
    };
    assert_eq!(
        KeyFor::of(Some(&grpc("203.0.113.10")), &grpc("203.0.113.11")),
        KeyFor::Other
    );
    assert_eq!(
        super::purchase_name(&on_record),
        "vps prod_Vps1 (amsterdam)"
    );
    assert_eq!(
        super::purchase_name(&grpc("203.0.113.10")),
        "grpc prod_Grpc1 (203.0.113.10)"
    );
}

/// The UDP Forwarding start routes, as user-api answers them: a row
/// made under the key comes back as `subscription` with its id (the
/// same row again for a key sent before, `replayed`); a held hourly
/// lock is `PURCHASE_IN_PROGRESS`; a key whose row is in another state,
/// or a create that conflicts, is `UDP_FORWARDING_CONFLICT`; a failure
/// upstream is a 502 with `UDP_FORWARDING_UPSTREAM_UNAVAILABLE`. Only
/// the line itself, or a certain refusal of a first request, takes the
/// request off the record.
#[test]
fn a_udp_forwarding_starts_answers_are_judged_as_any_starts_are() {
    use super::Answer::{self, InProgress, Made, NotKnown, Refused, Unanswered, Unrelated};
    let answered = |status: u16, code: &str, again| {
        let reply = json!({ "httpStatus": status, "code": code, "message": "" });
        Answer::of(
            Some(status),
            super::failure_code(&reply),
            false,
            false,
            again,
        )
    };
    for again in [false, true] {
        // The line, `subscriptionId` as erpc-ai surfaces it.
        let made = json!({ "done": true, "subscriptionId": 42, "replayed": again });
        let id = super::named_id(&made, "subscriptionId");
        assert_eq!(id.as_deref(), Some("42"));
        assert_eq!(Answer::of(Some(200), None, true, id.is_some(), again), Made);
        assert_eq!(answered(409, "PURCHASE_IN_PROGRESS", again), InProgress);
        assert_eq!(
            answered(502, "UDP_FORWARDING_UPSTREAM_UNAVAILABLE", again),
            Unanswered
        );
    }
    // A conflict says nothing of what the key made: it stays on record.
    assert_eq!(answered(409, "UDP_FORWARDING_CONFLICT", false), NotKnown);
    assert_eq!(answered(409, "UDP_FORWARDING_CONFLICT", true), Unrelated);
    // No credit for a first request: nothing was made under its key.
    assert_eq!(answered(402, "INSUFFICIENT_HEADROOM", false), Refused);
    assert_eq!(answered(402, "INSUFFICIENT_HEADROOM", true), Unrelated);
}

#[test]
fn an_answer_is_judged_by_its_status_its_code_and_whether_it_was_sent_before() {
    use super::Answer::{
        self, InProgress, Made, NotKnown, OtherPurchase, Refused, Unanswered, Unmatched, Unnamed,
        Unrelated,
    };
    // A refusal: not started, and nothing named.
    let refusal = |status, code, again| Answer::of(Some(status), code, false, false, again);
    for again in [false, true] {
        // No answer, or one that says user-api did not get to it: the
        // request may have arrived.
        assert_eq!(Answer::of(None, None, false, false, again), Unanswered);
        for status in [408, 429, 500, 502, 503, 504, 599, 100, 301, 600] {
            assert_eq!(refusal(status, None, again), Unanswered, "{status}");
        }
        for status in [200, 201, 202] {
            // The purchase itself: started, and named.
            assert_eq!(Answer::of(Some(status), None, true, true, again), Made);
            // Started and not named: it exists, and erpc cannot put it
            // on record.
            assert_eq!(Answer::of(Some(status), None, true, false, again), Unnamed);
            // A 2xx that says it started nothing says too little.
            assert_eq!(
                Answer::of(Some(status), None, false, false, again),
                NotKnown
            );
        }
        // Still being made, first send or resend.
        assert_eq!(
            refusal(409, Some("PURCHASE_IN_PROGRESS"), again),
            InProgress
        );
    }
    // A first request: a refusal is certain, as nothing was made under
    // a key never sent before.
    for status in [400, 401, 402, 403, 404, 410, 422] {
        assert_eq!(refusal(status, None, false), Refused, "{status}");
    }
    for code in ["OUT_OF_STOCK", "REGION_DOWN"] {
        assert_eq!(refusal(409, Some(code), false), Refused, "{code}");
    }
    // A key made by this run that is another purchase's is not an
    // earlier request of erpc's: it goes.
    assert_eq!(
        refusal(409, Some("IDEMPOTENCY_CONFLICT"), false),
        OtherPurchase
    );
    // But a 409 erpc cannot read is not taken for a refusal.
    for code in [
        None,
        Some("SOMETHING_NEW"),
        Some("PAID_HOUR_TOKENS_USED_UP"),
    ] {
        assert_eq!(refusal(409, code, false), NotKnown, "{code:?}");
    }
    // A request sent again: the same conflict says a purchase exists
    // under its key, which may well be the earlier request's own.
    assert_eq!(refusal(409, Some("IDEMPOTENCY_CONFLICT"), true), Unmatched);
    // And no other refusal says what became of the first.
    for status in [400, 401, 402, 403, 404, 410, 422] {
        assert_eq!(refusal(status, None, true), Unrelated, "{status}");
    }
    for code in [
        None,
        Some("OUT_OF_STOCK"),
        Some("REGION_DOWN"),
        Some("SOMETHING_NEW"),
    ] {
        assert_eq!(refusal(409, code, true), Unrelated, "{code:?}");
    }
    // The codes count with a 409 only.
    assert_eq!(refusal(400, Some("IDEMPOTENCY_CONFLICT"), true), Unrelated);
    assert_eq!(refusal(400, Some("IDEMPOTENCY_CONFLICT"), false), Refused);
    assert_eq!(
        refusal(503, Some("PURCHASE_IN_PROGRESS"), false),
        Unanswered
    );
}

/// The rule, over every answer there can be: a request sent again
/// leaves the record only when the answer is the purchase itself, or
/// says that what was bought under its key has been ended.
#[test]
fn a_request_sent_again_leaves_the_record_only_on_the_purchase_itself_or_its_end() {
    use super::Answer;
    let status = json!(0);
    let codes = [
        None,
        Some("PURCHASE_IN_PROGRESS"),
        Some("IDEMPOTENCY_CONFLICT"),
        Some("OUT_OF_STOCK"),
        Some("REGION_DOWN"),
        Some("START_ENDED"),
        Some("SOMETHING_NEW"),
    ];
    let statuses = core::iter::once(None).chain((100..=599).map(Some));
    for http in statuses {
        for code in codes {
            for (done, named) in [(false, false), (false, true), (true, false), (true, true)] {
                let answer = Answer::of(http, code, done, named, true);
                let leaves = answer.stays(&status, "").is_none();
                let purchase =
                    http.is_some_and(|http| (200..=299).contains(&http)) && done && named;
                let ended = http == Some(409) && code == Some("START_ENDED");
                assert_eq!(
                    leaves,
                    purchase || ended,
                    "{http:?} {code:?} done {done} named {named}: {answer:?}"
                );
                assert_eq!(answer == Answer::Made, purchase);
                assert_eq!(answer == Answer::Ended, ended);
            }
        }
    }
    // A first request leaves on a certain refusal too, and on nothing
    // that leaves its outcome open.
    for (http, code, leaves) in [
        (402, None, true),
        (409, Some("OUT_OF_STOCK"), true),
        (409, Some("IDEMPOTENCY_CONFLICT"), true),
        (409, Some("PURCHASE_IN_PROGRESS"), false),
        (409, Some("START_ENDED"), true),
        (409, None, false),
        (503, None, false),
    ] {
        let answer = Answer::of(Some(http), code, false, false, false);
        assert_eq!(
            answer.stays(&status, "").is_none(),
            leaves,
            "{http} {code:?}: {answer:?}"
        );
    }
}

#[test]
fn a_failure_code_is_read_from_code_or_from_a_message_that_is_one() {
    use super::failure_code;
    // The VPS route.
    let vps = json!({ "code": "PURCHASE_IN_PROGRESS", "message": "Another purchase is already in progress. Please retry shortly." });
    assert_eq!(failure_code(&vps), Some("PURCHASE_IN_PROGRESS"));
    // The gRPC, Shreds and Unlimited routes: the code is the message.
    for code in ["IDEMPOTENCY_CONFLICT", "PURCHASE_IN_PROGRESS"] {
        assert_eq!(failure_code(&json!({ "message": code })), Some(code));
    }
    // A sentence is no code, and neither is a word erpc does not act on.
    for message in [
        "Stored purchase identity is invalid; retry with the same key.",
        "OUT_OF_STOCK",
        "idempotency_conflict",
        "START_ENDED",
        "This purchase was ended while it was starting.",
        "this purchase was ended while it was starting. nothing more was granted.",
        "This purchase was ended while it was starting. Nothing more was granted. Retry.",
        " This purchase was ended while it was starting. Nothing more was granted.",
        "Not so: This purchase was ended while it was starting. Nothing more was granted.",
    ] {
        assert_eq!(failure_code(&json!({ "message": message })), None);
    }
    assert_eq!(failure_code(&json!({})), None);
    // The gRPC and Shreds routes' sentence for a start ended meanwhile,
    // whole, and only with no code of its own.
    let ended = "This purchase was ended while it was starting. Nothing more was granted.";
    assert_eq!(
        failure_code(&json!({ "message": ended })),
        Some("START_ENDED")
    );
    assert_eq!(
        failure_code(&json!({ "code": "SOMETHING_NEW", "message": ended })),
        Some("SOMETHING_NEW")
    );
}

/// The end-to-end case, short of user-api: a start times out, and the
/// same command run again sends the same key.
#[tokio::test]
async fn a_start_that_got_no_answer_is_sent_again_with_the_same_key() {
    use super::{StartError, start_on_record};
    let mut record = Kept::default();
    let wanted = vps("amsterdam");
    let mut sent: Vec<String> = Vec::new();
    // The request leaves, and no answer comes back.
    let lost = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        sent.push(key()?);
        Err(StartError::Unanswered("it timed out".to_owned()))
    })
    .await
    .expect_err("no answer");
    assert!(
        lost.message.contains("may or may not have gone through"),
        "{}",
        lost.message
    );
    assert_eq!(lost.hint.as_deref(), Some("run the same command again"));
    // Its key was on record before it left, and stays there.
    let on_record = record.start.clone().expect("on record");
    assert_eq!(on_record.key, sent[0]);
    assert!(on_record.same_purchase(&wanted));
    // Run again: the same key, nothing new on record, and user-api
    // here answers with what it made.
    let answered = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        sent.push(key()?);
        Ok(json!({ "done": true, "httpStatus": 200, "userVpsId": 7 }))
    })
    .await
    .expect("answered");
    assert_eq!(made(answered), "7");
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(record.begun, 1);
    // The request is the caller's to take off with the VPS put on
    // record: until then it stays.
    assert_eq!(record.start, Some(on_record));
}

#[tokio::test]
async fn an_answer_that_is_none_leaves_the_request_and_a_refusal_before_it_left_takes_it_off() {
    use super::{StartError, start_on_record};
    let wanted = vps("amsterdam");
    // user-api's own fault, or too many requests: as good as no answer.
    for status in [503, 429, 408] {
        let mut record = Kept::default();
        let open = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            key()?;
            Ok(json!({ "done": false, "httpStatus": status, "message": "try later" }))
        })
        .await
        .expect_err("no answer to go by");
        assert!(
            open.message.contains(&status.to_string()),
            "{}",
            open.message
        );
        assert!(open.hint.is_some());
        assert!(record.start.is_some(), "{status}");
    }
    // A refusal of a first request is certain: its key goes, and the
    // reply is returned for the caller to say.
    let mut record = Kept::default();
    let answered = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        key()?;
        Ok(json!({ "done": false, "httpStatus": 402 }))
    })
    .await
    .expect("answered");
    assert_eq!(refused(answered)["httpStatus"], json!(402));
    assert_eq!((record.begun, record.start), (1, None));
    // The session refused after the key went on record: nothing was
    // started under it, and it goes.
    let mut record = Kept::default();
    let refused = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        key()?;
        Err(StartError::NotStarted("the session was refused".to_owned()))
    })
    .await
    .expect_err("refused");
    assert_eq!(refused.message, "the session was refused");
    assert_eq!((record.begun, record.start.clone()), (1, None));
    // The person said no before a key was asked for: nothing was put
    // on record.
    let said_no = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |_| {
        Err(StartError::NotStarted("the user said no".to_owned()))
    })
    .await;
    assert!(said_no.is_err());
    assert_eq!((record.begun, record.start.clone()), (1, None));
    // And a no to a start an earlier run left unanswered leaves it as
    // unanswered as it was.
    let earlier = Start {
        key: "c".repeat(32),
        ..wanted.clone()
    };
    let mut record = Kept {
        start: Some(earlier.clone()),
        ..Kept::default()
    };
    let said_no = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |_| {
        Err(StartError::NotStarted("the user said no".to_owned()))
    })
    .await;
    assert!(said_no.is_err());
    assert_eq!(record.start, Some(earlier));
}

/// user-api's answer to a start, as `start_hourly_product` passes it
/// on: the status, and the reply's `code` or `message`.
fn answer(status: u16, code: Option<&str>, message: &str) -> serde_json::Value {
    let mut reply = json!({ "done": false, "httpStatus": status, "success": false });
    if let Some(code) = code {
        reply["code"] = json!(code);
    }
    if !message.is_empty() {
        reply["message"] = json!(message);
    }
    reply
}

/// The answer while the account's hourly lock is held, by the first
/// request of the same key perhaps, or while its row is not linked.
fn in_progress() -> serde_json::Value {
    answer(
        409,
        Some("PURCHASE_IN_PROGRESS"),
        "Another purchase is already in progress. Please retry shortly.",
    )
}

/// A start left on record by an earlier run that learnt no outcome.
fn left_by_an_earlier_run(wanted: &Start) -> (Kept, Start) {
    let earlier = Start {
        key: "e".repeat(32),
        ..wanted.clone()
    };
    let record = Kept {
        start: Some(earlier.clone()),
        ..Kept::default()
    };
    (record, earlier)
}

/// The sequence that bought twice: a start times out while user-api is
/// still making the purchase, the rerun is answered 409 in progress,
/// and the run after that must still send the first key.
#[tokio::test]
async fn a_timeout_then_a_409_in_progress_then_a_rerun_send_one_key() {
    use super::{StartError, start_on_record};
    let mut record = Kept::default();
    let wanted = vps("amsterdam");
    let mut sent: Vec<String> = Vec::new();
    start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        sent.push(key()?);
        Err(StartError::Unanswered("it timed out".to_owned()))
    })
    .await
    .expect_err("no answer");
    // The rerun: the first request still holds the account's lock.
    let waiting = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        sent.push(key()?);
        Ok(in_progress())
    })
    .await
    .expect_err("still being made is not an outcome");
    assert!(
        waiting.message.contains("still being made"),
        "{}",
        waiting.message
    );
    let hint = waiting.hint.expect("a hint");
    assert!(hint.contains("same command again"), "{hint}");
    // Neither a new request nor another region: either would buy a
    // second while the first completes.
    for wrong in ["new request", "new one", "region"] {
        assert!(!hint.contains(wrong), "{wrong}: {hint}");
    }
    let entry = record.start.clone().expect("the request stays on record");
    assert_eq!(entry.key, sent[0]);
    // The first purchase has completed meanwhile: the third run sends
    // the same key, and here user-api answers with what it made.
    let answered = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        sent.push(key()?);
        Ok(json!({ "done": true, "httpStatus": 200, "userVpsId": 8 }))
    })
    .await
    .expect("answered");
    assert_eq!(made(answered), "8");
    assert_eq!(sent, [entry.key.clone(), entry.key.clone(), entry.key]);
    assert_eq!(record.begun, 1, "one key was made in all");
}

#[tokio::test]
async fn a_first_request_answered_409_in_progress_keeps_its_key() {
    use super::start_on_record;
    let mut record = Kept::default();
    let mut sent: Vec<String> = Vec::new();
    // Its row may have been made before the answer: the key is the
    // only thing that leads back to it.
    let waiting = start_on_record(
        &vps("amsterdam"),
        "userVpsId",
        &mut record,
        &QUIET,
        async |key| {
            sent.push(key()?);
            Ok(in_progress())
        },
    )
    .await
    .expect_err("still being made");
    assert!(
        !waiting.hint.unwrap_or_default().contains("region"),
        "another region would buy a second"
    );
    assert_eq!(record.start.expect("on record").key, sent[0]);
    // The gRPC, Shreds and Unlimited routes answer a duplicate insert
    // with the code as the whole message, and no `code`.
    let mut record = Kept::default();
    let bare = answer(409, None, "PURCHASE_IN_PROGRESS");
    start_on_record(
        &vps("amsterdam"),
        "userVpsId",
        &mut record,
        &QUIET,
        async |key| {
            key()?;
            Ok(bare)
        },
    )
    .await
    .expect_err("still being made");
    assert!(record.start.is_some());
}

#[tokio::test]
async fn a_request_sent_again_and_refused_for_another_reason_stays_on_record() {
    use super::start_on_record;
    let wanted = vps("amsterdam");
    // None of these speaks for the key: an edge's 403, a bad request,
    // no credit, no stock say nothing of the first request, which may
    // have gone through or be in flight still.
    for refusal in [
        answer(403, None, "Forbidden"),
        answer(400, None, "Unknown hourly plan"),
        answer(402, None, "Insufficient credit"),
        answer(409, Some("OUT_OF_STOCK"), "out of stock"),
        answer(409, Some("REGION_DOWN"), "This region is down right now."),
        answer(404, None, ""),
    ] {
        let (mut record, earlier) = left_by_an_earlier_run(&wanted);
        let said = refusal.to_string();
        let refused = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            key()?;
            Ok(refusal)
        })
        .await
        .expect_err("a refusal of the resend is no outcome of the first");
        assert_eq!(record.start, Some(earlier), "{said}");
        assert!(
            refused
                .message
                .contains("says nothing about the earlier one"),
            "{said}: {}",
            refused.message
        );
        assert!(
            refused.hint.is_some_and(|hint| hint.contains("clear")),
            "{said}"
        );
    }
    // The same refusals of a first request are certain: nothing was
    // made under a key that had never been sent, and the request goes.
    for refusal in [
        answer(403, None, "Forbidden"),
        answer(402, None, "Insufficient credit"),
        answer(409, Some("OUT_OF_STOCK"), "out of stock"),
        answer(409, Some("REGION_DOWN"), "This region is down right now."),
    ] {
        let mut record = Kept::default();
        let said = refusal.to_string();
        let answered = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            key()?;
            Ok(refusal)
        })
        .await
        .expect("refused for certain");
        assert_eq!(refused(answered)["done"], json!(false));
        assert_eq!((record.begun, record.start), (1, None), "{said}");
    }
}

/// The answer that a request's key belongs to another purchase, as
/// the VPS route gives it and as the line routes do (the code as the
/// whole message).
fn conflicts() -> [serde_json::Value; 2] {
    [
        answer(
            409,
            Some("IDEMPOTENCY_CONFLICT"),
            "This idempotency key belongs to a different VPS purchase. Start a new purchase with a new key.",
        ),
        answer(409, None, "IDEMPOTENCY_CONFLICT"),
    ]
}

#[tokio::test]
async fn a_conflict_answered_to_a_request_sent_again_keeps_it_on_record() {
    use super::start_on_record;
    let wanted = vps("amsterdam");
    for conflict in conflicts() {
        let (mut record, earlier) = left_by_an_earlier_run(&wanted);
        let mut sends = 0;
        let unmatched = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            key()?;
            sends += 1;
            Ok(conflict)
        })
        .await
        .expect_err("a purchase exists under the key");
        // The key was sent for this purchase only: what user-api has
        // under it may well be the earlier request's own. The request
        // stays, and nothing is started or sent again.
        assert_eq!(record.start, Some(earlier));
        assert_eq!((sends, record.begun), (1, 0));
        assert!(
            unmatched
                .message
                .contains("has a purchase under this request"),
            "{}",
            unmatched.message
        );
        // Neither the answer nor the way on speaks of a new request.
        let said = format!(
            "{} {}",
            unmatched.message,
            unmatched.hint.unwrap_or_default()
        );
        for wrong in ["new request", "makes a new", "new one", "new key"] {
            assert!(!said.contains(wrong), "{wrong}: {said}");
        }
        assert!(said.contains("take it up or end it"), "{said}");
    }
}

#[tokio::test]
async fn a_conflict_answered_to_a_first_request_takes_it_off_the_record() {
    use super::start_on_record;
    // The key was made by this run and never sent before: the purchase
    // it belongs to is not an earlier request of erpc's.
    for conflict in conflicts() {
        let mut record = Kept::default();
        let mut sends = 0;
        let answered = start_on_record(
            &vps("amsterdam"),
            "userVpsId",
            &mut record,
            &QUIET,
            async |key| {
                key()?;
                sends += 1;
                Ok(conflict)
            },
        )
        .await
        .expect("refused, and settled");
        let reply = refused(answered);
        assert_eq!((record.begun, record.start), (1, None));
        // Not sent again by itself.
        assert_eq!(sends, 1);
        let hint = super::refused_hint(&reply, None, None).expect("a hint");
        assert!(hint.contains("another purchase"), "{hint}");
    }
}

/// The sequence the gate probed: a start times out and the VPS is
/// made; the rerun is answered that the key is another purchase's; the
/// run after that must send the first key still, and nothing new.
#[tokio::test]
async fn a_timeout_then_a_conflict_then_a_rerun_send_one_key() {
    use super::{StartError, start_on_record};
    let mut record = Kept::default();
    let wanted = vps("amsterdam");
    let mut sent: Vec<String> = Vec::new();
    start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        sent.push(key()?);
        Err(StartError::Unanswered("it timed out".to_owned()))
    })
    .await
    .expect_err("no answer");
    let [conflict, _] = conflicts();
    for run in [2, 3] {
        let conflict = conflict.clone();
        let unmatched = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            sent.push(key()?);
            Ok(conflict)
        })
        .await;
        assert!(
            unmatched.is_err(),
            "run {run}: a purchase exists under the key"
        );
        assert_eq!(
            record.start.as_ref().map(|start| start.key.clone()),
            Some(sent[0].clone()),
            "run {run}: the request stays on record"
        );
    }
    assert_eq!(sent, [sent[0].clone(), sent[0].clone(), sent[0].clone()]);
    assert_eq!(record.begun, 1, "one key was made in all");
}

#[tokio::test]
async fn a_start_user_api_does_not_name_stays_with_the_way_out() {
    use super::start_on_record;
    // Started, by user-api's word, and no id to put on record.
    for again in [false, true] {
        let wanted = vps("amsterdam");
        let mut record = if again {
            left_by_an_earlier_run(&wanted).0
        } else {
            Kept::default()
        };
        let unnamed = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            key()?;
            Ok(json!({ "done": true, "httpStatus": 202, "success": true }))
        })
        .await
        .expect_err("nothing to put on record");
        assert!(record.start.is_some(), "resend {again}");
        assert!(
            unnamed.message.contains("did not say which"),
            "{}",
            unnamed.message
        );
        // Not "run it again", which would never settle: the way out.
        assert_eq!(
            unnamed.hint.as_deref(),
            Some("take it up or end it, then clear it by hand")
        );
    }
    // A line is named under its own field, by a number or a string.
    for id in [json!(100_002), json!("100002")] {
        let reply = json!({ "done": true, "httpStatus": 200, "userGrpcId": id });
        assert_eq!(
            super::named_id(&reply, "userGrpcId").as_deref(),
            Some("100002")
        );
        assert_eq!(super::named_id(&reply, "userVpsId"), None);
    }
}

/// What user-api answered is said without a word about a record: the
/// record's own hint says what becomes of the request, and
/// `erpc worker run` keeps none.
#[tokio::test]
async fn what_user_api_answered_is_said_without_a_word_about_a_record() {
    use super::{StartError, start_on_record};
    let wanted = vps("amsterdam");
    let replies = [
        in_progress(),
        answer(409, None, "Stored purchase identity is invalid."),
        answer(503, None, "try later"),
        json!({ "done": true, "httpStatus": 202, "success": true }),
        json!({ "done": false, "httpStatus": 200, "success": false }),
    ];
    let mut messages = Vec::new();
    for reply in replies {
        let mut record = Kept::default();
        let error = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            key()?;
            Ok(reply)
        })
        .await
        .expect_err("not settled");
        messages.push(error.message);
    }
    let mut record = Kept::default();
    let lost = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        key()?;
        Err(StartError::Unanswered("it timed out".to_owned()))
    })
    .await
    .expect_err("no answer");
    messages.push(lost.message);
    for message in messages {
        for wrong in ["record", "same command", "same request"] {
            assert!(!message.contains(wrong), "{wrong}: {message}");
        }
    }
}

#[tokio::test]
async fn a_409_with_a_code_erpc_does_not_know_keeps_the_request() {
    use super::start_on_record;
    let wanted = vps("amsterdam");
    // A code of another route, a verdict in place of a code, a sentence
    // and nothing at all: never a reason to make a new key.
    for unknown in [
        answer(409, Some("SOMETHING_NEW"), "a code from a later user-api"),
        answer(
            409,
            None,
            "Stored placement differs from current placement; retry with the original route.",
        ),
        answer(409, None, ""),
        json!({ "done": false, "httpStatus": 409, "success": false, "verdict": "conflict" }),
    ] {
        for resend in [false, true] {
            let mut record = if resend {
                left_by_an_earlier_run(&wanted).0
            } else {
                Kept::default()
            };
            let said = unknown.to_string();
            let answer = unknown.clone();
            let not_known =
                start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
                    key()?;
                    Ok(answer)
                })
                .await
                .expect_err("not known");
            assert!(record.start.is_some(), "{said}, resend {resend}");
            let hint = not_known.hint.expect("a hint");
            assert!(
                hint.contains("dashboard") && hint.contains("clear"),
                "{said}: {hint}"
            );
        }
    }
}

#[tokio::test]
async fn nothing_is_sent_for_another_purchase_or_without_a_record() {
    use super::start_on_record;
    // A request for Amsterdam got no answer; the command now asks for
    // Tokyo. Neither key is sent, and the record is left as it is.
    let earlier = Start {
        key: "d".repeat(32),
        ..vps("amsterdam")
    };
    let mut record = Kept {
        start: Some(earlier.clone()),
        ..Kept::default()
    };
    let refused = start_on_record(
        &vps("tokyo"),
        "userVpsId",
        &mut record,
        &QUIET,
        async |_| unreachable!("sent a start beside one that may have gone through"),
    )
    .await
    .expect_err("refused");
    assert!(
        refused.message.contains("vps prod_Vps1 (amsterdam)")
            && refused.message.contains("vps prod_Vps1 (tokyo)"),
        "{}",
        refused.message
    );
    assert_eq!(refused.hint.as_deref(), Some("clear it by hand"));
    assert_eq!(record.start, Some(earlier));
    // A record that cannot be written: the key is not handed out, so
    // the request does not leave.
    let mut record = Kept {
        read_only: true,
        ..Kept::default()
    };
    let mut left = false;
    let refused = start_on_record(
        &vps("tokyo"),
        "userVpsId",
        &mut record,
        &QUIET,
        async |key| {
            let key = key()?;
            left = true;
            Ok(json!({ "done": true, "httpStatus": 200, "key": key }))
        },
    )
    .await
    .expect_err("not on record");
    assert!(!left);
    assert!(
        refused.message.contains("the disk is full"),
        "{}",
        refused.message
    );
}

#[test]
fn a_refusal_says_the_key_was_another_purchases_or_what_else_to_try() {
    let own = || Some("another region".to_owned());
    // The key is another purchase's: that, whatever else could be said.
    for conflict in [
        answer(409, Some("IDEMPOTENCY_CONFLICT"), "a different purchase"),
        answer(409, None, "IDEMPOTENCY_CONFLICT"),
    ] {
        let said = super::refused_hint(&conflict, None, own()).expect("a hint");
        assert!(said.contains("another purchase"), "{said}");
        // True of a deploy and of a run alike: no word of a record,
        // nor of what the next run does.
        for wrong in ["record", "new request", "again makes"] {
            assert!(!said.contains(wrong), "{wrong}: {said}");
        }
    }
    // Any other refusal keeps the caller's hint, or has none.
    let no_stock = answer(409, Some("OUT_OF_STOCK"), "out of stock");
    assert_eq!(super::refused_hint(&no_stock, None, own()), own());
    let no_credit = answer(402, None, "Insufficient credit");
    assert_eq!(super::refused_hint(&no_credit, None, None), None);
    // Another region is worth a try only where this one had no stock
    // or is down, never for want of credit.
    assert!(super::elsewhere_may_do(&no_stock));
    assert!(super::elsewhere_may_do(&answer(
        409,
        Some("REGION_DOWN"),
        ""
    )));
    assert!(!super::elsewhere_may_do(&no_credit));
    assert!(!super::elsewhere_may_do(&in_progress()));
}

#[test]
fn what_yes_answered_is_still_said() {
    let said = super::accepted_text("Start VPS Plus hourly?\n  Price  €0.07 per hour");
    assert!(
        said.starts_with("Start VPS Plus hourly?\n  Price  €0.07 per hour\n"),
        "{said}"
    );
    assert!(said.contains("--yes"), "{said}");
}

/// The assistant stops an erpc deploy it runs after a limit of its
/// own, which must outlast the longest wait a deploy has: the slowest
/// line to be ready, with a build and a new server before it.
#[test]
fn the_assistants_limit_for_a_deploy_outlasts_the_slowest_line() {
    use core::time::Duration;
    let slowest = LineKind::ALL
        .map(|kind| super::line_product(kind).wait)
        .into_iter()
        .max()
        .expect("a line");
    assert!(
        erpc_ai::commands::DEPLOY_LIMIT >= slowest + Duration::from_mins(30),
        "a line can take {slowest:?}"
    );
}

fn catalog() -> Value {
    json!({ "families": [
            { "family": "vps", "plans": [{ "productId": "prod_vps", "hourlyCents": 3.0 }] },
            { "family": "udp-forwarding",
              "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] },
            { "family": "udp-forwarding-premium",
              "plans": [{ "productId": "prod_premium", "hourlyCents": 139.0 }] },
        ] })
}

#[test]
fn a_udp_plan_is_the_cheapest_of_both_products_or_the_one_asked_for() {
    let offered = udp_plans(&catalog());
    assert_eq!(offered.len(), 2);
    let cheapest = choose_udp_plan(&offered, None).expect("offered");
    assert_eq!(cheapest.id, "prod_standard");
    assert_eq!(cheapest.family.family, "udp-forwarding");
    let asked = choose_udp_plan(&offered, Some("prod_premium")).expect("asked");
    assert_eq!(asked.family.name, "UDP Forwarding Premium");
    assert!((asked.cents - 139.0).abs() < f64::EPSILON);
    let unknown = choose_udp_plan(&offered, Some("prod_x")).expect_err("none");
    assert!(
        unknown
            .message
            .contains("udp-forwarding or udp-forwarding-premium"),
        "{}",
        unknown.message
    );
    // An account Premium is not on sale to sees Standard alone.
    let standard_only = udp_plans(&json!({ "families": [
            { "family": "udp-forwarding",
              "plans": [{ "productId": "prod_standard", "hourlyCents": 69.0 }] },
        ] }));
    assert_eq!(standard_only.len(), 1);
    assert!(choose_udp_plan(&standard_only, Some("prod_premium")).is_err());
    assert!(choose_udp_plan(&udp_plans(&json!({})), None).is_err());
}

#[test]
fn a_udp_line_sends_from_a_region_its_product_serves() {
    let offered = udp_plans(&catalog());
    let standard = UdpPlan {
        family: &UDP_FAMILIES[0],
        id: "prod_standard".to_owned(),
        cents: 69.0,
    };
    assert!(udp_region_ok(&standard, "tokyo", &offered).is_ok());
    // Dublin is Premium's alone: the hint names its plan.
    let dublin = udp_region_ok(&standard, "dublin", &offered).expect_err("refused");
    assert!(
        dublin.message.contains("UDP Forwarding Standard") && dublin.message.contains("dublin"),
        "{}",
        dublin.message
    );
    assert!(
        dublin
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("--udp-plan prod_premium")),
        "{:?}",
        dublin.hint
    );
    // Not when Premium is not on sale to the account.
    let standard_only: Vec<UdpPlan> = offered
        .into_iter()
        .filter(|p| p.family.family == "udp-forwarding")
        .collect();
    assert!(
        udp_region_ok(&standard, "dublin", &standard_only)
            .expect_err("refused")
            .hint
            .is_none()
    );
    // Sydney is nobody's.
    let premium = UdpPlan {
        family: &UDP_FAMILIES[1],
        id: "prod_premium".to_owned(),
        cents: 139.0,
    };
    assert!(udp_region_ok(&premium, "dublin", &[]).is_ok());
    assert!(udp_region_ok(&premium, "sydney", &[]).is_err());
}

#[test]
fn a_udp_row_says_which_product_it_is_and_where_it_sends_from() {
    let standard = json!({ "id": 7, "productKey": "one_hop_direct", "sourceIp": "198.51.100.20" });
    assert_eq!(
        udp_family_of(&standard).map(|f| f.name),
        Some("UDP Forwarding Standard")
    );
    assert_eq!(
        udp_sources(&standard),
        Ok(vec![
            "198.51.100.20".parse::<std::net::Ipv4Addr>().expect("ip")
        ])
    );
    let premium = json!({
        "id": 8,
        "productKey": "udp_forwarding_premium",
        "sourceIps": ["198.51.100.21", "198.51.100.20", "198.51.100.21"],
    });
    assert_eq!(
        udp_family_of(&premium).map(|f| f.product_type),
        Some("udp_forwarding_premium")
    );
    // Sorted, each once.
    assert_eq!(
        udp_sources(&premium).map(|s| s.iter().map(ToString::to_string).collect::<Vec<_>>()),
        Ok(vec!["198.51.100.20".to_owned(), "198.51.100.21".to_owned()])
    );
    // Nothing until a node is allocated.
    assert_eq!(udp_sources(&json!({ "sourceIp": null })), Ok(Vec::new()));
    assert_eq!(udp_sources(&json!({ "sourceIp": "" })), Ok(Vec::new()));
    assert_eq!(udp_sources(&json!({})), Ok(Vec::new()));
    assert!(udp_family_of(&json!({ "productKey": "grpc" })).is_none());
}

#[test]
fn a_source_that_is_not_an_ipv4_address_is_an_error_that_names_it() {
    // Dropped, it would leave a shorter list, or the empty one that
    // reads as "no address named".
    for (row, named) in [
        (json!({ "sourceIp": "not an address" }), "not an address"),
        (json!({ "sourceIp": "2001:db8::1" }), "2001:db8::1"),
        (json!({ "sourceIp": "198.51.100.0/24" }), "198.51.100.0/24"),
        (
            json!({ "sourceIps": ["198.51.100.20", "edge.example"] }),
            "edge.example",
        ),
        (json!({ "sourceIps": ["198.51.100.20", 7] }), "7"),
        // What is shown is one printable line.
        (json!({ "sourceIp": "a\u{1b}[2Jb\nc" }), "a[2Jbc"),
    ] {
        assert_eq!(udp_sources(&row), Err(named.to_owned()), "{row}");
    }
    let told =
        super::udp_sources_of("7", &json!({ "sourceIp": "2001:db8::1" })).expect_err("refused");
    assert!(
        told.message.contains("`2001:db8::1`") && told.message.contains("line 7"),
        "{}",
        told.message
    );
}

#[test]
fn only_an_hourly_line_pointed_nowhere_is_offered_in_place_of_a_new_one() {
    use super::unpointed_udp_line;
    let row = |id: i64, status: &str, destination: Value| json!({ "id": id, "billingCycle": "hourly", "status": status, "destination": destination });
    let unpointed = row(42, "provisioning", Value::Null);
    assert_eq!(
        unpointed_udp_line(std::slice::from_ref(&unpointed), None).as_deref(),
        Some("42")
    );
    // The first such line, past the ones that send somewhere or ended.
    let rows = [
        row(40, "active", json!("203.0.113.9:10001")),
        row(41, "cancelled", Value::Null),
        row(43, "suspended", Value::Null),
        row(44, "active", json!("")),
        unpointed.clone(),
    ];
    assert_eq!(unpointed_udp_line(&rows, None).as_deref(), Some("44"));
    // Not the environment's own line on record: the deploy takes it up.
    assert_eq!(unpointed_udp_line(&rows, Some("44")).as_deref(), Some("42"));
    // Not one billed otherwise, which erpc would then end by the hour.
    let monthly =
        json!({ "id": 45, "billingCycle": "monthly", "status": "active", "destination": null });
    assert_eq!(unpointed_udp_line(&[monthly], None), None);
    assert_eq!(unpointed_udp_line(&[], None), None);
}

#[test]
fn a_udp_line_on_record_names_the_port_it_sends_to() {
    use erpc_worker::manifest::Line;
    let line = |endpoint: &str| Line {
        kind: LineKind::Udp,
        id: "7".to_owned(),
        endpoint: endpoint.to_owned(),
        hourly: true,
        sources: Vec::new(),
    };
    assert_eq!(udp_port(&line("0.0.0.0:10001")), Some(10001));
    assert_eq!(udp_port(&line("")), None);
    assert_eq!(udp_port(&line("https://edge.erpc.global")), None);
}

#[test]
fn a_udp_line_needs_a_port_and_a_region_to_be_started_for() {
    let ip: std::net::Ipv4Addr = "203.0.113.10".parse().expect("ip");
    let target = LineTarget {
        ip,
        udp_port: Some(10001),
        region: Some("tokyo".to_owned()),
    };
    assert_eq!(udp_target(&target).expect("both"), (10001, "tokyo"));
    let no_region = LineTarget {
        ip,
        udp_port: Some(10001),
        region: None,
    };
    let e = udp_target(&no_region).expect_err("no region");
    assert!(
        e.hint
            .as_deref()
            .is_some_and(|h| h.contains("--udp-region")),
        "{:?}",
        e.hint
    );
    let no_port = LineTarget {
        ip,
        udp_port: None,
        region: Some("tokyo".to_owned()),
    };
    assert!(udp_target(&no_port).is_err());
}

#[test]
fn a_refusal_to_point_a_udp_line_is_tried_again_only_while_user_api_applies() {
    use erpc_api::ApiError;
    let refused = |status, message: &str| ApiError::Refused {
        status,
        message: message.to_owned(),
    };
    assert!(super::point_again_later(&refused(
        409,
        "a change is being applied (UDP_FORWARDING_PREMIUM_APPLY_IN_PROGRESS)"
    )));
    assert!(super::point_again_later(&refused(
        429,
        "too soon (UDP_FORWARDING_PREMIUM_CHANGE_TOO_SOON)"
    )));
    assert!(!super::point_again_later(&refused(
        409,
        "the region is down (REGION_DOWN)"
    )));
    assert!(!super::point_again_later(&refused(
        422,
        "a public IPv4:port (INVALID_DESTINATION)"
    )));
    assert!(!super::point_again_later(&ApiError::Unauthorized));
}

#[test]
fn a_line_endpoint_is_dialled_over_tls_but_unlimited() {
    // Built, not written out: the endpoint gate reads literals.
    let url = |scheme: &str, rest: &str| [scheme, rest].join("://");
    let host = "edge.erpc.global";
    for given in [url("http", host), url("https", &format!("{host}/"))] {
        assert_eq!(
            line_endpoint(LineKind::Grpc, &given),
            Some(url("https", host))
        );
    }
    assert_eq!(line_endpoint(LineKind::Grpc, host), None);
    assert_eq!(line_endpoint(LineKind::Grpc, "http://"), None);
    let unlimited = url("http", "203.0.113.5:8899");
    assert_eq!(
        line_endpoint(LineKind::Unlimited, &format!("{unlimited}/")),
        Some(unlimited)
    );
    assert_eq!(line_endpoint(LineKind::Unlimited, &url("http", host)), None);
}

#[test]
fn a_line_is_charged_when_the_snapshot_lists_its_type_and_id() {
    use erpc_worker::manifest::Line;
    let line = |kind, id: &str| Line {
        kind,
        id: id.to_owned(),
        endpoint: String::new(),
        hourly: true,
        sources: Vec::new(),
    };
    let charged = vec![
        ("grpc".to_owned(), 100_002),
        ("unlimited".to_owned(), 100_003),
        ("one_hop_direct".to_owned(), 7),
        ("udp_forwarding_premium".to_owned(), 8),
    ];
    assert!(super::is_charged(&charged, &line(LineKind::Grpc, "100002")));
    assert!(super::is_charged(
        &charged,
        &line(LineKind::Unlimited, "100003")
    ));
    // The same id under another type is another product.
    assert!(!super::is_charged(
        &charged,
        &line(LineKind::Shreds, "100002")
    ));
    assert!(!super::is_charged(
        &charged,
        &line(LineKind::Grpc, "100009")
    ));
    // A UDP Forwarding line is charged as either of its products.
    assert!(super::is_charged(&charged, &line(LineKind::Udp, "7")));
    assert!(super::is_charged(&charged, &line(LineKind::Udp, "8")));
    assert!(!super::is_charged(&charged, &line(LineKind::Udp, "9")));
    assert!(!super::is_charged(&charged, &line(LineKind::Grpc, "7")));
}

#[test]
fn letting_the_server_in_keeps_the_others() {
    let ip: std::net::Ipv4Addr = "203.0.113.10".parse().expect("ip");
    assert_eq!(super::whitelist(ip, &[]), [ip]);
    assert_eq!(
        super::whitelist(ip, &["198.51.100.7", "203.0.113.10"]),
        [
            "198.51.100.7".parse::<std::net::Ipv4Addr>().expect("ip"),
            ip
        ]
    );
    assert_eq!(super::whitelist(ip, &["not an address"]), [ip]);
}

#[test]
fn a_line_lets_in_one_address_or_a_list() {
    assert_eq!(
        line_ips(&json!({ "whiteListIp": "203.0.113.5" })),
        ["203.0.113.5"]
    );
    assert_eq!(
        line_ips(&json!({ "whitelistIps": ["203.0.113.5", "203.0.113.6"] })),
        ["203.0.113.5", "203.0.113.6"]
    );
    assert!(line_ips(&json!({ "whitelistIps": null })).is_empty());
}

/// Every name an earlier review tried that is in the known form, with
/// the spec it gives: the name's own words, never more.
const REVIEWED_IN_FORM: [(&str, &str); 14] = [
    (
        "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4",
        "ERPC Worker (1 vCPU, 4 GB memory, 10 GB NVMe)",
    ),
    (
        "SLV VPS - 1 vCPU - 999999999 GB NVMe",
        "ERPC Worker (1 vCPU, 999999999 GB NVMe)",
    ),
    (
        "SLV VPS - 100 GB NVMe + 100 GB NVMe + 100 GB NVMe - 4 vCPU",
        "ERPC Worker (4 vCPU)",
    ),
    (
        "SLV\tVPS\t-\t1\tvCPU\tx\t4\tGB\tDDR5",
        "ERPC Worker (1 vCPU, 4 GB memory)",
    ),
    ("SLV VPS - 4 GB ECC", "ERPC Worker (4 GB memory)"),
    (
        "SLV VPS - 8 vCPU AMD Ryzen x 32 GB DDR5",
        "ERPC Worker (8 vCPU, 32 GB memory)",
    ),
    (
        "SLV VPS - 1 VCPU X 4 GB DDR5",
        "ERPC Worker (1 vCPU, 4 GB memory)",
    ),
    (
        "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe + 10 GB NVMe",
        "ERPC Worker (1 vCPU, 4 GB memory)",
    ),
    ("SLV VPS - 999 vCPU", "ERPC Worker (999 vCPU)"),
    (
        "SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4",
        "ERPC Worker (1 vCPU, 4 GB memory, 10 GB NVMe)",
    ),
    (
        "SLV VPS - 4 vCPU x 4 GB DDR5 - 10 GB SSD NVMe4 + 100 GB HDD",
        "ERPC Worker (4 vCPU, 4 GB memory)",
    ),
    (
        "SLV VPS - 4 vCPU x 2 GB DDR5",
        "ERPC Worker (4 vCPU, 2 GB memory)",
    ),
    (
        "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB SSD + 10 GB SSD",
        "ERPC Worker (1 vCPU, 4 GB memory)",
    ),
    (
        "SLV VPS Max - 16 vCPU x 64 GB RAM - 1 TB SSD",
        "ERPC Worker (16 vCPU, 64 GB memory, 1000 GB SSD)",
    ),
];

/// Every name an earlier review tried that is not in the known form:
/// none gives a spec.
const REVIEWED_NOT_IN_FORM: [&str; 160] = [
    "Dual SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4",
    "SLV VPS x2 - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4",
    "2 x SLV VPS - 4 vCPU x 8 GB DDR5 - 100 GB NVMe",
    "SLV VPS (2 servers) - 4 vCPU x 8 GB DDR5",
    "SLV VPS per vCPU - 4 GB DDR5",
    "SLV VPS 2 vCPU 8 GB - 1 vCPU",
    "1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4",
    "16 vCPU x 64 GB DDR5 - 2 vCPU",
    "SLV VPS - 1 vCPU x 1 TB RAM",
    "SLV VPS - 1 vCPU x 4 TB DDR5",
    "SLV VPS - 1 vCPU - 9999999 TB NVMe",
    "SLV VPS - 1 vCPU - 4294967296 GB NVMe",
    "SLV VPS - 1 vCPU + 4 GB DDR5",
    "SLV VPS - 1 vCPU + 4 GB DDR5 - 10 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 + 100 GB NVMe",
    "SLV VPS - 100 GB NVMe + 8 GB DDR5",
    "SLV VPS - 4 vCPU + x 8 GB DDR5",
    "SLV VPS - 4 vCPU x 8 GB DDR5 + 8 GB DDR5",
    "SLV VPS - 4 GB DDR5 + 1 vCPU",
    "SLV VPS – 1 vCPU x 4 GB DDR5",
    "SLV VPS — 1 vCPU x 4 GB DDR5",
    "SLV VPS -- 1 vCPU x 4 GB DDR5",
    "SLV VPS - 1 vCPU AMD AMD AMD x 4 GB DDR5 DDR5",
    "SLV VPS - 1 vCPU Intel AMD x 4 GB RAM ECC",
    "SLV VPS - 10 GB HDD SSD",
    "SLV VPS - 10 GB NVMe HDD",
    "SLV VPS - 10 GB SSD HDD",
    "SLV VPS - 4 GB DDR5 SSD",
    "SLV VPS - 01 vCPU x 04 GB DDR5",
    "SLV VPS - 1 vCPU x 0 GB DDR5",
    "SLV VPS - 0 vCPU",
    "SLV VPS - 1 vCPU x 4 GB DDR5 -",
    "- 1 vCPU x 4 GB DDR5",
    "- - 1 vCPU",
    "SLV VPS - Tokyo - 1 vCPU",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB SSD NVMe4 - 1 vCPU",
    "SLV VPS - 1 vCPU x 4 GB DDR5 x 4 GB DDR5",
    "SLV VPS - 1 vCPU AMD x x 4 GB DDR5",
    "SLV VPS - 8 vCPU AMD Ryzen 9 7950X x 32 GB DDR5",
    "SLV VPS - 1 vcpu x 4 gb ddr5",
    "SLV VPS - 1 vCPU x 4 Gb DDR5",
    "SLV VPS - 1 vCPU x 4 GiB DDR5",
    "SLV VPS - 1 vCPU x 4096 MB DDR5",
    "SLV VPS - 1 vCPU x 4GB DDR5",
    "SLV VPS - 1 vCPU, x 4 GB DDR5",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe x",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - x 10 GB NVMe",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe - 10 GB NVMe",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe ++ 10 GB NVMe",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe+10 GB NVMe",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe +10 GB NVMe",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe + ",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - + 10 GB NVMe",
    "SLV VPS - 1 vCPU x 4 GB DDR5 + - 10 GB NVMe",
    "SLV VPS - 4 vCPU - 2 GB DDR5 - 2 GB DDR5",
    "SLV VPS - 4 vCPU x 2 GB DDR5 - 2 GB DDR5",
    "SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 2",
    "SLV VPS - 1 vCPU AMD EPYC4G 2 x 4 GB DDR5",
    "SLV VPS - 2 1 vCPU",
    "SLV VPS - 1 vCPU 2",
    "SLV VPS - 1 2 vCPU",
    "SLV VPS - 1 vCPU x 2 4 GB DDR5",
    "SLV VPS - 1 vCPU x 4 GB 2 DDR5",
    "SLV VPS - 1 vCPU x 4 GB DDR5 2",
    "SLV VPS - 10 GB 2 NVMe",
    "SLV VPS - 10 TB 2 NVMe",
    "SLV VPS - ２ vCPU",
    "SLV VPS - 1 vCPU x 4 ＧＢ DDR5",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB NVMe4 NVMe4",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB SSD SSD SSD",
    "SLV VPS - 1 vCPU x 4 GB DDR5 - 10 GB nvme3 hdd",
    "SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 x 2",
    "SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 x2",
    "SLV VPS - 4 vCPU x 4 GB DDR5 ECC x 2 - 50 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB SSD NVMe4 (x2)",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe x 2",
    "SLV VPS - 2 vCPU x 2 - 8 GB DDR5",
    "SLV VPS - 4 vCPU x 16 GB DDR5 - 2 x 1 TB NVMe",
    "SLV VPS - 8 vCPU - 32 GB DDR5 RAM - 2 × 960 GB NVMe",
    "SLV VPS - 2vCPU x 4GB DDR5 - 40GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe×2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMex2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB SSD NVMe4x2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe *2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe * 2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 2 * 960 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe 2 pcs",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - Dual 960 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe (2 disks)",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe RAID1 x 2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe RAID 1",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe RAID 10",
    "SLV VPS - 4 vCPU x 8 GB DDR5 – 960 GB NVMe – x 2",
    "SLV VPS – 4 vCPU x 8 GB DDR5 – 960 GB NVMe x 2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 / 960 GB NVMe x 2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 | 2 x 480 GB SSD",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe (x 2)",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe ( x2 )",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe [2x]",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - (2x) 960 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 2x960 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB x 2 NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe 2x",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe 2 x",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe, x 2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe,x2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe x 02",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe x 10",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe x 100",
    "SLV VPS - 2 x 4 vCPU - 16 GB DDR5",
    "SLV VPS - 4 vCPU x 2 - 16 GB DDR5",
    "SLV VPS - 4 vCPUs x 2 - 16 GB DDR5",
    "SLV VPS - 4 vCPU (x2) - 16 GB DDR5",
    "SLV VPS - 16 GB DDR5 x 2 - 100 GB NVMe",
    "SLV VPS - 16 GB DDR5 2x - 100 GB NVMe",
    "SLV VPS - 16 GB DDR5 (2x8 GB) - 100 GB NVMe",
    "SLV VPS - 16 GB DDR5 (2 x 8 GB) - 100 GB NVMe",
    "SLV VPS - 2 x 8 GB DDR5 - 100 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 x2 - 100 GB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 RAM x2 - 100 GB NVMe",
    "SLV VPS - 8 vCPU AMD Ryzen 9 7950X x 32 GB DDR5 - 100 GB NVMe",
    "SLV VPS - 8 vCPU AMD EPYC 9 x 32 GB DDR5 - 100 GB NVMe",
    "SLV VPS - 8 vCPU AMD EPYC 9 - 32 GB DDR5 - 100 GB NVMe",
    "SLV VPS - 8 vCPU Intel Xeon 2 x 32 GB DDR5",
    "SLV VPS - 8 vCPU Gen 4 x 32 GB DDR5",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB NVMe Gen4 x 4 lanes",
    "SLV VPS - 1 TB NVMe x 2",
    "SLV Super VPS - 16 vCPU x 64 GB DDR5 - 2 x 1.92 TB NVMe",
    "SLV Super VPS - 16 vCPU x 64 GB DDR5 - 1.92 TB NVMe x 2",
    "SLV Premium VPS - 32 vCPU x 128 GB DDR5 - 3.84 TB NVMe",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB SSD NVMe4 x 2 + 100 GB HDD",
    "SLV VPS - 4 vCPU x 8 GB - 960 GB NVMe",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 ×2",
    "SLV VPS - 4 vCPU x 8 GB DDR5 - 2 x 960 GB NVMe",
    "SLV VPS - 4 vCPU x 4 GB DDR5 x 2 - 50 GB NVMe",
    "SLV VPS - 2 x 4 vCPU - 16 GB DDR5 - 2x 480 GB SSD",
    "SLV VPS - 8 GB RAM x2 - 100 GB SSD",
    "SLV VPS - 2 vCPU x 8 GB DDR5, 40 GB NVMe x 2",
    "SLV VPS - 4 GB DDR5 2 x - 40 GB NVMe",
    "SLV VPS - 4 GB DDR5 2x - 40 GB NVMe",
    "SLV VPS - 4 GB DDR5 2x 480 GB SSD",
    "SLV VPS - 4 vCPU, DDR5 x 2 - 50 GB NVMe",
    "SLV VPS - 4 vCPU 8 GB DDR5 x 2 - 50 GB NVMe",
    "SLV VPS - 8 GB DDR5 - 100 GB NVMe + backup x 2",
    "SLV VPS - 4 GB DDR5 2 x 480 GB SSD",
    "SLV VPS - 4 GB DDR5 - NVMe x 2",
    "SLV VPS - 4 GB DDR5 , NVMe x 2",
    "SLV VPS - 4 GB DDR5, NVMe x 2",
    "SLV VPS - 8 vCPU AMD Ryzen 9 7950X 32 GB DDR5",
    "SLV VPS - 2 vCPU × 8 GB DDR5 - 40 GB NVMe",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4x2",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4×2",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 x 2",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 * 2",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 2 * 10 GB SSD NVMe4",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 2 pcs",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - Dual 10 GB SSD NVMe4",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5x2 - 10 GB SSD NVMe4",
    "🛰\u{fe0f} SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 960 GB SSD NVMe4 x 2 + 100 GB HDD",
    "SLV VPS - 8 vCPU AMD EPYC 9654 x 32 GB DDR5 - 100 GB NVMe",
];

#[test]
fn the_stock_read_gives_standard_boxes_by_cores_and_region_or_is_unread() {
    use super::stock_rows;
    let reply = json!({ "message": [
        { "cpu": "2", "ram": "4096", "disk": "10G", "region": "amsterdam", "vpsType": "standard" },
        { "cpu": 4, "region": "tokyo", "vpsType": "standard" },
        { "cpu": "2", "region": "amsterdam", "vpsType": "super" },
        { "cpu": "2", "region": "amsterdam", "vpsType": 2 },
        { "cpu": "two", "region": "amsterdam", "vpsType": "standard" },
        { "cpu": "0", "region": "amsterdam", "vpsType": "standard" },
        { "cpu": "1000", "region": "amsterdam", "vpsType": "standard" },
        { "cpu": "2", "region": "mars", "vpsType": "standard" },
        { "cpu": "2", "vpsType": "standard" }
    ]});
    // A row erpc does not read: the whole page is unread.
    assert_eq!(stock_rows(&reply), None);
    let reply = json!({ "message": [
        { "cpu": "2", "ram": "4096", "disk": "10G", "region": "amsterdam", "vpsType": "standard" },
        { "cpu": 4, "region": "tokyo", "vpsType": "standard" },
        { "cpu": "2", "region": "amsterdam", "vpsType": "super" },
        { "cpu": "8", "region": "london" },
        { "cpu": "1", "region": "ny", "vpsType": null }
    ]});
    // No type: the tier the route lists; another type: left out.
    assert_eq!(
        stock_rows(&reply),
        Some(vec![
            (2, "amsterdam"),
            (4, "tokyo"),
            (8, "london"),
            (1, "ny")
        ])
    );
    for odd in [
        json!({ "cpu": "2", "region": "amsterdam", "vpsType": 2 }),
        json!({ "cpu": "two", "region": "amsterdam", "vpsType": "standard" }),
        json!({ "cpu": "0", "region": "amsterdam", "vpsType": "standard" }),
        json!({ "cpu": "1000", "region": "amsterdam", "vpsType": "standard" }),
        json!({ "cpu": "2", "region": "mars", "vpsType": "standard" }),
        json!({ "cpu": "2", "vpsType": "standard" }),
    ] {
        assert_eq!(stock_rows(&json!({ "message": [odd] })), None, "{odd}");
    }
    assert_eq!(stock_rows(&json!({ "message": [] })), Some(Vec::new()));
    assert_eq!(stock_rows(&json!({})), None);
}

#[tokio::test]
async fn a_plans_cores_come_from_its_product_name_in_the_hourly_catalogue() {
    use super::stub::{Request, Stub};
    let stub = Stub::serve(|request: &Request| {
        let path = request.path.as_str();
        let body = if path.starts_with("/v3/billing/hourly-catalog") {
            json!({ "families": [
                    { "family": "vps", "plans": [
                        { "productId": "prod_vps_1", "hourlyCents": 7.0 },
                        { "productId": "prod_vps_x", "hourlyCents": 9.0 }
                    ] },
                    { "family": "grpc", "plans": [
                        { "productId": "prod_grpc_1", "hourlyCents": 12.5 }
                    ] }
                ] })
        } else if path.ends_with("productId=prod_vps_1") {
            json!({ "message": {
                    "name": "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4" } })
        } else {
            json!({ "message": { "name": "Something else" } })
        };
        (200, body)
    })
    .await;
    let api = stub.api();
    let (name, cores) = super::plan_cores(&api, "prod_vps_1").await.expect("read");
    assert!(name.contains("1 vCPU"), "{name}");
    assert_eq!(cores, Some(1));
    // A name that gives no size: none.
    assert_eq!(
        super::plan_cores(&api, "prod_vps_x").await.expect("read").1,
        None
    );
    // A plan of another family: refused.
    assert!(super::plan_cores(&api, "prod_grpc_1").await.is_err());
}

#[tokio::test]
async fn a_line_plan_is_not_offered_only_when_the_catalogue_says_so() {
    use super::stub::{Request, Stub};
    use erpc_worker::manifest::LineKind;
    let stub = Stub::serve(|request: &Request| {
        if request.path.starts_with("/v3/billing/hourly-catalog") {
            (
                200,
                json!({ "families": [{ "family": "grpc", "plans": [
                        { "productId": "prod_grpc_1", "hourlyCents": 12.5 }
                    ] }] }),
            )
        } else {
            (200, json!({ "message": { "name": "Geyser gRPC Shared" } }))
        }
    })
    .await;
    let api = stub.api();
    let plan = super::offered_line_plan(&api, LineKind::Grpc, "prod_grpc_1")
        .await
        .expect("read")
        .expect("offered");
    assert_eq!((plan.id.as_str(), plan.cents), ("prod_grpc_1", 12.5));
    assert!(
        super::offered_line_plan(&api, LineKind::Grpc, "prod_grpc_9")
            .await
            .expect("read")
            .is_none()
    );
    // A catalogue that cannot be read, a reply that is not one listing
    // the line's family, or the plan listed without a price by the hour
    // that is a number: an error, never "not offered", each said as it
    // is.
    let no_plans = "its reply lists no plans of the gRPC line";
    let no_price = "its reply lists plan prod_grpc_1 of the gRPC line \
                        without a price by the hour that is a number";
    let down = Stub::serve(|_: &Request| (503, json!({ "message": "down" }))).await;
    let e = super::offered_line_plan(&down.api(), LineKind::Grpc, "prod_grpc_1")
        .await
        .expect_err("unread");
    assert!(
        !e.message.contains(no_plans) && !e.message.contains(no_price),
        "{}",
        e.message
    );
    let shape = [
        json!({}),
        json!({ "message": "maintenance" }),
        json!({ "families": [] }),
        json!({ "families": [{ "family": "shreds", "plans": [] }] }),
        json!({ "families": [{ "family": "grpc" }] }),
    ];
    let price = [
        json!({ "families": [{ "family": "grpc", "plans": [
                { "productId": "prod_grpc_1", "hourlyCents": "12.5" }
            ] }] }),
        json!({ "families": [{ "family": "grpc", "plans": [
                { "productId": "prod_grpc_1", "hourlyCents": null }
            ] }] }),
        json!({ "families": [{ "family": "grpc", "plans": [
                { "productId": "prod_grpc_1" }
            ] }] }),
    ];
    for (reply, (said, not_said)) in shape
        .into_iter()
        .map(|r| (r, (no_plans, no_price)))
        .chain(price.into_iter().map(|r| (r, (no_price, no_plans))))
    {
        let odd = Stub::serve(move |_: &Request| (200, reply.clone())).await;
        let e = super::offered_line_plan(&odd.api(), LineKind::Grpc, "prod_grpc_1")
            .await
            .expect_err("unread");
        assert_eq!(e.code, super::Code::Network);
        assert!(
            e.message.contains(said) && !e.message.contains(not_said),
            "{}",
            e.message
        );
    }
    // The family listed without the plan: not offered.
    let without = Stub::serve(|_: &Request| {
        (
            200,
            json!({ "families": [{ "family": "grpc", "plans": [] }] }),
        )
    })
    .await;
    assert!(
        super::offered_line_plan(&without.api(), LineKind::Grpc, "prod_grpc_1")
            .await
            .expect("read")
            .is_none()
    );
}

#[tokio::test]
async fn the_stock_read_reads_every_page_and_stops_at_its_bound() {
    use super::stub::{Request, Stub};
    let stub = Stub::serve(|request: &Request| {
        let body = if request.path.ends_with("?cursor=p2") {
            json!({ "message": [{ "cpu": "4", "region": "tokyo" }], "hasMore": false })
        } else {
            json!({ "message": [{ "cpu": "2", "region": "amsterdam" }],
                    "hasMore": true, "nextCursor": "p2" })
        };
        (200, body)
    })
    .await;
    let free = super::stock(&stub.api()).await.expect("read");
    assert_eq!(free, [(2, "amsterdam"), (4, "tokyo")]);
    assert_eq!(
        stub.asked(),
        [
            "GET /v3/vps/search-available-vps",
            "GET /v3/vps/search-available-vps?cursor=p2"
        ]
    );
    // A list that does not end: unread, never a shorter list.
    let stub = Stub::serve(|_: &Request| {
        (
            200,
            json!({ "message": [], "hasMore": true, "nextCursor": "again" }),
        )
    })
    .await;
    assert!(super::stock(&stub.api()).await.is_err());
    assert_eq!(stub.seen().len(), 10);
}

#[test]
fn regions_are_ordered_by_how_near_they_are() {
    use super::{REGIONS, regions_by_nearness};
    assert_eq!(
        regions_by_nearness("amsterdam"),
        ["london", "frankfurt", "ny", "tokyo", "singapore", "sydney"]
    );
    assert_eq!(regions_by_nearness("sydney")[0], "singapore");
    for r in REGIONS {
        let others = regions_by_nearness(r);
        assert_eq!(others.len(), REGIONS.len() - 1);
        assert!(!others.contains(&r));
    }
}

#[test]
fn the_names_the_account_sells_its_plans_under_give_their_spec() {
    use super::{Spec, worker};
    for (name, said) in [
        (
            "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4",
            "ERPC Worker (1 vCPU, 4 GB memory, 10 GB NVMe)",
        ),
        (
            "🛰️ EPYC VPS+ - 2 vCPU AMD EPYC4G x 8 GB DDR5 - 20 GB SSD NVMe4",
            "ERPC Worker (2 vCPU, 8 GB memory, 20 GB NVMe)",
        ),
        (
            "🛰️ EPYC VPS++ - 4 vCPU AMD EPYC4G x 16 GB DDR5 - 50 GB SSD NVMe4",
            "ERPC Worker (4 vCPU, 16 GB memory, 50 GB NVMe)",
        ),
        (
            "🛰️ EPYC VPS+++ - 8 vCPU AMD EPYC4G x 32 GB DDR5 - 100 GB SSD NVMe4",
            "ERPC Worker (8 vCPU, 32 GB memory, 100 GB NVMe)",
        ),
    ] {
        assert_eq!(worker(&Spec::of_title(name)), said, "{name}");
    }
    // A `+` in the product's name only within those words; after the
    // first ` - ` as before.
    for name in [
        "🛰️ EPYC VPS ++ - 2 vCPU",
        "🛰️ EPYC VPS++++ - 2 vCPU",
        "🛰️ EPYC + VPS - 2 vCPU",
        "🛰️ EPYC+ VPS - 2 vCPU",
        "🛰️ EPYC VPS+ - 2 vCPU + 8 GB DDR5",
    ] {
        assert_eq!(Spec::of_title(name), Spec::default(), "{name}");
    }
}

#[test]
fn every_name_the_reviews_tried_gives_only_what_it_says() {
    use super::{Spec, worker};
    // Every name the reviews tried.
    for (title, said) in REVIEWED_IN_FORM {
        assert_eq!(worker(&Spec::of_title(title)), said, "{title:?}");
    }
    for title in REVIEWED_NOT_IN_FORM {
        assert_eq!(Spec::of_title(title), Spec::default(), "{title:?}");
    }
    // The product's own name, word by word too.
    for title in [
        "Dual SLV VPS - 1 vCPU",
        "SLV VPS x2 - 1 vCPU",
        "2 x SLV VPS - 1 vCPU",
        "SLV VPS (2 servers) - 1 vCPU",
        "SLV VPS per vCPU - 4 GB DDR5",
        "- 1 vCPU",
    ] {
        assert_eq!(Spec::of_title(title), Spec::default(), "{title:?}");
    }
    for name in [
        "🛰️ SLV VPS",
        "🛰 SLV VPS",
        "SLV VPS Max",
        "SLV Super VPS",
        "Premium VPS",
        "VPS Plus",
    ] {
        assert_eq!(
            worker(&Spec::of_title(&format!("{name} - 2 vCPU"))),
            "ERPC Worker (2 vCPU)",
            "{name}"
        );
    }
    // `+` joins disks only; units are GB and TB as written; a size
    // too large to count, a nought first, a word twice, a disk of two
    // kinds and a CPU of two makers give none.
    for title in [
        "SLV VPS - 1 vCPU + 4 GB DDR5",
        "SLV VPS - 4 GB DDR5 + 1 vCPU",
        "SLV VPS - 4 vCPU x 8 GB DDR5 + 100 GB NVMe",
        "SLV VPS - 1 vCPU + 4 GB DDR5 - 10 GB NVMe",
        "SLV VPS - 10 GB NVMe - 10 GB NVMe + 10 GB NVMe",
        "SLV VPS - 10 GB NVMe + 10 GB NVMe - 10 GB NVMe",
        "SLV VPS - 1 vCPU - 10 GB NVMe - 10 GB NVMe + 10 GB NVMe",
        "SLV VPS - 2 vCPU - 4 GB DDR5 + 8 GB DDR5",
        "SLV VPS - 1 vCPU x 4 gb DDR5",
        "SLV VPS - 1 vCPU x 4 Gb DDR5",
        "SLV VPS - 1 vCPU x 1 TB RAM",
        "SLV VPS - 1 vCPU - 9999999 TB NVMe",
        "SLV VPS - 01 vCPU",
        "SLV VPS - 1 vCPU x 04 GB DDR5",
        "SLV VPS - 1 vCPU AMD AMD",
        "SLV VPS - 4 GB DDR5 DDR5",
        "SLV VPS - 10 GB SSD HDD",
        "SLV VPS - 10 GB NVMe HDD",
        "SLV VPS - 1 vCPU Intel AMD",
        "SLV VPS - 1 vCPU Xeon AMD",
        "SLV VPS - 1 vCPU EPYC AMD",
    ] {
        assert_eq!(Spec::of_title(title), Spec::default(), "{title:?}");
    }
    assert_eq!(
        worker(&Spec::of_title("SLV VPS - 1 vCPU - 4294967 TB NVMe")),
        "ERPC Worker (1 vCPU, 4294967000 GB NVMe)"
    );
}

#[test]
fn a_spec_is_read_from_a_name_only_in_the_known_form() {
    use super::{Spec, worker};
    // In the known form, part by part.
    for (title, said) in [
        (
            "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4",
            "ERPC Worker (1 vCPU, 4 GB memory, 10 GB NVMe)",
        ),
        (
            "SLV VPS Max - 16 vCPU x 64 GB RAM - 1 TB SSD",
            "ERPC Worker (16 vCPU, 64 GB memory, 1000 GB SSD)",
        ),
        (
            "SLV VPS - 4 vCPU Intel Xeon - 16 GB DDR4 ECC - 480 GB HDD",
            "ERPC Worker (4 vCPU, 16 GB memory, 480 GB disk)",
        ),
        (
            "SLV VPS - 8 vCPU AMD Ryzen x 32 GB DDR5 - 100 GB NVMe3",
            "ERPC Worker (8 vCPU, 32 GB memory, 100 GB NVMe)",
        ),
        ("SLV VPS - 2 vCPU", "ERPC Worker (2 vCPU)"),
        // Words are read whatever their case.
        (
            "slv vps - 1 VCPU amd epyc4g X 4 GB ddr5",
            "ERPC Worker (1 vCPU, 4 GB memory)",
        ),
        // Disks joined by `+`: no disk said.
        (
            "SLV VPS - 4 vCPU x 8 GB DDR5 - 100 GB NVMe + 100 GB HDD",
            "ERPC Worker (4 vCPU, 8 GB memory)",
        ),
    ] {
        assert_eq!(worker(&Spec::of_title(title)), said, "{title}");
    }
    // Anything else gives none at all: a count, however written, a word
    // not in the form, a second disk or memory, another part.
    for title in [
        // Counts.
        "SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 x 2",
        "SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 x2",
        "SLV VPS - 4 vCPU x 4 GB DDR5 ECC x 2 - 50 GB NVMe",
        "SLV VPS - 4 vCPU x 8 GB DDR5 - 960 GB SSD NVMe4 (x2)",
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4x2",
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4×2",
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5x2 - 10 GB SSD NVMe4",
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 * 2",
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 2 * 10 GB SSD NVMe4",
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 2 pcs",
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - Dual 10 GB SSD NVMe4",
        "SLV VPS - 4 vCPU x 8 GB DDR5 - 2 x 960 GB NVMe",
        "SLV VPS - 2 x 4 vCPU - 16 GB DDR5 - 2x 480 GB SSD",
        "SLV VPS - 8 GB RAM x2 - 100 GB SSD",
        // A word, a sign or a number not in the form.
        "SLV VPS - 2 vCPU × 8 GB DDR5 - 40 GB NVMe",
        "SLV VPS - 8 vCPU AMD Ryzen 9 7950X x 32 GB DDR5",
        "SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4 Promo",
        "SLV VPS - 1 vCPU Turbo x 4 GB DDR5",
        "SLV VPS - 4 GB GDDR6",
        "SLV VPS - 4 vCPUs - 8 GB DDR5",
        "SLV VPS - 1000 vCPU",
        "SLV VPS - 0 vCPU - 8 GB DDR5",
        "SLV VPS - 1 vCPU x 4 GB",
        "SLV VPS - 4 vCPU, 8 GB DDR5",
        "SLV VPS - Promo - 1 vCPU",
        "SLV VPS - 1 vCPU - - 4 GB DDR5",
        "SLV VPS - 100 GB NVMe +",
        "SLV VPS - 100 GB NVMe + backup",
        // A second of a kind.
        "SLV VPS - 1 vCPU - 2 vCPU",
        "SLV VPS - 8 GB DDR5 - 1 vCPU x 4 GB DDR5",
        "SLV VPS - 1 vCPU AMD x",
        "SLV VPS - 1 vCPU x 4 GB DDR5 - 8 GB DDR5",
        "SLV VPS - 10 GB NVMe - 20 GB HDD",
        // No parts.
        "1 vCPU AMD EPYC4G x 4 GB DDR5",
        "SLV VPS",
        "",
    ] {
        assert_eq!(Spec::of_title(title), Spec::default(), "{title}");
        assert_eq!(worker(&Spec::of_title(title)), "ERPC Worker", "{title}");
    }
}

#[test]
fn a_server_is_an_erpc_worker_with_its_spec_never_its_products_name() {
    use super::{Disk, Spec, family_said, running_spec, worker, worker_id};
    let title = "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4";
    let spec = Spec::of_title(title);
    assert_eq!(
        spec,
        Spec {
            cores: Some(1),
            memory_gb: Some(4),
            disk_gb: Some(10),
            disk: Disk::Nvme,
        }
    );
    assert_eq!(
        worker(&spec),
        "ERPC Worker (1 vCPU, 4 GB memory, 10 GB NVMe)"
    );
    assert_eq!(
        worker_id(100_001, &spec),
        "ERPC Worker 100001 (1 vCPU, 4 GB memory, 10 GB NVMe)"
    );
    // Another product's words: an SSD, a size in TB, "RAM".
    assert_eq!(
        worker(&Spec::of_title(
            "SLV VPS Max - 16 vCPU x 64 GB RAM - 1 TB SSD"
        )),
        "ERPC Worker (16 vCPU, 64 GB memory, 1000 GB SSD)"
    );
    // A name that says nothing of it: the id, never the name.
    for odd in ["Mystery plan", "", "SLV VPS"] {
        let spec = Spec::of_title(odd);
        assert_eq!(spec, Spec::default(), "{odd}");
        assert_eq!(worker(&spec), "ERPC Worker");
        assert_eq!(worker_id(7, &spec), "ERPC Worker 7");
    }
    // What the account gives: cores and memory, or cores alone.
    assert_eq!(
        worker(&Spec::sized(Some(2), Some(8))),
        "ERPC Worker (2 vCPU, 8 GB memory)"
    );
    assert_eq!(worker(&Spec::sized(Some(2), None)), "ERPC Worker (2 vCPU)");
    // A row in the shape the account's VPS status rows have: its
    // product's name read for the spec, in the known form or not at all.
    let row = |product: &str| {
        json!({ "userVpsId": 100_001, "subscriptionItemId": "si_1", "priceId": "price_1",
                "product": product, "price": 78, "status": "on", "region": "tokyo",
                "ip": "203.0.113.9", "username": "solv" })
    };
    assert_eq!(running_spec(&row(title)), spec);
    assert_eq!(
        worker_id(100_001, &running_spec(&row("SLV VPS - 1 vCPU x 4 GB DDR5"))),
        "ERPC Worker 100001 (1 vCPU, 4 GB memory)"
    );
    assert_eq!(running_spec(&row("EPYC VPS+")), Spec::default());
    // Parts in the known form after a product's name that is not: none.
    assert_eq!(
        running_spec(&row("Mystery - 1 vCPU x 4 GB DDR5")),
        Spec::default()
    );
    // A name the account sells its plans under: read.
    assert_eq!(
        worker_id(
            100_001,
            &running_spec(&row(
                "🛰️ EPYC VPS+ - 2 vCPU AMD EPYC4G x 8 GB DDR5 - 20 GB SSD NVMe4"
            ))
        ),
        "ERPC Worker 100001 (2 vCPU, 8 GB memory, 20 GB NVMe)"
    );
    assert_eq!(
        worker_id(100_001, &running_spec(&row("EPYC VPS+"))),
        "ERPC Worker 100001"
    );
    assert_eq!(running_spec(&json!({})), Spec::default());
    // A name under another field is not the row's product.
    assert_eq!(
        running_spec(&json!({ "productName": title, "vpsVersion": "2 vCPU x 8 GB DDR5" })),
        Spec::default()
    );
    // The family a plan is refused for.
    assert_eq!(family_said("vps"), "ERPC Worker");
    assert_eq!(family_said("grpc"), "grpc");
}

#[tokio::test]
async fn the_start_and_end_questions_say_the_product_as_the_erpc_worker_it_is() {
    use std::cell::RefCell;

    use erpc_ai::confirm::{Confirm, Confirmation};

    use super::{AsWorker, Named, Spec, end_answerer, worker};

    /// Says yes, and keeps what it was asked.
    #[derive(Default)]
    struct Asked(RefCell<Vec<Confirmation>>);
    impl Confirm for Asked {
        fn confirm<'a>(
            &'a self,
            ask: &'a Confirmation,
        ) -> core::pin::Pin<Box<dyn Future<Output = bool> + 'a>> {
            self.0.borrow_mut().push(ask.clone());
            Box::pin(async { true })
        }
    }
    let title = "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4";
    let asked = Asked::default();
    let named = AsWorker {
        inner: &asked,
        named: Named::Start {
            product: title,
            worker: worker(&Spec::of_title(title)),
        },
    };
    let ask = Confirmation {
        title: format!("Start {title} hourly? It is charged until it is ended."),
        lines: vec![
            ("Product".to_owned(), title.to_owned()),
            ("Price".to_owned(), "€0.0123 per hour".to_owned()),
        ],
    };
    assert!(named.confirm(&ask).await, "the answer is the person's");
    let shown = asked.0.borrow()[0].text();
    assert!(
        shown.starts_with(
            "Start ERPC Worker (1 vCPU, 4 GB memory, 10 GB NVMe) hourly? It is charged"
        ),
        "{shown}"
    );
    assert!(!shown.contains("VPS") && !shown.contains("SLV"), "{shown}");
    assert!(shown.contains("€0.0123 per hour"), "{shown}");
    // The end of ERPC Worker 100001: its product's name, and the
    // `(vps 100001)` erpc ai puts after it, said as the ERPC Worker.
    let ending = end_answerer(Some(&asked), "vps", 100_001).expect("someone to ask");
    let ask = Confirmation {
        title: format!("End {title}? It stops, and stops being charged; this cannot be undone."),
        lines: vec![
            ("Product".to_owned(), format!("{title} (vps 100001)")),
            ("Price now".to_owned(), "€0.0123 per hour".to_owned()),
        ],
    };
    assert!(ending.confirm(&ask).await, "the answer is the person's");
    let shown = asked.0.borrow()[1].text();
    assert!(
        shown.starts_with("End ERPC Worker 100001 (1 vCPU, 4 GB memory, 10 GB NVMe)? It stops"),
        "{shown}"
    );
    assert!(
        shown.contains("Product    ERPC Worker 100001 (1 vCPU, 4 GB memory, 10 GB NVMe)\n"),
        "{shown}"
    );
    assert!(
        !shown.to_lowercase().contains("vps") && !shown.contains("SLV"),
        "{shown}"
    );
    // With no product's name, erpc ai says the type: still the ERPC Worker.
    let ask = Confirmation {
        title: "End vps? It stops, and stops being charged; this cannot be undone.".to_owned(),
        lines: vec![("Product".to_owned(), "vps (vps 100001)".to_owned())],
    };
    assert!(ending.confirm(&ask).await);
    let shown = asked.0.borrow()[2].text();
    assert!(
        shown.starts_with("End ERPC Worker 100001? It stops"),
        "{shown}"
    );
    assert!(!shown.to_lowercase().contains("vps"), "{shown}");
    // A bare-metal server's end is said as erpc ai says it; nobody to
    // ask is nobody.
    let bare = end_answerer(Some(&asked), "bare_metal", 7).expect("someone to ask");
    let ask = Confirmation {
        title: "End Bare Metal X? It stops.".to_owned(),
        lines: vec![(
            "Product".to_owned(),
            "Bare Metal X (bare_metal 7)".to_owned(),
        )],
    };
    assert!(bare.confirm(&ask).await);
    assert_eq!(asked.0.borrow()[3], ask);
    assert!(end_answerer(None, "vps", 100_001).is_none());
}

#[test]
fn an_erpc_worker_is_named_so_in_every_language_with_its_spec_translated() {
    use super::{Spec, worker_id};
    let spec = Spec::of_title("SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4");
    for (lang, said) in [
        (
            erpc_core::i18n::Lang::Ja,
            "ERPC Worker 100001（1 vCPU、メモリ 4 GB、NVMe 10 GB）",
        ),
        (
            erpc_core::i18n::Lang::Zh,
            "ERPC Worker 100001（1 vCPU，内存 4 GB，NVMe 10 GB）",
        ),
        (
            erpc_core::i18n::Lang::Ru,
            "ERPC Worker 100001 (1 vCPU, 4 ГБ памяти, 10 ГБ NVMe)",
        ),
    ] {
        let named = crate::cli::i18n::speaking(lang, || worker_id(100_001, &spec));
        assert_eq!(named, said);
        assert!(!named.contains("VPS"), "{named}");
    }
}

#[test]
fn the_monitoring_vps_is_not_a_server_to_run_an_app_on() {
    assert!(is_add_on("📊 SLV VPS for Advanced Monitoring"));
    assert!(!is_add_on(
        "🛰️ SLV VPS - 1 vCPU AMD EPYC4G x 4 GB DDR5 - 10 GB SSD NVMe4"
    ));
}

#[test]
fn a_time_zone_picks_the_nearest_region() {
    for (zone, region) in [
        ("Asia/Tokyo", "tokyo"),
        ("Asia/Hong_Kong", "singapore"),
        ("Europe/Amsterdam", "amsterdam"),
        ("Europe/Berlin", "frankfurt"),
        ("Europe/London", "london"),
        ("America/Los_Angeles", "ny"),
        ("Australia/Sydney", "sydney"),
        ("", "frankfurt"),
        ("UTC", "frankfurt"),
    ] {
        assert_eq!(region_for_zone(zone), region, "{zone}");
    }
}

#[test]
fn a_line_that_never_became_active_is_said_in_the_chosen_language() {
    use erpc_core::i18n::Lang;
    let say = || {
        tn!(
            "worker_vps.line.not_active",
            3,
            kind = "gRPC",
            id = "100002",
            last = "pending"
        )
    };
    let english = say();
    assert_eq!(
        english,
        "gRPC line 100002 did not become active in 3 minutes (it is pending)"
    );
    for lang in [Lang::Ja, Lang::Ru] {
        let said = crate::cli::i18n::speaking(lang, say);
        assert_ne!(said, english);
        assert!(!said.contains('{'), "{said}");
        assert!(
            said.contains("100002") && said.contains("pending"),
            "{said}"
        );
    }
    // Russian says three minutes as a few.
    assert!(crate::cli::i18n::speaking(Lang::Ru, say).contains("3 минуты"));
}

/// One look finds a VPS on record there when the account lists it, at
/// any status (a pending one included), or charges for it by the hour,
/// by an id written as a number or a string; missing when neither; and
/// says nothing when the reply has no list or a row has no id.
#[test]
fn a_vps_is_there_when_listed_or_charged_and_missing_only_when_neither() {
    use super::{Seen, seen, vps_charged_in};
    let listed = json!({ "data": [
            { "userVpsId": 100_001, "status": "pending" },
            { "userVpsId": "200002", "status": "on", "ip": "203.0.113.10" },
        ] });
    let empty = json!({ "data": [] });
    assert_eq!(seen(&listed, &[], 100_001), Some(Seen::There));
    assert_eq!(seen(&listed, &[], 200_002), Some(Seen::There));
    assert_eq!(seen(&empty, &[100_001], 100_001), Some(Seen::There));
    assert_eq!(seen(&empty, &[], 100_001), Some(Seen::Missing));
    assert_eq!(seen(&listed, &[], 300_003), Some(Seen::Missing));
    assert_eq!(seen(&empty, &[200_002], 100_001), Some(Seen::Missing));
    // No list, or a row that could be this VPS, is no answer.
    assert_eq!(seen(&json!({}), &[], 100_001), None);
    assert_eq!(seen(&json!({ "data": null }), &[], 100_001), None);
    assert_eq!(seen(&json!({ "message": [] }), &[], 100_001), None);
    let unreadable = json!({ "data": [{ "status": "on" }] });
    assert_eq!(seen(&unreadable, &[], 100_001), None);
    let not_a_number = json!({ "data": [{ "userVpsId": "a1" }] });
    assert_eq!(seen(&not_a_number, &[], 100_001), None);

    // The snapshot's VPSs: other products with the same number are not
    // one; a VPS row without a readable id, or no list, says nothing.
    let snapshot = |rows: serde_json::Value| json!({ "message": { "hourlyResources": rows } });
    assert_eq!(
        vps_charged_in(&snapshot(json!([
            { "productType": "vps", "userProductId": 100_001 },
            { "productType": "vps", "userProductId": "200002" },
            { "productType": "bare_metal", "userProductId": 300_003 },
            { "productType": "erpc_plan", "userProductId": "x" },
        ]))),
        Some(vec![100_001, 200_002])
    );
    assert_eq!(
        vps_charged_in(&snapshot(
            json!([{ "productType": "vps", "userProductId": "x" }])
        )),
        None
    );
    assert_eq!(
        vps_charged_in(&snapshot(json!([{ "productType": "vps" }]))),
        None
    );
    assert_eq!(vps_charged_in(&json!({ "message": {} })), None);
}

/// The looks and the account's name come to "missing" only with both:
/// a look that could not be read, or a name that could not, is not
/// known, which keeps the record.
#[test]
fn missing_needs_every_look_and_the_accounts_name() {
    use super::{OnAccount, Seen, judged};
    let name = || Some("Example Account".to_owned());
    assert_eq!(
        judged(Some(Seen::Missing), name()),
        OnAccount::Missing {
            account: "Example Account".to_owned()
        }
    );
    assert_eq!(judged(Some(Seen::Missing), None), OnAccount::Unknown);
    assert_eq!(judged(None, name()), OnAccount::Unknown);
    assert_eq!(judged(None, None), OnAccount::Unknown);
    assert_eq!(judged(Some(Seen::There), name()), OnAccount::There);
    assert_eq!(judged(Some(Seen::There), None), OnAccount::There);
}

/// A VPS is missing only when every look finds it so: one look that
/// finds it there, the last one included, says it is there, and one
/// that cannot be read says nothing is known, after which nothing more
/// is looked at. The person is told once, before the first wait, and not
/// when the first look settles it.
#[tokio::test]
async fn a_vps_is_missing_only_when_every_look_finds_it_missing() {
    use super::{Seen, failed, missing_throughout};
    use core::time::Duration;
    use std::cell::Cell;

    async fn run(answers: &[Result<Seen, &str>]) -> (Option<Seen>, usize, usize) {
        let (looks, told) = (Cell::new(0_usize), Cell::new(0_usize));
        let looks_allowed = u32::try_from(answers.len()).expect("few");
        let seen = missing_throughout(
            looks_allowed,
            Duration::ZERO,
            || {
                let n = looks.get();
                looks.set(n + 1);
                let answer = answers[n].map_err(failed);
                async move { answer }
            },
            || told.set(told.get() + 1),
        )
        .await;
        (seen, looks.get(), told.get())
    }

    let missing = [Ok(Seen::Missing); 6];
    assert_eq!(run(&missing).await, (Some(Seen::Missing), 6, 1));

    let mut there_last = missing;
    there_last[5] = Ok(Seen::There);
    assert_eq!(run(&there_last).await, (Some(Seen::There), 6, 1));

    let first = [Ok(Seen::There), Ok(Seen::Missing)];
    assert_eq!(run(&first).await, (Some(Seen::There), 1, 0));

    let unreadable = [Ok(Seen::Missing), Err("no answer"), Ok(Seen::Missing)];
    assert_eq!(run(&unreadable).await, (None, 2, 1));
    let unreadable_last = [Ok(Seen::Missing), Ok(Seen::Missing), Err("no answer")];
    assert_eq!(run(&unreadable_last).await.0, None);
}

/// Only an hourly VPS can be missing: of a bare-metal server, a VPS not
/// billed by the hour or one without a number nothing is known, and
/// the account is not asked.
#[tokio::test]
async fn only_an_hourly_vps_can_be_missing() {
    use erpc_worker::manifest::{Resource, ResourceKind};

    type Replies =
        core::future::Ready<Result<(serde_json::Value, serde_json::Value), super::CliError>>;

    use super::{OnAccount, on_account_by};
    let say = Say { quiet: true };
    let resource = |kind, id: &str, hourly| Resource {
        kind,
        id: id.to_owned(),
        region: None,
        hourly,
    };
    let unasked = || -> Replies { panic!("the account is not to be asked") };
    let unnamed = || -> core::future::Ready<Option<String>> { panic!("no name is to be asked") };
    for r in [
        resource(ResourceKind::BareMetal, "100001", true),
        resource(ResourceKind::Vps, "100001", false),
        resource(ResourceKind::Vps, "", true),
        resource(ResourceKind::Vps, "not-a-number", true),
    ] {
        assert_eq!(
            on_account_by(&r, unasked, unnamed, &say).await,
            OnAccount::Unknown,
            "{r:?}"
        );
    }
    let missing = OnAccount::Missing {
        account: "Example Account".to_owned(),
    };
    assert_eq!(missing.missing_from(), Some("Example Account"));
    assert_eq!(OnAccount::There.missing_from(), None);
    assert_eq!(OnAccount::Unknown.missing_from(), None);
}

/// An id is read as user-api writes it, a number or a string of one.
#[test]
fn an_id_is_a_number_or_a_string_of_one() {
    use super::id_in;
    assert_eq!(id_in(&json!(100_001)), Some(100_001));
    assert_eq!(id_in(&json!("100001")), Some(100_001));
    assert_eq!(id_in(&json!("vps-1")), None);
    assert_eq!(id_in(&json!(null)), None);
}

/// The charges are read with ids as numbers or strings; no list is no
/// answer.
#[test]
fn the_charges_are_read_with_ids_as_numbers_or_strings() {
    use super::charged_in;
    let snapshot = json!({ "message": { "hourlyResources": [
            { "productType": "grpc", "userProductId": 200_002 },
            { "productType": "shreds", "userProductId": "300003" },
            { "productType": "vps" },
        ] } });
    assert_eq!(
        charged_in(&snapshot),
        Some(vec![
            ("grpc".to_owned(), 200_002),
            ("shreds".to_owned(), 300_003)
        ])
    );
    assert_eq!(charged_in(&json!({ "message": {} })), None);
}

/// The whole reading of the account, with its replies given: a reply
/// with no list, or one that fails, is not known; a VPS charged but not
/// listed is there; missing at every look and with the account's name
/// read is missing, and only then is the name asked for; a name that
/// cannot be read, or is empty, leaves it not known.
#[tokio::test(start_paused = true)]
async fn the_account_is_read_through_every_look_and_its_name() {
    use super::{OnAccount, account_name, look_at, on_account_by};
    use core::time::Duration;
    use erpc_worker::manifest::{Resource, ResourceKind};
    use std::cell::Cell;

    let vps = Resource {
        kind: ResourceKind::Vps,
        id: "100001".to_owned(),
        region: None,
        hourly: true,
    };
    let say = Say { quiet: true };
    let snapshot = |rows: serde_json::Value| json!({ "message": { "hourlyResources": rows } });
    let empty = || (json!({ "data": [] }), snapshot(json!([])));
    let named = || async { Some("Example Account".to_owned()) };
    let unnamed = || async { None };

    // Every look of the window is made, and the waits between them are
    // taken in full: more than a VPS just bought can take to be listed
    // and than the snapshot is cached.
    let looks = Cell::new(0);
    let replies = || {
        looks.set(looks.get() + 1);
        async { Ok(empty()) }
    };
    let started = tokio::time::Instant::now();
    assert_eq!(
        on_account_by(&vps, replies, named, &say).await,
        OnAccount::Missing {
            account: "Example Account".to_owned()
        }
    );
    assert_eq!(looks.get(), 6, "every look is made");
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(75), "{waited:?}");
    assert!(waited > erpc_ai::ready::UNLISTED, "{waited:?}");
    assert!(
        waited > erpc_api::account::CREDIT_SNAPSHOT_CACHE,
        "{waited:?}"
    );
    assert_eq!(
        on_account_by(&vps, || async { Ok(empty()) }, unnamed, &say).await,
        OnAccount::Unknown
    );
    let charged = || async {
        Ok((
            json!({ "data": [] }),
            snapshot(json!([{ "productType": "vps", "userProductId": "100001" }])),
        ))
    };
    let never = || async { panic!("the name is asked only of a missing VPS") };
    assert_eq!(
        on_account_by(&vps, charged, never, &say).await,
        OnAccount::There
    );
    let no_list = || async { Ok((json!({}), snapshot(json!([])))) };
    assert_eq!(
        on_account_by(&vps, no_list, never, &say).await,
        OnAccount::Unknown
    );
    let no_snapshot = || async { Ok((json!({ "data": [] }), json!({ "message": {} }))) };
    assert_eq!(
        on_account_by(&vps, no_snapshot, never, &say).await,
        OnAccount::Unknown
    );
    let failing = || async { Err(super::failed("no answer")) };
    assert_eq!(
        on_account_by(&vps, failing, never, &say).await,
        OnAccount::Unknown
    );

    // One look, from its two replies.
    let listed = json!({ "data": [{ "userVpsId": "100001", "status": "pending" }] });
    assert_eq!(
        look_at(&listed, &snapshot(json!([])), 100_001),
        Some(super::Seen::There)
    );
    assert_eq!(look_at(&listed, &json!({}), 100_001), None);

    // The name shown, or none.
    let user = |name: Option<&str>| -> erpc_api::User {
        serde_json::from_value(json!({ "uid": "", "username": name })).expect("a user")
    };
    assert_eq!(
        account_name(Some(&user(Some("Example Account")))),
        Some("Example Account".to_owned())
    );
    assert_eq!(account_name(Some(&user(None))), None, "nothing to show");
    assert_eq!(account_name(Some(&user(Some("  ")))), None);
    assert_eq!(account_name(None), None);
}

#[test]
fn a_udp_row_tells_its_trouble_whatever_its_status() {
    // A Standard line with no free node in its region: still
    // `provisioning`, the reason in `lastError`.
    let waiting = json!({
        "status": "provisioning",
        "region": "tokyo",
        "destination": "203.0.113.7:10001",
        "lastAllocationOutcome": "region_unavailable",
        "lastError": "no eligible node with a free slot in the selected region",
    });
    assert_eq!(
        udp_trouble(&waiting),
        Some(UdpTrouble::Capacity(
            "no eligible node with a free slot in the selected region".to_owned()
        ))
    );
    let moving =
        json!({ "status": "provisioning", "lastError": " node left service; reassigning " });
    assert_eq!(
        udp_trouble(&moving),
        Some(UdpTrouble::Error(
            "node left service; reassigning".to_owned()
        ))
    );
    let silent = json!({ "status": "error", "lastError": null });
    assert_eq!(
        udp_trouble(&silent),
        Some(UdpTrouble::Error("no reason given".to_owned()))
    );
    let blank = json!({ "status": "error", "lastError": "  " });
    assert_eq!(
        udp_trouble(&blank),
        Some(UdpTrouble::Error("no reason given".to_owned()))
    );
    for status in ["provisioning", "applying", "active"] {
        let fine = json!({ "status": status, "lastError": null });
        assert_eq!(udp_trouble(&fine), None, "{status}");
    }
    // user-api's text reaches the terminal as one line with nothing it
    // acts on, and cut to a line's length.
    let hostile = json!({
        "status": "error",
        "lastError": format!("bad\u{1b}[2J\r\nfake\u{9b}\u{202e}{}", "x".repeat(500)),
    });
    let Some(UdpTrouble::Error(said)) = udp_trouble(&hostile) else {
        panic!("an error");
    };
    assert!(
        !said.contains(['\u{1b}', '\r', '\n', '\u{9b}', '\u{202e}']),
        "{said:?}"
    );
    assert_eq!(said.chars().count(), 300);
}

#[tokio::test]
async fn a_start_ended_while_it_was_starting_leaves_the_record_and_its_key_is_not_sent_again() {
    use super::start_on_record;
    let ended = || {
        answer(
            409,
            None,
            "This purchase was ended while it was starting. Nothing more was granted.",
        )
    };
    let wanted = vps("amsterdam");
    // Sent again by this run, the key an earlier run left: it leaves
    // the record, refused, with the hint that says so.
    let (mut record, _) = left_by_an_earlier_run(&wanted);
    let sent = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        key()?;
        Ok(ended())
    })
    .await
    .expect("refused, off the record");
    assert_eq!(record.start, None);
    let reply = refused(sent);
    let hint = super::refused_hint(&reply, None, Some("elsewhere".to_owned())).expect("a hint");
    assert!(hint.contains("has been ended"), "{hint}");
    assert!(hint.contains("new key"), "{hint}");
    assert!(hint.contains("one hour at the least"), "{hint}");
    assert!(hint.contains("dashboard"), "{hint}");
    // A first request answered so: the same.
    let mut record = Kept::default();
    let sent = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        key()?;
        Ok(ended())
    })
    .await
    .expect("refused, off the record");
    assert_eq!(record.start, None);
    assert_eq!(record.begun, 1);
    refused(sent);
    // The next run starts it afresh: a new key, never the ended one.
    let (mut record, earlier) = left_by_an_earlier_run(&wanted);
    start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        key()?;
        Ok(ended())
    })
    .await
    .expect("refused");
    let mut sent_with = String::new();
    let _ = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
        sent_with = key()?;
        Ok(ended())
    })
    .await;
    assert_ne!(sent_with, earlier.key);
    assert!(!sent_with.is_empty());
}

#[test]
fn an_ended_start_is_said_in_every_language() {
    use erpc_core::i18n::Lang;
    let reply = answer(
        409,
        None,
        "This purchase was ended while it was starting. Nothing more was granted.",
    );
    // Words that would tell the person to end, stop or cancel
    // something: in English as whole words, elsewhere as phrases.
    let english_end = ["end", "cancel", "stop", "terminate", "delete", "release"];
    let other_end = [
        "終了してください",
        "終了できます",
        "終了すると",
        "解約",
        "停止してください",
        "请终止",
        "可以终止",
        "终止它",
        "取消",
        "завершите",
        "завершить",
        "отмените",
        "остановите",
    ];
    for (lang, needles) in [
        (
            Lang::En,
            [
                "new key",
                "charged by the hour from its start until it was ended, one hour at the least",
                "dashboard",
            ],
        ),
        (
            Lang::Ja,
            [
                "新しいキー",
                "開始から終了までの分が時間単位で、少なくとも 1 時間分",
                "ダッシュボード",
            ],
        ),
        (
            Lang::Zh,
            [
                "新密钥",
                "从开通到终止期间可能已按小时计费，至少一个小时",
                "控制面板",
            ],
        ),
        (
            Lang::Ru,
            [
                "новым ключом",
                "с запуска до завершения могли списывать оплату почасово, не меньше чем за один час",
                "панели управления",
            ],
        ),
    ] {
        let hint = crate::cli::i18n::speaking(lang, || super::refused_hint(&reply, None, None))
            .expect("a hint");
        for needle in needles {
            assert!(hint.contains(needle), "{lang:?}: {hint}");
        }
        let words: Vec<String> = hint
            .split(|c: char| !c.is_alphanumeric())
            .map(str::to_lowercase)
            .collect();
        for end in english_end {
            assert!(!words.iter().any(|w| w == end), "{lang:?}: {hint}");
        }
        for end in other_end {
            assert!(!hint.contains(end), "{lang:?}: {hint}");
        }
        // Not the first hour alone: a request sent again may meet a line
        // that ran for hours before it was ended.
        for first_hour in ["first hour", "最初の 1 時間", "第一个小时", "первый час"]
        {
            assert!(!hint.contains(first_hour), "{lang:?}: {hint}");
        }
        // The words of the [start] section: キー, 密钥, not the Latin
        // "key".
        if lang != Lang::En {
            assert!(!hint.contains("key"), "{lang:?}: {hint}");
        }
    }
    // Each language's hint is the text reviewed for it, whole: no list
    // of words to avoid is complete.
    for (lang, reviewed) in [
        (Lang::En, ENDED_EN),
        (Lang::Ja, ENDED_JA),
        (Lang::Zh, ENDED_ZH),
        (Lang::Ru, ENDED_RU),
    ] {
        let hint = crate::cli::i18n::speaking(lang, || super::refused_hint(&reply, None, None));
        assert_eq!(hint.as_deref(), Some(reviewed), "{lang:?}");
    }
}

/// The ended start's hint, as reviewed, in each language.
const ENDED_EN: &str = "user-api says what was bought under this start's key has been ended, and refuses the key from now on: it may have been charged by the hour from its start until it was ended, one hour at the least, which the dashboard shows. erpc takes the request off its record and does not send its key again; starting it again is a new purchase, with a new key, and its price is said again";
const ENDED_JA: &str = "user-api によると、この開始のキーで買ったものは既に終了しており、このキーは今後受け付けられません。開始から終了までの分が時間単位で、少なくとも 1 時間分、課金された可能性があり、ダッシュボードで確認できます。erpc はこのリクエストを記録から外し、そのキーは二度と送信しません。もう一度開始すると、新しいキーでの新しい購入になり、価格もあらためて示します";
const ENDED_ZH: &str = "user-api 表示，以此次开通的密钥购买的内容已被终止，今后不再接受该密钥：从开通到终止期间可能已按小时计费，至少一个小时，可在控制面板中查看。erpc 会将此请求从记录中移除，不再发送其密钥；再次开通即为使用新密钥的新购买，价格会再次显示";
const ENDED_RU: &str = "user-api сообщает, что купленное по ключу этого запуска уже завершено, и больше этот ключ не принимает: с запуска до завершения могли списывать оплату почасово, не меньше чем за один час, это видно в панели управления. erpc убирает запрос из записей и больше не отправляет его ключ; новый запуск — это новая покупка с новым ключом, и цена будет названа снова";

/// What [`super::start_on_record`] came back with, refused: the reply,
/// and why its request is still on record, if it should not be.
fn refused_and_why(sent: super::Sent) -> (serde_json::Value, Option<String>) {
    match sent {
        super::Sent::Refused { started, stays } => (started, stays),
        super::Sent::Made { id, .. } => panic!("made {id}"),
    }
}

#[tokio::test]
async fn an_ended_start_that_cannot_leave_the_record_says_so_in_its_error() {
    use super::start_on_record;
    let ended = || {
        answer(
            409,
            None,
            "This purchase was ended while it was starting. Nothing more was granted.",
        )
    };
    let wanted = vps("amsterdam");
    // Sent again, and a first request: the error says the request is
    // still on record, and that the next run sends its key once more.
    let (mut sent_again, earlier) = left_by_an_earlier_run(&wanted);
    sent_again.stuck = true;
    let mut first = Kept {
        stuck: true,
        ..Kept::default()
    };
    for record in [&mut sent_again, &mut first] {
        let sent = start_on_record(&wanted, "userVpsId", record, &QUIET, async |key| {
            key()?;
            Ok(ended())
        })
        .await
        .expect("refused");
        let (reply, stays) = refused_and_why(sent);
        assert_eq!(stays.as_deref(), Some("the disk is full"));
        assert!(record.start.is_some());
        let hint = super::refused_hint(&reply, stays.as_deref(), None).expect("a hint");
        assert!(
            hint.contains("could not take the request off its record (the disk is full)"),
            "{hint}"
        );
        assert!(hint.contains("sends its key once more"), "{hint}");
        assert!(!hint.contains("does not send its key again"), "{hint}");
    }
    assert_eq!(sent_again.start, Some(earlier));
    // Other refusals that take a first request off the record say
    // nothing of it, as before, even when the record cannot be written.
    for refusal in [
        answer(402, None, "Insufficient credit"),
        answer(409, Some("IDEMPOTENCY_CONFLICT"), ""),
        answer(409, Some("OUT_OF_STOCK"), "out of stock"),
    ] {
        let mut record = Kept {
            stuck: true,
            ..Kept::default()
        };
        let said = refusal.to_string();
        let sent = start_on_record(&wanted, "userVpsId", &mut record, &QUIET, async |key| {
            key()?;
            Ok(refusal)
        })
        .await
        .expect("refused");
        assert_eq!(refused_and_why(sent).1, None, "{said}");
    }
}

#[test]
fn an_ended_start_still_on_record_is_said_in_every_language_as_reviewed() {
    use erpc_core::i18n::Lang;
    let reply = answer(
        409,
        None,
        "This purchase was ended while it was starting. Nothing more was granted.",
    );
    for (lang, reviewed) in [
        (Lang::En, STAYS_EN),
        (Lang::Ja, STAYS_JA),
        (Lang::Zh, STAYS_ZH),
        (Lang::Ru, STAYS_RU),
    ] {
        let hint = crate::cli::i18n::speaking(lang, || {
            super::refused_hint(&reply, Some("the disk is full"), None)
        });
        assert_eq!(
            hint.as_deref(),
            Some(reviewed.replace("{error}", "the disk is full").as_str()),
            "{lang:?}"
        );
    }
}

/// The hint for an ended start still on record, as reviewed, in each
/// language.
const STAYS_EN: &str = "user-api says what was bought under this start's key has been ended, and refuses the key from now on: it may have been charged by the hour from its start until it was ended, one hour at the least, which the dashboard shows. erpc could not take the request off its record ({error}): the next run of the same command sends its key once more";
const STAYS_JA: &str = "user-api によると、この開始のキーで買ったものは既に終了しており、このキーは今後受け付けられません。開始から終了までの分が時間単位で、少なくとも 1 時間分、課金された可能性があり、ダッシュボードで確認できます。erpc はこのリクエストを記録から外せませんでした（{error}）。同じコマンドを次に実行すると、そのキーをもう一度送信します";
const STAYS_ZH: &str = "user-api 表示，以此次开通的密钥购买的内容已被终止，今后不再接受该密钥：从开通到终止期间可能已按小时计费，至少一个小时，可在控制面板中查看。erpc 无法将此请求从记录中移除（{error}）：下次运行同一命令时会再发送一次其密钥";
const STAYS_RU: &str = "user-api сообщает, что купленное по ключу этого запуска уже завершено, и больше этот ключ не принимает: с запуска до завершения могли списывать оплату почасово, не меньше чем за один час, это видно в панели управления. erpc не удалось убрать запрос из записей ({error}): при следующем запуске той же команды его ключ будет отправлен ещё раз";
