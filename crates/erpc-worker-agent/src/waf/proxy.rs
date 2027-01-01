// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

//! One client connection: read a request's head, judge it, answer it here
//! or forward it to the app, and go round again.
//!
//! The head is read and judged before hyper is involved at all
//! ([`super::head`], [`super::rules`]). A request that passes is then
//! served by hyper from an [`Wire`] that gives it that request's bytes
//! and not one more: the head, as many body bytes as its `Content-Length`
//! says, and then the end of input. So hyper never reads a second head,
//! and what follows a request on the connection is read here, strictly,
//! as the next one. A chunked body has no length to count to, so the
//! connection ends with that request.

use std::convert::Infallible;

use std::future::Future;

use std::io;

use std::net::IpAddr;

use std::pin::Pin;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use std::task::{Context, Poll, ready};

use std::time::Duration;

use erpc_worker::waf::WafConfig;

use http_body_util::combinators::UnsyncBoxBody;

use http_body_util::{BodyExt as _, Full};

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};

use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};

use hyper::rt::{Read, ReadBufCursor, Write};

use hyper::service::service_fn;

use hyper::{Request, Response, StatusCode, Version};

use hyper_util::rt::TokioIo;

use tokio::io::{AsyncRead as _, AsyncReadExt as _, AsyncWrite as _, AsyncWriteExt as _, ReadBuf};

use tokio::net::TcpStream;

use tokio::sync::watch;

use tokio::time::{Instant, Sleep};

use super::head::{self, Framing, Head};

use super::limits::{self, Limits, Millis};

use super::rules::{Block, Reason, Rules};

use super::stats::Counters;

/// The time, in milliseconds since the proxy started.
pub(super) type Clock = Arc<dyn Fn() -> Millis + Send + Sync>;

/// Where a log line goes.
pub(super) type Log = Arc<dyn Fn(String) + Send + Sync>;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

type Answer = Response<UnsyncBoxBody<Bytes, BoxError>>;

/// How long a connection the proxy has answered on is kept to take what
/// the client is still sending, and how much of it.
const LINGER: Duration = Duration::from_secs(1);

const LINGER_BYTES: usize = 256 * 1024;

/// The largest head the app's answer may have, and how much of an answer
/// hyper reads ahead of the client taking it.
const UPSTREAM_BUFFER: usize = 64 * 1024;

/// How much is read from a client at a time.
const READ: usize = 8192;

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

static X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// What every connection of one proxy shares.
pub(super) struct Shared {
    pub(super) config: WafConfig,
    pub(super) rules: Rules,
    limits: Mutex<Limits>,
    pub(super) counters: Counters,
    clock: Clock,
    log: Log,
    /// How long a client has for a head, and may stall after it.
    pub(super) client_wait: Duration,
    /// How long a request's body may take, the time the proxy waits on
    /// the app for not counted ([`BodyTime`]).
    pub(super) body_wait: Duration,
    /// How long the app has to take a connection and to start answering.
    pub(super) upstream_wait: Duration,
    /// Whether the app did not answer the last request sent to it, so that
    /// it is said when that changes and not for every request.
    upstream_down: AtomicBool,
    /// When this was made: what [`Judged::progress`] counts from.
    started: Instant,
}

impl Shared {
    pub(super) fn new(config: WafConfig, clock: Clock, log: Log) -> Self {
        Self {
            rules: Rules::new(&config),
            limits: Mutex::new(Limits::new(&config, limits::TRACKED)),
            counters: Counters::default(),
            clock,
            log,
            client_wait: Duration::from_secs(config.header_timeout_secs.into()),
            body_wait: Duration::from_secs(config.body_timeout_secs.into()),
            upstream_wait: Duration::from_secs(config.upstream_timeout_secs.into()),
            upstream_down: AtomicBool::new(false),
            started: Instant::now(),
            config,
        }
    }

    /// What is remembered about each address. A panic while it was held
    /// leaves counts, not something half-written, so it is used all the
    /// same.
    pub(super) fn limits(&self) -> MutexGuard<'_, Limits> {
        self.limits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn now(&self) -> Millis {
        (self.clock)()
    }

    pub(super) fn say(&self, line: String) {
        (self.log)(line);
    }

    /// Counts a refusal, says it, and holds it against the address.
    fn blocked(&self, block: &Block, peer: IpAddr, method: &str, target: &str) {
        self.counters.block(block.reason);
        self.say(format!(
            "blocked reason={} status={} peer={peer} method={} path=\"{}\" detail=\"{}\"",
            block.reason.name(),
            block.status,
            escape(method, 16),
            escape(target, 200),
            block.detail
        ));
        if !block.reason.is_violation() {
            return;
        }
        let key = limits::key(peer);
        let banned = self.limits().violation(key, self.now());
        if banned && let Some(ban) = self.config.ban {
            self.say(format!(
                "banned address={key}{} seconds={} after={} blocked requests within {} seconds",
                if key.is_ipv6() { "/64" } else { "" },
                ban.for_secs,
                ban.after,
                ban.window_secs
            ));
        }
    }

    /// The app did not answer: counted, and said when it is news.
    fn upstream_failed(&self, status: u16) {
        self.counters.upstream_error();
        if !self.upstream_down.swap(true, Ordering::Relaxed) {
            self.say(format!(
                "upstream {} is not answering: {status} to the client",
                self.config.upstream
            ));
        }
    }

    /// The app answered: counted, and said when it had not been.
    fn upstream_answered(&self) {
        self.counters.forwarded();
        if self.upstream_down.swap(false, Ordering::Relaxed) {
            self.say(format!(
                "upstream {} is answering again",
                self.config.upstream
            ));
        }
    }
}

/// At most `most` bytes of `text` for a log line. A byte that is not
/// printable ASCII, a quote and a backslash are written as `\xNN`, so that
/// a request cannot start a log line of its own or end the quotes it is
/// put in; what is cut is marked with `...`.
pub(super) fn escape(text: &str, most: usize) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(text.len().min(most) + 3);
    for byte in text.bytes().take(most) {
        if matches!(byte, b' '..=b'~') && byte != b'"' && byte != b'\\' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    if text.len() > most {
        out.push_str("...");
    }
    out
}

/// A client's connection and what has been read from it and not yet used:
/// never more than `max_header_bytes`.
pub(super) struct Wire {
    stream: TcpStream,
    unread: Vec<u8>,
}

/// How reading a head ended when it did not end with one.
enum End {
    /// Nothing to answer: the client sent nothing, or left, or the proxy
    /// is stopping.
    Quiet,
    /// Answer with this status, and why.
    Refuse(u16, &'static str),
}

mod lifecycle;
mod operations;
mod runtime;
mod setup;

use lifecycle::{Guard, pass};
#[cfg(test)]
use operations::relay;
use operations::{Failure, forward, named_by_connection, plain, upstream_headers};
use runtime::{ClientWire, stalled};
use setup::{BodyTime, Judged, linger, serve, stamp};

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use erpc_worker::waf::WafConfig;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::{BodyTime, Framing, Judged, Shared, relay};

    #[test]
    fn a_bodys_time_runs_while_a_piece_is_wanted_and_stands_still_while_the_app_has_one() {
        let secs = |seconds: u64| Some(Duration::from_secs(seconds));
        let start = tokio::time::Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let mut time = BodyTime::new(Duration::from_secs(30));
        // The first look that finds no piece starts it, and it runs on
        // while every look finds none.
        assert_eq!(time.wanted(at(0)), secs(30));
        assert_eq!(time.wanted(at(4)), secs(26));
        assert_eq!(time.wanted(at(10)), secs(20));
        // A piece is there: handed to the app, which takes a minute over
        // it before it asks again. None of that minute is the body's.
        time.given(at(12));
        assert_eq!(time.wanted(at(72)), secs(18));
        assert_eq!(time.wanted(at(80)), secs(10));
        // Pieces that are there at every look use nothing, however many
        // and however long the app takes over each.
        time.given(at(81));
        time.given(at(200));
        time.given(at(300));
        assert_eq!(time.wanted(at(400)), secs(9));
        // Pieces that keep coming, each a little after it was looked for,
        // use what they were waited for, added up.
        for step in 0..8 {
            time.wanted(at(400 + step));
            time.given(at(401 + step));
        }
        assert_eq!(time.wanted(at(408)), secs(1));
        // Used up, and no less than that.
        assert_eq!(time.wanted(at(409)), None);
        assert_eq!(time.wanted(at(900)), None);
        time.given(at(901));
        assert_eq!(time.wanted(at(902)), None);
    }

    #[test]
    fn a_body_is_late_only_once_all_of_its_time_has_passed() {
        let start = tokio::time::Instant::now();
        let at = |micros: u64| start + Duration::from_micros(micros);
        let mut time = BodyTime::new(Duration::from_secs(30));
        assert_eq!(time.wanted(at(0)), Some(Duration::from_secs(30)));
        // A millisecond left, a part of one, a microsecond, a nanosecond:
        // each is still time, which the timer waits out.
        assert_eq!(time.wanted(at(29_999_000)), Some(Duration::from_millis(1)));
        assert_eq!(
            time.wanted(at(29_999_500)),
            Some(Duration::from_micros(500))
        );
        assert_eq!(time.wanted(at(29_999_999)), Some(Duration::from_micros(1)));
        assert_eq!(
            time.wanted(start + Duration::from_nanos(29_999_999_999)),
            Some(Duration::from_nanos(1))
        );
        // All of it passed, to the nanosecond: none is left, and none
        // after that.
        assert_eq!(time.wanted(at(30_000_000)), None);
        assert_eq!(time.wanted(at(30_000_001)), None);
    }

    /// A request judged to be `method target`, with no body, of which
    /// nothing has been handed to the app yet.
    fn judged(method: &str, target: &str) -> Judged {
        Judged {
            method: method.to_owned(),
            target: target.to_owned(),
            framing: Framing::None,
            peer: IpAddr::from([127, 0, 0, 1]),
            over_limit: AtomicBool::new(false),
            unreadable: AtomicBool::new(false),
            late: AtomicBool::new(false),
            refused: AtomicBool::new(false),
            sent: AtomicBool::new(false),
            awaited: AtomicBool::new(false),
            progress: AtomicU64::new(0),
        }
    }

    #[test]
    fn the_app_has_its_whole_time_to_answer_from_the_last_piece_it_was_handed() {
        let since = tokio::time::Instant::now();
        let wait = Duration::from_millis(300);
        let request = judged("POST", "/api/x");
        let after = |nanos: u64| since + Duration::from_nanos(nanos);
        // A piece handed over part-way through a millisecond, 12.9 ms
        // after the proxy started, and at other moments, to the
        // nanosecond: the app has `wait` from that moment, and its time
        // is never up before then.
        for nanos in [
            0,
            1,
            999,
            900_000,
            999_999,
            1_000_000,
            12_900_000,
            12_999_999,
            3_600_000_000_123,
        ] {
            request.progressed(since, after(nanos), false);
            let (kept, due) = request.answer_due(since, wait);
            assert_eq!(kept, nanos);
            assert!(due >= after(nanos) + wait, "{nanos} ns: short of its time");
            assert_eq!(due, after(nanos) + wait, "{nanos} ns");
        }
        assert!(!request.sent.load(Ordering::Relaxed));
        // Two pieces within one millisecond are two pieces: the second is
        // told from the first, and the time runs from the second.
        request.progressed(since, after(12_100_000), false);
        let (first, _) = request.answer_due(since, wait);
        request.progressed(since, after(12_900_000), true);
        let (second, due) = request.answer_due(since, wait);
        assert_ne!(first, second);
        assert_eq!(due, after(12_900_000) + wait);
        assert!(request.sent.load(Ordering::Relaxed), "the last piece");
        // A moment before the proxy started is the start, not later.
        assert_eq!(super::stamp(after(5), since), 0);
    }

    /// Serves `sent` with hyper as if the proxy had judged it to be
    /// `method target`, and returns what the client is answered.
    async fn served_as(shared: &Arc<Shared>, method: &str, target: &str, sent: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let judged = Arc::new(judged(method, target));
        let shared = Arc::clone(shared);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let service =
                service_fn(move |request| relay(Arc::clone(&shared), Arc::clone(&judged), request));
            let _ = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let mut client = TcpStream::connect(address).await.expect("connect");
        client.write_all(sent.as_bytes()).await.expect("send");
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut answer))
            .await
            .expect("an answer in time")
            .expect("read");
        answer
    }

    #[tokio::test]
    async fn a_request_hyper_reads_otherwise_than_it_was_judged_is_not_forwarded() {
        // An app that counts the connections made to it.
        let app = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the app");
        let upstream = app.local_addr().expect("address");
        let reached = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reached);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = app.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let mut asked = [0_u8; 1024];
                let _ = stream.read(&mut asked).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });
        let lines = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&lines);
        let config =
            WafConfig::default_for("test", "127.0.0.1:0".parse().expect("listen"), upstream);
        let shared = Arc::new(Shared::new(
            config,
            Arc::new(|| 0),
            Arc::new(move |line| log.lock().expect("log").push(line)),
        ));
        let host = "Host: a\r\nConnection: close\r\n\r\n";
        for (method, target, sent) in [
            // Another path, another query, another method, and a full
            // URL, whose path alone is the one judged.
            (
                "GET",
                "/api/judged",
                format!("GET /api/other HTTP/1.1\r\n{host}"),
            ),
            (
                "GET",
                "/api/x",
                format!("GET /api/x?admin=1 HTTP/1.1\r\n{host}"),
            ),
            (
                "GET",
                "/api/x?a=1",
                format!("GET /api/x HTTP/1.1\r\n{host}"),
            ),
            ("GET", "/api/x", format!("DELETE /api/x HTTP/1.1\r\n{host}")),
            ("GET", "/api/x", format!("GET /api/X HTTP/1.1\r\n{host}")),
            (
                "GET",
                "/api/x",
                format!("GET http://127.0.0.1/api/x HTTP/1.1\r\n{host}"),
            ),
        ] {
            let answer = served_as(&shared, method, target, &sent).await;
            assert!(
                answer.starts_with("HTTP/1.1 400 "),
                "{sent:?} -> {answer:?}"
            );
            let line = lines.lock().expect("log").pop().expect("a line");
            assert!(
                line.contains("detail=\"hyper read another request than the one judged\""),
                "{line}"
            );
        }
        assert_eq!(reached.load(Ordering::SeqCst), 0, "none reached the app");
        // The one judged is forwarded.
        let sent = format!("GET /api/x?a=1 HTTP/1.1\r\n{host}");
        let answer = served_as(&shared, "GET", "/api/x?a=1", &sent).await;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        assert!(answer.ends_with("ok"), "{answer}");
        assert_eq!(reached.load(Ordering::SeqCst), 1);
        let counts = shared.counters.snapshot("", 0);
        assert_eq!((counts.blocked.malformed, counts.forwarded), (6, 1));
    }
}
