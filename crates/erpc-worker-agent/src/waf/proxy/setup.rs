// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Reads until `wire.unread` starts with one whole head, and says how long
/// it is. A client that connects and says nothing for `client_wait` is
/// closed without a word, as one between two requests is; one that starts
/// a head has `client_wait` from its first byte to finish it.
pub(super) async fn read_head(
    shared: &Shared,
    wire: &mut Wire,
    stopping: &mut watch::Receiver<bool>,
) -> Result<usize, End> {
    let most = usize::try_from(shared.config.max_header_bytes).unwrap_or(usize::MAX);
    let mut deadline = Instant::now() + shared.client_wait;
    let mut looked = 0;
    let mut scratch = [0_u8; 4096];
    loop {
        if !head::plausible(&wire.unread) {
            return Err(End::Refuse(400, "not an HTTP request"));
        }
        if let Some(end) = head::end(&wire.unread, looked) {
            return Ok(end);
        }
        looked = wire.unread.len().saturating_sub(3);
        let room = most.saturating_sub(wire.unread.len()).min(scratch.len());
        let Some(into) = scratch.get_mut(..room).filter(|into| !into.is_empty()) else {
            return Err(End::Refuse(431, "the head is over max_header_bytes"));
        };
        let idle = wire.unread.is_empty();
        if idle && *stopping.borrow() {
            return Err(End::Quiet);
        }
        let got = tokio::select! {
            biased;
            got = wire.stream.read(into) => got,
            () = tokio::time::sleep_until(deadline) => {
                return Err(if idle {
                    End::Quiet
                } else {
                    End::Refuse(408, "the head was not sent in time")
                });
            }
            _ = stopping.changed(), if idle => return Err(End::Quiet),
        };
        match got {
            Ok(0) if idle => return Err(End::Quiet),
            Ok(0) => return Err(End::Refuse(400, "the connection ended inside the head")),
            Ok(n) => {
                if idle {
                    deadline = Instant::now() + shared.client_wait;
                }
                wire.unread
                    .extend_from_slice(scratch.get(..n).unwrap_or_default());
            }
            Err(_) => return Err(End::Quiet),
        }
    }
}

/// The answer the proxy writes itself, before hyper is involved: short,
/// and the last on its connection.
pub(super) fn canned(status: u16, extra: &str, head_only: bool) -> String {
    let reason = StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Error");
    let body = format!("{status} {reason}\n");
    let mut text = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: text/plain; charset=utf-8\r\n\
         content-length: {}\r\nconnection: close\r\n{extra}\r\n",
        body.len()
    );
    if !head_only {
        text.push_str(&body);
    }
    text
}

/// Ends a connection the proxy has answered on. A socket closed with
/// unread input resets the connection, and a reset can take the answer
/// with it: so the sending side is closed first, and what the client is
/// still sending is taken for a moment and thrown away.
pub(super) async fn linger(stream: &mut TcpStream) {
    let _ = stream.shutdown().await;
    let drain = async {
        let mut scratch = [0_u8; 4096];
        let mut left = LINGER_BYTES;
        while left > 0 {
            match stream.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    };
    let _ = tokio::time::timeout(LINGER, drain).await;
}

/// Answers a request the rules refuse, and ends its connection.
pub(super) async fn refuse(
    shared: &Shared,
    wire: &mut Wire,
    peer: IpAddr,
    block: &Block,
    method: &str,
    target: &str,
) {
    use std::fmt::Write as _;

    shared.blocked(block, peer, method, target);
    let mut extra = String::new();
    if block.reason == Reason::Method {
        let _ = write!(extra, "allow: {}\r\n", shared.rules.allowed_methods());
    }
    if let Some(seconds) = block.retry_after {
        let _ = write!(extra, "retry-after: {seconds}\r\n");
    }
    let text = canned(block.status, &extra, method == "HEAD");
    let written =
        tokio::time::timeout(shared.client_wait, wire.stream.write_all(text.as_bytes())).await;
    if matches!(written, Ok(Ok(()))) {
        linger(&mut wire.stream).await;
    }
}

/// The rules in their order, for a head that could be read: the method
/// and the target ([`Rules::judge`]), a change of protocol, the address's
/// rate, the body's length when the head says it.
pub(super) fn verdict(shared: &Shared, head: &Head, key: IpAddr) -> Result<(), Block> {
    shared.rules.judge(&head.method, &head.target)?;
    if head.upgrade {
        return Err(Block::new(
            Reason::Upgrade,
            501,
            "a change of protocol is not passed on",
        ));
    }
    if let Err(seconds) = shared.limits().take(key, shared.now()) {
        return Err(Block {
            retry_after: Some(seconds),
            ..Block::new(Reason::Rate, 429, "over the address's rate")
        });
    }
    if let Framing::Length(said) = head.framing
        && said > shared.config.max_body_bytes
    {
        return Err(Block::new(
            Reason::Body,
            413,
            "Content-Length is over max_body_bytes",
        ));
    }
    Ok(())
}

/// Serves one client connection until it ends: a request at a time, each
/// read and judged afresh.
pub(in crate::waf) async fn serve(
    shared: Arc<Shared>,
    stream: TcpStream,
    peer: IpAddr,
    mut stopping: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let peer = peer.to_canonical();
    let key = limits::key(peer);
    let mut wire = Wire {
        stream,
        unread: Vec::new(),
    };
    loop {
        let len = match read_head(&shared, &mut wire, &mut stopping).await {
            Ok(len) => len,
            Err(End::Quiet) => return,
            Err(End::Refuse(status, why)) => {
                shared.counters.request();
                let block = Block::new(Reason::Malformed, status, why);
                refuse(&shared, &mut wire, peer, &block, "-", "-").await;
                return;
            }
        };
        // Banned since this connection was taken: closed unanswered, as a
        // new connection of its address is, and counted with those, not
        // among the requests.
        if shared.limits().is_banned(key, shared.now()) {
            shared.counters.block(Reason::Banned);
            return;
        }
        shared.counters.request();
        let head = match head::parse(wire.unread.get(..len).unwrap_or_default()) {
            Ok(head) => head,
            Err(fault) => {
                let block = Block::new(Reason::Malformed, fault.status, fault.why);
                let (method, target) = fault
                    .line
                    .unwrap_or_else(|| ("-".to_owned(), "-".to_owned()));
                refuse(&shared, &mut wire, peer, &block, &method, &target).await;
                return;
            }
        };
        if let Err(block) = verdict(&shared, &head, key) {
            refuse(&shared, &mut wire, peer, &block, &head.method, &head.target).await;
            return;
        }
        match forward(&shared, wire, &head, len, peer).await {
            Some(back) if !*stopping.borrow() => wire = back,
            _ => return,
        }
    }
}

/// A request that passed the rules, as the proxy read it.
pub(super) struct Judged {
    pub(super) method: String,
    pub(super) target: String,
    /// How its body is delimited, as its head was read.
    pub(super) framing: Framing,
    pub(super) peer: IpAddr,
    /// Whether its body went over `max_body_bytes` on the way to the app.
    pub(super) over_limit: AtomicBool,
    /// Whether its body could not be read from the client.
    pub(super) unreadable: AtomicBool,
    /// Whether its body was still arriving when its time
    /// ([`BodyTime`]) came to `body_timeout_secs`.
    pub(super) late: AtomicBool,
    /// Whether it was refused after all, once hyper had it: its connection
    /// then ends with the answer, as after any refusal.
    pub(super) refused: AtomicBool,
    /// Whether all of it has been handed to the app.
    pub(super) sent: AtomicBool,
    /// Whether the app is waiting for a piece of it that the client has
    /// not sent yet.
    pub(super) awaited: AtomicBool,
    /// When the last piece of it was handed to the app, in nanoseconds
    /// since [`Shared::started`] ([`stamp`]): the time itself, not
    /// rounded, so that two pieces are never one and the time the app
    /// has from it ([`Judged::answer_due`]) is never short.
    pub(super) progress: AtomicU64,
}

/// The time a request's body has taken, as `body_timeout_secs` counts
/// it: the time in which the app could be handed more of the body and the
/// proxy has none to hand. That is the whole time the body takes, from
/// the first look for a piece of it that finds none, less the time the
/// proxy waits on the app.
///
/// hyper asks the [`Guard`] for a piece of the body whenever it can take
/// one on its way to the app, and not while it is still writing out what
/// it was handed. So the time runs from a look that finds no piece until
/// a piece is there, and stands still from a piece handed over until the
/// next look. While it runs, the client has not sent the piece, or the
/// piece has arrived and the proxy has not read it yet: the proxy's own
/// time to read counts, so that a client that keeps the proxy busy, a
/// byte at a time as fast as they are read, uses its time up as one that
/// sends a byte a second does. While it stands still, the app is what is
/// waited for: a slow app does not cost its client the request.
pub(super) struct BodyTime {
    /// How long a body may take: `body_timeout_secs`.
    pub(super) limit: Duration,
    /// How much of it is used, the stretch that runs now left out.
    pub(super) used: Duration,
    /// Since when it runs: the look that found no piece, when no piece
    /// has been there since.
    pub(super) wanting: Option<Instant>,
}

impl BodyTime {
    pub(super) fn new(limit: Duration) -> Self {
        Self {
            limit,
            used: Duration::ZERO,
            wanting: None,
        }
    }

    /// A look for a piece found none: the time runs, from the first such
    /// look since a piece was there, and this is what is left of it, or
    /// none when it is used up. A part of a millisecond left is still
    /// time: the body is late only once all of its time has passed, so
    /// that it is never called late before `body_timeout_secs`.
    pub(super) fn wanted(&mut self, now: Instant) -> Option<Duration> {
        let since = *self.wanting.get_or_insert(now);
        let left = self
            .limit
            .saturating_sub(self.used + now.saturating_duration_since(since));
        (!left.is_zero()).then_some(left)
    }

    /// A look for a piece found one, or the body's end: the time stands
    /// still until the next look that finds none.
    pub(super) fn given(&mut self, now: Instant) {
        if let Some(since) = self.wanting.take() {
            self.used += now.saturating_duration_since(since);
        }
    }
}

/// The moment `at` as a [`Judged`] keeps it: in nanoseconds since `since`,
/// which is as fine as the clock tells it. Read back as `since` and that
/// many nanoseconds, it is `at` again, and never a moment before it.
pub(super) fn stamp(since: Instant, at: Instant) -> u64 {
    u64::try_from(at.saturating_duration_since(since).as_nanos()).unwrap_or(u64::MAX)
}
