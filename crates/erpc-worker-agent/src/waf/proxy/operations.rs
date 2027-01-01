// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl Judged {
    /// A piece of it was handed to the app at `at`: the last, when `all`.
    /// `since` is when the proxy started ([`Shared::started`]).
    pub(super) fn progressed(&self, since: Instant, at: Instant, all: bool) {
        self.progress.store(stamp(since, at), Ordering::Relaxed);
        if all {
            self.sent.store(true, Ordering::Relaxed);
        }
    }

    /// The last piece of it handed to the app, as it is kept, and when
    /// the app is to have started answering by: `wait` after that piece,
    /// and never sooner. `since` is when the proxy started.
    pub(super) fn answer_due(&self, since: Instant, wait: Duration) -> (u64, Instant) {
        let last = self.progress.load(Ordering::Relaxed);
        (last, since + Duration::from_nanos(last) + wait)
    }
}

/// Forwards one request through hyper, and gives the connection back when
/// another request can follow on it.
pub(super) async fn forward(
    shared: &Arc<Shared>,
    wire: Wire,
    head: &Head,
    len: usize,
    peer: IpAddr,
) -> Option<Wire> {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    let allowance = match head.framing {
        Framing::None => Some(len),
        Framing::Length(said) => Some(len.saturating_add(said)),
        Framing::Chunked => None,
    };
    let judged = Arc::new(Judged {
        method: head.method.clone(),
        target: head.target.clone(),
        framing: head.framing,
        peer,
        over_limit: AtomicBool::new(false),
        unreadable: AtomicBool::new(false),
        late: AtomicBool::new(false),
        refused: AtomicBool::new(false),
        sent: AtomicBool::new(false),
        awaited: AtomicBool::new(false),
        progress: AtomicU64::new(0),
    });
    // Boxed, so that the connection can be polled where it stands and the
    // socket taken back from it however it ends.
    let service = service_fn({
        let shared = Arc::clone(shared);
        let judged = Arc::clone(&judged);
        move |request| -> Pin<Box<dyn Future<Output = Result<Answer, Infallible>> + Send>> {
            Box::pin(relay(Arc::clone(&shared), Arc::clone(&judged), request))
        }
    });
    let buffer = usize::try_from(shared.config.max_header_bytes)
        .unwrap_or(READ)
        .max(READ)
        + READ;
    let mut http = hyper::server::conn::http1::Builder::new();
    http.half_close(true)
        .keep_alive(!head.close)
        .header_read_timeout(None::<Duration>)
        .max_buf_size(buffer);
    let io = ClientWire::new(wire, allowance, shared.client_wait);
    let mut connection = http.serve_connection(io, service);
    let served = std::future::poll_fn(|cx| connection.poll_without_shutdown(cx)).await;
    let parts = connection.into_parts();
    // Another request may follow only where this one is known to have
    // ended: hyper took every byte of it, and none besides.
    let whole = parts.io.left == Some(0) && parts.read_buf.is_empty();
    let mut wire = parts.io.into_wire();
    let refused = judged.refused.load(Ordering::Relaxed);
    match served {
        Ok(()) if whole && !head.close && !refused => return Some(wire),
        Ok(()) => {}
        // hyper answers a head it cannot read with 400 itself. One that
        // was read here and not there is malformed all the same.
        Err(error) if error.is_parse() => {
            let block = Block::new(Reason::Malformed, 400, "hyper could not read the head");
            shared.blocked(&block, peer, &head.method, &head.target);
        }
        // The client left, or stalled.
        Err(_) => return None,
    }
    linger(&mut wire.stream).await;
    None
}

/// Why a request that passed the rules was not answered by the app.
pub(super) enum Failure {
    /// It turned out to break a rule after all.
    Block(Block),
    /// The app did not answer: 502 or 504.
    Gateway(u16),
}

/// hyper's service for the one request of a connection: sends it to the
/// app and gives back the app's answer, or the proxy's own.
pub(super) async fn relay(
    shared: Arc<Shared>,
    judged: Arc<Judged>,
    request: Request<Incoming>,
) -> Result<Answer, Infallible> {
    Ok(match pass(&shared, &judged, request).await {
        Ok(answer) => {
            shared.upstream_answered();
            answer
        }
        Err(Failure::Block(block)) => {
            judged.refused.store(true, Ordering::Relaxed);
            shared.blocked(&block, judged.peer, &judged.method, &judged.target);
            let mut answer = plain(block.status);
            answer
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            answer
        }
        Err(Failure::Gateway(status)) => {
            shared.upstream_failed(status);
            plain(status)
        }
    })
}

/// A short answer of the proxy's own, written by hyper.
pub(super) fn plain(status: u16) -> Answer {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let text = format!(
        "{} {}\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Error")
    );
    let body = Full::new(Bytes::from(text))
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut answer = Response::new(body);
    *answer.status_mut() = status;
    answer.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    answer
}

/// Whether a header is for one connection and not for the request: the
/// ones HTTP names, and `Proxy-Connection`, which some clients send.
pub(super) fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// The headers a `Connection` header names as its own. `Host` and
/// `Content-Length` are never among them: a client cannot have the proxy
/// take off what the app reads the request by.
pub(super) fn named_by_connection(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty() && name != "host" && name != "content-length")
        .collect()
}

/// Whether a header the client sent is one the proxy speaks for itself,
/// so that the client's own is not passed on: where the request came from
/// and how (`Forwarded`, `X-Real-IP`, `X-Forwarded-Proto`). The client's
/// `X-Forwarded-For` is kept, with the proxy's word added after it.
pub(super) fn spoken_by_the_proxy(name: &HeaderName) -> bool {
    *name == header::FORWARDED || *name == X_REAL_IP || *name == X_FORWARDED_PROTO
}

/// The headers the app is sent: the client's, without
///
/// - those of its connection to the proxy, and `Expect`, which the proxy
///   has answered;
/// - any whose name has an underscore: an app server that reads `_` as `-`
///   (as CGI and WSGI do) would take `Content_Length` or
///   `X_Forwarded_For` for the header the proxy judged or wrote;
/// - `Forwarded`, `X-Real-IP` and `X-Forwarded-Proto` as the client sent
///   them.
///
/// And with the proxy's own: the client's address as `X-Real-IP` and added
/// to the end of `X-Forwarded-For`, `X-Forwarded-Proto`, and
/// `Content-Length` as the number the proxy read, whatever digits the
/// client wrote it in.
pub(super) fn upstream_headers(
    from: HeaderMap,
    judged: &Judged,
    upstream: std::net::SocketAddr,
) -> HeaderMap {
    let named = named_by_connection(&from);
    let mut headers = HeaderMap::with_capacity(from.len() + 2);
    let mut forwarded_for = Vec::new();
    let mut current = None;
    for (name, value) in from {
        // A repeated header comes without its name.
        if name.is_some() {
            current = name;
        }
        let Some(name) = &current else { continue };
        if *name == X_FORWARDED_FOR {
            if !forwarded_for.is_empty() {
                forwarded_for.extend_from_slice(b", ");
            }
            forwarded_for.extend_from_slice(value.as_bytes());
        } else if !(hop_by_hop(name)
            || named.iter().any(|n| n == name.as_str())
            || *name == header::EXPECT
            || spoken_by_the_proxy(name)
            || name.as_str().contains('_'))
        {
            headers.append(name.clone(), value);
        }
    }
    let peer = judged.peer.to_string();
    if !forwarded_for.is_empty() {
        forwarded_for.extend_from_slice(b", ");
    }
    forwarded_for.extend_from_slice(peer.as_bytes());
    if let Ok(value) =
        HeaderValue::from_bytes(&forwarded_for).or_else(|_| HeaderValue::from_str(&peer))
    {
        headers.insert(X_FORWARDED_FOR.clone(), value);
    }
    if let Ok(value) = HeaderValue::from_str(&peer) {
        headers.insert(X_REAL_IP.clone(), value);
    }
    headers.insert(X_FORWARDED_PROTO.clone(), HeaderValue::from_static("http"));
    match judged.framing {
        // Said outright, or hyper would send a GET's body as none.
        Framing::Chunked => {
            headers.insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("chunked"),
            );
        }
        // The number that was read, not the text it was read from: `0010`
        // is ten here, and must not be something else to the app.
        Framing::Length(length) => {
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        }
        Framing::None => {}
    }
    // HTTP/1.0 may come without one, and the app is spoken to in 1.1.
    if !headers.contains_key(header::HOST)
        && let Ok(value) = HeaderValue::from_str(&upstream.to_string())
    {
        headers.insert(header::HOST, value);
    }
    headers
}
