// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Sends a judged request to the app and reads the head of its answer.
pub(super) async fn pass(
    shared: &Shared,
    judged: &Arc<Judged>,
    request: Request<Incoming>,
) -> Result<Answer, Failure> {
    // What hyper read must be what was judged: the same method, and the
    // same target byte for byte. It is, for every head this proxy lets
    // through; were it ever not, the request stops here.
    let same = request.method().as_str() == judged.method
        && request.uri().scheme().is_none()
        && request.uri().authority().is_none()
        && request
            .uri()
            .path_and_query()
            .is_some_and(|target| target.as_str() == judged.target);
    if !same {
        return Err(Failure::Block(Block::new(
            Reason::Malformed,
            400,
            "hyper read another request than the one judged",
        )));
    }
    let wait = shared.upstream_wait;
    let stream = match tokio::time::timeout(wait, TcpStream::connect(shared.config.upstream)).await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return Err(Failure::Gateway(502)),
        Err(_) => return Err(Failure::Gateway(504)),
    };
    let _ = stream.set_nodelay(true);
    let mut http = hyper::client::conn::http1::Builder::new();
    // The buffer's size is where hyper stops reading ahead, not what it
    // refuses; the head's is.
    http.max_buf_size(UPSTREAM_BUFFER)
        .max_header_size(UPSTREAM_BUFFER);
    let Ok((sender, connection)) = http.handshake::<_, Guard>(TokioIo::new(stream)).await else {
        return Err(Failure::Gateway(502));
    };
    // The connection to the app is this request's alone, and ends with it.
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut app = AppLink {
        sender,
        task: task.abort_handle(),
    };

    let (parts, body) = request.into_parts();
    let mut forwarded = Request::new(Guard {
        body,
        left: shared.config.max_body_bytes,
        time: BodyTime::new(shared.body_wait),
        due: Box::pin(tokio::time::sleep(shared.body_wait)),
        judged: Arc::clone(judged),
        since: shared.started,
    });
    *forwarded.method_mut() = parts.method;
    *forwarded.uri_mut() = parts.uri;
    *forwarded.version_mut() = Version::HTTP_11;
    *forwarded.headers_mut() = upstream_headers(parts.headers, judged, shared.config.upstream);

    // The app has `upstream_wait` to start answering, counted from the
    // last piece of the request it was handed. Where the app is taking the
    // request and the client is not sending it, the time is the client's,
    // and the limit that applies is the one on the socket it sends from.
    let whole = forwarded.body().is_end_stream();
    judged.progressed(shared.started, Instant::now(), whole);
    let sending = app.sender.send_request(forwarded);
    tokio::pin!(sending);
    let (mut last, mut deadline) = judged.answer_due(shared.started, wait);
    let answered = loop {
        tokio::select! {
            biased;
            answered = &mut sending => break answered,
            () = tokio::time::sleep_until(deadline) => {}
        }
        // A piece handed over since the time was set moves it on: the
        // app has its whole time from the last one.
        let (now, due) = judged.answer_due(shared.started, wait);
        if now != last {
            (last, deadline) = (now, due);
        } else if !judged.sent.load(Ordering::Relaxed) && judged.awaited.load(Ordering::Relaxed) {
            deadline = Instant::now() + wait;
        } else {
            return Err(Failure::Gateway(504));
        }
    };
    match answered {
        Ok(answer) if answer.status() != StatusCode::SWITCHING_PROTOCOLS => {
            Ok(returned(answer, wait, app))
        }
        Err(_) if judged.over_limit.load(Ordering::Relaxed) => Err(Failure::Block(Block::new(
            Reason::Body,
            413,
            "the body went over max_body_bytes",
        ))),
        Err(_) if judged.late.load(Ordering::Relaxed) => Err(Failure::Block(Block::new(
            Reason::BodyTimeout,
            408,
            "the body had not arrived within body_timeout_secs",
        ))),
        Err(_) if judged.unreadable.load(Ordering::Relaxed) => Err(Failure::Block(Block::new(
            Reason::Malformed,
            400,
            "the body could not be read",
        ))),
        // No answer, or one that changes protocol, which the proxy did
        // not ask for.
        Ok(_) | Err(_) => Err(Failure::Gateway(502)),
    }
}

/// The app's answer as the client is given it: without the headers of the
/// app's connection to the proxy, and with its body paced.
pub(super) fn returned(answer: Response<Incoming>, wait: Duration, app: AppLink) -> Answer {
    let (mut parts, body) = answer.into_parts();
    for name in named_by_connection(&parts.headers) {
        parts.headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        parts.headers.remove(name);
    }
    parts.headers.remove("keep-alive");
    parts.headers.remove("proxy-connection");
    // hyper writes the version the client spoke.
    parts.version = Version::HTTP_11;
    let body = Paced {
        body,
        wait,
        quiet: Box::pin(tokio::time::sleep(wait)),
        asked: false,
        _app: app,
    };
    Response::from_parts(parts, body.boxed_unsync())
}

/// The connection to the app that one request has, and the task that
/// drives it. Dropped, it ends that task where it stands, and with it the
/// connection and what it held of the client's request.
///
/// hyper would end the connection by itself once nothing waits on it, but
/// only after writing out what it has buffered: an app that has stopped
/// reading would keep it, and the client's connection behind it, for
/// ever.
pub(super) struct AppLink {
    pub(super) sender: hyper::client::conn::http1::SendRequest<Guard>,
    pub(super) task: tokio::task::AbortHandle,
}

impl Drop for AppLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A request's body on its way to the app: counted against
/// `max_body_bytes`, and ended with an error, which ends the request to
/// the app unfinished, when it goes over, or when it is still coming once
/// its time is used up ([`BodyTime`]): however the client sends it, a
/// byte a second or a byte at a time as fast as the proxy reads them. An
/// app that is slow to take a body does not get its client refused: the
/// time the proxy waits on the app is not the body's. Its trailers are
/// not passed on.
pub(super) struct Guard {
    pub(super) body: Incoming,
    pub(super) left: u64,
    /// How long it has taken, against `body_timeout_secs`.
    pub(super) time: BodyTime,
    /// Done when the body's time is up, if no piece comes before: set,
    /// each time the body is asked for and has no piece ready, to what is
    /// then left of its time.
    pub(super) due: Pin<Box<Sleep>>,
    pub(super) judged: Arc<Judged>,
    pub(super) since: Instant,
}

impl Body for Guard {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        loop {
            let polled = Pin::new(&mut self.body).poll_frame(cx);
            self.judged
                .awaited
                .store(polled.is_pending(), Ordering::Relaxed);
            let now = Instant::now();
            if polled.is_ready() {
                self.time.given(now);
            }
            let frame = match polled {
                Poll::Ready(None) => {
                    self.judged.progressed(self.since, now, true);
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Ok(frame))) => frame,
                Poll::Ready(Some(Err(error))) => {
                    self.judged.unreadable.store(true, Ordering::Relaxed);
                    return Poll::Ready(Some(Err(error.into())));
                }
                // No piece is ready: the body's time runs. It is waited
                // for until that time is used up, and no longer, however
                // steadily the pieces come and however fast. Woken when
                // what is left of the time has passed, which is when it
                // is up if no piece comes meanwhile, and looked at again
                // then. The timer is never done before the moment it was
                // set to (it goes by whole milliseconds, rounded up), so
                // the look after it finds the time used up.
                Poll::Pending => {
                    let Some(left) = self.time.wanted(now) else {
                        self.judged.late.store(true, Ordering::Relaxed);
                        return Poll::Ready(Some(Err("the request body took too long".into())));
                    };
                    self.due.as_mut().reset(now + left);
                    ready!(self.due.as_mut().poll(cx));
                    continue;
                }
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if size > self.left {
                self.judged.over_limit.store(true, Ordering::Relaxed);
                return Poll::Ready(Some(Err("the request body is over the limit".into())));
            }
            self.left -= size;
            self.judged
                .progressed(self.since, now, self.body.is_end_stream());
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// The app's answer on its way to the client: ended with an error, which
/// ends the client's connection, when the app pauses longer than `wait`
/// inside it. The time counts from when the client's side asks for more
/// and the app has none: while the client is slow to take what there is,
/// nothing is asked of the app.
pub(super) struct Paced {
    pub(super) body: Incoming,
    pub(super) wait: Duration,
    pub(super) quiet: Pin<Box<Sleep>>,
    /// Whether `quiet` is running: the app has been asked and has not
    /// answered.
    pub(super) asked: bool,
    /// The connection to the app, held until the answer is through.
    pub(super) _app: AppLink,
}

impl Body for Paced {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match Pin::new(&mut self.body).poll_frame(cx) {
            Poll::Ready(frame) => {
                self.asked = false;
                Poll::Ready(frame.map(|frame| frame.map_err(Into::into)))
            }
            Poll::Pending => {
                if !self.asked {
                    self.asked = true;
                    let until = Instant::now() + self.wait;
                    self.quiet.as_mut().reset(until);
                }
                ready!(self.quiet.as_mut().poll(cx));
                Poll::Ready(Some(Err("the app stopped inside its answer".into())))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
