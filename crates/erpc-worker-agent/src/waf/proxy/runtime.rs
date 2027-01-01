// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// What hyper reads one request from and writes its answer to: a
/// [`Wire`], cut to that request.
///
/// It gives hyper `left` bytes (what was read ahead first, then the
/// socket) and then the end of input, whatever the client goes on to
/// send; with no `left`, a chunked body, it gives everything. A read that
/// waits on the client longer than `wait`, and a write the client does not
/// take for as long, fail: a client cannot hold a connection by stalling.
pub(super) struct ClientWire {
    pub(super) wire: Wire,
    /// How much of `wire.unread` hyper has taken.
    pub(super) taken: usize,
    pub(super) left: Option<u64>,
    pub(super) wait: Duration,
    pub(super) reading: Option<Pin<Box<Sleep>>>,
    pub(super) writing: Option<Pin<Box<Sleep>>>,
}

impl ClientWire {
    pub(super) fn new(wire: Wire, left: Option<u64>, wait: Duration) -> Self {
        Self {
            wire,
            taken: 0,
            left,
            wait,
            reading: None,
            writing: None,
        }
    }

    /// The connection again, with what hyper did not take still unread.
    pub(super) fn into_wire(mut self) -> Wire {
        let taken = self.taken.min(self.wire.unread.len());
        self.wire.unread.drain(..taken);
        self.wire
    }

    pub(super) fn gave(&mut self, bytes: usize) {
        if let Some(left) = &mut self.left {
            *left = left.saturating_sub(u64::try_from(bytes).unwrap_or(u64::MAX));
        }
    }
}

/// Pending until `timer`, started now if it is not running, runs out; then
/// the error a stalled client gets.
pub(super) fn stalled<T>(
    timer: &mut Option<Pin<Box<Sleep>>>,
    wait: Duration,
    cx: &mut Context<'_>,
) -> Poll<io::Result<T>> {
    let timer = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(wait)));
    ready!(timer.as_mut().poll(cx));
    Poll::Ready(Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "the client stalled",
    )))
}

impl Read for ClientWire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let allowed = this.left.map_or(usize::MAX, |left| {
            usize::try_from(left).unwrap_or(usize::MAX)
        });
        let room = buf.remaining().min(allowed).min(READ);
        if room == 0 {
            // The request's last byte has been given: the end of input.
            return Poll::Ready(Ok(()));
        }
        let ahead = this.wire.unread.get(this.taken..).unwrap_or_default();
        if !ahead.is_empty() {
            let give = ahead.get(..room).unwrap_or(ahead);
            buf.put_slice(give);
            let count = give.len();
            this.taken += count;
            this.gave(count);
            return Poll::Ready(Ok(()));
        }
        let mut scratch = [0_u8; READ];
        let mut read = ReadBuf::new(scratch.get_mut(..room).unwrap_or_default());
        match Pin::new(&mut this.wire.stream).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                this.reading = None;
                buf.put_slice(read.filled());
                let count = read.filled().len();
                this.gave(count);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => stalled(&mut this.reading, this.wait, cx),
        }
    }
}

impl Write for ClientWire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.wire.stream).poll_write(cx, buf) {
            Poll::Ready(written) => {
                this.writing = None;
                Poll::Ready(written)
            }
            Poll::Pending => stalled(&mut this.writing, this.wait, cx),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wire.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The connection is closed by `serve`, which may have another
        // request to read from it.
        Poll::Ready(Ok(()))
    }
}
