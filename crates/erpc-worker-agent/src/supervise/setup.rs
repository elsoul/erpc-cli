// SPDX-FileCopyrightText: 2026 ELSOUL LABO B.V.
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn answer(mut stream: UnixStream, tx: &Sender<Asked>) -> std::io::Result<()> {
    let reply = match request(&stream) {
        Ok(request) => {
            let (reply_tx, reply_rx) = channel();
            if tx.send((request, reply_tx)).is_err() {
                refused("the agent is stopping")
            } else {
                reply_rx
                    .recv_timeout(Duration::from_secs(60))
                    .unwrap_or_else(|_| refused("the agent did not answer"))
            }
        }
        Err(why) => refused(&why),
    };
    let mut line = serde_json::to_vec(&reply).unwrap_or_default();
    line.push(b'\n');
    stream.write_all(&line)
}

pub(super) fn refused(why: &str) -> Reply {
    Reply {
        ok: false,
        error: Some(why.to_owned()),
        status: None,
    }
}

/// One request line, from root only. The bytes are wiped once parsed: an
/// unlock carries the key.
pub(super) fn request(stream: &UnixStream) -> Result<Request, String> {
    let peer = rustix::net::sockopt::socket_peercred(stream)
        .map_err(|e| format!("could not tell who is asking: {e}"))?;
    if !peer.uid.is_root() {
        return Err("only root may ask the agent".to_owned());
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    #[allow(clippy::cast_possible_truncation, reason = "1 MiB")]
    let line = crate::wiped::read(&mut &*stream, MAX_REQUEST as usize, true)
        .map_err(|e| format!("could not read the request: {e}"))?
        .ok_or("the request is too long")?;
    serde_json::from_slice(&line).map_err(|e| format!("not a request: {e}"))
}
