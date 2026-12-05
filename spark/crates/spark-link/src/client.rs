// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The gateway's end of the channel over any blocking byte stream (`std` only): the handshake, then
//! `Read`/`Write` of the frame stream, with a liveness check while it waits.
//!
//! Liveness. The stream must have a read timeout set by the caller (the gateway uses
//! [`PING_AFTER`]). Whenever a read times out the client sends a ping; if nothing at all — no pong,
//! no data — arrives for [`DEAD_AFTER`] after that, the read fails with `TimedOut`: a cell system
//! that rebooted or a path that died is noticed in seconds, not at the end of a request's wall time.

use super::*;
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

/// Read timeout to set on the stream: how long a wait stays silent before a ping goes out.
pub const PING_AFTER: Duration = Duration::from_secs(5);
/// Silence after a ping that means the peer is gone (the default of [`Client::dead_after`]).
pub const DEAD_AFTER: Duration = Duration::from_secs(10);

fn bad(e: Error) -> io::Error {
    let what = match e {
        Error::Auth => "the cell system link failed authentication (wrong key, or the stream was changed)",
        Error::Format => "the cell system link is out of step (not a record of this protocol)",
        Error::Exhausted => "the cell system link used up its record counter",
    };
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

pub struct Client<S: Read + Write> {
    stream: S,
    sess: Session,
    rec: RecordBuf,
    /// Decrypted data not yet handed to the reader.
    plain: Vec<u8>,
    off: usize,
    out: Vec<u8>,
    ping_at: Option<Instant>,
    /// Number of the last ping sent; it travels in the ping and comes back in its pong, so that a
    /// probe is not satisfied by the answer to an earlier ping.
    ping_seq: u64,
    last_rx: Instant,
    /// The cell system's boot id (from its handshake message): a different one after a reconnect
    /// means another boot — whatever was uploaded is gone.
    pub boot_id: [u8; 8],
    /// Silence after a ping that means the peer is gone. Longer only where the cell system is
    /// emulated and its manager can keep the CPU for many seconds.
    pub dead_after: Duration,
    /// When set: a read that has no data by then fails with `TimedOut`, pongs or not. A pong only
    /// says that the end of the channel is alive; where an answer must come from behind it within a
    /// known time (the greeting after connecting), the caller sets this.
    pub answer_by: Option<Instant>,
}

impl<S: Read + Write> Client<S> {
    /// Handshake as the initiator, then the first record (a ping): only that makes the cell system
    /// accept the session. `ephemeral`: 32 bytes from the OS random generator, never reused.
    pub fn connect(mut stream: S, psk: &[u8; KEY_LEN], ephemeral: [u8; 32]) -> io::Result<Client<S>> {
        let (sess, hello) = crate::dial::handshake(&mut stream, &crate::dial::Auth::Shared(psk), ephemeral, 0).map_err(|e| {
            if is_timeout(&e) || e.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(e.kind(), "the cell system did not answer the handshake (wrong link key, or not a cell system)")
            } else {
                e
            }
        })?;
        Client::over(stream, sess, &hello)
    }

    /// The client over a session whose handshake is done ([`crate::dial`]): sends the first record.
    /// `hello`: the responder's (its boot id first).
    pub fn over(stream: S, sess: Session, hello: &[u8; HELLO_LEN]) -> io::Result<Client<S>> {
        let mut boot_id = [0u8; 8];
        boot_id.copy_from_slice(&hello[..8]);
        let mut c = Client {
            stream,
            sess,
            rec: RecordBuf::new(),
            plain: Vec::new(),
            off: 0,
            out: Vec::new(),
            ping_at: None,
            ping_seq: 0,
            last_rx: Instant::now(),
            boot_id,
            dead_after: DEAD_AFTER,
            answer_by: None,
        };
        c.ping()?;
        c.ping_at = None;
        Ok(c)
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Send one record of a kind this client does not use itself (tests of the cell system).
    pub fn send_raw(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        self.send(kind, data)
    }

    fn send(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        self.out.clear();
        self.sess.seal(kind, data, &mut self.out).map_err(bad)?;
        self.stream.write_all(&self.out)
    }

    fn ping(&mut self) -> io::Result<()> {
        self.ping_seq += 1;
        self.send(REC_PING, &self.ping_seq.to_le_bytes())?;
        self.ping_at = Some(Instant::now());
        Ok(())
    }

    /// Read until one more record has been handled. `Ok(Some(n))`: it was the pong to ping `n`.
    /// With `deadline`: give up at that moment if the record is not complete (the probe's own,
    /// shorter patience).
    fn record(&mut self, deadline: Option<Instant>) -> io::Result<Option<u64>> {
        let mut tmp = [0u8; 4096];
        loop {
            let want = self.rec.want();
            if want == 0 {
                break;
            }
            let n = want.min(tmp.len());
            match self.stream.read(&mut tmp[..n]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the cell system closed the link")),
                Ok(k) => {
                    self.last_rx = Instant::now();
                    self.rec.push(&tmp[..k]).map_err(bad)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if is_timeout(&e) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "the cell system did not answer the probe"));
                    }
                    if self.answer_by.is_some_and(|d| Instant::now() >= d) {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "the cell system is connected but does not answer"));
                    }
                    // Silence. Ask once; give up when the question stays unanswered too long.
                    match self.ping_at {
                        None => self.ping()?,
                        Some(t) if t.elapsed() >= self.dead_after && self.last_rx <= t => {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "the cell system stopped answering"));
                        }
                        Some(_) => {}
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let body = self.rec.body().ok_or_else(|| bad(Error::Format))?;
        let (kind, data) = self.sess.open(body).map_err(bad)?;
        let mut pong = None;
        let mut echo = [0u8; 8];
        let mut answer = false;
        match kind {
            REC_DATA => {
                if self.off == self.plain.len() {
                    self.plain.clear();
                    self.off = 0;
                }
                self.plain.extend_from_slice(data);
            }
            REC_PONG => {
                if let Ok(n) = <[u8; 8]>::try_from(data) {
                    pong = Some(u64::from_le_bytes(n));
                }
            }
            REC_CLOSE => {
                let why = if data.first() == Some(&CLOSE_DISPLACED) {
                    "another gateway took over the link (the cell system serves one gateway at a time)"
                } else {
                    "the cell system closed the link"
                };
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, why));
            }
            REC_PING => {
                // answered with the first 8 bytes of its data, as the cell system does
                let n = data.len().min(8);
                echo[..n].copy_from_slice(&data[..n]);
                answer = true;
            }
            _ => {} // a kind from a newer peer: ignored
        }
        self.rec.clear();
        self.ping_at = None;
        if answer {
            self.send(REC_PONG, &echo)?;
        }
        Ok(pong)
    }

    /// A write failed. If the peer said why it closed (a close record, still unread), that is the
    /// error to report: "another gateway took over" must not look like a broken pipe, or the caller
    /// would reconnect at once and take the link back.
    fn why_closed(&mut self, e: io::Error) -> io::Error {
        if is_timeout(&e) {
            return e; // the peer is not reading: nothing was closed, and a read would only wait
        }
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            match self.record(Some(deadline)) {
                Ok(_) => {}
                Err(r) if r.kind() == io::ErrorKind::ConnectionAborted => return r,
                Err(_) => return e,
            }
        }
    }

    /// Is the peer there? Sends a ping and waits up to `wait` for its pong (data that arrives
    /// meanwhile is kept for the reader). Meant for a link that has been idle. The stream's read
    /// timeout bounds how late past `wait` the answer "no" can come.
    pub fn probe(&mut self, wait: Duration) -> io::Result<()> {
        if let Err(e) = self.ping() {
            return Err(self.why_closed(e));
        }
        let (seq, deadline) = (self.ping_seq, Instant::now() + wait);
        while self.record(Some(deadline))? != Some(seq) {}
        Ok(())
    }
}

impl<S: Read + Write> Read for Client<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.off == self.plain.len() {
            self.record(None)?;
        }
        let n = buf.len().min(self.plain.len() - self.off);
        buf[..n].copy_from_slice(&self.plain[self.off..self.off + n]);
        self.off += n;
        Ok(n)
    }
}

impl<S: Read + Write> Write for Client<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // One record per MAX_DATA bytes; several are sealed into one buffer and written together.
        let take = buf.len().min(4 * MAX_DATA);
        self.out.clear();
        for piece in buf[..take].chunks(MAX_DATA) {
            self.sess.seal(REC_DATA, piece, &mut self.out).map_err(bad)?;
        }
        if let Err(e) = self.stream.write_all(&self.out) {
            return Err(self.why_closed(e));
        }
        Ok(take)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
