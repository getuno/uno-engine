// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The channel as two halves over one TCP stream — a writer thread and a reader thread at once —
//! for links where frames are correlated by id and many are in flight (the gateway's data link to
//! a cell system, the data node's link to its copy keeper). [`client::Client`](crate::client) is
//! one object for the lock-step invocation link; this is its duplex twin, both roles.
//!
//! [`Tx`] implements `Write` (every write is sealed into `REC_DATA` records), [`Rx`] implements
//! `Read` (the data of `REC_DATA` records, in order). Pings: the reader answers a `REC_PING` with
//! a pong through `on_ping` when the owner installs one (the responder's side), and calls
//! `on_idle` when a read times out (the initiator's side sends a ping there); no record at all for
//! `dead_after` after that fails the read with `TimedOut`. A `REC_CLOSE` fails it with
//! `ConnectionReset`. Record kinds of a newer peer are ignored.

extern crate std;
use std::boxed::Box;
use std::format;
use std::io::{self, Read, Write};
use std::vec::Vec;
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use crate::{Error, HELLO_LEN, KEY_LEN, MAX_DATA, MSG1_LEN, REC_CLOSE, REC_DATA, REC_PING, REC_PONG, RecordBuf, RecvHalf, SendHalf, Session, respond};

fn bad(e: Error) -> io::Error {
    let what = match e {
        Error::Auth => "the link failed authentication (wrong key, or the stream was changed)",
        Error::Format => "the link is out of step (not a record of this protocol)",
        Error::Exhausted => "the link used up its record counter",
    };
    io::Error::new(io::ErrorKind::InvalidData, what)
}

pub fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// 32 bytes from the OS generator (`/dev/urandom`).
pub fn random32() -> io::Result<[u8; 32]> {
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b)
}

/// The sending half.
pub struct Tx {
    stream: TcpStream,
    half: SendHalf,
    out: Vec<u8>,
}

impl Tx {
    pub fn record(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        self.out.clear();
        self.half.seal(kind, data, &mut self.out).map_err(bad)?;
        self.stream.write_all(&self.out)
    }

    pub fn ping(&mut self, seq: u64) -> io::Result<()> {
        self.record(REC_PING, &seq.to_le_bytes())
    }

    pub fn pong(&mut self, echo: &[u8; 8]) -> io::Result<()> {
        self.record(REC_PONG, echo)
    }

    /// A close record (why: one byte), then the socket.
    pub fn close(&mut self, why: u8) {
        let _ = self.record(REC_CLOSE, &[why]);
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }
}

impl Write for Tx {
    /// Up to four records' worth per call, sealed into one buffer and written together.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let take = buf.len().min(4 * MAX_DATA);
        self.out.clear();
        for piece in buf[..take].chunks(MAX_DATA) {
            self.half.seal(REC_DATA, piece, &mut self.out).map_err(bad)?;
        }
        self.stream.write_all(&self.out)?;
        Ok(take)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Called with the 8 bytes of a ping; answers through the owner's `Tx`.
pub type OnPing = Box<dyn FnMut(&[u8; 8]) -> io::Result<()> + Send>;
/// Called when a read waited the stream's read timeout with nothing arriving.
pub type OnIdle = Box<dyn FnMut() -> io::Result<()> + Send>;

/// The receiving half.
pub struct Rx {
    stream: TcpStream,
    half: RecvHalf,
    rec: RecordBuf,
    plain: Vec<u8>,
    off: usize,
    last_rx: Instant,
    pub on_ping: Option<OnPing>,
    pub on_idle: Option<OnIdle>,
    /// No record at all for this long after a timeout → the read fails. `None`: wait forever.
    pub dead_after: Option<Duration>,
    /// A read with no data by then fails with `TimedOut`, pongs or not (an answer that has to
    /// come from behind the end of the channel: the greeting).
    pub answer_by: Option<Instant>,
}

impl Rx {
    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(t)
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    /// The responder's: the initiator's first record, read and handled (it is a ping, answered
    /// through `on_ping` — set that first). Message 1 proves nothing about who sends it now:
    /// whoever saw one on the wire can send it again, and gets message 2 for it. Only a record
    /// sealed with the session keys shows a peer that made this handshake, so a responder that
    /// lets a newcomer take the place of a session in force calls this before it does — with
    /// the handshake's read timeout still set.
    pub fn first(&mut self) -> io::Result<()> {
        self.record().map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => io::Error::new(e.kind(), "the first record does not authenticate: a replayed handshake"),
            _ => io::Error::new(e.kind(), format!("no first record after the handshake: {e}")),
        })
    }

    /// One record handled (data appended, ping answered, pong noted).
    fn record(&mut self) -> io::Result<()> {
        let mut tmp = [0u8; 4096];
        loop {
            let want = self.rec.want();
            if want == 0 {
                break;
            }
            let n = want.min(tmp.len());
            match self.stream.read(&mut tmp[..n]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the peer closed the link")),
                Ok(k) => {
                    self.last_rx = Instant::now();
                    self.rec.push(&tmp[..k]).map_err(bad)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if is_timeout(&e) => {
                    if self.answer_by.is_some_and(|d| Instant::now() >= d) {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "the peer did not answer in time"));
                    }
                    if self.dead_after.is_some_and(|d| self.last_rx.elapsed() >= d) {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "the link is silent: the peer is gone"));
                    }
                    match &mut self.on_idle {
                        Some(f) => f()?,
                        None => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let body = self.rec.body().ok_or_else(|| bad(Error::Format))?;
        let (kind, data) = self.half.open(body).map_err(bad)?;
        let data = data.to_vec();
        self.rec.clear();
        match kind {
            REC_DATA => {
                if self.off == self.plain.len() {
                    self.plain.clear();
                    self.off = 0;
                }
                self.plain.extend_from_slice(&data);
            }
            REC_PING => {
                let mut echo = [0u8; 8];
                let n = data.len().min(8);
                echo[..n].copy_from_slice(&data[..n]);
                if let Some(f) = &mut self.on_ping {
                    f(&echo)?;
                }
            }
            REC_CLOSE => {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, format!("the peer closed the link (reason {})", data.first().copied().unwrap_or(0))));
            }
            _ => {} // a pong, or a kind from a newer peer
        }
        Ok(())
    }
}

impl Read for Rx {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.off == self.plain.len() {
            self.record()?;
        }
        let n = buf.len().min(self.plain.len() - self.off);
        buf[..n].copy_from_slice(&self.plain[self.off..self.off + n]);
        self.off += n;
        Ok(n)
    }
}

fn split(stream: TcpStream, sess: Session) -> io::Result<(Tx, Rx)> {
    let (tx, rx) = sess.split();
    let s2 = stream.try_clone()?;
    Ok((
        Tx { stream, half: tx, out: Vec::new() },
        Rx { stream: s2, half: rx, rec: RecordBuf::new(), plain: Vec::new(), off: 0, last_rx: Instant::now(), on_ping: None, on_idle: None, dead_after: None, answer_by: None },
    ))
}

/// The initiator's side (the gateway, the node): handshake, then the first record — a ping, which
/// is what makes the responder accept the session. Returns the halves and the responder's hello
/// (its boot id in the first 8 bytes). `stream` should have a read timeout for the handshake.
pub fn connect(mut stream: TcpStream, psk: &[u8; KEY_LEN]) -> io::Result<(Tx, Rx, [u8; HELLO_LEN])> {
    let (sess, hello) = crate::dial::handshake(&mut stream, &crate::dial::Auth::Shared(psk), random32()?, 0).map_err(|e| {
        if is_timeout(&e) || e.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(e.kind(), "the peer did not answer the handshake (wrong link key, or not this protocol)")
        } else {
            e
        }
    })?;
    let (tx, rx) = over(stream, sess)?;
    Ok((tx, rx, hello))
}

/// The initiator's halves over a session whose handshake is done ([`crate::dial`]): sends the
/// first record.
pub fn over(stream: TcpStream, sess: Session) -> io::Result<(Tx, Rx)> {
    let (mut tx, rx) = split(stream, sess)?;
    tx.ping(0)?;
    Ok((tx, rx))
}

/// The responder's side (the keeper, the cell system's model): handshake. `hello`: 16 bytes for
/// the initiator (boot id first). `Err` on a message 1 not made with our key: say nothing, just
/// drop the socket.
pub fn accept(mut stream: TcpStream, psk: &[u8; KEY_LEN], hello: &[u8; HELLO_LEN]) -> io::Result<(Tx, Rx)> {
    let mut msg1 = [0u8; MSG1_LEN];
    stream.read_exact(&mut msg1)?;
    let (sess, msg2) = respond(psk, &msg1, random32()?, hello).map_err(bad)?;
    stream.write_all(&msg2)?;
    split(stream, sess)
}

/// The responder's side of a listener that takes both handshakes ([`crate::accept`]): the halves
/// and which handshake it was. `Err`: say nothing, drop the socket.
pub fn accept_any(mut stream: TcpStream, cfg: &crate::accept::Accept) -> io::Result<(Tx, Rx, crate::accept::Proto)> {
    let mut msg1 = [0u8; MSG1_LEN];
    stream.read_exact(&mut msg1)?;
    let a = crate::accept::accept(cfg, &msg1, &random32()?, || true).map_err(bad)?;
    stream.write_all(&a.msg2)?;
    let (tx, rx) = split(stream, a.session)?;
    Ok((tx, rx, a.proto))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn both_halves_carry_bytes_both_ways_at_once() {
        let key = [7u8; KEY_LEN];
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let (mut tx, mut rx) = accept(s, &key, b"boot0001........").unwrap();
            // Echo everything back, 100 KiB in all, while reading.
            let mut got = Vec::new();
            let mut buf = [0u8; 8192];
            while got.len() < 100 * 1024 {
                let n = rx.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                tx.write_all(&buf[..n]).unwrap();
            }
            tx.close(0);
            got
        });
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (mut tx, mut rx, hello) = connect(s, &key).unwrap();
        assert_eq!(&hello[..8], b"boot0001");
        let data: Vec<u8> = (0..100 * 1024).map(|i| (i % 251) as u8).collect();
        let d2 = data.clone();
        let w = std::thread::spawn(move || tx.write_all(&d2).unwrap());
        let mut back = Vec::new();
        let mut buf = [0u8; 8192];
        while back.len() < data.len() {
            let n = rx.read(&mut buf).unwrap();
            back.extend_from_slice(&buf[..n]);
        }
        assert_eq!(back, data);
        w.join().unwrap();
        // After the close record the read fails with ConnectionReset.
        let e = rx.read(&mut buf).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset, "{e}");
        assert_eq!(srv.join().unwrap(), data);
    }

    #[test]
    fn a_ping_is_answered_through_on_ping_and_a_silent_peer_times_out() {
        let key = [9u8; KEY_LEN];
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let (tx, mut rx) = accept(s, &key, &[0; HELLO_LEN]).unwrap();
            let tx = std::sync::Arc::new(std::sync::Mutex::new(tx));
            let t2 = tx.clone();
            rx.on_ping = Some(Box::new(move |echo| t2.lock().unwrap().pong(echo)));
            // The connect ping, then the client's explicit ping: both answered from inside read.
            let mut b = [0u8; 1];
            let n = rx.read(&mut b).unwrap();
            assert_eq!((n, b[0]), (1, 42));
            std::thread::sleep(Duration::from_millis(600)); // silent: the client's dead_after fires
            drop(rx);
            tx.lock().unwrap().shutdown();
        });
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let (mut tx, mut rx, _) = connect(s, &key).unwrap();
        tx.ping(1).unwrap();
        // The pong arrives; it is not data, so a read keeps waiting — and times out without on_idle.
        let mut b = [0u8; 1];
        let e = rx.read(&mut b).unwrap_err();
        assert!(is_timeout(&e), "{e}");
        tx.write_all(&[42]).unwrap();
        let pinged = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let p2 = pinged.clone();
        rx.on_idle = Some(Box::new(move || {
            p2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }));
        rx.dead_after = Some(Duration::from_millis(300));
        let e = rx.read(&mut b).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(pinged.load(std::sync::atomic::Ordering::Relaxed) >= 1, "on_idle ran before the silence was declared dead");
        srv.join().unwrap();
    }
}
