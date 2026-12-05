// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Noise channel of `spark-link` as a duplex frame stream over TCP, both roles.
//!
//! Records are `spark-link` transport messages (`u16` length, AEAD body: kind + data, ≤ 16 KiB).
//! A repl frame travels as `u32` little-endian length + bytes inside `REC_DATA` records, split at
//! record size; `REC_PING`/`REC_PONG` keep the link alive. The two halves of a session are owned by
//! two values, [`Tx`] and [`Rx`], so a writer thread and a reader thread share one TCP stream.
//!
//! The pre-shared key authenticates both ends (a peer without it gets no answer at all); the
//! AEAD counters make any replayed, reordered or altered record fail, which ends the session —
//! the protocol above then reconnects and resumes from STATE.

#[allow(unused_imports)]
use std::prelude::v1::*;
#[allow(unused_imports)]
use std::{format, vec};

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use spark_link::{
    Error, HELLO_LEN, Initiator, KEY_LEN, MAX_DATA, MSG1_LEN, MSG2_LEN, REC_CLOSE, REC_DATA, REC_PING, REC_PONG, RecordBuf, RecvHalf, SendHalf, respond,
};

use crate::frame::MAX_BATCH;

/// Largest frame on the wire (an APPEND with the largest batch, plus headers).
pub const MAX_FRAME: usize = MAX_BATCH + 4096;

fn bad(e: Error) -> io::Error {
    let what = match e {
        Error::Auth => "the repl link failed authentication (wrong key, or the stream was changed)",
        Error::Format => "the repl link is out of step (not a record of this protocol)",
        Error::Exhausted => "the repl link used up its record counter",
    };
    io::Error::new(io::ErrorKind::InvalidData, what)
}

pub fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// 32 bytes from the OS generator.
pub fn random32() -> io::Result<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| io::Error::other(format!("random: {e}")))?;
    Ok(b)
}

/// The sending half: frames and liveness records.
pub struct Tx {
    stream: TcpStream,
    half: SendHalf,
    out: Vec<u8>,
}

impl Tx {
    /// One frame: length-prefixed, in as many records as it takes, one `write_all`.
    pub fn send_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.len() > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "repl frame too large"));
        }
        self.out.clear();
        let mut prefixed = Vec::with_capacity(4 + frame.len());
        prefixed.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        prefixed.extend_from_slice(frame);
        for piece in prefixed.chunks(MAX_DATA) {
            self.half.seal(REC_DATA, piece, &mut self.out).map_err(bad)?;
        }
        self.stream.write_all(&self.out)
    }

    pub fn send_record(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        self.out.clear();
        self.half.seal(kind, data, &mut self.out).map_err(bad)?;
        self.stream.write_all(&self.out)
    }

    pub fn ping(&mut self, seq: u64) -> io::Result<()> {
        self.send_record(REC_PING, &seq.to_le_bytes())
    }

    pub fn pong(&mut self, echo: &[u8; 8]) -> io::Result<()> {
        self.send_record(REC_PONG, echo)
    }

    /// A close record (why: one byte), then the socket.
    pub fn close(&mut self, why: u8) {
        let _ = self.send_record(REC_CLOSE, &[why]);
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }
}

/// What the reading half returns.
#[derive(Debug)]
pub enum Event {
    /// A whole frame (its bytes; decode with [`crate::Frame::decode`]).
    Frame(Vec<u8>),
    /// The peer asks whether we are there: answer with [`Tx::pong`] carrying these bytes.
    Ping([u8; 8]),
    Pong(u64),
    /// The stream's read timeout passed with nothing arriving.
    Idle,
    /// The peer closed on purpose (why: one byte).
    Closed(u8),
}

/// The receiving half.
pub struct Rx {
    stream: TcpStream,
    half: RecvHalf,
    rec: RecordBuf,
    plain: Vec<u8>,
    off: usize,
}

impl Rx {
    /// Blocks until one event. `Ok(Event::Idle)` on the socket's read timeout; `Err` on EOF or a
    /// broken session (the connection is over).
    pub fn recv(&mut self) -> io::Result<Event> {
        loop {
            if let Some(f) = self.take_frame()? {
                return Ok(Event::Frame(f));
            }
            // Gather one record.
            let mut tmp = [0u8; 16384];
            loop {
                let want = self.rec.want();
                if want == 0 {
                    break;
                }
                let n = want.min(tmp.len());
                match self.stream.read(&mut tmp[..n]) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the peer closed the repl link")),
                    Ok(k) => {
                        self.rec.push(&tmp[..k]).map_err(bad)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if is_timeout(&e) => return Ok(Event::Idle),
                    Err(e) => return Err(e),
                }
            }
            let body = self.rec.body().ok_or_else(|| bad(Error::Format))?;
            let (kind, data) = self.half.open(body).map_err(bad)?;
            let ev = match kind {
                REC_DATA => {
                    if self.off == self.plain.len() {
                        self.plain.clear();
                        self.off = 0;
                    }
                    self.plain.extend_from_slice(data);
                    None
                }
                REC_PING => {
                    let mut echo = [0u8; 8];
                    let n = data.len().min(8);
                    echo[..n].copy_from_slice(&data[..n]);
                    Some(Event::Ping(echo))
                }
                REC_PONG => Some(Event::Pong(<[u8; 8]>::try_from(data).map(u64::from_le_bytes).unwrap_or(0))),
                REC_CLOSE => Some(Event::Closed(data.first().copied().unwrap_or(0))),
                _ => None, // a kind from a newer peer: ignored
            };
            self.rec.clear();
            if let Some(ev) = ev {
                return Ok(ev);
            }
        }
    }

    fn take_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        let avail = &self.plain[self.off..];
        if avail.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes(avail[..4].try_into().unwrap()) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "repl frame too large"));
        }
        if avail.len() < 4 + len {
            return Ok(None);
        }
        let f = avail[4..4 + len].to_vec();
        self.off += 4 + len;
        Ok(Some(f))
    }

    pub fn set_read_timeout(&self, t: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(t)
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }
}

fn split(stream: TcpStream, sess: spark_link::Session) -> io::Result<(Tx, Rx)> {
    let (tx, rx) = sess.split();
    let s2 = stream.try_clone()?;
    Ok((Tx { stream, half: tx, out: Vec::new() }, Rx { stream: s2, half: rx, rec: RecordBuf::new(), plain: Vec::new(), off: 0 }))
}

/// The sender's side: handshake as the initiator. Returns the halves and the keeper's hello
/// (its boot id in the first 8 bytes). `stream` should have a read timeout for the handshake.
pub fn connect(mut stream: TcpStream, psk: &[u8; KEY_LEN]) -> io::Result<(Tx, Rx, [u8; HELLO_LEN])> {
    let (init, msg1) = Initiator::new(psk, random32()?).map_err(bad)?;
    stream.write_all(&msg1)?;
    let mut msg2 = [0u8; MSG2_LEN];
    stream.read_exact(&mut msg2).map_err(|e| {
        if is_timeout(&e) || e.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(e.kind(), "the copy keeper did not answer the handshake (wrong link key, or not a keeper)")
        } else {
            e
        }
    })?;
    let (sess, hello) = init.finish(&msg2).map_err(bad)?;
    let (tx, rx) = split(stream, sess)?;
    Ok((tx, rx, hello))
}

/// The keeper's side: handshake as the responder. `hello`: 16 bytes for the sender (boot id first).
/// `Err` on a message 1 not made with our key: say nothing, just drop the socket.
pub fn accept(mut stream: TcpStream, psk: &[u8; KEY_LEN], hello: &[u8; HELLO_LEN]) -> io::Result<(Tx, Rx)> {
    let mut msg1 = [0u8; MSG1_LEN];
    stream.read_exact(&mut msg1)?;
    let (sess, msg2) = respond(psk, &msg1, random32()?, hello).map_err(bad)?;
    stream.write_all(&msg2)?;
    split(stream, sess)
}
