// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! One TLS 1.3 session over a byte stream, with rustls's unbuffered API: TLS bytes in from TCP,
//! TLS bytes out to TCP, plaintext in and out. Used by the edge for the server side and by the
//! tests for the client side.

use alloc::{collections::VecDeque, vec, vec::Vec};
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};

/// Largest TLS record we accept from a peer (16 KiB of plaintext plus the overhead of TLS 1.3).
pub const RECORD_MAX: usize = 16384 + 256;
/// TLS bytes a session takes from TCP at a time (its `inb`): one [`Session::pump`] adds at most
/// this much plaintext to `plain_in` — what a reader that stops at a bound may hold past it.
pub const IN_BUF: usize = RECORD_MAX + 512;
/// Plaintext per record we send.
const CHUNK: usize = 16384;
/// TLS bytes waiting for TCP past which [`Session::pump`] encrypts no more of `plain_out`: a large
/// answer is not held twice, in plaintext and encrypted (the caller sends `out` and pumps again).
pub const OUT_HIGH: usize = 32 << 10;
/// TLS bytes a session holds for TCP at most of its own: [`OUT_HIGH`] and a record past it.
pub const OUT_KEEP: usize = OUT_HIGH + RECORD_MAX;

/// rustls's two connection types behind one face.
pub trait Proc {
    type Data;
    fn process<'c, 'i>(&'c mut self, incoming: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data>;
}
impl Proc for UnbufferedServerConnection {
    type Data = ServerConnectionData;
    fn process<'c, 'i>(&'c mut self, incoming: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(incoming)
    }
}
impl Proc for UnbufferedClientConnection {
    type Data = ClientConnectionData;
    fn process<'c, 'i>(&'c mut self, incoming: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data> {
        self.process_tls_records(incoming)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TlsFail {
    Protocol(rustls::Error),
    Encode,
    Unexpected,
}

/// The buffers of one session. `inb` holds TLS bytes not yet processed; `out` TLS bytes not yet
/// handed to TCP; `plain_in` plaintext received; `plain_out` plaintext waiting to be encrypted,
/// and after it the bodies handed over ([`Session::send_plain`]), each encrypted from where it is
/// and freed once it is.
pub struct Session<C: Proc> {
    pub conn: C,
    inb: Vec<u8>,
    used: usize,
    pub out: Vec<u8>,
    pub plain_in: Vec<u8>,
    pub plain_out: Vec<u8>,
    /// after `plain_out`: bodies as they were handed over (a whole answer, or the parts of one
    /// as they come), the first sent from `tail_at` on — not copied, not moved as they go;
    /// `tail_len`: their bytes not yet encrypted
    tail: VecDeque<Vec<u8>>,
    tail_at: usize,
    tail_len: usize,
    /// Send close_notify once `plain_out` is empty.
    pub close_after: bool,
    pub close_sent: bool,
    pub peer_closed: bool,
    pub handshaken: bool,
}

impl<C: Proc> Session<C> {
    pub fn new(conn: C) -> Self {
        Session {
            conn,
            inb: vec![0; IN_BUF],
            used: 0,
            out: Vec::new(),
            plain_in: Vec::new(),
            plain_out: Vec::new(),
            tail: VecDeque::new(),
            tail_at: 0,
            tail_len: 0,
            close_after: false,
            close_sent: false,
            peer_closed: false,
            handshaken: false,
        }
    }

    /// Plaintext to send: `head`, then `body` — which is kept as it is, not copied. Everything to
    /// send goes this way (or into an empty `plain_out`); a body given in pieces (an answer that
    /// comes in parts) is `send_plain(Vec::new(), piece)` piece by piece.
    pub fn send_plain(&mut self, head: Vec<u8>, body: Vec<u8>) {
        if !self.tail.is_empty() {
            // bodies still going: after them, in order
            self.push_tail(head);
        } else if self.plain_out.is_empty() {
            self.plain_out = head;
        } else {
            self.plain_out.extend_from_slice(&head);
        }
        self.push_tail(body);
    }

    fn push_tail(&mut self, b: Vec<u8>) {
        if !b.is_empty() {
            self.tail_len += b.len();
            self.tail.push_back(b);
        }
    }

    /// Plaintext not yet encrypted.
    pub fn plain_len(&self) -> usize {
        self.plain_out.len() + self.tail_len
    }

    /// Bytes the answers not yet written hold: `plain_out`'s, every body in full (capacity) until
    /// the last of it is encrypted — the front of one being sent, and what a part's own head took
    /// of it, are still there — and TLS bytes waiting for TCP past what [`Session::pump`] keeps
    /// ahead of it ([`OUT_KEEP`]: TLS bytes given back by TCP, `Edge`'s send buffers).
    pub fn answer_held(&self) -> usize {
        self.plain_out.len() + self.tail.iter().map(|b| b.capacity()).sum::<usize>() + self.out.len().saturating_sub(OUT_KEEP)
    }

    /// Bytes this session holds for plaintext either way (capacity).
    pub fn plain_held(&self) -> usize {
        self.plain_in.capacity() + self.plain_out.capacity() + self.tail.iter().map(|b| b.capacity()).sum::<usize>()
    }

    /// Room for TLS bytes from TCP.
    pub fn room(&mut self) -> &mut [u8] {
        &mut self.inb[self.used..]
    }
    pub fn filled(&mut self, n: usize) {
        self.used = (self.used + n).min(self.inb.len());
    }

    /// Runs rustls until it needs more bytes from the peer (or has nothing more to send).
    pub fn pump(&mut self) -> Result<(), TlsFail> {
        for _ in 0..1024 {
            let used = self.used;
            let UnbufferedStatus { mut discard, state } = self.conn.process(&mut self.inb[..used]);
            let mut wait = false;
            let mut err = None;
            match state {
                Err(e) => err = Some(TlsFail::Protocol(e)),
                Ok(ConnectionState::EncodeTlsData(mut e)) => {
                    let start = self.out.len();
                    self.out.resize(start + 4096, 0);
                    let r = match e.encode(&mut self.out[start..]) {
                        Err(EncodeError::InsufficientSize(s)) => {
                            self.out.resize(start + s.required_size, 0);
                            e.encode(&mut self.out[start..])
                        }
                        r => r,
                    };
                    match r {
                        Ok(n) => self.out.truncate(start + n),
                        Err(_) => {
                            self.out.truncate(start);
                            err = Some(TlsFail::Encode)
                        }
                    }
                }
                Ok(ConnectionState::TransmitTlsData(t)) => t.done(),
                Ok(ConnectionState::BlockedHandshake) => wait = true,
                Ok(ConnectionState::ReadTraffic(mut r)) => {
                    self.handshaken = true;
                    while let Some(rec) = r.next_record() {
                        match rec {
                            Ok(rec) => {
                                discard += rec.discard;
                                self.plain_in.extend_from_slice(rec.payload);
                            }
                            Err(e) => {
                                err = Some(TlsFail::Protocol(e));
                                break;
                            }
                        }
                    }
                }
                Ok(ConnectionState::WriteTraffic(mut w)) => {
                    self.handshaken = true;
                    let pending = self.plain_out.len() + self.tail_len;
                    if pending > 0 && self.out.len() >= OUT_HIGH {
                        wait = true;
                    } else if pending > 0 {
                        let from_tail = self.plain_out.is_empty();
                        let src = if from_tail { &self.tail[0][self.tail_at..] } else { &self.plain_out[..] };
                        let n = src.len().min(CHUNK);
                        let start = self.out.len();
                        self.out.resize(start + n + 64, 0);
                        let r = match w.encrypt(&src[..n], &mut self.out[start..]) {
                            Err(EncryptError::InsufficientSize(s)) => {
                                self.out.resize(start + s.required_size, 0);
                                w.encrypt(&src[..n], &mut self.out[start..])
                            }
                            r => r,
                        };
                        match r {
                            Ok(m) => {
                                self.out.truncate(start + m);
                                if !from_tail {
                                    self.plain_out.drain(..n);
                                } else {
                                    self.tail_at += n;
                                    self.tail_len -= n;
                                    if self.tail_at == self.tail[0].len() {
                                        self.tail.pop_front();
                                        self.tail_at = 0;
                                    }
                                }
                            }
                            Err(_) => {
                                self.out.truncate(start);
                                err = Some(TlsFail::Encode)
                            }
                        }
                    } else if self.close_after && !self.close_sent {
                        let start = self.out.len();
                        self.out.resize(start + 64, 0);
                        match w.queue_close_notify(&mut self.out[start..]) {
                            Ok(m) => {
                                self.out.truncate(start + m);
                                self.close_sent = true;
                            }
                            Err(_) => {
                                self.out.truncate(start);
                                err = Some(TlsFail::Encode)
                            }
                        }
                        wait = true;
                    } else {
                        wait = true;
                    }
                }
                Ok(ConnectionState::PeerClosed) | Ok(ConnectionState::Closed) => {
                    self.peer_closed = true;
                    wait = true;
                }
                Ok(_) => err = Some(TlsFail::Unexpected),
            }
            if discard > 0 {
                self.inb.copy_within(discard..self.used, 0);
                self.used -= discard;
            }
            if let Some(e) = err {
                return Err(e);
            }
            if wait {
                return Ok(());
            }
        }
        Err(TlsFail::Unexpected)
    }
}
