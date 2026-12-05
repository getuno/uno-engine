// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! One TLS session over a byte stream, with rustls's unbuffered API: TLS bytes in from TCP, TLS
//! bytes out to TCP, plaintext in and out. Copied from `edge/core/src/tls.rs` (the edge's server
//! side) with one change: plaintext is encrypted only while less than [`OUT_HIGH`] bytes wait for
//! TCP, so a 16 MiB request body is not held twice. The fetcher uses the client side, the tests
//! the server side.

use alloc::{vec, vec::Vec};
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};

/// Largest TLS record we accept from a peer (16 KiB of plaintext plus the overhead of TLS 1.3).
pub const RECORD_MAX: usize = 16384 + 256;
/// Plaintext per record we send.
const CHUNK: usize = 16384;
/// Encrypt more only while less than this waits in `out`.
pub const OUT_HIGH: usize = 64 * 1024;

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
/// handed to TCP; `plain_in` plaintext received; `plain_out` plaintext waiting to be encrypted.
pub struct Session<C: Proc> {
    pub conn: C,
    inb: Vec<u8>,
    used: usize,
    pub out: Vec<u8>,
    pub plain_in: Vec<u8>,
    pub plain_out: Vec<u8>,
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
            inb: vec![0; RECORD_MAX + 512],
            used: 0,
            out: Vec::new(),
            plain_in: Vec::new(),
            plain_out: Vec::new(),
            close_after: false,
            close_sent: false,
            peer_closed: false,
            handshaken: false,
        }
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
                    if !self.plain_out.is_empty() && self.out.len() < OUT_HIGH {
                        let n = self.plain_out.len().min(CHUNK);
                        let start = self.out.len();
                        self.out.resize(start + n + 64, 0);
                        let r = match w.encrypt(&self.plain_out[..n], &mut self.out[start..]) {
                            Err(EncryptError::InsufficientSize(s)) => {
                                self.out.resize(start + s.required_size, 0);
                                w.encrypt(&self.plain_out[..n], &mut self.out[start..])
                            }
                            r => r,
                        };
                        match r {
                            Ok(m) => {
                                self.out.truncate(start + m);
                                self.plain_out.drain(..n);
                            }
                            Err(_) => {
                                self.out.truncate(start);
                                err = Some(TlsFail::Encode)
                            }
                        }
                    } else if self.close_after && !self.close_sent && self.plain_out.is_empty() {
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
