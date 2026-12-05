// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! TLS 1.3 in `no_std` for a seL4 PD: the spike of docs/GAPS_SEL4_1109.md (C2, C4).
//!
//! rustls does the protocol; the cryptography is ours to choose — here pure Rust (RustCrypto),
//! no C, no OS: X25519, ChaCha20-Poly1305, SHA-256, ECDSA P-256. Randomness comes from the CPU
//! (RDRAND); time from whoever calls (the node's clock is a gap of its own, D5). The connection
//! API is rustls's unbuffered one: bytes in, bytes out, no `std::io` — what a PD with a TCP
//! stack of its own needs.
//!
//! [`selftest`] makes `n` handshakes between a client and a server in memory and sends a request
//! and an answer through each, with the cycles it took (rdtsc) — the figure to compare on the
//! node against Linux.

#![no_std]
extern crate alloc;

mod provider;
pub mod rng;

use alloc::{sync::Arc, vec, vec::Vec};
use core::time::Duration;
use pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::client::UnbufferedClientConnection;
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, UnbufferedStatus};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

pub use provider::provider;

/// TEST ONLY: a CA, a server certificate for `x.spark.test` and its key, made for this spike.
/// Never a real key.
const TEST_CA: &[u8] = include_bytes!("testcert/ca.der");
const TEST_EE: &[u8] = include_bytes!("testcert/ee.der");
const TEST_EE_KEY: &[u8] = include_bytes!("testcert/ee.key.pk8.der");

/// The time the caller gives (seconds since 1970).
#[derive(Debug)]
struct Clock(u64);

impl rustls::time_provider::TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

/// What [`selftest`] measured.
#[derive(Debug, Clone, Copy, Default)]
pub struct Report {
    pub handshakes: u32,
    /// TSC cycles of all the handshakes with their request and answer, client and server together.
    pub cycles: u64,
    /// Bytes both sides sent in the first handshake (for a sanity check).
    pub first_bytes: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Fail {
    Config,
    Handshake,
    Tls(rustls::Error),
    Stuck,
    Data,
}

pub fn server_config(now_s: u64) -> Result<Arc<ServerConfig>, Fail> {
    let cfg = ServerConfig::builder_with_details(Arc::new(provider()), Arc::new(Clock(now_s)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Fail::Config)?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(TEST_EE.to_vec())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_EE_KEY.to_vec())))
        .map_err(|_| Fail::Config)?;
    Ok(Arc::new(cfg))
}

pub fn client_config(now_s: u64) -> Result<Arc<ClientConfig>, Fail> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(TEST_CA.to_vec())).map_err(|_| Fail::Config)?;
    let cfg = ClientConfig::builder_with_details(Arc::new(provider()), Arc::new(Clock(now_s)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Fail::Config)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// One side of a connection in memory: its TLS bytes in and out, the plaintext it got.
struct Side {
    incoming: Vec<u8>,
    used: usize,
    outgoing: Vec<u8>,
    out_len: usize,
    got: Vec<u8>,
    to_send: Option<&'static [u8]>,
    sent: bool,
}

impl Side {
    fn new(to_send: Option<&'static [u8]>) -> Side {
        Side { incoming: vec![0; 32 << 10], used: 0, outgoing: vec![0; 32 << 10], out_len: 0, got: Vec::new(), to_send, sent: false }
    }
}

/// Advances one side (`$conn` with its `$side`) until it needs bytes from the other.
macro_rules! drive {
    ($conn:expr, $side:expr) => {{
        let side: &mut Side = &mut $side;
        let mut out: Result<(), Fail> = Ok(());
        loop {
            let used = side.used;
            let UnbufferedStatus { mut discard, state } = $conn.process_tls_records(&mut side.incoming[..used]);
            let mut wait = false;
            match state {
                Err(e) => out = Err(Fail::Tls(e)),
                Ok(ConnectionState::EncodeTlsData(mut e)) => match e.encode(&mut side.outgoing[side.out_len..]) {
                    Ok(n) => side.out_len += n,
                    Err(_) => out = Err(Fail::Handshake),
                },
                Ok(ConnectionState::TransmitTlsData(t)) => t.done(),
                Ok(ConnectionState::BlockedHandshake) => wait = true,
                Ok(ConnectionState::ReadTraffic(mut r)) => {
                    while let Some(rec) = r.next_record() {
                        match rec {
                            Ok(rec) => {
                                discard += rec.discard;
                                side.got.extend_from_slice(rec.payload);
                            }
                            Err(_) => {
                                out = Err(Fail::Data);
                                break;
                            }
                        }
                    }
                }
                Ok(ConnectionState::WriteTraffic(mut w)) => match side.to_send.filter(|_| !side.sent) {
                    Some(data) => match w.encrypt(data, &mut side.outgoing[side.out_len..]) {
                        Ok(n) => {
                            side.out_len += n;
                            side.sent = true;
                        }
                        Err(_) => out = Err(Fail::Data),
                    },
                    None => wait = true,
                },
                Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => wait = true,
                Ok(_) => out = Err(Fail::Handshake),
            }
            if discard > 0 {
                side.incoming.copy_within(discard..side.used, 0);
                side.used -= discard;
            }
            if out.is_err() || wait {
                break;
            }
        }
        out
    }};
}

/// Moves what `from` sent into `to`'s input.
fn wire(from: &mut Side, to: &mut Side) -> usize {
    let n = from.out_len;
    to.incoming[to.used..to.used + n].copy_from_slice(&from.outgoing[..n]);
    to.used += n;
    from.out_len = 0;
    n
}

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: x.spark.test\r\n\r\n";
const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";

/// One TLS 1.3 handshake in memory, a request from the client and the answer of the server;
/// the bytes that went over the "wire".
pub fn one(server: &Arc<ServerConfig>, client: &Arc<ClientConfig>) -> Result<usize, Fail> {
    one_to(server, client, "x.spark.test")
}

fn one_to(server: &Arc<ServerConfig>, client: &Arc<ClientConfig>, host: &'static str) -> Result<usize, Fail> {
    let mut s = UnbufferedServerConnection::new(server.clone()).map_err(|_| Fail::Config)?;
    let name = ServerName::try_from(host).map_err(|_| Fail::Config)?;
    let mut c = UnbufferedClientConnection::new(client.clone(), name).map_err(|_| Fail::Config)?;
    let (mut cs, mut ss) = (Side::new(Some(REQUEST)), Side::new(None));
    let mut bytes = 0;
    for _ in 0..64 {
        drive!(c, cs)?;
        bytes += wire(&mut cs, &mut ss);
        if ss.got == REQUEST && ss.to_send.is_none() {
            ss.to_send = Some(ANSWER);
        }
        drive!(s, ss)?;
        bytes += wire(&mut ss, &mut cs);
        if cs.got == ANSWER {
            return Ok(bytes);
        }
    }
    Err(Fail::Stuck)
}

/// `n` handshakes with a request and an answer each, at `now_s` (seconds since 1970, within the
/// test certificate's validity: 2026…2126).
pub fn selftest(n: u32, now_s: u64) -> Result<Report, Fail> {
    let (server, client) = (server_config(now_s)?, client_config(now_s)?);
    let first_bytes = one(&server, &client)?;
    let t0 = rng::cycles();
    for _ in 0..n {
        one(&server, &client)?;
    }
    Ok(Report { handshakes: n, cycles: rng::cycles().wrapping_sub(t0), first_bytes })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    const NOW: u64 = 1_800_000_000; // 2027-01, after the test certificate was made (09.11.2026)

    #[test]
    fn a_handshake_carries_a_request_and_its_answer() {
        let r = selftest(20, NOW).unwrap();
        assert!(r.first_bytes > 500 && r.first_bytes < 4000, "{r:?}");
        std::println!("{r:?}, {} kcycles a handshake", r.cycles / 20 / 1000);
    }

    #[test]
    fn a_wrong_time_or_name_is_refused() {
        // Before the certificate was made: the client refuses the server.
        let (s, c) = (server_config(NOW).unwrap(), client_config(1_000_000_000).unwrap());
        assert!(matches!(one(&s, &c), Err(Fail::Tls(rustls::Error::InvalidCertificate(_)))), "{:?}", one(&s, &c));
        // Another name than the certificate's: refused too.
        let (s, c) = (server_config(NOW).unwrap(), client_config(NOW).unwrap());
        assert!(matches!(one_to(&s, &c, "y.other.test"), Err(Fail::Tls(rustls::Error::InvalidCertificate(_)))), "{:?}", one_to(&s, &c, "y.other.test"));
        assert!(one_to(&s, &c, "a.spark.test").is_ok(), "the wildcard covers a.spark.test");
    }

    #[test]
    fn randomness_comes_and_differs() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        rng::fill(&mut a).unwrap();
        rng::fill(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0; 32]);
    }
}
