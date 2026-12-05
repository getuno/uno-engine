// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The gateway ↔ cell system channel over TCP (docs/NET_PHASE2.md §5).
//!
//! Nothing here is our own design: the handshake is the Noise Protocol Framework (revision 34)
//! pattern `NNpsk0` with X25519, ChaCha20-Poly1305 and SHA-256 —
//! `Noise_NNpsk0_25519_ChaChaPoly_SHA256` — and the records after it are Noise transport messages
//! behind a 2-byte length. The primitives come from RustCrypto and `x25519-dalek`; the tests run the
//! handshake and the transport against `snow`, an independent implementation, in both roles.
//!
//! ```text
//!   gateway (initiator)                                cell system (responder)
//!   -> psk, e        e.pub (32) | AEAD(hello1, 16) (32)            64 bytes
//!   <- e, ee         e.pub (32) | AEAD(hello2, 16) (32)            64 bytes
//!   then records, each way:   u16 length (big endian) | AEAD(kind (1) | data)
//! ```
//!
//! What the pattern gives, with one 32-byte pre-shared key (PSK) on both sides:
//! * mutual authentication: the PSK is mixed in before the first byte, so message 1 from a peer
//!   without it fails its AEAD check — the responder answers nothing at all; message 2 proves the
//!   responder holds the key; the initiator's first record proves it holds the session keys (a
//!   replayed message 1 gets one message 2 and can go no further);
//! * fresh keys per session from the ephemeral Diffie-Hellman: a recorded session neither decrypts
//!   later with the PSK alone (forward secrecy) nor replays (the responder's ephemeral differs);
//! * integrity, order and confidentiality of the records: one key and one counter nonce per
//!   direction; any change, drop, insertion or reordering fails authentication and ends the session.
//!
//! The ephemeral secrets are supplied by the caller (the gateway has the OS generator, the broker PD
//! its own): this crate takes no randomness itself and never panics on input from the network.
//!
//! The control channel (docs/CONTROL_CHANNEL.md) builds on the same records: [`kk`] is the
//! handshake with a static key pair on each side in place of the one shared key
//! (`Noise_KK_25519_ChaChaPoly_SHA256`), [`accept`] the listener that answers either handshake
//! while gateways with the shared key are still about, and [`mux`] many exchanges at once over one
//! session — streams with credit, small exchanges ahead of bulk.
#![no_std]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

use alloc::vec::Vec;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const PROTOCOL: &[u8] = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256";
/// Bound into the handshake hash: both sides must mean the same use of the pattern.
pub const PROLOGUE: &[u8] = b"uno-spark-link/1";
pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
/// Handshake payloads are fixed: message 1 carries [`HELLO_MAGIC`] + 8 reserved bytes, message 2 the
/// responder's 8-byte boot id + 8 reserved bytes.
pub const HELLO_LEN: usize = 16;
pub const HELLO_MAGIC: [u8; 8] = *b"SPRKLNK1";
pub const MSG1_LEN: usize = 32 + HELLO_LEN + TAG_LEN;
/// Not longer than message 1: the responder never sends more than it was sent.
pub const MSG2_LEN: usize = 32 + HELLO_LEN + TAG_LEN;
/// Largest record plaintext: the kind byte and up to `MAX_DATA` bytes.
pub const MAX_PLAIN: usize = 16384;
pub const MAX_DATA: usize = MAX_PLAIN - 1;
/// Largest record body (what follows the 2-byte length).
pub const MAX_RECORD: usize = MAX_PLAIN + TAG_LEN;
/// Smallest record body: a kind byte and the tag.
pub const MIN_RECORD: usize = 1 + TAG_LEN;

/// Record kinds.
pub const REC_DATA: u8 = 0;
/// "Are you there?" — answered with [`REC_PONG`] carrying the ping's data back (its first 8 bytes).
/// Also the initiator's first record.
pub const REC_PING: u8 = 1;
pub const REC_PONG: u8 = 2;
/// The responder's last record before it closes a session on purpose; one byte of data says why.
pub const REC_CLOSE: u8 = 3;
/// [`REC_CLOSE`]: a newer authenticated session took the link (the cell system serves one gateway).
pub const CLOSE_DISPLACED: u8 = 1;
/// One frame of the stream multiplexer ([`mux`], docs/CONTROL_CHANNEL.md §5). Only in a session whose
/// two hellos agreed on [`FEAT_MUX`]; a peer that never offered it is never sent one.
pub const REC_MUX: u8 = 4;

/// Byte of a hello (both messages, both handshakes) that says what the sender can do beyond the
/// plain frame stream: message 1 offers, message 2 answers with the subset it takes. Peers from
/// before the control channel send and expect 0 there.
pub const HELLO_FEATURES: usize = 8;
/// [`HELLO_FEATURES`]: records of kind [`REC_MUX`] instead of [`REC_DATA`] — many exchanges at once.
pub const FEAT_MUX: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Authentication failed: wrong key, or the bytes were changed, replayed or reordered.
    Auth,
    /// A length or a field that the protocol does not allow.
    Format,
    /// The record counter is used up (2^64 records).
    Exhausted,
}

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes a key of any length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Noise HKDF with two or three outputs (section 4.3).
fn hkdf(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut temp = hmac(ck, &[ikm]);
    let o1 = hmac(&temp, &[&[1]]);
    let o2 = hmac(&temp, &[&o1, &[2]]);
    let o3 = hmac(&temp, &[&o2, &[3]]);
    temp.zeroize();
    (o1, o2, o3)
}

fn nonce(n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_le_bytes());
    b.into()
}

/// Encrypt `buf` in place; returns the tag.
fn aead_seal(k: &[u8; 32], n: u64, ad: &[u8], buf: &mut [u8]) -> Result<[u8; TAG_LEN], Error> {
    let c = ChaCha20Poly1305::new(Key::from_slice(k));
    let tag = c.encrypt_in_place_detached(&nonce(n), ad, buf).map_err(|_| Error::Format)?;
    Ok(tag.into())
}

/// Decrypt `buf` in place if `tag` verifies; on failure `buf` is left as it was.
fn aead_open(k: &[u8; 32], n: u64, ad: &[u8], buf: &mut [u8], tag: &[u8]) -> Result<(), Error> {
    if tag.len() != TAG_LEN {
        return Err(Error::Format);
    }
    let c = ChaCha20Poly1305::new(Key::from_slice(k));
    c.decrypt_in_place_detached(&nonce(n), ad, buf, Tag::from_slice(tag)).map_err(|_| Error::Auth)
}

/// Noise SymmetricState + CipherState for the handshake (section 5.2), specialised to SHA-256.
struct Symmetric {
    ck: [u8; 32],
    h: [u8; 32],
    k: [u8; 32],
    n: u64,
}

impl Drop for Symmetric {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.k.zeroize();
    }
}

impl Symmetric {
    fn new() -> Symmetric {
        Symmetric::with(PROTOCOL, PROLOGUE)
    }
    /// Noise section 5.2, `InitializeSymmetric`: a protocol name of at most the hash's length is
    /// used as it is, padded with zeros; a longer one is hashed. `ck = h`; then the prologue.
    fn with(protocol: &[u8], prologue: &[u8]) -> Symmetric {
        let mut h = [0u8; 32];
        if protocol.len() <= h.len() {
            h[..protocol.len()].copy_from_slice(protocol);
        } else {
            h = Sha256::digest(protocol).into();
        }
        let mut s = Symmetric { ck: h, h, k: [0; 32], n: 0 };
        s.mix_hash(prologue);
        s
    }
    fn mix_hash(&mut self, data: &[u8]) {
        let mut d = Sha256::new();
        d.update(self.h);
        d.update(data);
        self.h = d.finalize().into();
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k, _) = hkdf(&self.ck, ikm);
        self.ck = ck;
        self.k = k;
        self.n = 0;
    }
    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (ck, th, k) = hkdf(&self.ck, ikm);
        self.ck = ck;
        self.mix_hash(&th);
        self.k = k;
        self.n = 0;
    }
    /// `out` = ciphertext of `plain` followed by the tag (`plain.len() + TAG_LEN` bytes).
    fn encrypt_and_hash(&mut self, plain: &[u8], out: &mut [u8]) -> Result<(), Error> {
        if out.len() != plain.len() + TAG_LEN {
            return Err(Error::Format);
        }
        let (ct, tag) = out.split_at_mut(plain.len());
        ct.copy_from_slice(plain);
        tag.copy_from_slice(&aead_seal(&self.k, self.n, &self.h, ct)?);
        self.n += 1;
        self.mix_hash(out);
        Ok(())
    }
    /// `out` = plaintext of `ct` (ciphertext followed by the tag).
    fn decrypt_and_hash(&mut self, ct: &[u8], out: &mut [u8]) -> Result<(), Error> {
        if ct.len() != out.len() + TAG_LEN {
            return Err(Error::Format);
        }
        let (body, tag) = ct.split_at(out.len());
        out.copy_from_slice(body);
        if let Err(e) = aead_open(&self.k, self.n, &self.h, out, tag) {
            out.zeroize();
            return Err(e);
        }
        self.n += 1;
        self.mix_hash(ct);
        Ok(())
    }
    /// Transport keys: (initiator → responder, responder → initiator).
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let (k1, k2, _) = hkdf(&self.ck, &[]);
        (k1, k2)
    }
}

fn dh(secret: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], Error> {
    let out = x25519_dalek::x25519(*secret, *public);
    // An all-zero result means the peer sent a low-order point: refuse (RFC 7748 §6.1).
    if bool::from(out.ct_eq(&[0u8; 32])) {
        return Err(Error::Auth);
    }
    Ok(out)
}

fn public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES)
}

/// The gateway's side of the handshake.
pub struct Initiator {
    s: Symmetric,
    e: [u8; 32],
}

impl Drop for Initiator {
    fn drop(&mut self) {
        self.e.zeroize();
    }
}

impl Initiator {
    /// `ephemeral`: 32 fresh random bytes, used for this handshake only. Returns message 1.
    pub fn new(psk: &[u8; KEY_LEN], ephemeral: [u8; 32]) -> Result<(Initiator, [u8; MSG1_LEN]), Error> {
        Initiator::with_features(psk, ephemeral, 0)
    }

    /// As [`Initiator::new`], offering `features` ([`HELLO_FEATURES`]): what the responder took of
    /// them is in the same byte of its hello. A responder from before the control channel ignores
    /// the offer and answers 0.
    pub fn with_features(psk: &[u8; KEY_LEN], ephemeral: [u8; 32], features: u8) -> Result<(Initiator, [u8; MSG1_LEN]), Error> {
        let mut s = Symmetric::new();
        let mut msg = [0u8; MSG1_LEN];
        // -> psk, e
        s.mix_key_and_hash(psk);
        let e_pub = public(&ephemeral);
        s.mix_hash(&e_pub);
        s.mix_key(&e_pub);
        msg[..32].copy_from_slice(&e_pub);
        let mut hello = [0u8; HELLO_LEN];
        hello[..8].copy_from_slice(&HELLO_MAGIC);
        hello[HELLO_FEATURES] = features;
        s.encrypt_and_hash(&hello, &mut msg[32..])?;
        Ok((Initiator { s, e: ephemeral }, msg))
    }

    /// Message 2 from the responder: the session, and the responder's hello (its boot id first).
    pub fn finish(mut self, msg2: &[u8; MSG2_LEN]) -> Result<(Session, [u8; HELLO_LEN]), Error> {
        // <- e, ee
        let mut re = [0u8; 32];
        re.copy_from_slice(&msg2[..32]);
        self.s.mix_hash(&re);
        self.s.mix_key(&re);
        let mut shared = dh(&self.e, &re)?;
        self.s.mix_key(&shared);
        shared.zeroize();
        let mut hello = [0u8; HELLO_LEN];
        self.s.decrypt_and_hash(&msg2[32..], &mut hello)?;
        let (i2r, r2i) = self.s.split();
        Ok((Session { tx_k: i2r, tx_n: 0, rx_k: r2i, rx_n: 0 }, hello))
    }
}

/// The cell system's side of the handshake: one call.
///
/// `Err` means "say nothing": message 1 was not made with our key (or is not this protocol).
/// `ephemeral`: 32 fresh random bytes; `hello`: goes to the initiator inside message 2.
pub fn respond(
    psk: &[u8; KEY_LEN],
    msg1: &[u8; MSG1_LEN],
    ephemeral: [u8; 32],
    hello: &[u8; HELLO_LEN],
) -> Result<(Session, [u8; MSG2_LEN]), Error> {
    respond_with(psk, msg1, ephemeral, |_| *hello)
}

/// As [`respond`], with the answer made from the initiator's hello: `hello` gets message 1's 16
/// bytes (authenticated: [`HELLO_MAGIC`], then what the initiator offers) and returns ours.
pub fn respond_with(
    psk: &[u8; KEY_LEN],
    msg1: &[u8; MSG1_LEN],
    ephemeral: [u8; 32],
    hello: impl FnOnce(&[u8; HELLO_LEN]) -> [u8; HELLO_LEN],
) -> Result<(Session, [u8; MSG2_LEN]), Error> {
    let mut e = ephemeral;
    let r = respond_inner(psk, msg1, &e, hello);
    e.zeroize();
    r
}

fn respond_inner(
    psk: &[u8; KEY_LEN],
    msg1: &[u8; MSG1_LEN],
    e: &[u8; 32],
    hello: impl FnOnce(&[u8; HELLO_LEN]) -> [u8; HELLO_LEN],
) -> Result<(Session, [u8; MSG2_LEN]), Error> {
    let mut s = Symmetric::new();
    // -> psk, e
    s.mix_key_and_hash(psk);
    let mut re = [0u8; 32];
    re.copy_from_slice(&msg1[..32]);
    s.mix_hash(&re);
    s.mix_key(&re);
    let mut hello1 = [0u8; HELLO_LEN];
    s.decrypt_and_hash(&msg1[32..], &mut hello1)?;
    if hello1[..8] != HELLO_MAGIC {
        return Err(Error::Format);
    }
    let hello = hello(&hello1);
    // <- e, ee
    let mut msg = [0u8; MSG2_LEN];
    let e_pub = public(e);
    s.mix_hash(&e_pub);
    s.mix_key(&e_pub);
    let mut shared = dh(e, &re)?;
    s.mix_key(&shared);
    shared.zeroize();
    msg[..32].copy_from_slice(&e_pub);
    s.encrypt_and_hash(&hello, &mut msg[32..])?;
    let (i2r, r2i) = s.split();
    Ok((Session { tx_k: r2i, tx_n: 0, rx_k: i2r, rx_n: 0 }, msg))
}

/// An established channel: seals records to the peer, opens records from it.
pub struct Session {
    tx_k: [u8; 32],
    tx_n: u64,
    rx_k: [u8; 32],
    rx_n: u64,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.tx_k.zeroize();
        self.rx_k.zeroize();
    }
}

impl Session {
    /// Append one record — `u16` length, ciphertext, tag — carrying `kind` and `data`
    /// (at most [`MAX_DATA`] bytes) to `out`.
    pub fn seal(&mut self, kind: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if data.len() > MAX_DATA {
            return Err(Error::Format);
        }
        if self.tx_n == u64::MAX {
            return Err(Error::Exhausted);
        }
        let body = 1 + data.len() + TAG_LEN;
        let start = out.len();
        out.extend_from_slice(&(body as u16).to_be_bytes());
        out.push(kind);
        out.extend_from_slice(data);
        let tag = aead_seal(&self.tx_k, self.tx_n, &[], &mut out[start + 2..])?;
        out.extend_from_slice(&tag);
        self.tx_n += 1;
        Ok(())
    }

    /// Open a record body (the bytes after its length prefix) in place: its kind and data. After an
    /// error the session is over — nothing more may be accepted from this peer.
    pub fn open<'a>(&mut self, body: &'a mut [u8]) -> Result<(u8, &'a [u8]), Error> {
        if body.len() < MIN_RECORD || body.len() > MAX_RECORD {
            return Err(Error::Format);
        }
        if self.rx_n == u64::MAX {
            return Err(Error::Exhausted);
        }
        let (ct, tag) = body.split_at_mut(body.len() - TAG_LEN);
        aead_open(&self.rx_k, self.rx_n, &[], ct, tag)?;
        self.rx_n += 1;
        let plain: &'a [u8] = ct;
        let (kind, data) = plain.split_first().ok_or(Error::Format)?;
        Ok((*kind, data))
    }

    /// The two directions as separate values, so that one thread can seal while another opens
    /// (each direction has its own key and counter; they never touch). Used by `uno-repl`, whose
    /// sender writes appends while a reader waits for acknowledgements.
    pub fn split(mut self) -> (SendHalf, RecvHalf) {
        let tx = SendHalf { k: self.tx_k, n: self.tx_n };
        let rx = RecvHalf { k: self.rx_k, n: self.rx_n };
        // The halves own the keys now; the session's drop would zero them, so zero our copies only.
        self.tx_k.zeroize();
        self.rx_k.zeroize();
        (tx, rx)
    }
}

/// The sealing direction of a [`Session`] (see [`Session::split`]).
pub struct SendHalf {
    k: [u8; 32],
    n: u64,
}

impl Drop for SendHalf {
    fn drop(&mut self) {
        self.k.zeroize();
    }
}

impl SendHalf {
    /// As [`Session::seal`].
    pub fn seal(&mut self, kind: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if data.len() > MAX_DATA {
            return Err(Error::Format);
        }
        if self.n == u64::MAX {
            return Err(Error::Exhausted);
        }
        let body = 1 + data.len() + TAG_LEN;
        let start = out.len();
        out.extend_from_slice(&(body as u16).to_be_bytes());
        out.push(kind);
        out.extend_from_slice(data);
        let tag = aead_seal(&self.k, self.n, &[], &mut out[start + 2..])?;
        out.extend_from_slice(&tag);
        self.n += 1;
        Ok(())
    }
}

/// The opening direction of a [`Session`] (see [`Session::split`]).
pub struct RecvHalf {
    k: [u8; 32],
    n: u64,
}

impl Drop for RecvHalf {
    fn drop(&mut self) {
        self.k.zeroize();
    }
}

impl RecvHalf {
    /// As [`Session::open`].
    pub fn open<'a>(&mut self, body: &'a mut [u8]) -> Result<(u8, &'a [u8]), Error> {
        if body.len() < MIN_RECORD || body.len() > MAX_RECORD {
            return Err(Error::Format);
        }
        if self.n == u64::MAX {
            return Err(Error::Exhausted);
        }
        let (ct, tag) = body.split_at_mut(body.len() - TAG_LEN);
        aead_open(&self.k, self.n, &[], ct, tag)?;
        self.n += 1;
        let plain: &'a [u8] = ct;
        let (kind, data) = plain.split_first().ok_or(Error::Format)?;
        Ok((*kind, data))
    }
}

/// Gathers one record at a time from a byte stream.
pub struct RecordBuf {
    buf: Vec<u8>,
}

impl Default for RecordBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl RecordBuf {
    pub fn new() -> RecordBuf {
        RecordBuf { buf: Vec::new() }
    }

    fn total(&self) -> Option<usize> {
        (self.buf.len() >= 2).then(|| 2 + u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize)
    }

    /// How many more bytes the record being gathered needs (0: it is complete). Never hand
    /// [`RecordBuf::push`] more than this.
    pub fn want(&self) -> usize {
        match self.total() {
            None => 2 - self.buf.len(),
            Some(t) => t.saturating_sub(self.buf.len()),
        }
    }

    /// Take up to [`RecordBuf::want`] bytes from the front of `data`; returns how many were taken.
    /// `Err`: the length prefix is not a record's — the stream cannot be trusted any further.
    pub fn push(&mut self, data: &[u8]) -> Result<usize, Error> {
        let mut used = 0;
        if self.buf.len() < 2 {
            let n = (2 - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            used = n;
            if let Some(t) = self.total() {
                if !(2 + MIN_RECORD..=2 + MAX_RECORD).contains(&t) {
                    self.buf.clear();
                    return Err(Error::Format);
                }
                self.buf.reserve_exact(t - 2);
            }
        }
        if let Some(t) = self.total() {
            let n = (t - self.buf.len()).min(data.len() - used);
            self.buf.extend_from_slice(&data[used..used + n]);
            used += n;
        }
        Ok(used)
    }

    /// The complete record's body, for [`Session::open`]; call [`RecordBuf::clear`] afterwards.
    pub fn body(&mut self) -> Option<&mut [u8]> {
        match self.total() {
            Some(t) if self.buf.len() == t => Some(&mut self.buf[2..]),
            _ => None,
        }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }
}

/// An ephemeral secret from a platform's raw random bytes: `HMAC-SHA256(psk, label | raw)`. Where the
/// generator is good this changes nothing; where it is weak (an emulated CPU without RDRAND) the
/// result is still unpredictable to anyone without the key. The label keeps this use of the key
/// apart from the handshake's.
pub fn mix_ephemeral(psk: &[u8; KEY_LEN], raw: &[u8; 32]) -> [u8; 32] {
    hmac(psk, &[b"uno-spark-link ephemeral\0", raw])
}

/// The key file: 64 hexadecimal digits (whitespace around them allowed).
pub fn parse_key(text: &str) -> Option<[u8; KEY_LEN]> {
    let t = text.trim().as_bytes();
    if t.len() != 2 * KEY_LEN {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut k = [0u8; KEY_LEN];
    for (i, b) in k.iter_mut().enumerate() {
        *b = digit(t[2 * i])? << 4 | digit(t[2 * i + 1])?;
    }
    Some(k)
}

pub mod accept;
pub mod kk;
pub mod mux;

#[cfg(feature = "std")]
pub mod chan;
#[cfg(feature = "std")]
pub mod client;
#[cfg(feature = "std")]
pub mod dial;
#[cfg(feature = "std")]
pub mod duplex;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_ctl;
#[cfg(all(test, feature = "std"))]
mod tests_chan;
