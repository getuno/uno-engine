// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The handshake of the control channel (docs/CONTROL_CHANNEL.md §3): the Noise pattern `KK` —
//! `Noise_KK_25519_ChaChaPoly_SHA256` — in place of `NNpsk0` and its one shared key.
//!
//! Each side has a static X25519 key pair of its own and knows the other's public key beforehand
//! (the node's image carries the gateway's, the gateway's configuration the node's). There is no
//! secret both hold: whoever takes the gateway's key file can act as the gateway until that key is
//! changed, but cannot pass for the node — and the other way round.
//!
//! ```text
//!   known beforehand:   -> s (the gateway's public key)     <- s (the node's public key)
//!   gateway (initiator)                                node (responder)
//!   -> e, es, ss     e.pub (32) | AEAD(hello1, 16) (32)            64 bytes
//!   <- e, ee, se     e.pub (32) | AEAD(hello2, 16) (32)            64 bytes
//!   then the records of [`Session`], exactly as after `NNpsk0`
//! ```
//!
//! The messages are as long as `NNpsk0`'s on purpose: a listener reads the same 64 bytes and finds
//! the protocol by trying ([`crate::accept`]). As there, message 1 can be replayed by someone who
//! recorded it — the responder answers it and no more: only the initiator's first record proves the
//! session keys, and only then may the connection be treated as a session.
//!
//! Like the rest of the crate: no randomness of its own (the caller supplies the ephemeral
//! secret), no panic on input from the network, secrets zeroed when dropped.

use super::{Error, HELLO_LEN, MSG1_LEN, MSG2_LEN, Session, Symmetric, dh, public};
use zeroize::Zeroize;

pub const PROTOCOL: &[u8] = b"Noise_KK_25519_ChaChaPoly_SHA256";
/// Bound into the handshake hash. `/2`: the control channel; `/1` is the `NNpsk0` link.
pub const PROLOGUE: &[u8] = b"uno-spark-link/2";
/// The first 8 bytes of message 1's hello.
pub const HELLO_MAGIC: [u8; 8] = *b"SPRKLNK2";
/// Byte of both hellos: which line of the node this handshake is for. The responder refuses a
/// handshake for another line than the one its listener serves, so a handshake recorded on one
/// port is of no use on the other.
pub const HELLO_LINE: usize = 9;
/// [`HELLO_LINE`]: the control channel (the broker's first port).
pub const LINE_CONTROL: u8 = 0;
/// [`HELLO_LINE`]: the data link (the broker's second port, docs/DATA_LINK.md).
pub const LINE_DATA: u8 = 1;
/// Byte of the responder's hello: which of the initiator keys it holds matched (0 or 1) — the
/// gateway's operator sees from it when the node has started to accept the next key.
pub const HELLO_KEY_SLOT: usize = 10;
/// How many initiator keys a responder accepts at once: the one in use and the next one, so the
/// gateway's key is changed without a new image (docs/CONTROL_CHANNEL.md §3.5).
pub const MAX_PEERS: usize = 2;

/// A static key pair. The secret is zeroed when the value is dropped and is never printed.
pub struct StaticKey {
    secret: [u8; 32],
    public: [u8; 32],
}

impl Drop for StaticKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl StaticKey {
    /// From the 32 bytes of the key file (any 32 random bytes are a key: X25519 clamps them).
    pub fn from_secret(secret: [u8; 32]) -> StaticKey {
        StaticKey { public: public(&secret), secret }
    }

    /// [`StaticKey::from_secret`] that zeroes the caller's copy.
    pub fn take(secret: &mut [u8; 32]) -> StaticKey {
        let key = StaticKey::from_secret(*secret);
        secret.zeroize();
        key
    }

    /// The half that is given to the other side.
    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// An ephemeral secret from the platform's raw random bytes, as [`crate::mix_ephemeral`] does
    /// with the shared key: a weak generator still gives a secret nobody without this key can guess.
    pub fn mix_ephemeral(&self, raw: &[u8; 32]) -> [u8; 32] {
        super::mix_ephemeral(&self.secret, raw)
    }
}

/// Message 1's hello: the magic, what is offered ([`crate::HELLO_FEATURES`]) and the line.
pub fn hello1(features: u8, line: u8) -> [u8; HELLO_LEN] {
    let mut h = [0u8; HELLO_LEN];
    h[..8].copy_from_slice(&HELLO_MAGIC);
    h[super::HELLO_FEATURES] = features;
    h[HELLO_LINE] = line;
    h
}

fn start(initiator: &[u8; 32], responder: &[u8; 32]) -> Symmetric {
    let mut s = Symmetric::with(PROTOCOL, PROLOGUE);
    // The pre-messages, in the pattern's order: -> s, then <- s.
    s.mix_hash(initiator);
    s.mix_hash(responder);
    s
}

/// The gateway's side.
pub struct Initiator {
    s: Symmetric,
    e: [u8; 32],
    /// Our static secret, for the last Diffie-Hellman of message 2.
    ls: [u8; 32],
}

impl Drop for Initiator {
    fn drop(&mut self) {
        self.e.zeroize();
        self.ls.zeroize();
    }
}

impl Initiator {
    /// `remote`: the responder's public key; `ephemeral`: 32 fresh random bytes, for this
    /// handshake only; `hello`: see [`hello1`]. Returns message 1.
    pub fn new(local: &StaticKey, remote: &[u8; 32], ephemeral: [u8; 32], hello: &[u8; HELLO_LEN]) -> Result<(Initiator, [u8; MSG1_LEN]), Error> {
        let mut i = Initiator { s: start(&local.public, remote), e: ephemeral, ls: local.secret };
        let mut msg = [0u8; MSG1_LEN];
        // -> e, es, ss
        let e_pub = public(&i.e);
        i.s.mix_hash(&e_pub);
        let mut shared = dh(&i.e, remote)?;
        i.s.mix_key(&shared);
        shared.zeroize();
        shared = dh(&i.ls, remote)?;
        i.s.mix_key(&shared);
        shared.zeroize();
        msg[..32].copy_from_slice(&e_pub);
        i.s.encrypt_and_hash(hello, &mut msg[32..])?;
        Ok((i, msg))
    }

    /// Message 2 from the responder: the session, and the responder's hello (its boot id first).
    /// `Err`: whoever answered does not hold the key we dialled.
    pub fn finish(mut self, msg2: &[u8; MSG2_LEN]) -> Result<(Session, [u8; HELLO_LEN]), Error> {
        // <- e, ee, se
        let mut re = [0u8; 32];
        re.copy_from_slice(&msg2[..32]);
        self.s.mix_hash(&re);
        let mut shared = dh(&self.e, &re)?;
        self.s.mix_key(&shared);
        shared.zeroize();
        shared = dh(&self.ls, &re)?;
        self.s.mix_key(&shared);
        shared.zeroize();
        let mut hello = [0u8; HELLO_LEN];
        self.s.decrypt_and_hash(&msg2[32..], &mut hello)?;
        let (i2r, r2i) = self.s.split();
        Ok((Session { tx_k: i2r, tx_n: 0, rx_k: r2i, rx_n: 0 }, hello))
    }
}

/// The node's side, one call.
///
/// `peers`: the initiator public keys accepted (at most [`MAX_PEERS`] are tried). `hello` gets the
/// index of the key that made message 1 and message 1's hello (authenticated, magic checked) and
/// returns ours — or `None` to refuse the handshake after all (another line). `Err` means "say
/// nothing": message 1 was made with none of the keys, or is not this protocol.
///
/// Cost for a message 1 that fails: two Diffie-Hellmans (one more for a second key) — the reason a
/// listener open to more than the gateway's address limits how often it tries (CONTROL_CHANNEL §3.3).
pub fn respond(
    local: &StaticKey,
    peers: &[[u8; 32]],
    msg1: &[u8; MSG1_LEN],
    ephemeral: [u8; 32],
    hello: impl FnOnce(usize, &[u8; HELLO_LEN]) -> Option<[u8; HELLO_LEN]>,
) -> Result<(Session, [u8; MSG2_LEN], usize), Error> {
    let mut e = ephemeral;
    let r = respond_inner(local, peers, msg1, &e, hello);
    e.zeroize();
    r
}

fn respond_inner(
    local: &StaticKey,
    peers: &[[u8; 32]],
    msg1: &[u8; MSG1_LEN],
    e: &[u8; 32],
    hello: impl FnOnce(usize, &[u8; HELLO_LEN]) -> Option<[u8; HELLO_LEN]>,
) -> Result<(Session, [u8; MSG2_LEN], usize), Error> {
    let mut re = [0u8; 32];
    re.copy_from_slice(&msg1[..32]);
    // es does not depend on who the initiator is: once for all the keys tried.
    let mut es = dh(&local.secret, &re)?;
    let mut found = None;
    for (slot, peer) in peers.iter().take(MAX_PEERS).enumerate() {
        // -> e, es, ss
        let mut s = start(peer, &local.public);
        s.mix_hash(&re);
        s.mix_key(&es);
        let Ok(mut ss) = dh(&local.secret, peer) else { continue };
        s.mix_key(&ss);
        ss.zeroize();
        let mut hello1 = [0u8; HELLO_LEN];
        if s.decrypt_and_hash(&msg1[32..], &mut hello1).is_ok() {
            found = Some((slot, peer, s, hello1));
            break;
        }
    }
    es.zeroize();
    let Some((slot, peer, mut s, hello1)) = found else { return Err(Error::Auth) };
    if hello1[..8] != HELLO_MAGIC {
        return Err(Error::Format);
    }
    let hello2 = hello(slot, &hello1).ok_or(Error::Format)?;
    // <- e, ee, se
    let mut msg = [0u8; MSG2_LEN];
    let e_pub = public(e);
    s.mix_hash(&e_pub);
    let mut shared = dh(e, &re)?;
    s.mix_key(&shared);
    shared.zeroize();
    shared = dh(e, peer)?;
    s.mix_key(&shared);
    shared.zeroize();
    msg[..32].copy_from_slice(&e_pub);
    s.encrypt_and_hash(&hello2, &mut msg[32..])?;
    let (i2r, r2i) = s.split();
    Ok((Session { tx_k: r2i, tx_n: 0, rx_k: i2r, rx_n: 0 }, msg, slot))
}
