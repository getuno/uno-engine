// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The listener's side of a link that speaks both handshakes (docs/CONTROL_CHANNEL.md §3.4): a
//! node whose image carries the keys of the control channel and, while gateways from before it are
//! still about, the old shared key.
//!
//! Message 1 of `NNpsk0` and of `KK` is 64 bytes with nothing in the clear that names the protocol,
//! so the listener tries: the shared key first (hashes and one AEAD check; no Diffie-Hellman unless
//! it passes), then `KK` with each gateway key it accepts. An AEAD check under the wrong protocol's
//! keys does not pass, so at most one of them answers; if none does, nothing is said at all.
//!
//! Both hellos carry what the two ends can do beyond the plain frame stream
//! ([`crate::HELLO_FEATURES`]): the answer holds the features both have, and a peer from before the
//! control channel — which sends 0 there and ignores the answer — gets the link it always had.

use super::kk::{self, StaticKey};
use super::{Error, HELLO_FEATURES, HELLO_LEN, KEY_LEN, MSG1_LEN, MSG2_LEN, Session};

/// What a listener accepts.
pub struct Accept<'a> {
    /// The control channel's keys: ours, and the initiator public keys accepted (the gateway's key
    /// in use and the next one). `None`: an image from before the keys were made.
    pub kk: Option<(&'a StaticKey, &'a [[u8; 32]])>,
    /// The shared key of `NNpsk0`, while old gateways must still get in. `None`: `KK` only.
    pub psk: Option<&'a [u8; KEY_LEN]>,
    /// The line this listener serves ([`kk::LINE_CONTROL`], [`kk::LINE_DATA`]): a `KK` handshake
    /// for another line is refused. Not checked under `NNpsk0` (its hello has no such byte).
    pub line: u8,
    /// What this end can do ([`crate::FEAT_MUX`]).
    pub features: u8,
    /// Goes to the initiator in the first 8 bytes of our hello.
    pub boot_id: [u8; 8],
}

/// Which handshake a session was made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    /// The old shared key.
    Nnpsk0,
    /// The control channel's keys; `key`: which of the accepted initiator keys it was.
    Kk { key: usize },
}

/// A handshake that was answered. The connection is not a session yet: message 1 can be a replay,
/// and only the initiator's first record proves it holds the session keys.
pub struct Accepted {
    pub session: Session,
    /// To send back, as it is.
    pub msg2: [u8; MSG2_LEN],
    pub proto: Proto,
    /// The features both ends have: what the session uses.
    pub features: u8,
}

/// Answer message 1 with whichever handshake it was made for.
///
/// `raw`: 32 bytes from the platform's generator, fresh for this call (mixed with the key of the
/// handshake that answers before use). `try_kk`: asked once the shared key has not answered and
/// the image has keys; `false` skips the `KK` attempt — for a listener that limits how often it
/// spends Diffie-Hellmans on strangers ([`Error::Exhausted`] then). `NNpsk0` is always tried.
/// `Err`: say nothing and close.
pub fn accept(cfg: &Accept, msg1: &[u8; MSG1_LEN], raw: &[u8; 32], try_kk: impl FnOnce() -> bool) -> Result<Accepted, Error> {
    if let Some(psk) = cfg.psk {
        let mut features = 0;
        let answered = super::respond_with(psk, msg1, super::mix_ephemeral(psk, raw), |hello1| {
            features = hello1[HELLO_FEATURES] & cfg.features;
            hello2(cfg, features)
        });
        match answered {
            Ok((session, msg2)) => return Ok(Accepted { session, msg2, proto: Proto::Nnpsk0, features }),
            // Authenticated with the shared key, and still not ours (another magic): not KK either.
            Err(Error::Format) => return Err(Error::Format),
            Err(_) => {}
        }
    }
    let Some((local, peers)) = cfg.kk else { return Err(Error::Auth) };
    if !try_kk() {
        return Err(Error::Exhausted);
    }
    let mut features = 0;
    let (session, msg2, key) = kk::respond(local, peers, msg1, local.mix_ephemeral(raw), |slot, hello1| {
        if hello1[kk::HELLO_LINE] != cfg.line {
            return None;
        }
        features = hello1[HELLO_FEATURES] & cfg.features;
        let mut h = hello2(cfg, features);
        h[kk::HELLO_LINE] = cfg.line;
        h[kk::HELLO_KEY_SLOT] = slot as u8;
        Some(h)
    })?;
    Ok(Accepted { session, msg2, proto: Proto::Kk { key }, features })
}

/// How often a listener tries `KK` for a message 1 the shared key did not answer: at most `per_s`
/// times in any second it counts. A failed attempt costs two Diffie-Hellmans before the first
/// check, and the port may be open to more than the gateway's address (CONTROL_CHANNEL §3.3).
/// The closure of [`accept`] is `|| budget.take_from(now_ms, address)`.
///
/// Strangers who send anything at all as message 1 use the attempts up, and with them the
/// gateway's way in. So a part is kept apart ([`Budget::with_reserve`]): `known_per_s` attempts
/// a second only for the addresses a session was last made from ([`Budget::proved`]; a TCP
/// address cannot be forged by someone off the path). That keeps a gateway that has been here
/// reconnecting through a flood. It does nothing for the first session after a boot — an image
/// with keys only must not be reachable by strangers at all (`peer=`, netlog/netcfg.py).
pub struct Budget {
    per_s: u32,
    left: u32,
    known_per_s: u32,
    known_left: u32,
    /// The addresses (IPv4) sessions were last made from, the latest first.
    known: [Option<[u8; 4]>; 2],
    /// When the second being counted began (the caller's milliseconds).
    at: u64,
}

impl Budget {
    pub const fn new(per_s: u32) -> Budget {
        Budget::with_reserve(per_s, 0)
    }

    /// `per_s` attempts a second for anybody, and `known_per_s` more for known addresses only.
    pub const fn with_reserve(per_s: u32, known_per_s: u32) -> Budget {
        Budget { per_s, left: per_s, known_per_s, known_left: known_per_s, known: [None; 2], at: 0 }
    }

    /// May one more `KK` attempt be made now, for a peer nothing is known of? `now_ms`: a clock
    /// that does not go back.
    pub fn take(&mut self, now_ms: u64) -> bool {
        self.take_if(now_ms, false)
    }

    /// The same for a connection from `addr`: an address a session was made from has attempts
    /// of its own, and anybody's when those are used up.
    pub fn take_from(&mut self, now_ms: u64, addr: [u8; 4]) -> bool {
        let known = self.known.contains(&Some(addr));
        self.take_if(now_ms, known)
    }

    fn take_if(&mut self, now_ms: u64, known: bool) -> bool {
        if now_ms.wrapping_sub(self.at) >= 1000 {
            self.at = now_ms;
            self.left = self.per_s;
            self.known_left = self.known_per_s;
        }
        let from = if known && self.known_left > 0 { &mut self.known_left } else { &mut self.left };
        if *from == 0 {
            return false;
        }
        *from -= 1;
        true
    }

    /// A peer at `addr` proved that it holds a key (its first record authenticated: a session).
    pub fn proved(&mut self, addr: [u8; 4]) {
        if self.known[0] != Some(addr) {
            self.known = [Some(addr), self.known[0]];
        }
    }
}

fn hello2(cfg: &Accept, features: u8) -> [u8; HELLO_LEN] {
    let mut h = [0u8; HELLO_LEN];
    h[..8].copy_from_slice(&cfg.boot_id);
    h[HELLO_FEATURES] = features;
    h
}

/// The responder's hello as the initiator reads it (either handshake).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello2 {
    /// Changes when the node boots: what was uploaded before is gone.
    pub boot_id: [u8; 8],
    /// The features the session uses: those both ends have.
    pub features: u8,
    /// `KK` only: which of the gateway keys the node holds matched.
    pub key_slot: u8,
}

/// Read the responder's hello. `offered`: what our message 1 offered — a responder cannot turn on
/// what was not offered.
pub fn hello2_parse(hello: &[u8; HELLO_LEN], offered: u8) -> Hello2 {
    let mut boot_id = [0u8; 8];
    boot_id.copy_from_slice(&hello[..8]);
    Hello2 { boot_id, features: hello[HELLO_FEATURES] & offered, key_slot: hello[kk::HELLO_KEY_SLOT] }
}
