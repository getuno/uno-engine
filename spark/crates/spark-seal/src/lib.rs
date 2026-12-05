// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A deploy's secrets on their way to the seL4 node (docs/SECRETS_NODE.md).
//!
//! The node's secrets key is born from RDRAND in the PD that substitutes secrets (the fetch PD)
//! at every boot and never leaves it nor touches a disk; its public half goes to the gateway. The
//! gateway seals each deploy's [`Bundle`] to it on every session; the broker, the manager, the
//! edge and the guardian carry only ciphertext. A reboot is a new key: what was sealed before
//! opens nowhere.
//!
//! The construction is HPKE (RFC 9180) in base mode, single shot, with
//! `DHKEM(X25519, HKDF-SHA256)` (0x0020), `HKDF-SHA256` (0x0001) and `ChaCha20-Poly1305` (0x0003),
//! written out here over the primitives the node already carries (`x25519-dalek`, `hkdf`,
//! `chacha20poly1305`: `rust-hpke` itself pulls in an OS random generator the PDs do not have).
//! The tests seal and open against `rust-hpke` both ways and derive the same keys. The info
//! string names this use; the associated data binds the deploy and the node key, so a bundle
//! sealed for one deploy (or one boot) is refused for another.
#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// Bound into every seal: this use of HPKE and its version.
pub const INFO: &[u8] = b"uno-spark-secrets/1";
pub const KEY_LEN: usize = 32;
/// The encapsulated key in front of the ciphertext.
pub const ENC_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
/// A sealed bundle at most (the ring message it rides in is larger).
pub const SEALED_MAX: usize = 256 << 10;

/// One secret as the owner set it (`crates/spark-gw/src/secrets.rs` `Secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    pub value: Vec<u8>,
    /// exact host names, or `*.example.com` for subdomains
    pub hosts: Vec<String>,
    /// the guest gets the raw value from `env`
    pub readable: bool,
}

/// A deploy's secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub items: Vec<Item>,
}

// ---------------------------------------------------------------- RFC 9180 pieces

const SUITE_KEM: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
const SUITE_HPKE: [u8; 10] = [b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x03];

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(7 + suite.len() + label.len() + ikm.len());
    m.extend_from_slice(b"HPKE-v1");
    m.extend_from_slice(suite);
    m.extend_from_slice(label);
    m.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &m);
    m.zeroize();
    prk.into()
}

fn labeled_expand(suite: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let mut i = Vec::with_capacity(9 + suite.len() + label.len() + info.len());
    i.extend_from_slice(&(out.len() as u16).to_be_bytes());
    i.extend_from_slice(b"HPKE-v1");
    i.extend_from_slice(suite);
    i.extend_from_slice(label);
    i.extend_from_slice(info);
    // a 32-byte PRK is always a valid HKDF key and the lengths here are far below 255 × 32
    let h = Hkdf::<Sha256>::from_prk(prk).expect("32-byte prk");
    h.expand(&i, out).expect("short output");
}

/// RFC 9180 7.1.3 `DeriveKeyPair` for X25519.
fn derive_keypair(ikm: &[u8]) -> (StaticSecret, PublicKey) {
    let mut prk = labeled_extract(&SUITE_KEM, b"", b"dkp_prk", ikm);
    let mut sk = [0u8; 32];
    labeled_expand(&SUITE_KEM, &prk, b"sk", b"", &mut sk);
    prk.zeroize();
    let s = StaticSecret::from(sk);
    sk.zeroize();
    let p = PublicKey::from(&s);
    (s, p)
}

/// `ExtractAndExpand(dh, enc ‖ pkR)`; `None` for the all-zero DH output (a low-order point).
fn shared_secret(dh: &[u8; 32], enc: &[u8; 32], pk_r: &[u8; 32]) -> Option<[u8; 32]> {
    if dh.iter().all(|b| *b == 0) {
        return None;
    }
    let mut prk = labeled_extract(&SUITE_KEM, b"", b"eae_prk", dh);
    let mut ctx = [0u8; 64];
    ctx[..32].copy_from_slice(enc);
    ctx[32..].copy_from_slice(pk_r);
    let mut ss = [0u8; 32];
    labeled_expand(&SUITE_KEM, &prk, b"shared_secret", &ctx, &mut ss);
    prk.zeroize();
    Some(ss)
}

/// The base-mode key schedule: the AEAD key and nonce for the single message.
fn key_schedule(ss: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let psk_id_hash = labeled_extract(&SUITE_HPKE, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&SUITE_HPKE, b"", b"info_hash", INFO);
    let mut ctx = [0u8; 65];
    ctx[0] = 0; // mode_base
    ctx[1..33].copy_from_slice(&psk_id_hash);
    ctx[33..].copy_from_slice(&info_hash);
    let mut secret = labeled_extract(&SUITE_HPKE, ss, b"secret", b"");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    labeled_expand(&SUITE_HPKE, &secret, b"key", &ctx, &mut key);
    labeled_expand(&SUITE_HPKE, &secret, b"base_nonce", &ctx, &mut nonce);
    secret.zeroize();
    (key, nonce)
}

fn aad(deploy: u64, pk: &[u8; KEY_LEN]) -> [u8; 8 + KEY_LEN] {
    let mut a = [0u8; 8 + KEY_LEN];
    a[..8].copy_from_slice(&deploy.to_le_bytes());
    a[8..].copy_from_slice(pk);
    a
}

// ---------------------------------------------------------------- the node and the gateway

/// The node's secrets key: the private half stays in the PD that made it.
pub struct NodeKey {
    sk: StaticSecret,
    pk: [u8; KEY_LEN],
}

impl NodeKey {
    /// From 32 bytes of the CPU's randomness (RFC 9180 `DeriveKeyPair`).
    pub fn from_ikm(ikm: &[u8; 32]) -> NodeKey {
        let (sk, pk) = derive_keypair(ikm);
        NodeKey { sk, pk: pk.to_bytes() }
    }

    pub fn public(&self) -> [u8; KEY_LEN] {
        self.pk
    }

    /// The plaintext sealed for `deploy` to this key, or `None`: not for us, not for this
    /// deploy, changed on the way.
    pub fn open_raw(&self, deploy: u64, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < ENC_LEN + TAG_LEN || sealed.len() > SEALED_MAX {
            return None;
        }
        let mut enc = [0u8; 32];
        enc.copy_from_slice(&sealed[..ENC_LEN]);
        let mut dh = self.sk.diffie_hellman(&PublicKey::from(enc)).to_bytes();
        let ss = shared_secret(&dh, &enc, &self.pk);
        dh.zeroize();
        let mut ss = ss?;
        let (mut key, nonce) = key_schedule(&ss);
        ss.zeroize();
        let aead = ChaCha20Poly1305::new(Key::from_slice(&key));
        key.zeroize();
        aead.decrypt(Nonce::from_slice(&nonce), Payload { msg: &sealed[ENC_LEN..], aad: &aad(deploy, &self.pk) }).ok()
    }

    /// The deploy's bundle, or `None` (see [`NodeKey::open_raw`]; or not a bundle).
    pub fn open(&self, deploy: u64, sealed: &[u8]) -> Option<Bundle> {
        let mut p = self.open_raw(deploy, sealed)?;
        let b = postcard::from_bytes(&p).ok();
        p.zeroize();
        b
    }
}

/// The gateway: `plain` for `deploy`, sealed to the node key `node_pk` with the ephemeral key
/// derived from `ikm_e` (32 bytes from the OS generator, fresh for every seal). `None`: a
/// low-order key, or larger than [`SEALED_MAX`].
pub fn seal_raw(node_pk: &[u8; KEY_LEN], deploy: u64, plain: &[u8], ikm_e: &[u8; 32]) -> Option<Vec<u8>> {
    if plain.len() + ENC_LEN + TAG_LEN > SEALED_MAX {
        return None;
    }
    let (sk_e, pk_e) = derive_keypair(ikm_e);
    let enc = pk_e.to_bytes();
    let mut dh = sk_e.diffie_hellman(&PublicKey::from(*node_pk)).to_bytes();
    let ss = shared_secret(&dh, &enc, node_pk);
    dh.zeroize();
    let mut ss = ss?;
    let (mut key, nonce) = key_schedule(&ss);
    ss.zeroize();
    let aead = ChaCha20Poly1305::new(Key::from_slice(&key));
    key.zeroize();
    let ct = aead.encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: &aad(deploy, node_pk) }).ok()?;
    let mut out = Vec::with_capacity(ENC_LEN + ct.len());
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ct);
    Some(out)
}

/// The gateway: the deploy's bundle sealed (see [`seal_raw`]).
pub fn seal(node_pk: &[u8; KEY_LEN], deploy: u64, bundle: &Bundle, ikm_e: &[u8; 32]) -> Option<Vec<u8>> {
    let mut p = postcard::to_allocvec(bundle).ok()?;
    let s = seal_raw(node_pk, deploy, &p, ikm_e);
    p.zeroize();
    s
}

#[cfg(test)]
mod tests;
