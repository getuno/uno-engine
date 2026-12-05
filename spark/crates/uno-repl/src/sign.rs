// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! ed25519 signatures of the node (over APPEND and SEED) and of the copy keeper (over ACK).
//!
//! All sign a domain string, the stream name and the chain hash (plus the LSN for an ACK, plus
//! the LSN, size and digest of the snapshot for a SEED), so a signature from one stream or one
//! purpose never verifies for another.

use alloc::vec::Vec;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::chain::{Hash, Lsn};

pub const SIG_LEN: usize = 64;
pub const PUB_LEN: usize = 32;
pub type Sig = [u8; SIG_LEN];
pub type NodePub = [u8; PUB_LEN];

const APPEND_DOMAIN: &[u8] = b"uno-repl/append/1\0";
const ACK_DOMAIN: &[u8] = b"uno-repl/ack/1\0";
const SEED_DOMAIN: &[u8] = b"uno-repl/seed/1\0";

/// A signing key (node or keeper): 32 secret seed bytes.
#[derive(Clone)]
pub struct NodeKey(SigningKey);

impl NodeKey {
    pub fn from_seed(seed: &[u8; 32]) -> NodeKey {
        NodeKey(SigningKey::from_bytes(seed))
    }
    pub fn public(&self) -> NodePub {
        self.0.verifying_key().to_bytes()
    }
    pub fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
    pub fn sign_append(&self, stream: &str, hash: &Hash) -> Sig {
        self.0.sign(&append_msg(stream, hash)).to_bytes()
    }
    pub fn sign_ack(&self, stream: &str, lsn: Lsn, hash: &Hash) -> Sig {
        self.0.sign(&ack_msg(stream, lsn, hash)).to_bytes()
    }
    /// Signs a SEED: the chain is `(lsn, hash)` and the snapshot of the store at that point is
    /// `total` bytes with SHA-256 `digest`.
    pub fn sign_seed(&self, stream: &str, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash) -> Sig {
        self.0.sign(&seed_msg(stream, lsn, hash, total, digest)).to_bytes()
    }
}

impl core::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NodeKey({})", hex(&self.public()))
    }
}

fn append_msg(stream: &str, hash: &Hash) -> Vec<u8> {
    let mut m = Vec::with_capacity(APPEND_DOMAIN.len() + 1 + stream.len() + 32);
    m.extend_from_slice(APPEND_DOMAIN);
    m.push(stream.len() as u8);
    m.extend_from_slice(stream.as_bytes());
    m.extend_from_slice(hash);
    m
}

fn ack_msg(stream: &str, lsn: Lsn, hash: &Hash) -> Vec<u8> {
    let mut m = Vec::with_capacity(ACK_DOMAIN.len() + 1 + stream.len() + 8 + 32);
    m.extend_from_slice(ACK_DOMAIN);
    m.push(stream.len() as u8);
    m.extend_from_slice(stream.as_bytes());
    m.extend_from_slice(&lsn.to_le_bytes());
    m.extend_from_slice(hash);
    m
}

fn seed_msg(stream: &str, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash) -> Vec<u8> {
    let mut m = Vec::with_capacity(SEED_DOMAIN.len() + 1 + stream.len() + 8 + 32 + 8 + 32);
    m.extend_from_slice(SEED_DOMAIN);
    m.push(stream.len() as u8);
    m.extend_from_slice(stream.as_bytes());
    m.extend_from_slice(&lsn.to_le_bytes());
    m.extend_from_slice(hash);
    m.extend_from_slice(&total.to_le_bytes());
    m.extend_from_slice(digest);
    m
}

fn verify(pk: &NodePub, msg: &[u8], sig: &Sig) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pk) else { return false };
    vk.verify(msg, &Signature::from_bytes(sig)).is_ok()
}

pub fn verify_append(pk: &NodePub, stream: &str, hash: &Hash, sig: &Sig) -> bool {
    verify(pk, &append_msg(stream, hash), sig)
}

pub fn verify_ack(pk: &NodePub, stream: &str, lsn: Lsn, hash: &Hash, sig: &Sig) -> bool {
    verify(pk, &ack_msg(stream, lsn, hash), sig)
}

pub fn verify_seed(pk: &NodePub, stream: &str, lsn: Lsn, hash: &Hash, total: u64, digest: &Hash, sig: &Sig) -> bool {
    verify(pk, &seed_msg(stream, lsn, hash, total, digest), sig)
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> alloc::string::String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = alloc::string::String::with_capacity(b.len() * 2);
    for &c in b {
        s.push(D[(c >> 4) as usize] as char);
        s.push(D[(c & 15) as usize] as char);
    }
    s
}

/// Parses hex of exactly `N` bytes (spaces and case ignored).
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    let mut i = 0;
    let mut hi: Option<u8> = None;
    for c in s.bytes() {
        if c == b' ' || c == b'\n' || c == b'\r' || c == b'\t' {
            continue;
        }
        let v = (c as char).to_digit(16)? as u8;
        match hi.take() {
            None => hi = Some(v),
            Some(h) => {
                if i == N {
                    return None;
                }
                out[i] = (h << 4) | v;
                i += 1;
            }
        }
    }
    (i == N && hi.is_none()).then_some(out)
}
