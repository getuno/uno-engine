// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Wire frames, version 1. Little-endian, no padding.
//!
//! ```text
//! frame  = "UREP" · ver u8 (= 1) · kind u8 · body
//! HELLO  (1, sender → keeper)  stream_len u8 · stream · node_pub [32]
//! STATE  (2, keeper → sender)  lsn u64 · hash [32]                 what the keeper has, durable
//! APPEND (3, sender → keeper)  lsn u64 · prev [32] · space_len u16 · space
//!                              · batch_len u32 · batch · sig [64]  sig = node over (stream, hash)
//! ACK    (4, keeper → sender)  lsn u64 · hash [32] · sig [64]      cumulative; sig = keeper
//! NACK   (5, keeper → sender)  expected u64 · hash [32] · reason u8
//! SEED   (6, sender → keeper)  lsn u64 · hash [32] · total u64 · digest [32] · sig [64]
//!                              a snapshot of the store as of chain `(lsn, hash)` follows:
//!                              `total` bytes, SHA-256 `digest`; sig = node over all five
//! SEEDDATA (7, sender → keeper) offset u64 · len u32 · data     a piece of the snapshot
//! FETCH  (8, reader → keeper)  stream_len u8 · stream · node_pub [32] · from u64
//!                              instead of HELLO: send me the copy after `from` (a new node
//!                              restoring over the network); the keeper answers with the seed
//!                              (SEED + SEEDDATA, if the copy starts from one past `from`), the
//!                              records as APPEND frames, then STATE = where it stopped, and closes
//! MARK   (9, sender → keeper)  lsn u64 · hash [32] · total u64 · digest [32] · sig [64]
//!                              a SEED without its data: the node's checkpoint as of chain
//!                              `(lsn, hash)` — its view is `total` bytes, SHA-256 `digest`; the
//!                              same signature as a SEED's. Sent only to a keeper that said it
//!                              takes them ([`CAP_MARKS`] in its handshake payload) and only for
//!                              an `lsn` it has acknowledged. Never answered.
//! ```
//!
//! A SEED re-seeds a keeper whose copy fell behind the node's journal (the batches it lacks were
//! already folded into a checkpoint). The keeper answers the SEED with an ACK for `(lsn, hash)`
//! once the whole snapshot is durable, or a NACK `Seed` if it will not take it; the sender then
//! continues with APPEND from `lsn + 1`.
//!
//! A MARK lets the keeper bound its copy between re-seeds (docs/M6.md, M6b): it builds the view as
//! of `lsn` from its own copy, and if that is `total` bytes with SHA-256 `digest` — the copy is
//! the node's, end to end — it keeps `that view + the records after it` instead of every record.
//! An older keeper does not know the frame (it would answer NACK `Format`, which is final for the
//! sender): hence the capability bit.
//!
//! The frame does not carry its own hash: the keeper computes it from `prev` and the content and
//! checks it against the signature, so a frame cannot claim a hash it does not have. The length
//! of a frame on the wire is the link's business ([`crate::link`] prefixes a `u32`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::chain::{Hash, Lsn};
use crate::sign::{NodePub, PUB_LEN, SIG_LEN, Sig};

pub const MAGIC: &[u8; 4] = b"UREP";
pub const VERSION: u8 = 1;
/// Largest batch a frame may carry (the receiver refuses more; a batch is one commit).
pub const MAX_BATCH: usize = 16 << 20;
pub const MAX_SPACE: usize = 256;

const HELLO: u8 = 1;
const STATE: u8 = 2;
const APPEND: u8 = 3;
const ACK: u8 = 4;
const NACK: u8 = 5;
const SEED: u8 = 6;
const SEED_DATA: u8 = 7;
const FETCH: u8 = 8;
const MARK: u8 = 9;

/// Why the keeper refused an APPEND.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    /// `lsn` is past `expected`; resend from `expected`.
    Gap = 1,
    /// `prev` is not the keeper's last hash: histories diverged. Final.
    Fork = 2,
    /// The node signature did not verify. Final (wrong key or tampering).
    BadSig = 3,
    /// The keeper could not write (disk). Final until the keeper is fixed.
    Store = 4,
    /// Unknown stream, or the node key in HELLO is not the one allowed for it. Final.
    Stream = 5,
    /// A frame the keeper could not parse. Final.
    Format = 6,
    /// The keeper refused a SEED: it is at or past that LSN, the snapshot did not match its
    /// digest, or seeding is disabled on it. Final.
    Seed = 7,
}

impl Reason {
    pub fn from_u8(b: u8) -> Option<Reason> {
        Some(match b {
            1 => Reason::Gap,
            2 => Reason::Fork,
            3 => Reason::BadSig,
            4 => Reason::Store,
            5 => Reason::Stream,
            6 => Reason::Format,
            7 => Reason::Seed,
            _ => return None,
        })
    }
    pub fn is_final(self) -> bool {
        !matches!(self, Reason::Gap)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Hello { stream: String, node_pub: NodePub },
    State { lsn: Lsn, hash: Hash },
    Append { lsn: Lsn, prev: Hash, space: String, batch: Vec<u8>, sig: Sig },
    Ack { lsn: Lsn, hash: Hash, sig: Sig },
    Nack { expected: Lsn, hash: Hash, reason: Reason },
    Seed { lsn: Lsn, hash: Hash, total: u64, digest: Hash, sig: Sig },
    SeedData { offset: u64, data: Vec<u8> },
    Fetch { stream: String, node_pub: NodePub, from: Lsn },
    Mark { lsn: Lsn, hash: Hash, total: u64, digest: Hash, sig: Sig },
}

/// The keeper's handshake payload ([`crate::link`], 16 bytes): its boot id in bytes 0..8, its
/// capabilities in byte 8, the rest zero. A sender older than a bit ignores it.
pub const HELLO_CAPS: usize = 8;
/// The keeper takes MARK frames.
pub const CAP_MARKS: u8 = 1;

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        match self {
            Frame::Hello { stream, node_pub } => {
                out.push(HELLO);
                out.push(stream.len().min(255) as u8);
                out.extend_from_slice(&stream.as_bytes()[..stream.len().min(255)]);
                out.extend_from_slice(node_pub);
            }
            Frame::State { lsn, hash } => {
                out.push(STATE);
                out.extend_from_slice(&lsn.to_le_bytes());
                out.extend_from_slice(hash);
            }
            Frame::Append { lsn, prev, space, batch, sig } => {
                out.push(APPEND);
                out.extend_from_slice(&lsn.to_le_bytes());
                out.extend_from_slice(prev);
                out.extend_from_slice(&(space.len() as u16).to_le_bytes());
                out.extend_from_slice(space.as_bytes());
                out.extend_from_slice(&(batch.len() as u32).to_le_bytes());
                out.extend_from_slice(batch);
                out.extend_from_slice(sig);
            }
            Frame::Ack { lsn, hash, sig } => {
                out.push(ACK);
                out.extend_from_slice(&lsn.to_le_bytes());
                out.extend_from_slice(hash);
                out.extend_from_slice(sig);
            }
            Frame::Nack { expected, hash, reason } => {
                out.push(NACK);
                out.extend_from_slice(&expected.to_le_bytes());
                out.extend_from_slice(hash);
                out.push(*reason as u8);
            }
            Frame::Seed { lsn, hash, total, digest, sig } => {
                out.push(SEED);
                out.extend_from_slice(&lsn.to_le_bytes());
                out.extend_from_slice(hash);
                out.extend_from_slice(&total.to_le_bytes());
                out.extend_from_slice(digest);
                out.extend_from_slice(sig);
            }
            Frame::Mark { lsn, hash, total, digest, sig } => {
                out.push(MARK);
                out.extend_from_slice(&lsn.to_le_bytes());
                out.extend_from_slice(hash);
                out.extend_from_slice(&total.to_le_bytes());
                out.extend_from_slice(digest);
                out.extend_from_slice(sig);
            }
            Frame::SeedData { offset, data } => {
                out.push(SEED_DATA);
                out.extend_from_slice(&offset.to_le_bytes());
                out.extend_from_slice(&(data.len() as u32).to_le_bytes());
                out.extend_from_slice(data);
            }
            Frame::Fetch { stream, node_pub, from } => {
                out.push(FETCH);
                out.push(stream.len().min(255) as u8);
                out.extend_from_slice(&stream.as_bytes()[..stream.len().min(255)]);
                out.extend_from_slice(node_pub);
                out.extend_from_slice(&from.to_le_bytes());
            }
        }
    }

    /// Decodes one frame; any malformed, oversized or trailing byte is an error.
    pub fn decode(bytes: &[u8]) -> Result<Frame, &'static str> {
        let mut r = Reader(bytes);
        if r.take(4)? != MAGIC {
            return Err("not a repl frame (magic)");
        }
        if r.u8()? != VERSION {
            return Err("unknown repl frame version");
        }
        let kind = r.u8()?;
        let f = match kind {
            HELLO => {
                let n = r.u8()? as usize;
                let stream = r.str(n)?;
                if !crate::valid_stream(&stream) {
                    return Err("bad stream name");
                }
                Frame::Hello { stream, node_pub: r.arr::<PUB_LEN>()? }
            }
            STATE => Frame::State { lsn: r.u64()?, hash: r.arr()? },
            APPEND => {
                let lsn = r.u64()?;
                let prev = r.arr()?;
                let sl = r.u16()? as usize;
                if sl > MAX_SPACE {
                    return Err("space name too long");
                }
                let space = r.str(sl)?;
                let bl = r.u32()? as usize;
                if bl > MAX_BATCH {
                    return Err("batch too large");
                }
                let batch = r.take(bl)?.to_vec();
                Frame::Append { lsn, prev, space, batch, sig: r.arr::<SIG_LEN>()? }
            }
            ACK => Frame::Ack { lsn: r.u64()?, hash: r.arr()?, sig: r.arr::<SIG_LEN>()? },
            NACK => {
                let expected = r.u64()?;
                let hash = r.arr()?;
                let reason = Reason::from_u8(r.u8()?).ok_or("unknown nack reason")?;
                Frame::Nack { expected, hash, reason }
            }
            SEED => {
                let lsn = r.u64()?;
                let hash = r.arr()?;
                let total = r.u64()?;
                let digest = r.arr()?;
                Frame::Seed { lsn, hash, total, digest, sig: r.arr::<SIG_LEN>()? }
            }
            SEED_DATA => {
                let offset = r.u64()?;
                let n = r.u32()? as usize;
                if n > MAX_BATCH {
                    return Err("seed piece too large");
                }
                Frame::SeedData { offset, data: r.take(n)?.to_vec() }
            }
            FETCH => {
                let n = r.u8()? as usize;
                let stream = r.str(n)?;
                if !crate::valid_stream(&stream) {
                    return Err("bad stream name");
                }
                Frame::Fetch { stream, node_pub: r.arr::<PUB_LEN>()?, from: r.u64()? }
            }
            MARK => {
                let lsn = r.u64()?;
                let hash = r.arr()?;
                let total = r.u64()?;
                let digest = r.arr()?;
                Frame::Mark { lsn, hash, total, digest, sig: r.arr::<SIG_LEN>()? }
            }
            _ => return Err("unknown repl frame kind"),
        };
        if !r.0.is_empty() {
            return Err("trailing bytes after the frame");
        }
        Ok(f)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.0.len() < n {
            return Err("truncated frame");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], &'static str> {
        self.take(N)?.try_into().map_err(|_| "truncated frame")
    }
    fn str(&mut self, n: usize) -> Result<String, &'static str> {
        core::str::from_utf8(self.take(n)?).map(String::from).map_err(|_| "name is not UTF-8")
    }
}
