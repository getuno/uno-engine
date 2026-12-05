// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! On-disk structures (FORMAT.md): superblock, segment header, mirror slot header, record
//! header, checkpoint and snapshot-chunk payloads. Little-endian, fixed offsets.

use crate::crc::{Seed, crc32c};
use crate::dev::BLOCK;

pub const SB_MAGIC: &[u8; 8] = b"UNOFND01";
pub const SEG_MAGIC: &[u8; 8] = b"UNOSEG01";
pub const MIR_MAGIC: &[u8; 8] = b"UNOMIR01";
pub const VERSION: u32 = 1;

/// Record magic, "UL" little-endian.
pub const REC_MAGIC: u16 = 0x4C55;
pub const REC_HEADER: usize = 40;

pub const T_COMMIT: u8 = 1;
pub const T_SNAP_CHUNK: u8 = 2;
pub const T_CHECKPOINT: u8 = 3;

/// Payload prefix of a snapshot chunk: snap_lsn, offset, total.
pub const CHUNK_HEADER: usize = 24;
pub const CKPT_PAYLOAD: usize = 48;

pub const MAX_EXTENTS: usize = 8;

fn r16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
pub(crate) fn r32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
pub(crate) fn r64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn w16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn w32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
pub(crate) fn w64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

pub fn align8(n: u64) -> u64 {
    (n + 7) & !7
}
pub fn align_block(n: u64) -> u64 {
    n.div_ceil(BLOCK as u64) * BLOCK as u64
}

/// Geometry and identity: fixed at format time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub disk_uuid: [u8; 16],
    pub node_uuid: [u8; 16],
    pub seg_blocks: u32,
    pub seg_count: u32,
    pub mirror_blocks: u32,
    pub area_start: u64,
}

impl Geometry {
    pub fn seg_bytes(&self) -> u64 {
        self.seg_blocks as u64 * BLOCK as u64
    }
    pub fn seg_lba(&self, idx: u32) -> u64 {
        self.area_start + idx as u64 * self.seg_blocks as u64
    }
    pub fn mirror_lba(&self, slot: u64) -> u64 {
        2 + (slot % 2) * self.mirror_blocks as u64
    }
    pub fn blocks_needed(&self) -> u64 {
        self.area_start + self.seg_count as u64 * self.seg_blocks as u64
    }
}

/// The mutable part of the superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbState {
    pub generation: u64,
    pub epoch: u32,
    pub tail_idx: u32,
    pub tail_seq: u64,
    pub tail_first_lsn: u64,
    /// Every LSN up to this was durable when this superblock was written (evidence for recovery).
    pub durable_lsn: u64,
    pub ckpt_lsn: u64,
    pub prev_ckpt_lsn: u64,
}

pub fn encode_sb(g: &Geometry, s: &SbState) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    b[0..8].copy_from_slice(SB_MAGIC);
    w32(&mut b, 8, VERSION);
    w32(&mut b, 12, BLOCK as u32);
    b[16..32].copy_from_slice(&g.disk_uuid);
    b[32..48].copy_from_slice(&g.node_uuid);
    w32(&mut b, 48, g.seg_blocks);
    w32(&mut b, 52, g.seg_count);
    w64(&mut b, 56, g.area_start);
    w32(&mut b, 64, g.mirror_blocks);
    w32(&mut b, 68, 0); // flags
    w64(&mut b, 72, s.generation);
    w32(&mut b, 80, s.epoch);
    w32(&mut b, 84, s.tail_idx);
    w64(&mut b, 88, s.tail_seq);
    w64(&mut b, 96, s.tail_first_lsn);
    w64(&mut b, 104, s.durable_lsn);
    w64(&mut b, 112, s.ckpt_lsn);
    w64(&mut b, 120, s.prev_ckpt_lsn);
    // 128: u32 key_id, 132: [u8; 12] nonce — reserved for encryption (M5), zero in M1.
    let c = crc32c(&b[..BLOCK - 4]);
    w32(&mut b, BLOCK - 4, c);
    b
}

pub fn decode_sb(b: &[u8]) -> Option<(Geometry, SbState)> {
    if b.len() < BLOCK || &b[0..8] != SB_MAGIC || r32(b, BLOCK - 4) != crc32c(&b[..BLOCK - 4]) {
        return None;
    }
    if r32(b, 8) != VERSION || r32(b, 12) != BLOCK as u32 {
        return None;
    }
    let g = Geometry {
        disk_uuid: b[16..32].try_into().unwrap(),
        node_uuid: b[32..48].try_into().unwrap(),
        seg_blocks: r32(b, 48),
        seg_count: r32(b, 52),
        area_start: r64(b, 56),
        mirror_blocks: r32(b, 64),
    };
    let s = SbState {
        generation: r64(b, 72),
        epoch: r32(b, 80),
        tail_idx: r32(b, 84),
        tail_seq: r64(b, 88),
        tail_first_lsn: r64(b, 96),
        durable_lsn: r64(b, 104),
        ckpt_lsn: r64(b, 112),
        prev_ckpt_lsn: r64(b, 120),
    };
    Some((g, s))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegHeader {
    pub seq: u64,
    pub idx: u32,
    pub epoch: u32,
    pub first_lsn: u64,
    pub ack_lsn: u64,
}

pub fn encode_seg(uuid: &[u8; 16], h: &SegHeader) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    b[0..8].copy_from_slice(SEG_MAGIC);
    w32(&mut b, 8, VERSION);
    w32(&mut b, 12, 0); // stream: 0 = journal
    w64(&mut b, 16, h.seq);
    w32(&mut b, 24, h.idx);
    w32(&mut b, 28, h.epoch);
    w64(&mut b, 32, h.first_lsn);
    w64(&mut b, 40, h.ack_lsn);
    b[48..64].copy_from_slice(uuid);
    let c = crc32c(&b[..BLOCK - 4]);
    w32(&mut b, BLOCK - 4, c);
    b
}

pub fn decode_seg(uuid: &[u8; 16], b: &[u8]) -> Option<SegHeader> {
    if b.len() < BLOCK || &b[0..8] != SEG_MAGIC || r32(b, BLOCK - 4) != crc32c(&b[..BLOCK - 4]) {
        return None;
    }
    if r32(b, 8) != VERSION || r32(b, 12) != 0 || &b[48..64] != uuid {
        return None;
    }
    Some(SegHeader { seq: r64(b, 16), idx: r32(b, 24), epoch: r32(b, 28), first_lsn: r64(b, 32), ack_lsn: r64(b, 40) })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Extent {
    pub lba: u64,
    pub count: u32,
}

/// Header of a tail-mirror slot: a second copy of the blocks of one flush (FORMAT.md §Mirror).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MirrorHeader {
    pub epoch: u32,
    pub counter: u64,
    pub first_lsn: u64,
    pub last_lsn: u64,
    pub ack_lsn: u64,
    pub n_blocks: u32,
    pub images_crc: u32,
    pub n_extents: u32,
    pub extents: [Extent; MAX_EXTENTS],
}

impl MirrorHeader {
    pub fn newer_than(&self, o: &MirrorHeader) -> bool {
        (self.epoch, self.counter) > (o.epoch, o.counter)
    }
}

pub fn encode_mirror(uuid: &[u8; 16], h: &MirrorHeader) -> [u8; BLOCK] {
    let mut b = [0u8; BLOCK];
    b[0..8].copy_from_slice(MIR_MAGIC);
    w32(&mut b, 8, h.epoch);
    w32(&mut b, 12, h.n_extents);
    w64(&mut b, 16, h.counter);
    w64(&mut b, 24, h.first_lsn);
    w64(&mut b, 32, h.last_lsn);
    w64(&mut b, 40, h.ack_lsn);
    w32(&mut b, 48, h.n_blocks);
    w32(&mut b, 52, h.images_crc);
    b[56..72].copy_from_slice(uuid);
    for (i, e) in h.extents.iter().enumerate() {
        w64(&mut b, 72 + i * 16, e.lba);
        w32(&mut b, 80 + i * 16, e.count);
    }
    let c = crc32c(&b[..BLOCK - 4]);
    w32(&mut b, BLOCK - 4, c);
    b
}

pub fn decode_mirror(uuid: &[u8; 16], b: &[u8]) -> Option<MirrorHeader> {
    if b.len() < BLOCK || &b[0..8] != MIR_MAGIC || r32(b, BLOCK - 4) != crc32c(&b[..BLOCK - 4]) || &b[56..72] != uuid {
        return None;
    }
    let n_extents = r32(b, 12);
    if n_extents as usize > MAX_EXTENTS {
        return None;
    }
    let mut extents = [Extent::default(); MAX_EXTENTS];
    let mut sum = 0u64;
    for (i, e) in extents.iter_mut().enumerate().take(n_extents as usize) {
        *e = Extent { lba: r64(b, 72 + i * 16), count: r32(b, 80 + i * 16) };
        sum += e.count as u64;
    }
    let h = MirrorHeader {
        epoch: r32(b, 8),
        counter: r64(b, 16),
        first_lsn: r64(b, 24),
        last_lsn: r64(b, 32),
        ack_lsn: r64(b, 40),
        n_blocks: r32(b, 48),
        images_crc: r32(b, 52),
        n_extents,
        extents,
    };
    if sum != h.n_blocks as u64 || h.first_lsn > h.last_lsn {
        return None;
    }
    Some(h)
}

/// The 40-byte record header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecHeader {
    pub typ: u8,
    pub flags: u8,
    pub len: u32,
    pub lsn: u64,
    /// Every LSN up to this was durable when the record was appended.
    pub ack_lsn: u64,
    pub epoch: u32,
    pub pcrc: u32,
}

impl RecHeader {
    pub fn size(&self) -> u64 {
        align8(REC_HEADER as u64 + self.len as u64)
    }
}

pub fn encode_rec(seed: Seed, h: &RecHeader, out: &mut [u8]) {
    w16(out, 0, REC_MAGIC);
    out[2] = h.typ;
    out[3] = h.flags;
    w32(out, 4, h.len);
    w64(out, 8, h.lsn);
    w64(out, 16, h.ack_lsn);
    w32(out, 24, h.epoch);
    w32(out, 28, h.pcrc);
    w32(out, 32, 0); // key_id, reserved
    let c = seed.crc(&out[..36]);
    w32(out, 36, c);
}

/// Decodes and checks a record header (magic, header crc, known type). The payload crc is checked
/// by the caller.
pub fn decode_rec(seed: Seed, b: &[u8]) -> Option<RecHeader> {
    if b.len() < REC_HEADER || r16(b, 0) != REC_MAGIC || r32(b, 36) != seed.crc(&b[..36]) {
        return None;
    }
    let typ = b[2];
    if !(T_COMMIT..=T_CHECKPOINT).contains(&typ) || r32(b, 32) != 0 {
        return None;
    }
    Some(RecHeader { typ, flags: b[3], len: r32(b, 4), lsn: r64(b, 8), ack_lsn: r64(b, 16), epoch: r32(b, 24), pcrc: r32(b, 28) })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CkptPayload {
    pub snap_lsn: u64,
    pub first_chunk_lsn: u64,
    pub chunk_count: u32,
    pub snap_crc: u32,
    pub total_len: u64,
    pub prev_ckpt_lsn: u64,
}

pub fn encode_ckpt(c: &CkptPayload) -> [u8; CKPT_PAYLOAD] {
    let mut b = [0u8; CKPT_PAYLOAD];
    w64(&mut b, 0, c.snap_lsn);
    w64(&mut b, 8, c.first_chunk_lsn);
    w32(&mut b, 16, c.chunk_count);
    w32(&mut b, 20, c.snap_crc);
    w64(&mut b, 24, c.total_len);
    w64(&mut b, 32, c.prev_ckpt_lsn);
    b
}

pub fn decode_ckpt(b: &[u8]) -> Option<CkptPayload> {
    if b.len() != CKPT_PAYLOAD {
        return None;
    }
    Some(CkptPayload {
        snap_lsn: r64(b, 0),
        first_chunk_lsn: r64(b, 8),
        chunk_count: r32(b, 16),
        snap_crc: r32(b, 20),
        total_len: r64(b, 24),
        prev_ckpt_lsn: r64(b, 32),
    })
}
