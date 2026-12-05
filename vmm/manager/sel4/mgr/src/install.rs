// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The installer's and the A/B flow's disk I/O (docs/INSTALLER.md, docs/AB_STAND.md; feature `ab`): the payload built into the installer image
//! (manager/sys/payload.S: the ESP image and the signed system image), streamed writes to the disk through the
//! block window, the read-back of what was written — for the system image exactly the check the update module
//! will make (`uno_image::open` on the first bytes, `ComponentHasher` over each component as it is read) — and
//! the A/B record of docs/AB_SLOTS.md §5. No policy of its own: the slot layout is gpt.rs's, the record's rules
//! are `uno_abstate`'s, the image's rules are `uno_image`'s.
//!
//! The caller waits for the driver: `Done` is given the requests of a batch as `(id, blocks)` (`blocks` 0: a
//! flush, status only) and answers whether every one of them succeeded in full.

use crate::blk::{self, Blk};
use crate::image::span;
use uno_abstate::{copy_offset, pick, Record, RECORD_LEN};
use uno_image::{ComponentHasher, Error, Policy, Verified, PREFIX_LEN};

/// The target this installer image is built for (docs/IMAGE_SIGNING.md §1): what the payload's header must say.
pub const TARGET: &[u8] = b"x86_64-uefi-laptop";

/// The driver's largest transfer: 32 pages (sDDF nvme.c MAX_TRANSFER_PAGES).
pub const CHUNK: u64 = 32 * blk::BLOCK;

pub type Done<'a> = &'a mut dyn FnMut(&mut Blk, &[(u32, u16)]) -> bool;

extern "C" {
    /// manager/sys/payload.S: `[start, end)` of the ESP image, then of the signed system image.
    static uno_install_payload: [[usize; 2]; 2];
}

/// The payload: the ESP image and the signed system image, as built in.
pub fn payload() -> Option<(&'static [u8], &'static [u8])> {
    // SAFETY: read-only data emitted by payload.S between its labels, never written.
    let t = unsafe { *core::ptr::addr_of!(uno_install_payload) };
    let mut out = [&[][..]; 2];
    for (i, [start, end]) in t.iter().enumerate() {
        let len = span(*start, *end)?;
        // SAFETY: as above.
        out[i] = unsafe { core::slice::from_raw_parts(*start as *const u8, len) };
    }
    Some((out[0], out[1]))
}

/// How many chunks one batch moves: the window's worth, at most 16 (2 MiB).
fn slices(b: &Blk) -> u64 {
    (b.data_size / CHUNK).clamp(1, 16)
}

/// `bytes` to the disk from byte `off` (a multiple of 4 KiB), the last block zero-padded, batch by batch (each
/// chunk its own request, up to a window of them in flight), then one flush.
pub fn write_bytes(b: &mut Blk, done: Done, off: u64, bytes: &[u8]) -> Result<(), &'static str> {
    if off % blk::BLOCK != 0 || bytes.is_empty() {
        return Err("write: not block-aligned or empty");
    }
    let per = slices(b);
    let mut reqs = [(0u32, 0u16); 16];
    let mut pos = 0usize;
    while pos < bytes.len() {
        let mut n = 0usize;
        while n < per as usize && pos < bytes.len() {
            let take = CHUNK.min((bytes.len() - pos) as u64) as usize;
            let blocks = (take as u64).div_ceil(blk::BLOCK);
            let win = n as u64 * CHUNK;
            if take as u64 % blk::BLOCK != 0 {
                b.fill(win, blocks * blk::BLOCK, |_| 0);
            }
            b.put(win, &bytes[pos..pos + take]);
            let block = (off + pos as u64) / blk::BLOCK;
            let id = b.request(blk::REQ_WRITE, win, block, blocks as u16).ok_or("write: the driver's queue refused a request")?;
            reqs[n] = (id, blocks as u16);
            n += 1;
            pos += take;
        }
        if !done(b, &reqs[..n]) {
            return Err("write: a request failed or was not answered");
        }
    }
    let id = b.request(blk::REQ_FLUSH, 0, 0, 0).ok_or("flush: the driver's queue refused a request")?;
    if !done(b, &[(id, 0)]) {
        return Err("flush: failed or not answered");
    }
    Ok(())
}

/// `len` bytes of the disk from byte `off` (a multiple of 4 KiB), read batch by batch and handed to `f` in order,
/// 4 KiB (or the remainder) at a time; `f` returning false stops with an error.
pub fn read_bytes(b: &mut Blk, done: Done, off: u64, len: u64, mut f: impl FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
    if off % blk::BLOCK != 0 || len == 0 {
        return Err("read: not block-aligned or empty");
    }
    let per = slices(b);
    let mut reqs = [(0u32, 0u16); 16];
    let mut page = [0u8; blk::BLOCK as usize];
    let mut pos = 0u64;
    while pos < len {
        let batch_at = pos;
        let mut n = 0usize;
        while n < per as usize && pos < len {
            let take = CHUNK.min(len - pos);
            let blocks = take.div_ceil(blk::BLOCK);
            let id = b.request(blk::REQ_READ, n as u64 * CHUNK, (off + pos) / blk::BLOCK, blocks as u16).ok_or("read: the driver's queue refused a request")?;
            reqs[n] = (id, blocks as u16);
            n += 1;
            pos += take;
        }
        if !done(b, &reqs[..n]) {
            return Err("read: a request failed or was not answered");
        }
        let mut at = batch_at;
        while at < pos {
            let take = blk::BLOCK.min(pos - at) as usize;
            b.get(at - batch_at, &mut page[..take]);
            if !f(&page[..take]) {
                return Err("read: the bytes are not what was expected");
            }
            at += take as u64;
        }
    }
    Ok(())
}

/// `bytes` written at `off` and read back equal.
pub fn write_verified(b: &mut Blk, done: Done, off: u64, bytes: &[u8]) -> Result<(), &'static str> {
    write_bytes(b, done, off, bytes)?;
    let mut seen = 0usize;
    read_bytes(b, done, off, bytes.len() as u64, |p| {
        let same = bytes[seen..seen + p.len()] == *p;
        seen += p.len();
        same
    })
}

/// The signed image of `len` bytes at byte `off` of the disk, checked as the update module checks one: the
/// envelope and the header against `policy` from the first bytes, then every component's hash as it is read.
pub fn verify_on_disk(b: &mut Blk, done: Done, off: u64, len: u64, policy: &Policy) -> Result<Verified, &'static str> {
    let mut prefix = [0u8; PREFIX_LEN];
    let mut got = 0usize;
    read_bytes(b, done, off, blk::BLOCK, |p| {
        let take = (PREFIX_LEN - got).min(p.len());
        prefix[got..got + take].copy_from_slice(&p[..take]);
        got += take;
        true
    })?;
    let v = uno_image::open(&prefix, len, policy).map_err(Error::as_str)?;
    for c in v.header.components() {
        let mut h = ComponentHasher::new(c);
        let mut hash_err: Option<Error> = None;
        // a component starts on a 4 KiB boundary (BadLayout otherwise); its length is exact
        read_bytes(b, done, off + c.offset, c.len, |p| match h.update(p) {
            Ok(()) => true,
            Err(e) => {
                hash_err = Some(e);
                false
            }
        })
        .map_err(|e| hash_err.map_or(e, Error::as_str))?;
        h.finish().map_err(Error::as_str)?;
    }
    Ok(v)
}

/// The record copies on uno-state at byte `state_off`: `pick` of both (`None`: neither is valid).
pub fn read_record(b: &mut Blk, done: Done, state_off: u64) -> Result<Option<Record>, &'static str> {
    let mut copies = [[0u8; RECORD_LEN]; 2];
    for (i, c) in copies.iter_mut().enumerate() {
        read_bytes(b, done, state_off + copy_offset(i as u64), blk::BLOCK, |p| {
            c.copy_from_slice(&p[..RECORD_LEN]);
            true
        })?;
    }
    Ok(pick(&copies[0], &copies[1]))
}

/// One record to its copy at `copy_offset(r.seq)` (the other copy keeps the previous record: a torn write
/// spoils only this one), a flush, then both copies read back and `pick` must return it.
pub fn put_record(b: &mut Blk, done: Done, state_off: u64, r: &Record) -> Result<(), &'static str> {
    let mut block = [0u8; blk::BLOCK as usize];
    block[..RECORD_LEN].copy_from_slice(&r.encode());
    write_bytes(b, done, state_off + copy_offset(r.seq), &block)?;
    if read_record(b, done, state_off)? != Some(*r) {
        return Err("uno-state: the record read back is not the one written");
    }
    Ok(())
}

/// The installer's record (docs/AB_SLOTS.md §5): its copy written, the other copy zeroed, a flush after each;
/// both read back and `pick` must return it.
pub fn write_record(b: &mut Blk, done: Done, state_off: u64, r: &Record) -> Result<(), &'static str> {
    write_bytes(b, done, state_off + copy_offset(r.seq + 1), &[0u8; blk::BLOCK as usize])?;
    put_record(b, done, state_off, r)
}

/// `len` bytes from byte `src` of the disk to byte `dst` (both multiples of 4 KiB; the last block whole), a
/// window's worth per batch: read into the window, write the same slices out; then one flush. No copy in memory.
pub fn copy_bytes(b: &mut Blk, done: Done, src: u64, dst: u64, len: u64) -> Result<(), &'static str> {
    if src % blk::BLOCK != 0 || dst % blk::BLOCK != 0 || len == 0 {
        return Err("copy: not block-aligned or empty");
    }
    let per = slices(b);
    let mut reqs = [(0u32, 0u16); 16];
    let mut pos = 0u64;
    while pos < len {
        let batch_at = pos;
        for code in [blk::REQ_READ, blk::REQ_WRITE] {
            let base = if code == blk::REQ_READ { src } else { dst };
            let mut at = batch_at;
            let mut n = 0usize;
            while n < per as usize && at < len {
                let take = CHUNK.min(len - at);
                let blocks = take.div_ceil(blk::BLOCK);
                let id = b.request(code, n as u64 * CHUNK, (base + at) / blk::BLOCK, blocks as u16).ok_or("copy: the driver's queue refused a request")?;
                reqs[n] = (id, blocks as u16);
                n += 1;
                at += take;
            }
            if !done(b, &reqs[..n]) {
                return Err("copy: a request failed or was not answered");
            }
            pos = at;
        }
    }
    let id = b.request(blk::REQ_FLUSH, 0, 0, 0).ok_or("flush: the driver's queue refused a request")?;
    if !done(b, &[(id, 0)]) {
        return Err("flush: failed or not answered");
    }
    Ok(())
}

/// The stand's update mailbox at the start of uno-data (docs/AB_STAND.md): `UNOUPDT1`, then the image's length
/// (u64), the image itself from +4096. What the gateway path will fill later; the stand's host script fills it.
pub const MAILBOX_MAGIC: &[u8; 8] = b"UNOUPDT1";
pub const MAILBOX_IMAGE_AT: u64 = 4096;
/// uno-data's layout (the data service of Spark): [0, 1 GiB) is this mailbox, the
/// device's data journal starts at 1 GiB. An offer never reaches past it.
pub const DATA_JOURNAL_AT: u64 = 1 << 30;
pub const MAILBOX_MAX: u64 = DATA_JOURNAL_AT - MAILBOX_IMAGE_AT;
/// The journal's head the installer zeroes (2 blocks at DATA_JOURNAL_AT): the partition GUIDs come from the
/// disk's serial, so without this a second install would find the previous owner's journal.
pub const DATA_JOURNAL_HEAD: u64 = 2 * blk::BLOCK;

/// The length of the update offered in the mailbox at `data_off`, if any.
pub fn mailbox_offer(b: &mut Blk, done: Done, data_off: u64) -> Result<Option<u64>, &'static str> {
    let mut head = [0u8; 16];
    read_bytes(b, done, data_off, blk::BLOCK, |p| {
        head.copy_from_slice(&p[..16]);
        true
    })?;
    if &head[..8] != MAILBOX_MAGIC {
        return Ok(None);
    }
    let len = u64::from_le_bytes(head[8..].try_into().unwrap());
    if len > MAILBOX_MAX {
        return Err("the offered update reaches past the mailbox (1 GiB of uno-data)");
    }
    Ok((len != 0).then_some(len))
}

/// The mailbox consumed: its first block zeroed and flushed (the image bytes stay; they are not an offer).
pub fn mailbox_clear(b: &mut Blk, done: Done, data_off: u64) -> Result<(), &'static str> {
    write_bytes(b, done, data_off, &[0u8; blk::BLOCK as usize])
}
