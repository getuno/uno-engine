// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Arena allocator for seL4 cells: "chunks + bump + `Revoke`".
//!
//! This is the small kernel-facing core the VM manager shares in spirit with the Spark cell
//! manager (VMM_PLAN §5, §12); it is kept free of everything VM-specific so the two can be merged.
//! It does not call seL4 itself: the three kernel operations it needs are the [`Kernel`] trait,
//! so the crate builds and is tested on a plain host (`make m1-test`).
//!
//! The model:
//!
//! * memory is handed out in **chunks**: untyped capabilities of 2^[`CHUNK_BITS`] bytes that stay in
//!   the manager's CSpace for the life of the system. A chunk is named by its number;
//! * a cell's **arena** is a set of chunks plus a set of **cap-slot blocks**. Kernel objects are
//!   retyped from the arena's metadata chunks in bump order ([`Arena::alloc`]); an object that
//!   fills a whole chunk (a 2 MiB frame) is retyped from a chunk of its own
//!   ([`Arena::alloc_whole`]). The capability of every object lands in a slot of the arena's blocks;
//! * **nothing is freed object by object.** A chunk is reclaimed by [`Arena::revoke_chunk`]
//!   (`seL4_CNode_Revoke` on its untyped): every object retyped from it and every capability
//!   derived from those is gone, and the slots they occupied are empty again. The kernel zeroes
//!   the used part of the chunk at its next retype;
//! * the only capabilities in an arena's slots that a `Revoke` does not remove are copies of
//!   capabilities that belong to somebody else (read-only frames of a shared program image). They
//!   are recorded ([`Arena::note_foreign`]) and deleted one by one in [`Arena::delete_foreign`];
//! * when every chunk has been revoked and the foreign caps deleted, [`Arena::release`] returns the
//!   slot blocks. If a revoke failed the arena must **not** be released: its slots may still hold
//!   capabilities (the VM is quarantined, VM manager model §"quarantine").
//!
//! The arena mirrors the kernel's untyped watermark (objects are aligned to their own size) only
//! to know when to move on to the next metadata chunk and to report usage; the kernel remains
//! the authority, and a retype it refuses is reported, never papered over.
#![no_std]
#![forbid(unsafe_code)]

/// log2 of the chunk size: 2 MiB.
pub const CHUNK_BITS: u8 = 21;
/// Chunk size in bytes.
pub const CHUNK_BYTES: u32 = 1 << CHUNK_BITS;

/// Number of a chunk (an index into the manager's table of 2 MiB untyped capabilities).
pub type Chunk = u32;
/// Index of a capability slot in the manager's CNode.
pub type CapSlot = u32;

/// What to retype: an opaque kernel object type plus the two sizes the kernel API uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Obj {
    /// `seL4_ObjectType` value (opaque here).
    pub ty: u32,
    /// The `size_bits` argument of `seL4_Untyped_Retype` (0 for fixed-size objects).
    pub api_size_bits: u8,
    /// log2 of the bytes one object takes from the untyped.
    pub size_bits: u8,
}

/// The kernel operations the allocator needs.
pub trait Kernel {
    type Error: Copy + core::fmt::Debug;
    /// `seL4_Untyped_Retype`: `count` objects from the untyped of `chunk` into the consecutive
    /// slots starting at `dest`.
    fn retype(&mut self, chunk: Chunk, obj: Obj, dest: CapSlot, count: u32) -> Result<(), Self::Error>;
    /// `seL4_CNode_Revoke` on the untyped of `chunk`.
    fn revoke(&mut self, chunk: Chunk) -> Result<(), Self::Error>;
    /// `seL4_CNode_Delete` on a slot (deleting an empty slot is not an error).
    fn delete(&mut self, slot: CapSlot) -> Result<(), Self::Error>;
}

/// Why an allocation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// The metadata chunks of the arena are used up.
    OutOfMemory,
    /// No slot block left in the manager's CNode, or the arena holds its maximum of blocks.
    OutOfSlots,
    /// The arena cannot record more chunks / foreign capabilities, or the request is malformed.
    Limit,
    /// The kernel refused.
    Kernel(E),
}

/// Fixed-size blocks of consecutive capability slots: the unit in which arenas take CNode space.
pub struct SlotBlocks<'a> {
    free: &'a mut [u32],
    nfree: usize,
    /// Blocks promised to arenas for future on-demand allocations (not yet taken via `take`).
    /// Invariant: `reserved <= nfree`.
    reserved: u32,
    base: CapSlot,
    block_slots: u32,
}

impl<'a> SlotBlocks<'a> {
    /// `free.len()` blocks of `block_slots` slots each, the first block starting at `base`.
    pub fn new(free: &'a mut [u32], base: CapSlot, block_slots: u32) -> Option<Self> {
        let n = u32::try_from(free.len()).ok()?;
        if block_slots == 0 || n.checked_mul(block_slots)?.checked_add(base).is_none() {
            return None;
        }
        // top of the stack is block 0
        for (b, f) in (0..n).rev().zip(free.iter_mut()) {
            *f = b;
        }
        let nfree = free.len();
        Some(SlotBlocks { free, nfree, reserved: 0, base, block_slots })
    }

    pub fn block_slots(&self) -> u32 {
        self.block_slots
    }

    pub fn total(&self) -> u32 {
        self.free.len() as u32
    }

    pub fn free(&self) -> u32 {
        self.nfree as u32
    }

    /// Free blocks currently reserved for existing arenas' future on-demand allocations.
    pub fn reserved(&self) -> u32 {
        self.reserved
    }

    /// Free blocks available to new arenas (excludes blocks reserved for existing arenas).
    pub fn available(&self) -> u32 {
        self.free().saturating_sub(self.reserved)
    }

    /// Number of whole slot blocks needed to hold `slots` capability slots (`0` for `0`).
    pub fn blocks_for_slots(&self, slots: u32) -> u32 {
        slots.div_ceil(self.block_slots)
    }

    /// True if enough unreserved free slot blocks remain to cover `slots` capability slots.
    pub fn has_room_for_slots(&self, slots: u32) -> bool {
        self.blocks_for_slots(slots) <= self.available()
    }

    fn take(&mut self) -> Option<CapSlot> {
        let top = self.nfree.checked_sub(1)?;
        let b = *self.free.get(top)?;
        self.nfree = top;
        Some(self.base + b * self.block_slots)
    }

    fn take_available(&mut self) -> Option<CapSlot> {
        if self.available() == 0 {
            return None;
        }
        self.take()
    }

    fn take_reserved(&mut self) -> Option<CapSlot> {
        if self.reserved == 0 {
            return None;
        }
        let first = self.take()?;
        self.reserved -= 1;
        Some(first)
    }

    fn give(&mut self, first: CapSlot) {
        let b = (first - self.base) / self.block_slots;
        if let Some(f) = self.free.get_mut(self.nfree) {
            *f = b;
            self.nfree += 1;
        }
    }
}

/// What an arena holds, for reports and leak checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Metadata chunks granted.
    pub meta_chunks: u32,
    /// Bytes retyped from them (the watermarks, summed).
    pub meta_bytes: u64,
    /// Whole-chunk objects created.
    pub whole_chunks: u32,
    /// Slot blocks held and slots used in them.
    pub blocks: u32,
    pub slots: u32,
    /// Foreign capabilities recorded and not yet deleted.
    pub foreign: u32,
}

/// One cell's arena. `MC`: most metadata chunks, `MB`: most slot blocks, `MF`: most foreign caps.
pub struct Arena<const MC: usize, const MB: usize, const MF: usize> {
    meta: [Chunk; MC],
    nmeta: usize,
    /// Metadata chunk currently allocated from, and the bytes used in it.
    cur: usize,
    used: u32,
    meta_bytes: u64,
    whole: u32,
    blocks: [CapSlot; MB],
    nblocks: usize,
    /// Unallocated blocks reserved in `SlotBlocks` for this arena's future allocations.
    reserved_blocks: u32,
    /// Slots used in the last block.
    in_block: u32,
    slots: u32,
    foreign: [CapSlot; MF],
    nforeign: usize,
}

impl<const MC: usize, const MB: usize, const MF: usize> Default for Arena<MC, MB, MF> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MC: usize, const MB: usize, const MF: usize> Arena<MC, MB, MF> {
    pub const fn new() -> Self {
        Arena {
            meta: [0; MC],
            nmeta: 0,
            cur: 0,
            used: 0,
            meta_bytes: 0,
            whole: 0,
            blocks: [0; MB],
            nblocks: 0,
            reserved_blocks: 0,
            in_block: 0,
            slots: 0,
            foreign: [0; MF],
            nforeign: 0,
        }
    }

    /// True if the arena holds nothing: no chunk, no slot block, no foreign capability, no reserve.
    pub fn is_empty(&self) -> bool {
        self.nmeta == 0 && self.nblocks == 0 && self.nforeign == 0 && self.whole == 0 && self.reserved_blocks == 0
    }

    /// Slot blocks currently reserved in `SlotBlocks` for this arena's future on-demand allocations.
    pub fn reserved_blocks(&self) -> u32 {
        self.reserved_blocks
    }

    /// Reserve enough whole slot blocks in `sb` so that this arena's held + reserved blocks cover
    /// at least `total_slots` capability slots. Subsequent block allocations in [`Arena::slots`]
    /// convert reserved blocks into allocated blocks without reducing [`SlotBlocks::available`].
    pub fn reserve_slots<E>(&mut self, sb: &mut SlotBlocks<'_>, total_slots: u32) -> Result<(), Error<E>> {
        let want_total = sb.blocks_for_slots(total_slots);
        if want_total as usize > MB {
            return Err(Error::OutOfSlots);
        }
        let held = (self.nblocks as u32).saturating_add(self.reserved_blocks);
        let need_more = want_total.saturating_sub(held);
        if need_more > sb.available() {
            return Err(Error::OutOfSlots);
        }
        sb.reserved += need_more;
        self.reserved_blocks += need_more;
        Ok(())
    }

    /// Return any unused slot-block reservation held by this arena back to `sb.available()`.
    pub fn unreserve(&mut self, sb: &mut SlotBlocks<'_>) {
        if self.reserved_blocks > 0 {
            sb.reserved = sb.reserved.saturating_sub(self.reserved_blocks);
            self.reserved_blocks = 0;
        }
    }

    pub fn usage(&self) -> Usage {
        Usage {
            meta_chunks: self.nmeta as u32,
            meta_bytes: self.meta_bytes,
            whole_chunks: self.whole,
            blocks: self.nblocks as u32,
            slots: self.slots,
            foreign: self.nforeign as u32,
        }
    }

    /// Add a metadata chunk (it must be free: never retyped since its last revoke).
    pub fn grant<E>(&mut self, chunk: Chunk) -> Result<(), Error<E>> {
        let slot = self.meta.get_mut(self.nmeta).ok_or(Error::Limit)?;
        *slot = chunk;
        self.nmeta += 1;
        Ok(())
    }

    /// Take the most recently granted metadata chunk back out of the bump allocator, to be used
    /// whole ([`Arena::alloc_whole`]). `None` if it has already been allocated from.
    pub fn take_meta(&mut self) -> Option<Chunk> {
        let last = self.nmeta.checked_sub(1)?;
        if last < self.cur || (last == self.cur && self.used != 0) {
            return None;
        }
        self.nmeta = last;
        self.meta.get(last).copied()
    }

    /// `n` consecutive capability slots (`1 ..= block size`). They stay with the arena until
    /// [`Arena::release`].
    pub fn slots<E>(&mut self, sb: &mut SlotBlocks<'_>, n: u32) -> Result<CapSlot, Error<E>> {
        if n == 0 || n > sb.block_slots {
            return Err(Error::Limit);
        }
        let room = if self.nblocks == 0 { 0 } else { sb.block_slots - self.in_block };
        if n > room {
            if self.nblocks >= MB {
                return Err(Error::OutOfSlots);
            }
            let first = if self.reserved_blocks > 0 {
                let b = sb.take_reserved().ok_or(Error::OutOfSlots)?;
                self.reserved_blocks -= 1;
                b
            } else {
                sb.take_available().ok_or(Error::OutOfSlots)?
            };
            if let Some(b) = self.blocks.get_mut(self.nblocks) {
                *b = first;
            }
            self.nblocks += 1;
            self.in_block = 0;
        }
        let base = self.blocks.get(self.nblocks - 1).copied().ok_or(Error::OutOfSlots)?;
        let first = base + self.in_block;
        self.in_block += n;
        self.slots += n;
        Ok(first)
    }

    /// Retype `count` objects from the metadata chunks; returns the slot of the first capability.
    /// Moves to the next metadata chunk when the current one cannot hold them (the rest of the
    /// current chunk is then left unused: bump allocation, no back-filling).
    pub fn alloc<K: Kernel>(
        &mut self,
        k: &mut K,
        sb: &mut SlotBlocks<'_>,
        obj: Obj,
        count: u32,
    ) -> Result<CapSlot, Error<K::Error>> {
        if count == 0 || obj.size_bits >= CHUNK_BITS || obj.size_bits == 0 {
            return Err(Error::Limit);
        }
        let size = 1u32 << obj.size_bits;
        let bytes = size.checked_mul(count).filter(|b| *b <= CHUNK_BYTES).ok_or(Error::Limit)?;
        loop {
            if self.cur >= self.nmeta {
                return Err(Error::OutOfMemory);
            }
            let start = (self.used + size - 1) & !(size - 1);
            if start.checked_add(bytes).is_some_and(|end| end <= CHUNK_BYTES) {
                let chunk = self.meta.get(self.cur).copied().ok_or(Error::OutOfMemory)?;
                let dest = self.slots(sb, count)?;
                k.retype(chunk, obj, dest, count).map_err(Error::Kernel)?;
                self.meta_bytes += u64::from(start + bytes - self.used);
                self.used = start + bytes;
                return Ok(dest);
            }
            self.cur += 1;
            self.used = 0;
        }
    }

    /// Retype one object that fills the whole of `chunk` (which must be free and is not one of
    /// the metadata chunks: the caller accounts for it and revokes it by number).
    pub fn alloc_whole<K: Kernel>(
        &mut self,
        k: &mut K,
        sb: &mut SlotBlocks<'_>,
        chunk: Chunk,
        obj: Obj,
    ) -> Result<CapSlot, Error<K::Error>> {
        if obj.size_bits != CHUNK_BITS {
            return Err(Error::Limit);
        }
        let dest = self.slots(sb, 1)?;
        k.retype(chunk, obj, dest, 1).map_err(Error::Kernel)?;
        self.whole += 1;
        Ok(dest)
    }

    /// Record that `slot` (one of this arena's slots) holds a capability a `Revoke` of the
    /// arena's chunks will not remove.
    pub fn note_foreign<E>(&mut self, slot: CapSlot) -> Result<(), Error<E>> {
        let f = self.foreign.get_mut(self.nforeign).ok_or(Error::Limit)?;
        *f = slot;
        self.nforeign += 1;
        Ok(())
    }

    /// True if one more foreign capability can be recorded.
    pub fn foreign_room(&self) -> bool {
        self.nforeign < MF
    }

    /// Delete the recorded foreign capabilities. Stops at the first kernel error (the rest stay
    /// recorded, so the call can be repeated).
    pub fn delete_foreign<K: Kernel>(&mut self, k: &mut K) -> Result<(), K::Error> {
        while let Some(i) = self.nforeign.checked_sub(1) {
            if let Some(slot) = self.foreign.get(i).copied() {
                k.delete(slot)?;
            }
            self.nforeign = i;
        }
        Ok(())
    }

    /// The metadata chunks, in the order they were granted.
    pub fn meta_chunks(&self) -> &[Chunk] {
        self.meta.get(..self.nmeta).unwrap_or(&[])
    }

    /// `Revoke` a chunk the cell used (metadata or whole). The arena keeps no per-chunk state
    /// beyond the list of metadata chunks, so any chunk number is accepted; revoking a chunk
    /// that was never retyped is a no-op in the kernel.
    pub fn revoke_chunk<K: Kernel>(&mut self, k: &mut K, chunk: Chunk) -> Result<(), K::Error> {
        k.revoke(chunk)
    }

    /// Forget everything and return the slot blocks. Only after every chunk of the cell has been
    /// revoked and [`Arena::delete_foreign`] has succeeded; returns `false` (and keeps the blocks)
    /// if foreign capabilities are still recorded.
    pub fn release(&mut self, sb: &mut SlotBlocks<'_>) -> bool {
        self.unreserve(sb);
        if self.nforeign != 0 {
            return false;
        }
        for b in self.blocks.iter().take(self.nblocks) {
            sb.give(*b);
        }
        *self = Self::new();
        true
    }
}
