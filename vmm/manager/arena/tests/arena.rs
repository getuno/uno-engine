// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The arena against a model of the kernel's untyped and CNode rules.
use uno_arena::{Arena, CapSlot, Chunk, Error, Kernel, Obj, SlotBlocks, CHUNK_BITS, CHUNK_BYTES};

const CHUNKS: usize = 16;
const SLOTS: usize = 4096;

/// Kernel model: every chunk has a watermark and a list of the slots holding caps derived from it;
/// retype fails like seL4 does (not enough memory, destination slot occupied).
struct Model {
    watermark: [u32; CHUNKS],
    /// slot -> chunk + 1 it derives from (0: empty, u32::MAX: a foreign cap)
    slot: Vec<u32>,
    retypes: u32,
    revokes: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KErr {
    NotEnoughMemory,
    DeleteFirst,
}

impl Model {
    fn new() -> Self {
        Model { watermark: [0; CHUNKS], slot: vec![0; SLOTS], retypes: 0, revokes: 0 }
    }
    fn caps(&self) -> usize {
        self.slot.iter().filter(|s| **s != 0).count()
    }
    fn put_foreign(&mut self, slot: CapSlot) {
        assert_eq!(self.slot[slot as usize], 0);
        self.slot[slot as usize] = u32::MAX;
    }
}

impl Kernel for Model {
    type Error = KErr;
    fn retype(&mut self, chunk: Chunk, obj: Obj, dest: CapSlot, count: u32) -> Result<(), KErr> {
        let size = 1u32 << obj.size_bits;
        // seL4: the watermark restarts at 0 when the untyped has no children
        let has_children = self.slot.iter().any(|s| *s == chunk + 1);
        let free = if has_children { self.watermark[chunk as usize] } else { 0 };
        let start = (free + size - 1) & !(size - 1);
        if u64::from(start) + u64::from(size) * u64::from(count) > u64::from(CHUNK_BYTES) {
            return Err(KErr::NotEnoughMemory);
        }
        for s in dest..dest + count {
            if self.slot[s as usize] != 0 {
                return Err(KErr::DeleteFirst);
            }
        }
        for s in dest..dest + count {
            self.slot[s as usize] = chunk + 1;
        }
        self.watermark[chunk as usize] = start + size * count;
        self.retypes += 1;
        Ok(())
    }
    fn revoke(&mut self, chunk: Chunk) -> Result<(), KErr> {
        for s in self.slot.iter_mut() {
            if *s == chunk + 1 {
                *s = 0;
            }
        }
        self.revokes += 1;
        Ok(())
    }
    fn delete(&mut self, slot: CapSlot) -> Result<(), KErr> {
        self.slot[slot as usize] = 0;
        Ok(())
    }
}

const TCB: Obj = Obj { ty: 1, api_size_bits: 0, size_bits: 11 };
const PAGE: Obj = Obj { ty: 2, api_size_bits: 0, size_bits: 12 };
const VCPU: Obj = Obj { ty: 3, api_size_bits: 0, size_bits: 14 };
const LARGE: Obj = Obj { ty: 4, api_size_bits: 0, size_bits: CHUNK_BITS };

type A = Arena<4, 4, 8>;

fn blocks(store: &mut [u32]) -> SlotBlocks<'_> {
    SlotBlocks::new(store, 64, 256).unwrap()
}

#[test]
fn bump_allocation_mirrors_the_kernel_watermark() {
    let mut k = Model::new();
    let mut store = [0u32; 8];
    let mut sb = blocks(&mut store);
    let mut a = A::new();
    a.grant::<KErr>(3).unwrap();
    let t = a.alloc(&mut k, &mut sb, TCB, 1).unwrap();
    let p = a.alloc(&mut k, &mut sb, PAGE, 3).unwrap();
    let v = a.alloc(&mut k, &mut sb, VCPU, 1).unwrap();
    assert_eq!((t, p, v), (64, 65, 68));
    // 2 KiB, pad to 4 KiB, 3 pages, pad to 16 KiB, 16 KiB
    assert_eq!(k.watermark[3], 0x4000 + 0x4000);
    assert_eq!(a.usage().meta_bytes, u64::from(k.watermark[3]));
    assert_eq!(a.usage().slots, 5);
    assert_eq!(k.caps(), 5);
}

#[test]
fn moves_to_the_next_chunk_and_reports_out_of_memory() {
    let mut k = Model::new();
    let mut store = [0u32; 8];
    let mut sb = blocks(&mut store);
    let mut a = A::new();
    a.grant::<KErr>(0).unwrap();
    a.grant::<KErr>(1).unwrap();
    // 256 pages = 1 MiB per call, so two calls fill a chunk
    for _ in 0..4 {
        a.alloc(&mut k, &mut sb, PAGE, 256).unwrap();
    }
    assert_eq!(k.watermark[0], CHUNK_BYTES);
    assert_eq!(k.watermark[1], CHUNK_BYTES);
    assert_eq!(a.alloc(&mut k, &mut sb, PAGE, 1), Err(Error::OutOfMemory));
    assert_eq!(a.usage().blocks, 4);
    // the arena is at its block limit too
    a.grant::<KErr>(2).unwrap();
    assert_eq!(a.alloc(&mut k, &mut sb, PAGE, 1), Err(Error::OutOfSlots));
}

#[test]
fn revoke_then_release_returns_everything() {
    let mut k = Model::new();
    let mut store = [0u32; 8];
    let mut sb = blocks(&mut store);
    let before = sb.free();
    for round in 0..1000u32 {
        let mut a = A::new();
        a.grant::<KErr>(round % 4).unwrap();
        a.alloc(&mut k, &mut sb, TCB, 1).unwrap();
        a.alloc(&mut k, &mut sb, PAGE, 200).unwrap();
        let ram = 4 + round % 8;
        a.alloc_whole(&mut k, &mut sb, ram, LARGE).unwrap();
        let f = a.slots::<KErr>(&mut sb, 2).unwrap();
        k.put_foreign(f);
        k.put_foreign(f + 1);
        a.note_foreign::<KErr>(f).unwrap();
        a.note_foreign::<KErr>(f + 1).unwrap();
        assert!(!a.release(&mut sb), "foreign caps must be deleted first");
        a.delete_foreign(&mut k).unwrap();
        a.revoke_chunk(&mut k, ram).unwrap();
        for c in [round % 4] {
            a.revoke_chunk(&mut k, c).unwrap();
        }
        assert!(a.release(&mut sb));
        assert!(a.is_empty());
        assert_eq!(k.caps(), 0, "round {round}: capabilities left behind");
        assert_eq!(sb.free(), before, "round {round}: slot blocks leaked");
    }
    assert_eq!(k.revokes, 2000);
}

#[test]
fn a_reused_chunk_starts_from_zero() {
    let mut k = Model::new();
    let mut store = [0u32; 8];
    let mut sb = blocks(&mut store);
    let mut a = A::new();
    a.grant::<KErr>(5).unwrap();
    a.alloc(&mut k, &mut sb, PAGE, 250).unwrap();
    a.alloc(&mut k, &mut sb, PAGE, 250).unwrap();
    assert_eq!(k.watermark[5], 500 * 4096);
    a.revoke_chunk(&mut k, 5).unwrap();
    assert!(a.release(&mut sb));
    a.grant::<KErr>(5).unwrap();
    // would not fit above the old watermark
    a.alloc(&mut k, &mut sb, PAGE, 256).unwrap();
    assert_eq!(k.watermark[5], 256 * 4096);
}

#[test]
fn kernel_errors_are_reported_and_malformed_requests_refused() {
    let mut k = Model::new();
    let mut store = [0u32; 8];
    let mut sb = blocks(&mut store);
    let mut a = A::new();
    assert_eq!(a.alloc(&mut k, &mut sb, PAGE, 1), Err(Error::OutOfMemory));
    a.grant::<KErr>(0).unwrap();
    assert_eq!(a.alloc(&mut k, &mut sb, PAGE, 0), Err(Error::Limit));
    assert_eq!(a.alloc(&mut k, &mut sb, LARGE, 1), Err(Error::Limit));
    assert_eq!(a.alloc(&mut k, &mut sb, PAGE, 513), Err(Error::Limit));
    assert_eq!(a.alloc_whole(&mut k, &mut sb, 1, PAGE), Err(Error::Limit));
    assert_eq!(a.slots::<KErr>(&mut sb, 257), Err(Error::Limit));
    // a slot that is not empty: the kernel says so, the arena passes it on
    k.put_foreign(64);
    assert_eq!(a.alloc(&mut k, &mut sb, PAGE, 1), Err(Error::Kernel(KErr::DeleteFirst)));
    // a whole-chunk object from a chunk that is in use
    a.alloc(&mut k, &mut sb, PAGE, 1).unwrap();
    assert_eq!(a.alloc_whole(&mut k, &mut sb, 0, LARGE), Err(Error::Kernel(KErr::NotEnoughMemory)));
    for _ in 0..4 {
        assert!(a.grant::<KErr>(9).is_ok() || a.usage().meta_chunks == 4);
    }
    assert_eq!(a.grant::<KErr>(9), Err(Error::Limit));
}

#[test]
fn slot_blocks_run_out_and_come_back() {
    let mut store = [0u32; 2];
    let mut sb = SlotBlocks::new(&mut store, 0, 4).unwrap();
    let mut a: Arena<1, 4, 1> = Arena::new();
    let mut b: Arena<1, 4, 1> = Arena::new();
    assert_eq!(a.slots::<KErr>(&mut sb, 3), Ok(0));
    // 2 do not fit in the 1 slot left of the block: a new block, the old slot is skipped
    assert_eq!(a.slots::<KErr>(&mut sb, 2), Ok(4));
    assert_eq!(b.slots::<KErr>(&mut sb, 1), Err(Error::OutOfSlots));
    assert!(a.release(&mut sb));
    assert_eq!(sb.free(), 2);
    assert_eq!(b.slots::<KErr>(&mut sb, 4), Ok(4));
    assert!(SlotBlocks::new(&mut [0u32; 2], u32::MAX, 4).is_none());
    assert!(SlotBlocks::new(&mut [0u32; 2], 0, 0).is_none());
}

#[test]
fn slot_blocks_room_check_boundaries() {
    let mut store = [0u32; 2];
    let mut sb = SlotBlocks::new(&mut store, 0, 4).unwrap();
    assert_eq!(sb.blocks_for_slots(0), 0);
    assert_eq!(sb.blocks_for_slots(1), 1);
    assert_eq!(sb.blocks_for_slots(4), 1);
    assert_eq!(sb.blocks_for_slots(5), 2);
    assert_eq!(sb.blocks_for_slots(8), 2);
    assert_eq!(sb.blocks_for_slots(9), 3);

    assert!(sb.has_room_for_slots(0));
    assert!(sb.has_room_for_slots(8));
    assert!(!sb.has_room_for_slots(9));

    let mut a: Arena<1, 2, 1> = Arena::new();
    assert_eq!(a.slots::<KErr>(&mut sb, 1), Ok(0));
    assert!(sb.has_room_for_slots(4));
    assert!(!sb.has_room_for_slots(5));
}

#[test]
fn an_untouched_metadata_chunk_can_be_taken_whole() {
    let mut k = Model::new();
    let mut store = [0u32; 8];
    let mut sb = blocks(&mut store);
    let mut a = A::new();
    assert_eq!(a.take_meta(), None);
    for c in [1, 2, 3] {
        a.grant::<KErr>(c).unwrap();
    }
    a.alloc(&mut k, &mut sb, PAGE, 1).unwrap();
    assert_eq!(a.take_meta(), Some(3));
    a.alloc_whole(&mut k, &mut sb, 3, LARGE).unwrap();
    assert_eq!(a.take_meta(), Some(2));
    // chunk 1 is in use: it stays
    assert_eq!(a.take_meta(), None);
    assert_eq!(a.meta_chunks(), &[1]);
    assert_eq!(a.usage().whole_chunks, 1);
}

#[test]
fn slot_block_reservation_prevents_overcommit_and_converts_on_alloc() {
    // 3 blocks of 4 slots each. VM A needs 5 slots total (2 blocks): 4 at build + 1 later.
    let mut store = [0u32; 3];
    let mut sb = SlotBlocks::new(&mut store, 0, 4).unwrap();
    let mut a: Arena<1, 4, 1> = Arena::new();
    let mut b: Arena<1, 4, 1> = Arena::new();

    assert_eq!(sb.free(), 3);
    assert_eq!(sb.reserved(), 0);
    assert_eq!(sb.available(), 3);

    // Reserve 2 blocks for A before its build allocations.
    a.reserve_slots::<KErr>(&mut sb, 5).unwrap();
    assert_eq!(sb.free(), 3);
    assert_eq!(sb.reserved(), 2);
    assert_eq!(sb.available(), 1);
    assert_eq!(a.reserved_blocks(), 2);

    // Build takes 4 slots -> 1 block converted from reserved to allocated; available stays 1.
    assert_eq!(a.slots::<KErr>(&mut sb, 4), Ok(0));
    assert_eq!(sb.free(), 2);
    assert_eq!(sb.reserved(), 1);
    assert_eq!(sb.available(), 1);
    assert_eq!(a.reserved_blocks(), 1);

    // VM B wants 2 blocks (5 slots): must be refused because only 1 unreserved block remains.
    assert!(!sb.has_room_for_slots(5));
    assert_eq!(b.reserve_slots::<KErr>(&mut sb, 5), Err(Error::OutOfSlots));

    // Unreserved arena B can take the 1 available block, but CANNOT steal A's reserved block.
    assert_eq!(b.slots::<KErr>(&mut sb, 4), Ok(4));
    assert_eq!(sb.free(), 1);
    assert_eq!(sb.reserved(), 1);
    assert_eq!(sb.available(), 0);
    assert_eq!(b.slots::<KErr>(&mut sb, 1), Err(Error::OutOfSlots));

    // A's delayed on-demand allocation (ram_place) converts its reserved block seamlessly.
    assert_eq!(a.slots::<KErr>(&mut sb, 1), Ok(8));
    assert_eq!(sb.free(), 0);
    assert_eq!(sb.reserved(), 0);
    assert_eq!(sb.available(), 0);
    assert_eq!(a.reserved_blocks(), 0);

    // Releasing both arenas restores all blocks and leaves zero reservation.
    assert!(a.release(&mut sb));
    assert!(b.release(&mut sb));
    assert_eq!(sb.free(), 3);
    assert_eq!(sb.reserved(), 0);
    assert_eq!(sb.available(), 3);
}

#[test]
fn release_and_unreserve_return_unused_reserved_blocks_even_on_quarantine() {
    let mut store = [0u32; 3];
    let mut sb = SlotBlocks::new(&mut store, 0, 4).unwrap();
    let mut a: Arena<1, 4, 2> = Arena::new();

    // Reserve 2 blocks, take 1 block, destroy BEFORE taking the 2nd block.
    a.reserve_slots::<KErr>(&mut sb, 5).unwrap();
    assert_eq!(a.slots::<KErr>(&mut sb, 2), Ok(0));
    assert_eq!(sb.free(), 2);
    assert_eq!(sb.reserved(), 1);
    assert_eq!(sb.available(), 1);

    // Quarantine case: foreign cap still recorded -> release returns false and keeps the 1 used
    // block, but still drops the unused 1-block reservation so new VMs can use it.
    a.note_foreign::<KErr>(0).unwrap();
    assert!(!a.release(&mut sb));
    assert_eq!(sb.free(), 2);
    assert_eq!(sb.reserved(), 0);
    assert_eq!(sb.available(), 2);
    assert_eq!(a.reserved_blocks(), 0);

    // Once foreign cap is deleted, release returns the used block too.
    let mut k = Model::new();
    a.delete_foreign(&mut k).unwrap();
    assert!(a.release(&mut sb));
    assert_eq!(sb.free(), 3);
    assert_eq!(sb.available(), 3);
}
