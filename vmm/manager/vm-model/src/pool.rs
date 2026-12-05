// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The shared memory pool: 2 MiB chunks and who owns each of them.
//!
//! Two caller-supplied arrays, one entry per chunk: `owner` (0 = free, else the owning slot + 1,
//! with the top bit set for a metadata chunk) and `free`, a stack of free chunk numbers. Taking
//! and returning a chunk is O(1); finding the chunks of a VM being destroyed is a bounded scan.
//!
//! A pool made with [`Pool::with_shares`] can also hold chunks shared by several VMs of one account
//! after a fork (`docs/F1_FORK_DESIGN.md` §3): such a chunk has no owning slot, only a reference count
//! in a third array. Whoever drops the last reference revokes the chunk and returns it with
//! [`Pool::release_shared`]; while one reference is left, its holder may take the chunk back as its own
//! ([`Pool::adopt`]). Which VMs hold the references is the backend's mapping, not the pool's business.

/// Number of a 2 MiB chunk in the pool.
pub type Chunk = u32;

const FREE: u16 = 0;
const META: u16 = 0x8000;
const SLOT_MASK: u16 = 0x7fff;
const MARK: u16 = 0xffff;
/// A shared RAM chunk: never a slot (`alloc` refuses slots at or above `SLOT_MASK - 1`).
const SHARED: u16 = SLOT_MASK;
/// References a shared chunk can have.
pub const SHARE_MAX: u8 = u8::MAX;

/// Result of [`Pool::next_owned`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scan {
    /// This chunk belongs to the slot.
    Found(Chunk),
    /// The scan budget ran out; continue from this chunk.
    Budget(Chunk),
    /// No chunk at or after the start belongs to the slot.
    End,
}

/// The pool.
pub struct Pool<'a> {
    owner: &'a mut [u16],
    free: &'a mut [Chunk],
    nfree: usize,
    /// References of each shared chunk; empty for a pool without sharing.
    refs: &'a mut [u8],
}

impl<'a> Pool<'a> {
    /// A pool of `owner.len()` free chunks. `None` if the two arrays differ in length or the pool
    /// is too large to number its chunks.
    pub fn new(owner: &'a mut [u16], free: &'a mut [Chunk]) -> Option<Self> {
        let n = owner.len();
        if free.len() != n || u32::try_from(n).is_err() {
            return None;
        }
        owner.fill(FREE);
        // top of the stack is chunk 0
        for (chunk, f) in (0..n as u32).rev().zip(free.iter_mut()) {
            *f = chunk;
        }
        Some(Pool { owner, free, nfree: n, refs: Default::default() })
    }

    /// A pool that can also share chunks: `refs` has one counter per chunk.
    pub fn with_shares(owner: &'a mut [u16], free: &'a mut [Chunk], refs: &'a mut [u8]) -> Option<Self> {
        if refs.len() != owner.len() {
            return None;
        }
        let mut pool = Pool::new(owner, free)?;
        refs.fill(0);
        pool.refs = refs;
        Some(pool)
    }

    /// Was the pool made with [`Pool::with_shares`]?
    pub fn can_share(&self) -> bool {
        !self.refs.is_empty()
    }

    /// Chunks in the pool.
    pub fn total(&self) -> u32 {
        self.owner.len() as u32
    }

    /// Chunks not assigned to any VM.
    pub fn free(&self) -> u32 {
        self.nfree as u32
    }

    /// Assign a free chunk to `slot`. `None` if the pool is empty.
    pub fn alloc(&mut self, slot: u16, meta: bool) -> Option<Chunk> {
        if slot >= SLOT_MASK - 1 {
            return None;
        }
        let top = self.nfree.checked_sub(1)?;
        let chunk = *self.free.get(top)?;
        let owner = self.owner.get_mut(chunk as usize)?;
        if *owner != FREE {
            // The free list names a chunk that has an owner: refuse rather than grant it twice.
            return None;
        }
        *owner = (slot + 1) | if meta { META } else { 0 };
        self.nfree = top;
        Some(chunk)
    }

    /// Return a chunk to the pool. `false`, and nothing changes, unless it belongs to `slot`.
    pub fn release(&mut self, chunk: Chunk, slot: u16) -> bool {
        let Some(owner) = self.owner.get_mut(chunk as usize) else {
            return false;
        };
        if *owner == FREE || *owner == MARK || *owner == SHARED || (*owner & SLOT_MASK) != slot.wrapping_add(1) {
            return false;
        }
        let Some(top) = self.free.get_mut(self.nfree) else {
            return false;
        };
        *top = chunk;
        *owner = FREE;
        self.nfree += 1;
        true
    }

    /// Who owns the chunk: `(slot, is_metadata)`; `None` if it is free, shared or out of range.
    pub fn owner_of(&self, chunk: Chunk) -> Option<(u16, bool)> {
        let owner = *self.owner.get(chunk as usize)?;
        if owner == FREE || owner == MARK || owner == SHARED {
            return None;
        }
        Some(((owner & SLOT_MASK) - 1, owner & META != 0))
    }

    /// References of a shared chunk; `None` if it is not shared (or out of range).
    pub fn shared_refs(&self, chunk: Chunk) -> Option<u8> {
        if *self.owner.get(chunk as usize)? != SHARED {
            return None;
        }
        self.refs.get(chunk as usize).copied()
    }

    /// A fork: the RAM chunk of `slot` becomes shared by it and `more` other VMs. `false`, and
    /// nothing changes, unless the pool can share, the chunk is a RAM chunk of `slot`, and
    /// `more` is 1 ..= `SHARE_MAX - 1`.
    pub fn share(&mut self, chunk: Chunk, slot: u16, more: u8) -> bool {
        if more == 0 || more == SHARE_MAX || self.owner_of(chunk) != Some((slot, false)) {
            return false;
        }
        let (Some(owner), Some(refs)) = (self.owner.get_mut(chunk as usize), self.refs.get_mut(chunk as usize)) else {
            return false;
        };
        *owner = SHARED;
        *refs = more + 1;
        true
    }

    /// A fork of a VM that already shares the chunk: `more` references more. `false`, and nothing
    /// changes, unless the chunk is shared, still referenced, and the count stays within `SHARE_MAX`.
    pub fn share_more(&mut self, chunk: Chunk, more: u8) -> bool {
        match self.shared_refs(chunk) {
            Some(n) if n > 0 && more > 0 => match n.checked_add(more) {
                Some(total) => {
                    if let Some(r) = self.refs.get_mut(chunk as usize) {
                        *r = total;
                    }
                    true
                }
                None => false,
            },
            _ => false,
        }
    }

    /// One VM let go of a shared chunk (copy on write, `MEM_RELEASE`, DESTROY). The references
    /// left; at 0 the chunk waits for its revoke and [`Pool::release_shared`]. `None`, and nothing
    /// changes, if the chunk is not shared or has no reference left.
    pub fn share_drop(&mut self, chunk: Chunk) -> Option<u8> {
        let n = self.shared_refs(chunk)?.checked_sub(1)?;
        *self.refs.get_mut(chunk as usize)? = n;
        Some(n)
    }

    /// The last holder of a shared chunk takes it back as its own RAM chunk (write access again,
    /// without a copy). `false`, and nothing changes, unless exactly one reference is left.
    pub fn adopt(&mut self, chunk: Chunk, slot: u16) -> bool {
        if slot >= SLOT_MASK - 1 || self.shared_refs(chunk) != Some(1) {
            return false;
        }
        let (Some(owner), Some(refs)) = (self.owner.get_mut(chunk as usize), self.refs.get_mut(chunk as usize)) else {
            return false;
        };
        *owner = slot + 1;
        *refs = 0;
        true
    }

    /// A shared chunk without references, revoked by the caller, goes back to the pool. `false`, and
    /// nothing changes, unless it is shared with no reference left.
    pub fn release_shared(&mut self, chunk: Chunk) -> bool {
        if self.shared_refs(chunk) != Some(0) {
            return false;
        }
        let Some(top) = self.free.get_mut(self.nfree) else {
            return false;
        };
        *top = chunk;
        if let Some(owner) = self.owner.get_mut(chunk as usize) {
            *owner = FREE;
        }
        self.nfree += 1;
        true
    }

    /// Shared chunks and the references they have in all.
    pub fn count_shared(&self) -> (u32, u32) {
        let mut chunks = 0u32;
        let mut refs = 0u32;
        for (owner, r) in self.owner.iter().zip(self.refs.iter()) {
            if *owner == SHARED {
                chunks += 1;
                refs += u32::from(*r);
            }
        }
        (chunks, refs)
    }

    /// The first chunk at or after `from` that belongs to `slot`, looking at no more than `limit`
    /// entries.
    pub fn next_owned(&self, slot: u16, from: Chunk, limit: u32) -> Scan {
        let want = slot.wrapping_add(1);
        let start = from as usize;
        let Some(tail) = self.owner.get(start..) else {
            return Scan::End;
        };
        for (i, owner) in tail.iter().enumerate().take(limit as usize) {
            if *owner != FREE && *owner != SHARED && (*owner & SLOT_MASK) == want {
                return Scan::Found((start + i) as u32);
            }
        }
        if tail.len() <= limit as usize {
            Scan::End
        } else {
            Scan::Budget(from.saturating_add(limit))
        }
    }

    /// Add to `ram[slot]` / `meta[slot]` the number of chunks each slot owns.
    pub fn count_owned(&self, ram: &mut [u32], meta: &mut [u32]) {
        for owner in self.owner.iter() {
            if *owner == FREE || *owner == SHARED {
                continue;
            }
            let slot = usize::from((*owner & SLOT_MASK).wrapping_sub(1));
            let counts = if *owner & META != 0 { &mut *meta } else { &mut *ram };
            if let Some(c) = counts.get_mut(slot) {
                *c += 1;
            }
        }
    }

    /// Full self-check (O(pool)): every chunk is either owned or on the free stack exactly once.
    pub fn is_consistent(&mut self) -> bool {
        let Some(stack) = self.free.get(..self.nfree) else {
            return false;
        };
        // Mark every chunk on the free stack; a chunk that is owned or already marked is an error.
        let mut ok = true;
        let mut marked = 0usize;
        for chunk in stack {
            match self.owner.get_mut(*chunk as usize) {
                Some(owner) if *owner == FREE => {
                    *owner = MARK;
                    marked += 1;
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        // Nothing unmarked may be free: a free chunk missing from the stack is leaked.
        let mut owned = 0usize;
        for owner in self.owner.iter_mut() {
            if *owner == MARK {
                *owner = FREE;
            } else if *owner == FREE {
                ok = false;
            } else {
                owned += 1;
            }
        }
        // A reference count belongs to a shared chunk only.
        for (i, r) in self.refs.iter().enumerate() {
            if *r != 0 && self.owner.get(i) != Some(&SHARED) {
                ok = false;
            }
        }
        if self.refs.is_empty() && self.owner.contains(&SHARED) {
            ok = false;
        }
        ok && marked == self.nfree && marked + owned == self.owner.len()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn alloc_release_and_ownership() {
        let (mut owner, mut free) = (vec![0u16; 8], vec![0u32; 8]);
        let mut p = Pool::new(&mut owner, &mut free).unwrap();
        assert_eq!((p.total(), p.free()), (8, 8));
        assert!(p.is_consistent());

        let a = p.alloc(3, false).unwrap();
        let b = p.alloc(3, true).unwrap();
        let c = p.alloc(200, false).unwrap();
        assert_eq!((a, b, c), (0, 1, 2), "chunks are handed out from 0 up");
        assert_eq!(p.owner_of(a), Some((3, false)));
        assert_eq!(p.owner_of(b), Some((3, true)));
        assert_eq!(p.owner_of(c), Some((200, false)));
        assert_eq!(p.owner_of(7), None);
        assert_eq!(p.owner_of(8), None);
        assert_eq!(p.free(), 5);

        // only the owner can return a chunk, and only once
        assert!(!p.release(a, 4));
        assert!(!p.release(7, 3), "a free chunk cannot be released");
        assert!(!p.release(99, 3), "out of range");
        assert!(p.release(a, 3));
        assert!(!p.release(a, 3), "double release");
        assert_eq!(p.free(), 6);
        assert!(p.is_consistent());

        let (mut ram, mut meta) = ([0u32; 256], [0u32; 256]);
        p.count_owned(&mut ram, &mut meta);
        assert_eq!((ram[3], meta[3], ram[200], meta[200]), (0, 1, 1, 0));

        // exhaust
        let mut got = 0;
        while p.alloc(1, false).is_some() {
            got += 1;
        }
        assert_eq!((got, p.free()), (6, 0));
        assert!(p.alloc(1, false).is_none());
        assert!(p.is_consistent());
    }

    #[test]
    fn scan_finds_every_chunk_of_a_slot_within_budget() {
        let (mut owner, mut free) = (vec![0u16; 64], vec![0u32; 64]);
        let mut p = Pool::new(&mut owner, &mut free).unwrap();
        for i in 0..64u32 {
            let slot = if i % 5 == 0 { 9 } else { 2 };
            assert_eq!(p.alloc(slot, i % 10 == 0), Some(i));
        }
        let mut found = vec![];
        let mut from = 0;
        let mut steps = 0;
        loop {
            steps += 1;
            match p.next_owned(9, from, 3) {
                Scan::Found(c) => {
                    found.push(c);
                    from = c + 1;
                }
                Scan::Budget(next) => {
                    assert_eq!(next, from + 3);
                    from = next;
                }
                Scan::End => break,
            }
        }
        assert_eq!(found, (0..64).filter(|i| i % 5 == 0).collect::<vec::Vec<u32>>());
        assert!(steps > 13, "the scan was really cut into pieces");
        assert_eq!(p.next_owned(9, 64, 10), Scan::End);
        assert_eq!(p.next_owned(9, 1000, 10), Scan::End);
        assert_eq!(p.next_owned(7, 0, 1000), Scan::End);
        assert_eq!(p.next_owned(9, 61, 3), Scan::End);
        assert_eq!(p.next_owned(9, 56, 4), Scan::Budget(60));
        assert_eq!(p.next_owned(9, 56, 5), Scan::Found(60));
    }

    #[test]
    fn mismatched_storage_is_refused() {
        let (mut owner, mut free) = (vec![0u16; 8], vec![0u32; 7]);
        assert!(Pool::new(&mut owner, &mut free).is_none());
        let (mut owner, mut free) = (vec![0u16; 0], vec![0u32; 0]);
        let mut empty = Pool::new(&mut owner, &mut free).unwrap();
        assert!(empty.alloc(0, false).is_none());
        assert!(empty.is_consistent());
    }

    #[test]
    fn self_check_notices_corruption() {
        let (mut owner, mut free) = (vec![0u16; 4], vec![0u32; 4]);
        {
            let mut p = Pool::new(&mut owner, &mut free).unwrap();
            assert_eq!(p.alloc(0, false), Some(0));
            assert!(p.is_consistent());
        }
        // chunk 1 is free but named twice on the stack; chunk 2 is lost
        free.copy_from_slice(&[3, 1, 1, 0]);
        let mut p = Pool { owner: &mut owner, free: &mut free, nfree: 3, refs: &mut [] };
        assert!(!p.is_consistent());
        // and a chunk with an owner on the free stack is never granted
        let (mut owner, mut free) = (vec![0u16, 5, 0, 0], vec![3u32, 2, 1, 0]);
        let mut p = Pool { owner: &mut owner, free: &mut free, nfree: 3, refs: &mut [] };
        assert!(!p.is_consistent());
        assert_eq!(p.alloc(1, false), None);
    }

    #[test]
    fn shared_chunk_lifecycle() {
        let (mut owner, mut free, mut refs) = (vec![0u16; 8], vec![0u32; 8], vec![0u8; 8]);
        let mut p = Pool::with_shares(&mut owner, &mut free, &mut refs).unwrap();
        let a = p.alloc(3, false).unwrap();
        let b = p.alloc(3, false).unwrap();
        // a fork of slot 3: both chunks shared by it and one child
        assert!(p.share(a, 3, 1) && p.share(b, 3, 1));
        assert_eq!((p.owner_of(a), p.shared_refs(a)), (None, Some(2)));
        assert!(!p.release(a, 3), "a shared chunk is no slot's to return");
        assert_eq!(p.next_owned(3, 0, 100), Scan::End, "nor found by its old owner's reclaim");
        let (mut ram, mut meta) = ([0u32; 8], [0u32; 8]);
        p.count_owned(&mut ram, &mut meta);
        assert_eq!(ram[3], 0);
        assert!(p.share_more(a, 1), "a second child");
        assert_eq!(p.count_shared(), (2, 5));
        assert!(p.is_consistent());
        // copy on write by two of the three holders of a; the third takes it back
        assert_eq!(p.share_drop(a), Some(2));
        assert_eq!(p.share_drop(a), Some(1));
        assert!(p.adopt(a, 7));
        assert_eq!((p.owner_of(a), p.shared_refs(a)), (Some((7, false)), None));
        // both holders of b are destroyed: the last one revokes and returns it
        assert_eq!(p.share_drop(b), Some(1));
        assert_eq!(p.share_drop(b), Some(0));
        assert!(!p.adopt(b, 3), "nobody left to adopt it");
        assert_eq!(p.share_drop(b), None, "no reference below zero");
        let before = p.free();
        assert!(p.release_shared(b));
        assert_eq!((p.free(), p.owner_of(b), p.shared_refs(b)), (before + 1, None, None));
        assert!(!p.release_shared(b), "only once");
        assert!(p.is_consistent());
    }

    #[test]
    fn sharing_refuses_what_it_must() {
        // a pool without the third array cannot share
        let (mut owner, mut free) = (vec![0u16; 4], vec![0u32; 4]);
        let mut p = Pool::new(&mut owner, &mut free).unwrap();
        let a = p.alloc(1, false).unwrap();
        assert!(!p.share(a, 1, 1));
        assert_eq!(p.owner_of(a), Some((1, false)));
        assert!(p.is_consistent());

        let (mut owner, mut free, mut refs) = (vec![0u16; 4], vec![0u32; 4], vec![0u8; 3]);
        assert!(Pool::with_shares(&mut owner, &mut free, &mut refs).is_none(), "storage lengths differ");

        let (mut owner, mut free, mut refs) = (vec![0u16; 4], vec![0u32; 4], vec![0u8; 4]);
        let mut p = Pool::with_shares(&mut owner, &mut free, &mut refs).unwrap();
        let a = p.alloc(1, false).unwrap();
        let m = p.alloc(1, true).unwrap();
        assert!(!p.share(m, 1, 1), "metadata is never shared");
        assert!(!p.share(a, 2, 1), "only the owner shares");
        assert!(!p.share(a, 1, 0) && !p.share(a, 1, SHARE_MAX), "1 ..= SHARE_MAX - 1 more");
        assert!(!p.share(3, 1, 1), "a free chunk");
        assert!(!p.share(99, 1, 1), "out of range");
        assert!(!p.share_more(a, 1) && p.share_drop(a).is_none() && !p.adopt(a, 1) && !p.release_shared(a),
                "a private chunk is not shared");
        assert!(p.share(a, 1, SHARE_MAX - 1));
        assert_eq!(p.shared_refs(a), Some(SHARE_MAX));
        assert!(!p.share_more(a, 1), "the count does not wrap");
        assert!(!p.share(a, 1, 1), "already shared");
        assert!(!p.adopt(a, 1) && !p.release_shared(a), "still referenced");
        // the shared chunk is never handed out again while shared
        while p.alloc(4, false).is_some() {}
        assert_eq!(p.shared_refs(a), Some(SHARE_MAX));
        assert!(p.is_consistent());
    }

    #[test]
    fn random_sharing_matches_a_reference() {
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum R {
            Free,
            Own(u16),
            Shared(u8),
        }
        const N: usize = 16;
        let (mut owner, mut free, mut refs) = (vec![0u16; N], vec![0u32; N], vec![0u8; N]);
        let mut p = Pool::with_shares(&mut owner, &mut free, &mut refs).unwrap();
        let mut r = [R::Free; N];
        let mut hits = [0u32; 7]; // successful operations of each kind
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        for _ in 0..50_000 {
            let c = rnd(N as u64 + 2) as Chunk; // sometimes out of range
            let slot = rnd(4) as u16;
            let k = rnd(3) as u8;
            let at = r.get(c as usize).copied();
            let op = rnd(7) as usize;
            let before = r;
            match op {
                0 => {
                    let got = p.alloc(slot, false);
                    if let Some(g) = got {
                        assert_eq!(r[g as usize], R::Free);
                        r[g as usize] = R::Own(slot);
                    } else {
                        assert!(r.iter().all(|e| *e != R::Free));
                    }
                }
                1 => {
                    assert_eq!(p.release(c, slot), matches!(at, Some(R::Own(s)) if s == slot));
                    if matches!(at, Some(R::Own(s)) if s == slot) {
                        r[c as usize] = R::Free;
                    }
                }
                2 => {
                    let ok = matches!(at, Some(R::Own(s)) if s == slot) && k > 0;
                    assert_eq!(p.share(c, slot, k), ok);
                    if ok {
                        r[c as usize] = R::Shared(k + 1);
                    }
                }
                3 => {
                    let ok = matches!(at, Some(R::Shared(n)) if n > 0 && k > 0 && n.checked_add(k).is_some());
                    assert_eq!(p.share_more(c, k), ok);
                    if let (true, Some(R::Shared(n))) = (ok, at) {
                        r[c as usize] = R::Shared(n + k);
                    }
                }
                4 => {
                    let want = match at {
                        Some(R::Shared(n)) if n > 0 => Some(n - 1),
                        _ => None,
                    };
                    assert_eq!(p.share_drop(c), want);
                    if let Some(n) = want {
                        r[c as usize] = R::Shared(n);
                    }
                }
                5 => {
                    let ok = at == Some(R::Shared(1));
                    assert_eq!(p.adopt(c, slot), ok);
                    if ok {
                        r[c as usize] = R::Own(slot);
                    }
                }
                _ => {
                    let ok = at == Some(R::Shared(0));
                    assert_eq!(p.release_shared(c), ok);
                    if ok {
                        r[c as usize] = R::Free;
                    }
                }
            }
            for (i, e) in r.iter().enumerate() {
                let i = i as Chunk;
                match *e {
                    R::Free => assert_eq!((p.owner_of(i), p.shared_refs(i)), (None, None)),
                    R::Own(s) => assert_eq!((p.owner_of(i), p.shared_refs(i)), (Some((s, false)), None)),
                    R::Shared(n) => assert_eq!((p.owner_of(i), p.shared_refs(i)), (None, Some(n))),
                }
            }
            if r != before {
                hits[op] += 1;
            }
            assert_eq!(p.free() as usize, r.iter().filter(|e| **e == R::Free).count());
            assert!(p.is_consistent());
        }
        assert!(hits.iter().all(|h| *h > 100), "every operation really happened: {hits:?}");
    }
}
