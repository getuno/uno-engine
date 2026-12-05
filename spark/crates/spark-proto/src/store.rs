// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The artifacts a cell system stores, as a cache (docs/SHARED_RUNTIME.md).
//!
//! Artifacts are named by their hash and outlive deploys and sessions: a gateway that comes back
//! offers them again ([`crate::Frame::ArtifactOffer`]) and sends nothing the system has. Storage
//! is finite (the cell manager's storage untyped, in 2 MiB frames), so an artifact that no
//! registered deploy references is only cached: when a new artifact does not fit, the least
//! recently used unreferenced artifact whose frames can hold it is freed, and its frames take the
//! new one. An artifact a deploy references is never freed (its cells map it); a deploy that is
//! removed, replaced or dropped with its session stops referencing it.
//!
//! The frames of a freed artifact are reused as they are (a region keeps its frames, best fit):
//! freeing never coalesces, so a large artifact (a shared runtime) needs fresh frames or a freed
//! large one. Shared runtimes are staged first and referenced by every app of their language.
//!
//! Plain bookkeeping, as [`crate::evict`]: the seL4 cell manager runs the policy ([`Lru`]) over
//! the regions of `engine.c`, which keeps its frames itself; the native model (`spark-cell-sim`)
//! runs both [`Lru`] and [`Frames`]; the tests run on the host.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// One frame of artifact storage (a large page).
pub const FRAME: u64 = 2 << 20;

/// Frames an artifact of `len` bytes takes (at least one).
pub fn frames(len: u64) -> u64 {
    len.div_ceil(FRAME).max(1)
}

/// Least recently used stored artifacts: which one is freed to make room.
#[derive(Default)]
pub struct Lru {
    /// hash → (last use, frames its region holds).
    map: BTreeMap<[u8; 32], (u64, u64)>,
    tick: u64,
}

impl Lru {
    pub const fn new() -> Lru {
        Lru { map: BTreeMap::new(), tick: 0 }
    }

    /// Stored now, in a region of `frames` frames.
    pub fn insert(&mut self, hash: [u8; 32], frames: u64) {
        self.tick += 1;
        self.map.insert(hash, (self.tick, frames));
    }

    /// Used now (deployed, offered and found).
    pub fn touch(&mut self, hash: &[u8; 32]) {
        self.tick += 1;
        if let Some(e) = self.map.get_mut(hash) {
            e.0 = self.tick;
        }
    }

    pub fn remove(&mut self, hash: &[u8; 32]) {
        self.map.remove(hash);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// What to free for an artifact of `need` frames: the least recently used one that
    /// `referenced` says no deploy uses and whose region holds at least `need` frames.
    pub fn victim(&self, need: u64, referenced: impl Fn(&[u8; 32]) -> bool) -> Option<[u8; 32]> {
        self.map.iter().filter(|(h, (_, f))| *f >= need && !referenced(h)).min_by_key(|(_, (t, _))| *t).map(|(h, _)| *h)
    }
}

/// The frames of the storage untyped as `engine.c` hands them out: fresh frames from the untyped,
/// and the frames of freed regions, each reused whole by a later artifact that fits (best fit).
pub struct Frames {
    fresh: u64,
    /// Frames held by each freed region.
    dead: Vec<u64>,
}

impl Frames {
    pub fn new(total: u64) -> Frames {
        Frames { fresh: total, dead: Vec::new() }
    }

    /// Room for `n` frames: the frames the new region holds (a reused region may hold more), or
    /// `None` — free something ([`Lru::victim`]) and try again.
    pub fn take(&mut self, n: u64) -> Option<u64> {
        let best = self.dead.iter().enumerate().filter(|(_, f)| **f >= n).min_by_key(|(_, f)| **f).map(|(i, _)| i);
        if let Some(i) = best {
            return Some(self.dead.swap_remove(i));
        }
        if self.fresh >= n {
            self.fresh -= n;
            return Some(n);
        }
        None
    }

    /// A region of `held` frames is freed.
    pub fn give(&mut self, held: u64) {
        self.dead.push(held);
    }

    /// Frames not holding a stored artifact.
    pub fn free(&self) -> u64 {
        self.fresh + self.dead.iter().sum::<u64>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;

    /// The system as `cell-system/gen_system.py` sizes it for the hackathon: a 2 GiB storage
    /// untyped (`STORE_BITS` 31) of 2 MiB frames.
    const STORE: u64 = (1 << 31) / FRAME;
    const JS_RT: u64 = 71_453_552;
    const PY_RT: u64 = 79_526_883;

    struct Sys {
        lru: Lru,
        frames: Frames,
        /// hash → frames held.
        held: BTreeMap<[u8; 32], u64>,
        refs: BTreeSet<[u8; 32]>,
    }

    impl Sys {
        fn new() -> Sys {
            Sys { lru: Lru::new(), frames: Frames::new(STORE), held: BTreeMap::new(), refs: BTreeSet::new() }
        }
        fn store(&mut self, hash: [u8; 32], len: u64) -> bool {
            if self.held.contains_key(&hash) {
                self.lru.touch(&hash);
                return true;
            }
            let n = frames(len);
            loop {
                if let Some(h) = self.frames.take(n) {
                    self.held.insert(hash, h);
                    self.lru.insert(hash, h);
                    return true;
                }
                let refs = &self.refs;
                let Some(v) = self.lru.victim(n, |h| refs.contains(h)) else { return false };
                self.lru.remove(&v);
                self.frames.give(self.held.remove(&v).unwrap());
            }
        }
    }

    fn h(i: u32, tag: u8) -> [u8; 32] {
        let mut x = [tag; 32];
        x[..4].copy_from_slice(&i.to_le_bytes());
        x
    }

    /// The hackathon: 100 participants × 3 apps on the two shared runtimes, each app a small
    /// bundle; then every app deployed again 20 times (each version a new bundle, the old one
    /// unreferenced). All of it fits, and the runtimes are never freed.
    #[test]
    fn three_hundred_small_apps_and_their_redeploys_fit() {
        let mut s = Sys::new();
        let (js, py) = (h(0, 0xee), h(1, 0xee));
        assert!(s.store(js, JS_RT) && s.store(py, PY_RT));
        let mut current = BTreeMap::new();
        for round in 0..21u32 {
            for app in 0..300u32 {
                let bundle = h(app, round as u8);
                assert!(s.store(bundle, 40 << 10), "app {app} version {round}");
                let rt = if app % 2 == 0 { js } else { py };
                s.refs.insert(rt);
                if let Some(old) = current.insert(app, bundle) {
                    s.refs.remove(&old);
                }
                s.refs.insert(bundle);
            }
        }
        assert!(s.held.contains_key(&js) && s.held.contains_key(&py));
        assert_eq!(s.refs.len(), 302);
        assert!(s.held.len() <= STORE as usize);
    }

    /// Ten apps on an engine of their own (over the shared runtime's size limit) besides them.
    #[test]
    fn own_engines_fit_beside_the_shared_ones() {
        let mut s = Sys::new();
        assert!(s.store(h(0, 0xee), JS_RT) && s.store(h(1, 0xee), PY_RT));
        s.refs.extend([h(0, 0xee), h(1, 0xee)]);
        for i in 0..10 {
            assert!(s.store(h(i, 0xaa), 80 << 20), "own engine {i}");
            s.refs.insert(h(i, 0xaa));
        }
        for app in 0..300 {
            assert!(s.store(h(app, 1), 40 << 10));
            s.refs.insert(h(app, 1));
        }
        assert!(s.frames.free() < STORE);
    }

    /// Nothing referenced is ever freed: a full store of referenced artifacts refuses the next.
    #[test]
    fn referenced_artifacts_stay_and_a_full_store_refuses() {
        let mut s = Sys::new();
        for i in 0..STORE as u32 {
            assert!(s.store(h(i, 3), 1));
            s.refs.insert(h(i, 3));
        }
        assert!(!s.store(h(0, 4), 1));
        assert_eq!(s.held.len(), STORE as usize);
        // One deploy goes: its bundle is the room for the next.
        s.refs.remove(&h(7, 3));
        assert!(s.store(h(0, 4), 1));
        assert!(!s.held.contains_key(&h(7, 3)));
    }

    /// A large artifact takes fresh frames or a freed region at least as large, never small ones;
    /// the least recently used unreferenced one goes first.
    #[test]
    fn best_fit_and_least_recently_used() {
        let mut f = Frames::new(10);
        assert_eq!(f.take(4), Some(4));
        assert_eq!(f.take(6), Some(6));
        assert_eq!(f.take(1), None);
        f.give(6);
        f.give(4);
        assert_eq!(f.take(3), Some(4));
        assert_eq!(f.take(7), None);
        assert_eq!(f.take(5), Some(6));

        let mut l = Lru::new();
        l.insert(h(1, 0), 1);
        l.insert(h(2, 0), 5);
        l.insert(h(3, 0), 5);
        l.touch(&h(2, 0));
        assert_eq!(l.victim(1, |_| false), Some(h(1, 0)));
        assert_eq!(l.victim(2, |_| false), Some(h(3, 0)));
        assert_eq!(l.victim(2, |x| *x == h(3, 0)), Some(h(2, 0)));
        assert_eq!(l.victim(6, |_| false), None);
    }
}
