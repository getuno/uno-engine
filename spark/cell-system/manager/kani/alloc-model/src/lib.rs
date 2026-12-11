// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `alloc` for the Kani proofs of the manager's `cellmsg.rs` (the crate `spark-manager-kani` takes
//! this crate under the name `alloc` when built by Kani): everything is the real `alloc`, except
//! `collections::BTreeMap`, which is [`BTreeMap`] here — a map kept as a `Vec` of entries sorted by
//! key, with the methods `cellmsg.rs` and its proofs use and the same meaning as the real ones.
//! The real map's B-tree code (node splits, handles, unsafe node pointers) costs the model checker
//! about 460 000 steps a call and did not fit 32 GB; this one is a few comparisons. The test
//! `model_is_btreemap` runs the same operations on both and compares every answer and the whole
//! map after each.
#![no_std]
extern crate alloc as real;

pub use real::{borrow, boxed, fmt, format, rc, slice, str, string, sync, vec};

pub mod collections {
    pub use crate::model::BTreeMap;
    pub use real::collections::{BTreeSet, BinaryHeap, LinkedList, VecDeque, btree_map, btree_set};
}

mod model {
    use real::vec::Vec;

    /// A map from `K` to `V`: `e` holds the entries sorted by key, no key twice.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BTreeMap<K, V> {
        e: Vec<(K, V)>,
    }

    impl<K, V> Default for BTreeMap<K, V> {
        fn default() -> Self {
            BTreeMap { e: Vec::new() }
        }
    }

    /// An entry of [`BTreeMap::entry`]: the key and where it is or would go.
    pub struct Entry<'a, K, V> {
        m: &'a mut BTreeMap<K, V>,
        key: K,
        at: Result<usize, usize>,
    }

    impl<'a, K: Ord, V> Entry<'a, K, V> {
        pub fn or_insert_with<F: FnOnce() -> V>(self, f: F) -> &'a mut V {
            let i = match self.at {
                Ok(i) => i,
                Err(i) => {
                    self.m.e.insert(i, (self.key, f()));
                    i
                }
            };
            &mut self.m.e[i].1
        }
    }

    impl<K: Ord, V> BTreeMap<K, V> {
        pub const fn new() -> Self {
            BTreeMap { e: Vec::new() }
        }
        /// `Ok(index)` of `k`, or `Err(index)` where it would go.
        fn find(&self, k: &K) -> Result<usize, usize> {
            let mut i = 0;
            while i < self.e.len() {
                match self.e[i].0.cmp(k) {
                    core::cmp::Ordering::Less => i += 1,
                    core::cmp::Ordering::Equal => return Ok(i),
                    core::cmp::Ordering::Greater => return Err(i),
                }
            }
            Err(i)
        }
        pub fn len(&self) -> usize {
            self.e.len()
        }
        pub fn is_empty(&self) -> bool {
            self.e.is_empty()
        }
        pub fn contains_key(&self, k: &K) -> bool {
            self.find(k).is_ok()
        }
        pub fn get(&self, k: &K) -> Option<&V> {
            self.find(k).ok().map(|i| &self.e[i].1)
        }
        pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
            self.find(k).ok().map(|i| &mut self.e[i].1)
        }
        pub fn insert(&mut self, k: K, v: V) -> Option<V> {
            match self.find(&k) {
                Ok(i) => Some(core::mem::replace(&mut self.e[i].1, v)),
                Err(i) => {
                    self.e.insert(i, (k, v));
                    None
                }
            }
        }
        pub fn remove(&mut self, k: &K) -> Option<V> {
            self.find(k).ok().map(|i| self.e.remove(i).1)
        }
        pub fn pop_first(&mut self) -> Option<(K, V)> {
            if self.e.is_empty() {
                None
            } else {
                Some(self.e.remove(0))
            }
        }
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            let at = self.find(&key);
            Entry { m: self, key, at }
        }
        pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            self.e.iter().map(|(k, v)| (k, v))
        }
    }

    impl<K: Ord, V> core::ops::Index<&K> for BTreeMap<K, V> {
        type Output = V;
        fn index(&self, k: &K) -> &V {
            self.get(k).expect("no entry found for key")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::collections::BTreeMap as Model;
    use real::collections::BTreeMap as Real;
    use real::vec::Vec;

    /// The model and the real map agree on 20 000 random runs of 40 operations each (`insert`,
    /// `entry().or_insert_with` and a write through it, `get_mut` and a write, `pop_first`,
    /// `remove`, `contains_key`, `get`, `len`, `[]`) over keys 0..12: every answer is the same, and
    /// after every operation the two hold the same entries in the same order.
    #[test]
    fn model_is_btreemap() {
        let mut s: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..20_000 {
            let mut m: Model<u64, u64> = Model::new();
            let mut r: Real<u64, u64> = Real::new();
            for _ in 0..40 {
                let k = next() % 12;
                let v = next();
                match next() % 9 {
                    0 => assert_eq!(m.insert(k, v), r.insert(k, v)),
                    1 => {
                        let a = m.entry(k).or_insert_with(|| v);
                        let b = r.entry(k).or_insert_with(|| v);
                        assert_eq!(*a, *b);
                        *a = a.wrapping_add(1);
                        *b = b.wrapping_add(1);
                    }
                    2 => match (m.get_mut(&k), r.get_mut(&k)) {
                        (Some(a), Some(b)) => {
                            assert_eq!(*a, *b);
                            *a ^= v;
                            *b ^= v;
                        }
                        (None, None) => {}
                        _ => panic!("get_mut differs"),
                    },
                    3 => assert_eq!(m.pop_first(), r.pop_first()),
                    4 => assert_eq!(m.remove(&k), r.remove(&k)),
                    5 => assert_eq!(m.contains_key(&k), r.contains_key(&k)),
                    6 => assert_eq!(m.get(&k), r.get(&k)),
                    7 => {
                        if r.contains_key(&k) {
                            assert_eq!(m[&k], r[&k]);
                        }
                    }
                    _ => assert_eq!(m.len(), r.len()),
                }
                assert_eq!(m.len(), r.len());
                assert_eq!(m.is_empty(), r.is_empty());
                let a: Vec<(u64, u64)> = m.iter().map(|(k, v)| (*k, *v)).collect();
                let b: Vec<(u64, u64)> = r.iter().map(|(k, v)| (*k, *v)).collect();
                assert_eq!(a, b);
            }
        }
    }
}
