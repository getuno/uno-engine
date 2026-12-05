// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A small bounded map that forgets the least recently used entry first (`no_std`).

use alloc::collections::BTreeMap;
use core::borrow::Borrow;

pub struct Lru<K, V> {
    cap: usize,
    map: BTreeMap<K, (V, u64)>,
    order: BTreeMap<u64, K>,
    tick: u64,
}

impl<K: Ord + Clone, V> Lru<K, V> {
    pub fn new(cap: usize) -> Lru<K, V> {
        Lru { cap: cap.max(1), map: BTreeMap::new(), order: BTreeMap::new(), tick: 0 }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The value, marked as just used.
    pub fn get<Q: Ord + ?Sized>(&mut self, k: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        self.tick += 1;
        let tick = self.tick;
        let (_, stamp) = self.map.get_mut(k)?;
        let old = core::mem::replace(stamp, tick);
        if let Some(key) = self.order.remove(&old) {
            self.order.insert(tick, key);
        }
        self.map.get_mut(k).map(|(v, _)| v)
    }

    /// Inserts (or replaces), forgetting the least recently used entries beyond the bound.
    pub fn insert(&mut self, k: K, v: V) {
        self.remove(&k);
        while self.map.len() >= self.cap {
            let Some((_, old)) = self.order.pop_first() else { break };
            self.map.remove(&old);
        }
        self.tick += 1;
        self.order.insert(self.tick, k.clone());
        self.map.insert(k, (v, self.tick));
    }

    pub fn remove<Q: Ord + ?Sized>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let (v, stamp) = self.map.remove(k)?;
        self.order.remove(&stamp);
        Some(v)
    }

    /// Entries, in key order (not use order).
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.map.iter().map(|(k, (v, _))| (k, v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    #[test]
    fn forgets_the_least_recent() {
        let mut l: Lru<String, u32> = Lru::new(2);
        l.insert("a".into(), 1);
        l.insert("b".into(), 2);
        assert_eq!(l.get("a").copied(), Some(1));
        l.insert("c".into(), 3);
        assert_eq!(l.get("b"), None);
        assert_eq!(l.len(), 2);
        assert_eq!(l.get("a").copied(), Some(1));
        l.insert("a".into(), 9);
        assert_eq!(l.get("a").copied(), Some(9));
        assert_eq!(l.len(), 2);
        assert_eq!(l.remove("c"), Some(3));
        assert_eq!(l.iter().count(), 1);
    }
}
