// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The deploys a cell system holds, by the number the gateway gave them: a table with a ceiling.
//!
//! Every deploy the cell system accepts under a new number adds an entry, and the entry lives
//! until the deploy is removed, replaced or the session ends. The numbers are the gateway's, and
//! one signed manifest is good for any number of deploys of its app. Without a ceiling a gateway
//! could grow the table until the cell manager's heap was gone — and an allocation that fails
//! there is a panic that never returns (docs/FUZZING.md, finding 15).
//!
//! So: at most `MAX` deploys at once (the cell system's constant). A deploy under a number that
//! is there already replaces it, whatever the table holds; a new number past the ceiling is
//! refused, and the caller tells the gateway so. Removing a deploy gives its place back.
//!
//! The table is keyed by the deploy number alone. The same app deployed again under a new number
//! is a new entry (the gateway may run two versions side by side); what bounds it is the ceiling.
//!
//! Like [`crate::evict`]: plain bookkeeping of the cell manager, kept here so that its tests run
//! on the host.
use alloc::collections::BTreeMap;

/// The table holds `MAX` deploys already: this one was not added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

pub struct Deploys<T, const MAX: usize> {
    map: BTreeMap<u64, T>,
}

impl<T, const MAX: usize> Default for Deploys<T, MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const MAX: usize> Deploys<T, MAX> {
    pub const fn new() -> Self {
        Deploys { map: BTreeMap::new() }
    }

    /// `deploy` is `what` from now on. `Ok(Some(old))`: it replaced the deploy of that number (the
    /// table did not grow). `Err(Full)`: a new number, and the table is full — nothing changed.
    pub fn put(&mut self, deploy: u64, what: T) -> Result<Option<T>, Full> {
        if self.map.len() >= MAX && !self.map.contains_key(&deploy) {
            return Err(Full);
        }
        Ok(self.map.insert(deploy, what))
    }

    pub fn get(&self, deploy: u64) -> Option<&T> {
        self.map.get(&deploy)
    }

    pub fn get_mut(&mut self, deploy: u64) -> Option<&mut T> {
        self.map.get_mut(&deploy)
    }

    /// The deploy is gone, and its place is free again.
    pub fn remove(&mut self, deploy: u64) -> Option<T> {
        self.map.remove(&deploy)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Every deploy held (which artifacts are referenced, `crate::store`).
    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.map.values()
    }

    /// Every deploy held with its number, in the numbers' order (the reconciliation, `crate::sync`).
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        self.map.iter().map(|(k, v)| (*k, v))
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Empty the table (a new session replaces the world of the previous one): what it held.
    pub fn take_all(&mut self) -> alloc::collections::btree_map::IntoIter<u64, T> {
        core::mem::take(&mut self.map).into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cell manager's ceiling (`MAX_DEPLOYS` in cell-system/manager/src/lib.rs).
    const MAX: usize = 4096;

    #[test]
    fn a_new_deploy_past_the_ceiling_is_refused_and_nothing_changes() {
        let mut t = Deploys::<u64, MAX>::new();
        for d in 0..MAX as u64 {
            assert_eq!(t.put(d * 7, d), Ok(None));
        }
        assert_eq!(t.len(), MAX);
        for d in [1, 6, 7 * MAX as u64, u64::MAX] {
            assert_eq!(t.put(d, 99), Err(Full), "deploy {d}");
            assert_eq!((t.len(), t.get(d)), (MAX, None));
        }
        // A full table still takes a new version of a deploy it holds…
        assert_eq!(t.put(7, 100), Ok(Some(1)));
        assert_eq!((t.len(), t.get(7)), (MAX, Some(&100)));
        // …and a removed deploy makes room for exactly one.
        assert_eq!(t.remove(14), Some(2));
        assert_eq!(t.remove(14), None);
        assert_eq!(t.put(u64::MAX, 5), Ok(None));
        assert_eq!(t.put(1, 6), Err(Full));
        assert_eq!(t.len(), MAX);
        // A new session: everything goes, and the table is as good as new.
        assert_eq!(t.take_all().count(), MAX);
        assert!(t.is_empty());
        assert_eq!(t.put(1, 6), Ok(None));
    }

    /// Finding 15 as the gateway would do it: the same deploy over and over, and deploys under
    /// ever new numbers — with and without removing the old ones.
    #[test]
    fn repeats_and_churn_do_not_grow_the_table() {
        let mut t = Deploys::<u64, MAX>::new();
        for i in 0..100_000 {
            assert_eq!(t.put(42, i), Ok(if i == 0 { None } else { Some(i - 1) }));
            assert_eq!(t.len(), 1);
        }
        // Deploy, undeploy, under a million numbers: one entry at a time.
        for d in 1_000..1_001_000u64 {
            assert_eq!(t.put(d, d), Ok(None));
            assert_eq!(t.remove(d), Some(d));
        }
        assert_eq!(t.len(), 1);
        // A million numbers and no undeploy: the first `MAX` are held, the rest refused.
        let (mut held, mut refused) = (1u64, 0u64);
        for d in 2_000_000..3_000_000u64 {
            match t.put(d, d) {
                Ok(None) => held += 1,
                Ok(Some(_)) => panic!("deploy {d} was not there"),
                Err(Full) => refused += 1,
            }
            assert!(t.len() <= MAX);
        }
        assert_eq!((t.len() as u64, held, refused), (MAX as u64, MAX as u64, 1_000_000 - (MAX as u64 - 1)));
        assert_eq!(t.get_mut(42).map(|v| *v), Some(99_999));
    }

    #[test]
    fn a_table_of_no_deploys_refuses_every_deploy() {
        let mut t = Deploys::<(), 0>::default();
        assert_eq!(t.put(1, ()), Err(Full));
        assert!(t.is_empty());
    }
}
