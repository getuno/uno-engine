// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Which warm cell goes, and when (docs/EVICTION.md).
//!
//! A cell that has answered stays warm for the next request of its deploy. It is destroyed —
//! its memory revoked, zeroed by the kernel and returned to the machine's pool — in three cases,
//! all of them decided by the cell system, not by the gateway:
//!
//! * **idle**: no request for the deploy's idle time ([`Frame::DeploySigned`]'s `idle_ms`, from
//!   the tariff; [`IDLE_NEVER`] = "Always on");
//! * **pressure**: the machine has no free memory or no free cell slot for the request it is
//!   serving. The victim is the cell whose deploy has the shortest idle time (Free before paid),
//!   and among those the one unused for longest. A cell that is serving a request is never
//!   taken — nor one [held](Table::hold) by a request that waits for something outside it (the
//!   node's fetch) — and neither is an "Always on" one ([`PRESSURE_TAKES_ALWAYS_ON`]);
//! * **asked**: the gateway sent [`Frame::Evict`] — a hint, obeyed for an idle cell only.
//!
//! Whichever it is, the deploy stays: its next request starts a cold cell.
//!
//! This is the whole policy, as plain bookkeeping with the caller's clock: the seL4 cell manager
//! (`cell-system/manager`) and the native model (`spark-cell-sim`) both run it, and its tests run
//! on the host.
//!
//! [`Frame::DeploySigned`]: crate::Frame::DeploySigned
//! [`Frame::Evict`]: crate::Frame::Evict

/// `idle_ms` of a deploy whose warm cell is never evicted for being idle ("Always on").
pub const IDLE_NEVER: u32 = u32::MAX;
/// The same, in the table's clock units.
pub const NEVER: u64 = u64::MAX;
/// Whether a machine out of memory may take the idle cell of an "Always on" deploy when nothing
/// else is left to take. `false`: it may not, and the request that needed the memory is refused
/// (`Unavailable`) — "Always on" means the cell is there. A product decision, see docs/EVICTION.md.
pub const PRESSURE_TAKES_ALWAYS_ON: bool = false;

/// Idle time in clock units (`per_ms` of them in a millisecond) for a deploy's `idle_ms`.
pub const fn idle_units(idle_ms: u64, per_ms: u64) -> u64 {
    if idle_ms >= IDLE_NEVER as u64 { NEVER } else { idle_ms.saturating_mul(per_ms) }
}

/// One warm cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Warm {
    pub deploy: u64,
    /// Which cell this is, beyond its slot number: slots are reused, serials are not. The owner of
    /// the cells gives every cell it creates a new one.
    pub serial: u64,
    /// Idle time of the deploy, in the caller's clock units; [`NEVER`] for "Always on".
    pub idle: u64,
    /// When its last request ended (or, while it serves one, began).
    pub last: u64,
}

/// Why a cell was evicted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Idle,
    Pressure,
    Asked,
}

/// The warm cells of a machine by slot, and the eviction counters reported in `StatsReply`.
pub struct Table<const N: usize> {
    slots: [Option<Warm>; N],
    /// The slot serving a request now: never a victim.
    pub serving: Option<usize>,
    /// Slots whose cell is in the middle of a request that is not running now (it waits for its
    /// fetch, docs/FETCH_NODE.md): never a victim, never idle, never handed to another request.
    held: [bool; N],
    pub evicted_idle: u64,
    pub evicted_pressure: u64,
    pub evicted_asked: u64,
    /// Times the owner woke up on its own clock, with no message from anyone, because an idle
    /// time had run out.
    pub timer_wakes: u64,
}

impl<const N: usize> Default for Table<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Table<N> {
    pub const fn new() -> Self {
        Table { slots: [None; N], serving: None, held: [false; N], evicted_idle: 0, evicted_pressure: 0, evicted_asked: 0, timer_wakes: 0 }
    }

    /// Slot `k` holds a warm cell from now on.
    pub fn put(&mut self, k: usize, w: Warm) {
        if k < N {
            self.slots[k] = Some(w);
        }
    }

    pub fn get(&self, k: usize) -> Option<Warm> {
        self.slots.get(k).copied().flatten()
    }

    /// Forget slot `k` (its cell is gone, or going, for a reason that is not an eviction).
    pub fn forget(&mut self, k: usize) -> Option<Warm> {
        if self.serving == Some(k) {
            self.serving = None;
        }
        if let Some(h) = self.held.get_mut(k) {
            *h = false;
        }
        self.slots.get_mut(k).and_then(Option::take)
    }

    /// Slot `k` is evicted: forgotten and counted. The caller destroys the cell.
    pub fn evicted(&mut self, k: usize, why: Why) -> Option<Warm> {
        let w = self.forget(k)?;
        match why {
            Why::Idle => self.evicted_idle += 1,
            Why::Pressure => self.evicted_pressure += 1,
            Why::Asked => self.evicted_asked += 1,
        }
        Some(w)
    }

    /// The request of slot `k` ended (or begins) at `now`.
    pub fn touch(&mut self, k: usize, now: u64) {
        if let Some(Some(w)) = self.slots.get_mut(k) {
            w.last = now;
        }
    }

    /// The warm cell of `deploy`.
    pub fn of(&self, deploy: u64) -> Option<usize> {
        self.slots.iter().position(|s| s.is_some_and(|w| w.deploy == deploy))
    }

    /// A cell of `deploy` free for a request now: neither held nor serving.
    pub fn free_of(&self, deploy: u64) -> Option<usize> {
        (0..N).find(|&k| self.slots[k].is_some_and(|w| w.deploy == deploy) && !self.held[k] && self.serving != Some(k))
    }

    /// The cells of `deploy`, busy or not.
    pub fn count_of(&self, deploy: u64) -> usize {
        self.slots.iter().filter(|s| s.is_some_and(|w| w.deploy == deploy)).count()
    }

    /// Slot `k`'s cell is in the middle of a request from now until [`Table::release`] (or until
    /// it is forgotten): no victim, not idle, not [free](Table::free_of).
    pub fn hold(&mut self, k: usize) {
        if self.slots.get(k).is_some_and(Option::is_some) {
            self.held[k] = true;
        }
    }

    pub fn release(&mut self, k: usize) {
        if let Some(h) = self.held.get_mut(k) {
            *h = false;
        }
    }

    pub fn is_held(&self, k: usize) -> bool {
        self.held.get(k).copied().unwrap_or(false)
    }

    /// Cells held now.
    pub fn held_count(&self) -> usize {
        self.held.iter().filter(|h| **h).count()
    }

    /// Any occupied slot (to empty the table).
    pub fn any(&self) -> Option<usize> {
        self.slots.iter().position(Option::is_some)
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.any().is_none()
    }

    /// Keep only the slots `keep` says still hold the cell recorded for them.
    pub fn retain(&mut self, mut keep: impl FnMut(usize, &Warm) -> bool) {
        for k in 0..N {
            if self.slots[k].is_some_and(|w| !keep(k, &w)) {
                self.forget(k);
            }
        }
    }

    fn candidates(&self) -> impl Iterator<Item = (usize, Warm)> + '_ {
        self.slots.iter().enumerate().filter_map(|(k, s)| s.map(|w| (k, w))).filter(|(k, _)| self.serving != Some(*k) && !self.held[*k])
    }

    /// A cell whose idle time has run out at `now` (the one idle for longest past it).
    pub fn expired(&self, now: u64) -> Option<usize> {
        self.candidates().filter(|(_, w)| w.idle != NEVER && now.saturating_sub(w.last) >= w.idle).min_by_key(|(_, w)| w.last).map(|(k, _)| k)
    }

    /// When the next idle time runs out, if no request comes.
    pub fn deadline(&self) -> Option<u64> {
        self.candidates().filter(|(_, w)| w.idle != NEVER).map(|(_, w)| w.last.saturating_add(w.idle)).min()
    }

    /// The cell to take when memory or a slot is needed and none is free: shortest idle time
    /// first (Free before paid), least recently used among those. Never `except` (the cell the
    /// memory is for) and never the one serving a request.
    pub fn victim(&self, except: Option<usize>) -> Option<usize> {
        self.candidates()
            .filter(|(k, w)| Some(*k) != except && (PRESSURE_TAKES_ALWAYS_ON || w.idle != NEVER))
            .min_by_key(|(_, w)| (w.idle, w.last))
            .map(|(k, _)| k)
    }

    /// The counters, under the names every cell system reports them by.
    pub fn items(&self) -> [(&'static str, u64); 5] {
        [
            ("cells_warm", self.len() as u64),
            ("evicted_idle", self.evicted_idle),
            ("evicted_pressure", self.evicted_pressure),
            ("evicted_gateway", self.evicted_asked),
            ("evict_timer_wakes", self.timer_wakes),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FREE: u64 = 60_000;
    const PAID: u64 = 600_000;

    fn warm(deploy: u64, idle: u64, last: u64) -> Warm {
        Warm { deploy, serial: deploy + 100, idle, last }
    }

    #[test]
    fn idle_time_evicts_free_first_paid_later_always_on_never() {
        let mut t = Table::<8>::new();
        t.put(0, warm(1, FREE, 1_000));
        t.put(1, warm(2, PAID, 1_000));
        t.put(2, warm(3, NEVER, 1_000));
        assert_eq!(t.deadline(), Some(61_000));
        assert_eq!(t.expired(60_999), None);
        assert_eq!(t.expired(61_000), Some(0));
        t.evicted(0, Why::Idle);
        assert_eq!((t.expired(100_000), t.deadline()), (None, Some(601_000)));
        assert_eq!(t.expired(601_000), Some(1));
        t.evicted(1, Why::Idle);
        // Always on: no deadline, never expired, however long it sits
        assert_eq!((t.expired(u64::MAX - 1), t.deadline(), t.len()), (None, None, 1));
        assert_eq!((t.evicted_idle, t.evicted_pressure, t.evicted_asked), (2, 0, 0));
    }

    #[test]
    fn a_request_restarts_the_idle_time() {
        let mut t = Table::<4>::new();
        t.put(0, warm(1, FREE, 0));
        t.touch(0, 59_000);
        assert_eq!((t.expired(60_000), t.deadline()), (None, Some(119_000)));
        assert_eq!(t.expired(119_000), Some(0));
        // the longest overdue goes first
        t.put(1, warm(2, FREE, 10_000));
        assert_eq!(t.expired(200_000), Some(1));
    }

    #[test]
    fn idle_zero_means_no_warm_cell_between_requests() {
        let mut t = Table::<4>::new();
        t.put(0, warm(1, 0, 5));
        assert_eq!((t.expired(5), t.deadline()), (Some(0), Some(5)));
    }

    #[test]
    fn pressure_takes_idle_free_then_paid_by_age_and_never_always_on() {
        let mut t = Table::<8>::new();
        t.put(0, warm(1, PAID, 10)); // the oldest of all, but paid
        t.put(1, warm(2, FREE, 50));
        t.put(2, warm(3, FREE, 30)); // the oldest Free
        t.put(3, warm(4, NEVER, 1)); // Always on, older than everything
        t.put(4, warm(5, PAID, 20));
        let mut order = [0usize; 4];
        for o in &mut order {
            *o = t.victim(None).unwrap();
            t.evicted(*o, Why::Pressure);
        }
        assert_eq!(order, [2, 1, 0, 4]);
        assert_eq!((t.victim(None), PRESSURE_TAKES_ALWAYS_ON, t.len(), t.evicted_pressure), (None, false, 1, 4));
    }

    #[test]
    fn the_cell_being_served_and_the_one_in_need_are_never_victims() {
        let mut t = Table::<4>::new();
        t.put(0, warm(1, FREE, 1));
        t.put(1, warm(2, FREE, 2));
        t.put(2, warm(3, FREE, 3));
        t.serving = Some(0);
        assert_eq!(t.victim(Some(1)), Some(2));
        assert_eq!(t.victim(None), Some(1));
        // a cell that serves a request is not idle either, however long the request takes
        assert_eq!(t.expired(1_000_000), Some(1));
        t.forget(1);
        t.forget(2);
        assert_eq!((t.expired(1_000_000), t.deadline(), t.victim(None)), (None, None, None));
        // forgetting the serving slot ends its service
        t.forget(0);
        assert_eq!((t.serving, t.is_empty()), (None, true));
    }

    #[test]
    fn slots_are_reused_and_serials_tell_cells_apart() {
        let mut t = Table::<2>::new();
        t.put(0, warm(1, FREE, 0));
        t.put(1, warm(2, FREE, 0));
        t.put(9, warm(3, FREE, 0)); // outside the table: ignored
        assert_eq!((t.of(1), t.of(2), t.of(3), t.len()), (Some(0), Some(1), None, 2));
        // the owner destroyed slot 0's cell behind the table's back and gave the slot to another
        t.retain(|k, w| !(k == 0 && w.serial == 101));
        assert_eq!((t.of(1), t.get(0), t.len()), (None, None, 1));
        t.put(0, warm(7, PAID, 5));
        assert_eq!((t.of(7), t.get(0).map(|w| w.serial)), (Some(0), Some(107)));
        t.evicted(1, Why::Asked);
        assert_eq!(t.items(), [("cells_warm", 1), ("evicted_idle", 0), ("evicted_pressure", 0), ("evicted_gateway", 1), ("evict_timer_wakes", 0)]);
        assert_eq!(t.evicted(1, Why::Asked), None); // nothing there: not counted twice
        assert_eq!(t.evicted_asked, 1);
    }

    #[test]
    fn held_cells_are_no_victims_never_idle_and_not_free_for_another_request() {
        let mut t = Table::<8>::new();
        t.put(0, warm(1, FREE, 1));
        t.put(1, warm(1, FREE, 2)); // a second cell of the same deploy
        t.put(2, warm(2, FREE, 3));
        assert_eq!((t.free_of(1), t.count_of(1), t.count_of(9)), (Some(0), 2, 0));
        t.hold(0);
        assert!(t.is_held(0));
        assert_eq!((t.free_of(1), t.held_count()), (Some(1), 1));
        t.hold(1);
        assert_eq!((t.free_of(1), t.count_of(1)), (None, 2));
        // held: neither idle nor a victim, however long it waits
        assert_eq!((t.expired(u64::MAX - 1), t.victim(None), t.deadline()), (Some(2), Some(2), Some(FREE + 3)));
        t.hold(5); // an empty slot is not held
        assert!(!t.is_held(5));
        t.release(1);
        assert_eq!(t.free_of(1), Some(1));
        // a forgotten slot is no longer held: the next cell there starts free
        t.forget(0);
        t.put(0, warm(1, FREE, 9));
        assert_eq!((t.is_held(0), t.free_of(1), t.held_count()), (false, Some(0), 0));
        // the serving slot is not free either
        t.serving = Some(0);
        assert_eq!(t.free_of(1), Some(1));
    }

    #[test]
    fn idle_units_keep_never_and_do_not_overflow() {
        assert_eq!(idle_units(60_000, 1000), 60_000_000);
        assert_eq!(idle_units(IDLE_NEVER as u64, 1000), NEVER);
        assert_eq!(idle_units(u64::MAX, 3), NEVER);
        assert_eq!(idle_units(IDLE_NEVER as u64 - 1, u64::MAX), u64::MAX); // saturates: as good as never
        assert_eq!(idle_units(0, 2_400_000), 0);
    }
}
