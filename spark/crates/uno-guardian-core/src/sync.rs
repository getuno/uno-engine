// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The one lock type of the core.
//!
//! - With `std` (hosts N and S): `std::sync::Mutex`, poisoning ignored. Threads contend; a
//!   locker waits.
//! - Without (the guardian PD: one event loop, M1_SPEC §12): there is no second thread, so a lock
//!   that is already held means **re-entrancy** (the same call stack locking twice — e.g. a
//!   `JournalSink` calling back into its `MemStore`), which would spin forever. So it never
//!   spins: [`Mutex::try_lock`] / [`Mutex::lock_checked`] answer [`Reentrant`], and the core turns
//!   that into an error (`StoreError`, `500 reentrant_lock`); [`Mutex::lock`] (used only where
//!   no error can be returned) panics with a clear message instead of hanging the PD.

/// The lock was already held (no_std: re-entrancy, a bug in the caller's call graph).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reentrant;

impl core::fmt::Display for Reentrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("re-entrant lock in the guardian core (the lock is held further up this call stack)")
    }
}

#[cfg(feature = "std")]
pub struct Mutex<T>(std::sync::Mutex<T>);

#[cfg(feature = "std")]
pub type Guard<'a, T> = std::sync::MutexGuard<'a, T>;

#[cfg(feature = "std")]
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Mutex<T> {
        Mutex(std::sync::Mutex::new(v))
    }
    /// Waits for the lock.
    pub fn lock(&self) -> Guard<'_, T> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// With threads a held lock is contention, not re-entrancy: waits, never fails.
    pub fn lock_checked(&self) -> Result<Guard<'_, T>, Reentrant> {
        Ok(self.lock())
    }
    /// The lock if it is free now.
    pub fn try_lock(&self) -> Result<Guard<'_, T>, Reentrant> {
        match self.0.try_lock() {
            Ok(g) => Ok(g),
            Err(std::sync::TryLockError::Poisoned(e)) => Ok(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => Err(Reentrant),
        }
    }
}

#[cfg(not(feature = "std"))]
mod single {
    use core::cell::UnsafeCell;
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::Reentrant;

    pub struct Mutex<T> {
        locked: AtomicBool,
        value: UnsafeCell<T>,
    }

    // SAFETY: the value is only reached through a guard, and one guard exists at a time (the
    // flag is taken with an atomic swap).
    unsafe impl<T: Send> Sync for Mutex<T> {}
    unsafe impl<T: Send> Send for Mutex<T> {}

    pub struct Guard<'a, T> {
        m: &'a Mutex<T>,
    }

    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Mutex<T> {
            Mutex { locked: AtomicBool::new(false), value: UnsafeCell::new(v) }
        }
        /// The lock if it is free; held = re-entrancy (one thread), never a wait.
        pub fn try_lock(&self) -> Result<Guard<'_, T>, Reentrant> {
            if self.locked.swap(true, Ordering::Acquire) {
                return Err(Reentrant);
            }
            Ok(Guard { m: self })
        }
        /// Same as [`Mutex::try_lock`]: there is nobody to wait for.
        pub fn lock_checked(&self) -> Result<Guard<'_, T>, Reentrant> {
            self.try_lock()
        }
        /// For callers that cannot return an error. Panics on re-entrancy instead of spinning
        /// forever.
        pub fn lock(&self) -> Guard<'_, T> {
            match self.try_lock() {
                Ok(g) => g,
                Err(e) => panic!("{e}"),
            }
        }
    }

    impl<T> Deref for Guard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            // SAFETY: we hold the lock.
            unsafe { &*self.m.value.get() }
        }
    }

    impl<T> DerefMut for Guard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            // SAFETY: we hold the lock.
            unsafe { &mut *self.m.value.get() }
        }
    }

    impl<T> Drop for Guard<'_, T> {
        fn drop(&mut self) {
            self.m.locked.store(false, Ordering::Release);
        }
    }
}

#[cfg(not(feature = "std"))]
pub use single::{Guard, Mutex};

impl<T: Default> Default for Mutex<T> {
    fn default() -> Mutex<T> {
        Mutex::new(T::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_lock_is_reported_not_waited_for() {
        let m = Mutex::new(1);
        let g = m.lock();
        assert_eq!(m.try_lock().err(), Some(Reentrant));
        #[cfg(not(feature = "std"))]
        assert_eq!(m.lock_checked().err(), Some(Reentrant));
        drop(g);
        assert_eq!(*m.lock_checked().unwrap(), 1);
    }

    #[cfg(not(feature = "std"))]
    #[test]
    #[should_panic(expected = "re-entrant lock")]
    fn lock_panics_on_reentrancy_instead_of_hanging() {
        let m = Mutex::new(());
        let _g = m.lock();
        let _h = m.lock();
    }
}
