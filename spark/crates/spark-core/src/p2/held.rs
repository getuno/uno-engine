// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Bytes the host keeps on the guest's behalf: bodies (outgoing, incoming, fetched), header
//! fields. They live outside linear memory, so the `ResourceLimiter` does not see them; they are
//! charged here and count against the same tariff memory limit as the instance's memories
//! (`Invocation::reserve`). A charge is released when the bytes leave the host (sent to the
//! gateway) or are dropped, whichever comes first, so moving a buffer between resources is free.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Host-held bytes of one invocation (shared by every charge).
#[derive(Clone, Default)]
pub struct Meter(Arc<AtomicUsize>);

impl Meter {
    pub fn held(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// `n` bytes charged to a meter, released on drop. Callers check the limit before growing it
/// (`Invocation::reserve`).
pub struct Charge {
    meter: Meter,
    n: usize,
}

impl Charge {
    pub(crate) fn new(meter: &Meter) -> Charge {
        Charge { meter: meter.clone(), n: 0 }
    }

    pub(crate) fn add(&mut self, n: usize) {
        self.meter.0.fetch_add(n, Ordering::Relaxed);
        self.n += n;
    }

    pub(crate) fn sub(&mut self, n: usize) {
        let n = n.min(self.n);
        self.meter.0.fetch_sub(n, Ordering::Relaxed);
        self.n -= n;
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.meter.0.fetch_sub(self.n, Ordering::Relaxed);
    }
}

/// A byte buffer held for the guest, charged while it is here.
pub struct Held {
    data: Vec<u8>,
    charge: Charge,
}

impl Held {
    /// Already reserved by the caller.
    pub(crate) fn new(meter: &Meter, data: Vec<u8>) -> Held {
        let mut charge = Charge::new(meter);
        charge.add(data.len());
        Held { data, charge }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.data
    }

    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    /// Already reserved by the caller.
    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        self.charge.add(bytes.len());
        self.data.extend_from_slice(bytes);
    }

    /// The bytes leave the host (to the gateway): the charge is released.
    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charges_follow_the_bytes() {
        let m = Meter::default();
        let mut a = Held::new(&m, alloc::vec![0; 10]);
        a.extend(&[1, 2, 3]);
        assert_eq!(m.held(), 13);
        let mut c = Charge::new(&m);
        c.add(7);
        c.sub(100); // never below zero
        assert_eq!(m.held(), 13);
        let v = a.into_vec();
        assert_eq!((v.len(), m.held()), (13, 0));
        let b = Held::new(&m, alloc::vec![0; 5]);
        drop(b);
        assert_eq!(m.held(), 0);
        drop(c);
        assert_eq!(m.held(), 0);
    }
}
