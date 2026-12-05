// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the manager's receive loop needs besides the backend: a clock, the sDDF timer protocol it
//! serves to VMM cells, and the cells' console lines. Shared by the self-test harness and the
//! uno-ctl server (docs/M1_BACKEND_DESIGN.md §6, §7).
use core::fmt::Write as _;

use vm_model::Slot;

use crate::backend::{SelBackend, MAX_CELLS, MK_REPLY};
use crate::{dbg, k};

pub const SDDF_TIMER_GET_TIME: u64 = 0;
pub const SDDF_TIMER_SET_TIMEOUT: u64 = 1;

// The VMM -> manager interface and the test payload's ops: constants and the decoder live in
// vmmcall.rs (pure, proved by Kani in manager/seams).
pub use crate::vmmcall::*;

/// Cells whose console is buffered (the others' bytes are refused). With the feature hw-screen (gap 1.1
/// on hardware, stand 64: the service VM's verdict lines, server.rs) every cell, the service VM's too, and
/// lines as long as the service VM's VMM keeps (svm/svm_vmm.c, 239 bytes).
#[cfg(not(feature = "hw-screen"))]
pub const CON_CELLS: usize = 8;
#[cfg(not(feature = "hw-screen"))]
const CON_LINE: usize = 200;
#[cfg(feature = "hw-screen")]
pub const CON_CELLS: usize = MAX_CELLS;
#[cfg(feature = "hw-screen")]
const CON_LINE: usize = 256;

static mut TIMERS: [u64; MAX_CELLS] = [0; MAX_CELLS];
static mut CONSOLE: [[u8; CON_LINE]; CON_CELLS] = [[0; CON_LINE]; CON_CELLS];

/// Nanoseconds since the timer driver's epoch. Until the TSC frequency is known every reading is
/// a call to the driver; afterwards the TSC is the clock and the driver only wakes us up.
pub struct Clock {
    pub timer_ep: k::Cptr,
    pub tsc_hz: u64,
    tsc0: u64,
    ns0: u64,
}

impl Clock {
    pub fn new(timer_ep: k::Cptr) -> Self {
        Clock { timer_ep, tsc_hz: 0, tsc0: 0, ns0: 0 }
    }

    pub fn now_ns(&self) -> u64 {
        if self.tsc_hz == 0 {
            return k::call(self.timer_ep, SDDF_TIMER_GET_TIME, &[]).1;
        }
        let d = u128::from(k::rdtsc().wrapping_sub(self.tsc0));
        self.ns0 + (d * 1_000_000_000 / u128::from(self.tsc_hz)) as u64
    }

    /// TSC ticks to microseconds.
    pub fn us(&self, tsc: u64) -> u64 {
        (u128::from(tsc) * 1_000_000 / u128::from(self.tsc_hz.max(1))) as u64
    }

    /// From now on the TSC is the clock: `tsc_hz` (the calibration, tsccal.rs), with the driver's
    /// `ns` at TSC `tsc` (a reading of both, the last one taken). A rate of 0 leaves the driver the clock.
    pub fn set_rate(&mut self, tsc_hz: u64, (ns, tsc): (u64, u64)) {
        self.tsc_hz = tsc_hz;
        self.tsc0 = tsc;
        self.ns0 = ns;
    }
}

/// The sDDF timer protocol for cells: one pending timeout per cell, multiplexed onto the single
/// timeout the manager has at the HPET driver.
pub struct CellTimers {
    deadline: &'static mut [u64; MAX_CELLS],
    /// Slots at or above this have no timeout.
    hi: usize,
    /// What the driver is currently set to wake us for (0: nothing useful).
    armed_ns: u64,
    pub calls: u64,
}

impl CellTimers {
    /// Call once.
    pub fn take() -> Self {
        // SAFETY: the manager's only thread; nothing else refers to TIMERS.
        let deadline = unsafe { &mut *core::ptr::addr_of_mut!(TIMERS) };
        CellTimers { deadline, hi: 0, armed_ns: 0, calls: 0 }
    }

    /// Signal the cells whose timeout is due; the earliest timeout still pending (`u64::MAX`: none).
    pub fn fire(&mut self, now: u64, be: &SelBackend) -> u64 {
        let mut next = u64::MAX;
        let mut hi = 0;
        for slot in 0..self.hi.min(MAX_CELLS) {
            let d = self.deadline[slot];
            if d == 0 {
                continue;
            }
            if d <= now {
                self.deadline[slot] = 0;
                be.notify_timer(slot as Slot);
            } else {
                next = next.min(d);
                hi = slot + 1;
            }
        }
        self.hi = hi;
        next
    }

    /// Make sure the driver wakes us at `next` at the latest (an earlier wake-up is harmless).
    pub fn arm(&mut self, clock: &Clock, now: u64, next: u64) {
        if next != u64::MAX && (self.armed_ns <= now || next < self.armed_ns) {
            k::call(clock.timer_ep, SDDF_TIMER_SET_TIMEOUT, &[next.saturating_sub(now).max(1)]);
            self.armed_ns = next;
        }
    }

    pub fn disarm(&mut self) {
        self.armed_ns = 0;
    }

    /// A call on a cell's timer channel; answers it.
    pub fn serve(&mut self, clock: &Clock, slot: Slot, m: &k::Msg) {
        self.calls += 1;
        match (m.label, m.len) {
            (SDDF_TIMER_GET_TIME, 0) => k::reply(MK_REPLY, 0, &[clock.now_ns()]),
            (SDDF_TIMER_SET_TIMEOUT, 1) => {
                if let Some(d) = self.deadline.get_mut(usize::from(slot)) {
                    *d = clock.now_ns().saturating_add(m.mr[0]).max(1);
                    self.hi = self.hi.max(usize::from(slot) + 1);
                }
                k::reply(MK_REPLY, 0, &[]);
            }
            _ => k::reply(MK_REPLY, VMM_E_BAD_OP, &[]),
        }
    }

    pub fn clear(&mut self, slot: Slot) {
        if let Some(d) = self.deadline.get_mut(usize::from(slot)) {
            *d = 0;
        }
    }
}

/// Console bytes of VMM cells, printed a line at a time with the cell's number in front.
pub struct Consoles {
    line: &'static mut [[u8; CON_LINE]; CON_CELLS],
    len: [usize; CON_CELLS],
    pub calls: u64,
}

impl Consoles {
    /// Call once.
    pub fn take() -> Self {
        // SAFETY: the manager's only thread; nothing else refers to CONSOLE.
        let line = unsafe { &mut *core::ptr::addr_of_mut!(CONSOLE) };
        Consoles { line, len: [0; CON_CELLS], calls: 0 }
    }

    /// `CONSOLE` request: mr0 = number of bytes (1..=24), mr1..mr3 = the bytes. Returns the reply code.
    pub fn bytes(&mut self, slot: Slot, mr: &[u64; 4]) -> u64 {
        self.calls += 1;
        let i = usize::from(slot);
        let n = mr[0] as usize;
        if !(1..=24).contains(&n) || i >= CON_CELLS || mr[0] > 24 {
            return VMM_E_BAD_ARG;
        }
        for j in 0..n {
            self.push(slot, (mr[1 + j / 8] >> (8 * (j % 8))) as u8);
        }
        VMM_OK
    }

    /// One byte of a VM's console (from a `CONSOLE` request or its console ring, uno-ctl 1.3): lines
    /// go to the debug console as `VM{slot}| ...`.
    pub fn push(&mut self, slot: Slot, b: u8) {
        let i = usize::from(slot);
        if i >= CON_CELLS {
            return;
        }
        let len = self.len[i];
        if b == b'\n' || len == CON_LINE {
            let _ = write!(dbg::Console, "VM{}| ", slot);
            for c in &self.line[i][..len] {
                let c = if c.is_ascii_graphic() || *c == b' ' { *c as char } else { '.' };
                let _ = dbg::Console.write_char(c);
            }
            let _ = dbg::Console.write_char('\n');
            self.len[i] = 0;
        }
        if b != b'\n' && b != b'\r' {
            let len = self.len[i];
            self.line[i][len] = b;
            self.len[i] = len + 1;
        }
    }

    pub fn clear(&mut self, slot: Slot) {
        if let Some(l) = self.len.get_mut(usize::from(slot)) {
            *l = 0;
        }
    }
}
