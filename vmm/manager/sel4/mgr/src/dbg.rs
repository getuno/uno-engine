// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Console output through the seL4 debug console (libmicrokit's `microkit_dbg_putc`; a no-op on
//! release kernels).
use core::fmt;

extern "C" {
    fn microkit_dbg_putc(c: i32);
}

pub struct Console;

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        #[cfg(feature = "quiet-wake")]
        if quiet::take(s) {
            return Ok(());
        }
        for b in s.bytes() {
            // SAFETY: a plain C function with no preconditions.
            unsafe { microkit_dbg_putc(i32::from(b)) };
        }
        Ok(())
    }
}

/// docs/X1_G1_HW.md day 3 (feature quiet-wake: M1S_QUIET_WAKE=1 / M1HW_QUIET_WAKE=1, manager/sys/m1.mk): the
/// manager's lines of a RESTORE into a service VM's snapshot window ("R5 snapshot window … restore", "… done",
/// "C5 slot … restored", the restored guest's console) were printed on the debug console in the middle of the
/// wake (~57 us a character under nested KVM, ~87 us at 115200 baud on hardware). From the RESTORE's window on
/// they are held. They go out at the first call of the service VM's VMM [`HOLD_NS`] or more later ([`svm_call`]):
/// its VM is stopped in that call, so they never land in the middle of one of its lines, which its VMM puts out a
/// character at a time (the stand's log is read line by line). Without such a call: [`HOLD_MAX_NS`] later (the
/// loop's timer, [`tick`]). Also when the buffer is full, and at once before a line with FAIL or PANIC in it.
/// The same lines, later. Without the feature nothing changes: the release image is built without it.
#[cfg(feature = "quiet-wake")]
pub mod quiet {
    /// how long the lines of a restore are held at least: past the wake (p50 ~0.3-0.45 s, max ~0.9 s under nested
    /// KVM on the Intel reference machine, 20.11; ~0.1 s on hardware)
    pub const HOLD_NS: u64 = 1_000_000_000;
    /// at most, if the service VM does not call (it calls for every uno-ctl request and, with hw-screen, every line)
    pub const HOLD_MAX_NS: u64 = 15_000_000_000;

    struct Held {
        on: bool,
        since: Option<u64>,
        len: usize,
        buf: [u8; 8192],
    }

    // the manager is one thread (Cargo.toml: sel4 "single-threaded"): nothing else touches it
    static mut HELD: Held = Held { on: false, since: None, len: 0, buf: [0; 8192] };

    fn held() -> &'static mut Held {
        // SAFETY: one thread, and no reference to it outlives a call of this module.
        unsafe { &mut *core::ptr::addr_of_mut!(HELD) }
    }

    /// a RESTORE into a snapshot window began: hold from here (the clock starts at the next tick)
    pub fn hold() {
        let h = held();
        h.on = true;
        h.since = None;
    }

    /// put out what is held, and hold no more
    pub fn release() {
        let h = held();
        h.on = false;
        h.since = None;
        let n = h.len;
        h.len = 0;
        for &b in &h.buf[..n] {
            // SAFETY: a plain C function with no preconditions.
            unsafe { super::microkit_dbg_putc(i32::from(b)) };
        }
    }

    /// true: `s` is held (not printed now)
    pub(super) fn take(s: &str) -> bool {
        let h = held();
        if !h.on {
            return false;
        }
        if s.contains("FAIL") || s.contains("PANIC") || h.len + s.len() > h.buf.len() {
            release();
            return false;
        }
        h.buf[h.len..h.len + s.len()].copy_from_slice(s.as_bytes());
        h.len += s.len();
        true
    }

    /// a call of the service VM's VMM came in (`now_ns`: the loop's clock): the held lines go out if their time is up
    pub fn svm_call(now_ns: u64) {
        let h = held();
        if h.on && h.since.is_some_and(|since| now_ns.saturating_sub(since) >= HOLD_NS) {
            release();
        }
    }

    /// every pass of the manager's loop (`now_ns`: its clock): starts the hold's clock, ends the hold at
    /// [`HOLD_MAX_NS`]; Some(ns): the loop's timer must come by then
    pub fn tick(now_ns: u64) -> Option<u64> {
        let h = held();
        if !h.on {
            return None;
        }
        let since = *h.since.get_or_insert(now_ns);
        if now_ns.saturating_sub(since) >= HOLD_MAX_NS {
            release();
            return None;
        }
        Some(since + HOLD_MAX_NS)
    }
}

/// docs/TSC_BARE_METAL.md (feature quiet-wake, the wake images): a RESTOREd cell's VMM start as the manager sees it,
/// without asking the VMM (its own breakdown, "UNO_WAKE start", goes to COM2 only, and the test server's COM2 is not
/// read). From its first MEM_REQUEST: its RAM requests (how many, how long), then the time to its RESTORED report;
/// and its calls to the timer (sDDF get-time and set-timeout) in each part. A VMM that measures the TSC rate itself
/// reads the clock at least 10 times (libvmm's busy loop: 2 a pass, 5 passes at least; its bracketed runs:
/// hundreds), one given the rate by the manager hardly at all. The line goes out with the restore's held lines
/// (quiet): off the wake's path.
#[cfg(feature = "quiet-wake")]
pub mod vstart {
    use crate::backend::MAX_CELLS;

    /// a gap longer than this between two MEM_REQUESTs of a slot: a new start (the slot's VM was rebuilt)
    const NEW_START_NS: u64 = 1_000_000_000;

    #[derive(Clone, Copy)]
    struct Start {
        first: u64,
        last: u64,
        chunks: u32,
        timer_ram: u32,
        timer_after: u32,
    }

    const NONE: Start = Start { first: 0, last: 0, chunks: 0, timer_ram: 0, timer_after: 0 };
    // the manager is one thread (Cargo.toml: sel4 "single-threaded"): nothing else touches it
    static mut STARTS: [Start; MAX_CELLS] = [NONE; MAX_CELLS];

    fn start(slot: u16) -> Option<&'static mut Start> {
        // SAFETY: one thread, and no reference outlives a call of this module.
        unsafe { (*core::ptr::addr_of_mut!(STARTS)).get_mut(usize::from(slot)) }
    }

    /// a MEM_REQUEST of `slot` at `now_ns` (the manager's clock)
    pub fn mem_request(slot: u16, now_ns: u64) {
        ram1(slot);
        let Some(s) = start(slot) else { return };
        if s.chunks == 0 || now_ns.saturating_sub(s.last) > NEW_START_NS {
            *s = Start { first: now_ns, ..NONE };
        }
        s.timer_ram += s.timer_after;
        s.timer_after = 0;
        s.chunks += 1;
        s.last = now_ns;
    }

    /// a call of `slot` to the timer
    pub fn timer(slot: u16) {
        if let Some(s) = start(slot).filter(|s| s.chunks != 0) {
            s.timer_after = s.timer_after.saturating_add(1);
        }
    }

    /// Bare metal 24.11 (hw5, docs/TSC_BARE_METAL.md): 2.16 s from RESUME to the VMM's plug, of which the VMM's own
    /// start (RAM, then RESTORED) is 28 ms. Where the rest goes, on the manager's TSC from the RESTORE command (the
    /// VMM's thread let go): the VMM's first call of any kind (a fault too), its first RAM request, RUN (RESUME), its
    /// RESTORED; and meanwhile the manager's own time outside its wait (of it: COM2 and the screen, hw-screen), the
    /// service VM's calls and the VMM's faults. The line goes out with the restore's held lines, as the one above.
    #[derive(Clone, Copy)]
    struct Wake {
        cmd: u64,
        call1: u64,
        ram1: u64,
        run: u64,
        busy0: u64,
        con0: (u64, u64),
        svm0: u32,
        faults: u32,
    }

    const NO_WAKE: Wake = Wake { cmd: 0, call1: 0, ram1: 0, run: 0, busy0: 0, con0: (0, 0), svm0: 0, faults: 0 };
    // the manager is one thread: nothing else touches these
    static mut WAKES: [Wake; MAX_CELLS] = [NO_WAKE; MAX_CELLS];
    /// TSC ticks the manager spent outside its wait; the TSC when the wait ended (0: waiting)
    static mut BUSY: u64 = 0;
    static mut AWAKE: u64 = 0;
    static mut SVM_CALLS: u32 = 0;

    fn wake(slot: u16) -> Option<&'static mut Wake> {
        // SAFETY: one thread, and no reference outlives a call of this module.
        unsafe { (*core::ptr::addr_of_mut!(WAKES)).get_mut(usize::from(slot)) }
    }

    fn busy() -> u64 {
        // SAFETY: one thread.
        unsafe {
            let awake = *core::ptr::addr_of!(AWAKE);
            *core::ptr::addr_of!(BUSY) + if awake != 0 { crate::k::rdtsc().wrapping_sub(awake) } else { 0 }
        }
    }

    #[cfg(feature = "hw-screen")]
    fn console() -> (u64, u64) {
        extern "C" {
            fn mgr_hw_console_tsc(com2: *mut u64, screen: *mut u64);
        }
        let (mut a, mut b) = (0u64, 0u64);
        // SAFETY: manager/sys/mgr_hw.c, linked into every hw-screen manager; it writes the two words.
        unsafe { mgr_hw_console_tsc(&mut a, &mut b) };
        (a, b)
    }

    #[cfg(not(feature = "hw-screen"))]
    fn console() -> (u64, u64) {
        (0, 0)
    }

    /// the manager's loop goes to wait for a message
    pub fn wait_begin() {
        // SAFETY: one thread.
        unsafe {
            let awake = *core::ptr::addr_of!(AWAKE);
            if awake != 0 {
                *core::ptr::addr_of_mut!(BUSY) += crate::k::rdtsc().wrapping_sub(awake);
            }
            *core::ptr::addr_of_mut!(AWAKE) = 0;
        }
    }

    /// a message came: the manager is busy from here
    pub fn wait_end() {
        // SAFETY: one thread.
        unsafe { *core::ptr::addr_of_mut!(AWAKE) = crate::k::rdtsc() };
    }

    /// RESTORE of `slot`: its VMM's thread is let go now
    pub fn restore_cmd(slot: u16) {
        let (busy0, con0) = (busy(), console());
        // SAFETY: one thread.
        let svm0 = unsafe { *core::ptr::addr_of!(SVM_CALLS) };
        if let Some(w) = wake(slot) {
            *w = Wake { cmd: crate::k::rdtsc(), busy0, con0, svm0, ..NO_WAKE };
        }
    }

    /// a call of `slot`'s VMM (any kind, the timer's too); `svm`: the service VM's
    pub fn call(slot: u16, svm: bool) {
        if svm {
            // SAFETY: one thread.
            unsafe { *core::ptr::addr_of_mut!(SVM_CALLS) += 1 };
        }
        if let Some(w) = wake(slot).filter(|w| w.cmd != 0 && w.call1 == 0) {
            w.call1 = crate::k::rdtsc();
        }
    }

    /// a fault of `slot`'s VMM thread
    pub fn fault(slot: u16) {
        if let Some(w) = wake(slot).filter(|w| w.cmd != 0) {
            w.faults = w.faults.saturating_add(1);
            if w.call1 == 0 {
                w.call1 = crate::k::rdtsc();
            }
        }
    }

    /// RUN of `slot` (the service VM's RESUME)
    pub fn run(slot: u16) {
        if let Some(w) = wake(slot).filter(|w| w.cmd != 0 && w.run == 0) {
            w.run = crate::k::rdtsc();
        }
    }

    fn ram1(slot: u16) {
        if let Some(w) = wake(slot).filter(|w| w.cmd != 0 && w.ram1 == 0) {
            w.ram1 = crate::k::rdtsc();
        }
    }

    fn wake_line(slot: u16, us: &dyn Fn(u64) -> u64) {
        let Some(w) = wake(slot) else { return };
        if w.cmd == 0 {
            return;
        }
        let now = crate::k::rdtsc();
        let (busy, con) = (busy().wrapping_sub(w.busy0), console());
        // SAFETY: one thread.
        let svm = unsafe { *core::ptr::addr_of!(SVM_CALLS) }.wrapping_sub(w.svm0);
        // "12.3" ms from the RESTORE command; "-" for a mark that did not come
        struct Ms(u64);
        impl core::fmt::Display for Ms {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}.{}", self.0 / 1000, self.0 % 1000 / 100)
            }
        }
        struct At(Option<u64>);
        impl core::fmt::Display for At {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self.0 {
                    Some(us) => write!(f, "{}", Ms(us)),
                    None => f.write_str("-"),
                }
            }
        }
        let at = |t: u64| At((t != 0).then(|| us(t.wrapping_sub(w.cmd))));
        crate::println!(
            "MGR|TIME vmm wake s{}, ms from RESTORE: call {} RAM {} RESTORED {} RUN {}; mgr {} (COM2 {} scr {}) svm {} flt {}",
            slot,
            at(w.call1),
            at(w.ram1),
            at(now),
            at(w.run),
            Ms(us(busy)),
            Ms(us(con.0.wrapping_sub(w.con0.0))),
            Ms(us(con.1.wrapping_sub(w.con0.1))),
            svm,
            w.faults
        );
        *w = NO_WAKE;
    }

    /// `slot` reported RESTORED at `now_ns`: its line, and the start is over; `us`: TSC ticks to microseconds
    pub fn restored(slot: u16, now_ns: u64, us: &dyn Fn(u64) -> u64) {
        wake_line(slot, us);
        let Some(s) = start(slot) else { return };
        if s.chunks != 0 {
            let ms = |ns: u64| ns / 1_000_000;
            let us = |ns: u64| ns % 1_000_000 / 1_000;
            crate::println!(
                "MGR|TIME vmm start s{}: RAM {}.{:03} ms ({} chunks, {} timer calls), then {}.{:03} ms to RESTORED ({} timer calls)",
                slot,
                ms(s.last - s.first),
                us(s.last - s.first),
                s.chunks,
                s.timer_ram,
                ms(now_ns.saturating_sub(s.last)),
                us(now_ns.saturating_sub(s.last)),
                s.timer_after
            );
        }
        *s = NONE;
    }
}

#[macro_export]
macro_rules! println {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = core::writeln!($crate::dbg::Console, $($arg)*);
    }};
}
