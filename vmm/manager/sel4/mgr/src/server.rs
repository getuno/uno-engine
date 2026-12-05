// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The manager proper: the model (`vm_model::Manager`) over the real backend, driven by uno-ctl
//! requests that arrive through two shared pages and a notification (docs/UNO_CTL.md), by the
//! calls and faults of the cells, and by the timer. One loop, one thread; it never waits for
//! anybody: every reply is a non-blocking send.
use uno_ctl::shared::raw::{RawReqWindow, RawRspWindow};
use vm_model::{Backend, Config, Manager, Pool, Served, VmmDeny, VmmReport};

use crate::backend::SvmWindow;
use crate::backend::{
    SelBackend, BADGE_CALL, BADGE_FAULT, CELL_MAX_VCPUS, KIND_CONTROL, KIND_TIMER, MK_BASE_NTFN, MK_REPLY, RAM_MAX,
};
use crate::cfg::MgrConfig;
use crate::svc::*;
use crate::{k, println};

/// Background reclaim per pass of the loop: a revoke is a kernel call of tens of microseconds,
/// and the loop must stay responsive in between.
const RECLAIM_PER_PASS: u32 = 16;
/// How soon to come back when reclaim work is left and nothing else happens.
const RECLAIM_GAP_NS: u64 = 100_000;

fn deny_code(r: Result<(), VmmDeny>) -> u64 {
    match r {
        Ok(()) => VMM_OK,
        Err(VmmDeny::RateLimited) => VMM_E_RATE,
        Err(VmmDeny::Range) => VMM_E_BAD_ARG,
        Err(VmmDeny::NoMemory) => VMM_E_NO_MEMORY,
        Err(VmmDeny::BadState | VmmDeny::Ceiling | VmmDeny::Mapping | VmmDeny::Backend) => VMM_E_DENIED,
    }
}

/// uno-ctl 1.3: print what a VM's VMM has written to its console ring since the last time
/// (docs/V13_VMM_REPORT.md §2.4). The first valid header and every loss are reported once.
fn console_drain(mgr: &mut Manager<SelBackend>, con: &mut Consoles, slot: vm_model::Slot) {
    let mut buf = [0u8; 256];
    loop {
        let Some(r) = mgr.backend_mut().console_read(slot, &mut buf) else { return };
        if r.first {
            println!("MGR|INFO: console ring of slot {}: UCON size {}", slot, r.size);
        }
        if r.lost > 0 {
            println!("MGR|INFO: console ring of slot {}: lost {} bytes", slot, r.lost);
        }
        for b in &buf[..r.n] {
            con.push(slot, *b);
        }
        if r.n < buf.len() {
            return;
        }
    }
}

/// While the stand holds the uno-ctl clock, look at a muted channel this often (real time) to
/// notice the end of the hold.
const HOLD_POLL_NS: u64 = 1_000_000;

/// The clock of uno-ctl's rate limit and mute: the real clock, minus the time the test stand held
/// it. In production there is no hold word and this is the real clock. On the stand the controller
/// holds it during the flood test, so that what is refused and when the channel is muted depends
/// on the number of wake-ups only, as in the model's tests with their own clock
/// (manager/vm-model/tests/flood.rs), and not on the speed of the emulator. When the hold ends the
/// clock goes on from where it stood: a mute lasts its full length in real time after the hold.
struct CtlClock {
    hold: *const u64,
    /// The uno-ctl time at which the clock was stopped, while it is held.
    held_at_us: Option<u64>,
    /// Real time minus uno-ctl time: how long the clock was held in all.
    lag_us: u64,
}

impl CtlClock {
    fn held(&self) -> bool {
        // SAFETY: when not null, the system description maps the hold page read-only at this
        // 8-byte aligned address for the life of the system (manager/sys/meta.py); the controller
        // writes it at any time, which a volatile read of one word tolerates.
        !self.hold.is_null() && unsafe { core::ptr::read_volatile(self.hold) } != 0
    }

    /// uno-ctl time for real time `real_us`; starts or ends a hold.
    fn now_us(&mut self, real_us: u64) -> u64 {
        match (self.held_at_us, self.held()) {
            (Some(t), true) => t,
            (Some(t), false) => {
                self.held_at_us = None;
                self.lag_us = real_us.saturating_sub(t);
                t
            }
            (None, held) => {
                let t = real_us.saturating_sub(self.lag_us);
                if held {
                    self.held_at_us = Some(t);
                }
                t
            }
        }
    }

    /// Real time (ns) at which uno-ctl time reaches `ctl_us`; `None` while the clock is held.
    fn real_ns(&self, ctl_us: u64) -> Option<u64> {
        match self.held_at_us {
            Some(_) => None,
            None => Some(ctl_us.saturating_add(self.lag_us).saturating_mul(1000)),
        }
    }
}

fn idle(be: &SelBackend) -> ! {
    loop {
        let _ = k::recv(be.endpoint(), MK_REPLY);
    }
}

pub fn run(
    cfg: MgrConfig,
    be: SelBackend,
    pool: Pool<'static>,
    clock: Clock,
    mut timers: CellTimers,
    mut con: Consoles,
    svm: Option<SvmWindow>,
) -> ! {
    let mut mcfg = Config::new(pool.total(), 1);
    // no RAM overcommit (decision of 4.12, docs/BENCH_PER_CLIENT.md §3.1): the model's +25 % is meant to be held by
    // POOL_LOW -> node-agent puts idle VMs to sleep; until that chain is checked end to end a CREATE past the pool is
    // refused at once (E_OVERCOMMIT) instead of being accepted and then failing to get its RAM at start
    mcfg.commit_limit_chunks = u64::from(pool.total());
    // what this backend can build: several vCPUs with the SMP VMM image (one host core: they
    // share it), one otherwise; RAM up to its per-cell table
    mcfg.vcpu_possible_limit = if be.features() & uno_ctl::FEATURE_SET_VCPUS != 0 { CELL_MAX_VCPUS as u16 } else { 1 };
    mcfg.mem_possible_limit_chunks = RAM_MAX as u32;
    mcfg.reclaim_chunks_per_tick = RECLAIM_PER_PASS;
    // R2 of gap 2.3: with the service VM a VM's ring windows are its metadata (2 chunks each)
    if svm.is_some() {
        mcfg.meta_ring_chunks = (crate::svm::UCTL_RING_WINDOW >> uno_arena::CHUNK_BITS) as u32;
    }
    if cfg.ctl_rate_per_s != 0 && cfg.ctl_burst != 0 {
        mcfg.ctl_rate_per_s = cfg.ctl_rate_per_s.min(u64::from(u32::MAX)) as u32;
        mcfg.ctl_burst = cfg.ctl_burst.min(u64::from(u32::MAX)) as u32;
    }
    if cfg.ctl_mute_strikes != 0 {
        mcfg.ctl_mute_strikes = cfg.ctl_mute_strikes.min(u64::from(u32::MAX)) as u32;
    }
    // The client: the service VM's cell (R1 of gap 2.3; its window is the backend's frames, its
    // doorbell a call, the manager's signal its command channel), or the controller PD of the stand
    // (the system description's pages and channel).
    let (req_vaddr, rsp_vaddr) = svm.map_or((cfg.ctl_req_vaddr, cfg.ctl_rsp_vaddr), |w| (w.req, w.rsp));
    // SAFETY: the request page is mapped read-only and the response page read-write at these
    // addresses for the life of the system (by the system description, manager/sys/meta.py, or by
    // the backend, svm_cell.rs); the client may change the request page at any time, which is what
    // the window type is for.
    let windows =
        unsafe { RawReqWindow::new(req_vaddr as *const u8).zip(RawRspWindow::new(rsp_vaddr as *mut u8)) };
    let (Some((req, rsp)), ctl_ntfn) = (windows, MK_BASE_NTFN + cfg.ctl_ch) else {
        println!("MGR|FAIL: uno-ctl pages are not mapped");
        idle(&be);
    };
    let mut mgr = match Manager::new(mcfg, be, pool) {
        Ok(m) => m,
        Err(e) => {
            println!("MGR|FAIL: model configuration refused: {:?}", e);
            loop {
                let _ = k::recv(1, MK_REPLY);
            }
        }
    };
    let ctl_bit = if svm.is_some() { 0 } else { 1u64 << cfg.ctl_ch };
    let signal_client = |be: &SelBackend| if svm.is_some() { be.svm_signal() } else { k::signal(ctl_ntfn) };
    let timer_bit = 1u64 << cfg.timer_ch;
    // a request is waiting on a muted channel: serve it when the mute ends
    let mut ctl_retry_ns = u64::MAX;
    let mut ctl_clock = CtlClock { hold: cfg.ctl_clock_vaddr as *const u64, held_at_us: None, lag_us: 0 };
    timers.disarm();
    println!(
        "MGR|INFO: serving uno-ctl on channel {}: pool of {} chunks, {} VM slots, rate limit {} requests/s (burst {}, mute after {} refusals in a row); self-tests are over",
        if svm.is_some() { 0 } else { cfg.ctl_ch },
        mcfg.pool_chunks,
        vm_model::MAX_VMS,
        mcfg.ctl_rate_per_s,
        mcfg.ctl_burst,
        mcfg.ctl_mute_strikes
    );
    if svm.is_some() {
        match mgr.backend_mut().svm_start() {
            Ok(()) => println!("MGR|INFO: the service VM's cell started: it is the uno-ctl client (window at {:#x})", crate::svm::UCTL_DEV_GPA),
            Err(e) => println!("MGR|FAIL: the service VM's cell does not start: {:#x}", e.0),
        }
    }
    // tell the client we are listening
    signal_client(mgr.backend());
    // docs/TCO_WATCHDOG.md: from here the loop reloads the chipset watchdog; a hang resets the machine
    crate::watchdog::serving(&cfg, clock.now_ns());
    // The loop runs for the life of the system.
    loop {
        let now = clock.now_ns();
        // The model runs on the uno-ctl clock, held or not: a deadline set by a controller request
        // (a SET_MEM_MAX to give up, a POWER grace) is kept by the same clock the request was
        // stamped with. Cell timers stay on real time.
        let now_us = ctl_clock.now_us(now / 1000);
        let mut next = timers.fire(now, mgr.backend());
        next = next.min(crate::watchdog::tick(now));
        if mgr.tick(now_us) {
            next = next.min(now + RECLAIM_GAP_NS);
        }
        // B3: a SET_MEM_MAX under way is given up at its deadline (the tick then); 1.3: a POWER
        // grace that runs out. The deadline is uno-ctl time: while the clock is held it cannot
        // come, look again when the hold may be over.
        if let Some(d) = mgr.next_deadline_us() {
            next = next.min(ctl_clock.real_ns(d).unwrap_or(now.saturating_add(HOLD_POLL_NS)).max(now + 1));
        }
        // docs/X1_G1_HW.md day 3 (feature quiet-wake): the hold of a restore's lines ends by then at the latest
        #[cfg(feature = "quiet-wake")]
        if let Some(d) = crate::dbg::quiet::tick(now) {
            next = next.min(d.max(now + 1));
        }
        let mut serve_ctl = false;
        if ctl_retry_ns <= now {
            ctl_retry_ns = u64::MAX;
            serve_ctl = true;
        }
        if !serve_ctl {
            timers.arm(&clock, now, next.min(ctl_retry_ns));
            #[cfg(feature = "quiet-wake")]
            crate::dbg::vstart::wait_begin();
            let m = k::recv(mgr.backend().endpoint(), MK_REPLY);
            #[cfg(feature = "quiet-wake")]
            crate::dbg::vstart::wait_end();
            if m.badge & BADGE_CALL != 0 {
                let Some((slot, kind)) = mgr.backend().decode_badge(m.badge) else {
                    k::reply(MK_REPLY, VMM_E_DENIED, &[]);
                    continue;
                };
                #[cfg(feature = "quiet-wake")]
                crate::dbg::vstart::call(slot, mgr.backend().is_svm(slot));
                if kind == KIND_TIMER {
                    #[cfg(feature = "quiet-wake")]
                    crate::dbg::vstart::timer(slot);
                    timers.serve(&clock, slot, &m);
                    continue;
                }
                let vm = mgr.backend().is_vm(slot);
                let svm_cell = mgr.backend().is_svm(slot);
                // docs/X1_G1_HW.md day 3 (feature quiet-wake): the service VM is stopped in its call, so the held
                // lines of a restore go out now, between its lines
                #[cfg(feature = "quiet-wake")]
                if svm_cell {
                    crate::dbg::quiet::svm_call(clock.now_ns());
                }
                // everything the VMM sent is decoded (and range-checked) by vmmcall::decode; the
                // service VM's cell is not the model's: crate::svm::calls says what it may ask
                let call = crate::svm::calls(svm_cell, decode(kind == KIND_CONTROL, vm, m.label, m.len, &m.mr));
                // gap 1.1 on hardware, stand 64 (feature hw-screen, make m1-hw M1HW_TESTS=64; docs/M1_HW.md): the
                // service VM's VMM sends its guest's verdict lines here, where the screen of the test server is
                // drawn (manager/sys/mgr_hw.c, linked around this manager's prints)
                #[cfg(feature = "hw-screen")]
                let call = match decode(kind == KIND_CONTROL, vm, m.label, m.len, &m.mr) {
                    Call::Console if svm_cell => Call::Console,
                    _ => call,
                };
                let code = match call {
                    // the VM's PCI device: answered with a value
                    Call::PciCfg { op, value } => {
                        let (code, value) = mgr.backend_mut().dev_cfg(slot, op, value);
                        k::reply(MK_REPLY, code, &[value]);
                        continue;
                    }
                    Call::Msi { entry } => {
                        let (code, value) = mgr.backend_mut().dev_msi(slot, entry);
                        k::reply(MK_REPLY, code, &[value]);
                        continue;
                    }
                    Call::TestOk => VMM_OK,
                    Call::UctlRing => {
                        serve_ctl = true;
                        VMM_OK
                    }
                    Call::RingHold { window, held } => {
                        mgr.backend_mut().ring_hold(window, held);
                        VMM_OK
                    }
                    // R5: the service VM wrote a snapshot to its file or filled a window from one
                    Call::SnapFile { slot: w, gen, ok } => {
                        let r = mgr.snap_file_done(w, gen, ok);
                        println!("MGR|INFO: R5 the service VM: snapshot window {} (gen {}) {}: {:?}", w, gen, if ok { "done" } else { "failed" }, r);
                        deny_code(r)
                    }
                    Call::MemRequest(g) => {
                        #[cfg(feature = "quiet-wake")]
                        crate::dbg::vstart::mem_request(slot, clock.now_ns());
                        deny_code(mgr.vmm_mem_request(slot, now_us, g))
                    }
                    Call::MemCow(g) => deny_code(mgr.vmm_mem_cow(slot, now_us, g)),
                    Call::MemRelease(g) => deny_code(mgr.vmm_mem_release(slot, now_us, g)),
                    // 5.1: a deferred chunk the VMM has filled from the snapshot goes to the guest
                    Call::MemPopulate(g) => deny_code(mgr.vmm_mem_populate(slot, now_us, g)),
                    // uno-ctl 1.3: the kick of a VMM that writes its console ring instead (the stand
                    // reads the ring here; the service VM of a node reads it itself)
                    Call::ConsoleKick => {
                        console_drain(&mut mgr, &mut con, slot);
                        VMM_OK
                    }
                    Call::Console => con.bytes(slot, &m.mr),
                    Call::GuestReady { first } => {
                        if first {
                            println!("MGR|INFO: the VM in slot {} reports: guest userland is up", slot);
                        }
                        VMM_OK
                    }
                    Call::VmmFailed { code } if svm_cell => {
                        println!("MGR|FAIL: the service VM's VMM gave up ({})", code);
                        VMM_OK
                    }
                    Call::VmmFailed { code } => {
                        println!("MGR|INFO: the VMM in slot {} gave up ({})", slot, code);
                        mgr.vm_fault(slot);
                        VMM_OK
                    }
                    Call::Report(rep) => {
                        let r = mgr.vmm_report(slot, now_us, rep);
                        match rep {
                            VmmReport::VcpusApplied { online } => println!(
                                "MGR|INFO: the VMM in slot {} reports vCPUs 0..{} running: {:?}; vCPU threads with a budget {:#x}",
                                slot,
                                online,
                                r,
                                mgr.backend().vcpu_info(slot).1
                            ),
                            VmmReport::CpuRefused { reason } => {
                                println!("MGR|INFO: the VMM in slot {} refuses the CPU profile ({:#x}): {:?}", slot, reason, r)
                            }
                            VmmReport::SnapshotDone { ok, pages } => {
                                println!("MGR|INFO: C5 slot {} snapshot saved: ok {} pages {}: {:?}", slot, ok, pages, r)
                            }
                            VmmReport::SnapshotDrainTimeout => println!(
                                "MGR|INFO: C5 slot {} snapshot given up: the disk did not drain in time: {:?}",
                                slot, r
                            ),
                            VmmReport::RestoreReady { ok } => {
                                #[cfg(feature = "quiet-wake")]
                                crate::dbg::vstart::restored(slot, clock.now_ns(), &|t| clock.us(t));
                                println!("MGR|INFO: C5 slot {} restored: ok {}: {:?}", slot, ok, r)
                            }
                            // CLONE_IDENTITY §6.4: the FORK child's agent session is over (IDENTITY_DONE)
                            VmmReport::IdentityDone { code, applied } => {
                                println!("MGR|INFO: slot {} identity done: code {} applied {:#x}: {:?}", slot, code, applied, r)
                            }
                            _ => {}
                        }
                        deny_code(r)
                    }
                    Call::Refuse(code) => code,
                };
                k::reply(MK_REPLY, code, &[]);
            } else if m.badge & BADGE_FAULT != 0 {
                if let Some((slot, _)) = mgr.backend().decode_badge(m.badge) {
                    #[cfg(feature = "quiet-wake")]
                    crate::dbg::vstart::fault(slot);
                    if mgr.backend().is_svm(slot) {
                        // not replied: the thread stays stopped (uno-ctl has no client from here on)
                        println!("MGR|FAIL: the service VM's VMM faulted: label {} mr {:x?}", m.label, m.mr);
                        continue;
                    }
                    // F1: a write of the VMM to RAM shared with a fork (VM fault: mr[1] the address,
                    // bit 1 of mr[3] a write) gets the VM its own copy, then the write is retried
                    let cow = m.mr[3] & 2 != 0 && mgr.backend().is_vm(slot);
                    if let Some(g) = mgr.backend().ram_index_at(slot, m.mr[1]).filter(|_| cow) {
                        if mgr.vmm_mem_cow(slot, now_us, g).is_ok() {
                            k::reply(MK_REPLY, 0, &[]);
                            continue;
                        }
                    }
                    // stops the VM: the backend suspends the thread, which also frees the reply object;
                    // one line per VM (it is stopped for good), so a VMM_FAULT stop can be traced
                    println!("MGR|INFO: the VMM in slot {} faulted: label {} mr {:x?}", slot, m.label, m.mr);
                    mgr.vm_fault(slot);
                }
            } else {
                if m.badge & ctl_bit != 0 {
                    serve_ctl = true;
                }
                if m.badge & !(ctl_bit | timer_bit) != 0 {
                    println!("MGR|WARN: unexpected notification {:#x}", m.badge);
                }
            }
        }
        if serve_ctl {
            let real = clock.now_ns();
            match mgr.serve(0, ctl_clock.now_us(real / 1000), &req, &rsp) {
                Served::Replied => signal_client(mgr.backend()),
                // while the clock is held the mute cannot end: look again when the hold may be over
                Served::Muted { until_us } => {
                    ctl_retry_ns = ctl_clock.real_ns(until_us).unwrap_or(real.saturating_add(HOLD_POLL_NS))
                }
                Served::Idle => {}
            }
        }
    }
}
