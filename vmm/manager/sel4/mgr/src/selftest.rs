// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Start-up self-tests of the backend on the real kernel: inventory (M2), cells (M3), VM cells (M4).
//! Every wait is bounded by the sDDF timer; every loop has a step limit.
//!
//! The harness is also where the two services a VMM cell needs from the manager live for now:
//! the VMM -> manager requests (RAM chunks, console bytes, reports) and the sDDF timer protocol
//! on the cell's timer channel (docs/M1_BACKEND_DESIGN.md §6, §7).
use uno_ctl::{BootMode, RING_NONE};
use vm_model::{Backend, BackendError, Chunk, Pool, Scan, Slot, VmSpec};

use crate::backend::{
    Inventory, SelBackend, BADGE_CALL, BADGE_FAULT, IMAGE_SVM, IMAGE_TEST, IMAGE_VMM, IMAGE_VMM_MEM, IMAGE_VMM_SMP, KIND_CONTROL, KIND_TIMER, MAX_CHUNKS,
    MK_BASE_EP, MK_REPLY,
};
use crate::cfg::{MgrConfig, NO_CHANNEL, TEST_AB, TEST_B3, TEST_C5, TEST_CELLS, TEST_CTL, TEST_INSTALL, TEST_M2, TEST_NVME, TEST_PAUSE, TEST_SVM, TEST_VM};
use crate::svc::{
    CellTimers, Clock, Consoles, CON_CELLS, OP_HELLO, OP_RAM, OP_TICK, VMM_E_BAD_ARG, VMM_E_BAD_OP, VMM_E_DENIED,
    VMM_E_NO_MEMORY, VMM_OK, VMM_OP_CONSOLE, VMM_OP_MEM_COW, VMM_OP_MEM_REQUEST, VMM_OP_REPORT, VMM_REPORT_GUEST_READY,
    VMM_REPORT_VMM_FAILED,
};
use crate::image::LARGE;
use crate::{blk, gpt, image, k, kbd, kbdline, println, server, tsccal};

// Modes of the test payload (manager/sys/cell_test.c).
const MODE_HELLO: u64 = 1;
const MODE_SPIN: u64 = 2;
const MODE_COUNT: u64 = 3;
const MODE_WILD: u64 = 4;
const MODE_RAM: u64 = 5;
const MODE_FORK: u64 = 6;
// what MODE_FORK writes (cell_test.c)
const FORK_P0: u64 = 0x5050_5050_0000_0000;
const FORK_P1: u64 = 0x6161_6161_0000_0000;
const FORK_P2: u64 = 0x7272_7272_7272_7272;
/// magic ok, .data intact, .bss zero, stack usable
const CHECKS_OK: u64 = 0xf;

const MS: u64 = 1_000_000;
const META_CHUNKS: u32 = 3;
/// Guest RAM of a test VM: 256 MiB.
const VM_RAM_CHUNKS: u32 = 128;

static mut POOL_OWNER: [u16; MAX_CHUNKS] = [0; MAX_CHUNKS];
static mut POOL_FREE: [Chunk; MAX_CHUNKS] = [0; MAX_CHUNKS];
static mut POOL_REFS: [u8; MAX_CHUNKS] = [0; MAX_CHUNKS];
static mut SAMPLES: [[u32; 1024]; 4] = [[0; 1024]; 4];

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)] // fields are read through Debug
enum Ev {
    Timeout,
    Fault { slot: Slot, label: u64, mr: [u64; 4] },
    /// A call of a test cell.
    Call { slot: Slot, label: u64, mr: [u64; 4] },
    /// A report of a VMM cell.
    Report { slot: Slot, kind: u64, arg: u64 },
    /// The block driver's notification (NVMe: an answer, or the disk is ready).
    Blk,
    /// The keyboard PD's notification (a key, or a keyboard came or went).
    Kbd,
}

struct Harness {
    be: SelBackend,
    pool: Pool<'static>,
    clock: Clock,
    timer_bit: u64,
    /// Notification bits of channels the self-tests do not serve (uno-ctl).
    other_bits: u64,
    /// The block driver's notification bit (0: none).
    blk_bit: u64,
    /// The keyboard PD's notification bit (0: none).
    kbd_bit: u64,
    incarnation: u64,
    timers: CellTimers,
    con: Consoles,
    /// RAM ceiling per slot for MEM_REQUEST, chunks.
    mem_max: [u32; CON_CELLS],
    mem_calls: u64,
    /// F1: copies on write made, shared chunks taken back by their last holder; of the copies, those
    /// a VMM asked for (MEM_COW: a guest write) and those for a fault of the cell itself.
    copies: u32,
    adoptions: u32,
    cow_calls: u32,
    cow_faults: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Snapshot {
    pool_free: u32,
    inv: Inventory,
}

impl Harness {
    fn now_ns(&self) -> u64 {
        self.clock.now_ns()
    }

    /// Both clocks at one moment, for the calibration: tsccal::TRIES brackets (TSC, driver, TSC), the
    /// narrowest taken (tsccal.rs). Before the calibration `now_ns` is a call to the driver.
    fn clocks_now(&self) -> tsccal::Reading {
        let mut tries = [tsccal::Bracket::default(); tsccal::TRIES];
        for t in tries.iter_mut() {
            let before = k::rdtsc();
            let ns = self.now_ns();
            *t = tsccal::Bracket { before, ns, after: k::rdtsc() };
        }
        tsccal::narrowest(&tries)
    }

    fn us(&self, tsc: u64) -> u64 {
        self.clock.us(tsc)
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot { pool_free: self.pool.free(), inv: self.be.inventory() }
    }

    /// MEM_REQUEST of a VMM cell: one more 2 MiB chunk of guest RAM at `gpa_chunk`.
    fn mem_request(&mut self, slot: Slot, gpa_chunk: u64) -> u64 {
        let max = self.mem_max.get(usize::from(slot)).copied().unwrap_or(0);
        let Some(gpa) = u32::try_from(gpa_chunk).ok().filter(|g| *g < max) else { return VMM_E_BAD_ARG };
        if self.be.ram_lookup(slot, gpa).is_some() {
            return VMM_E_DENIED;
        }
        let Some(chunk) = self.pool.alloc(slot, false) else { return VMM_E_NO_MEMORY };
        // on failure the chunk stays with the VM: it is revoked with the rest
        match self.be.ram_map(slot, gpa, chunk) {
            Ok(()) => VMM_OK,
            Err(e) => {
                println!("MGR|WARN: ram_map for cell {} failed: {:#x}", slot, e.0);
                VMM_E_DENIED
            }
        }
    }

    /// F1: a write of `slot` to the shared chunk at RAM index `gpa`. Its own copy, or the chunk itself
    /// if `slot` is the last holder; `true` if the write may be retried.
    fn cow(&mut self, slot: Slot, gpa: u32) -> bool {
        let Some(chunk) = self.be.ram_lookup(slot, gpa) else { return false };
        match self.pool.shared_refs(chunk) {
            Some(1) => {
                if self.be.ram_make_writable(slot, gpa).is_err() || !self.pool.adopt(chunk, slot) {
                    return false;
                }
                self.adoptions += 1;
            }
            Some(n) if n > 1 => {
                // the copy is the cell's from here on: revoked with the rest if this fails
                let Some(new) = self.pool.alloc(slot, false) else { return false };
                if let Err(e) = self.be.ram_cow(slot, gpa, chunk, new) {
                    println!("MGR|WARN: ram_cow for cell {} failed: {:#x}", slot, e.0);
                    return false;
                }
                self.pool.share_drop(chunk);
                self.copies += 1;
            }
            _ => return false,
        }
        true
    }

    /// F1: a fault of `slot`'s threads that is a write to its shared RAM (VM fault: mr[1] the
    /// address, bit 1 of mr[3] a write).
    fn cow_fault(&mut self, slot: Slot, mr: &[u64; 4]) -> bool {
        let Some(gpa) = self.be.ram_index_at(slot, mr[1]).filter(|_| mr[3] & 2 != 0) else { return false };
        let ok = self.cow(slot, gpa);
        self.cow_faults += u32::from(ok);
        ok
    }

    /// The next event of interest, or `Timeout` once `deadline_ns` has passed. In between this
    /// is the manager's whole receive loop: it answers the timer protocol and the VMM requests
    /// of the cells, and never waits for any of them.
    fn wait(&mut self, deadline_ns: u64) -> Ev {
        // bounded: a step is one received message
        for _ in 0..200_000_000u64 {
            let now = self.now_ns();
            let next = self.timers.fire(now, &self.be).min(deadline_ns);
            if now >= deadline_ns {
                return Ev::Timeout;
            }
            self.timers.arm(&self.clock, now, next);
            let m = k::recv(self.be.endpoint(), MK_REPLY);
            if m.badge & BADGE_CALL != 0 {
                let Some((slot, kind)) = self.be.decode_badge(m.badge) else {
                    k::reply(MK_REPLY, VMM_E_DENIED, &[]);
                    continue;
                };
                let vm = self.be.is_vm(slot);
                if kind == KIND_TIMER {
                    self.timers.serve(&self.clock, slot, &m);
                } else if kind != KIND_CONTROL {
                    k::reply(MK_REPLY, VMM_E_BAD_OP, &[]);
                } else if !vm && matches!(m.label, OP_HELLO | OP_TICK | OP_RAM) {
                    k::reply(MK_REPLY, VMM_OK, &[]);
                    return Ev::Call { slot, label: m.label, mr: m.mr };
                } else if vm && m.label == VMM_OP_MEM_REQUEST && m.len == 1 {
                    self.mem_calls += 1;
                    let code = self.mem_request(slot, m.mr[0]);
                    k::reply(MK_REPLY, code, &[]);
                } else if vm && m.label == VMM_OP_MEM_COW && m.len == 1 {
                    let ok = u32::try_from(m.mr[0]).is_ok_and(|g| self.cow(slot, g));
                    self.cow_calls += u32::from(ok);
                    k::reply(MK_REPLY, if ok { VMM_OK } else { VMM_E_DENIED }, &[]);
                } else if vm && m.label == VMM_OP_CONSOLE && m.len == 4 {
                    let code = self.con.bytes(slot, &m.mr);
                    k::reply(MK_REPLY, code, &[]);
                } else if vm && m.label == VMM_OP_REPORT && m.len == 2 {
                    k::reply(MK_REPLY, VMM_OK, &[]);
                    return Ev::Report { slot, kind: m.mr[0], arg: m.mr[1] };
                } else {
                    // unknown label, wrong length, or an operation this kind of cell may not use
                    k::reply(MK_REPLY, if m.label <= VMM_OP_CONSOLE { VMM_E_BAD_ARG } else { VMM_E_BAD_OP }, &[]);
                }
            } else if m.badge & BADGE_FAULT != 0 {
                if let Some((slot, _)) = self.be.decode_badge(m.badge) {
                    if self.cow_fault(slot, &m.mr) {
                        k::reply(MK_REPLY, 0, &[]);
                        continue;
                    }
                    // A faulted cell is dead. Suspending it also detaches it from the reply
                    // object, which the next receive needs free.
                    self.be.vm_kill(slot);
                    return Ev::Fault { slot, label: m.label, mr: m.mr };
                }
            } else {
                if m.badge & !(self.timer_bit | self.other_bits | self.blk_bit | self.kbd_bit) != 0 {
                    println!("MGR|WARN: unexpected notification {:#x}", m.badge);
                }
                if m.badge & self.blk_bit != 0 {
                    return Ev::Blk;
                }
                if m.badge & self.kbd_bit != 0 {
                    return Ev::Kbd;
                }
            }
        }
        Ev::Timeout
    }

    /// Wait for a call `op` from `slot`; other cells' calls are counted into `others`.
    fn wait_call(&mut self, slot: Slot, op: u64, timeout_ms: u64, others: &mut u32) -> Option<[u64; 4]> {
        let deadline = self.now_ns() + timeout_ms * MS;
        for _ in 0..1_000_000 {
            match self.wait(deadline) {
                Ev::Timeout => return None,
                Ev::Call { slot: s, label, mr } if s == slot && label == op => return Some(mr),
                Ev::Call { .. } | Ev::Report { .. } => *others += 1,
                // the block driver has nothing to say to a cell's test (the NVMe test runs with no cells), nor the keyboard
                Ev::Blk | Ev::Kbd => {}
                Ev::Fault { slot: s, label, mr } => {
                    println!("MGR|WARN: unexpected fault of cell {}: label {} mr {:x?}", s, label, mr);
                    if s == slot {
                        return None;
                    }
                }
            }
        }
        None
    }

    fn wait_fault(&mut self, slot: Slot, timeout_ms: u64) -> Option<(u64, [u64; 4])> {
        let deadline = self.now_ns() + timeout_ms * MS;
        for _ in 0..1_000_000 {
            match self.wait(deadline) {
                Ev::Timeout => return None,
                Ev::Fault { slot: s, label, mr } if s == slot => return Some((label, mr)),
                _ => {}
            }
        }
        None
    }

    /// Let the cells run for `ms`; returns the number of `OP_TICK` calls of `slot`.
    fn sleep_counting(&mut self, ms: u64, slot: Slot) -> u32 {
        let deadline = self.now_ns() + ms * MS;
        let mut ticks = 0;
        for _ in 0..1_000_000 {
            match self.wait(deadline) {
                Ev::Timeout => break,
                Ev::Call { slot: s, label: OP_TICK, .. } if s == slot => ticks += 1,
                _ => {}
            }
        }
        ticks
    }

    fn spawn(&mut self, slot: Slot, mode: u64, arg: u64, ram_chunks: u32) -> Result<(), BackendError> {
        self.build(slot, mode, arg, ram_chunks)?;
        self.be.vm_run(slot)
    }

    /// A test cell with `ram_chunks` of RAM mapped up front.
    fn build(&mut self, slot: Slot, mode: u64, arg: u64, ram_chunks: u32) -> Result<(), BackendError> {
        self.create(slot, IMAGE_TEST as u64 | mode << 8 | arg << 16, ram_chunks)?;
        let oom = BackendError(crate::backend::ERR_ARENA_MEMORY);
        for g in 0..ram_chunks {
            let c = self.pool.alloc(slot, false).ok_or(oom)?;
            self.be.ram_map(slot, g, c)?;
        }
        Ok(())
    }

    /// Metadata chunks + `vm_create`. `mem_chunks` is the RAM ceiling (and span).
    fn create(&mut self, slot: Slot, boot_arg: u64, mem_chunks: u32) -> Result<(), BackendError> {
        let oom = BackendError(crate::backend::ERR_ARENA_MEMORY);
        for _ in 0..META_CHUNKS {
            let c = self.pool.alloc(slot, true).ok_or(oom)?;
            self.be.arena_grant(slot, c)?;
        }
        self.incarnation += 1;
        let spec = VmSpec {
            vm_id: 1000 + u64::from(slot),
            incarnation: self.incarnation,
            tenant: 0,
            vcpu_online: 1,
            vcpu_possible: 1,
            mem_max_chunks: mem_chunks,
            mem_possible_chunks: mem_chunks,
            boot_mode: BootMode::Boot,
            boot_arg,
            rings: [RING_NONE; 3],
            guest_mac: [0; 6],
            guest_ip4: [0; 4],
            console_ring: None,
            cpu_profile: 0,
            pci_dev: None,
            wall_clock_ns: 0,
        };
        if let Some(m) = self.mem_max.get_mut(usize::from(slot)) {
            *m = mem_chunks;
        }
        self.be.vm_create(slot, &spec)
    }

    /// Phase 2 of a destroy: revoke every chunk of the slot, then forget it. Returns the count.
    fn reclaim(&mut self, slot: Slot) -> Result<u32, BackendError> {
        let mut from = 0;
        let mut n = 0;
        // F1: shared chunks first; the last holder's drop revokes the chunk
        while let Some((g, c)) = self.be.ram_next(slot, from) {
            from = g + 1;
            if self.pool.shared_refs(c).is_none() {
                continue;
            }
            self.be.ram_unshare(slot, g)?;
            if self.pool.share_drop(c) == Some(0) {
                self.be.chunk_revoke(slot, c)?;
                self.pool.release_shared(c);
                n += 1;
            }
        }
        from = 0;
        for _ in 0..2 * MAX_CHUNKS {
            match self.pool.next_owned(slot, from, u32::MAX) {
                Scan::Found(c) => {
                    self.be.chunk_revoke(slot, c)?;
                    self.pool.release(c, slot);
                    from = c + 1;
                    n += 1;
                }
                Scan::Budget(c) => from = c,
                Scan::End => break,
            }
        }
        self.be.vm_forget(slot);
        self.timers.clear(slot);
        self.con.clear(slot);
        Ok(n)
    }

    fn destroy(&mut self, slot: Slot) -> Result<u32, BackendError> {
        self.be.vm_kill(slot);
        self.reclaim(slot)
    }
}

fn pass(name: &str, ok: bool) -> bool {
    println!("MGR|TEST {}: {}", name, if ok { "PASS" } else { "FAIL" });
    ok
}

/// How long the NVMe driver gets for its start (reset, identify, queues) and for any one answer.
const BLK_WAIT: u64 = 10_000 * MS;

/// The answers to `ids`, in their order, within BLK_WAIT of now; `None` on a timeout. Answers with
/// other ids are counted and dropped.
fn blk_answers<const N: usize>(h: &mut Harness, b: &mut blk::Blk, ids: [u32; N]) -> Option<[blk::Resp; N]> {
    let dl = h.now_ns() + BLK_WAIT;
    let mut out = [None; N];
    let mut strays = 0u32;
    loop {
        while let Some(r) = b.response() {
            match ids.iter().position(|&i| i == r.id) {
                Some(p) if out[p].is_none() => out[p] = Some(r),
                _ => strays += 1,
            }
        }
        if out.iter().all(|r| r.is_some()) {
            if strays != 0 {
                println!("MGR|WARN: NVMe: {} answers with no request of ours", strays);
            }
            return Some(out.map(|r| r.unwrap_or(blk::Resp { id: 0, status: u32::MAX, success_count: 0 })));
        }
        if matches!(h.wait(dl), Ev::Timeout) {
            println!("MGR|WARN: NVMe: no answer in {} ms to {:?} (got {:?})", BLK_WAIT / MS, ids, out);
            return None;
        }
    }
}

fn blk_ok(r: &blk::Resp, count: u16) -> bool {
    r.status == blk::RESP_OK && r.success_count == count
}

/// The installer's `Done` (install.rs): every request of the batch answered within BLK_WAIT with its full count
/// (a flush, count 0: the status only). Answers with other ids are counted and dropped.
#[cfg(feature = "ab")]
fn blk_all(h: &mut Harness, b: &mut blk::Blk, reqs: &[(u32, u16)]) -> bool {
    let dl = h.now_ns() + BLK_WAIT;
    let mut seen = [false; 17];
    let mut left = reqs.len();
    let mut ok = true;
    let mut strays = 0u32;
    while left > 0 {
        while let Some(r) = b.response() {
            match reqs.iter().position(|(id, _)| *id == r.id) {
                Some(p) if !seen[p] => {
                    seen[p] = true;
                    left -= 1;
                    let n = reqs[p].1;
                    if r.status != blk::RESP_OK || (n != 0 && r.success_count != n) {
                        println!("MGR|WARN: NVMe: request {} ({} blocks): status {}, {} done", r.id, n, r.status, r.success_count);
                        ok = false;
                    }
                }
                _ => strays += 1,
            }
        }
        if left > 0 && matches!(h.wait(dl), Ev::Timeout) {
            println!("MGR|WARN: NVMe: {} of {} answers missing after {} ms", left, reqs.len(), BLK_WAIT / MS);
            return false;
        }
    }
    if strays != 0 {
        println!("MGR|WARN: NVMe: {} answers with no request of ours", strays);
    }
    ok
}

/// NVMe (docs/NVME_STAND.md): the stand's sDDF NVMe driver finds the controller and reports the disk;
/// a read, a write and its read-back, several blocks in one request (the driver's PRP list), two
/// requests in flight, a flush. The window's data is checked byte for byte.
/// `read_only`: the installer that asks (a keyboard, docs/INSTALLER_KEYBOARD.md) — the disk is the person's until they
/// type СТЕРЕТЬ: only identify and one read (its status, not its content), no test writes, no flush.
fn t_nvme(h: &mut Harness, b: &mut blk::Blk, read_only: bool) -> bool {
    let t0 = h.now_ns();
    let dl = t0 + BLK_WAIT;
    while !b.ready() && !matches!(h.wait(dl), Ev::Timeout) {}
    let info = b.info();
    println!(
        "MGR|INFO: NVMe disk \"{}\": {} blocks of {} bytes ({} MiB), sector {} B, block {} x {}, queue depth {}, read-only {}, ready {} after {} ms",
        info.serial_str(),
        info.capacity,
        blk::BLOCK,
        info.capacity * blk::BLOCK >> 20,
        info.sector_size,
        info.block_size,
        blk::BLOCK,
        info.queue_depth,
        info.read_only,
        info.ready,
        (h.now_ns() - t0) / MS
    );
    // the self-test writes blocks 100.., 200.., 1000..: 2048 blocks (8 MiB) at least
    let mut ok = pass("nvme: the driver reports the disk ready", info.ready && !info.read_only && info.capacity >= 2048);
    if !ok {
        return false;
    }
    if read_only {
        let r = b.request(blk::REQ_READ, 0, 7, 1).and_then(|id| blk_answers(h, b, [id]));
        ok &= pass("nvme: read of one block (the installer writes nothing before STERET)", r.is_some_and(|[r]| blk_ok(&r, 1)));
        return ok;
    }
    let p1 = |i: u64| ((i * 7 + 0x5a) ^ (i >> 8)) as u8;
    let p2 = |i: u64| ((i * 13 + 0xa5) ^ (i >> 10)) as u8;

    // 1. a read of one block into the window's first page (the driver's first I/O)
    b.fill(0, blk::BLOCK, |_| 0xee);
    let r = b.request(blk::REQ_READ, 0, 7, 1).and_then(|id| blk_answers(h, b, [id]));
    // (a fresh image in QEMU: the block is zeros, so the page must have changed)
    ok &= pass("nvme: read of one block", r.is_some_and(|[r]| blk_ok(&r, 1)) && b.mismatch(0, blk::BLOCK, |_| 0).is_none());

    // 2. a write of a pattern, its read-back into another page, byte for byte
    let t = h.now_ns();
    b.fill(0x1000, blk::BLOCK, p1);
    b.fill(0x2000, blk::BLOCK, |_| 0);
    let w = b.request(blk::REQ_WRITE, 0x1000, 100, 1).and_then(|id| blk_answers(h, b, [id]));
    let r = b.request(blk::REQ_READ, 0x2000, 100, 1).and_then(|id| blk_answers(h, b, [id]));
    let mm = b.mismatch(0x2000, blk::BLOCK, p1);
    if let Some(i) = mm {
        println!("MGR|WARN: NVMe: byte {} of the block read back differs", i);
    }
    println!("MGR|TIME nvme: write + read back of one block: {} us", (h.now_ns() - t) / 1000);
    ok &= pass("nvme: write, then read back", w.is_some_and(|[r]| blk_ok(&r, 1)) && r.is_some_and(|[r]| blk_ok(&r, 1)) && mm.is_none());

    // 3. eight blocks (32 KiB) in one request each way: the driver's PRP list
    let t = h.now_ns();
    b.fill(0x10000, 8 * blk::BLOCK, p2);
    b.fill(0x20000, 8 * blk::BLOCK, |_| 0);
    let w = b.request(blk::REQ_WRITE, 0x10000, 1000, 8).and_then(|id| blk_answers(h, b, [id]));
    let r = b.request(blk::REQ_READ, 0x20000, 1000, 8).and_then(|id| blk_answers(h, b, [id]));
    let mm = b.mismatch(0x20000, 8 * blk::BLOCK, p2);
    if let Some(i) = mm {
        println!("MGR|WARN: NVMe: byte {} of the 8 blocks read back differs", i);
    }
    println!("MGR|TIME nvme: write + read back of 8 blocks: {} us", (h.now_ns() - t) / 1000);
    ok &= pass("nvme: 8 blocks at once", w.is_some_and(|[r]| blk_ok(&r, 8)) && r.is_some_and(|[r]| blk_ok(&r, 8)) && mm.is_none());

    // 4. two writes in the queue at once, then both read back
    b.fill(0x30000, blk::BLOCK, p1);
    b.fill(0x31000, blk::BLOCK, p2);
    b.fill(0x40000, 2 * blk::BLOCK, |_| 0);
    let w = b
        .request(blk::REQ_WRITE, 0x30000, 200, 1)
        .zip(b.request(blk::REQ_WRITE, 0x31000, 201, 1))
        .and_then(|(a, c)| blk_answers(h, b, [a, c]));
    let r = b.request(blk::REQ_READ, 0x40000, 200, 2).and_then(|id| blk_answers(h, b, [id]));
    let mm = b.mismatch(0x40000, blk::BLOCK, p1).or(b.mismatch(0x41000, blk::BLOCK, p2));
    ok &= pass(
        "nvme: two requests in flight",
        w.is_some_and(|rs| rs.iter().all(|r| blk_ok(r, 1))) && r.is_some_and(|[r]| blk_ok(&r, 2)) && mm.is_none() && b.in_flight() == 0,
    );

    // 5. a flush
    let f = b.request(blk::REQ_FLUSH, 0, 0, 0).and_then(|id| blk_answers(h, b, [id]));
    ok &= pass("nvme: flush", f.is_some_and(|[r]| r.status == blk::RESP_OK));
    ok
}

/// `len` bytes of the disk from byte `off` into the window at `win`, then into `out` (whole 4 KiB blocks
/// around them; `len` <= 64 KiB). `false` on a refused or late answer.
fn disk_read(h: &mut Harness, b: &mut blk::Blk, off: u64, out: &mut [u8], win: u64) -> bool {
    let first = off / blk::BLOCK;
    let n = (off + out.len() as u64).div_ceil(blk::BLOCK) - first;
    let r = b.request(blk::REQ_READ, win, first, n as u16).and_then(|id| blk_answers(h, b, [id]));
    if !r.is_some_and(|[r]| blk_ok(&r, n as u16)) {
        return false;
    }
    b.get(win + off % blk::BLOCK, out);
    true
}

/// `bytes` to the disk at byte `off` (read-modify-write of the 4 KiB blocks around them, through the
/// window at `win`), then a flush. `false` on a refused or late answer.
fn disk_write(h: &mut Harness, b: &mut blk::Blk, off: u64, bytes: &[u8], win: u64) -> bool {
    let first = off / blk::BLOCK;
    let n = (off + bytes.len() as u64).div_ceil(blk::BLOCK) - first;
    if off % blk::BLOCK != 0 || bytes.len() as u64 % blk::BLOCK != 0 {
        let r = b.request(blk::REQ_READ, win, first, n as u16).and_then(|id| blk_answers(h, b, [id]));
        if !r.is_some_and(|[r]| blk_ok(&r, n as u16)) {
            return false;
        }
    }
    b.put(win + off % blk::BLOCK, bytes);
    let w = b.request(blk::REQ_WRITE, win, first, n as u16).and_then(|id| blk_answers(h, b, [id]));
    let f = b.request(blk::REQ_FLUSH, 0, 0, 0).and_then(|id| blk_answers(h, b, [id]));
    w.is_some_and(|[r]| blk_ok(&r, n as u16)) && f.is_some_and(|[r]| r.status == blk::RESP_OK)
}

/// The installer's first piece (docs/INSTALLER.md): the partition table of docs/AB_SLOTS.md §5 on the
/// stand's disk. What is on the disk now is read first (an installed disk is reported); the erase screen is
/// a console line and the stand's stub confirms it (no keyboard yet); the GPT goes to both ends of the
/// disk with a flush, then is read back and parsed; the backup header is checked too.
/// How the installer ended (docs/INSTALLER.md, docs/INSTALLER_KEYBOARD.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Install {
    Done,
    /// The person did not confirm (another word, Esc, no answer in time): nothing was written.
    Refused,
    Failed,
}

/// The check of the installer that failed last (for the screen's «INSTALL FAILED: …»).
static mut INSTALL_FAILED_AT: &str = "";

fn ipass(name: &'static str, ok: bool) -> bool {
    if !ok {
        // SAFETY: the manager's only thread
        unsafe { INSTALL_FAILED_AT = name };
    }
    pass(name, ok)
}

/// The installer's screen (manager/sys/inst_hw.c draws these lines on the hardware build; on the stand they are console
/// lines): `MGR|SCREEN <row><style>: <text>`, ASCII only (the screen's font). Style: B/G/R a big bright/good/bad line
/// (two rows), b/g/r/n/d a line bright/good/bad/normal/dim.
fn screen(row: u8, style: char, text: core::fmt::Arguments) {
    println!("MGR|SCREEN {}{}: {}", row, style, text);
}

const SCR_BIG: u8 = 1;
const SCR_DISK1: u8 = 4;
const SCR_DISK2: u8 = 5;
const SCR_ASK: u8 = 7;
const SCR_LINE: u8 = 8;
const SCR_MORE: u8 = 10;

/// The disk's size as the person reads it: decimal GB (a disk's label), nearest, one decimal below 10 GB.
fn gb(bytes: u64) -> (u64, u64) {
    let tenths = (bytes + 50_000_000) / 100_000_000;
    if tenths < 100 {
        (tenths / 10, tenths % 10)
    } else {
        ((bytes + 500_000_000) / 1_000_000_000, 10)
    }
}

/// The end of the installer on the screen: one big word and one line.
fn install_screen_end(r: Install, nvme_ok: bool) {
    // the question is over: its lines go (the disk's serial, size and model stay)
    for row in [SCR_DISK1, SCR_ASK, SCR_LINE] {
        screen(row, 'd', format_args!(""));
    }
    match r {
        Install::Done => {
            screen(SCR_BIG, 'G', format_args!("INSTALLED"));
            screen(SCR_MORE, 'g', format_args!("REMOVE THE STICK AND RESTART."));
        }
        Install::Refused => {
            screen(SCR_BIG, 'R', format_args!("NOT ERASED"));
            screen(SCR_MORE, 'b', format_args!("NOTHING WAS WRITTEN. REMOVE THE STICK."));
        }
        Install::Failed => {
            // SAFETY: the manager's only thread
            let at = unsafe { INSTALL_FAILED_AT };
            let why = if !nvme_ok { "the disk does not answer (NVMe self-test)" } else if at.is_empty() { "see the log" } else { at };
            screen(SCR_BIG, 'R', format_args!("INSTALL FAILED"));
            screen(SCR_MORE, 'r', format_args!("{}", why.strip_prefix("install: ").unwrap_or(why)));
        }
    }
}

/// The person's answer to the erase question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Erase,
    Other,
    Escape,
    Timeout,
}

/// How long the installer waits for the answer before it refuses (lead 26.11: 10 minutes).
const ASK_TIMEOUT_MS: u64 = 10 * 60 * 1000;
/// No keyboard for this long: «connect a keyboard» (and again after each such stretch).
const NO_KBD_MS: u64 = 10_000;

/// Read one line from the keyboard (docs/INSTALLER_KEYBOARD.md step 4): echo after each key, Backspace, Enter, Esc;
/// compared by usages (kbdline.rs). Without a keyboard it says so and goes on waiting, up to ASK_TIMEOUT_MS in all.
fn ask_erase(h: &mut Harness, kb: &mut kbd::Kbd) -> Answer {
    let t0 = h.now_ns();
    let deadline = t0 + ASK_TIMEOUT_MS * MS;
    let mut line = kbdline::Line::new();
    let mut echo = [0u8; kbdline::LINE_MAX + 4];
    let mut kbds = kb.keyboards();
    let mut no_kbd_since = if kbds == 0 { Some(t0) } else { None };
    let mut told_no_kbd = false;
    println!("MGR|INSTALL: keyboard: {} attached{}", kbds, if kb.ready() { "" } else { " (the keyboard PD is not up yet)" });
    kb.drain();
    for _ in 0..10_000_000u64 {
        while let Some(k) = kb.next() {
            match line.key(k.usage) {
                kbdline::Edit::Escape => {
                    println!("MGR|INSTALL: Esc");
                    return Answer::Escape;
                }
                kbdline::Edit::Enter if line.is_empty() => {}
                kbdline::Edit::Enter => {
                    let e = line.echo(&mut echo);
                    let e = e.strip_suffix('_').unwrap_or(e);
                    println!("MGR|INSTALL: typed \"{}\" ({} keys)", e, line.len());
                    return if line.confirms() { Answer::Erase } else { Answer::Other };
                }
                kbdline::Edit::More => {
                    let e = line.echo(&mut echo);
                    println!("MGR|INSTALL: > {}", e);
                    screen(SCR_LINE, 'b', format_args!("> {}", e));
                }
            }
        }
        let now = h.now_ns();
        let n = kb.keyboards();
        if n != kbds {
            println!("MGR|INSTALL: keyboard: {} attached", n);
            if n > 0 && told_no_kbd {
                screen(SCR_MORE, 'd', format_args!(""));
                told_no_kbd = false;
            }
            kbds = n;
            no_kbd_since = if n == 0 { Some(now) } else { None };
        }
        if let Some(since) = no_kbd_since {
            if now.saturating_sub(since) >= NO_KBD_MS * MS {
                println!("MGR|INSTALL: подключите клавиатуру (USB)");
                screen(SCR_MORE, 'r', format_args!("CONNECT A USB KEYBOARD"));
                told_no_kbd = true;
                no_kbd_since = Some(now);
            }
        }
        if now >= deadline {
            println!("MGR|INSTALL: no answer in {} min", ASK_TIMEOUT_MS / 60_000);
            return Answer::Timeout;
        }
        // a key's notification, or every 250 ms: the keyboard count, the clock
        let _ = h.wait((now + 250 * MS).min(deadline));
    }
    Answer::Timeout
}

fn t_install(h: &mut Harness, b: &mut blk::Blk, cfg: &MgrConfig) -> Install {
    const WIN: u64 = 0x80000;
    let info = b.info();
    let sector = u64::from(info.sector_size);
    let sectors = info.capacity * blk::BLOCK / sector;
    let serial = info.serial_str();
    let model = info.model_str();
    // 34 sectors of 512 or 6 of 4096 at the head, 33 or 5 at the tail
    let mut hb = [0u8; 6 * 4096];
    let hn = gpt::head_sectors(sector) as usize * sector as usize;
    let before = disk_read(h, b, 0, &mut hb[..hn], WIN).then(|| gpt::parse_head(sector, sectors, &hb)).flatten();
    match before {
        Some(t) => println!("MGR|INSTALL: the disk carries our table already (disk GUID {:02x?}): it will be erased", &t.disk_guid[..4]),
        None => println!("MGR|INSTALL: the disk carries no table of ours"),
    }
    let size = Gb(info.capacity * blk::BLOCK);
    println!(
        "MGR|INSTALL: Напишите СТЕРЕТЬ (на латинице — STERET) и Enter: сотрётся весь диск {}, {} ГБ{}{}",
        serial,
        size,
        if model.is_empty() { "" } else { ", " },
        model
    );
    screen(0, 'b', format_args!("UNO INSTALLER"));
    screen(SCR_BIG, 'B', format_args!("ERASE THE DISK?"));
    screen(SCR_DISK1, 'b', format_args!("ERASES THE WHOLE DISK"));
    screen(SCR_DISK2, 'b', format_args!("{}, {} GB", serial, size));
    if !model.is_empty() {
        screen(SCR_DISK2 + 1, 'b', format_args!("{}", model));
    }
    match kbd::Kbd::new(cfg) {
        None => println!("MGR|INSTALL: stand stub: СТЕРЕТЬ confirmed (no keyboard in this system; QEMU only)"),
        Some(mut kb) => {
            screen(SCR_ASK, 'n', format_args!("TYPE STERET + ENTER (RU LAYOUT: CTEPETb)"));
            screen(SCR_LINE, 'b', format_args!("> _"));
            let a = ask_erase(h, &mut kb);
            if a != Answer::Erase {
                println!(
                    "MGR|INSTALL: не стираю, выньте флешку ({})",
                    match a {
                        Answer::Other => "typed something else",
                        Answer::Escape => "Esc",
                        _ => "no answer",
                    }
                );
                return Install::Refused;
            }
            println!("MGR|INSTALL: СТЕРЕТЬ confirmed from the keyboard");
        }
    }
    screen(SCR_BIG, 'B', format_args!("INSTALLING"));
    screen(SCR_ASK, 'd', format_args!(""));
    screen(SCR_MORE, 'n', format_args!("DO NOT REMOVE THE STICK"));
    if t_install_write(h, b, sector, sectors, serial, &mut hb) {
        Install::Done
    } else {
        Install::Failed
    }
}

/// A size in decimal GB as the person reads it on a disk's label: nearest, one decimal below 10 GB.
struct Gb(u64);
impl core::fmt::Display for Gb {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let (g, frac) = gb(self.0);
        if frac < 10 {
            write!(f, "{}.{}", g, frac)
        } else {
            write!(f, "{}", g)
        }
    }
}

fn t_install_write(h: &mut Harness, b: &mut blk::Blk, sector: u64, sectors: u64, serial: &str, hb: &mut [u8; 6 * 4096]) -> bool {
    const WIN: u64 = 0x80000;
    let Some(t) = gpt::layout(sector, sectors, serial.as_bytes()) else {
        return ipass("install: the disk takes the layout", false);
    };
    for (i, p) in t.parts.iter().enumerate() {
        println!("MGR|INFO: GPT {}: LBA {}..{} ({} KiB)", i, p.first, p.last, (p.last - p.first + 1) * sector >> 10);
    }
    let t0 = h.now_ns();
    let n = gpt::head(&t, hb);
    let mut tb = [0u8; 5 * 4096];
    let m = gpt::tail(&t, &mut tb);
    let written = disk_write(h, b, 0, &hb[..n], WIN) && disk_write(h, b, sectors * sector - m as u64, &tb[..m], WIN);
    println!("MGR|TIME install: GPT written both ends and flushed: {} us", (h.now_ns() - t0) / 1000);
    let mut ok = ipass("install: the partition table is written and flushed", written);
    let mut back = [0u8; 6 * 4096];
    let parsed = disk_read(h, b, 0, &mut back[..n], WIN).then(|| gpt::parse_head(sector, sectors, &back)).flatten();
    ok &= ipass("install: the table reads back and parses", parsed == Some(t));
    let mut bh = [0u8; 4096];
    let backup = disk_read(h, b, (sectors - 1) * sector, &mut bh[..sector as usize], WIN)
        && &bh[..8] == b"EFI PART"
        && bh[24..32] == (sectors - 1).to_le_bytes()
        && gpt::crc32(&tb[m - sector as usize..m - sector as usize + 92]) == gpt::crc32(&bh[..92]);
    ok &= ipass("install: the backup header is at the last sector", backup);
    if !ok {
        return false;
    }
    install_payload(h, b, &t)
}

/// Pieces 2–4 of the installer (docs/INSTALLER.md steps 4–6): the ESP image to the EFI system partition, the
/// signed system image to slot A — verified in memory first, then from the disk as the update module will
/// verify an update — and `Record::install` to uno-state.
#[cfg(feature = "ab")]
fn install_payload(h: &mut Harness, b: &mut blk::Blk, t: &gpt::Table) -> bool {
    use crate::install;
    let Some((esp, img)) = install::payload() else {
        return ipass("install: the payload is built in", false);
    };
    println!("MGR|INFO: payload: ESP image {} KiB, system image {} KiB", esp.len() >> 10, img.len() >> 10);
    let mut ok = ipass("install: the payload is built in", true);
    // anti-rollback floor 0: a fresh disk; the loader keeps the real one in uno-state's highest_ok
    let policy = uno_image::Policy::baked(install::TARGET, 0);
    let v = match uno_image::verify_image(img, &policy) {
        Ok(v) => {
            println!(
                "MGR|INFO: system image: version {}, epoch {}, target {}, build \"{}\", {} component(s), key {:02x?}{}",
                v.header.version,
                v.header.epoch,
                v.header.target_str(),
                v.header.build_str(),
                v.header.components().count(),
                v.key_id,
                if v.test_key { " (TEST KEY: QEMU only)" } else { "" }
            );
            if v.test_key {
                println!("MGR|INSTALL: WARNING: this image is signed with a TEST key; it must never reach real hardware");
            }
            Some(v)
        }
        Err(e) => {
            println!("MGR|INSTALL: the system image is refused: {}", e.as_str());
            None
        }
    };
    ok &= ipass("install: the system image is signed for this machine", v.is_some());
    let Some(v) = v else { return false };
    // the ESP: the FAT image to the start of the partition (the rest of the 256 MiB is the firmware's to ignore)
    let (esp_off, esp_size) = gpt::part_bytes(t, gpt::P_ESP);
    let t0 = h.now_ns();
    let r = if esp.len() as u64 > esp_size {
        Err("the ESP image is larger than the partition")
    } else {
        let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
        install::write_verified(b, &mut done, esp_off, esp)
    };
    if let Err(e) = r {
        println!("MGR|INSTALL: ESP: {}", e);
    }
    println!("MGR|TIME install: ESP {} KiB written, flushed and read back: {} us", esp.len() >> 10, (h.now_ns() - t0) / 1000);
    ok &= ipass("install: the ESP image is written and reads back", r.is_ok());
    // slot A: the image, then the same verification from the disk that an update gets
    let (a_off, a_size) = gpt::part_bytes(t, gpt::P_SLOT_A);
    let t0 = h.now_ns();
    let r = if img.len() as u64 > a_size {
        Err("the system image is larger than the slot")
    } else {
        let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
        install::write_bytes(b, &mut done, a_off, img).and_then(|()| install::verify_on_disk(b, &mut done, a_off, img.len() as u64, &policy))
    };
    match &r {
        Ok(d) if *d == v => {}
        Ok(_) => println!("MGR|INSTALL: slot A: the image on the disk verifies but is not the payload"),
        Err(e) => println!("MGR|INSTALL: slot A: {}", e),
    }
    println!("MGR|TIME install: slot A {} KiB written, flushed and verified from the disk: {} us", img.len() >> 10, (h.now_ns() - t0) / 1000);
    ok &= ipass("install: slot A holds the image and it verifies from the disk", matches!(r, Ok(d) if d == v));
    // uno-state: A pending with its tries, B empty (docs/AB_SLOTS.md §5)
    let (st_off, st_size) = gpt::part_bytes(t, gpt::P_STATE);
    let rec = uno_abstate::Record::install(v.header.version);
    let r = if st_size < 2 * uno_abstate::COPY_STRIDE {
        Err("uno-state is too small for two copies")
    } else {
        let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
        install::write_record(b, &mut done, st_off, &rec)
    };
    if let Err(e) = r {
        println!("MGR|INSTALL: uno-state: {}", e);
    }
    ok &= ipass("install: uno-state says A pending, B empty", r.is_ok());
    // uno-data: the data journal's head at 1 GiB zeroed, so a reinstall never finds a previous owner's journal
    let (d_off, d_size) = gpt::part_bytes(t, gpt::P_DATA);
    let r = if d_size < install::DATA_JOURNAL_AT + install::DATA_JOURNAL_HEAD {
        // a small disk (the stand's 2 GiB): no room for a journal, so none to clear
        println!("MGR|INSTALL: uno-data is {} MiB: no data journal at 1 GiB on this disk", d_size >> 20);
        Ok(())
    } else {
        let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
        let z = [0u8; install::DATA_JOURNAL_HEAD as usize];
        install::write_verified(b, &mut done, d_off + install::DATA_JOURNAL_AT, &z)
    };
    if let Err(e) = r {
        println!("MGR|INSTALL: uno-data: {}", e);
    }
    ok &= ipass("install: the data journal's head at 1 GiB of uno-data is zeroed", r.is_ok());
    if ok {
        println!(
            "MGR|INSTALL: done: version {} in slot A ({} tries), B empty; remove the stick and reset — the loader boots A (the stand does not reset)",
            v.header.version,
            rec.slot(uno_abstate::Slot::A).tries_left
        );
    }
    ok
}

/// The manager's A/B flow (docs/AB_SLOTS.md §4, docs/AB_STAND.md) after the self-tests, on the stand: which slot
/// this boot is (the preferred slot of the record the loader wrote: `decide` makes the booted slot preferred),
/// the health mark after `ab_stable_s` of running — a pending slot also needs the gateway link (the stand's
/// stub `ab_link`; none within `ab_link_s`: the manager resets the machine), then an update offered in the
/// mailbox on uno-data: `begin_stage` → copied to the other slot → verified from the disk → `commit_stage` →
/// reset. The decisions are the crate's; this is the disk and the clock around them.
#[cfg(feature = "ab")]
fn t_ab(h: &mut Harness, b: &mut blk::Blk, cfg: &MgrConfig) -> bool {
    use crate::install;
    use uno_abstate::{begin_stage, commit_stage, healthy, State};
    const WIN: u64 = 0x80000;
    let info = b.info();
    let sector = u64::from(info.sector_size);
    let sectors = info.capacity * blk::BLOCK / sector;
    let mut hb = [0u8; 6 * 4096];
    let hn = gpt::head_sectors(sector) as usize * sector as usize;
    let Some(t) = disk_read(h, b, 0, &mut hb[..hn], WIN).then(|| gpt::parse_head(sector, sectors, &hb)).flatten() else {
        return pass("ab: the disk carries our partition table", false);
    };
    let (st_off, _) = gpt::part_bytes(&t, gpt::P_STATE);
    let (data_off, data_size) = gpt::part_bytes(&t, gpt::P_DATA);
    let slot_off = |s: uno_abstate::Slot| gpt::part_bytes(&t, if s == uno_abstate::Slot::A { gpt::P_SLOT_A } else { gpt::P_SLOT_B });
    let state_name = |s: State| match s {
        State::Empty => "empty",
        State::Pending => "pending",
        State::Good => "good",
        State::Bad => "bad",
    };
    let rec = {
        let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
        install::read_record(b, &mut done, st_off)
    };
    let Ok(Some(mut rec)) = rec else {
        return pass("ab: uno-state holds a valid record", false);
    };
    let running = rec.preferred;
    let cur = *rec.slot(running);
    println!(
        "MGR|AB: booted slot {} v{} ({}, {} tries left, boot {}); other slot {} v{} ({}); highest_ok {}; seq {}",
        running.letter(),
        cur.version,
        state_name(cur.state),
        cur.tries_left,
        cur.boots,
        running.other().letter(),
        rec.slot(running.other()).version,
        state_name(rec.slot(running.other()).state),
        rec.highest_ok,
        rec.seq
    );
    if !pass("ab: the booted slot is not empty", cur.state != State::Empty) {
        return false;
    }
    // stable: the self-tests passed and nothing happened for ab_stable_s (the product build: the serving loop and
    // the service VM, docs/AB_SLOTS.md §4)
    let dl = h.now_ns() + cfg.ab_stable_s * 1_000_000_000;
    while !matches!(h.wait(dl), Ev::Timeout) {}
    println!("MGR|AB: stable for {} s", cfg.ab_stable_s);
    // a pending slot must also see the gateway within ab_link_s — once there is a channel that says so (the
    // broker → manager line, Spark after 3.12). Until then (ab_link_s 0, the product build) "stable" is enough;
    // the stand keeps the model: --ab-link 1 confirms, 0 is the hung image (docs/AB_SLOTS.md §4, lead 26.11)
    if cur.state == State::Pending && cfg.ab_link_s == 0 {
        println!("MGR|AB: pending: no gateway channel in this build, stable is enough");
    }
    if cur.state == State::Pending && cfg.ab_link_s > 0 {
        if cfg.ab_link == 1 {
            println!("MGR|AB: gateway link confirmed (stand stub)");
        } else {
            let dl = h.now_ns() + cfg.ab_link_s * 1_000_000_000;
            while !matches!(h.wait(dl), Ev::Timeout) {}
            println!("MGR|AB: no gateway link in {} s: not healthy, reset (0x{:X})", cfg.ab_link_s, cfg.reset_port);
            return ab_reset(h, cfg);
        }
    }
    match healthy(&rec, running) {
        Some(r) => {
            let w = {
                let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
                install::put_record(b, &mut done, st_off, &r)
            };
            if let Err(e) = w {
                println!("MGR|AB: uno-state: {}", e);
                return pass("ab: the health mark is written", false);
            }
            rec = r;
            println!("MGR|AB: slot {} healthy: good v{}, highest_ok {} (seq {})", running.letter(), cur.version, rec.highest_ok, rec.seq);
        }
        None => println!("MGR|AB: slot {} already good with full tries", running.letter()),
    }
    pass("ab: the running slot is good", rec.slot(running).state == State::Good);
    // an update offered in the mailbox (the gateway's place later)
    let offer = {
        let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
        install::mailbox_offer(b, &mut done, data_off)
    };
    let len = match offer {
        Ok(Some(len)) => len,
        Ok(None) => {
            println!("MGR|AB: idle: no update offered");
            return true;
        }
        Err(e) => {
            println!("MGR|AB: mailbox: {}", e);
            return pass("ab: the mailbox is readable", false);
        }
    };
    println!("MGR|AB: update offered: {} KiB", len >> 10);
    let src = data_off + install::MAILBOX_IMAGE_AT;
    let (_, slot_size) = slot_off(running.other());
    let staged: Result<(), &'static str> = (|| {
        if len > slot_size || len > data_size - install::MAILBOX_IMAGE_AT {
            return Err("the update is larger than a slot");
        }
        let policy = uno_image::Policy::baked(install::TARGET, rec.highest_ok);
        let mut prefix = [0u8; uno_image::PREFIX_LEN];
        {
            let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
            let mut got = 0usize;
            install::read_bytes(b, &mut done, src, blk::BLOCK, |p| {
                let take = p.len().min(uno_image::PREFIX_LEN - got);
                prefix[got..got + take].copy_from_slice(&p[..take]);
                got += take;
                true
            })?;
        }
        let v = uno_image::open(&prefix, len, &policy).map_err(uno_image::Error::as_str)?;
        let version = v.header.version;
        println!("MGR|AB: update header: v{}, target {}, build \"{}\"{}", version, v.header.target_str(), v.header.build_str(), if v.test_key { " (TEST KEY)" } else { "" });
        let (target, r1) = begin_stage(&rec, running, version).map_err(uno_abstate::StageError::as_str)?;
        let (dst, _) = slot_off(target);
        let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
        install::put_record(b, &mut done, st_off, &r1)?;
        println!("MGR|AB: staging v{} into slot {} (seq {})", version, target.letter(), r1.seq);
        install::copy_bytes(b, &mut done, src, dst, len)?;
        let d = install::verify_on_disk(b, &mut done, dst, len, &policy)?;
        if d.header.version != version {
            return Err("the staged image's version is not the offered one");
        }
        let r2 = commit_stage(&r1, target, version).map_err(uno_abstate::StageError::as_str)?;
        install::put_record(b, &mut done, st_off, &r2)?;
        install::mailbox_clear(b, &mut done, data_off)?;
        println!("MGR|AB: update v{} staged in slot {}: pending, {} tries, preferred (seq {}); reset (0x{:X})", version, target.letter(), r2.slot(target).tries_left, r2.seq, cfg.reset_port);
        Ok(())
    })();
    match staged {
        Ok(()) => ab_reset(h, cfg),
        Err(e) => {
            println!("MGR|AB: update refused: {}", e);
            let mut done = |b: &mut blk::Blk, reqs: &[(u32, u16)]| blk_all(h, b, reqs);
            if let Err(e) = install::mailbox_clear(b, &mut done, data_off) {
                println!("MGR|AB: mailbox: {}", e);
            }
            println!("MGR|AB: idle: the offer is dropped");
            true
        }
    }
}

/// The reset the manager makes itself (docs/AB_SLOTS.md §4): `cfg.reset_port` — PIIX/ICH reset control 0xCF9 (a
/// hard reset 0x06, then the full one 0x0E) or the keyboard controller 0x64 (0xFE pulses the reset line; the stand,
/// where the NVMe driver owns 0xCF8–0xCFB). The stand's QEMU runs with -no-reboot: the reset ends QEMU, the host
/// restarts it.
#[cfg(feature = "ab")]
fn ab_reset(h: &mut Harness, cfg: &MgrConfig) -> bool {
    if cfg.reset_ioport == NO_CHANNEL {
        return pass("ab: the manager has the reset port", false);
    }
    let port = crate::backend::MK_BASE_IOPORT + cfg.reset_ioport;
    // let the console lines out before the machine goes
    let dl = h.now_ns() + 200 * MS;
    while !matches!(h.wait(dl), Ev::Timeout) {}
    // 0xCF9: reset control — a hard reset, then the full one; 0x64: the keyboard controller pulses the reset line
    let writes: &[u8] = if cfg.reset_port == 0xCF9 { &[0x02, 0x06, 0x0a, 0x0e] } else { &[0xFE, 0xFE] };
    for &v in writes {
        if k::ioport_out8(port, cfg.reset_port as u16, v).is_err() {
            return pass("ab: the reset port takes a write", false);
        }
    }
    let dl = h.now_ns() + 2_000 * MS;
    while !matches!(h.wait(dl), Ev::Timeout) {}
    pass("ab: the machine resets on the reset port", false)
}

#[cfg(not(feature = "ab"))]
fn t_ab(_h: &mut Harness, _b: &mut blk::Blk, _cfg: &MgrConfig) -> bool {
    pass("ab: this image has the A/B flow (feature `ab`: M1_AB=1)", false)
}

#[cfg(not(feature = "ab"))]
fn install_payload(_h: &mut Harness, _b: &mut blk::Blk, _t: &gpt::Table) -> bool {
    pass("install: the payload is built in (this image lacks feature `ab`: M1_INSTALL=1)", false)
}

/// A cell starts from the shared image with its own data, talks to the manager, is destroyed.
fn t_basic(h: &mut Harness) -> Result<bool, BackendError> {
    let before = h.snapshot();
    let mut others = 0;
    h.spawn(0, MODE_HELLO, 0, 1)?;
    let usage = h.be.cell_usage(0);
    let hello = h.wait_call(0, OP_HELLO, 5_000, &mut others);
    let revoked = h.destroy(0)?;
    let after = h.snapshot();
    println!(
        "MGR|INFO: cell 0: hello {:x?}; arena: {} metadata chunk(s), {} bytes of objects, {} whole chunk(s), {} cap slots, {} shared-image caps; {} chunks revoked",
        hello, usage.meta_chunks, usage.meta_bytes, usage.whole_chunks, usage.slots, usage.foreign, revoked
    );
    Ok(pass("cell starts, calls the manager, is destroyed", hello == Some([1000, CHECKS_OK, 0, 0]) && before == after))
}

/// Memory handed out again is zero: RAM chunks and the private data page.
fn t_zero(h: &mut Harness) -> Result<bool, BackendError> {
    let mut ok = true;
    let mut others = 0;
    // chunks earlier cells of this test have written to (as RAM, private data or kernel objects)
    let mut dirtied = 0u128;
    for round in 0..3 {
        h.spawn(0, MODE_RAM, 0, 2)?;
        let chunks = [h.be.ram_lookup(0, 0), h.be.ram_lookup(0, 1)];
        let mut owned = 0u128;
        let mut from = 0;
        for _ in 0..16 {
            match h.pool.next_owned(0, from, u32::MAX) {
                Scan::Found(c) => {
                    owned |= 1u128.checked_shl(c).unwrap_or(0);
                    from = c + 1;
                }
                Scan::Budget(c) => from = c,
                Scan::End => break,
            }
        }
        let scan = h.wait_call(0, OP_RAM, 20_000, &mut others);
        // the cell has now filled its RAM, .data and .bss with a pattern
        let dirty = h.wait_call(0, OP_RAM, 20_000, &mut others);
        h.destroy(0)?;
        let reused = chunks.iter().all(|c| c.is_some_and(|c| dirtied & 1u128.checked_shl(c).unwrap_or(0) != 0));
        println!(
            "MGR|INFO: round {}: RAM chunks {:?} (both used by an earlier cell: {}): non-zero words before use {:?} of {:?} bytes, checks {:x?}; then filled with a pattern: {}",
            round,
            chunks,
            reused,
            scan.map(|m| m[0]),
            scan.map(|m| m[1]),
            scan.map(|m| m[2]),
            dirty.is_some()
        );
        ok &= matches!(scan, Some([0, 0x40_0000, CHECKS_OK, _])) && dirty.is_some();
        // the pool is a stack: from the second round on the RAM is memory an earlier cell dirtied
        ok &= round == 0 || reused;
        dirtied |= owned;
    }
    Ok(pass("reused memory is zero (kernel clears on retype)", ok))
}

/// Budget, kill and fault isolation, with a neighbour that keeps counting.
fn t_isolation(h: &mut Harness) -> Result<bool, BackendError> {
    let before = h.snapshot();
    let mut ok = true;
    let mut others = 0;

    // slot 0: a tight loop with a budget of 10 % of a core: alone with two different periods,
    // then next to a neighbour of the same priority that never sleeps (slot 1)
    h.build(0, MODE_SPIN, 0, 0)?;
    h.be.vcpu_configure(0, 0, 0, 2_000, 20_000)?;
    h.be.vm_run(0)?;
    let mut ticks = 0;
    let mut within = true;
    for (i, (budget, period, ms)) in [(2_000u32, 20_000u32, 400u64), (10_000, 100_000, 1_000), (2_000, 20_000, 400)]
        .into_iter()
        .enumerate()
    {
        h.be.vcpu_configure(0, 0, 0, budget, period)?;
        if i == 2 {
            h.spawn(1, MODE_COUNT, 0, 0)?;
        }
        // let the new parameters settle for one period before measuring
        let _ = h.sleep_counting(u64::from(period) / 1000, 1);
        let c0 = h.be.cpu_consumed_us(0);
        let t0 = h.now_ns();
        ticks = h.sleep_counting(ms, 1);
        let used = h.be.cpu_consumed_us(0) - c0;
        let wall_us = (h.now_ns() - t0) / 1000;
        let share = used * 1000 / wall_us.max(1);
        println!(
            "MGR|TIME budget {} us / {} us, {}: the spinning cell used {} us in {} us = {}.{}% (limit 10%; emulator TCG, not hardware); neighbour ticks: {}",
            budget,
            period,
            if i < 2 { "alone" } else { "with a busy neighbour" },
            used, wall_us, share / 10, share % 10, ticks
        );
        // never more than the budget (plus one budget for the period the window cuts), and it
        // does run: at least a third of it even with a neighbour that never yields
        within &= used <= u64::from(budget) * (wall_us / u64::from(period) + 1) && share >= 33;
    }
    ok &= pass("endless loop stays within its budget", within && ticks >= 1);

    // kill the spinner: it gets no more CPU, the neighbour goes on
    let t = k::rdtsc();
    h.be.vm_kill(0);
    let kill_us = h.us(k::rdtsc() - t);
    let c1 = h.be.cpu_consumed_us(0);
    let ticks = h.sleep_counting(200, 1);
    let c2 = h.be.cpu_consumed_us(0);
    println!("MGR|INFO: kill took {} us; killed cell used {} us afterwards; the neighbour ticked {} times", kill_us, c2 - c1, ticks);
    h.reclaim(0)?;
    let ticks2 = h.sleep_counting(100, 1);
    ok &= pass("killed cell with an endless loop does not affect its neighbour", c2 == c1 && ticks >= 1 && ticks2 >= 1);

    // writes outside its own memory: address 0x10, its own (shared, read-only) code, a kernel
    // address, the first byte after its RAM, the manager's scratch window
    let mut faults = 0;
    for target in 0..5u64 {
        h.spawn(0, MODE_WILD, target, 1)?;
        let alive = h.wait_call(0, OP_HELLO, 5_000, &mut others);
        let fault = h.wait_fault(0, 5_000);
        let ticks = h.sleep_counting(50, 1);
        println!(
            "MGR|INFO: wild write {}: cell said it would write to {:x?}; fault {:x?}; neighbour ticked {} times",
            target,
            alive.map(|m| m[2]),
            fault,
            ticks
        );
        // fault message of a VM fault: mr[1] is the address
        if let (Some(a), Some((_, mr))) = (alive, fault) {
            if a[2] == mr[1] && ticks >= 1 {
                faults += 1;
            }
        }
        h.destroy(0)?;
    }
    // the shared image is intact: a fresh cell still passes its checks
    h.spawn(2, MODE_HELLO, 0, 0)?;
    let hello = h.wait_call(2, OP_HELLO, 5_000, &mut others);
    h.destroy(2)?;
    h.destroy(1)?;
    ok &= pass(
        "a write outside the cell's memory stops only that cell",
        faults == 5 && hello == Some([1002, CHECKS_OK, 0, 0]) && h.snapshot() == before,
    );
    Ok(ok)
}

/// F1 (docs/F1_FORK_DESIGN.md) on the real kernel, the memory side without a VMM: a fork of a test
/// cell maps the source's RAM read-only, the first write of either to a shared chunk gets it its
/// own copy (or the chunk itself if it is the last holder), and neither sees the other's writes.
fn t_fork(h: &mut Harness) -> Result<bool, BackendError> {
    const RAM: u32 = 2;
    let before = h.snapshot();
    let mut others = 0;
    let words = u64::from(RAM) * LARGE / 8;
    let sum = |p: u64| (0..words).fold(0u64, |s, i| s.wrapping_add(p ^ i));
    h.spawn(0, MODE_FORK, 0, RAM)?;
    let src = h.wait_call(0, OP_RAM, 20_000, &mut others);
    // the fork, as the model does it: source paused, its chunks read-only and shared
    h.be.vm_pause(0)?;
    h.create(1, IMAGE_TEST as u64 | MODE_FORK << 8 | 1 << 16, RAM)?;
    let t = k::rdtsc();
    let (mut shared, mut from, mut refused) = (0u32, 0, false);
    while let Some((g, c)) = h.be.ram_next(0, from).filter(|(g, _)| *g < RAM) {
        h.be.ram_write_protect(0, g)?;
        refused |= !h.pool.share(c, 0, 1);
        h.be.ram_share(1, g, c)?;
        shared += 1;
        from = g + 1;
    }
    let fork_us = h.us(k::rdtsc() - t);
    let (copies0, adoptions0) = (h.copies, h.adoptions);
    h.be.vm_run(0)?;
    h.be.vm_run(1)?;
    // the fork's two reports and the source's tick 16, in any order
    let deadline = h.now_ns() + 60_000 * MS;
    let mut child: [Option<[u64; 4]>; 2] = [None; 2];
    let mut src16 = None;
    for _ in 0..1_000_000 {
        if child[1].is_some() && src16.is_some() {
            break;
        }
        match h.wait(deadline) {
            Ev::Timeout => break,
            Ev::Call { slot: 1, label: OP_RAM, mr } => {
                if let Some(c) = child.iter_mut().find(|c| c.is_none()) {
                    *c = Some(mr);
                }
            }
            Ev::Call { slot: 0, label: OP_TICK, mr } if mr[0] == 16 => src16 = Some(mr),
            Ev::Fault { slot, label, mr } => {
                println!("MGR|WARN: fault of cell {} in the fork test: label {} mr {:x?}", slot, label, mr);
                break;
            }
            _ => {}
        }
    }
    let mid = h.pool.count_shared();
    let (copies, adoptions) = (h.copies - copies0, h.adoptions - adoptions0);
    h.destroy(1)?;
    h.destroy(0)?;
    let after = h.snapshot();
    let bytes = words * 8;
    let first = |m: Option<[u64; 4]>| m.map(|m| [m[0], m[1], m[2]]);
    println!(
        "MGR|INFO: fork of a cell with {} MiB of RAM: {} chunk(s) shared in {} us (emulator TCG, not hardware); source {:x?}, fork read {:x?}, fork wrote {:x?}, source after its write {:x?}; {} copies on write, {} taken back; shared then {:?}, after both are destroyed {:?}",
        bytes >> 20,
        shared,
        fork_us,
        first(src),
        first(child[0]),
        first(child[1]),
        src16.map(|m| m[1]),
        copies,
        adoptions,
        mid,
        h.pool.count_shared()
    );
    let ok = first(src) == Some([sum(FORK_P0), bytes, CHECKS_OK])
        && !refused
        && shared == RAM
        // the fork saw the source's RAM, then only its own writes
        && first(child[0]) == Some([sum(FORK_P0), bytes, CHECKS_OK])
        && first(child[1]) == Some([sum(FORK_P1), bytes, CHECKS_OK])
        // the source saw only its own write
        && src16.map(|m| m[1]) == Some(sum(FORK_P0).wrapping_sub(FORK_P0).wrapping_add(FORK_P2))
        // chunk 0: written by both (one copy, then the last holder takes it back); chunk 1: by the fork
        && copies == 2
        && adoptions == 1
        && mid == (1, 1)
        && h.pool.count_shared() == (0, 0)
        && after == before;
    Ok(pass("a fork shares RAM read-only and copies on write", ok))
}

fn stats(v: &mut [u32]) -> (u32, u32, u32) {
    v.sort_unstable();
    let n = v.len();
    if n == 0 {
        return (0, 0, 0);
    }
    (v[0], v[n / 2], v[n - 1])
}

/// `cycles` times: create `width` cells, see each of them run, destroy them all; the accounting is
/// compared after every cycle. Then the kernel's own view: every pool chunk can be retyped
/// whole, and no capability is left in any slot outside the manager's own.
fn t_churn(h: &mut Harness, cycles: u32, width: u32) -> Result<bool, BackendError> {
    // SAFETY: the manager's only thread; nothing else refers to SAMPLES.
    let samples = unsafe { &mut *core::ptr::addr_of_mut!(SAMPLES) };
    let width = width.clamp(1, 64);
    let before = h.snapshot();
    let (retypes0, revokes0) = (h.be.ka.retypes, h.be.ka.revokes);
    let t_start = h.now_ns();
    let mut done = 0u32;
    let mut leak_at = None;
    'cycles: for i in 0..cycles {
        // with one cell per cycle, walk through seven slots so generations and slots both vary
        let first = if width == 1 { (i % 7) as Slot } else { 0 };
        let t0 = k::rdtsc();
        for w in 0..width {
            h.spawn(first + w as Slot, MODE_HELLO, 0, 1)?;
        }
        let t1 = k::rdtsc();
        let mut seen = 0u64;
        let deadline = h.now_ns() + 30_000 * MS;
        for _ in 0..10_000 {
            if seen.count_ones() == width {
                break;
            }
            match h.wait(deadline) {
                Ev::Call { slot, label: OP_HELLO, mr }
                    if mr == [1000 + u64::from(slot), CHECKS_OK, 0, 0] && (first..first + width as Slot).contains(&slot) =>
                {
                    seen |= 1 << (slot - first);
                }
                Ev::Timeout => break,
                other => println!("MGR|WARN: churn cycle {}: unexpected {:x?}", i, other),
            }
        }
        let t2 = k::rdtsc();
        for w in 0..width {
            h.be.vm_kill(first + w as Slot);
        }
        let t3 = k::rdtsc();
        for w in 0..width {
            h.reclaim(first + w as Slot)?;
        }
        let t4 = k::rdtsc();
        if seen.count_ones() != width {
            println!("MGR|FAIL: cycle {}: only {} of {} cells reported ({:#x})", i, seen.count_ones(), width, seen);
            break 'cycles;
        }
        if h.snapshot() != before {
            leak_at = Some(i);
            println!("MGR|FAIL: cycle {}: accounting {:?}, was {:?}", i, h.snapshot(), before);
            break 'cycles;
        }
        if let Some(j) = usize::try_from(i).ok().filter(|j| *j < 1024) {
            let per = u64::from(width);
            samples[0][j] = (h.us(t1 - t0) / per) as u32;
            samples[1][j] = h.us(t2 - t1) as u32;
            samples[2][j] = (h.us(t3 - t2) / per) as u32;
            samples[3][j] = (h.us(t4 - t3) / per) as u32;
        }
        done += 1;
        if done % 250 == 0 {
            println!("MGR|INFO: churn x{}: {} cycles", width, done);
        }
    }
    let wall_ms = (h.now_ns() - t_start) / MS;
    let n = (done as usize).min(1024);
    let names = ["create+start, per cell", "until every cell has called the manager", "kill, per cell", "revoke+forget, per cell"];
    for (name, s) in names.iter().zip(samples.iter_mut()) {
        let (min, med, max) = stats(&mut s[..n]);
        println!(
            "MGR|TIME x{} {}: min {} us, median {} us, max {} us (emulator TCG, not hardware; {} samples)",
            width, name, min, med, max, n
        );
    }
    // the kernel's view
    let mut busy = 0;
    for c in 0..h.be.pool_chunks() {
        if !h.be.chunk_is_free(c) {
            busy += 1;
        }
    }
    let stray = h.be.stray_caps();
    let after = h.snapshot();
    println!(
        "MGR|RESULT churn x{}: {} of {} cycles ({} cells) in {} ms; pool free {} -> {} of {}; slot blocks free {} -> {} of {}; {} retypes, {} revokes; kernel check: {} of {} pool chunks not empty, stray capabilities: {:?}",
        width,
        done,
        cycles,
        u64::from(done) * u64::from(width),
        wall_ms,
        before.pool_free,
        after.pool_free,
        h.pool.total(),
        before.inv.blocks_free,
        after.inv.blocks_free,
        after.inv.blocks_total,
        h.be.ka.retypes - retypes0,
        h.be.ka.revokes - revokes0,
        busy,
        h.be.pool_chunks(),
        stray
    );
    Ok(done == cycles && leak_at.is_none() && after == before && busy == 0 && matches!(stray, Some(0) | None))
}

/// Run for `ms`, counting heartbeats (`REPORT ready` with a non-zero argument) of slots 0 and 1.
/// `Err` if a VMM cell faulted or said it failed.
fn vm_beats(h: &mut Harness, ms: u64) -> Result<[u32; 2], Ev> {
    let deadline = h.now_ns() + ms * MS;
    let mut beats = [0u32; 2];
    for _ in 0..10_000_000 {
        match h.wait(deadline) {
            Ev::Timeout => break,
            Ev::Report { slot, kind: VMM_REPORT_GUEST_READY, arg } if arg != 0 => {
                if let Some(b) = beats.get_mut(usize::from(slot)) {
                    *b += 1;
                }
            }
            e @ (Ev::Fault { .. } | Ev::Report { kind: VMM_REPORT_VMM_FAILED, .. }) => return Err(e),
            _ => {}
        }
    }
    Ok(beats)
}

/// Wait until every slot in `want` (bit mask) has reported "guest userland is up".
fn vm_wait_ready(h: &mut Harness, want: u32, timeout_ms: u64) -> Result<u32, Ev> {
    let deadline = h.now_ns() + timeout_ms * MS;
    let mut ready = 0u32;
    for _ in 0..10_000_000 {
        if ready & want == want {
            break;
        }
        match h.wait(deadline) {
            Ev::Timeout => break,
            Ev::Report { slot, kind: VMM_REPORT_GUEST_READY, arg: 0 } => ready |= 1 << slot,
            e @ (Ev::Fault { .. } | Ev::Report { kind: VMM_REPORT_VMM_FAILED, .. }) => return Err(e),
            _ => {}
        }
    }
    Ok(ready)
}

fn vm_start(h: &mut Harness, slot: Slot) -> Result<(), BackendError> {
    h.create(slot, IMAGE_VMM as u64, VM_RAM_CHUNKS)?;
    h.be.vm_run(slot)
}

fn vm_problem(what: &str, e: Ev) -> bool {
    println!("MGR|FAIL: {}: {:x?}", what, e);
    false
}

/// M4: VM cells. The VMM, its VCPU and nested page tables are created at run time; Linux boots
/// to its init scripts and a shell script reports from the guest.
fn t_vm(h: &mut Harness) -> Result<bool, BackendError> {
    let before = h.snapshot();
    let mut ok = true;

    // one VM, three lives in a row
    let mut lives = true;
    for life in 0..3 {
        let t0 = h.now_ns();
        let c0 = k::rdtsc();
        vm_start(h, 0)?;
        let create_us = h.us(k::rdtsc() - c0);
        let ready = match vm_wait_ready(h, 1, 600_000) {
            Ok(r) => r,
            Err(e) => return Ok(vm_problem("VM 0", e)),
        };
        let boot_ms = (h.now_ns() - t0) / MS;
        let beats = match vm_beats(h, 8_000) {
            Ok(b) => b,
            Err(e) => return Ok(vm_problem("VM 0 after boot", e)),
        };
        let ram = (0..VM_RAM_CHUNKS).filter(|g| h.be.ram_lookup(0, *g).is_some()).count();
        let usage = h.be.cell_usage(0);
        let c1 = k::rdtsc();
        h.be.vm_kill(0);
        let c2 = k::rdtsc();
        let revoked = h.reclaim(0)?;
        let c3 = k::rdtsc();
        println!(
            "MGR|TIME VM life {}: create {} us, guest shell up after {} ms, {} heartbeats in 8 s; {} MiB RAM in {} chunks; arena: {} bytes of objects, {} cap slots, {} shared-image caps; kill {} us, revoke of {} chunks + forget {} us (emulator TCG, not hardware)",
            life,
            create_us,
            boot_ms,
            beats[0],
            ram * 2,
            ram,
            usage.meta_bytes,
            usage.slots,
            usage.foreign,
            h.us(c2 - c1),
            revoked,
            h.us(c3 - c2)
        );
        lives &= ready == 1 && beats[0] >= 1 && ram == VM_RAM_CHUNKS as usize && h.snapshot() == before;
    }
    ok &= pass("a VM cell boots Linux to a shell; destroyed and created again", lives);

    // F1 (docs/F1_FORK_DESIGN.md §4): all RAM of a running VM read-only and shared, the second
    // reference the harness's (in place of a fork). Every write of the guest (nested page fault ->
    // VMM -> MEM_COW) and of its VMM (fault -> manager) gets the VM its own copy of the chunk.
    vm_start(h, 0)?;
    let ready = match vm_wait_ready(h, 1, 600_000) {
        Ok(r) => r,
        Err(e) => return Ok(vm_problem("VM 0 before its RAM is shared", e)),
    };
    h.be.vm_pause(0)?;
    let t = k::rdtsc();
    let mut held = [0u64; MAX_CHUNKS.div_ceil(64)];
    let (mut shared, mut from, mut refused) = (0u32, 0, false);
    while let Some((g, c)) = h.be.ram_next(0, from).filter(|(g, _)| *g < VM_RAM_CHUNKS) {
        h.be.ram_write_protect(0, g)?;
        if h.pool.share(c, 0, 1) {
            if let Some(w) = held.get_mut(c as usize / 64) {
                *w |= 1 << (c % 64);
            }
        } else {
            refused = true;
        }
        shared += 1;
        from = g + 1;
    }
    let wp_us = h.us(k::rdtsc() - t);
    let (copies0, calls0, faults0) = (h.copies, h.cow_calls, h.cow_faults);
    h.be.vm_run(0)?;
    let beats = match vm_beats(h, 12_000) {
        Ok(b) => b,
        Err(e) => return Ok(vm_problem("VM 0 with its RAM shared", e)),
    };
    let (copies, calls, faults) = (h.copies - copies0, h.cow_calls - calls0, h.cow_faults - faults0);
    let mid = h.pool.count_shared();
    h.destroy(0)?;
    // the harness lets go of its references: the last one revokes the chunk
    for c in 0..MAX_CHUNKS as u32 {
        if held.get(c as usize / 64).is_some_and(|w| w & (1 << (c % 64)) != 0) && h.pool.share_drop(c) == Some(0) {
            h.be.chunk_revoke(0, c)?;
            h.pool.release_shared(c);
        }
    }
    let end = h.pool.count_shared();
    println!(
        "MGR|TIME F1: {} MiB of a running VM's RAM made read-only and shared in {} us (unmap + map in 2 address spaces per chunk; emulator TCG, not hardware); in 12 s after: {} heartbeats, {} copies on write ({} asked by the VMM for guest writes, {} for writes of the VMM itself); shared then {:?}, at the end {:?}",
        shared * 2,
        wp_us,
        beats[0],
        copies,
        calls,
        faults,
        mid,
        end
    );
    ok &= pass(
        "a VM goes on with its RAM read-only and shared: each write copies",
        ready == 1
            && !refused
            && shared == VM_RAM_CHUNKS
            && beats[0] >= 1
            && calls >= 1
            && copies == calls + faults
            && mid == (VM_RAM_CHUNKS, 2 * VM_RAM_CHUNKS - copies)
            && end == (0, 0)
            && h.snapshot() == before,
    );

    // two VMs at once; then the VMM of one is killed
    vm_start(h, 0)?;
    vm_start(h, 1)?;
    let t0 = h.now_ns();
    let ready = match vm_wait_ready(h, 3, 900_000) {
        Ok(r) => r,
        Err(e) => return Ok(vm_problem("two VMs", e)),
    };
    let both_ms = (h.now_ns() - t0) / MS;
    let together = match vm_beats(h, 12_000) {
        Ok(b) => b,
        Err(e) => return Ok(vm_problem("two VMs after boot", e)),
    };
    h.be.vm_kill(0);
    let after_kill = match vm_beats(h, 12_000) {
        Ok(b) => b,
        Err(e) => return Ok(vm_problem("VM 1 after the kill of VM 0", e)),
    };
    let revoked = h.reclaim(0)?;
    let after_reclaim = match vm_beats(h, 8_000) {
        Ok(b) => b,
        Err(e) => return Ok(vm_problem("VM 1 after the reclaim of VM 0", e)),
    };
    h.destroy(1)?;
    println!(
        "MGR|INFO: two VMs: both shells up after {} ms; heartbeats in 12 s together {:?}; in 12 s after killing the VMM of VM 0 {:?}; in 8 s after revoking its {} chunks {:?}",
        both_ms, together, after_kill, revoked, after_reclaim
    );
    let mut busy = 0;
    for c in 0..h.be.pool_chunks() {
        if !h.be.chunk_is_free(c) {
            busy += 1;
        }
    }
    let stray = h.be.stray_caps();
    let after = h.snapshot();
    println!(
        "MGR|RESULT vm: 3 lives of one VM, then 2 VMs at once; pool free {} -> {} of {}; slot blocks free {} -> {}; kernel check: {} of {} pool chunks not empty, stray capabilities: {:?}; served {} timer calls, {} RAM requests, {} console calls",
        before.pool_free,
        after.pool_free,
        h.pool.total(),
        before.inv.blocks_free,
        after.inv.blocks_free,
        busy,
        h.be.pool_chunks(),
        stray,
        h.timers.calls,
        h.mem_calls,
        h.con.calls
    );
    ok &= pass(
        "two VMs at once; killing the VMM of one does not affect the other",
        ready == 3
            && together[0] >= 1
            && together[1] >= 1
            && after_kill[0] == 0
            && after_kill[1] >= 2
            && after_reclaim[1] >= 1,
    );
    ok &= pass("VM cells leave no trace", after == before && busy == 0 && matches!(stray, Some(0) | None));
    Ok(ok)
}

pub fn run(cfg: MgrConfig, ipc_buffer: u64) -> Result<(), BackendError> {
    for (i, u) in cfg.untyped.iter().take(cfg.n_untyped as usize).enumerate() {
        println!(
            "MGR|INVENTORY untyped {}: root slot {}, 2^{} bytes ({} MiB), kernel cap tag {}",
            i,
            u[0],
            u[1],
            1u64 << (u[1] - 20),
            k::cap_identify(k::root_cptr(u[0]))
        );
    }
    println!(
        "MGR|INVENTORY CNode: root slot {}, 2^{} slots (tag {}); ASID pool: slot {} (tag {}); SchedControl: slot {} (tag {}); own TCB: slot {} (tag {})",
        cfg.cnode_slot,
        cfg.cnode_bits,
        k::cap_identify(k::root_cptr(cfg.cnode_slot)),
        cfg.asid_pool_slot,
        k::cap_identify(k::root_cptr(cfg.asid_pool_slot)),
        cfg.sched_control_slot,
        k::cap_identify(k::root_cptr(cfg.sched_control_slot)),
        cfg.tcb_slot,
        k::cap_identify(k::root_cptr(cfg.tcb_slot)),
    );
    let t = k::rdtsc();
    let mut be = SelBackend::new(cfg, ipc_buffer)?;
    let carve_tsc = k::rdtsc() - t;
    let test_elf = image::builtin(IMAGE_TEST);
    if let Some(elf) = test_elf {
        be.add_image(IMAGE_TEST, elf, false)?;
    }
    let vmm_elf = image::builtin(IMAGE_VMM);
    if let Some(elf) = vmm_elf {
        be.add_image(IMAGE_VMM, elf, true)?;
    }
    let smp_elf = image::builtin(IMAGE_VMM_SMP);
    if let Some(elf) = smp_elf {
        be.add_image(IMAGE_VMM_SMP, elf, true)?;
    }
    let mem_elf = image::builtin(IMAGE_VMM_MEM);
    if let Some(elf) = mem_elf {
        be.add_image(IMAGE_VMM_MEM, elf, true)?;
    }
    // R1 of gap 2.3: the service VM is a cell of the manager, built now from chunks the manager keeps
    // (the pool is what is left), started by the uno-ctl server
    let svm = if cfg.tests & TEST_SVM != 0 {
        let elf = image::builtin(IMAGE_SVM).ok_or(BackendError(crate::backend::ERR_NO_IMAGE))?;
        be.add_image(IMAGE_SVM, elf, true)?;
        let w = be.svm_create(crate::svm::SVM_RAM_CHUNKS)?;
        println!(
            "MGR|INFO: the service VM's cell (slot {}, not the model's): image {} bytes, {} MiB of RAM mapped, uno-ctl window at {:#x} in its guest",
            crate::backend::SVM_SLOT,
            elf.len(),
            crate::svm::SVM_RAM_CHUNKS * 2,
            crate::svm::UCTL_DEV_GPA
        );
        Some(w)
    } else {
        None
    };
    let inv = be.inventory();
    println!(
        "MGR|INVENTORY memory: {} chunks of 2 MiB carved and primed ({} M TSC ticks); the manager keeps {}, the pool has {}; cap-slot blocks: {} of 256 slots",
        inv.chunks,
        carve_tsc / 1_000_000,
        inv.chunks - inv.pool_chunks,
        inv.pool_chunks,
        inv.blocks_total
    );
    println!(
        "MGR|RESULT inventory: untyped={} chunks={} pool_chunks={} slot_blocks={} test_image={} vmm_image={} smp_vmm_image={} mem_vmm_image={}",
        cfg.n_untyped,
        inv.chunks,
        inv.pool_chunks,
        inv.blocks_total,
        test_elf.map_or(0, |e| e.len()),
        vmm_elf.map_or(0, |e| e.len()),
        smp_elf.map_or(0, |e| e.len()),
        mem_elf.map_or(0, |e| e.len())
    );
    println!("MGR|TEST inventory: PASS");

    if cfg.tests & (TEST_CELLS | TEST_VM | TEST_CTL | TEST_M2 | TEST_B3 | TEST_C5 | TEST_SVM | TEST_PAUSE | TEST_NVME | TEST_INSTALL) == 0
        || cfg.timer_ch == NO_CHANNEL
    {
        return Ok(());
    }
    // SAFETY: the manager's only thread; these statics are referenced only here.
    let (owner, free, refs) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(POOL_OWNER),
            &mut *core::ptr::addr_of_mut!(POOL_FREE),
            &mut *core::ptr::addr_of_mut!(POOL_REFS),
        )
    };
    let n = inv.pool_chunks as usize;
    let pool = owner
        .get_mut(..n)
        .zip(free.get_mut(..n))
        .zip(refs.get_mut(..n))
        .and_then(|((o, f), r)| Pool::with_shares(o, f, r))
        .ok_or(BackendError(crate::backend::ERR_CONFIG))?;
    let mut h = Harness {
        be,
        pool,
        clock: Clock::new(MK_BASE_EP + cfg.timer_ch),
        timer_bit: 1 << cfg.timer_ch,
        other_bits: if cfg.ctl_ch == NO_CHANNEL { 0 } else { 1 << cfg.ctl_ch },
        blk_bit: if cfg.blk_ch == NO_CHANNEL { 0 } else { 1 << cfg.blk_ch },
        kbd_bit: if cfg.kbd_ch == NO_CHANNEL { 0 } else { 1 << cfg.kbd_ch },
        incarnation: 0,
        timers: CellTimers::take(),
        con: Consoles::take(),
        mem_max: [0; CON_CELLS],
        mem_calls: 0,
        copies: 0,
        adoptions: 0,
        cow_calls: 0,
        cow_faults: 0,
    };
    // TSC frequency against the timer driver (HPET); from here on the TSC is the manager's clock, and
    // the cells' VMMs take the same rate (cell_config.tsc_hz) instead of measuring their own
    // (docs/TSC_FROM_MANAGER.md). Bracketed readings, the median of tsccal::RUNS runs (review S5).
    // A round that gives no rate (none of its runs did) is tried again, up to tsccal::ROUNDS: a cell given no
    // rate measures its own at every start and RESTORE (docs/TSC_BARE_METAL.md).
    let (mut tsc_hz, mut lo, mut hi, mut widest, mut last, mut rounds) = (0, 0, 0, 0u64, tsccal::Reading::default(), 0);
    while tsc_hz == 0 && rounds < tsccal::ROUNDS {
        rounds += 1;
        let mut hz = [0u64; tsccal::RUNS];
        for run_hz in hz.iter_mut() {
            let pre = h.clocks_now();
            let _ = h.wait(pre.ns + tsccal::RUN_NS);
            let post = h.clocks_now();
            *run_hz = tsccal::rate(pre, post);
            widest = widest.max(pre.width).max(post.width);
            last = post;
        }
        (tsc_hz, lo, hi) = tsccal::median(&mut hz);
        if tsc_hz == 0 {
            println!("MGR|WARN: TSC calibration round {}: no run gave a rate (the HPET did not move?)", rounds);
        }
    }
    h.clock.set_rate(tsc_hz, (last.ns, last.tsc));
    h.timers.disarm();
    h.be.set_tsc_hz(if crate::backend::TSC_HANDOVER { tsc_hz } else { 0 });
    println!(
        "MGR|INFO: TSC {} Hz (median of {} x {} ms of the HPET, round {}, min {}, max {}; clock readings at most {} ticks wide)",
        tsc_hz,
        tsccal::RUNS,
        tsccal::RUN_NS / MS,
        rounds,
        lo,
        hi,
        widest
    );
    if tsc_hz == 0 {
        println!("MGR|WARN: no TSC rate: the HPET stays the clock, the cells' VMMs measure their own");
    } else if !crate::backend::TSC_HANDOVER {
        println!("MGR|WARN: no TSC rate for the cells (UNO_TSC_HANDOVER=0, a check): their VMMs measure their own");
    }
    // The core's clock: seL4 leaves the P-state as the firmware set it (Linux on the same CPU: up to 3.8 GHz).
    // libvmm's busy-loop TSC measurement (Intel without CPUID leaf 0x15) takes longer the slower the core.
    // Three runs in a row: a governor (Linux under KVM, or HWP) may ramp the core up during the first one; on bare
    // metal under seL4 without HWP the three agree.
    if tsc_hz != 0 {
        let (iters, per_iter) = (5_000_000u64, 4u64);
        let mut mhz = [0u64; 3];
        let mut us = [0u64; 3];
        for (m, u) in mhz.iter_mut().zip(us.iter_mut()) {
            let t0 = k::rdtsc();
            // SAFETY: registers only (four dependent adds and the counter per pass: 4 core cycles a pass).
            unsafe {
                core::arch::asm!(
                    "2:",
                    "add {a}, 1",
                    "add {a}, 1",
                    "add {a}, 1",
                    "add {a}, 1",
                    "dec {n}",
                    "jnz 2b",
                    a = inout(reg) 0u64 => _,
                    n = inout(reg) iters => _,
                    options(nomem, nostack)
                );
            }
            let dt = k::rdtsc().wrapping_sub(t0);
            *m = tsccal::core_hz(iters * per_iter, dt, tsc_hz) / 1_000_000;
            *u = h.clock.us(dt);
        }
        println!(
            "MGR|INFO: CPU core clock ~{}/{}/{} MHz (3 runs of {} M cycles of a dependent chain: {}/{}/{} us of the TSC)",
            mhz[0], mhz[1], mhz[2],
            iters * per_iter / 1_000_000,
            us[0], us[1], us[2]
        );
    }
    // the TSC tolerance of a RESTORE the cells are given (docs/TSC_TOLERANCE.md)
    if crate::backend::TSC_TOL_PPM != 0 {
        println!("MGR|INFO: TSC tolerance of a restore {} ppm (UNO_TSC_TOL_PPM)", crate::backend::TSC_TOL_PPM);
    } else {
        println!("MGR|INFO: TSC tolerance of a restore: the VMM's default (500 ppm, 10000 under TCG)");
    }
    if crate::backend::FORK_MUTANT_RW {
        println!("MGR|INFO: MUTANT UNO_FORK_MUTANT: the chunks a FORK shares stay writable for both VMs (no copy on write)");
    }

    if cfg.tests & TEST_NVME != 0 {
        let ok = match blk::Blk::new(&cfg) {
            Some(mut b) => t_nvme(&mut h, &mut b, cfg.tests & TEST_INSTALL != 0 && cfg.kbd_ch != NO_CHANNEL),
            None => pass("nvme: the stand has a block driver", false),
        };
        println!("MGR|RESULT nvme: {}", if ok { "PASS" } else { "FAIL" });
        if cfg.tests & TEST_INSTALL != 0 {
            let r = match blk::Blk::new(&cfg) {
                Some(mut b) if ok => t_install(&mut h, &mut b, &cfg),
                _ => Install::Failed,
            };
            println!("MGR|RESULT install: {}", match r { Install::Done => "PASS", Install::Refused => "REFUSED", Install::Failed => "FAIL" });
            install_screen_end(r, ok);
            if r != Install::Done && kbd::Kbd::new(&cfg).is_some() {
                // the real installer (it asks): after a refusal or a failure nothing else runs, the screen keeps the answer
                println!("MGR|INSTALL: stopped");
                loop {
                    let now = h.now_ns();
                    let _ = h.wait(now + 3600 * 1000 * MS);
                }
            }
        }
        if cfg.tests & TEST_AB != 0 {
            let ok = ok && blk::Blk::new(&cfg).is_some_and(|mut b| t_ab(&mut h, &mut b, &cfg));
            println!("MGR|RESULT ab: {}", if ok { "PASS" } else { "FAIL" });
        }
    }
    if cfg.tests & TEST_CELLS != 0 && test_elf.is_some() {
        let mut ok = t_basic(&mut h)?;
        ok &= t_zero(&mut h)?;
        ok &= t_isolation(&mut h)?;
        ok &= t_fork(&mut h)?;
        let mut churn = t_churn(&mut h, cfg.churn_cycles as u32, 1)?;
        if cfg.churn_wide_cycles != 0 {
            churn &= t_churn(&mut h, cfg.churn_wide_cycles as u32, cfg.churn_wide_cells as u32)?;
        }
        ok &= pass("create/destroy cycles leave no trace", churn);
        println!("MGR|RESULT cells: {}", if ok { "PASS" } else { "FAIL" });
    }
    if cfg.tests & TEST_VM != 0 && vmm_elf.is_some() {
        let ok = t_vm(&mut h)?;
        println!("MGR|RESULT vms: {}", if ok { "PASS" } else { "FAIL" });
    }
    if cfg.tests & (TEST_CTL | TEST_M2 | TEST_B3 | TEST_C5 | TEST_SVM | TEST_PAUSE) != 0
        && (cfg.ctl_ch != NO_CHANNEL || svm.is_some())
    {
        // The self-tests are over and left the pool as they found it: from here on the model
        // (vm_model::Manager) owns it and the uno-ctl controller drives everything.
        let Harness { be, clock, timers, con, .. } = h;
        // SAFETY: as above; the harness's pool (the only other user) was just dropped.
        let (owner, free, refs) = unsafe {
            (
                &mut *core::ptr::addr_of_mut!(POOL_OWNER),
                &mut *core::ptr::addr_of_mut!(POOL_FREE),
                &mut *core::ptr::addr_of_mut!(POOL_REFS),
            )
        };
        // gap 5.1 step 5: with the reference counts of shared chunks, so that FORK can be served
        // (the backend says whether it can: fork_supported)
        let pool = owner
            .get_mut(..n)
            .zip(free.get_mut(..n))
            .zip(refs.get_mut(..n))
            .and_then(|((o, f), r)| Pool::with_shares(o, f, r))
            .ok_or(BackendError(crate::backend::ERR_CONFIG))?;
        server::run(cfg, be, pool, clock, timers, con, svm);
    }
    Ok(())
}
