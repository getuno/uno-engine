// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! uno-vmm M1: test controller. A protection domain that plays the service VM: it talks to the
//! VM manager only through the uno-ctl protocol (docs/UNO_CTL.md) — a request page it writes, a
//! response page it reads, one notification each way — and checks what comes back:
//! lifecycle, a crashing cell, create/destroy cycles, garbage, flood, and one real VM.
//! Every wait is bounded; the script ends with `CTL|RESULT uno-ctl: PASS` or `FAIL`.
#![no_std]

#[path = "../../mgr/src/dbg.rs"]
pub mod dbg;
#[allow(dead_code)]
#[path = "../../mgr/src/k.rs"]
mod k;

use uno_ctl::testkit::{mutate, valid_request, Rng, Shape};
use uno_ctl::{
    peek_seq, Body, BootMode, Budget, Command, Create, EventKind, Field, Header, NodeStats, Request, Response, Restore,
    Status, PowerAction, StopReason, VmState, VmStats, CHUNK_BYTES, CONSOLE_RING_PRESENT, FEATURE_CONSOLE_RING,
    FEATURE_CPU_PROFILE, FEATURE_FRESH_IDENTITY, FEATURE_GUEST_ADDR, FEATURE_PCI_PASSTHROUGH, FEATURE_POWER,
    FEATURE_SET_VCPUS, IDENTITY_MASK_KNOWN, PCI_DEV_PRESENT, REQ_SIZE, RING_NONE, RSP_SIZE, VERSION_MINOR,
};

const MAGIC: u64 = u64::from_le_bytes(*b"UNOCTL01");
const MS: u64 = 1_000_000;
// libmicrokit slots
const INPUT: k::Cptr = 1;
const REPLY: k::Cptr = 4;
const BASE_NTFN: k::Cptr = 10;
const BASE_EP: k::Cptr = 74;
// images and test-cell modes (manager/sel4/mgr/src/backend.rs, manager/sys/cell_test.c)
const IMAGE_VMM: u64 = 0;
const IMAGE_TEST: u64 = 1;
/// The VMM for guests with several vCPUs (stage M2).
const IMAGE_VMM_SMP: u64 = 2;
const MODE_COUNT: u64 = 3;
const MODE_WILD: u64 = 4;
const VM_RAM_BYTES: u64 = 256 << 20;

/// Written into `.ctl_config` by manager/sys/meta.py.
#[repr(C)]
#[derive(Clone, Copy)]
struct CtlConfig {
    magic: u64,
    mgr_ch: u64,
    timer_ch: u64,
    req_vaddr: u64,
    rsp_vaddr: u64,
    churn: u64,
    garbage: u64,
    flood: u64,
    vm: u64,
    /// The clock-hold word shared with the manager (manager/sel4/mgr/src/server.rs, CtlClock).
    clock_vaddr: u64,
    /// The manager's uno-ctl rate limit on this stand: requests/s, burst, refusals in a row
    /// before the mute.
    rate: u64,
    burst: u64,
    strikes: u64,
    /// Bit 0: the M1 script (`run`), bit 1: the M2 resize script (`m2::run`), bit 2: the B3 memory
    /// script (`b3::run`), bit 3: the uno-ctl 1.3 script (`v13::run`), bit 4: the C5.1 snapshot
    /// script (`c5::run`), bit 5: the PAUSE script (`pause::run`).
    suites: u64,
    /// M2: vCPUs possible of the test VM, and how many up/down cycles.
    m2_possible: u64,
    m2_cycles: u64,
    /// uno-vmm P2: a PCI device the manager can give to VMs (0x8000_0000 | BDF): run the passthrough
    /// scenario instead of the M1 one.
    pt: u64,
    /// B3: 0 = the checks, 1 = timings; RAM the test VM boots with and its possible RAM (MiB); up/down cycles.
    b3_kind: u64,
    b3_boot_mib: u64,
    b3_possible_mib: u64,
    b3_cycles: u64,
    /// C5.1: snapshot/destroy/restore cycles of the snapshot script (suite bit 4).
    c5_cycles: u64,
    /// PAUSE/RESUME cycles of the PAUSE script (suite bit 5).
    pause_cycles: u64,
}

#[no_mangle]
#[used]
#[link_section = ".ctl_config"]
static mut CTL_CONFIG: CtlConfig =
    CtlConfig {
        magic: 0,
        mgr_ch: 0,
        timer_ch: 0,
        req_vaddr: 0,
        rsp_vaddr: 0,
        churn: 0,
        garbage: 0,
        flood: 0,
        vm: 0,
        clock_vaddr: 0,
        rate: 0,
        burst: 0,
        strikes: 0,
        suites: 0,
        m2_possible: 0,
        m2_cycles: 0,
        pt: 0,
        b3_kind: 0,
        b3_boot_mib: 0,
        b3_possible_mib: 0,
        b3_cycles: 0,
        c5_cycles: 0,
        pause_cycles: 0,
    };

extern "C" {
    static mut __sel4_ipc_buffer: *mut sel4::IpcBuffer;
}

struct Ctl {
    cfg: CtlConfig,
    seq: u32,
    sent: u64,
    unanswered: u64,
    failed: u32,
}

impl Ctl {
    fn now_ns(&self) -> u64 {
        k::call(BASE_EP + self.cfg.timer_ch, 0, &[]).1
    }

    /// Block for `ns` (the manager and the cells run meanwhile).
    fn sleep_ns(&self, ns: u64) {
        let deadline = self.now_ns() + ns;
        // bounded: wake-ups before the deadline (notifications from the manager) just loop
        for _ in 0..100_000 {
            let now = self.now_ns();
            if now >= deadline {
                return;
            }
            k::call(BASE_EP + self.cfg.timer_ch, 1, &[deadline - now]);
            let _ = k::recv(INPUT, REPLY);
        }
    }

    /// Put 256 bytes into the request page, ring the manager, read the response page. The manager
    /// has the higher priority: if it answers at all, the answer is there when the signal returns.
    fn xfer(&mut self, raw: &[u8; REQ_SIZE]) -> Option<Response> {
        let req = self.cfg.req_vaddr as *mut u64;
        self.sent += 1;
        // SAFETY: the system description maps one page read-write at req_vaddr for this PD; it is
        // 8-byte aligned and larger than a request.
        unsafe {
            for (w, c) in raw.chunks_exact(8).enumerate() {
                let mut word = [0u8; 8];
                word.copy_from_slice(c);
                core::ptr::write_volatile(req.add(w), u64::from_ne_bytes(word));
            }
        }
        k::signal(BASE_NTFN + self.cfg.mgr_ch);
        match self.response() {
            Some(r) if r.seq == peek_seq(raw) => Some(r),
            _ => {
                self.unanswered += 1;
                None
            }
        }
    }

    /// Whatever the response page holds now.
    fn response(&self) -> Option<Response> {
        Response::decode(&self.response_raw()).ok()
    }

    /// The response page as bytes (the decoded response does not keep the version).
    fn response_raw(&self) -> [u8; RSP_SIZE] {
        let rsp = self.cfg.rsp_vaddr as *const u64;
        let mut bytes = [0u8; RSP_SIZE];
        // SAFETY: the system description maps one page read-only at rsp_vaddr for this PD; it is
        // 8-byte aligned and larger than a response.
        unsafe {
            for (w, c) in bytes.chunks_exact_mut(8).enumerate() {
                c.copy_from_slice(&core::ptr::read_volatile(rsp.add(w)).to_ne_bytes());
            }
        }
        bytes
    }

    /// Stop (`true`) or restart the clock of the manager's uno-ctl rate limit.
    fn hold_clock(&self, hold: bool) {
        // SAFETY: the system description maps the clock-hold page read-write at clock_vaddr for
        // this PD (checked non-zero by the caller); 8-byte aligned.
        unsafe { core::ptr::write_volatile(self.cfg.clock_vaddr as *mut u64, u64::from(hold)) };
    }

    fn hello(&mut self) -> Option<Response> {
        let seq = self.next_seq();
        let raw = Request { hdr: Header { ver_minor: VERSION_MINOR, seq, vm_id: 0, incarnation: 0 }, cmd: Command::Hello }.encode();
        self.xfer(&raw)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    /// A well-formed command; waits out rate limiting and mutes (bounded).
    fn cmd(&mut self, vm_id: u64, cmd: Command) -> Option<Response> {
        for _ in 0..400 {
            let seq = self.next_seq();
            let raw = Request { hdr: Header { ver_minor: VERSION_MINOR, seq, vm_id, incarnation: 0 }, cmd }.encode();
            match self.xfer(&raw) {
                Some(r) if r.status != Status::RateLimited => return Some(r),
                _ => self.sleep_ns(5 * MS),
            }
        }
        None
    }

    fn status(&mut self, vm_id: u64, cmd: Command) -> Option<Status> {
        self.cmd(vm_id, cmd).map(|r| r.status)
    }

    fn node(&mut self) -> Option<NodeStats> {
        match self.cmd(0, Command::Stats)?.body {
            Body::NodeStats(n) => Some(n),
            _ => None,
        }
    }

    fn vm(&mut self, vm_id: u64) -> Option<VmStats> {
        match self.cmd(vm_id, Command::Stats)?.body {
            Body::VmStats(v) => Some(v),
            _ => None,
        }
    }

    fn create(&mut self, vm_id: u64, boot_arg: u64, mem_bytes: u64, quota_us: u32) -> Option<Response> {
        self.create_dev(vm_id, boot_arg, mem_bytes, quota_us, 0)
    }

    fn create_dev(&mut self, vm_id: u64, boot_arg: u64, mem_bytes: u64, quota_us: u32, pci_dev: u32) -> Option<Response> {
        self.cmd(
            vm_id,
            Command::Create(Create {
                tenant: 1,
                mem_max_bytes: mem_bytes,
                mem_possible_bytes: mem_bytes,
                budget: Budget { quota_us, period_us: 10_000 },
                vcpu_online: 1,
                vcpu_possible: 1,
                boot_mode: BootMode::Boot,
                disk_ring: (vm_id % 1000) as u32,
                net_ring: RING_NONE,
                disk2_ring: RING_NONE,
                boot_arg,
                guest_mac: [2, 0, 0, 0, 0, vm_id as u8],
                guest_ip4: [10, 0, 0, vm_id as u8],
                pci_dev,
                console_ring: 0,
                cpu_profile: 0,
                wall_clock_ns: 0,
            }),
        )
    }

    /// Wait until no VM is left and the pool is back to `pool_free` bytes.
    fn settled(&mut self, pool_free: u64, timeout_ms: u64) -> Option<NodeStats> {
        let mut last = None;
        for _ in 0..timeout_ms.max(1) {
            last = self.node();
            if let Some(n) = last {
                if n.vms_live == 0 && n.vms_destroying == 0 && n.pool_free_bytes == pool_free {
                    return last;
                }
            }
            self.sleep_ns(MS);
        }
        println!("CTL|INFO: not settled: {:?}", last);
        None
    }

    /// Poll `EVENT` until a record of `kind` for `vm_id` shows up.
    fn wait_event(&mut self, vm_id: u64, kind: EventKind, timeout_ms: u64, step_ms: u64) -> bool {
        let mut waited = 0;
        while waited <= timeout_ms {
            if let Some(Response { body: Body::Events(page), .. }) = self.cmd(0, Command::Event) {
                if page.as_slice().iter().any(|e| e.vm_id == vm_id && e.kind == kind) {
                    return true;
                }
            }
            self.sleep_ns(step_ms * MS);
            waited += step_ms;
        }
        false
    }

    fn check(&mut self, name: &str, ok: bool) -> bool {
        println!("CTL|TEST {}: {}", name, if ok { "PASS" } else { "FAIL" });
        if !ok {
            self.failed += 1;
        }
        ok
    }

    /// Destroy every VM the manager lists (bounded).
    fn destroy_all(&mut self) -> u32 {
        let mut n = 0;
        for _ in 0..300 {
            let Some(Response { body: Body::List(page), .. }) = self.cmd(0, Command::List { cursor: 0 }) else { break };
            if page.as_slice().is_empty() {
                break;
            }
            for e in page.as_slice() {
                if self.status(e.vm_id, Command::Destroy) == Some(Status::Ok) {
                    n += 1;
                }
            }
            self.sleep_ns(MS);
        }
        n
    }
}

fn run(c: &mut Ctl) {
    // ---- the manager answers; what it reports about itself
    let hello = c.cmd(0, Command::Hello);
    let Some(node0) = c.node() else {
        println!("CTL|FAIL: the manager does not answer STATS ({:?})", hello);
        c.failed += 1;
        return;
    };
    let free0 = node0.pool_free_bytes;
    println!(
        "CTL|INFO: HELLO {:?}; node: {} slots, pool {} MiB ({} MiB free), {} live",
        hello.map(|r| r.body),
        node0.slots_total,
        node0.pool_total_bytes >> 20,
        free0 >> 20,
        node0.vms_live
    );
    let empty = matches!(c.cmd(0, Command::List { cursor: 0 }), Some(Response { body: Body::List(p), .. }) if p.as_slice().is_empty());
    c.check(
        "HELLO, STATS and LIST of an empty node",
        matches!(hello, Some(Response { status: Status::Ok, body: Body::Hello(h), .. }) if h.chunk_bytes == CHUNK_BYTES)
            && node0.vms_live == 0
            && free0 == node0.pool_total_bytes
            && empty,
    );

    // ---- uno-ctl 1.3: the manager speaks it. What the cell VMM can do it announces (V13,
    // manager/sel4/ctl/src/v13.rs exercises it); what it cannot it refuses cleanly, leaving nothing
    const V13: u64 = FEATURE_POWER | FEATURE_GUEST_ADDR | FEATURE_CONSOLE_RING | FEATURE_CPU_PROFILE;
    let hello13 = c.cmd(0, Command::Hello);
    let raw = c.response_raw();
    let minor = u16::from_le_bytes([raw[6], raw[7]]);
    let features = match hello13 {
        Some(Response { status: Status::Ok, body: Body::Hello(h), .. }) => h.features,
        _ => 0,
    };
    let refused = |r: Option<Response>, detail: u32| matches!(r, Some(Response { status: Status::NotImplemented, detail: d, .. }) if d == detail);
    if minor >= 3 && features & V13 == V13 {
        println!("CTL|INFO: 1.3: manager speaks 1.{} with POWER, GUEST_ADDR, CONSOLE_RING and CPU_PROFILE (features {:#x})", minor, features);
        c.check("uno-ctl 1.3: HELLO 1.3 announces POWER/GUEST_ADDR/CONSOLE_RING/CPU_PROFILE", true);
    } else {
        let v13_hello = minor >= 3 && features & V13 == 0;
        let power = c.cmd(7, Command::Power { action: PowerAction::AcpiButton, grace_ms: 1_000 });
        let addr = c.cmd(7, Command::SetGuestAddr { guest_mac: [2, 0, 0, 0, 0, 7], guest_ip4: [10, 0, 0, 7] });
        let mut with = |console_ring: u32, cpu_profile: u64| {
            c.cmd(
                7,
                Command::Create(Create {
                    tenant: 1,
                    mem_max_bytes: CHUNK_BYTES,
                    mem_possible_bytes: CHUNK_BYTES,
                    budget: Budget { quota_us: 5_000, period_us: 10_000 },
                    vcpu_online: 1,
                    vcpu_possible: 1,
                    boot_mode: BootMode::Boot,
                    disk_ring: 7,
                    net_ring: RING_NONE,
                    disk2_ring: RING_NONE,
                    boot_arg: IMAGE_TEST | MODE_COUNT << 8,
                    guest_mac: [2, 0, 0, 0, 0, 7],
                    guest_ip4: [10, 0, 0, 7],
                    pci_dev: 0,
                    console_ring,
                    cpu_profile,
                    wall_clock_ns: 0,
                }),
            )
        };
        let console = with(CONSOLE_RING_PRESENT | 8, 0);
        let profile = with(0, 0xC0DE);
        let left = c.vm(7).is_some();
        let node1 = c.node();
        println!(
            "CTL|INFO: 1.3: manager speaks 1.{}; POWER {:?}, SET_GUEST_ADDR {:?}, CREATE+console {:?}, CREATE+profile {:?}",
            minor,
            power.map(|r| (r.status, r.detail)),
            addr.map(|r| (r.status, r.detail)),
            console.map(|r| (r.status, r.detail)),
            profile.map(|r| (r.status, r.detail))
        );
        c.check(
            "uno-ctl 1.3: HELLO 1.3 without POWER/GUEST_ADDR/CONSOLE_RING/CPU_PROFILE; those refused as not implemented, nothing left behind",
            v13_hello
                && refused(power, 0)
                && refused(addr, 0)
                && refused(console, Field::ConsoleRing.wire())
                && refused(profile, Field::CpuProfile.wire())
                && !left
                && node1.is_some_and(|n| n.vms_live == 0 && n.pool_free_bytes == free0),
        );
    }

    // ---- uno-ctl 1.4: a clone with a fresh identity (docs/CLONE_IDENTITY.md). The manager understands
    // the flag; no cell VMM changes the NIC's MAC or talks to the guest agent yet, so it says so
    // (bit 7 absent) and refuses the flag as not implemented, naming the flags, before any state check.
    let hello14 = c.cmd(0, Command::Hello);
    let raw = c.response_raw();
    let minor14 = u16::from_le_bytes([raw[6], raw[7]]);
    let v14_hello = minor14 == VERSION_MINOR
        && VERSION_MINOR >= 4
        && matches!(hello14, Some(Response { status: Status::Ok, body: Body::Hello(h), .. }) if h.features & FEATURE_FRESH_IDENTITY == 0);
    let fresh = Restore { lazy: true, snapshot_handle: 0x51, guest_mac: [2, 0, 0, 0, 0, 7], identity_mask: IDENTITY_MASK_KNOWN };
    let fresh = c.cmd(7, Command::Restore(fresh));
    let plain = c.cmd(7, Command::Restore(Restore::plain(true, 0x51)));
    let node14 = c.node();
    c.check(
        "uno-ctl 1.4: HELLO 1.4 without FRESH_IDENTITY; RESTORE with it refused as not implemented (detail: flags), a plain RESTORE of a VM that is not there is NO_SUCH_VM, nothing left behind",
        v14_hello
            && refused(fresh, Field::Flags.wire())
            && matches!(plain, Some(Response { status: Status::NoSuchVm, .. }))
            && node14.is_some_and(|n| n.vms_live == 0 && n.pool_free_bytes == free0),
    );

    // ---- lifecycle of one cell, every step seen through the protocol
    let count = IMAGE_TEST | MODE_COUNT << 8;
    let created = c.create(7, count, CHUNK_BYTES, 5_000);
    let again = c.create(7, count, CHUNK_BYTES, 5_000).map(|r| r.status);
    let before_run = c.vm(7);
    let resumed = c.status(7, Command::Resume);
    c.sleep_ns(300 * MS);
    let running = c.vm(7);
    let listed = matches!(c.cmd(0, Command::List { cursor: 0 }),
        Some(Response { body: Body::List(p), .. }) if p.as_slice().len() == 1 && p.as_slice()[0].vm_id == 7 && p.as_slice()[0].state == VmState::Running);
    let paused = c.status(7, Command::Pause);
    let p0 = c.vm(7);
    c.sleep_ns(200 * MS);
    let p1 = c.vm(7);
    let resumed2 = c.status(7, Command::Resume);
    c.sleep_ns(100 * MS);
    let r2 = c.vm(7);
    let no_such = c.status(9, Command::Destroy);
    let destroyed = c.status(7, Command::Destroy);
    let settled = c.settled(free0, 5_000);
    println!(
        "CTL|INFO: vm 7: created {:?}; cpu before run {:?} us, after 300 ms {:?} us (quota 50%), paused {:?} -> {:?} us, resumed {:?} us",
        created.map(|r| (r.status, r.body)),
        before_run.map(|v| v.cpu_consumed_us),
        running.map(|v| v.cpu_consumed_us),
        p0.map(|v| v.cpu_consumed_us),
        p1.map(|v| v.cpu_consumed_us),
        r2.map(|v| v.cpu_consumed_us)
    );
    let cpu = |v: Option<VmStats>| v.map_or(0, |v| v.cpu_consumed_us);
    c.check(
        "CREATE, RESUME, STATS, LIST, PAUSE, DESTROY of a cell over uno-ctl",
        matches!(created, Some(Response { status: Status::Ok, .. }))
            && again == Some(Status::Exists)
            && before_run.is_some_and(|v| v.state == VmState::Created)
            && resumed == Some(Status::Ok)
            && running.is_some_and(|v| v.state == VmState::Running && v.cpu_consumed_us > 30_000 && v.cpu_consumed_us < 200_000)
            && listed
            && paused == Some(Status::Ok)
            && p0.is_some_and(|v| v.state == VmState::Paused)
            && cpu(p1) == cpu(p0)
            && resumed2 == Some(Status::Ok)
            && cpu(r2) > cpu(p1)
            && no_such == Some(Status::NoSuchVm)
            && destroyed == Some(Status::Ok)
            && settled.is_some(),
    );

    // ---- a cell that faults: the manager stops it and says so
    let _ = c.create(8, IMAGE_TEST | MODE_WILD << 8, CHUNK_BYTES, 10_000);
    let _ = c.create(7, count, CHUNK_BYTES, 5_000);
    let _ = c.status(7, Command::Resume);
    let _ = c.status(8, Command::Resume);
    let crashed = c.wait_event(8, EventKind::VmCrashed, 3_000, 20);
    let dead = c.vm(8);
    let n0 = cpu(c.vm(7));
    c.sleep_ns(200 * MS);
    let neighbour = c.vm(7);
    let d8 = c.status(8, Command::Destroy);
    let d7 = c.status(7, Command::Destroy);
    let settled = c.settled(free0, 5_000);
    println!("CTL|INFO: vm 8 after its wild write: {:?}", dead.map(|v| (v.state, v.stop_reason)));
    c.check(
        "a crashed cell is stopped and reported as an event; its neighbour runs on",
        crashed
            && dead.is_some_and(|v| v.state == VmState::Stopped && v.stop_reason == StopReason::VmmFault)
            && neighbour.is_some_and(|v| v.state == VmState::Running && v.cpu_consumed_us > n0)
            && d8 == Some(Status::Ok)
            && d7 == Some(Status::Ok)
            && settled.is_some(),
    );

    // ---- create / run / destroy cycles over the protocol
    let t0 = c.now_ns();
    let mut cycles = 0u64;
    let mut retries = 0u64;
    for i in 0..c.cfg.churn {
        let id = 100 + i % 5;
        let mut made = false;
        // DESTROY answers before the memory is back: CREATE may have to be repeated
        for _ in 0..2_000 {
            match c.create(id, count, CHUNK_BYTES, 5_000).map(|r| r.status) {
                Some(Status::Ok) => {
                    made = true;
                    break;
                }
                Some(Status::NoMemory | Status::NoSlots | Status::Busy | Status::Exists | Status::RingBusy | Status::Overcommit) => {
                    retries += 1;
                    c.sleep_ns(MS / 5);
                }
                other => {
                    println!("CTL|INFO: churn cycle {}: CREATE answered {:?}", i, other);
                    break;
                }
            }
        }
        if !made || c.status(id, Command::Resume) != Some(Status::Ok) || c.status(id, Command::Destroy) != Some(Status::Ok) {
            break;
        }
        cycles += 1;
    }
    let settled = c.settled(free0, 10_000);
    println!(
        "CTL|RESULT churn over uno-ctl: {} of {} cycles in {} ms, {} CREATE retries; pool free {} MiB -> {:?} MiB; creates_total {:?}",
        cycles,
        c.cfg.churn,
        (c.now_ns() - t0) / MS,
        retries,
        free0 >> 20,
        settled.map(|n| n.pool_free_bytes >> 20),
        settled.map(|n| n.creates_total)
    );
    c.check("create/destroy cycles over uno-ctl leave the pool as it was", cycles == c.cfg.churn && settled.is_some());

    // ---- garbage: valid requests, damaged ones, random bytes; the manager must keep answering
    let mut rng = Rng::new(0x554e_4f5f_4d31_5f42);
    let shape = Shape { ids: 12, rings: 16, mem_chunks: 24, vcpus: 2, tenants: 3 };
    let mut by_status = [0u32; 24];
    let mut probes_ok = 0u32;
    let mut probes = 0u32;
    let mut paced = 0u64;
    let t0 = c.now_ns();
    for i in 0..c.cfg.garbage {
        let seq = c.next_seq();
        let mut raw = valid_request(&mut rng, &shape, seq).encode();
        match rng.below(10) {
            0..=3 => {}
            4..=7 => mutate(&mut rng, &mut raw),
            _ => {
                rng.fill(&mut raw);
                raw[8..12].copy_from_slice(&seq.to_le_bytes());
            }
        }
        // The manager refuses what comes faster than its rate limit, and mutes the channel for a
        // while if we insist: wait and send the same bytes again (as a new request), so that every
        // one of them is looked at.
        for _ in 0..200 {
            match c.xfer(&raw) {
                Some(r) if r.status != Status::RateLimited => {
                    if let Some(n) = by_status.get_mut(usize::from(r.status.wire())) {
                        *n += 1;
                    }
                    break;
                }
                Some(_) => paced += 1,
                None => {}
            }
            c.sleep_ns(2 * MS);
            let seq = c.next_seq();
            raw[8..12].copy_from_slice(&seq.to_le_bytes());
        }
        if i % 1000 == 999 {
            probes += 1;
            probes_ok += u32::from(c.node().is_some());
        }
    }
    let garbage_ms = (c.now_ns() - t0) / MS;
    let left = c.destroy_all();
    let settled = c.settled(free0, 20_000);
    println!(
        "CTL|RESULT garbage: {} requests in {} ms ({} times told to slow down); answers by status code {:?}; {} of {} STATS probes answered; {} VMs left behind and destroyed; pool free {:?} MiB, quarantined {:?}",
        c.cfg.garbage,
        garbage_ms,
        paced,
        by_status,
        probes_ok,
        probes,
        left,
        settled.map(|n| n.pool_free_bytes >> 20),
        settled.map(|n| n.vms_quarantined)
    );
    c.check(
        "garbage does not stop the manager and leaks nothing",
        probes_ok == probes
            && by_status.iter().map(|n| u64::from(*n)).sum::<u64>() == c.cfg.garbage
            && settled.is_some_and(|n| n.vms_quarantined == 0),
    );

    // ---- flood. The controller holds the clock of the manager's rate limit while it floods
    // (manager/sel4/mgr/src/server.rs, CtlClock): no token comes back meanwhile, so what the
    // manager does depends on the number of wake-ups only, as in the model's flood tests with
    // their own clock, and not on how fast the emulator runs. From a full bucket of `burst`
    // tokens: every wake-up costs one, with or without a new request; `burst / 2` bells without a
    // request, then requests back to back: `burst - burst / 2` are answered, the next
    // `strikes - 1` are refused (RATE_LIMITED, retry in 1/rate s), the `strikes`-th refusal mutes
    // the channel: no answer at all, whatever comes. The clock is let go: after the mute (real
    // time) the request left on the page is answered by itself, and the channel works again.
    let (rate, burst, strikes) = (c.cfg.rate, c.cfg.burst, c.cfg.strikes);
    let bare = burst / 2;
    let reqs = c.cfg.flood / 4;
    if c.cfg.clock_vaddr == 0 || rate == 0 || strikes == 0 || bare > c.cfg.flood || reqs <= burst - bare + strikes {
        println!(
            "CTL|INFO: flood: the stand cannot run this test (clock page {:#x}, rate {}/s, burst {}, strikes {}, {} notifications)",
            c.cfg.clock_vaddr, rate, burst, strikes, c.cfg.flood
        );
        c.check("a flooding channel is refused, then muted, and works again afterwards", false);
    } else {
        let hint = 1_000_000u64.div_ceil(rate);
        let limited0 = c.node().map_or(0, |n| n.rate_limited);
        // a full bucket: twice the time it takes to refill an empty one
        c.sleep_ns(2 * burst * 1_000_000_000 / rate + 100 * MS);
        c.hold_clock(true);
        let t0 = c.now_ns();
        for _ in 0..bare {
            k::signal(BASE_NTFN + c.cfg.mgr_ch);
        }
        let (mut ok, mut limited, mut silent, mut other, mut bad_hint) = (0u64, 0u64, 0u64, 0u64, 0u64);
        for _ in 0..reqs {
            match c.hello() {
                Some(r) if r.status == Status::Ok => ok += 1,
                Some(r) if r.status == Status::RateLimited => {
                    limited += 1;
                    bad_hint += u64::from(u64::from(r.detail) != hint);
                }
                Some(_) => other += 1,
                None => silent += 1,
            }
        }
        // the last request stays on the page
        let pending = c.seq;
        for _ in bare..c.cfg.flood {
            k::signal(BASE_NTFN + c.cfg.mgr_ch);
        }
        let flood_ms = (c.now_ns() - t0) / MS;
        c.hold_clock(false);
        let t1 = c.now_ns();
        let mut served = None;
        for _ in 0..500 {
            c.sleep_ns(10 * MS);
            if let Some(r) = c.response().filter(|r| r.seq == pending) {
                served = Some(r.status);
                break;
            }
        }
        let served_ms = (c.now_ns() - t1) / MS;
        let again = (0..10).filter(|_| matches!(c.hello(), Some(Response { status: Status::Ok, .. }))).count();
        let after = c.node();
        let (want_ok, want_limited) = (burst - bare, strikes - 1);
        println!(
            "CTL|RESULT flood (clock held, the outcome depends on the count only): {} bells without a request and {} requests in {} ms: {} answered (expected {}), {} refused with retry hint {} us (expected {}, {} with another hint), {} not answered (channel muted, expected {}), {} other; the request left on the page answered {:?} {} ms after the clock was let go; then {} of 10 answered; manager counted {:?} rate-limited (expected {}); afterwards STATS {}",
            c.cfg.flood,
            reqs,
            flood_ms,
            ok,
            want_ok,
            limited,
            hint,
            want_limited,
            bad_hint,
            silent,
            reqs - want_ok - want_limited,
            other,
            served,
            served_ms,
            again,
            after.map(|n| n.rate_limited - limited0),
            strikes,
            if after.is_some() { "answered" } else { "NOT answered" }
        );
        c.check(
            "a flooding channel is refused, then muted, and works again afterwards",
            ok == want_ok
                && limited == want_limited
                && bad_hint == 0
                && other == 0
                && silent == reqs - want_ok - want_limited
                && served == Some(Status::Ok)
                && again == 10
                && after.is_some_and(|n| n.rate_limited - limited0 == strikes && n.pool_free_bytes == free0),
        );
    }

    // ---- one real VM: Linux boots, the VMM reports the guest's shutdown, we destroy it
    if c.cfg.vm != 0 {
        let t0 = c.now_ns();
        // boot_arg: image 0 (the VMM); bits 16.. = report the guest as powered off after 3 heartbeats
        let created = c.create(42, IMAGE_VMM | 3 << 16, VM_RAM_BYTES, 10_000).map(|r| r.status);
        let resumed = c.status(42, Command::Resume);
        let off = c.wait_event(42, EventKind::GuestShutdown, 600_000, 500);
        let vm = c.vm(42);
        let destroyed = c.status(42, Command::Destroy);
        let settled = c.settled(free0, 20_000);
        println!(
            "CTL|RESULT vm over uno-ctl: created {:?}, resumed {:?}, guest shutdown event after {} ms; STATS {:?}; destroyed {:?}; pool free {:?} MiB",
            created,
            resumed,
            (c.now_ns() - t0) / MS,
            vm.map(|v| (v.state, v.stop_reason, v.mem_ram_bytes >> 20, v.mem_meta_bytes >> 20, v.cpu_consumed_us)),
            destroyed,
            settled.map(|n| n.pool_free_bytes >> 20)
        );
        c.check(
            "a VM created over uno-ctl boots Linux, reports the guest's shutdown as an event, is destroyed",
            created == Some(Status::Ok)
                && resumed == Some(Status::Ok)
                && off
                && vm.is_some_and(|v| v.state == VmState::Stopped
                    && v.stop_reason == StopReason::GuestPoweroff
                    && v.mem_ram_bytes == VM_RAM_BYTES)
                && destroyed == Some(Status::Ok)
                && settled.is_some(),
        );
    }
}

/// uno-vmm P2: a PCI device given to VMs through uno-ctl, taken back when a VM dies, given again.
fn run_pt(c: &mut Ctl) {
    let dev = c.cfg.pt as u32;
    let hello = c.cmd(0, Command::Hello);
    let Some(node0) = c.node() else {
        println!("CTL|FAIL: the manager does not answer STATS");
        c.failed += 1;
        return;
    };
    let free0 = node0.pool_free_bytes;
    c.check(
        "HELLO: the manager can give PCI devices to VMs (features bit 0, uno-ctl 1.1)",
        matches!(hello, Some(Response { status: Status::Ok, body: Body::Hello(h), .. }) if h.features & FEATURE_PCI_PASSTHROUGH != 0),
    );
    const A: u64 = 101;
    const B: u64 = 104;
    const C: u64 = 105;
    // A: the device; its guest checks the disk, keeps it busy, and is reported powered off after 6 heartbeats
    let a = c.create_dev(A, IMAGE_VMM | 6 << 16, VM_RAM_BYTES, 10_000, dev).map(|r| r.status);
    let busy = c.create_dev(102, IMAGE_VMM, VM_RAM_BYTES, 10_000, dev).map(|r| (r.status, r.detail));
    let unknown = c.create_dev(103, IMAGE_VMM, VM_RAM_BYTES, 10_000, PCI_DEV_PRESENT | 0x0040).map(|r| (r.status, r.detail));
    // B: a neighbour without a device that runs on
    let b = c.create(B, IMAGE_VMM, VM_RAM_BYTES, 10_000).map(|r| r.status);
    let a_stats = c.vm(A);
    c.check(
        "CREATE with pci_dev gives the device to VM A; the same device for another VM is refused (E_DEVICE_BUSY), an unknown one too (E_INVALID_ARG)",
        a == Some(Status::Ok)
            && busy == Some((Status::DeviceBusy, Field::PciDev.wire()))
            && unknown == Some((Status::InvalidArg, Field::PciDev.wire()))
            && b == Some(Status::Ok)
            && a_stats.is_some_and(|s| s.pci_dev == dev),
    );
    let ra = c.status(A, Command::Resume);
    let rb = c.status(B, Command::Resume);
    println!("CTL|INFO: VM {} (device {:#x}) and VM {} (no device) resumed: {:?} {:?}; waiting for VM {} to finish", A, dev, B, ra, rb, A);
    let off = c.wait_event(A, EventKind::GuestShutdown, 900_000, 500);
    // the VM is stopped (killed): its device was silenced on the way; the stand rang its doorbell once
    // after its IOMMU domain was gone, which the IOMMU must have refused and logged
    c.sleep_ns(1000 * MS);
    let _ = c.node();
    let a_dead = c.vm(A);
    let n1 = c.node();
    println!(
        "CTL|INFO: VM {} stopped: {:?}; node IOMMU log records so far {:?}",
        A,
        a_dead.map(|v| (v.state, v.stop_reason, v.pci_dev, v.iommu_faults)),
        n1.map(|n| n.iommu_events)
    );
    c.check(
        "VM A stopped: its device's DMA after the kill was refused by the IOMMU (log record charged to A)",
        off && a_dead.is_some_and(|v| v.state == VmState::Stopped && v.iommu_faults > 0) && n1.is_some_and(|n| n.iommu_events > 0),
    );
    let destroyed = c.status(A, Command::Destroy);
    // the neighbour is alive
    let cpu0 = c.vm(B).map(|v| v.cpu_consumed_us);
    c.sleep_ns(2000 * MS);
    let b_now = c.vm(B);
    c.check(
        "VM A destroyed; neighbour B runs on (CPU time grows)",
        destroyed == Some(Status::Ok)
            && b_now.is_some_and(|v| v.state == VmState::Running && Some(v.cpu_consumed_us) > cpu0),
    );
    // the device is free again once A's slot is reclaimed: VM C gets it
    let mut created = None;
    for _ in 0..300 {
        created = c.create_dev(C, IMAGE_VMM | 6 << 16, VM_RAM_BYTES, 10_000, dev).map(|r| r.status);
        if created != Some(Status::DeviceBusy) {
            break;
        }
        c.sleep_ns(100 * MS);
    }
    let rc = c.status(C, Command::Resume);
    let c_off = c.wait_event(C, EventKind::GuestShutdown, 900_000, 500);
    let c_stats = c.vm(C);
    let dc = c.status(C, Command::Destroy);
    c.check(
        "the same device given again to a new VM C works (its guest checks the disk), C stopped and destroyed",
        created == Some(Status::Ok) && rc == Some(Status::Ok) && c_off && c_stats.is_some_and(|v| v.pci_dev == dev)
            && dc == Some(Status::Ok),
    );
    // give-and-take-back cycles: A and C are two, eight more make ten. Each like C: the VM gets the
    // device, its guest checks the disk (the previous VM's tag before it writes its own, sha256, MSI-X),
    // is reported powered off after 2 heartbeats (killed: device silenced, its DMA refused), destroyed;
    // the device must come free for the next VM every time (the slot and its frames reclaimed).
    const CYCLES_TOTAL: u32 = 10;
    let mut cycles_ok = 2u32; // A and C above
    for i in 0..(CYCLES_TOTAL - 2) as u64 {
        let id = 110 + i;
        let mut made = None;
        for _ in 0..300 {
            made = c.create_dev(id, IMAGE_VMM | 2 << 16, VM_RAM_BYTES, 10_000, dev).map(|r| r.status);
            if made != Some(Status::DeviceBusy) {
                break;
            }
            c.sleep_ns(100 * MS);
        }
        let has = c.vm(id).is_some_and(|v| v.pci_dev == dev);
        let run = c.status(id, Command::Resume);
        let off = c.wait_event(id, EventKind::GuestShutdown, 900_000, 500);
        c.sleep_ns(1000 * MS); // the IOMMU record of the doorbell after the kill
        let _ = c.node();
        let refused = c.vm(id).is_some_and(|v| v.state == VmState::Stopped && v.iommu_faults > 0);
        let gone = c.status(id, Command::Destroy);
        if made == Some(Status::Ok) && has && run == Some(Status::Ok) && off && refused && gone == Some(Status::Ok) {
            cycles_ok += 1;
        }
    }
    println!("CTL|RESULT passthrough cycles: {} of {} give-and-take-back cycles Ok", cycles_ok, CYCLES_TOTAL);
    c.check("the device is given and taken back at least ten times, free for a new VM each time", cycles_ok == CYCLES_TOTAL);
    let b_end = c.vm(B);
    let db = c.status(B, Command::Destroy);
    let settled = c.settled(free0, 30_000);
    println!(
        "CTL|RESULT passthrough: A {:?}, busy {:?}, unknown {:?}, C {:?}; B at the end {:?}; pool free {:?} MiB (was {} MiB); IOMMU records {:?}",
        a,
        busy,
        unknown,
        created,
        b_end.map(|v| (v.state, v.cpu_consumed_us)),
        settled.map(|n| n.pool_free_bytes >> 20),
        free0 >> 20,
        settled.map(|n| n.iommu_events)
    );
    c.check(
        "neighbour B was alive to the end; everything destroyed, the pool is back",
        b_end.is_some_and(|v| v.state == VmState::Running) && db == Some(Status::Ok) && settled.is_some(),
    );
}

#[no_mangle]
pub extern "C" fn init() {
    // SAFETY: libmicrokit set the pointer to this thread's IPC buffer before calling init();
    // this PD has one thread and this is the only reference made to the buffer.
    unsafe {
        sel4::set_ipc_buffer(&mut *core::ptr::read(core::ptr::addr_of!(__sel4_ipc_buffer)));
    }
    // SAFETY: only ever written by the build (objcopy --update-section).
    let cfg = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CTL_CONFIG)) };
    if cfg.magic != MAGIC {
        println!("CTL|FAIL: no .ctl_config in this image");
        return;
    }
    let mut c = Ctl { cfg, seq: 0, sent: 0, unanswered: 0, failed: 0 };
    // The manager runs its self-tests first; it rings this channel once when it starts serving
    // uno-ctl. Until then there is nothing to do (and nothing to disturb).
    loop {
        let m = k::recv(INPUT, REPLY);
        if m.badge & (1 << cfg.mgr_ch) != 0 {
            break;
        }
    }
    if c.cmd(0, Command::Hello).is_none() {
        println!("CTL|FAIL: the manager rang but does not answer");
        return;
    }
    println!("CTL|INFO: controller: the manager answers on uno-ctl");
    if c.cfg.pt != 0 {
        run_pt(&mut c);
        println!(
            "CTL|RESULT uno-ctl: {} ({} requests sent, {} not answered, {} checks failed)",
            if c.failed == 0 { "PASS" } else { "FAIL" },
            c.sent,
            c.unanswered,
            c.failed
        );
        return;
    }
    if cfg.suites & 1 != 0 {
        run(&mut c);
        println!(
            "CTL|RESULT uno-ctl: {} ({} requests sent, {} not answered, {} checks failed)",
            if c.failed == 0 { "PASS" } else { "FAIL" },
            c.sent,
            c.unanswered,
            c.failed
        );
    }
    if cfg.suites & 2 != 0 {
        let before = c.failed;
        m2::run(&mut c);
        println!(
            "CTL|RESULT m2: {} ({} requests sent, {} checks failed)",
            if c.failed == before { "PASS" } else { "FAIL" },
            c.sent,
            c.failed - before
        );
    }
    if cfg.suites & 4 != 0 {
        let before = c.failed;
        b3::run(&mut c);
        println!(
            "CTL|RESULT b3: {} ({} requests sent, {} checks failed)",
            if c.failed == before { "PASS" } else { "FAIL" },
            c.sent,
            c.failed - before
        );
    }
    if cfg.suites & 8 != 0 {
        let before = c.failed;
        v13::run(&mut c);
        println!(
            "CTL|RESULT v13: {} ({} requests sent, {} checks failed)",
            if c.failed == before { "PASS" } else { "FAIL" },
            c.sent,
            c.failed - before
        );
    }
    if cfg.suites & 16 != 0 {
        let before = c.failed;
        c5::run(&mut c);
        println!(
            "CTL|RESULT c5: {} ({} requests sent, {} checks failed)",
            if c.failed == before { "PASS" } else { "FAIL" },
            c.sent,
            c.failed - before
        );
    }
    if cfg.suites & 32 != 0 {
        let before = c.failed;
        pause::run(&mut c);
        println!(
            "CTL|RESULT pause: {} ({} requests sent, {} checks failed)",
            if c.failed == before { "PASS" } else { "FAIL" },
            c.sent,
            c.failed - before
        );
    }
}

#[no_mangle]
pub extern "C" fn notified(_ch: u32) {}

mod b3;
mod c5;
mod m2;
mod pause;
mod v13;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("CTL|FAIL: panic: {}", info);
    loop {
        // SAFETY: a deliberate fault at address 0.
        unsafe { core::ptr::write_volatile(core::ptr::null_mut::<u64>(), 0) };
    }
}
