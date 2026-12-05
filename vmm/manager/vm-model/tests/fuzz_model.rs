// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Pseudo-random fuzzing of the whole manager on stable Rust, fixed seeds (reproducible).
//!
//! Everything that can reach the manager is thrown at it in random order: valid requests,
//! damaged requests, repeated and replayed requests, VMM memory requests, releases and reports
//! for any slot, faults, budget timeouts, background ticks, clock jumps — and, in one variant,
//! random failures of the kernel-object backend.
//!
//! Checked all the way: no panic and no integer overflow (the test profile has overflow checks
//! on); every response is well-formed; the accounting invariants hold (recomputed from scratch
//! every few hundred steps); the backend contract is never broken (no chunk changes hands
//! without a revoke). At the end of every episode everything is destroyed and the accounting
//! must be back at the start (or, with backend failures, differ only by quarantined memory).
//!
//! `M1_FUZZ_SCALE=<k>` multiplies the number of steps (default 1: 9 million).

mod common;
use common::*;
use std::collections::BTreeMap;
use uno_ctl::testkit::{mutate, valid_request, Rng, Shape};
use uno_ctl::*;
use vm_model::*;

fn scaled(n: u64) -> u64 {
    let k = std::env::var("M1_FUZZ_SCALE").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(1);
    n * k.max(1)
}

#[derive(Default)]
struct Tally {
    steps: u64,
    replies: BTreeMap<u16, u64>,
    idle: u64,
    muted: u64,
    vmm_ok: u64,
    vmm_denied: u64,
    vmm_why: BTreeMap<String, u64>,
    checks: u64,
    quarantined: u64,
    created: u64,
    /// SET_VCPUS / SET_MEM_MAX that were accepted (1.1)
    resized: u64,
    /// FORKs that were accepted and MEM_COWs sent (F1)
    forked: u64,
    cows: u64,
    /// (5.1) lazy episodes: RESTORE{lazy}s accepted, MEM_POPULATEs sent and accepted, invariant checks that saw
    /// deferred RAM, RESTORE_COMPLETEs accepted
    lazy_restores: u64,
    populates: u64,
    populated: u64,
    deferred_seen: u64,
    completes: u64,
    /// snapshot windows held back for good (a chunk the backend would not revoke)
    lost_windows: u64,
}

impl Tally {
    fn status(&self, s: Status) -> u64 {
        self.replies.get(&s.wire()).copied().unwrap_or(0)
    }

    fn deny(&mut self, why: VmmDeny) {
        self.vmm_denied += 1;
        *self.vmm_why.entry(format!("{why:?}")).or_default() += 1;
    }
}

/// A slot to aim a VMM or kernel event at: mostly the slot of a VM that exists, sometimes any
/// slot at all (empty, dying, quarantined, out of the table).
fn some_slot(w: &World, rng: &mut Rng, shape: &Shape, slots: u16) -> Slot {
    if rng.chance(4, 5) {
        for _ in 0..3 {
            if let Some(slot) = w.m.slot_of(1 + rng.below(shape.ids)) {
                return slot;
            }
        }
    }
    if rng.chance(1, 50) {
        return rng.next_u64() as u16;
    }
    rng.below(u64::from(slots)) as u16
}

/// One wake-up of a control channel with these bytes on the page; checks whatever comes back.
fn send(w: &mut World, tally: &mut Tally, ch: usize, raw: &[u8; REQ_SIZE]) -> Option<Response> {
    match w.m.handle_raw(ch, w.now, raw) {
        Outcome::Reply(rsp) => {
            let back = Response::decode(&rsp.encode()).expect("response decodes");
            assert_eq!(back, rsp, "response does not survive the wire");
            assert_eq!(rsp.seq, peek_seq(raw), "seq echo");
            if rsp.status == Status::Ok && rsp.opcode == Opcode::Create.wire() {
                tally.created += 1;
                assert!(rsp.incarnation != 0);
            }
            if rsp.status == Status::Ok && rsp.opcode == Opcode::Fork.wire() {
                tally.forked += 1;
            }
            if rsp.status == Status::Ok
                && (rsp.opcode == Opcode::SetVcpus.wire() || rsp.opcode == Opcode::SetMemMax.wire())
            {
                tally.resized += 1;
            }
            *tally.replies.entry(rsp.status.wire()).or_default() += 1;
            Some(rsp)
        }
        Outcome::Idle => {
            tally.idle += 1;
            None
        }
        Outcome::Muted { until_us } => {
            assert!(until_us > w.now);
            tally.muted += 1;
            None
        }
    }
}

/// (5.1) The manager's count of deferred chunks of every slot is the backend's set (lazy51.rs checks the same for
/// one VM). Not for a VM the backend has killed: the manager forgets the count when it stops the VM, the backend's
/// set goes with the chunks' revokes (and a failed `ram_populate` keeps its chunk in the set).
fn check_deferred(w: &World, slots: u16, seed: u64) -> u64 {
    let mut seen = 0;
    for slot in 0..slots {
        let model = w.m.ram_deferred(slot);
        let Some(vm) = w.m.backend().vms.get(&slot).filter(|vm| !vm.killed) else {
            continue;
        };
        let mock = vm.deferred.len();
        assert_eq!(model as usize, mock, "seed {seed:#x}: slot {slot}: the manager's count of deferred chunks and the backend's set");
        seen += u64::from(model > 0);
    }
    seen
}

/// One episode: a fresh manager, `steps` random steps, then a full teardown. `lazy` (gap 5.1 step 4): snapshot
/// windows in memory, a backend that defers the RAM of a lazy RESTORE, snapshot handles from a handful (so that
/// RESTOREs find the snapshots SNAPSHOTs made), and the VMM's MEM_POPULATE among its calls.
fn episode(seed: u64, mut cfg: Config, shape: Shape, steps: u64, chaos_per_10k: u64, lazy: bool, tally: &mut Tally) {
    // every other episode on a backend that plugs memory (B3, virtio-mem), with a short stall
    // limit so that SET_MEM_MAX is given up now and then
    let plug = seed & 1 == 1;
    if plug {
        cfg.mem_stall_us = 30_000;
    }
    // two episodes in three on a backend and pool that fork (F1): FORK acts, MEM_COW is sent
    let fork = seed % 3 != 1;
    let mut w = if fork { world_fork(cfg) } else { world(cfg) };
    w.m.backend_mut().plug = plug;
    if lazy {
        w.m.backend_mut().snap_need = Some(Some(shape.mem_chunks + 1));
        w.m.backend_mut().lazy_ok = true;
    }
    let initial = w.m.accounting();
    if lazy {
        // the walk alone seldom gets a SNAPSHOT and a RESTORE of the same shape in a row: every lazy episode starts
        // with one or two VMs lazily restored and running, all of their RAM deferred (as lazy51.rs does); the walk
        // goes on from there (and makes more of its own)
        // (small VMs: 2..4 chunks, so that the walk's POPULATEs bring one in completely now and then)
        let ram = 2 + (seed % 3) as u32;
        for k in 0..1 + seed % 2 {
            let (src, dst, handle) = (3 + k, 1 + k, 1 + k);
            w.ok(src, Command::Create(create_spec(src as u32, ram, 1)));
            w.ok(src, Command::Resume);
            w.touch(src, 0, ram);
            w.ok(
                src,
                Command::Snapshot(Snapshot { resume_after: false, incremental: false, snapshot_handle: handle, parent_handle: 0 }),
            );
            w.report(src, VmmReport::SnapshotDone { ok: true, pages: 100 }).unwrap();
            w.ok(src, Command::Destroy);
            w.drain();
            let mut c = create_spec(dst as u32, ram, 1);
            c.boot_mode = BootMode::Snapshot;
            c.boot_arg = 0;
            w.ok(dst, Command::Create(c));
            w.ok(dst, Command::Restore(Restore::plain(true, handle)));
            w.ok(dst, Command::Resume);
            w.touch(dst, 0, ram);
            w.report(dst, VmmReport::RestoreReady { ok: true }).unwrap();
            assert_eq!(w.m.ram_deferred(w.slot(dst)), ram, "seed {seed:#x}: the prelude's RAM is deferred");
            tally.lazy_restores += 1;
        }
    }
    let mut rng = Rng::new(seed);
    if chaos_per_10k > 0 {
        w.m.backend_mut().chaos = Some((Rng::new(seed ^ 0xC4A05), chaos_per_10k));
    }
    let mut seq = [0u32; MAX_CTL];
    let mut last_raw = [[0u8; REQ_SIZE]; MAX_CTL];
    // (lazy) the handles of the SNAPSHOTs accepted (a mutated request may carry any handle): dropped at teardown
    let mut snap_handles = std::collections::BTreeSet::new();
    let slots = 2 * shape.ids as u16 + 4;

    for step in 0..steps {
        tally.steps += 1;
        w.now += rng.below(400);
        match rng.below(100) {
            // ---- the service VM ----
            0..=47 => {
                let ch = rng.below(MAX_CTL as u64) as usize;
                let raw = match rng.below(20) {
                    // a replay of the last request (a spurious notification)
                    0 => last_raw[ch],
                    // pure garbage with a fresh seq
                    1 => {
                        let mut g = [0u8; REQ_SIZE];
                        rng.fill(&mut g);
                        seq[ch] = seq[ch].wrapping_add(1);
                        g[8..12].copy_from_slice(&seq[ch].to_le_bytes());
                        g
                    }
                    n => {
                        seq[ch] = seq[ch].wrapping_add(1);
                        let mut req = valid_request(&mut rng, &shape, seq[ch]);
                        if rng.chance(1, 6) {
                            req.hdr.incarnation = rng.below(40);
                        }
                        if lazy {
                            let handle = 1 + rng.below(4);
                            match &mut req.cmd {
                                Command::Snapshot(s) => {
                                    s.snapshot_handle = handle;
                                    if s.incremental {
                                        s.parent_handle = handle + 1;
                                    }
                                }
                                Command::Restore(r) => {
                                    r.snapshot_handle = handle;
                                    r.lazy = rng.chance(4, 5);
                                }
                                Command::SnapshotDrop { snapshot_handle } => *snapshot_handle = handle,
                                _ => {}
                            }
                        }
                        let mut raw = req.encode();
                        if n < 5 {
                            mutate(&mut rng, &mut raw);
                        }
                        raw
                    }
                };
                last_raw[ch] = raw;
                if let Some(rsp) = send(&mut w, tally, ch, &raw) {
                    if rsp.status == Status::Ok && rsp.opcode == Opcode::Restore.wire()
                        && matches!(parse(&raw), Ok(Request { cmd: Command::Restore(Restore { lazy: true, .. }), .. }))
                    {
                        tally.lazy_restores += 1;
                    }
                    if lazy && rsp.status == Status::Ok {
                        if let Ok(Request { cmd: Command::Snapshot(s), .. }) = parse(&raw) {
                            snap_handles.insert(s.snapshot_handle);
                        }
                    }
                }
            }
            // ... which, like node-agent's reaper, now and then lists what exists and removes
            // one of them (a damaged CREATE can make a VM under an id nobody will ever name again)
            48..=49 => {
                let ch = rng.below(MAX_CTL as u64) as usize;
                seq[ch] = seq[ch].wrapping_add(1);
                let hdr = Header { ver_minor: VERSION_MINOR, seq: seq[ch], vm_id: 0, incarnation: 0 };
                let raw = Request { hdr, cmd: Command::List { cursor: 0 } }.encode();
                last_raw[ch] = raw;
                if let Some(Response { body: Body::List(page), .. }) = send(&mut w, tally, ch, &raw) {
                    if page.count > 0 {
                        let entries = page.as_slice();
                        let runnable: Vec<ListEntry> = entries
                            .iter()
                            .filter(|e| matches!(e.state, VmState::Running | VmState::Paused))
                            .copied()
                            .collect();
                        let forking = fork && !runnable.is_empty() && rng.chance(3, 4);
                        let victim = if forking { rng.pick(&runnable) } else { rng.pick(entries) };
                        seq[ch] = seq[ch].wrapping_add(1);
                        let hdr = Header { seq: seq[ch], vm_id: victim.vm_id, incarnation: victim.incarnation, ..hdr };
                        // F1 episodes: half the time the one picked is forked instead, into any id
                        let cmd = if forking {
                            let ring = rng.below(u64::from(shape.rings)) as u32;
                            let free_ids: Vec<u64> =
                                (1..=shape.ids).filter(|id| entries.iter().all(|e| e.vm_id != *id)).collect();
                            let child_id = if free_ids.is_empty() || rng.chance(1, 10) {
                                1 + rng.below(shape.ids)
                            } else {
                                rng.pick(&free_ids)
                            };
                            Command::Fork(Fork {
                                child_paused: rng.chance(1, 3),
                                child_id,
                                disk_ring: ring,
                                net_ring: if rng.chance(1, 2) { RING_NONE } else { (ring + 1) % shape.rings },
                                disk2_ring: RING_NONE,
                                guest_mac: [2, 0, 0, 0xF0, 0, rng.below(256) as u8],
                                guest_ip4: [10, 31, 0, rng.below(256) as u8],
                            })
                        } else {
                            Command::Destroy
                        };
                        let raw = Request { hdr, cmd }.encode();
                        last_raw[ch] = raw;
                        send(&mut w, tally, ch, &raw);
                    }
                }
            }
            // ---- VMM cells (any slot, also empty and dying ones) ----
            50..=71 => {
                let slot = some_slot(&w, &mut rng, &shape, slots);
                let mut gpa = rng.below(u64::from(shape.mem_chunks) + 3) as u32;
                let populate = lazy && rng.chance(1, 3);
                if populate && rng.chance(2, 3) {
                    // mostly a chunk that is deferred, as a VMM that has loaded it would (else nothing ever
                    // reaches RESTORE_COMPLETE: every chunk of the VM must come in)
                    let set = w.m.backend().vms.get(&slot).map(|vm| vm.deferred.iter().copied().collect::<Vec<u32>>());
                    if let Some(set) = set.filter(|s| !s.is_empty()) {
                        gpa = set[rng.below(set.len() as u64) as usize];
                    }
                }
                let asked = if populate {
                    tally.populates += 1;
                    let before = w.m.ram_deferred(slot);
                    let r = w.m.vmm_mem_populate(slot, w.now, gpa);
                    // a POPULATE takes exactly one chunk out of the deferred ones, or none
                    let after = w.m.ram_deferred(slot);
                    assert_eq!(after, if r.is_ok() { before - 1 } else { before }, "seed {seed:#x}: POPULATE and the count");
                    tally.populated += u64::from(r.is_ok());
                    r
                } else if fork && rng.chance(1, 4) {
                    tally.cows += 1;
                    w.m.vmm_mem_cow(slot, w.now, gpa)
                } else {
                    w.m.vmm_mem_request(slot, w.now, gpa)
                };
                match asked {
                    Ok(()) => tally.vmm_ok += 1,
                    Err(why) => tally.deny(why),
                }
            }
            72..=79 => {
                let slot = some_slot(&w, &mut rng, &shape, slots);
                let gpa = rng.below(u64::from(shape.mem_chunks) + 3) as u32;
                match w.m.vmm_mem_release(slot, w.now, gpa) {
                    Ok(()) => tally.vmm_ok += 1,
                    Err(why) => tally.deny(why),
                }
            }
            80..=87 => {
                let slot = some_slot(&w, &mut rng, &shape, slots);
                let report = match rng.below(14) {
                    // 1.3: a CPU profile refused (restore or cold boot), a POWER not delivered
                    11 => VmmReport::CpuRefused { reason: cpu_refused_cpuid(7, 0, 1, rng.below(32) as u8) },
                    12 => VmmReport::PowerUndelivered,
                    // 1.4: an identity change over, right or wrong
                    13 => VmmReport::IdentityDone { code: rng.below(4) as u16, applied: rng.below(32) as u32 },
                    0 | 1 => VmmReport::RestoreReady { ok: rng.chance(9, 10) },
                    // 1.5: now and then the disk did not drain in time
                    2 | 3 if rng.chance(1, 8) => VmmReport::SnapshotDrainTimeout,
                    2 | 3 => VmmReport::SnapshotDone { ok: rng.chance(9, 10), pages: rng.next_u64() },
                    4 | 5 => VmmReport::RestoreComplete,
                    6 => VmmReport::GuestPoweroff,
                    7 => VmmReport::GuestReboot,
                    // SET_VCPUS answers, right or wrong (the shape has up to `vcpus` vCPUs)
                    _ => VmmReport::VcpusApplied { online: rng.below(u64::from(shape.vcpus) + 2) as u16 },
                };
                let deferred = w.m.ram_deferred(slot);
                match w.m.vmm_report(slot, w.now, report) {
                    Ok(()) => {
                        tally.vmm_ok += 1;
                        if lazy && report == VmmReport::RestoreComplete {
                            assert_eq!(deferred, 0, "seed {seed:#x}: RESTORE_COMPLETE believed with deferred RAM");
                            tally.completes += 1;
                        }
                    }
                    Err(why) => tally.deny(why),
                }
            }
            // ---- the kernel ----
            88 => {
                let slot = some_slot(&w, &mut rng, &shape, slots);
                w.m.vm_fault(slot);
            }
            89..=91 => {
                let slot = some_slot(&w, &mut rng, &shape, slots);
                w.m.budget_timeout(slot, rng.below(5) as u16);
            }
            // ---- the manager's own loop ----
            92..=97 => {
                w.m.tick(w.now);
            }
            // ---- the clock ----
            98 => w.now += rng.below(200_000),
            _ => w.now = w.now.saturating_sub(rng.below(1_000)), // a clock that steps back
        }
        if step % 257 == 0 {
            tally.checks += 1;
            w.check();
            if lazy {
                tally.deferred_seen += check_deferred(&w, slots, seed);
            }
        }
    }

    // ---- teardown: destroy whatever is alive, reclaim, compare with the start ----
    w.check();
    if lazy {
        check_deferred(&w, slots, seed);
    }
    w.now += 10_000_000; // long enough for every mute to end and every bucket to refill
    w.step_us = 10_000;
    w.seq = seq[1]; // continue channel 1's numbering: the next request is new for sure
    // Every loop of the teardown is bounded: a manager bug must fail the test, not hang it.
    let mut cursor = 0;
    let mut alive = vec![];
    for page_no in 0.. {
        assert!(page_no <= MAX_VMS, "seed {seed:#x}: LIST does not end");
        let rsp = w.call_on(1, 0, 0, Command::List { cursor });
        assert_eq!(rsp.status, Status::Ok);
        let Body::List(page) = rsp.body else { panic!("not a list") };
        alive.extend(page.as_slice().iter().map(|e| (e.vm_id, e.incarnation)));
        if !rsp.more {
            break;
        }
        assert!(page.next_cursor > cursor, "seed {seed:#x}: LIST does not advance");
        cursor = page.next_cursor;
    }
    assert_eq!(alive.len() as u32, w.m.accounting().live);
    for (vm_id, incarnation) in alive {
        assert_eq!(w.call_on(1, vm_id, incarnation, Command::Destroy).status, Status::Ok);
    }
    if lazy {
        // snapshots in memory outlive their VMs: drop them (handles 1..=4, an incremental one's parent up to 5, and
        // whatever a mutated SNAPSHOT that was accepted named), once the VMs are gone (a window a SNAPSHOT or
        // RESTORE of a dying VM still holds is not droppable yet)
        w.drain();
        snap_handles.extend(1..=5);
        for snapshot_handle in snap_handles {
            let st = w.call_on(1, 0, 0, Command::SnapshotDrop { snapshot_handle }).status;
            assert!(matches!(st, Status::Ok | Status::InvalidArg), "seed {seed:#x}: SNAPSHOT_DROP {snapshot_handle}: {st:?}");
        }
    }
    w.drain();
    for poll in 0.. {
        // at most 10 records per VM and one for the node, 6 per page
        assert!(poll <= MAX_VMS + 1, "seed {seed:#x}: EVENT does not end");
        let rsp = w.call_on(1, 0, 0, Command::Event);
        let Body::Events(page) = rsp.body else { panic!("not events") };
        if !rsp.more {
            break;
        }
        assert_eq!(page.count as usize, EVENT_MAX, "seed {seed:#x}: MORE with a page that is not full");
    }
    w.check();
    let end = w.m.accounting();
    assert_eq!((end.live, end.destroying, end.events_pending), (0, 0, 0));
    // (5.1) a snapshot window a quarantined slot was restored from stays bound to it, and committed: held back
    // with the slot (lazy episodes with backend failures only)
    let (_, window_chunks) = w.m.snap_windows();
    assert!(
        end.committed_chunks == 0 || (end.quarantined > 0 && u64::from(end.committed_chunks) <= u64::from(window_chunks)),
        "seed {seed:#x}: {} chunks committed, windows {:?}, quarantined {}",
        end.committed_chunks,
        w.m.snap_windows(),
        end.quarantined
    );
    assert_eq!(end.rings_in_use, 0);
    assert!(end.core_ppm.iter().all(|l| *l == 0));
    if chaos_per_10k == 0 {
        assert_eq!(end, initial, "seed {seed:#x}: accounting did not return to the start");
        assert!(w.m.backend().held.is_empty() && w.m.backend().shared.is_empty());
    } else {
        // Backend failures can only cost memory that is then held back, never anything else:
        // what is not free is exactly what the backend still holds for quarantined slots.
        tally.quarantined += u64::from(end.quarantined);
        let missing = initial.pool_free - end.pool_free;
        // a snapshot window whose chunk the backend would not revoke is held back for good too
        // (`SnapSt::Lost`, the window's quarantine): every handle is dropped by now, so a window
        // still held is a lost one
        let (lost_windows, lost_chunks) = w.m.snap_windows();
        tally.lost_windows += u64::from(lost_windows);
        assert!(
            end.quarantined > 0 || lost_windows > 0 || missing == 0,
            "seed {seed:#x}: memory lost without a quarantine: {initial:?} -> {end:?}"
        );
        assert!(lost_chunks <= missing, "seed {seed:#x}: lost windows hold {lost_chunks} chunks, {missing} missing");
        assert!((w.m.backend().held.len() + w.m.backend().shared.len()) as u32 <= missing);
    }
}

fn report(name: &str, t: &Tally) {
    let replies: u64 = t.replies.values().sum();
    println!(
        "{name}: {} steps; ctl: {replies} replies, {} idle, {} muted; {} VMs created; \
         {} SET_VCPUS/SET_MEM_MAX accepted; {} FORKs accepted, {} MEM_COWs; VMM: {} ok, {} denied; \
         {} invariant checks; {} slots quarantined",
        t.steps, t.idle, t.muted, t.created, t.resized, t.forked, t.cows, t.vmm_ok, t.vmm_denied, t.checks, t.quarantined
    );
    let by_status: Vec<String> =
        Status::ALL.iter().filter(|s| t.status(**s) > 0).map(|s| format!("{s:?} {}", t.status(*s))).collect();
    println!("{name}:   ctl replies by status: {}", by_status.join(", "));
    let by_reason: Vec<String> = t.vmm_why.iter().map(|(why, n)| format!("{why} {n}")).collect();
    println!("{name}:   VMM denials by reason: {}", by_reason.join(", "));
    if t.lazy_restores + t.populates > 0 {
        println!(
            "{name}:   lazy (5.1): {} RESTORE{{lazy}} accepted, {} MEM_POPULATE sent, {} accepted, {} checks with deferred RAM, \
             {} RESTORE_COMPLETE accepted, {} snapshot windows lost to a failed revoke",
            t.lazy_restores, t.populates, t.populated, t.deferred_seen, t.completes, t.lost_windows
        );
    }
}

/// A small world: a handful of ids fighting for ring windows, memory and cores.
const SHAPE: Shape = Shape { ids: 10, rings: 24, mem_chunks: 24, vcpus: 4, tenants: 3 };

/// A small node, so that every limit is hit: few rings, a pool that runs out, a table of VMs
/// that fight for ids.
fn small_cfg() -> Config {
    Config {
        commit_limit_chunks: 600,
        reclaim_chunks_per_tick: 16,
        reclaim_scan_per_tick: 384,
        ..Config::new(384, 4)
    }
}

#[test]
fn fuzz_manager_long_run() {
    let mut t = Tally::default();
    // one long life: state accumulates (incarnations, seq wrap-arounds, cursor positions)
    episode(0x5EED_1000, small_cfg(), SHAPE, scaled(3_000_000), 0, false, &mut t);
    report("fuzz_manager_long_run", &t);
    assert!(t.created > t.steps / 500, "too few VMs were ever created: the fuzz is too blind");
    assert!(t.vmm_ok > t.steps / 500);
    assert!(t.resized > t.steps / 5_000, "SET_VCPUS / SET_MEM_MAX hardly ever acted");
    for s in [Status::Ok, Status::NoSuchVm, Status::Exists, Status::BadState, Status::RingBusy, Status::Stale] {
        assert!(t.status(s) > 0, "{s:?} never happened");
    }
}

#[test]
fn fuzz_manager_many_short_lives() {
    let mut t = Tally::default();
    let episodes = scaled(3_000);
    for e in 0..episodes {
        let mut cfg = small_cfg();
        let mut shape = SHAPE;
        // vary the node from episode to episode
        match e % 4 {
            0 => {
                // a reclaim that is slower than the churn: zombies pile up, memory and slots are short
                cfg.reclaim_chunks_per_tick = 3;
                cfg.reclaim_scan_per_tick = 40;
            }
            1 => {
                // a tiny pool: NoMemory, POOL_LOW, Overcommit
                cfg = Config { commit_limit_chunks: 200, reclaim_chunks_per_tick: 4, ..Config::new(96, 2) };
            }
            2 => {
                // a CPU cap and many vCPUs: NoCpu
                cfg.core_cap_ppm = 1_500_000;
                shape.vcpus = 8;
            }
            _ => {
                // tight flood limits: RateLimited, mutes, VMs stopped for flooding
                // (requests arrive about every 0.8 ms per channel and every 14 ms per VMM)
                cfg.ctl_burst = 8;
                cfg.ctl_rate_per_s = 600;
                cfg.ctl_mute_strikes = 4;
                cfg.ctl_mute_us = 5_000;
                cfg.vmm_burst = 6;
                cfg.vmm_rate_per_s = 20;
                cfg.vmm_kill_strikes = 8;
            }
        }
        episode(0x5EED_2000 + e, cfg, shape, 1_000, 0, false, &mut t);
    }
    report("fuzz_manager_many_short_lives", &t);
    for s in [Status::NoMemory, Status::Overcommit, Status::NoCpu, Status::RateLimited] {
        assert!(t.status(s) > 0, "{s:?} never happened");
    }
    assert!(t.forked > t.steps / 5_000, "FORK hardly ever acted");
    assert!(t.muted > 0, "no channel was ever muted");
}

#[test]
fn fuzz_manager_with_backend_failures() {
    let mut t = Tally::default();
    let episodes = scaled(3_000);
    for e in 0..episodes {
        // 0.3 % .. 3 % of all kernel-object operations fail
        let chaos = [30, 100, 300][e as usize % 3];
        episode(0x5EED_3000 + e, small_cfg(), SHAPE, 1_000, chaos, false, &mut t);
    }
    report("fuzz_manager_with_backend_failures", &t);
    assert!(t.status(Status::Backend) > 0, "no backend failure ever surfaced");
    assert!(t.quarantined > 0, "no revoke ever failed");
}

/// Gap 5.1 step 4 (docs/SNAP_CELL_51.md §6 row 4): the same chaos on a node where snapshots live in memory windows and
/// a lazy RESTORE defers the VM's RAM — the VMM's MEM_POPULATE (right, wrong, repeated, for any slot) among everything
/// else, with and without backend failures. Besides the invariants of every episode: the manager's count of deferred
/// chunks is the backend's set for every slot, a POPULATE takes one chunk out of it or none, RESTORE_COMPLETE is
/// believed only with nothing deferred, and the backend never maps a chunk for the guest twice (Mock::ram_populate).
#[test]
fn fuzz_manager_lazy_restore() {
    let mut t = Tally::default();
    let episodes = scaled(3_000);
    for e in 0..episodes {
        let chaos = [0, 0, 30, 300][e as usize % 4];
        episode(0x5EED_5100 + e, small_cfg(), SHAPE, 1_000, chaos, true, &mut t);
    }
    // one long life too: deferred RAM across many restores of the same slots
    episode(0x5EED_5000, small_cfg(), SHAPE, scaled(1_000_000), 0, true, &mut t);
    report("fuzz_manager_lazy_restore", &t);
    // the walk does reach what it is about
    assert!(t.lazy_restores > 1_000, "too few lazy RESTOREs: {}", t.lazy_restores);
    assert!(t.populated > 1_000, "too few chunks populated: {}", t.populated);
    assert!(t.deferred_seen > 100, "deferred RAM hardly ever seen: {}", t.deferred_seen);
    assert!(t.completes > 50, "too few RESTORE_COMPLETEs: {}", t.completes);
}
