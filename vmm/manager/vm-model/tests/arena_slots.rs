// Copyright 2026, Uno (uno-vmm)
// SPDX-License-Identifier: GPL-3.0-or-later
//! Host tests for G9: `CREATE` and `FORK` check `Backend::can_alloc_slots(&spec)` BEFORE
//! committing state, so the manager never accepts a VM whose build or startup/RAM mappings
//! (`ram_place` page directories, PCI IOMMU frame copies) would fail with `ERR_ARENA_SLOTS`.

use std::collections::BTreeMap;
use uno_arena::{Arena, Chunk as AChunk, Error as ArenaError, Kernel, Obj, SlotBlocks};
use uno_ctl::*;
use vm_model::*;

const ERR_ARENA_SLOTS: u32 = 0x1000_0002;
const ERR_ARENA_MEMORY: u32 = 0x1000_0001;
const ERR_ARENA_LIMIT: u32 = 0x1000_0003;
const CHUNK_BYTES: u64 = 2 * 1024 * 1024;

const SMALL_OBJ: Obj = Obj { ty: 1, api_size_bits: 0, size_bits: 12 };
const PD_OBJ: Obj = Obj { ty: 2, api_size_bits: 0, size_bits: 12 };

type CellArena = Arena<32, 32, 40>;

struct FakeKernel;

impl Kernel for FakeKernel {
    type Error = u32;
    fn retype(&mut self, _chunk: AChunk, _obj: Obj, _dest: u32, _count: u32) -> Result<(), u32> {
        Ok(())
    }
    fn revoke(&mut self, _chunk: AChunk) -> Result<(), u32> {
        Ok(())
    }
    fn delete(&mut self, _slot: u32) -> Result<(), u32> {
        Ok(())
    }
}

fn aerr(e: ArenaError<u32>) -> BackendError {
    BackendError(match e {
        ArenaError::OutOfMemory => ERR_ARENA_MEMORY,
        ArenaError::OutOfSlots => ERR_ARENA_SLOTS,
        ArenaError::Limit => ERR_ARENA_LIMIT,
        ArenaError::Kernel(code) => code,
    })
}

struct CellEntry {
    arena: CellArena,
    ram: BTreeMap<u32, Chunk>,
    hva_pd: u64,
    ept_pd: u64,
    pci_dev: bool,
    running: bool,
}

impl CellEntry {
    fn new() -> Self {
        Self { arena: CellArena::new(), ram: BTreeMap::new(), hva_pd: 0, ept_pd: 0, pci_dev: false, running: false }
    }
}

/// Host backend backed by real `uno_arena::SlotBlocks` and `uno_arena::Arena`, mirroring
/// `SelBackend`'s slot allocation in `build()` (`vm_create`), `ram_place()`, `ram_map_how()`,
/// `vm_forget()`, and `can_alloc_slots()` pre-check with G9c slot-block reservation.
struct ArenaBackend {
    sb: SlotBlocks<'static>,
    base_slots_per_vm: u32,
    enforce_precheck: bool,
    reserve_on_create: bool,
    fork: bool,
    kern: FakeKernel,
    cells: BTreeMap<Slot, CellEntry>,
    last_err: Option<u32>,
    vm_create_calls: u64,
    revokes: u64,
}

impl ArenaBackend {
    fn new(n_blocks: usize, block_slots: u32, base_slots_per_vm: u32) -> Self {
        let store: &'static mut [u32] = Box::leak(vec![0u32; n_blocks].into_boxed_slice());
        let sb = SlotBlocks::new(store, 1024, block_slots).expect("valid slot blocks");
        Self {
            sb,
            base_slots_per_vm,
            enforce_precheck: true,
            reserve_on_create: true,
            fork: false,
            kern: FakeKernel,
            cells: BTreeMap::new(),
            last_err: None,
            vm_create_calls: 0,
            revokes: 0,
        }
    }

    fn blocks_free(&self) -> u32 {
        self.sb.free()
    }

    fn blocks_reserved(&self) -> u32 {
        self.sb.reserved()
    }

    fn blocks_available(&self) -> u32 {
        self.sb.available()
    }

    fn slots_needed(&self, spec: &VmSpec) -> u32 {
        let gibs = spec.mem_possible_chunks.div_ceil(512);
        let ram_pds = gibs.saturating_mul(2);
        let pci_slots = if spec.pci_dev.is_some() { spec.mem_possible_chunks } else { 0 };
        self.base_slots_per_vm.saturating_add(ram_pds).saturating_add(pci_slots)
    }
}

impl Backend for ArenaBackend {
    fn features(&self) -> u64 {
        FEATURE_PCI_PASSTHROUGH
    }

    fn dev_assignable(&self, _bdf: u16) -> bool {
        true
    }

    fn fork_supported(&self) -> bool {
        self.fork
    }

    fn can_alloc_slots(&self, spec: &VmSpec) -> bool {
        if !self.enforce_precheck {
            return true;
        }
        let needed = self.slots_needed(spec);
        self.sb.blocks_for_slots(needed) <= 32 && self.sb.has_room_for_slots(needed)
    }

    fn arena_grant(&mut self, slot: Slot, chunk: Chunk) -> Result<(), BackendError> {
        let cell = self.cells.entry(slot).or_insert_with(CellEntry::new);
        cell.arena.grant::<u32>(chunk).map_err(|e| {
            let be = aerr(e);
            self.last_err = Some(be.0);
            be
        })
    }

    fn vm_create(&mut self, slot: Slot, spec: &VmSpec) -> Result<(), BackendError> {
        self.vm_create_calls += 1;
        let needed = self.slots_needed(spec);
        let base_slots = self.base_slots_per_vm;
        let block_slots = self.sb.block_slots();
        let cell = self.cells.entry(slot).or_insert_with(CellEntry::new);
        cell.pci_dev = spec.pci_dev.is_some();
        let res: Result<(), BackendError> = (|| {
            if self.reserve_on_create {
                cell.arena.reserve_slots::<u32>(&mut self.sb, needed).map_err(aerr)?;
            }
            let mut left = base_slots;
            while left > 0 {
                let take = left.min(block_slots);
                cell.arena.alloc(&mut self.kern, &mut self.sb, SMALL_OBJ, take).map_err(aerr)?;
                left -= take;
            }
            Ok(())
        })();
        if let Err(e) = res {
            cell.arena.unreserve(&mut self.sb);
            self.last_err = Some(e.0);
        }
        res
    }

    fn vcpu_configure(
        &mut self,
        _slot: Slot,
        _vcpu: u16,
        _core: u16,
        _budget_us: u32,
        _period_us: u32,
    ) -> Result<(), BackendError> {
        Ok(())
    }

    fn vcpu_park(&mut self, _slot: Slot, _vcpu: u16) -> Result<(), BackendError> {
        Ok(())
    }

    fn vm_run(&mut self, slot: Slot) -> Result<(), BackendError> {
        if let Some(c) = self.cells.get_mut(&slot) {
            c.running = true;
        }
        Ok(())
    }

    fn vm_pause(&mut self, slot: Slot) -> Result<(), BackendError> {
        if let Some(c) = self.cells.get_mut(&slot) {
            c.running = false;
        }
        Ok(())
    }

    fn vm_kill(&mut self, slot: Slot) {
        if let Some(c) = self.cells.get_mut(&slot) {
            c.running = false;
        }
    }

    fn ram_map(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        let res: Result<(), BackendError> = (|| {
            let cell = self.cells.get_mut(&slot).ok_or(BackendError(0x1000_0010))?;
            let gib = u64::from(gpa_chunk) >> 9;
            if cell.hva_pd & (1 << gib) == 0 {
                cell.arena.alloc(&mut self.kern, &mut self.sb, PD_OBJ, 1).map_err(aerr)?;
                cell.hva_pd |= 1 << gib;
            }
            if cell.ept_pd & (1 << gib) == 0 {
                cell.arena.alloc(&mut self.kern, &mut self.sb, PD_OBJ, 1).map_err(aerr)?;
                cell.ept_pd |= 1 << gib;
            }
            if cell.pci_dev {
                cell.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
            }
            cell.ram.insert(gpa_chunk, chunk);
            Ok(())
        })();
        if let Err(e) = res {
            self.last_err = Some(e.0);
        }
        res
    }

    fn ram_lookup(&self, slot: Slot, gpa_chunk: u32) -> Option<Chunk> {
        self.cells.get(&slot).and_then(|c| c.ram.get(&gpa_chunk).copied())
    }

    fn chunk_revoke(&mut self, _slot: Slot, _chunk: Chunk) -> Result<(), BackendError> {
        self.revokes += 1;
        Ok(())
    }

    fn vm_forget(&mut self, slot: Slot) {
        if let Some(mut cell) = self.cells.remove(&slot) {
            cell.arena.unreserve(&mut self.sb);
            let _ = cell.arena.release(&mut self.sb);
        }
    }

    fn vmm_command(&mut self, _slot: Slot, _cmd: VmmCmd) -> Result<(), BackendError> {
        Ok(())
    }

    fn cpu_consumed_us(&mut self, _slot: Slot) -> u64 {
        0
    }

    fn signal_events(&mut self) {}
}

fn make_manager(cfg: Config, be: ArenaBackend) -> Manager<'static, ArenaBackend> {
    let n = cfg.pool_chunks as usize;
    let owner: &'static mut [u16] = Box::leak(vec![0u16; n].into_boxed_slice());
    let free: &'static mut [u32] = Box::leak(vec![0u32; n].into_boxed_slice());
    let pool = if be.fork {
        let refs: &'static mut [u8] = Box::leak(vec![0u8; n].into_boxed_slice());
        Pool::with_shares(owner, free, refs).expect("pool")
    } else {
        Pool::new(owner, free).expect("pool")
    };
    Manager::new(cfg, be, pool).expect("manager")
}

fn send_cmd(mgr: &mut Manager<'_, ArenaBackend>, seq: u32, vm_id: u64, cmd: Command) -> Response {
    let req = Request { hdr: Header { ver_minor: VERSION_MINOR, seq, vm_id, incarnation: 0 }, cmd };
    match mgr.handle_raw(0, 1_000 + u64::from(seq) * 100, &req.encode()) {
        Outcome::Reply(rsp) => rsp,
        other => panic!("unexpected outcome: {other:?}"),
    }
}

fn small_create(n: u32, mem_chunks: u32, pci_dev: u32) -> Create {
    Create {
        tenant: 1,
        mem_max_bytes: u64::from(mem_chunks) * CHUNK_BYTES,
        mem_possible_bytes: u64::from(mem_chunks) * CHUNK_BYTES,
        vcpu_online: 1,
        vcpu_possible: 1,
        budget: Budget { quota_us: 10_000, period_us: 100_000 },
        boot_mode: BootMode::Boot,
        boot_arg: 0,
        disk_ring: 3 * n,
        net_ring: 3 * n + 1,
        disk2_ring: RING_NONE,
        console_ring: 0,
        cpu_profile: 0,
        guest_mac: [2, 0, 0, 0, 0, n as u8],
        guest_ip4: [10, 30, 0, n as u8],
        pci_dev,
        wall_clock_ns: 0,
    }
}

#[test]
fn g9a_without_precheck_create_succeeds_then_first_ram_touch_fails_err_arena_slots() {
    // Regression control: with both G9b pre-check and G9c reservation disabled, the old failure reproduces identically.
    let mut be = ArenaBackend::new(1, 64, 64);
    be.enforce_precheck = false;
    be.reserve_on_create = false;
    let mut cfg = Config::new(128, 4);
    cfg.commit_limit_chunks = 128;
    let mut mgr = make_manager(cfg, be);

    assert_eq!(send_cmd(&mut mgr, 1, 100, Command::Create(small_create(1, 16, 0))).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 2, 100, Command::Resume).status, Status::Ok);
    let slot = mgr.slot_of(100).unwrap();
    assert_eq!(mgr.vmm_mem_request(slot, 2_000, 0), Err(VmmDeny::Backend));
    assert_eq!(mgr.backend().last_err, Some(ERR_ARENA_SLOTS));
    assert_eq!(mgr.vm_state(100), Some(VmState::Stopped));
}

#[test]
fn g9b_create_refuses_when_startup_ram_slots_do_not_fit() {
    // Only 1 SlotBlock of 64 slots; vm_create needs 64 + 2 RAM PD slots = 66 -> 2 blocks.
    // With the G9b pre-check, CREATE refuses cleanly BEFORE commit with Status::NoSlots.
    let be = ArenaBackend::new(1, 64, 64);
    let mut cfg = Config::new(128, 4);
    cfg.commit_limit_chunks = 128;
    let mut mgr = make_manager(cfg, be);

    let rsp = send_cmd(&mut mgr, 1, 100, Command::Create(small_create(1, 16, 0)));
    assert_eq!(rsp.status, Status::NoSlots);
    assert_eq!(mgr.backend().vm_create_calls, 0, "vm_create must not be called when slots are insufficient");
    assert_eq!(mgr.backend().blocks_free(), 1, "no slot blocks leaked");
    assert_eq!(mgr.vm_state(100), None);
}

#[test]
fn g9b_accepted_vm_can_start_and_map_all_ram_without_err_arena_slots() {
    // 2 SlotBlocks of 64 slots: enough for 64 base + 2 RAM PD slots (2 blocks).
    // CREATE succeeds, RESUME succeeds, and mapping all 16 RAM chunks succeeds without ERR_ARENA_SLOTS.
    let be = ArenaBackend::new(2, 64, 64);
    let mut cfg = Config::new(128, 4);
    cfg.commit_limit_chunks = 128;
    let mut mgr = make_manager(cfg, be);

    assert_eq!(send_cmd(&mut mgr, 1, 100, Command::Create(small_create(1, 16, 0))).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 2, 100, Command::Resume).status, Status::Ok);
    let slot = mgr.slot_of(100).unwrap();
    for gpa in 0..16u32 {
        assert_eq!(mgr.vmm_mem_request(slot, 2_000 + u64::from(gpa), gpa), Ok(()));
    }
    assert_eq!(mgr.backend().last_err, None);
    assert_eq!(mgr.vm_state(100), Some(VmState::Running));
}

#[test]
fn g9b_create_refuses_cleanly_on_exhausted_blocks_and_recovers_after_destroy() {
    // 2 SlotBlocks of 256 slots: 2 VMs fit, 3rd must be refused with Status::NoSlots before commit.
    let be = ArenaBackend::new(2, 256, 64);
    let mut cfg = Config::new(256, 4);
    cfg.commit_limit_chunks = 256;
    let mut mgr = make_manager(cfg, be);

    assert_eq!(send_cmd(&mut mgr, 1, 1, Command::Create(small_create(1, 8, 0))).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 2, 2, Command::Create(small_create(2, 8, 0))).status, Status::Ok);
    assert_eq!(mgr.backend().blocks_free(), 0);

    let creates_before = mgr.backend().vm_create_calls;
    let rsp = send_cmd(&mut mgr, 3, 3, Command::Create(small_create(3, 8, 0)));
    assert_eq!(rsp.status, Status::NoSlots);
    assert_eq!(mgr.backend().vm_create_calls, creates_before, "rejected CREATE must not touch backend");
    assert_eq!(mgr.backend().revokes, 0, "rejected CREATE must not trigger async revoke");

    // Destroy VM 1 and drive reclaim ticks until vm_forget returns its SlotBlock.
    assert_eq!(send_cmd(&mut mgr, 4, 1, Command::Destroy).status, Status::Ok);
    for t in 0..32u64 {
        mgr.tick(5_000 + t * 100);
    }
    assert_eq!(mgr.backend().blocks_free(), 1);

    // Now VM 3 succeeds cleanly.
    assert_eq!(send_cmd(&mut mgr, 5, 3, Command::Create(small_create(3, 8, 0))).status, Status::Ok);
}

#[test]
fn g9b_fork_refuses_before_pausing_source_when_slot_blocks_exhausted() {
    // 1 SlotBlock of 256 slots: source VM takes the only block; FORK must be refused cleanly
    // with Status::NoSlots before calling vm_create or pausing the source VM.
    let mut be = ArenaBackend::new(1, 256, 64);
    be.fork = true;
    let mut cfg = Config::new(128, 4);
    cfg.commit_limit_chunks = 128;
    let mut mgr = make_manager(cfg, be);

    assert_eq!(send_cmd(&mut mgr, 1, 1, Command::Create(small_create(1, 8, 0))).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 2, 1, Command::Resume).status, Status::Ok);
    assert_eq!(mgr.vm_state(1), Some(VmState::Running));

    let creates_before = mgr.backend().vm_create_calls;
    let fork_cmd = Command::Fork(Fork {
        child_id: 2,
        disk_ring: 10,
        net_ring: 11,
        disk2_ring: RING_NONE,
        guest_mac: [2, 0, 0, 0, 0, 2],
        guest_ip4: [10, 30, 0, 2],
        child_paused: false,
    });
    let rsp = send_cmd(&mut mgr, 3, 1, fork_cmd);
    assert_eq!(rsp.status, Status::NoSlots);
    assert_eq!(mgr.backend().vm_create_calls, creates_before);
    assert_eq!(mgr.vm_state(1), Some(VmState::Running), "source VM stays running");
    assert_eq!(mgr.vm_state(2), None);
}

#[test]
fn g9c_without_reservation_back_to_back_creates_overcommit_and_fail_on_mem_request() {
    // Regression control: 3 blocks of 64 slots; each VM needs 64 build + 2 ram_place = 66 slots
    // (2 blocks). Without G9c reservation, two back-to-back CREATEs both pass can_alloc_slots
    // (2 <= 3, then 2 <= 2), leaving only 1 block for TWO pending ram_place calls -> 2nd VM fails
    // on MEM_REQUEST with ERR_ARENA_SLOTS.
    let mut be = ArenaBackend::new(3, 64, 64);
    be.reserve_on_create = false;
    let mut cfg = Config::new(256, 4);
    cfg.commit_limit_chunks = 256;
    let mut mgr = make_manager(cfg, be);

    assert_eq!(send_cmd(&mut mgr, 1, 1, Command::Create(small_create(1, 16, 0))).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 2, 2, Command::Create(small_create(2, 16, 0))).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 3, 1, Command::Resume).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 4, 2, Command::Resume).status, Status::Ok);

    let s1 = mgr.slot_of(1).unwrap();
    let s2 = mgr.slot_of(2).unwrap();
    assert_eq!(mgr.vmm_mem_request(s1, 3_000, 0), Ok(()));
    assert_eq!(mgr.vmm_mem_request(s2, 3_100, 0), Err(VmmDeny::Backend));
    assert_eq!(mgr.backend().last_err, Some(ERR_ARENA_SLOTS));
}

#[test]
fn g9c_two_back_to_back_creates_then_mem_request_both_succeed_and_third_refuses() {
    // 4 blocks of 64 slots; each VM needs 64 build + 2 ram_place = 66 slots (2 blocks).
    // Two CREATEs in a row reserve 2 blocks each (1 allocated at build + 1 reserved for ram_place).
    // A 3rd CREATE before any MEM_REQUEST is refused with Status::NoSlots, and then MEM_REQUEST on
    // BOTH created VMs converts their reserved blocks without ERR_ARENA_SLOTS.
    let be = ArenaBackend::new(4, 64, 64);
    let mut cfg = Config::new(256, 4);
    cfg.commit_limit_chunks = 256;
    let mut mgr = make_manager(cfg, be);

    // 1st CREATE: 1 allocated + 1 reserved -> free=3, reserved=1, available=2.
    assert_eq!(send_cmd(&mut mgr, 1, 1, Command::Create(small_create(1, 16, 0))).status, Status::Ok);
    assert_eq!(mgr.backend().blocks_free(), 3);
    assert_eq!(mgr.backend().blocks_reserved(), 1);
    assert_eq!(mgr.backend().blocks_available(), 2);

    // 2nd CREATE (before VM 1 runs): 1 allocated + 1 reserved -> free=2, reserved=2, available=0.
    assert_eq!(send_cmd(&mut mgr, 2, 2, Command::Create(small_create(2, 16, 0))).status, Status::Ok);
    assert_eq!(mgr.backend().blocks_free(), 2);
    assert_eq!(mgr.backend().blocks_reserved(), 2);
    assert_eq!(mgr.backend().blocks_available(), 0);

    // 3rd CREATE must be refused cleanly with Status::NoSlots (no overcommit).
    let creates_before = mgr.backend().vm_create_calls;
    assert_eq!(send_cmd(&mut mgr, 3, 3, Command::Create(small_create(3, 16, 0))).status, Status::NoSlots);
    assert_eq!(mgr.backend().vm_create_calls, creates_before);

    // Now RESUME and send MEM_REQUEST for BOTH VMs: each converts its reserved block into allocated.
    assert_eq!(send_cmd(&mut mgr, 4, 1, Command::Resume).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 5, 2, Command::Resume).status, Status::Ok);
    let s1 = mgr.slot_of(1).unwrap();
    let s2 = mgr.slot_of(2).unwrap();
    assert_eq!(mgr.vmm_mem_request(s1, 4_000, 0), Ok(()));
    assert_eq!(mgr.backend().blocks_free(), 1);
    assert_eq!(mgr.backend().blocks_reserved(), 1);
    assert_eq!(mgr.backend().blocks_available(), 0);

    assert_eq!(mgr.vmm_mem_request(s2, 4_100, 0), Ok(()));
    assert_eq!(mgr.backend().blocks_free(), 0);
    assert_eq!(mgr.backend().blocks_reserved(), 0);
    assert_eq!(mgr.backend().blocks_available(), 0);
    assert_eq!(mgr.backend().last_err, None);

    // DESTROY both VMs returns all 4 blocks cleanly.
    assert_eq!(send_cmd(&mut mgr, 6, 1, Command::Destroy).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 7, 2, Command::Destroy).status, Status::Ok);
    for t in 0..64u64 {
        mgr.tick(6_000 + t * 100);
    }
    assert_eq!(mgr.backend().blocks_free(), 4);
    assert_eq!(mgr.backend().blocks_reserved(), 0);
    assert_eq!(mgr.backend().blocks_available(), 4);
}

#[test]
fn g9c_three_blocks_blocks_second_create_and_destroy_before_mem_request_returns_reserve() {
    // 3 blocks of 64 slots; each VM needs 2 blocks (64 build + 2 ram_place).
    // 1st CREATE takes 1 + reserves 1 (available=1); 2nd CREATE must get NoSlots.
    // Destroying VM 1 BEFORE its MEM_REQUEST must return both the allocated block AND the
    // unused reservation, allowing a new VM to CREATE and map RAM cleanly.
    let be = ArenaBackend::new(3, 64, 64);
    let mut cfg = Config::new(256, 4);
    cfg.commit_limit_chunks = 256;
    let mut mgr = make_manager(cfg, be);

    assert_eq!(send_cmd(&mut mgr, 1, 1, Command::Create(small_create(1, 16, 0))).status, Status::Ok);
    assert_eq!(mgr.backend().blocks_free(), 2);
    assert_eq!(mgr.backend().blocks_reserved(), 1);
    assert_eq!(mgr.backend().blocks_available(), 1);

    // 2nd CREATE refused immediately before touching backend.
    let creates_before = mgr.backend().vm_create_calls;
    assert_eq!(send_cmd(&mut mgr, 2, 2, Command::Create(small_create(2, 16, 0))).status, Status::NoSlots);
    assert_eq!(mgr.backend().vm_create_calls, creates_before);

    // Destroy VM 1 while still Stopped (MEM_REQUEST never happened).
    assert_eq!(send_cmd(&mut mgr, 3, 1, Command::Destroy).status, Status::Ok);
    for t in 0..32u64 {
        mgr.tick(5_000 + t * 100);
    }
    assert_eq!(mgr.backend().blocks_free(), 3);
    assert_eq!(mgr.backend().blocks_reserved(), 0);
    assert_eq!(mgr.backend().blocks_available(), 3);

    // Now VM 2 succeeds and maps RAM cleanly.
    assert_eq!(send_cmd(&mut mgr, 4, 2, Command::Create(small_create(2, 16, 0))).status, Status::Ok);
    assert_eq!(send_cmd(&mut mgr, 5, 2, Command::Resume).status, Status::Ok);
    let s2 = mgr.slot_of(2).unwrap();
    assert_eq!(mgr.vmm_mem_request(s2, 9_000, 0), Ok(()));
    assert_eq!(mgr.backend().blocks_free(), 1);
    assert_eq!(mgr.backend().blocks_reserved(), 0);
    assert_eq!(mgr.backend().blocks_available(), 1);
}
