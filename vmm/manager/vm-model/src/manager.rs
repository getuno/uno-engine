// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The manager: VM table, lifecycle, accounting, flood limits, events.

use crate::backend::{Backend, Slot, SnapBoard, SnapFileOp, VmSpec, VmmCmd};
use crate::limiter::Bucket;
use crate::pool::{Chunk, Pool, Scan};
use uno_ctl::shared::{publish_response, snapshot_request, ReqWindow, RspWindow};
use uno_ctl::{
    parse, peek_opcode, peek_seq, Body, BootMode, Budget, Command, Create, EventKind, EventPage, EventRecord,
    Field, Fork, Hello, ListEntry, ListPage, NodeStats, Opcode, Request, Response, Restore, Snapshot, Status,
    PowerAction, StopReason, VmState, VmStats, CHUNK_BYTES, FEATURES_KNOWN, FEATURE_CONSOLE_RING,
    FEATURE_CPU_PROFILE, FEATURE_FRESH_IDENTITY, FEATURE_GUEST_ADDR, FEATURE_POWER, FEATURE_SET_MEM_MAX,
    FEATURE_SET_VCPUS, FEATURE_SNAPSHOT_DROP, FEATURE_WALL_CLOCK, IDENTITY_DONE, IDENTITY_DONE_APPLIED, IDENTITY_DONE_UNSUPPORTED, IDENTITY_IN_PROGRESS, IDENTITY_MAC,
    IDENTITY_NONE, MAX_VCPUS, MEM_DONE_NO_MEMORY, MEM_DONE_OK, MEM_DONE_STALLED, OP_DONE, OP_FAILED, OP_IN_PROGRESS,
    OP_NONE, PCI_DEV_PRESENT, POOL_EXHAUSTED, POOL_LOW, POWER_DONE_UNDELIVERED, REQ_SIZE, RING_NONE, RSP_SIZE,
    SNAPSHOT_DONE_DRAIN_TIMEOUT, SNAPSHOT_DONE_FAILED, SNAPSHOT_DONE_OK,
};

/// Size of the VM table.
pub const MAX_VMS: usize = 256;
/// Most cores the manager schedules vCPUs on.
pub const MAX_CORES: usize = 64;
/// `uno-ctl` channels (one today; two once the service VM is split, VMM_PLAN §4.2).
pub const MAX_CTL: usize = 2;
/// Ring windows in the service VM's address space.
pub const RING_WINDOWS: u32 = 1024;
/// C5.1: snapshot windows the manager keeps at once (docs/C5_CELL_SNAPSHOT_DESIGN.md §2.1).
pub const MAX_SNAPS: usize = 8;
/// R5 of gap 2.3: generations of a snapshot window in the service VM run 1..=this (the service VM's
/// answer carries 24 bits of it).
pub const SNAP_GEN_MAX: u32 = (1 << 24) - 1;
/// Gap 5.1 step 5 (`docs/CLONE_IDENTITY.md` §6.4, `d1/identity_args.h` `UNO_IDENTITY_IPV4`): the bit of
/// `identity_mask` for the static IPv4 address of a `FORK` child, next to `uno_ctl::IDENTITY_MAC`. Only a
/// `FORK` sets it; `RESTORE{FRESH_IDENTITY}` takes bits 0..3 alone.
pub const IDENTITY_IPV4: u32 = 1 << 4;

const RING_WORDS: usize = (RING_WINDOWS as usize) / 64;
const VCPU_SLOTS: usize = MAX_VCPUS as usize;
/// 2 MiB chunks per GiB.
const CHUNKS_PER_GIB: u32 = 512;
/// One core, in parts per million.
const PPM: u64 = 1_000_000;

/// Per-VM event kinds, in delivery order. `PoolLow` is node-wide and kept separately. At most 16
/// (one bit each in `Vm::ev_mask`).
const VM_EVENTS: [EventKind; 11] = [
    EventKind::VmCrashed,
    EventKind::GuestShutdown,
    EventKind::BudgetExhausted,
    EventKind::SnapshotDone,
    EventKind::RestoreReady,
    EventKind::RestoreComplete,
    EventKind::VcpusDone,
    EventKind::MemDone,
    EventKind::IommuFault,
    EventKind::PowerDone,
    EventKind::IdentityDone,
];
const NEV: usize = VM_EVENTS.len();

fn event_index(kind: EventKind) -> Option<usize> {
    VM_EVENTS.iter().position(|k| *k == kind)
}

/// Static configuration of the manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Chunks in the pool (must match the pool storage).
    pub pool_chunks: u32,
    /// Ceiling for the sum, over live VMs, of metadata + `mem_max` (chunks). Above the pool size
    /// this is the overcommit the node sells.
    pub commit_limit_chunks: u64,
    /// `POOL_LOW` is raised when free chunks drop below this ...
    pub pool_low_chunks: u32,
    /// ... and armed again when they are back at or above this.
    pub pool_high_chunks: u32,
    /// Metadata charged to every VM (VMM cell, kernel objects), chunks.
    pub meta_base_chunks: u32,
    /// Metadata charged per GiB of `mem_possible` (page tables for 4 KiB mappings), chunks.
    pub meta_chunks_per_gib: u32,
    /// Metadata charged for a console ring (uno-ctl 1.3): the window the backend gives the VMM
    /// where there is no service VM to lend one (the seL4 stand: one chunk), chunks.
    pub meta_console_chunks: u32,
    /// Metadata charged for every ring window of a VM (disk, network, second disk): the frames the
    /// backend maps into the VMM and the service VM (docs/RING_CONTRACT_1110.md §2: 4 MiB = 2
    /// chunks), chunks. 0: a backend without a service VM, which maps no windows.
    pub meta_ring_chunks: u32,
    /// Cores vCPUs are placed on (`1..=MAX_CORES`).
    pub cores: u16,
    /// Ceiling for the sum of per-vCPU budgets on one core, ppm of the core. `u32::MAX`: no limit.
    pub core_cap_ppm: u32,
    /// Largest `vcpu_possible` this node accepts.
    pub vcpu_possible_limit: u16,
    /// Largest `mem_possible` this node accepts, chunks.
    pub mem_possible_limit_chunks: u32,
    /// `uno-ctl`: sustained requests per second per channel, and the burst.
    pub ctl_rate_per_s: u32,
    pub ctl_burst: u32,
    /// `uno-ctl`: after this many refusals in a row the channel is muted ...
    pub ctl_mute_strikes: u32,
    /// ... for this long, microseconds.
    pub ctl_mute_us: u64,
    /// VMM cells: sustained requests per second per VM, and the burst.
    pub vmm_rate_per_s: u32,
    pub vmm_burst: u32,
    /// VMM cells: after this many refusals in a row the VM is stopped.
    pub vmm_kill_strikes: u32,
    /// Background reclaim per [`Manager::tick`]: chunks revoked, and pool entries scanned.
    pub reclaim_chunks_per_tick: u32,
    pub reclaim_scan_per_tick: u32,
    /// `SET_MEM_MAX` on a backend that plugs memory ([`Backend::mem_plug`]): the change is given
    /// up (`MEM_DONE` [`MEM_DONE_STALLED`]) when the running guest has not plugged or unplugged a
    /// chunk for this long, microseconds.
    pub mem_stall_us: u64,
    /// `SNAPSHOT` of a VM with a disk: how long its VMM waits for the disk backend to answer the
    /// requests in flight before it gives the snapshot up (`SNAPSHOT_DONE` code
    /// [`SNAPSHOT_DONE_DRAIN_TIMEOUT`]; the VM goes on as asked), ms. Hardware drains in
    /// milliseconds; the default leaves room for an emulator (TCG, 10-50x slower) and a loaded node.
    pub snap_drain_ms: u32,
}

impl Config {
    /// Reasonable defaults for a pool of `pool_chunks` chunks and `cores` cores: 25 % memory
    /// overcommit, no per-core CPU cap (CPU is overcommitted, as with `cpu.max` today).
    pub const fn new(pool_chunks: u32, cores: u16) -> Self {
        Config {
            pool_chunks,
            commit_limit_chunks: pool_chunks as u64 + pool_chunks as u64 / 4,
            pool_low_chunks: pool_chunks / 16,
            pool_high_chunks: pool_chunks / 8,
            meta_base_chunks: 4,
            meta_chunks_per_gib: 1,
            meta_console_chunks: 1,
            meta_ring_chunks: 0,
            cores,
            core_cap_ppm: u32::MAX,
            vcpu_possible_limit: MAX_VCPUS,
            mem_possible_limit_chunks: 1 << 19,
            ctl_rate_per_s: 20_000,
            ctl_burst: 2_000,
            ctl_mute_strikes: 64,
            ctl_mute_us: 100_000,
            vmm_rate_per_s: 20_000,
            vmm_burst: 8_192,
            vmm_kill_strikes: 1_024,
            reclaim_chunks_per_tick: 256,
            reclaim_scan_per_tick: 65_536,
            mem_stall_us: 20_000_000,
            snap_drain_ms: 10_000,
        }
    }
}

/// Why a configuration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// `pool_chunks` does not match the pool storage.
    PoolSize,
    /// `cores` is 0 or above `MAX_CORES`.
    Cores,
    /// The watermarks are not `low <= high <= pool`.
    Watermarks,
    /// A reclaim budget is 0: destroyed VMs would never be reclaimed.
    Reclaim,
    /// A limit is 0 or above what the protocol allows.
    Limits,
}

/// C5.1: a snapshot window. Its chunks are owned in the pool by the pseudo-slot
/// [`snap_owner`] (past every VM slot) and committed like a VM's memory.
///
/// A window that a `RESTORE` was tried from is *bound* to that VM and freed when the VM is
/// destroyed; an unbound window is replaced by a `SNAPSHOT` with the same handle; a `SNAPSHOT` that
/// fails, or whose VM stops during it, frees its window. R5: one written to its file is freed.
/// (1.5) `SNAPSHOT_DROP` frees the `Ready` windows of a handle at once (one whose file could not
/// be written stays in memory until then).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapSt {
    Free,
    /// Mapped writable into `slot`'s VMM cell, the SAVE is under way.
    Saving,
    /// Holds a snapshot (`bound`: of no use any more but to the VM in `slot`).
    Ready,
    /// Mapped read-only into `slot`'s VMM cell, the RESTORE is under way.
    Restoring,
    /// R5: a `RESTORE` into `slot` with no window in memory: mapped writable into the service VM,
    /// which fills it from the snapshot's file ([`Manager::snap_file_done`]); then `Restoring`.
    Filling,
    /// Freed: the chunks go back to the pool in [`Manager::tick`].
    Dying,
    /// A revoke failed: the remaining chunks are held back for good.
    Lost,
}

#[derive(Clone, Copy, Debug)]
struct SnapWin {
    st: SnapSt,
    handle: u64,
    /// Chunks the pool says the window owns.
    n: u32,
    slot: Slot,
    bound: bool,
    /// Reclaim: where the pool scan goes on.
    cursor: Chunk,
    /// R5: the window is in the service VM (its slot with the window's number), and for what.
    svm: Option<SnapFileOp>,
    /// R5: the generation of that publication (`SnapBoard::gen`).
    gen: u32,
    /// R5: the `RESTORE` a `Filling` window waits to hand to the VM's cell.
    restore: Option<RestoreArgs>,
    /// R5: filled from the snapshot's file (not a snapshot only memory holds): freed once its
    /// `RESTORE` is over.
    file: bool,
    /// Gap 5.1 step 5: the state-only window of a `FORK` ([`FORK_HANDLE`]): `Saving` in the source
    /// (`slot`), then `Restoring` in this child; never `Ready`, freed when the child's restore is over
    /// or either VM stops.
    fork: Option<ForkLink>,
}

/// Gap 5.1 step 5: the child a fork window is for (its slot and incarnation: a slot used again by
/// another VM is not the child).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ForkLink {
    child: Slot,
    incarnation: u64,
}

/// The handle of a fork's state window: 0, which no `SNAPSHOT`, `RESTORE` or `SNAPSHOT_DROP` can
/// name (`E_INVALID_ARG` on the wire), so the window is the fork's alone.
const FORK_HANDLE: u64 = 0;

/// R5: what a `RESTORE` from a file gives the VMM once the window is filled.
#[derive(Clone, Copy, Debug)]
struct RestoreArgs {
    lazy: bool,
    guest_mac: [u8; 6],
    identity_mask: u32,
}

impl SnapWin {
    const FREE: SnapWin = SnapWin {
        st: SnapSt::Free,
        handle: 0,
        n: 0,
        slot: 0,
        bound: false,
        cursor: 0,
        svm: None,
        gen: 0,
        restore: None,
        file: false,
        fork: None,
    };

    /// Still committed (counted against the commit limit).
    fn committed(&self) -> bool {
        matches!(self.st, SnapSt::Saving | SnapSt::Ready | SnapSt::Restoring | SnapSt::Filling)
    }
}

/// The pool owner of window `w`.
fn snap_owner(w: usize) -> u16 {
    (MAX_VMS + w) as u16
}

/// Internal lifecycle state. The first six are visible on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    Free,
    Created,
    Restoring,
    Running,
    Paused,
    Snapshotting,
    Stopped,
    /// `DESTROY` answered; the chunks are being revoked in the background. Invisible to commands.
    Destroying,
    /// A revoke failed: the slot and its remaining chunks are held back for good.
    Quarantined,
}

impl St {
    /// A VM the service VM can address.
    const fn live(self) -> bool {
        self.wire().is_some()
    }

    const fn wire(self) -> Option<VmState> {
        match self {
            St::Created => Some(VmState::Created),
            St::Restoring => Some(VmState::Restoring),
            St::Running => Some(VmState::Running),
            St::Paused => Some(VmState::Paused),
            St::Snapshotting => Some(VmState::Snapshotting),
            St::Stopped => Some(VmState::Stopped),
            St::Free | St::Destroying | St::Quarantined => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Vm {
    st: St,
    id: u64,
    incarnation: u64,
    tenant: u64,
    /// Guest RAM ceiling, chunks: what the VMM may hold and what is committed for the VM.
    /// `max(mem_target, ram)` while a `SET_MEM_MAX` down waits for the guest to give memory back,
    /// `mem_target` otherwise.
    mem_max: u32,
    /// The ceiling asked for by `CREATE` or the last `SET_MEM_MAX`.
    mem_target: u32,
    mem_possible: u32,
    /// [`Backend::mem_plug`]: the RAM the guest boots with (the `CREATE` ceiling), the lowest
    /// `SET_MEM_MAX` target. 0 otherwise.
    mem_floor: u32,
    /// [`Backend::mem_plug`]: a `SET_MEM_MAX` is under way (RAM held != target) and is given up
    /// if the running guest makes no progress by this time, microseconds. 0: none under way.
    mem_deadline_us: u64,
    /// Guest RAM chunks held now.
    ram: u32,
    /// Metadata chunks charged at `CREATE`.
    meta: u32,
    /// Chunks the pool records as this slot's, of either kind. Equals `ram + meta + stray - shared`
    /// for a live VM; counts down to 0 while a destroyed VM is reclaimed.
    owned: u32,
    /// (F1) Of `ram`, the chunks shared with other VMs of the account: one reference each in the pool,
    /// mapped read-only. Counts down to 0 while a destroyed VM is reclaimed.
    shared: u32,
    /// (F1) RAM chunks the VM owns that back no guest-physical chunk: a copy on write that failed and
    /// whose chunk could not be revoked at once (the VM is stopped; the chunk comes back at DESTROY).
    stray: u32,
    /// (F1) Reclaim of a destroyed VM's shared chunks: the next guest-physical chunk to look at.
    share_cursor: u32,
    balloon: u32,
    /// vCPUs that hold a budget: `0..vcpu_online`.
    vcpu_online: u16,
    /// vCPUs asked for (`CREATE`, `SET_VCPUS`). Below `vcpu_online` while a `SET_VCPUS` down waits
    /// for the VMM's word that the guest has let go of the CPUs; equal otherwise.
    vcpu_target: u16,
    vcpu_possible: u16,
    /// A `SET_VCPUS` was passed to the VMM and its `VcpusApplied` has not come yet.
    vcpu_pending: bool,
    budget: Budget,
    /// Load each of the vCPUs `0..vcpu_target` puts on its core, ppm: `quota / vcpu_target`.
    vcpu_ppm: u32,
    /// Load each of the vCPUs `vcpu_target..vcpu_online` (on their way out) puts on its core:
    /// the budget they still hold, `quota / vcpu_online`. 0 when nothing is on its way out.
    leave_ppm: u32,
    /// Core of each online vCPU.
    core: [u8; VCPU_SLOTS],
    boot_mode: BootMode,
    /// Ring windows: disk, net, second disk, console (1.3); `RING_NONE` = absent.
    rings: [u32; 4],
    /// `CREATE.console_ring` as on the wire (1.3).
    console_ring: u32,
    /// `CREATE.cpu_profile` (1.3).
    cpu_profile: u64,
    /// The frame filter's addresses: `CREATE`, then the last `SET_GUEST_ADDR` (1.3).
    guest_mac: [u8; 6],
    guest_ip4: [u8; 4],
    /// A `POWER` is under way (1.3): its action, when it was sent, and when the manager stops the VM
    /// if the guest has not (0: no grace period, the manager never forces it).
    power: Option<PowerAction>,
    power_since_us: u64,
    power_deadline_us: u64,
    /// Detail of `stop_reason` (1.3): why a CPU profile was refused.
    stop_arg: u64,
    /// `RESTORE{FRESH_IDENTITY}` (1.4): what was asked (0: an exact copy), what the VMM has applied,
    /// how it ended (`IDENTITY_DONE_*`) and where it stands (`IDENTITY_NONE` / `_IN_PROGRESS` / `_DONE`).
    identity_mask: u32,
    identity_applied: u32,
    identity_code: u16,
    identity_state: u8,
    /// (5.1 step 5) The identity change above is a `FORK` child's: its VMM hands the child's MAC and
    /// IPv4 to the guest agent after [`VmmCmd::ForkRestore`] ([`Backend::fork_identity`]).
    identity_fork: bool,
    /// `CREATE.pci_dev` (0: none). A device is busy while any slot in the table holds it.
    pci_dev: u32,
    /// IOMMU log records attributed to the VM's device.
    iommu_faults: u32,
    /// What the VM should do when the asynchronous operation in progress is over.
    want_run: bool,
    /// (5.1 step 5) The child of a fork whose state is saved and shared, its VMM not yet started: a
    /// child to stay paused (`FORK{CHILD_PAUSED}`, or a `PAUSE` while the fork was under way) starts
    /// at its `RESUME` ([`VmmCmd::ForkRestore`] then), so that the service VM brings its disk and
    /// network backends up first, as between `CREATE` and `RESTORE` (a cell VMM with a disk does not
    /// start without its backend ready).
    fork_held: bool,
    /// The restore in progress is lazy.
    lazy: bool,
    /// The VM runs while the rest of its snapshot is still being loaded.
    lazy_bg: bool,
    /// (5.1) The lazy restore defers RAM ([`Backend::ram_lazy`]): what the VMM asks for while
    /// `Restoring` stays out of the guest's page tables until the VMM has filled it
    /// ([`Manager::vmm_mem_populate`]), and the snapshot window stays in the cell until
    /// `RESTORE_COMPLETE`.
    lazy_fault: bool,
    /// (5.1) RAM chunks of the VM that are still deferred.
    deferred: u32,
    stop_reason: StopReason,
    last_op: u16,
    last_op_status: u32,
    last_op_arg: u64,
    throttled: u64,
    reclaim_cursor: Chunk,
    bucket: Bucket,
    ev_mask: u16,
    ev_count: [u32; NEV],
    ev_code: [u16; NEV],
    ev_arg: [u64; NEV],
}

impl Vm {
    const FREE: Vm = Vm {
        st: St::Free,
        id: 0,
        incarnation: 0,
        tenant: 0,
        mem_max: 0,
        mem_target: 0,
        mem_possible: 0,
        mem_floor: 0,
        mem_deadline_us: 0,
        ram: 0,
        meta: 0,
        owned: 0,
        shared: 0,
        stray: 0,
        share_cursor: 0,
        balloon: 0,
        vcpu_online: 0,
        vcpu_target: 0,
        vcpu_possible: 0,
        vcpu_pending: false,
        budget: Budget { quota_us: 0, period_us: 0 },
        vcpu_ppm: 0,
        leave_ppm: 0,
        core: [0; VCPU_SLOTS],
        boot_mode: BootMode::Boot,
        rings: [RING_NONE; 4],
        console_ring: 0,
        cpu_profile: 0,
        guest_mac: [0; 6],
        guest_ip4: [0; 4],
        power: None,
        power_since_us: 0,
        power_deadline_us: 0,
        stop_arg: 0,
        identity_mask: 0,
        identity_applied: 0,
        identity_code: 0,
        identity_state: IDENTITY_NONE,
        identity_fork: false,
        pci_dev: 0,
        iommu_faults: 0,
        want_run: false,
        fork_held: false,
        lazy: false,
        lazy_bg: false,
        lazy_fault: false,
        deferred: 0,
        stop_reason: StopReason::None,
        last_op: 0,
        last_op_status: OP_NONE,
        last_op_arg: 0,
        throttled: 0,
        reclaim_cursor: 0,
        bucket: Bucket::full(0, 0),
        ev_mask: 0,
        ev_count: [0; NEV],
        ev_code: [0; NEV],
        ev_arg: [0; NEV],
    };
}

#[derive(Clone, Copy)]
struct Ctl {
    last_seq: u32,
    mute_until_us: u64,
    bucket: Bucket,
}

#[derive(Clone, Copy)]
struct PoolEvent {
    pending: bool,
    code: u16,
    count: u32,
    arg: u64,
}

/// What [`Manager::handle_raw`] decided about one wake-up of a control channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing new on the page (a spurious or repeated notification).
    Idle,
    /// The channel is muted for flooding until this time; the page was not looked at.
    Muted { until_us: u64 },
    /// A response to publish.
    Reply(Response),
}

/// What [`Manager::serve`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Served {
    /// Nothing to do.
    Idle,
    /// The channel is muted until this time: the caller should not serve it before then.
    Muted { until_us: u64 },
    /// A response was written; the caller signals the client.
    Replied,
}

/// Why a request from a VMM cell was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmDeny {
    /// The slot holds no VM that may ask for anything.
    BadState,
    /// Too many requests. The VM is stopped if it keeps going.
    RateLimited,
    /// The guest-physical chunk is outside the VM's RAM span.
    Range,
    /// The VM already holds `mem_max`.
    Ceiling,
    /// The guest-physical chunk is already backed (or, for a release, is not).
    Mapping,
    /// The pool is empty. `POOL_LOW` has been raised; the VMM retries later.
    NoMemory,
    /// The backend refused; the VM is stopped.
    Backend,
}

/// A report from a VM's VMM cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmReport {
    SnapshotDone { ok: bool, pages: u64 },
    /// (1.5) The `SNAPSHOT` was given up: the VM's disk backend did not answer the requests in flight
    /// within [`VmmCmd::Snapshot`]'s `drain_ms`. Nothing was written; the VMM put the disk's fence
    /// back and holds the guest as after any save. `SNAPSHOT_DONE` with
    /// [`SNAPSHOT_DONE_DRAIN_TIMEOUT`], the VM goes on as asked.
    SnapshotDrainTimeout,
    /// The snapshot state is loaded: the VM can run.
    RestoreReady { ok: bool },
    /// Lazy restore: the last page is loaded.
    RestoreComplete,
    GuestPoweroff,
    GuestReboot,
    /// (1.3) The VMM refused to run the guest on this host's CPU (the CPU profile of the snapshot
    /// being restored, or of the VM at cold boot, is not covered); `reason` = `CPU_REFUSED_*`
    /// encoding. The VM is stopped with [`StopReason::CpuProfile`].
    CpuRefused { reason: u64 },
    /// (1.3) The VMM could not deliver the `POWER` in progress (no ACPI in the guest, no keyboard
    /// controller): `POWER_DONE` with [`POWER_DONE_UNDELIVERED`], the VM runs on.
    PowerUndelivered,
    /// (1.4) The identity change of `RESTORE{FRESH_IDENTITY}` — or (5.1 step 5) of a `FORK` child
    /// whose VMM hands its MAC and IPv4 to the guest agent ([`Backend::fork_identity`]) — is over:
    /// `code` is one of `IDENTITY_DONE_*`, `applied` the `IDENTITY_*` / [`IDENTITY_IPV4`] bits that
    /// took effect (a subset of the mask; equal to it exactly when `code` is
    /// `IDENTITY_DONE_APPLIED`). Accepted once, while the change is under way, in any state after
    /// `Created` (a held `FORK` child: only after its `RESUME`).
    IdentityDone { code: u16, applied: u32 },
    /// The guest runs exactly vCPUs `0..online` and the others are stopped (the answer to
    /// [`VmmCmd::SetVcpus`]). Accepted only for the `SET_VCPUS` in progress.
    VcpusApplied { online: u16 },
}

/// The resource accounting in one comparable value: equal before and after a create/destroy
/// cycle means nothing leaked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accounting {
    pub pool_free: u32,
    pub committed_chunks: u64,
    pub core_ppm: [u32; MAX_CORES],
    pub rings_in_use: u32,
    pub live: u32,
    pub destroying: u32,
    pub quarantined: u32,
    pub events_pending: u32,
}

/// A refusal on the command path: status and detail of the response.
struct Fail(Status, u32);

const GONE: Fail = Fail(Status::NoSuchVm, 0);

const fn invalid(field: Field) -> Fail {
    Fail(Status::InvalidArg, field.wire())
}

const fn bad_state(st: St) -> Fail {
    Fail(
        Status::BadState,
        match st.wire() {
            Some(s) => s.wire() as u32,
            None => 0,
        },
    )
}

fn chunks_of(bytes: u64) -> u32 {
    u32::try_from(bytes / CHUNK_BYTES).unwrap_or(u32::MAX)
}

fn bytes_of(chunks: u64) -> u64 {
    chunks.saturating_mul(CHUNK_BYTES)
}

/// Load of one vCPU with `budget_us` per `period_us`, ppm of a core (at most 1 000 000).
fn ppm_of(budget_us: u32, period_us: u32) -> u32 {
    if period_us == 0 {
        return 0;
    }
    let ppm = u64::from(budget_us) * PPM / u64::from(period_us);
    u32::try_from(ppm.min(PPM)).unwrap_or(0)
}

/// Ring windows present among `rings` (`RING_NONE` = absent).
fn ring_windows(rings: &[u32]) -> u64 {
    rings.iter().filter(|r| **r != RING_NONE).count() as u64
}

fn ring_bit(ring: u32) -> Option<(usize, u64)> {
    if ring >= RING_WINDOWS {
        return None;
    }
    Some(((ring / 64) as usize, 1u64 << (ring % 64)))
}

fn ring_used(map: &[u64; RING_WORDS], ring: u32) -> bool {
    match ring_bit(ring) {
        Some((word, bit)) => map.get(word).is_some_and(|w| w & bit != 0),
        None => false,
    }
}

fn ring_set(map: &mut [u64; RING_WORDS], ring: u32, used: bool) {
    if let Some((word, bit)) = ring_bit(ring) {
        if let Some(w) = map.get_mut(word) {
            if used {
                *w |= bit;
            } else {
                *w &= !bit;
            }
        }
    }
}

/// The VM manager.
pub struct Manager<'a, B: Backend> {
    cfg: Config,
    backend: B,
    pool: Pool<'a>,
    vms: [Vm; MAX_VMS],
    rings: [u64; RING_WORDS],
    core_ppm: [u32; MAX_CORES],
    committed: u64,
    next_incarnation: u64,
    live: u32,
    destroying: u32,
    quarantined: u32,
    /// VMs with a `SET_MEM_MAX` under way (`mem_deadline_us != 0`).
    mem_waits: u32,
    /// VMs with a `POWER` grace period running (`power_deadline_us != 0`).
    power_waits: u32,
    /// The latest time any entry point was called with, microseconds (for `POWER_DONE.arg` when a VM
    /// stops from a path that has no clock, such as a fault).
    now_us: u64,
    ctl: [Ctl; MAX_CTL],
    ev_total: u32,
    ev_cursor: usize,
    pool_ev: PoolEvent,
    pool_armed: bool,
    rate_limited: u64,
    coalesced: u64,
    creates: u64,
    iommu_events: u64,
    /// C5.1 snapshot windows, and how many are `Dying`.
    snaps: [SnapWin; MAX_SNAPS],
    snaps_dying: u32,
    /// R5: the last `SnapBoard::gen` given out.
    snap_gen: u32,
}

impl<'a, B: Backend> Manager<'a, B> {
    /// A manager with no VMs over a pool with every chunk free.
    pub fn new(cfg: Config, backend: B, pool: Pool<'a>) -> Result<Self, ConfigError> {
        if pool.total() != cfg.pool_chunks || pool.free() != cfg.pool_chunks {
            return Err(ConfigError::PoolSize);
        }
        if cfg.cores == 0 || usize::from(cfg.cores) > MAX_CORES {
            return Err(ConfigError::Cores);
        }
        if cfg.pool_low_chunks > cfg.pool_high_chunks || cfg.pool_high_chunks > cfg.pool_chunks {
            return Err(ConfigError::Watermarks);
        }
        if cfg.reclaim_chunks_per_tick == 0 || cfg.reclaim_scan_per_tick == 0 {
            return Err(ConfigError::Reclaim);
        }
        if cfg.vcpu_possible_limit == 0
            || cfg.vcpu_possible_limit > MAX_VCPUS
            || cfg.mem_possible_limit_chunks == 0
        {
            return Err(ConfigError::Limits);
        }
        let ctl = Ctl { last_seq: 0, mute_until_us: 0, bucket: Bucket::full(cfg.ctl_burst, 0) };
        Ok(Manager {
            cfg,
            backend,
            pool,
            vms: [Vm::FREE; MAX_VMS],
            rings: [0; RING_WORDS],
            core_ppm: [0; MAX_CORES],
            committed: 0,
            next_incarnation: 1,
            live: 0,
            destroying: 0,
            quarantined: 0,
            mem_waits: 0,
            power_waits: 0,
            now_us: 0,
            ctl: [ctl; MAX_CTL],
            ev_total: 0,
            ev_cursor: 0,
            pool_ev: PoolEvent { pending: false, code: 0, count: 0, arg: 0 },
            pool_armed: true,
            rate_limited: 0,
            coalesced: 0,
            creates: 0,
            iommu_events: 0,
            snaps: [SnapWin::FREE; MAX_SNAPS],
            snaps_dying: 0,
            snap_gen: 0,
        })
    }

    /// The configuration.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, mutably (tests inject failures through it).
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    // -----------------------------------------------------------------------------------------
    // uno-ctl: the service VM
    // -----------------------------------------------------------------------------------------

    /// Serve one wake-up of control channel `ch`: copy the request out of the shared window (one
    /// read per word), act on the private copy, write the response. After `Replied` the caller
    /// signals the client's notification.
    pub fn serve<Q: ReqWindow + ?Sized, P: RspWindow + ?Sized>(
        &mut self,
        ch: usize,
        now_us: u64,
        req: &Q,
        rsp: &P,
    ) -> Served {
        // A muted channel costs nothing: the page is not even read.
        match self.ctl.get(ch) {
            None => return Served::Idle,
            Some(c) if now_us < c.mute_until_us => return Served::Muted { until_us: c.mute_until_us },
            Some(_) => {}
        }
        let copy = snapshot_request(req);
        match self.handle_raw(ch, now_us, &copy) {
            Outcome::Idle => Served::Idle,
            Outcome::Muted { until_us } => Served::Muted { until_us },
            Outcome::Reply(response) => {
                let bytes: [u8; RSP_SIZE] = response.encode();
                publish_response(rsp, &bytes);
                Served::Replied
            }
        }
    }

    /// The same on a private copy of the request slot. Never panics, whatever the bytes are.
    pub fn handle_raw(&mut self, ch: usize, now_us: u64, raw: &[u8; REQ_SIZE]) -> Outcome {
        let cfg = self.cfg;
        let Some(c) = self.ctl.get_mut(ch) else {
            return Outcome::Idle;
        };
        if now_us < c.mute_until_us {
            return Outcome::Muted { until_us: c.mute_until_us };
        }
        let seq = peek_seq(raw);
        let fresh = seq != c.last_seq;
        // Every wake-up costs a token, new request or not: notifications alone must not be free.
        if !c.bucket.take(now_us, cfg.ctl_rate_per_s, cfg.ctl_burst) {
            self.rate_limited = self.rate_limited.saturating_add(1);
            if c.bucket.strikes() >= cfg.ctl_mute_strikes {
                // The offender is cut off. The request on the page is not consumed: if it is
                // still there when the mute ends, it is served then.
                c.bucket.clear_strikes();
                c.mute_until_us = now_us.saturating_add(cfg.ctl_mute_us);
                return Outcome::Muted { until_us: c.mute_until_us };
            }
            if !fresh {
                return Outcome::Idle;
            }
            c.last_seq = seq;
            let retry = c.bucket.retry_after_us(cfg.ctl_rate_per_s);
            let mut rsp = Response::error(seq, peek_opcode(raw), Status::RateLimited, retry);
            rsp.events_pending = self.events_pending_u16();
            return Outcome::Reply(rsp);
        }
        if !fresh {
            return Outcome::Idle;
        }
        c.last_seq = seq;
        let mut rsp = match parse(raw) {
            Ok(req) => self.execute(now_us, &req),
            Err(reject) => Response::from_reject(&reject),
        };
        rsp.events_pending = self.events_pending_u16();
        Outcome::Reply(rsp)
    }

    fn events_pending_u16(&self) -> u16 {
        u16::try_from(self.ev_total).unwrap_or(u16::MAX)
    }

    /// Execute a parsed request. (Public for tests of the command logic without the channel.)
    pub fn execute(&mut self, now_us: u64, req: &Request) -> Response {
        self.clock(now_us);
        let mut rsp = Response::ok(req.hdr.seq, req.cmd.opcode().wire());
        let result = match req.cmd {
            Command::Hello => {
                rsp.body = Body::Hello(Hello {
                    req_size: REQ_SIZE as u16,
                    rsp_size: RSP_SIZE as u16,
                    max_vcpus: self.cfg.vcpu_possible_limit,
                    max_vms: MAX_VMS as u32,
                    ring_windows: RING_WINDOWS,
                    chunk_bytes: CHUNK_BYTES,
                    features: self.features(),
                });
                Ok(())
            }
            // 1.3: a console ring or a CPU profile the backend cannot honour is refused, not ignored
            Command::Create(ref c) if c.console_ring != 0 && self.features() & FEATURE_CONSOLE_RING == 0 => {
                Err(Fail(Status::NotImplemented, Field::ConsoleRing.wire()))
            }
            Command::Create(ref c) if c.cpu_profile != 0 && self.features() & FEATURE_CPU_PROFILE == 0 => {
                Err(Fail(Status::NotImplemented, Field::CpuProfile.wire()))
            }
            // 1.6: so is a real time where the VMM's RTC would not show it (the client asks HELLO first)
            Command::Create(ref c) if c.wall_clock_ns != 0 && self.features() & FEATURE_WALL_CLOCK == 0 => {
                Err(Fail(Status::NotImplemented, Field::WallClock.wire()))
            }
            Command::Create(ref c) => self.do_create(now_us, req.hdr.vm_id, c, &mut rsp),
            Command::List { cursor } => self.do_list(cursor, &mut rsp),
            Command::Event => {
                self.do_event(&mut rsp);
                Ok(())
            }
            Command::Stats if req.hdr.vm_id == 0 => {
                rsp.body = Body::NodeStats(self.node_stats());
                Ok(())
            }
            Command::SnapshotDrop { snapshot_handle } => self.do_snapshot_drop(snapshot_handle),
            // Reserved commands: the layout is frozen and validated, the function is not there yet.
            Command::DirtyLog(_) => Err(Fail(Status::NotImplemented, 0)),
            // F1: where the backend and the pool can share memory (not announced in HELLO before F4)
            Command::Fork(_) if !self.backend.fork_supported() || !self.pool.can_share() => {
                Err(Fail(Status::NotImplemented, 0))
            }
            // 1.1, where the backend can carry them out.
            Command::SetVcpus { .. } if self.features() & FEATURE_SET_VCPUS == 0 => {
                Err(Fail(Status::NotImplemented, 0))
            }
            Command::SetMemMax { .. } if self.features() & FEATURE_SET_MEM_MAX == 0 => {
                Err(Fail(Status::NotImplemented, 0))
            }
            // 1.3, where the backend (its VMM) can carry them out
            Command::Power { .. } if self.features() & FEATURE_POWER == 0 => Err(Fail(Status::NotImplemented, 0)),
            Command::SetGuestAddr { .. } if self.features() & FEATURE_GUEST_ADDR == 0 => {
                Err(Fail(Status::NotImplemented, 0))
            }
            // 1.4: the flag is understood, the function is not there — the detail names the flags
            Command::Restore(ref r) if r.fresh() && self.features() & FEATURE_FRESH_IDENTITY == 0 => {
                Err(Fail(Status::NotImplemented, Field::Flags.wire()))
            }
            _ => self.vm_command(now_us, req, &mut rsp),
        };
        if let Err(Fail(status, detail)) = result {
            rsp.status = status;
            rsp.detail = detail;
            rsp.body = Body::None;
            rsp.more = false;
        }
        rsp
    }

    /// The optional functions this manager offers (`HELLO.features`). `SNAPSHOT_DROP` (1.5) is the
    /// manager's own: it only frees memory this model holds, every backend has it.
    fn features(&self) -> u64 {
        (self.backend.features() & FEATURES_KNOWN) | FEATURE_SNAPSHOT_DROP
    }

    /// The slot of the live VM with this id.
    fn find(&self, vm_id: u64) -> Option<Slot> {
        let at = self.vms.iter().position(|vm| vm.st.live() && vm.id == vm_id)?;
        Slot::try_from(at).ok()
    }

    fn vm_command(&mut self, now_us: u64, req: &Request, rsp: &mut Response) -> Result<(), Fail> {
        let slot = self.find(req.hdr.vm_id).ok_or(GONE)?;
        let incarnation = self.vms.get(usize::from(slot)).ok_or(GONE)?.incarnation;
        rsp.incarnation = incarnation;
        if req.hdr.incarnation != 0 && req.hdr.incarnation != incarnation {
            return Err(Fail(Status::Stale, 0));
        }
        match req.cmd {
            Command::Destroy => {
                self.destroy(slot);
                Ok(())
            }
            Command::Pause => self.do_pause(slot),
            Command::Resume => self.do_resume(slot, now_us),
            Command::Snapshot(ref s) => self.do_snapshot(slot, s),
            Command::Restore(ref r) => self.do_restore(slot, r),
            Command::SetBudget(b) => self.do_set_budget(slot, b),
            Command::BalloonTarget { target_bytes } => self.do_balloon(slot, target_bytes),
            Command::SetVcpus { vcpu_online } => self.do_set_vcpus(slot, vcpu_online),
            Command::SetMemMax { mem_max_bytes } => self.do_set_mem_max(slot, now_us, mem_max_bytes),
            Command::Power { action, grace_ms } => self.do_power(slot, now_us, action, grace_ms),
            Command::SetGuestAddr { guest_mac, guest_ip4 } => self.do_set_guest_addr(slot, guest_mac, guest_ip4),
            Command::Stats => {
                rsp.body = Body::VmStats(self.vm_stats(slot).ok_or(GONE)?);
                Ok(())
            }
            Command::Fork(ref f) => self.do_fork(now_us, slot, f, rsp),
            // Not reachable: `execute` routes every other command elsewhere.
            _ => Err(Fail(Status::UnknownCmd, 0)),
        }
    }

    fn do_create(&mut self, now_us: u64, vm_id: u64, c: &Create, rsp: &mut Response) -> Result<(), Fail> {
        let cfg = self.cfg;
        if let Some(existing) = self.find(vm_id) {
            rsp.incarnation = self.vms.get(usize::from(existing)).map_or(0, |vm| vm.incarnation);
            return Err(Fail(Status::Exists, 0));
        }
        // ---- checks: nothing below changes any state until the commit point ----
        let mem_max = chunks_of(c.mem_max_bytes);
        let mem_possible = chunks_of(c.mem_possible_bytes);
        if mem_max == 0 || mem_max > mem_possible {
            return Err(invalid(Field::MemMax));
        }
        if self.backend.boot_ram_limit(c.boot_arg).is_some_and(|limit| mem_max > limit) {
            return Err(invalid(Field::MemMax));
        }
        if mem_possible > cfg.mem_possible_limit_chunks {
            return Err(invalid(Field::MemPossible));
        }
        if c.vcpu_possible > cfg.vcpu_possible_limit || c.vcpu_online > c.vcpu_possible {
            return Err(invalid(Field::VcpuPossible));
        }
        let console = c.console_window();
        let rings = [c.disk_ring, c.net_ring, c.disk2_ring, console.unwrap_or(RING_NONE)];
        let fields = [Field::DiskRing, Field::NetRing, Field::Disk2Ring, Field::ConsoleRing];
        for (i, (ring, field)) in rings.into_iter().zip(fields).enumerate() {
            if ring == RING_NONE {
                continue;
            }
            if ring >= RING_WINDOWS {
                return Err(invalid(field));
            }
            // R4: one window is one ring: the same window twice in one request is busy as well
            if ring_used(&self.rings, ring) || self.backend.ring_held(ring) || rings[..i].contains(&ring) {
                return Err(Fail(Status::RingBusy, field.wire()));
            }
        }
        if c.pci_dev != 0 {
            if !self.backend.dev_assignable((c.pci_dev & 0xFFFF) as u16) {
                return Err(invalid(Field::PciDev));
            }
            // busy until the slot that had it is forgotten (killed, reclaimed, device given back)
            if self.vms.iter().any(|vm| vm.st != St::Free && vm.pci_dev == c.pci_dev) {
                return Err(Fail(Status::DeviceBusy, Field::PciDev.wire()));
            }
        }
        let Some(at) = self.vms.iter().position(|vm| vm.st == St::Free) else {
            return Err(Fail(Status::NoSlots, 0));
        };
        let Ok(slot) = Slot::try_from(at) else {
            return Err(Fail(Status::NoSlots, 0));
        };

        let gib = mem_possible.div_ceil(CHUNKS_PER_GIB);
        let meta64 = u64::from(cfg.meta_base_chunks)
            + u64::from(gib) * u64::from(cfg.meta_chunks_per_gib)
            + if console.is_some() { u64::from(cfg.meta_console_chunks) } else { 0 }
            + ring_windows(&rings[..3]) * u64::from(cfg.meta_ring_chunks);
        let commit = meta64 + u64::from(mem_max);
        if self.committed.saturating_add(commit) > cfg.commit_limit_chunks {
            return Err(Fail(Status::Overcommit, 0));
        }
        let meta = match u32::try_from(meta64) {
            Ok(m) if m <= self.pool.free() => m,
            _ => {
                self.pool_event(POOL_EXHAUSTED);
                return Err(Fail(Status::NoMemory, 0));
            }
        };

        let Some(each_us) = c.budget.per_vcpu_us(c.vcpu_online) else {
            return Err(invalid(Field::CpuQuota));
        };
        let ppm = ppm_of(each_us, c.budget.period_us);
        let mut load = self.core_ppm;
        let mut core = [0u8; VCPU_SLOTS];
        for placed in core.iter_mut().take(usize::from(c.vcpu_online)) {
            let Some(chosen) = least_loaded(&load, cfg.cores) else {
                return Err(Fail(Status::NoCpu, 0));
            };
            let Some(l) = load.get_mut(chosen) else {
                return Err(Fail(Status::NoCpu, 0));
            };
            match l.checked_add(ppm) {
                Some(sum) if sum <= cfg.core_cap_ppm => *l = sum,
                _ => return Err(Fail(Status::NoCpu, 0)),
            }
            *placed = chosen as u8;
        }

        let spec = VmSpec {
            vm_id,
            incarnation: self.next_incarnation,
            tenant: c.tenant,
            vcpu_online: c.vcpu_online,
            vcpu_possible: c.vcpu_possible,
            mem_max_chunks: mem_max,
            mem_possible_chunks: mem_possible,
            boot_mode: c.boot_mode,
            boot_arg: c.boot_arg,
            rings: [c.disk_ring, c.net_ring, c.disk2_ring],
            guest_mac: c.guest_mac,
            guest_ip4: c.guest_ip4,
            console_ring: console,
            cpu_profile: c.cpu_profile,
            pci_dev: (c.pci_dev != 0).then_some((c.pci_dev & 0xFFFF) as u16),
            wall_clock_ns: c.wall_clock_ns,
        };
        if !self.backend.can_alloc_slots(&spec) {
            return Err(Fail(Status::NoSlots, 0));
        }

        // ---- commit point ----
        let incarnation = self.next_incarnation;
        self.next_incarnation = self.next_incarnation.saturating_add(1);
        let Some(vm) = self.vms.get_mut(at) else {
            return Err(Fail(Status::NoSlots, 0));
        };
        *vm = Vm {
            st: St::Created,
            id: vm_id,
            incarnation,
            tenant: c.tenant,
            mem_max,
            mem_target: mem_max,
            mem_possible,
            mem_floor: if self.backend.mem_plug() { mem_max } else { 0 },
            meta,
            balloon: mem_max,
            vcpu_online: c.vcpu_online,
            vcpu_target: c.vcpu_online,
            vcpu_possible: c.vcpu_possible,
            budget: c.budget,
            vcpu_ppm: ppm,
            core,
            boot_mode: c.boot_mode,
            rings,
            console_ring: c.console_ring,
            cpu_profile: c.cpu_profile,
            guest_mac: c.guest_mac,
            guest_ip4: c.guest_ip4,
            pci_dev: c.pci_dev,
            bucket: Bucket::full(cfg.vmm_burst, now_us),
            ..Vm::FREE
        };
        self.core_ppm = load;
        self.committed += commit;
        for ring in rings {
            ring_set(&mut self.rings, ring, true);
        }
        self.live += 1;
        self.creates = self.creates.saturating_add(1);

        // ---- build it; any failure from here on is undone by the destroy path ----
        let built = self.build(slot, &spec, &core, each_us, c.budget.period_us, meta);
        if let Err(fail) = built {
            self.destroy(slot);
            return Err(fail);
        }
        self.pool_watermark();
        rsp.incarnation = incarnation;
        rsp.body = Body::Created { meta_bytes: bytes_of(meta64) };
        Ok(())
    }

    fn build(
        &mut self,
        slot: Slot,
        spec: &VmSpec,
        core: &[u8; VCPU_SLOTS],
        each_us: u32,
        period_us: u32,
        meta: u32,
    ) -> Result<(), Fail> {
        for _ in 0..meta {
            // Ownership is recorded in the pool first: whatever the backend does with the chunk,
            // it comes back only through a revoke.
            let Some(chunk) = self.pool.alloc(slot, true) else {
                return Err(Fail(Status::NoMemory, 0));
            };
            if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                vm.owned += 1;
            }
            self.backend.arena_grant(slot, chunk).map_err(|e| Fail(Status::Backend, e.0))?;
        }
        self.backend.vm_create(slot, spec).map_err(|e| Fail(Status::Backend, e.0))?;
        for (vcpu, c) in (0..spec.vcpu_online).zip(core.iter()) {
            self.backend
                .vcpu_configure(slot, vcpu, u16::from(*c), each_us, period_us)
                .map_err(|e| Fail(Status::Backend, e.0))?;
        }
        Ok(())
    }

    /// `FORK` (F1, `docs/F1_FORK_DESIGN.md`): a child of the same account with the source's memory,
    /// vCPUs and budget, committed like a `CREATE` of the source's size. The source is paused while
    /// its RAM is walked: every chunk it holds becomes read-only in it and shared with the child,
    /// which maps it read-only too; the first write of either breaks the sharing of that chunk
    /// ([`Manager::vmm_mem_cow`]). Answered with the child's incarnation.
    fn do_fork(&mut self, now_us: u64, src: Slot, f: &Fork, rsp: &mut Response) -> Result<(), Fail> {
        let cfg = self.cfg;
        let s = *self.vms.get(usize::from(src)).ok_or(GONE)?;
        if !matches!(s.st, St::Running | St::Paused) {
            return Err(bad_state(s.st));
        }
        // nothing under way on the source: the child gets its size, vCPUs and state as they stand
        if s.vcpu_pending
            || s.mem_max != s.mem_target
            || s.mem_deadline_us != 0
            || s.power.is_some()
            || s.lazy_bg
            || s.identity_state == IDENTITY_IN_PROGRESS
        {
            return Err(Fail(Status::Busy, 0));
        }
        // v1: no fork of a VM with a device, whose DMA would write into shared memory
        if s.pci_dev != 0 {
            return Err(Fail(Status::NotImplemented, Field::PciDev.wire()));
        }
        // step 5: a backend that forks through a state window, but not this VM (`Some(0)`)
        if self.backend.fork_window_chunks(src) == Some(0) {
            return Err(Fail(Status::NotImplemented, 0));
        }
        if let Some(existing) = self.find(f.child_id) {
            rsp.incarnation = self.vms.get(usize::from(existing)).map_or(0, |vm| vm.incarnation);
            return Err(Fail(Status::Exists, 0));
        }
        // ---- checks: nothing below changes any state until the commit point ----
        let rings = [f.disk_ring, f.net_ring, f.disk2_ring, RING_NONE];
        let fields = [Field::DiskRing, Field::NetRing, Field::Disk2Ring];
        for (i, (ring, field)) in rings.into_iter().zip(fields).enumerate() {
            if ring == RING_NONE {
                continue;
            }
            if ring >= RING_WINDOWS {
                return Err(invalid(field));
            }
            // R4: one window is one ring: the same window twice in one request is busy as well
            if ring_used(&self.rings, ring) || self.backend.ring_held(ring) || rings[..i].contains(&ring) {
                return Err(Fail(Status::RingBusy, field.wire()));
            }
        }
        let Some(at) = self.vms.iter().position(|vm| vm.st == St::Free) else {
            return Err(Fail(Status::NoSlots, 0));
        };
        let Ok(child) = Slot::try_from(at) else {
            return Err(Fail(Status::NoSlots, 0));
        };
        let gib = s.mem_possible.div_ceil(CHUNKS_PER_GIB);
        let meta64 = u64::from(cfg.meta_base_chunks)
            + u64::from(gib) * u64::from(cfg.meta_chunks_per_gib)
            + ring_windows(&rings[..3]) * u64::from(cfg.meta_ring_chunks);
        let commit = meta64 + u64::from(s.mem_max);
        if self.committed.saturating_add(commit) > cfg.commit_limit_chunks {
            return Err(Fail(Status::Overcommit, 0));
        }
        let meta = match u32::try_from(meta64) {
            Ok(m) if m <= self.pool.free() => m,
            _ => {
                self.pool_event(POOL_EXHAUSTED);
                return Err(Fail(Status::NoMemory, 0));
            }
        };
        let Some(each_us) = s.budget.per_vcpu_us(s.vcpu_online) else {
            return Err(invalid(Field::CpuQuota));
        };
        let mut load = self.core_ppm;
        let mut core = [0u8; VCPU_SLOTS];
        for placed in core.iter_mut().take(usize::from(s.vcpu_online)) {
            let Some(chosen) = least_loaded(&load, cfg.cores) else {
                return Err(Fail(Status::NoCpu, 0));
            };
            let Some(l) = load.get_mut(chosen) else {
                return Err(Fail(Status::NoCpu, 0));
            };
            match l.checked_add(s.vcpu_ppm) {
                Some(sum) if sum <= cfg.core_cap_ppm => *l = sum,
                _ => return Err(Fail(Status::NoCpu, 0)),
            }
            *placed = chosen as u8;
        }

        let spec = VmSpec {
            vm_id: f.child_id,
            incarnation: self.next_incarnation,
            tenant: s.tenant,
            vcpu_online: s.vcpu_online,
            vcpu_possible: s.vcpu_possible,
            mem_max_chunks: s.mem_max,
            mem_possible_chunks: s.mem_possible,
            boot_mode: s.boot_mode,
            boot_arg: 0,
            rings: [f.disk_ring, f.net_ring, f.disk2_ring],
            guest_mac: f.guest_mac,
            guest_ip4: f.guest_ip4,
            console_ring: None,
            cpu_profile: s.cpu_profile,
            pci_dev: None,
            // FORK carries no time: the child goes on with the source's clock in its state
            wall_clock_ns: 0,
        };
        if !self.backend.can_alloc_slots(&spec) {
            return Err(Fail(Status::NoSlots, 0));
        }

        // ---- commit point: the child exists, built stopped ----
        let incarnation = self.next_incarnation;
        self.next_incarnation = self.next_incarnation.saturating_add(1);
        let Some(vm) = self.vms.get_mut(at) else {
            return Err(Fail(Status::NoSlots, 0));
        };
        *vm = Vm {
            st: St::Created,
            id: f.child_id,
            incarnation,
            tenant: s.tenant,
            mem_max: s.mem_max,
            mem_target: s.mem_max,
            mem_possible: s.mem_possible,
            mem_floor: s.mem_floor,
            meta,
            balloon: s.balloon,
            vcpu_online: s.vcpu_online,
            vcpu_target: s.vcpu_online,
            vcpu_possible: s.vcpu_possible,
            budget: s.budget,
            vcpu_ppm: s.vcpu_ppm,
            core,
            boot_mode: s.boot_mode,
            rings,
            cpu_profile: s.cpu_profile,
            guest_mac: f.guest_mac,
            guest_ip4: f.guest_ip4,
            bucket: Bucket::full(cfg.vmm_burst, now_us),
            ..Vm::FREE
        };
        self.core_ppm = load;
        self.committed += commit;
        for ring in rings {
            ring_set(&mut self.rings, ring, true);
        }
        self.live += 1;
        self.creates = self.creates.saturating_add(1);
        if let Err(fail) = self.build(child, &spec, &core, each_us, s.budget.period_us, meta) {
            self.destroy(child);
            return Err(fail);
        }
        // gap 5.1 step 5: the state is the source's VMM's: through a state window, asynchronously
        if let Some(need) = self.backend.fork_window_chunks(src) {
            return self.fork_save(src, child, f.child_paused, need, incarnation, rsp);
        }

        // ---- the pause of the source: its RAM read-only and shared, its state to the child ----
        let was_running = s.st == St::Running;
        if was_running {
            if let Err(e) = self.backend.vm_pause(src) {
                self.destroy(child);
                return Err(self.backend_failed(src, e.0));
            }
            if let Some(vm) = self.vms.get_mut(usize::from(src)) {
                vm.st = St::Paused;
            }
        }
        let forked = self.fork_memory(src, child).and_then(|()| {
            self.backend.vm_fork_state(src, child, &spec).map_err(|e| Fail(Status::Backend, e.0))
        });
        // the source runs on whatever happened, unless it was stopped on the way
        let src_paused = self.vms.get(usize::from(src)).is_some_and(|vm| vm.st == St::Paused);
        if was_running && src_paused {
            // a failure stops the source and raises its event; the fork itself stands or falls alone
            let _ = self.run(src, now_us);
        }
        if let Err(fail) = forked {
            // the chunks the child holds come back through its reclaim; what the source holds stays
            // read-only and shared with nobody until it writes (then it adopts them, no copy)
            self.destroy(child);
            return Err(fail);
        }
        if let Some(vm) = self.vms.get_mut(at) {
            vm.st = St::Paused;
        }
        if !f.child_paused {
            if let Err(fail) = self.run(child, now_us) {
                self.destroy(child);
                return Err(fail);
            }
        }
        self.pool_watermark();
        rsp.incarnation = incarnation;
        Ok(())
    }

    /// Gap 5.1 step 5 (`docs/SNAP_CELL_51.md`, "Step 5"): the first half of a `FORK` whose state is
    /// the source's VMM's. The child is built and waits in `Restoring`; the source is paused and its
    /// VMM saves its vCPU and device state, no RAM, into a state window ([`FORK_HANDLE`], mapped
    /// writable into the source's cell), as a `SNAPSHOT` does; the second half is
    /// [`Manager::fork_saved`], at the source's `SnapshotDone`. Answered at once with the child's
    /// incarnation; the end is the child's `RESTORE_READY` + `RESTORE_COMPLETE` (or its stop with
    /// `RESTORE_FAILED`), `STATS.last_op` `FORK` in both. On `Err` nothing is left of the child.
    fn fork_save(
        &mut self,
        src: Slot,
        child: Slot,
        child_paused: bool,
        need: u32,
        incarnation: u64,
        rsp: &mut Response,
    ) -> Result<(), Fail> {
        let w = match self.snap_alloc(src, FORK_HANDLE, need, false) {
            Ok(w) => w,
            Err(fail) => {
                self.destroy(child);
                return Err(fail);
            }
        };
        if let Some(win) = self.snaps.get_mut(w) {
            win.fork = Some(ForkLink { child, incarnation });
        }
        let was_running = self.vms.get(usize::from(src)).is_some_and(|vm| vm.st == St::Running);
        let drain_ms = self.cfg.snap_drain_ms;
        let started = (if was_running { self.backend.vm_pause(src) } else { Ok(()) })
            .and_then(|()| self.snap_map(w, src, true))
            .and_then(|()| self.backend.vmm_command(src, VmmCmd::ForkSave { drain_ms }));
        if let Err(e) = started {
            // the window and the child go first, so that the source's stop does not report the child
            self.snap_unmap(w);
            self.snap_free(w);
            self.destroy(child);
            return Err(self.backend_failed(src, e.0));
        }
        let op = Opcode::Fork.wire();
        if let Some(vm) = self.vms.get_mut(usize::from(src)) {
            vm.st = St::Snapshotting;
            vm.want_run = was_running;
            vm.last_op = op;
            vm.last_op_status = OP_IN_PROGRESS;
            vm.last_op_arg = 0;
        }
        if let Some(vm) = self.vms.get_mut(usize::from(child)) {
            vm.st = St::Restoring;
            vm.want_run = !child_paused;
            vm.last_op = op;
            vm.last_op_status = OP_IN_PROGRESS;
            vm.last_op_arg = 0;
        }
        self.pool_watermark();
        rsp.incarnation = incarnation;
        Ok(())
    }

    /// Gap 5.1 step 5: the source's VMM has saved the state of a fork into window `w` (`ok`), or
    /// could not. The source is still paused, its VMM held: now its RAM becomes read-only and shared
    /// with the child ([`Manager::fork_memory`], the walk of F1), the window goes read-only into the
    /// child's cell and its VMM starts from it ([`VmmCmd::ForkRestore`]). Every write after this point
    /// — the source's, the child's, either VMM's — is a copy on write. The source runs again if it ran.
    fn fork_saved(&mut self, src: Slot, w: usize, link: ForkLink, ok: bool, now_us: u64) -> Result<(), VmmDeny> {
        self.snap_unmap(w);
        let child = link.child;
        let child_waits = self
            .vms
            .get(usize::from(child))
            .is_some_and(|vm| vm.incarnation == link.incarnation && vm.st == St::Restoring);
        let mut done = ok && child_waits && self.fork_memory(src, child).is_ok();
        // (fork_memory may have stopped the source: that freed the window and stopped the child)
        if done && self.snaps.get(w).is_some_and(|win| win.st == SnapSt::Saving) {
            if let Some(win) = self.snaps.get_mut(w) {
                win.st = SnapSt::Restoring;
                win.slot = child;
                win.bound = true;
            }
            let (mac, hold) = self.vms.get(usize::from(child)).map_or(([0; 6], false), |vm| (vm.guest_mac, !vm.want_run));
            // a child to stay paused waits for its RESUME to start (finding B of step 5: its VMM needs
            // its backends, which the service VM can bring up only after FORK's answer)
            let started = self.snap_map(w, child, false).and_then(|()| {
                if hold {
                    Ok(())
                } else {
                    self.backend.vmm_command(child, VmmCmd::ForkRestore { guest_mac: mac })
                }
            });
            if started.is_ok() && hold {
                if let Some(vm) = self.vms.get_mut(usize::from(child)) {
                    vm.fork_held = true;
                }
            } else if started.is_ok() {
                self.fork_identity_arm(child);
            }
            if let Err(e) = started {
                // the child's stop frees the window (snap_vm_gone)
                let _ = self.backend_failed(child, e.0);
                done = false;
            }
        } else if self.snaps.get(w).is_some_and(|win| win.st == SnapSt::Saving) {
            self.snap_free(w);
            self.fork_child_failed(link);
            done = false;
        } else {
            done = false;
        }
        let Some(vm) = self.vms.get_mut(usize::from(src)) else {
            return Ok(());
        };
        if vm.st != St::Snapshotting {
            return Ok(());
        }
        vm.last_op_status = if done { OP_DONE } else { OP_FAILED };
        let run = vm.want_run;
        vm.want_run = false;
        vm.st = St::Paused;
        // a failed fork does not hurt the source: it continues as it was
        if run && self.run(src, now_us).is_err() {
            return Err(VmmDeny::Backend);
        }
        self.pool_watermark();
        Ok(())
    }

    /// Gap 5.1 step 5 (`docs/CLONE_IDENTITY.md` §6.4): the child's VMM was just started
    /// ([`VmmCmd::ForkRestore`]); one whose image hands the child's addresses to the guest agent
    /// ([`Backend::fork_identity`]) reports how that ended ([`VmmReport::IdentityDone`]). The mask is
    /// what that VMM asks for, from the addresses it has (`cell_vmm.c` `ident_arm`): the MAC if
    /// non-zero, the IPv4 address if non-zero; neither — nothing asked, no report.
    fn fork_identity_arm(&mut self, child: Slot) {
        if !self.backend.fork_identity(child) {
            return;
        }
        let Some(vm) = self.vms.get_mut(usize::from(child)) else {
            return;
        };
        let mask = if vm.guest_mac == [0; 6] { 0 } else { IDENTITY_MAC }
            | if vm.guest_ip4 == [0; 4] { 0 } else { IDENTITY_IPV4 };
        if mask == 0 {
            return;
        }
        vm.identity_mask = mask;
        vm.identity_applied = 0;
        vm.identity_code = 0;
        vm.identity_state = IDENTITY_IN_PROGRESS;
        vm.identity_fork = true;
    }

    /// Gap 5.1 step 5: the child of a fork will never get its state (the source's save failed, the
    /// source stopped while saving): stopped with `RESTORE_FAILED`, for the service VM to destroy.
    fn fork_child_failed(&mut self, link: ForkLink) {
        let waits = self
            .vms
            .get(usize::from(link.child))
            .is_some_and(|vm| vm.incarnation == link.incarnation && vm.st == St::Restoring);
        if waits {
            self.stop_vm(link.child, StopReason::RestoreFailed);
        }
    }

    /// Gap 5.1 step 5: `slot` is the child of a fork whose source is still saving the state (its
    /// VMM has nothing to start from yet).
    fn fork_waiting(&self, slot: Slot) -> bool {
        let Some(vm) = self.vms.get(usize::from(slot)) else {
            return false;
        };
        let me = ForkLink { child: slot, incarnation: vm.incarnation };
        self.snaps.iter().any(|w| w.st == SnapSt::Saving && w.fork == Some(me))
    }

    /// The walk of `FORK` over the source's RAM: each chunk read-only in the source, one reference
    /// more for the child, mapped read-only in the child. On `Err` every reference counted is one the
    /// source or the child holds.
    fn fork_memory(&mut self, src: Slot, child: Slot) -> Result<(), Fail> {
        let s = *self.vms.get(usize::from(src)).ok_or(GONE)?;
        let mut from = 0u32;
        let mut seen = 0u32;
        while let Some((gpa, chunk)) = self.backend.ram_next(src, from) {
            // the backend's walk must go forward, inside the span, and no further than the RAM held
            if gpa < from || gpa >= s.mem_possible || seen >= s.ram {
                self.stop_vm(src, StopReason::Backend);
                return Err(Fail(Status::Backend, 0));
            }
            from = gpa + 1;
            seen += 1;
            if self.pool.owner_of(chunk) == Some((src, false)) {
                self.backend.ram_write_protect(src, gpa).map_err(|e| Fail(Status::Backend, e.0))?;
                if !self.pool.share(chunk, src, 1) {
                    return Err(Fail(Status::Backend, 0));
                }
                if let Some(vm) = self.vms.get_mut(usize::from(src)) {
                    vm.owned = vm.owned.saturating_sub(1);
                    vm.shared += 1;
                }
            } else if self.pool.shared_refs(chunk).is_some_and(|n| n > 0) {
                // shared already (the source is a clone itself): read-only already
                if !self.pool.share_more(chunk, 1) {
                    // SHARE_MAX clones of one chunk: the node cannot take another
                    return Err(Fail(Status::Overcommit, 0));
                }
            } else {
                // the backend names a chunk that is not the source's: never share it
                self.stop_vm(src, StopReason::Backend);
                return Err(Fail(Status::Backend, 0));
            }
            // the child's reference is counted; it holds the chunk once the mapping is there
            if let Err(e) = self.backend.ram_share(child, gpa, chunk) {
                let _ = self.pool.share_drop(chunk);
                return Err(Fail(Status::Backend, e.0));
            }
            if let Some(vm) = self.vms.get_mut(usize::from(child)) {
                vm.ram += 1;
                vm.shared += 1;
            }
        }
        if seen != s.ram {
            // the backend's walk missed RAM the pool says the source holds
            self.stop_vm(src, StopReason::Backend);
            return Err(Fail(Status::Backend, 0));
        }
        Ok(())
    }

    /// `DESTROY`, and the undo of a failed `CREATE`. Stops the VM and releases every *promise*
    /// (commit, CPU, rings, events) at once; the memory itself comes back in [`Manager::tick`].
    fn destroy(&mut self, slot: Slot) {
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        if !vm.st.live() {
            return;
        }
        self.backend.vm_kill(slot);
        self.snap_vm_gone(slot, true);
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        for ring in vm.rings {
            ring_set(&mut self.rings, ring, false);
        }
        // every vCPU's charge, the ones on their way out (SET_VCPUS down in progress) included
        cpu_charge(&mut self.core_ppm, vm, false);
        self.committed = self.committed.saturating_sub(u64::from(vm.meta) + u64::from(vm.mem_max));
        if vm.mem_deadline_us != 0 {
            vm.mem_deadline_us = 0;
            self.mem_waits = self.mem_waits.saturating_sub(1);
        }
        // a POWER under way ends with the VM, without an event (DESTROY drops the VM's events)
        if vm.power_deadline_us != 0 {
            self.power_waits = self.power_waits.saturating_sub(1);
        }
        vm.power = None;
        vm.power_deadline_us = 0;
        self.ev_total = self.ev_total.saturating_sub(vm.ev_mask.count_ones());
        vm.ev_mask = 0;
        vm.st = St::Destroying;
        vm.reclaim_cursor = 0;
        vm.share_cursor = 0;
        self.live = self.live.saturating_sub(1);
        self.destroying += 1;
    }

    /// Stop a VM for good after a failure or at the guest's request. It stays in the table,
    /// holding its resources, until the service VM destroys it.
    fn stop_vm(&mut self, slot: Slot, reason: StopReason) {
        self.stop_vm_arg(slot, reason, 0);
    }

    /// [`Manager::stop_vm`] with a detail of the reason (`STATS.stop_arg`, the `arg` of `VM_CRASHED`).
    /// A `POWER` under way ends here: `POWER_DONE` with the reason. A stop the `POWER` asked for (the
    /// guest powered off or reset; the grace ran out) raises `GUEST_SHUTDOWN` or nothing else; any
    /// other raises `VM_CRASHED` as before 1.3.
    fn stop_vm_arg(&mut self, slot: Slot, reason: StopReason, arg: u64) {
        let now_us = self.now_us;
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        if !vm.st.live() || vm.st == St::Stopped {
            return;
        }
        self.backend.vm_kill(slot);
        self.snap_vm_gone(slot, false);
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        if vm.last_op_status == OP_IN_PROGRESS {
            vm.last_op_status = OP_FAILED;
        }
        vm.st = St::Stopped;
        vm.stop_reason = reason;
        vm.stop_arg = arg;
        vm.want_run = false;
        vm.fork_held = false;
        vm.lazy_bg = false;
        // a SET_MEM_MAX under way ends with the VM: the ceiling stays where it is
        if vm.mem_deadline_us != 0 {
            vm.mem_deadline_us = 0;
            self.mem_waits = self.mem_waits.saturating_sub(1);
        }
        let power = vm.power.take().map(|_| ms_since(now_us, vm.power_since_us));
        if vm.power_deadline_us != 0 {
            vm.power_deadline_us = 0;
            self.power_waits = self.power_waits.saturating_sub(1);
        }
        let code = u16::from(reason.wire());
        match reason {
            StopReason::GuestPoweroff | StopReason::GuestReboot => self.raise(slot, EventKind::GuestShutdown, code, 0),
            // asked for and said by POWER_DONE alone
            StopReason::PowerForced => {}
            _ => self.raise(slot, EventKind::VmCrashed, code, arg),
        }
        if let Some(ms) = power {
            self.raise(slot, EventKind::PowerDone, code, ms);
        }
    }

    /// A backend call on a live VM failed: its state is unknown, so it is stopped.
    fn backend_failed(&mut self, slot: Slot, code: u32) -> Fail {
        self.stop_vm(slot, StopReason::Backend);
        Fail(Status::Backend, code)
    }

    fn do_pause(&mut self, slot: Slot) -> Result<(), Fail> {
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        let st = vm.st;
        match st {
            St::Paused => Ok(()),
            St::Restoring | St::Snapshotting => {
                vm.want_run = false;
                Ok(())
            }
            St::Running => {
                if let Err(e) = self.backend.vm_pause(slot) {
                    return Err(self.backend_failed(slot, e.0));
                }
                vm.st = St::Paused;
                Ok(())
            }
            other => Err(bad_state(other)),
        }
    }

    fn do_resume(&mut self, slot: Slot, now_us: u64) -> Result<(), Fail> {
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        let (st, cold_boot) = (vm.st, vm.boot_mode == BootMode::Boot);
        match st {
            St::Running => Ok(()),
            St::Restoring if vm.fork_held => {
                // the held child of a fork starts now, over the RAM and state it was given
                vm.fork_held = false;
                vm.want_run = true;
                let mac = vm.guest_mac;
                match self.backend.vmm_command(slot, VmmCmd::ForkRestore { guest_mac: mac }) {
                    Ok(()) => {
                        self.fork_identity_arm(slot);
                        Ok(())
                    }
                    // its stop frees the window (snap_vm_gone)
                    Err(e) => Err(self.backend_failed(slot, e.0)),
                }
            }
            St::Restoring | St::Snapshotting => {
                vm.want_run = true;
                Ok(())
            }
            St::Paused => self.run(slot, now_us),
            // A VM created for a cold boot starts here; one created from a snapshot needs RESTORE.
            St::Created if cold_boot => self.run(slot, now_us),
            other => Err(bad_state(other)),
        }
    }

    fn run(&mut self, slot: Slot, now_us: u64) -> Result<(), Fail> {
        let stall_us = self.cfg.mem_stall_us;
        match self.backend.vm_run(slot) {
            Ok(()) => {
                if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                    vm.st = St::Running;
                    // time the guest could not run does not count against a SET_MEM_MAX
                    if vm.mem_deadline_us != 0 {
                        vm.mem_deadline_us = deadline(now_us, stall_us);
                    }
                }
                Ok(())
            }
            Err(e) => Err(self.backend_failed(slot, e.0)),
        }
    }

    fn do_snapshot(&mut self, slot: Slot, s: &Snapshot) -> Result<(), Fail> {
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        match vm.st {
            St::Running | St::Paused => {}
            St::Restoring | St::Snapshotting => return Err(Fail(Status::Busy, 0)),
            other => return Err(bad_state(other)),
        }
        if vm.lazy_bg {
            // Part of the memory is still in the previous snapshot.
            return Err(Fail(Status::Busy, 0));
        }
        let running = vm.st == St::Running;
        // C5.1: the window the VMM writes the snapshot into, before anything else changes
        let need = self.backend.snap_window_chunks(slot).ok_or(Fail(Status::NotImplemented, 0))?;
        let win = if need > 0 { Some(self.snap_alloc(slot, s.snapshot_handle, need, false)?) } else { None };
        if running {
            if let Err(e) = self.backend.vm_pause(slot) {
                if let Some(w) = win {
                    self.snap_free(w);
                }
                return Err(self.backend_failed(slot, e.0));
            }
        }
        if let Some(w) = win {
            if let Err(e) = self.snap_map(w, slot, true) {
                // backend_failed stops the VM, which frees the window it was saving into
                return Err(self.backend_failed(slot, e.0));
            }
        }
        let cmd = VmmCmd::Snapshot {
            handle: s.snapshot_handle,
            parent: s.parent_handle,
            incremental: s.incremental,
            drain_ms: self.cfg.snap_drain_ms,
        };
        if let Err(e) = self.backend.vmm_command(slot, cmd) {
            return Err(self.backend_failed(slot, e.0));
        }
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        vm.st = St::Snapshotting;
        vm.want_run = s.resume_after;
        vm.last_op = Opcode::Snapshot.wire();
        vm.last_op_status = OP_IN_PROGRESS;
        vm.last_op_arg = 0;
        Ok(())
    }

    /// (1.5) `SNAPSHOT_DROP`: free every window that holds the snapshot `handle` in memory (`Ready`,
    /// bound to a VM a `RESTORE` was tried into or not, in the service VM for its file or not: a late
    /// answer of the service VM is refused by the generation). Its commitment is free at once, its
    /// chunks in [`Manager::tick`]. `E_BUSY` while a `SNAPSHOT` with the handle is under way or a
    /// `RESTORE` reads one of its windows (nothing is freed); `E_INVALID_ARG` (field
    /// `snapshot_handle`) where no window holds it: never taken, already dropped, written to its file
    /// and freed, or freed with its VM. A `RESTORE` from the snapshot's file (`Filling`) is not the
    /// snapshot in memory and is not touched.
    fn do_snapshot_drop(&mut self, handle: u64) -> Result<(), Fail> {
        let field = Field::SnapshotHandle.wire();
        let held = |w: &SnapWin| w.committed() && w.st != SnapSt::Filling && w.handle == handle;
        if !self.snaps.iter().any(held) {
            return Err(Fail(Status::InvalidArg, field));
        }
        if self.snaps.iter().any(|w| held(w) && w.st != SnapSt::Ready) {
            return Err(Fail(Status::Busy, field));
        }
        for w in 0..MAX_SNAPS {
            if self.snaps.get(w).is_some_and(held) {
                self.snap_free(w);
            }
        }
        Ok(())
    }

    fn do_restore(&mut self, slot: Slot, r: &Restore) -> Result<(), Fail> {
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        match vm.st {
            St::Created if vm.boot_mode == BootMode::Snapshot => {}
            St::Restoring | St::Snapshotting => return Err(Fail(Status::Busy, 0)),
            other => return Err(bad_state(other)),
        }
        // C5.1: the window of the snapshot goes into the new VM's cell, read-only
        let need = self.backend.snap_window_chunks(slot).ok_or(Fail(Status::NotImplemented, 0))?;
        let mut deferred = false;
        let in_memory =
            self.snaps.iter().position(|w| w.st == SnapSt::Ready && !w.bound && w.handle == r.snapshot_handle);
        if need > 0 && in_memory.is_none() && self.backend.snap_svm() {
            // R5: no window in memory: a new one, which the service VM fills from the snapshot's file;
            // the VMM gets the RESTORE when it is full (snap_file_done)
            let w = self.snap_alloc(slot, r.snapshot_handle, need, true)?;
            if let Some(win) = self.snaps.get_mut(w) {
                win.restore = Some(RestoreArgs { lazy: r.lazy, guest_mac: r.guest_mac, identity_mask: r.identity_mask });
            }
            if let Err(e) = self.snap_svm_attach(w, SnapFileOp::Restore) {
                // backend_failed stops the VM, which frees the window
                return Err(self.backend_failed(slot, e.0));
            }
            deferred = true;
        } else if need > 0 {
            let handle_bad = || Fail(Status::InvalidArg, Field::SnapshotHandle.wire());
            let w = in_memory.ok_or_else(handle_bad)?;
            if self.snaps.get(w).map_or(true, |win| win.n > need) {
                // the snapshot of a larger VM: its window does not fit this one's cell
                return Err(handle_bad());
            }
            if let Some(win) = self.snaps.get_mut(w) {
                win.st = SnapSt::Restoring;
                win.slot = slot;
                win.bound = true;
            }
            if let Err(e) = self.snap_map(w, slot, false) {
                return Err(self.backend_failed(slot, e.0));
            }
        }
        let cmd = VmmCmd::Restore {
            handle: r.snapshot_handle,
            lazy: r.lazy,
            guest_mac: r.guest_mac,
            identity_mask: r.identity_mask,
        };
        if !deferred {
            if let Err(e) = self.backend.vmm_command(slot, cmd) {
                return Err(self.backend_failed(slot, e.0));
            }
        }
        // 5.1: a lazy restore through a window, into a cell whose VMM loads RAM on first touch
        let lazy_fault = r.lazy && need > 0 && self.backend.ram_lazy(slot);
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        vm.st = St::Restoring;
        vm.want_run = false;
        vm.lazy = r.lazy;
        vm.lazy_fault = lazy_fault;
        vm.deferred = 0;
        if r.fresh() {
            // (1.4) the frame filter follows the new MAC: the clone must not be seen on the wire with
            // the original's; the IPv4 half stays as it was (SET_GUEST_ADDR arms it later)
            if r.guest_mac != [0; 6] {
                vm.guest_mac = r.guest_mac;
            }
            vm.identity_mask = r.identity_mask;
            vm.identity_applied = 0;
            vm.identity_code = 0;
            vm.identity_state = IDENTITY_IN_PROGRESS;
        }
        vm.last_op = Opcode::Restore.wire();
        vm.last_op_status = OP_IN_PROGRESS;
        vm.last_op_arg = 0;
        Ok(())
    }

    fn do_set_budget(&mut self, slot: Slot, budget: Budget) -> Result<(), Fail> {
        let cfg = self.cfg;
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        if vm.st == St::Stopped {
            return Err(bad_state(vm.st));
        }
        if vm.vcpu_target != vm.vcpu_online {
            // vCPUs on their way out still hold the old budget: wait for the SET_VCPUS to end.
            return Err(Fail(Status::Busy, 0));
        }
        let Some(each_us) = budget.per_vcpu_us(vm.vcpu_online) else {
            return Err(invalid(Field::CpuQuota));
        };
        let ppm = ppm_of(each_us, budget.period_us);
        // Re-price the vCPUs where they are; refuse if a core would go over its cap.
        let mut load = self.core_ppm;
        for c in vm.core.iter().take(usize::from(vm.vcpu_online)) {
            let Some(l) = load.get_mut(usize::from(*c)) else {
                return Err(Fail(Status::NoCpu, 0));
            };
            match l.saturating_sub(vm.vcpu_ppm).checked_add(ppm) {
                Some(sum) if sum <= cfg.core_cap_ppm || ppm <= vm.vcpu_ppm => *l = sum,
                _ => return Err(Fail(Status::NoCpu, 0)),
            }
        }
        self.core_ppm = load;
        vm.budget = budget;
        vm.vcpu_ppm = ppm;
        let (online, core) = (vm.vcpu_online, vm.core);
        for (vcpu, c) in (0..online).zip(core.iter()) {
            if let Err(e) = self.backend.vcpu_configure(slot, vcpu, u16::from(*c), each_us, budget.period_us) {
                return Err(self.backend_failed(slot, e.0));
            }
        }
        Ok(())
    }

    /// `SET_VCPUS` (1.1). Up: the new vCPUs get their budget and a core now, every vCPU's budget
    /// becomes `quota / n`, the VMM is told; the VMM's `VcpusApplied` ends it (`VCPUS_DONE`). Down:
    /// the VMM is told and the vCPUs on their way out keep their budget until the VMM reports the
    /// guest has let go of them; the cores are charged for the larger share of the staying vCPUs
    /// from now on, so that the end of the operation cannot overload a core. A VM that never ran
    /// (`Created`) has no guest to wait for: the change is complete at once. A new `SET_VCPUS`
    /// replaces one in progress.
    fn do_set_vcpus(&mut self, slot: Slot, n: u16) -> Result<(), Fail> {
        let cfg = self.cfg;
        let vm = *self.vms.get(usize::from(slot)).ok_or(GONE)?;
        let immediate = match vm.st {
            St::Created => true,
            St::Running | St::Paused => false,
            St::Restoring | St::Snapshotting => return Err(Fail(Status::Busy, 0)),
            other => return Err(bad_state(other)),
        };
        if n > vm.vcpu_possible {
            return Err(invalid(Field::VcpuOnline));
        }
        if n == vm.vcpu_target {
            // Nothing new: already there, or the same change is already under way.
            return Ok(());
        }
        let Some(each_us) = vm.budget.per_vcpu_us(n) else {
            return Err(invalid(Field::CpuQuota));
        };
        let ppm = ppm_of(each_us, vm.budget.period_us);
        // The load as it will be: this VM's charge taken off, the new one put on.
        let mut load = self.core_ppm;
        cpu_charge(&mut load, &vm, false);
        let mut core = vm.core;
        let up = n >= vm.vcpu_online;
        let (online, leave_ppm) = if up {
            (n, 0)
        } else {
            // `quota / vcpu_online` is what the leaving vCPUs hold until the end.
            let held = vm.budget.per_vcpu_us(vm.vcpu_online).map_or(0, |b| ppm_of(b, vm.budget.period_us));
            (vm.vcpu_online, held)
        };
        for v in 0..usize::from(online) {
            let charge = if v < usize::from(n) { ppm } else { leave_ppm };
            let chosen = if v < usize::from(vm.vcpu_online) {
                usize::from(*core.get(v).ok_or(Fail(Status::NoCpu, 0))?)
            } else {
                let c = least_loaded(&load, cfg.cores).ok_or(Fail(Status::NoCpu, 0))?;
                if let Some(slot_core) = core.get_mut(v) {
                    *slot_core = c as u8;
                }
                c
            };
            let l = load.get_mut(chosen).ok_or(Fail(Status::NoCpu, 0))?;
            match l.checked_add(charge) {
                Some(sum) if sum <= cfg.core_cap_ppm => *l = sum,
                _ => return Err(Fail(Status::NoCpu, 0)),
            }
        }

        // ---- commit: the accounting first; a backend failure stops the VM, and DESTROY gives back
        // exactly what is charged here ----
        self.core_ppm = load;
        if let Some(v) = self.vms.get_mut(usize::from(slot)) {
            v.core = core;
            v.vcpu_online = online;
            v.vcpu_target = n;
            v.vcpu_ppm = ppm;
            v.leave_ppm = leave_ppm;
            // also for an immediate down until it is over: a backend failure on the way leaves
            // the VM stopped with vCPUs on their way out, which DESTROY settles
            v.vcpu_pending = !immediate || !up;
        }
        if up {
            // Smaller shares for everybody first, then the newcomers: never above the quota.
            for (vcpu, c) in (0..n).zip(core.iter()) {
                if let Err(e) = self.backend.vcpu_configure(slot, vcpu, u16::from(*c), each_us, vm.budget.period_us) {
                    return Err(self.backend_failed(slot, e.0));
                }
            }
        }
        if let Err(e) = self.backend.vmm_command(slot, VmmCmd::SetVcpus { online: n }) {
            return Err(self.backend_failed(slot, e.0));
        }
        if immediate {
            if !up {
                self.vcpus_down_done(slot)?;
            } else {
                self.raise(slot, EventKind::VcpusDone, 0, u64::from(n));
            }
        }
        Ok(())
    }

    /// The end of a `SET_VCPUS` down: the vCPUs above the target lose their budget, the staying
    /// ones get their larger share, the leaving ones' charge is given back.
    fn vcpus_down_done(&mut self, slot: Slot) -> Result<(), Fail> {
        let vm = *self.vms.get(usize::from(slot)).ok_or(GONE)?;
        for (c, _) in vm.core.iter().zip(0..vm.vcpu_online).skip(usize::from(vm.vcpu_target)) {
            if let Some(l) = self.core_ppm.get_mut(usize::from(*c)) {
                *l = l.saturating_sub(vm.leave_ppm);
            }
        }
        if let Some(v) = self.vms.get_mut(usize::from(slot)) {
            v.vcpu_online = v.vcpu_target;
            v.leave_ppm = 0;
            v.vcpu_pending = false;
        }
        // Take first, give afterwards: the VM is never above its quota on the way.
        for vcpu in vm.vcpu_target..vm.vcpu_online {
            if let Err(e) = self.backend.vcpu_park(slot, vcpu) {
                return Err(self.backend_failed(slot, e.0));
            }
        }
        let each_us = vm.budget.per_vcpu_us(vm.vcpu_target).unwrap_or(0);
        for (vcpu, c) in (0..vm.vcpu_target).zip(vm.core.iter()) {
            if let Err(e) = self.backend.vcpu_configure(slot, vcpu, u16::from(*c), each_us, vm.budget.period_us) {
                return Err(self.backend_failed(slot, e.0));
            }
        }
        self.raise(slot, EventKind::VcpusDone, 0, u64::from(vm.vcpu_target));
        Ok(())
    }

    /// `SET_MEM_MAX` (1.1). Up: the ceiling rises at once, within the commit limit and only if
    /// the pool has the chunks right now (a check, not a reservation: the pool is shared and
    /// overcommitted). Down: the ceiling falls at once to `max(target, RAM held)` and follows the
    /// guest down as it gives chunks back. A failure changes nothing and stops the VM.
    ///
    /// When it is over (`MEM_DONE`): on a first-touch backend, when the ceiling equals the target;
    /// on a plugging one ([`Backend::mem_plug`]), when the RAM held equals the target — or when the
    /// change is given up where it stands ([`Manager::tick`], [`Manager::vmm_mem_request`]). A new
    /// `SET_MEM_MAX` replaces one under way.
    fn do_set_mem_max(&mut self, slot: Slot, now_us: u64, bytes: u64) -> Result<(), Fail> {
        let cfg = self.cfg;
        let vm = *self.vms.get(usize::from(slot)).ok_or(GONE)?;
        match vm.st {
            St::Created | St::Running | St::Paused => {}
            St::Restoring | St::Snapshotting => return Err(Fail(Status::Busy, 0)),
            other => return Err(bad_state(other)),
        }
        let new = chunks_of(bytes);
        if new == 0 || new > vm.mem_possible || new < vm.mem_floor {
            return Err(invalid(Field::MemMax));
        }
        if new == vm.mem_target {
            return Ok(());
        }
        let ceiling = new.max(vm.ram);
        let grow = u64::from(ceiling.saturating_sub(vm.mem_max));
        if grow > 0 {
            if self.committed.saturating_add(grow) > cfg.commit_limit_chunks {
                return Err(Fail(Status::Overcommit, 0));
            }
            if grow > u64::from(self.pool.free()) {
                self.pool_event(POOL_EXHAUSTED);
                return Err(Fail(Status::NoMemory, 0));
            }
        }
        if let Err(e) = self.backend.vmm_command(slot, VmmCmd::SetMemMax { chunks: new }) {
            // nothing has been changed yet: the accounting stays as it was
            return Err(self.backend_failed(slot, e.0));
        }
        self.committed = self.committed - u64::from(vm.mem_max) + u64::from(ceiling);
        let plug = self.backend.mem_plug();
        let mut waits = self.mem_waits;
        if let Some(v) = self.vms.get_mut(usize::from(slot)) {
            v.mem_target = new;
            v.mem_max = ceiling;
            // an untouched balloon target follows the ceiling; one set lower stays (below it)
            v.balloon = if vm.balloon >= vm.mem_max { ceiling } else { vm.balloon.min(ceiling) };
            if plug && v.ram != new {
                if v.mem_deadline_us == 0 {
                    waits += 1;
                }
                v.mem_deadline_us = deadline(now_us, cfg.mem_stall_us);
            } else if v.mem_deadline_us != 0 {
                v.mem_deadline_us = 0;
                waits -= 1;
            }
        }
        self.mem_waits = waits;
        let done = if plug { vm.ram == new } else { ceiling == new };
        if done {
            self.raise(slot, EventKind::MemDone, MEM_DONE_OK, bytes_of(u64::from(new)));
        }
        Ok(())
    }

    /// A `SET_MEM_MAX` under way on a plugging backend: done if the RAM held is the target now.
    fn mem_settle(&mut self, slot: Slot) {
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        if vm.mem_deadline_us == 0 || vm.ram != vm.mem_target || vm.mem_max != vm.mem_target {
            return;
        }
        vm.mem_deadline_us = 0;
        self.mem_waits = self.mem_waits.saturating_sub(1);
        let bytes = bytes_of(u64::from(vm.mem_target));
        self.raise(slot, EventKind::MemDone, MEM_DONE_OK, bytes);
    }

    /// Give a `SET_MEM_MAX` under way up where it stands: the target and the ceiling become the
    /// RAM the VM holds (never below its floor), the commitment follows, the VMM is told to stop
    /// asking the guest for more or less, `MEM_DONE` with `code`. A VMM that cannot be told is a
    /// backend failure (the VM is stopped).
    fn mem_give_up(&mut self, slot: Slot, code: u16) {
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        if vm.mem_deadline_us == 0 {
            return;
        }
        vm.mem_deadline_us = 0;
        self.mem_waits = self.mem_waits.saturating_sub(1);
        // ram <= mem_max and floor <= target <= mem_max: never above the ceiling
        let to = vm.ram.max(vm.mem_floor).max(1).min(vm.mem_max);
        self.committed = self.committed.saturating_sub(u64::from(vm.mem_max - to));
        vm.balloon = if vm.balloon >= vm.mem_max { to } else { vm.balloon.min(to) };
        vm.mem_max = to;
        vm.mem_target = to;
        if let Err(e) = self.backend.vmm_command(slot, VmmCmd::SetMemMax { chunks: to }) {
            let _ = self.backend_failed(slot, e.0);
            return;
        }
        self.raise(slot, EventKind::MemDone, code, bytes_of(u64::from(to)));
    }

    fn do_balloon(&mut self, slot: Slot, target_bytes: u64) -> Result<(), Fail> {
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        if vm.st == St::Stopped {
            return Err(bad_state(vm.st));
        }
        let chunks = chunks_of(target_bytes);
        if chunks == 0 || chunks > vm.mem_max {
            return Err(invalid(Field::BalloonTarget));
        }
        if let Err(e) = self.backend.vmm_command(slot, VmmCmd::BalloonTarget { chunks }) {
            return Err(self.backend_failed(slot, e.0));
        }
        if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
            vm.balloon = chunks;
        }
        Ok(())
    }

    /// `POWER` (1.3): pass the button to the VMM and do not wait. The answer is the guest's own
    /// power-off or reset (`POWER_DONE` with its stop reason), the VMM's word that it could not
    /// deliver (`POWER_DONE` 0), or, with a grace period, the manager stopping the VM when the grace
    /// runs out ([`Manager::tick`], stop reason `POWER_FORCED`). A new `POWER` replaces one under way:
    /// the button is pressed again and the grace starts anew.
    fn do_power(&mut self, slot: Slot, now_us: u64, action: PowerAction, grace_ms: u32) -> Result<(), Fail> {
        let vm = self.vms.get(usize::from(slot)).ok_or(GONE)?;
        match vm.st {
            // a paused guest sees the button when it runs again; the grace counts meanwhile
            St::Running | St::Paused => {}
            St::Restoring | St::Snapshotting => return Err(Fail(Status::Busy, 0)),
            other => return Err(bad_state(other)),
        }
        if let Err(e) = self.backend.vmm_command(slot, VmmCmd::Power { action }) {
            return Err(self.backend_failed(slot, e.0));
        }
        let mut waits = self.power_waits;
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        if vm.power_deadline_us != 0 {
            waits -= 1;
        }
        vm.power = Some(action);
        vm.power_since_us = now_us;
        vm.power_deadline_us = if grace_ms == 0 {
            0
        } else {
            waits += 1;
            deadline(now_us, u64::from(grace_ms) * 1_000)
        };
        self.power_waits = waits;
        Ok(())
    }

    /// `SET_GUEST_ADDR` (1.3): the VMM's frame filter holds these addresses from now on. Any live
    /// state but `Stopped`: the filter does not depend on what the vCPUs do, so a wake from a golden
    /// snapshot can arm it right after `RESTORE`, before or after `RESUME`.
    fn do_set_guest_addr(&mut self, slot: Slot, mac: [u8; 6], ip4: [u8; 4]) -> Result<(), Fail> {
        let vm = self.vms.get(usize::from(slot)).ok_or(GONE)?;
        if vm.st == St::Stopped {
            return Err(bad_state(vm.st));
        }
        if let Err(e) = self.backend.vmm_command(slot, VmmCmd::SetGuestAddr { mac, ip4 }) {
            return Err(self.backend_failed(slot, e.0));
        }
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(GONE)?;
        vm.guest_mac = mac;
        vm.guest_ip4 = ip4;
        Ok(())
    }

    fn do_list(&mut self, cursor: u32, rsp: &mut Response) -> Result<(), Fail> {
        let start = cursor as usize;
        if start > MAX_VMS {
            return Err(invalid(Field::Cursor));
        }
        let mut page = ListPage::EMPTY;
        let mut next = MAX_VMS;
        for (at, vm) in self.vms.iter().enumerate().skip(start) {
            let Some(state) = vm.st.wire() else {
                continue;
            };
            let entry = ListEntry {
                vm_id: vm.id,
                incarnation: vm.incarnation,
                state,
                stop_reason: vm.stop_reason,
                vcpu_online: vm.vcpu_online,
            };
            if !page.push(entry) {
                next = at;
                break;
            }
        }
        rsp.more = next < MAX_VMS;
        page.next_cursor = if rsp.more { next as u32 } else { 0 };
        rsp.body = Body::List(page);
        Ok(())
    }

    fn do_event(&mut self, rsp: &mut Response) {
        let mut page = EventPage::EMPTY;
        if self.pool_ev.pending {
            page.push(EventRecord {
                vm_id: 0,
                incarnation: 0,
                kind: EventKind::PoolLow,
                code: self.pool_ev.code,
                count: self.pool_ev.count,
                arg: self.pool_ev.arg,
            });
            self.pool_ev.pending = false;
            self.pool_ev.count = 0;
            self.ev_total = self.ev_total.saturating_sub(1);
        }
        // Round-robin over the table, so that one noisy VM cannot starve the events of the others.
        let mut at = self.ev_cursor % MAX_VMS;
        for _ in 0..MAX_VMS {
            if !page.has_room() || self.ev_total == 0 {
                break;
            }
            if let Some(vm) = self.vms.get_mut(at) {
                while vm.ev_mask != 0 && page.has_room() {
                    let i = vm.ev_mask.trailing_zeros() as usize;
                    vm.ev_mask &= !(1u16 << i);
                    self.ev_total = self.ev_total.saturating_sub(1);
                    let (Some(kind), Some(code), Some(count), Some(arg)) =
                        (VM_EVENTS.get(i), vm.ev_code.get(i), vm.ev_count.get(i), vm.ev_arg.get(i))
                    else {
                        continue;
                    };
                    page.push(EventRecord {
                        vm_id: vm.id,
                        incarnation: vm.incarnation,
                        kind: *kind,
                        code: *code,
                        count: *count,
                        arg: *arg,
                    });
                }
                if vm.ev_mask != 0 {
                    break; // page full: this VM goes first next time
                }
            }
            at = (at + 1) % MAX_VMS;
        }
        self.ev_cursor = at;
        // `MORE` only together with a full page: a client that polls "while MORE" always makes
        // progress and can never be made to spin on empty answers.
        rsp.more = self.ev_total > 0 && !page.has_room();
        rsp.body = Body::Events(page);
    }

    fn vm_stats(&mut self, slot: Slot) -> Option<VmStats> {
        let vm = self.vms.get(usize::from(slot))?;
        let state = vm.st.wire()?;
        Some(VmStats {
            state,
            stop_reason: vm.stop_reason,
            last_op: vm.last_op,
            last_op_status: vm.last_op_status,
            vcpu_online: vm.vcpu_online,
            vcpu_possible: vm.vcpu_possible,
            tenant: vm.tenant,
            mem_ram_bytes: bytes_of(u64::from(vm.ram)),
            mem_meta_bytes: bytes_of(u64::from(vm.meta)),
            mem_max_bytes: bytes_of(u64::from(vm.mem_max)),
            mem_possible_bytes: bytes_of(u64::from(vm.mem_possible)),
            balloon_target_bytes: bytes_of(u64::from(vm.balloon)),
            cpu_consumed_us: self.backend.cpu_consumed_us(slot),
            cpu_throttled: vm.throttled,
            budget: vm.budget,
            // 5.1 step 3: of a RESTORE, the RAM chunks still in the snapshot (deferred: the guest
            // does not see them yet); 0 for an eager one and once RESTORE_COMPLETE has come
            last_op_arg: if vm.last_op == Opcode::Restore.wire() { u64::from(vm.deferred) } else { vm.last_op_arg },
            vcpu_target: vm.vcpu_target,
            mem_target_bytes: bytes_of(u64::from(vm.mem_target)),
            pci_dev: vm.pci_dev,
            iommu_faults: vm.iommu_faults,
            console_ring: vm.console_ring,
            power_pending: vm.power,
            cpu_profile: vm.cpu_profile,
            guest_mac: vm.guest_mac,
            guest_ip4: vm.guest_ip4,
            stop_arg: vm.stop_arg,
            identity_mask: vm.identity_mask,
            identity_applied: vm.identity_applied,
            identity_code: vm.identity_code,
            identity_state: vm.identity_state,
        })
    }

    fn node_stats(&self) -> NodeStats {
        NodeStats {
            slots_total: MAX_VMS as u32,
            vms_live: self.live,
            vms_destroying: self.destroying,
            vms_quarantined: self.quarantined,
            cores: u32::from(self.cfg.cores),
            pool_total_bytes: bytes_of(u64::from(self.pool.total())),
            pool_free_bytes: bytes_of(u64::from(self.pool.free())),
            committed_bytes: bytes_of(self.committed),
            commit_limit_bytes: bytes_of(self.cfg.commit_limit_chunks),
            cpu_committed_ppm: self.core_ppm.iter().map(|l| u64::from(*l)).sum(),
            rate_limited: self.rate_limited,
            events_coalesced: self.coalesced,
            creates_total: self.creates,
            iommu_events: self.iommu_events,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Events
    // -----------------------------------------------------------------------------------------

    /// Record an event for a VM. Events are sticky bits, one per (VM, kind): a repeat merges into
    /// the pending one, so the queue is bounded and nothing the service VM does (or fails to do)
    /// can make it grow or make the manager wait.
    fn raise(&mut self, slot: Slot, kind: EventKind, code: u16, arg: u64) {
        let Some(i) = event_index(kind) else {
            return;
        };
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        let (Some(c), Some(n), Some(a)) = (vm.ev_code.get_mut(i), vm.ev_count.get_mut(i), vm.ev_arg.get_mut(i))
        else {
            return;
        };
        *c = code;
        *a = arg;
        let bit = 1u16 << i;
        if vm.ev_mask & bit == 0 {
            vm.ev_mask |= bit;
            *n = 1;
            self.event_added();
        } else {
            *n = n.saturating_add(1);
            self.coalesced = self.coalesced.saturating_add(1);
        }
    }

    /// Read what the IOMMU logged since the last tick (bounded per tick) and charge it to the VM that
    /// holds the device: its `iommu_faults` and, while it is live, an `IOMMU_FAULT` event. A record
    /// for a device of a destroyed VM, or of no VM, only counts in the node's `iommu_events`.
    fn drain_iommu_log(&mut self) {
        for _ in 0..64 {
            let Some(e) = self.backend.iommu_event() else {
                return;
            };
            self.iommu_events = self.iommu_events.saturating_add(1);
            let dev = PCI_DEV_PRESENT | u32::from(e.bdf);
            let Some(at) = self.vms.iter().position(|vm| vm.st != St::Free && vm.pci_dev == dev) else {
                continue;
            };
            let Some(vm) = self.vms.get_mut(at) else {
                continue;
            };
            vm.iommu_faults = vm.iommu_faults.saturating_add(1);
            if vm.st.live() {
                if let Ok(slot) = Slot::try_from(at) {
                    let arg = (u64::from(e.bdf) << 48) | (e.addr & 0xFFFF_FFFF_FFFF);
                    self.raise(slot, EventKind::IommuFault, e.kind, arg);
                }
            }
        }
    }

    fn pool_event(&mut self, code: u16) {
        self.pool_ev.arg = bytes_of(u64::from(self.pool.free()));
        if self.pool_ev.pending {
            self.pool_ev.code = self.pool_ev.code.max(code);
            self.pool_ev.count = self.pool_ev.count.saturating_add(1);
            self.coalesced = self.coalesced.saturating_add(1);
        } else {
            self.pool_ev.pending = true;
            self.pool_ev.code = code;
            self.pool_ev.count = 1;
            self.event_added();
        }
    }

    /// The doorbell rings on the edge "nothing pending -> something pending" only: the service VM
    /// cannot be flooded with notifications either.
    fn event_added(&mut self) {
        let was = self.ev_total;
        self.ev_total = was.saturating_add(1);
        if was == 0 {
            self.backend.signal_events();
        }
    }

    /// Low-watermark detection with hysteresis.
    // -----------------------------------------------------------------------------------------
    // C5.1 snapshot windows (docs/C5_CELL_SNAPSHOT_DESIGN.md §2.1)
    // -----------------------------------------------------------------------------------------

    /// A window of `need` chunks for a `SNAPSHOT` of `slot` with this handle, committed and
    /// allocated (not mapped yet). An unbound window with the same handle is replaced.
    /// `fill` (R5): for a `RESTORE` of `slot` from the snapshot's file instead: `Filling`, bound to
    /// the VM, whatever other windows have the handle.
    /// Where a service VM takes snapshot files, a window whose slot there its guest still holds is
    /// not taken; if every free one is, `E_RING_BUSY`.
    fn snap_alloc(&mut self, slot: Slot, handle: u64, need: u32, fill: bool) -> Result<usize, Fail> {
        let same = |w: &SnapWin| w.committed() && w.st != SnapSt::Filling && w.handle == handle;
        // a fork's window shares its handle with no snapshot (and other forks' windows)
        if let Some(old) = self.snaps.iter().position(same).filter(|_| !fill && handle != FORK_HANDLE) {
            match self.snaps.get(old) {
                Some(w) if w.st == SnapSt::Ready && !w.bound => self.snap_free(old),
                _ => return Err(Fail(Status::Busy, Field::SnapshotHandle.wire())),
            }
        }
        let svm = self.backend.snap_svm();
        let free = |(i, w): &(usize, &SnapWin)| w.st == SnapSt::Free && !(svm && self.backend.snap_svm_held(*i as u32));
        let w = match self.snaps.iter().enumerate().find(free) {
            Some((w, _)) => w,
            None if self.snaps.iter().any(|w| w.st == SnapSt::Free) => return Err(Fail(Status::RingBusy, 0)),
            None => return Err(Fail(Status::NoMemory, 0)),
        };
        if self.committed.saturating_add(u64::from(need)) > self.cfg.commit_limit_chunks {
            return Err(Fail(Status::Overcommit, 0));
        }
        if self.pool.free() < need {
            self.pool_event(POOL_EXHAUSTED);
            return Err(Fail(Status::NoMemory, 0));
        }
        self.committed += u64::from(need);
        if let Some(win) = self.snaps.get_mut(w) {
            let st = if fill { SnapSt::Filling } else { SnapSt::Saving };
            *win = SnapWin { st, handle, slot, bound: fill, file: fill, ..SnapWin::FREE };
        }
        for _ in 0..need {
            let Some(chunk) = self.pool.alloc(snap_owner(w), false) else {
                self.snap_free(w);
                return Err(Fail(Status::NoMemory, 0));
            };
            if let Some(win) = self.snaps.get_mut(w) {
                win.n += 1;
            }
            if let Err(e) = self.backend.snap_chunk_init(chunk) {
                self.snap_free(w);
                return Err(Fail(Status::Backend, e.0));
            }
        }
        self.pool_watermark();
        Ok(w)
    }

    /// Map window `w` into the VM's VMM cell, chunk by chunk in pool order.
    fn snap_map(&mut self, w: usize, slot: Slot, write: bool) -> Result<(), crate::BackendError> {
        let owner = snap_owner(w);
        let handle = self.snaps.get(w).map_or(0, |win| win.handle);
        let (mut from, mut index) = (0, 0);
        while let Scan::Found(chunk) = self.pool.next_owned(owner, from, u32::MAX) {
            self.backend.snap_window_map(slot, index, chunk, write, handle)?;
            index += 1;
            from = chunk + 1;
        }
        Ok(())
    }

    /// Take window `w` out of whatever cell has it mapped.
    fn snap_unmap(&mut self, w: usize) {
        let owner = snap_owner(w);
        let mut from = 0;
        while let Scan::Found(chunk) = self.pool.next_owned(owner, from, u32::MAX) {
            let _ = self.backend.snap_window_unmap(chunk);
            from = chunk + 1;
        }
    }

    /// Free window `w`: its commitment at once, its chunks in [`Manager::tick`] (the revoke also
    /// takes every mapping of them away).
    fn snap_free(&mut self, w: usize) {
        if !self.snaps.get(w).is_some_and(SnapWin::committed) {
            return;
        }
        self.snap_svm_detach(w);
        let Some(win) = self.snaps.get_mut(w) else {
            return;
        };
        self.committed = self.committed.saturating_sub(u64::from(win.n));
        win.st = SnapSt::Dying;
        win.bound = false;
        win.cursor = 0;
        win.restore = None;
        win.fork = None;
        self.snaps_dying += 1;
    }

    /// R5: window `w` goes into the service VM's slot `w` (every chunk, then the header), for `op`.
    /// On an error the caller frees or keeps the window; what was mapped is undone by
    /// [`Manager::snap_svm_detach`] (from `snap_free` too).
    fn snap_svm_attach(&mut self, w: usize, op: SnapFileOp) -> Result<(), crate::BackendError> {
        let owner = snap_owner(w);
        let Some(win) = self.snaps.get_mut(w) else {
            return Err(crate::BackendError(0));
        };
        win.svm = Some(op);
        let (handle, slot, n) = (win.handle, win.slot, win.n);
        let (mut from, mut index) = (0, 0);
        while let Scan::Found(chunk) = self.pool.next_owned(owner, from, u32::MAX) {
            self.backend.snap_svm_map(w as u32, index, chunk, op == SnapFileOp::Restore)?;
            index += 1;
            from = chunk + 1;
        }
        self.snap_gen = self.snap_gen % SNAP_GEN_MAX + 1;
        let gen = self.snap_gen;
        let (vm_id, incarnation) = self.vms.get(usize::from(slot)).map_or((0, 0), |vm| (vm.id, vm.incarnation));
        if let Some(win) = self.snaps.get_mut(w) {
            win.gen = gen;
        }
        let board = SnapBoard { op, handle, chunks: n, vm_id, incarnation, slot, gen };
        self.backend.snap_svm_board(w as u32, Some(board));
        Ok(())
    }

    /// R5: window `w` leaves the service VM (the header first, then the chunks). Idempotent.
    fn snap_svm_detach(&mut self, w: usize) {
        let Some(win) = self.snaps.get_mut(w) else {
            return;
        };
        if win.svm.take().is_none() {
            return;
        }
        win.gen = 0;
        self.backend.snap_svm_board(w as u32, None);
        let owner = snap_owner(w);
        let (mut from, mut index) = (0, 0);
        while let Scan::Found(chunk) = self.pool.next_owned(owner, from, u32::MAX) {
            self.backend.snap_svm_unmap(w as u32, index, chunk);
            index += 1;
            from = chunk + 1;
        }
    }

    /// R5: the service VM is done with window `w` of generation `gen` (`SnapBoard::gen`): the
    /// pair's file is written (`Save`), or the window is filled from it (`Restore`); `ok` = false:
    /// it could not. Either way the window leaves the service VM. A written window is freed (the
    /// snapshot lives in its file now; one a `RESTORE` holds is freed with its VM); one not written
    /// stays in memory. A filled window goes into the VM's cell and its `RESTORE` goes on; one not
    /// filled is freed and the VM stops (`RESTORE_FAILED`). An answer for another generation, or
    /// for a window not in the service VM, is refused and changes nothing.
    pub fn snap_file_done(&mut self, w: u32, gen: u32, ok: bool) -> Result<(), VmmDeny> {
        let w = w as usize;
        let win = self.snaps.get(w).copied().ok_or(VmmDeny::BadState)?;
        if win.svm.is_none() || win.gen != gen || gen == 0 {
            return Err(VmmDeny::BadState);
        }
        self.snap_svm_detach(w);
        match win.st {
            SnapSt::Filling => {
                let slot = win.slot;
                if !ok {
                    self.snap_free(w);
                    self.stop_vm(slot, StopReason::RestoreFailed);
                    return Ok(());
                }
                if let Some(win) = self.snaps.get_mut(w) {
                    win.st = SnapSt::Restoring;
                    win.restore = None;
                }
                let r = win.restore.unwrap_or(RestoreArgs { lazy: false, guest_mac: [0; 6], identity_mask: 0 });
                let cmd = VmmCmd::Restore {
                    handle: win.handle,
                    lazy: r.lazy,
                    guest_mac: r.guest_mac,
                    identity_mask: r.identity_mask,
                };
                if let Err(e) = self.snap_map(w, slot, false) {
                    let _ = self.backend_failed(slot, e.0);
                    return Err(VmmDeny::Backend);
                }
                if let Err(e) = self.backend.vmm_command(slot, cmd) {
                    let _ = self.backend_failed(slot, e.0);
                    return Err(VmmDeny::Backend);
                }
                Ok(())
            }
            _ if ok && !win.bound => {
                self.snap_free(w);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The RESTORE into `slot` is over (either way): its window leaves the cell and stays bound to
    /// the VM. R5: one filled from the snapshot's file is freed instead: the snapshot lives in the
    /// file, the pool gets the chunks back. Called when the VMM has loaded every page: at
    /// `RESTORED` of an eager restore, at `RESTORE_COMPLETE` of one that deferred RAM (5.1).
    fn snap_restored(&mut self, slot: Slot) {
        if let Some(w) = self.snaps.iter().position(|w| w.st == SnapSt::Restoring && w.slot == slot) {
            self.snap_unmap(w);
            // a fork's state window is of no use to anybody once the child has its state
            let once = self.snaps.get(w).is_some_and(|win| win.file || win.fork.is_some());
            if let Some(win) = self.snaps.get_mut(w) {
                win.st = SnapSt::Ready;
            }
            if once {
                self.snap_free(w);
            }
        }
    }

    /// The VM in `slot` stops (`destroyed`: and goes away). A window it was saving into is freed;
    /// one it was restoring from is unmapped and stays bound; on destroy the bound ones are freed.
    fn snap_vm_gone(&mut self, slot: Slot, destroyed: bool) {
        for w in 0..MAX_SNAPS {
            let Some(win) = self.snaps.get(w).copied() else {
                break;
            };
            if win.slot != slot || !win.committed() {
                continue;
            }
            match win.st {
                SnapSt::Saving => {
                    self.snap_unmap(w);
                    self.snap_free(w);
                    // step 5: the source of a fork stops while saving: the child never gets a state
                    if let Some(link) = win.fork {
                        self.fork_child_failed(link);
                    }
                }
                SnapSt::Restoring | SnapSt::Ready if win.fork.is_some() => {
                    self.snap_unmap(w);
                    self.snap_free(w);
                }
                // R5: the service VM was filling it for this VM
                SnapSt::Filling => self.snap_free(w),
                SnapSt::Restoring => {
                    self.snap_unmap(w);
                    if let Some(win) = self.snaps.get_mut(w) {
                        win.st = SnapSt::Ready;
                    }
                    if destroyed {
                        self.snap_free(w);
                    }
                }
                SnapSt::Ready if win.bound && destroyed => self.snap_free(w),
                _ => {}
            }
        }
    }

    /// Give the chunks of dying windows back, within the tick's budget.
    fn snap_reclaim(&mut self, revokes: &mut u32, scan: &mut u32) {
        for w in 0..MAX_SNAPS {
            let owner = snap_owner(w);
            loop {
                let Some(win) = self.snaps.get_mut(w) else {
                    return;
                };
                if win.st != SnapSt::Dying {
                    break;
                }
                if win.n == 0 {
                    *win = SnapWin::FREE;
                    self.snaps_dying = self.snaps_dying.saturating_sub(1);
                    break;
                }
                if *revokes == 0 || *scan == 0 {
                    return;
                }
                let chunk = match self.pool.next_owned(owner, win.cursor, *scan) {
                    Scan::Budget(next) => {
                        win.cursor = next;
                        *scan = 0;
                        return;
                    }
                    Scan::Found(chunk) => chunk,
                    Scan::End => {
                        // the count says there is more: held back for good
                        win.st = SnapSt::Lost;
                        self.snaps_dying = self.snaps_dying.saturating_sub(1);
                        break;
                    }
                };
                *scan = scan.saturating_sub(chunk.saturating_sub(win.cursor).saturating_add(1));
                win.cursor = chunk.saturating_add(1);
                if self.backend.chunk_revoke(owner, chunk).is_ok() && self.pool.release(chunk, owner) {
                    *revokes -= 1;
                    if let Some(win) = self.snaps.get_mut(w) {
                        win.n -= 1;
                    }
                } else if let Some(win) = self.snaps.get_mut(w) {
                    win.st = SnapSt::Lost;
                    self.snaps_dying = self.snaps_dying.saturating_sub(1);
                    break;
                }
            }
        }
    }

    /// C5.1: snapshot windows held (not `Free`), and their chunks.
    pub fn snap_windows(&self) -> (u32, u32) {
        let held = self.snaps.iter().filter(|w| w.st != SnapSt::Free);
        (held.clone().count() as u32, held.map(|w| w.n).sum())
    }

    fn pool_watermark(&mut self) {
        let free = self.pool.free();
        if free >= self.cfg.pool_high_chunks {
            self.pool_armed = true;
        }
        if free < self.cfg.pool_low_chunks && self.pool_armed {
            self.pool_armed = false;
            self.pool_event(POOL_LOW);
        }
    }

    // -----------------------------------------------------------------------------------------
    // The VM's own VMM cell
    // -----------------------------------------------------------------------------------------

    /// Charge one request to the VM's bucket. A VMM that keeps asking after it has been refused
    /// `vmm_kill_strikes` times in a row is stopped: it can only hurt its own VM.
    fn vmm_charge(&mut self, slot: Slot, now_us: u64) -> Result<(), VmmDeny> {
        self.clock(now_us);
        let cfg = self.cfg;
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(VmmDeny::BadState)?;
        if !vm.st.live() || vm.st == St::Stopped {
            return Err(VmmDeny::BadState);
        }
        if vm.bucket.take(now_us, cfg.vmm_rate_per_s, cfg.vmm_burst) {
            return Ok(());
        }
        self.rate_limited = self.rate_limited.saturating_add(1);
        if vm.bucket.strikes() >= cfg.vmm_kill_strikes {
            self.stop_vm(slot, StopReason::Flood);
        }
        Err(VmmDeny::RateLimited)
    }

    /// The guest touched guest-physical chunk `gpa_chunk` for the first time: back it with a
    /// chunk from the pool, within the VM's ceiling.
    pub fn vmm_mem_request(&mut self, slot: Slot, now_us: u64, gpa_chunk: u32) -> Result<(), VmmDeny> {
        self.vmm_charge(slot, now_us)?;
        let vm = self.vms.get(usize::from(slot)).ok_or(VmmDeny::BadState)?;
        if gpa_chunk >= vm.mem_possible {
            return Err(VmmDeny::Range);
        }
        if vm.ram >= vm.mem_max {
            return Err(VmmDeny::Ceiling);
        }
        // step 5: a fork's child gets the source's RAM, shared, from the manager; nothing else
        if vm.st == St::Restoring && vm.last_op == Opcode::Fork.wire() {
            return Err(VmmDeny::BadState);
        }
        if self.backend.ram_lookup(slot, gpa_chunk).is_some() {
            return Err(VmmDeny::Mapping);
        }
        // 5.1: RAM of a VM being restored lazily is the VMM's to fill before the guest sees it
        let defer = vm.st == St::Restoring && vm.lazy_fault;
        let Some(chunk) = self.pool.alloc(slot, false) else {
            self.pool_event(POOL_EXHAUSTED);
            // a SET_MEM_MAX up cannot be finished now: it ends where it stands
            self.mem_give_up(slot, MEM_DONE_NO_MEMORY);
            return Err(VmmDeny::NoMemory);
        };
        let stall_us = self.cfg.mem_stall_us;
        if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
            vm.ram += 1;
            vm.owned += 1;
            if vm.mem_deadline_us != 0 {
                vm.mem_deadline_us = deadline(now_us, stall_us);
            }
        }
        let mapped = if defer {
            self.backend.ram_map_deferred(slot, gpa_chunk, chunk)
        } else {
            self.backend.ram_map(slot, gpa_chunk, chunk)
        };
        if mapped.is_err() {
            // The chunk stays with the VM (it may be half-mapped) and comes back at DESTROY.
            self.stop_vm(slot, StopReason::Backend);
            return Err(VmmDeny::Backend);
        }
        if defer {
            if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                vm.deferred += 1;
            }
        }
        self.mem_settle(slot);
        self.pool_watermark();
        Ok(())
    }

    /// The guest gave guest-physical chunk `gpa_chunk` back (balloon, free page reporting).
    pub fn vmm_mem_release(&mut self, slot: Slot, now_us: u64, gpa_chunk: u32) -> Result<(), VmmDeny> {
        self.vmm_charge(slot, now_us)?;
        let Some(chunk) = self.backend.ram_lookup(slot, gpa_chunk) else {
            return Err(VmmDeny::Mapping);
        };
        if self.pool.shared_refs(chunk).is_some() {
            return self.release_shared(slot, now_us, gpa_chunk, chunk);
        }
        // Do not take the backend's word for it: the chunk must be a RAM chunk of this very VM.
        if self.pool.owner_of(chunk) != Some((slot, false)) {
            self.stop_vm(slot, StopReason::Backend);
            return Err(VmmDeny::Backend);
        }
        let deferred = self.backend.ram_deferred(slot, gpa_chunk);
        if self.backend.chunk_revoke(slot, chunk).is_err() {
            // Not revoked: the chunk must not be reused. It stays with the VM.
            self.stop_vm(slot, StopReason::Backend);
            return Err(VmmDeny::Backend);
        }
        let stall_us = self.cfg.mem_stall_us;
        if self.pool.release(chunk, slot) {
            if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                vm.ram = vm.ram.saturating_sub(1);
                vm.owned = vm.owned.saturating_sub(1);
                if deferred {
                    // 5.1: it never reached the guest and never will
                    vm.deferred = vm.deferred.saturating_sub(1);
                }
                if vm.mem_deadline_us != 0 {
                    vm.mem_deadline_us = deadline(now_us, stall_us);
                }
            }
        }
        self.mem_follow_down(slot);
        self.pool_watermark();
        Ok(())
    }

    /// `MEM_RELEASE` of a chunk the VM shares (F1): its reference goes; the last one revokes it.
    fn release_shared(&mut self, slot: Slot, now_us: u64, gpa_chunk: u32, chunk: Chunk) -> Result<(), VmmDeny> {
        let holds = self.vms.get(usize::from(slot)).is_some_and(|vm| vm.shared > 0);
        if !holds || self.pool.shared_refs(chunk) == Some(0) || self.backend.ram_unshare(slot, gpa_chunk).is_err() {
            self.stop_vm(slot, StopReason::Backend);
            return Err(VmmDeny::Backend);
        }
        let left = self.pool.share_drop(chunk);
        let stall_us = self.cfg.mem_stall_us;
        if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
            vm.ram = vm.ram.saturating_sub(1);
            vm.shared = vm.shared.saturating_sub(1);
            if vm.mem_deadline_us != 0 {
                vm.mem_deadline_us = deadline(now_us, stall_us);
            }
        }
        // a chunk nobody holds that could not be revoked stays shared with nobody: never handed out
        if left == Some(0) && self.backend.chunk_revoke(slot, chunk).is_ok() {
            let _ = self.pool.release_shared(chunk);
        }
        self.mem_follow_down(slot);
        self.pool_watermark();
        Ok(())
    }

    /// `MEM_POPULATE` (5.1, label 11: `VMM_OP_MEM_POPULATE`; `docs/SNAP_CELL_51.md` §2.2): the VMM
    /// of a lazily restored VM has filled the deferred RAM chunk at `gpa_chunk` from the snapshot;
    /// from here on the guest sees it. Once per chunk: a chunk that is not deferred (never was, or
    /// is in the guest's page tables already) is refused and nothing is mapped.
    pub fn vmm_mem_populate(&mut self, slot: Slot, now_us: u64, gpa_chunk: u32) -> Result<(), VmmDeny> {
        self.vmm_charge(slot, now_us)?;
        let vm = self.vms.get(usize::from(slot)).ok_or(VmmDeny::BadState)?;
        if gpa_chunk >= vm.mem_possible {
            return Err(VmmDeny::Range);
        }
        // the count is the manager's own: the backend's word alone maps nothing
        if vm.deferred == 0
            || self.backend.ram_lookup(slot, gpa_chunk).is_none()
            || !self.backend.ram_deferred(slot, gpa_chunk)
        {
            return Err(VmmDeny::Mapping);
        }
        if self.backend.ram_populate(slot, gpa_chunk).is_err() {
            self.stop_vm(slot, StopReason::Backend);
            return Err(VmmDeny::Backend);
        }
        if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
            vm.deferred -= 1;
        }
        Ok(())
    }

    /// (5.1) RAM chunks of the VM in `slot` that are still deferred (tests, the stand's log).
    pub fn ram_deferred(&self, slot: Slot) -> u32 {
        self.vms.get(usize::from(slot)).map_or(0, |vm| vm.deferred)
    }

    /// `MEM_COW` (F1, label 7: `VMM_OP_MEM_COW`): the guest, or the VMM through `guest_write()`, writes into the shared
    /// chunk at `gpa_chunk`. The VM gets a copy of its own from the pool or, as the last holder, the
    /// chunk itself back with write access, without a copy.
    pub fn vmm_mem_cow(&mut self, slot: Slot, now_us: u64, gpa_chunk: u32) -> Result<(), VmmDeny> {
        self.vmm_charge(slot, now_us)?;
        let vm = self.vms.get(usize::from(slot)).ok_or(VmmDeny::BadState)?;
        if gpa_chunk >= vm.mem_possible {
            return Err(VmmDeny::Range);
        }
        let holds = vm.shared > 0;
        let Some(chunk) = self.backend.ram_lookup(slot, gpa_chunk) else {
            return Err(VmmDeny::Mapping);
        };
        match self.pool.shared_refs(chunk) {
            // its own chunk already: nothing to break
            None if self.pool.owner_of(chunk) == Some((slot, false)) => Err(VmmDeny::Mapping),
            Some(1) if holds => {
                if self.backend.ram_make_writable(slot, gpa_chunk).is_err() || !self.pool.adopt(chunk, slot) {
                    self.stop_vm(slot, StopReason::Backend);
                    return Err(VmmDeny::Backend);
                }
                if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                    vm.shared -= 1;
                    vm.owned += 1;
                }
                Ok(())
            }
            Some(n) if n > 1 && holds => {
                let Some(copy) = self.pool.alloc(slot, false) else {
                    self.pool_event(POOL_EXHAUSTED);
                    return Err(VmmDeny::NoMemory);
                };
                if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                    vm.owned += 1;
                }
                if self.backend.ram_cow(slot, gpa_chunk, chunk, copy).is_err() {
                    // the copy was never mapped: it goes straight back, or stays with the stopped VM
                    let back = self.backend.chunk_revoke(slot, copy).is_ok() && self.pool.release(copy, slot);
                    if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                        if back {
                            vm.owned -= 1;
                        } else {
                            vm.stray += 1;
                        }
                    }
                    self.stop_vm(slot, StopReason::Backend);
                    return Err(VmmDeny::Backend);
                }
                // others still hold it: at least one reference is left
                let _ = self.pool.share_drop(chunk);
                if let Some(vm) = self.vms.get_mut(usize::from(slot)) {
                    vm.shared -= 1;
                }
                self.pool_watermark();
                Ok(())
            }
            // the backend names a chunk that is not this VM's to write
            _ => {
                self.stop_vm(slot, StopReason::Backend);
                Err(VmmDeny::Backend)
            }
        }
    }

    /// A `SET_MEM_MAX` down in progress: the ceiling (and the commitment) follows the RAM the VM
    /// still holds down to the target.
    fn mem_follow_down(&mut self, slot: Slot) {
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        if vm.mem_max <= vm.mem_target {
            return;
        }
        let ceiling = vm.mem_target.max(vm.ram);
        self.committed = self.committed.saturating_sub(u64::from(vm.mem_max - ceiling));
        vm.mem_max = ceiling;
        vm.balloon = vm.balloon.min(ceiling);
        if vm.mem_deadline_us != 0 {
            // plugging backend: over when the RAM held is the target
            self.mem_settle(slot);
        } else if ceiling == vm.mem_target {
            let bytes = bytes_of(u64::from(ceiling));
            self.raise(slot, EventKind::MemDone, MEM_DONE_OK, bytes);
        }
    }

    /// A report from the VM's VMM cell. A report that does not fit the VM's state is refused (and
    /// still costs a token).
    pub fn vmm_report(&mut self, slot: Slot, now_us: u64, report: VmmReport) -> Result<(), VmmDeny> {
        self.vmm_charge(slot, now_us)?;
        // step 5: the child of a fork has nothing to report before its state is saved
        if matches!(report, VmmReport::RestoreReady { .. }) && self.fork_waiting(slot) {
            return Err(VmmDeny::BadState);
        }
        // nor before its RESUME, when it is held (its VMM has not been started)
        if self.vms.get(usize::from(slot)).is_some_and(|vm| vm.fork_held) {
            return Err(VmmDeny::BadState);
        }
        let vm = self.vms.get_mut(usize::from(slot)).ok_or(VmmDeny::BadState)?;
        match (report, vm.st) {
            (VmmReport::SnapshotDone { .. } | VmmReport::SnapshotDrainTimeout, St::Snapshotting) => {
                let (ok, pages, code) = match report {
                    VmmReport::SnapshotDone { ok: true, pages } => (true, pages, SNAPSHOT_DONE_OK),
                    VmmReport::SnapshotDone { pages, .. } => (false, pages, SNAPSHOT_DONE_FAILED),
                    _ => (false, 0, SNAPSHOT_DONE_DRAIN_TIMEOUT),
                };
                let saving = self.snaps.iter().position(|w| w.st == SnapSt::Saving && w.slot == slot);
                // gap 5.1 step 5: the state of a fork, not a snapshot: no SNAPSHOT_DONE
                if let Some((w, Some(link))) = saving.map(|w| (w, self.snaps.get(w).and_then(|win| win.fork))) {
                    return self.fork_saved(slot, w, link, ok, now_us);
                }
                // C5.1: the window leaves the cell; it holds the snapshot, or is freed
                if let Some(w) = saving {
                    self.snap_unmap(w);
                    if ok {
                        if let Some(win) = self.snaps.get_mut(w) {
                            win.st = SnapSt::Ready;
                            win.bound = false;
                        }
                        // R5: the service VM writes it to the pair's file (snap_file_done); if it
                        // cannot have it, the snapshot stays in memory as before
                        if self.backend.snap_svm() && self.snap_svm_attach(w, SnapFileOp::Save).is_err() {
                            self.snap_svm_detach(w);
                        }
                    } else {
                        self.snap_free(w);
                    }
                }
                let vm = self.vms.get_mut(usize::from(slot)).ok_or(VmmDeny::BadState)?;
                vm.last_op_status = if ok { OP_DONE } else { OP_FAILED };
                // (1.5) a drain that timed out says so in last_op_arg too (a failed save stores no pages)
                vm.last_op_arg = if code == SNAPSHOT_DONE_DRAIN_TIMEOUT { u64::from(code) } else { pages };
                let run = vm.want_run;
                vm.want_run = false;
                vm.st = St::Paused;
                // A failed snapshot does not hurt the VM: it continues as asked.
                self.raise(slot, EventKind::SnapshotDone, code, pages);
                if run && self.run(slot, now_us).is_err() {
                    return Err(VmmDeny::Backend);
                }
                Ok(())
            }
            (VmmReport::RestoreReady { ok: true }, St::Restoring) => {
                // 5.1: a restore that deferred RAM reads the window until RESTORE_COMPLETE
                if !vm.lazy_fault {
                    self.snap_restored(slot);
                }
                let vm = self.vms.get_mut(usize::from(slot)).ok_or(VmmDeny::BadState)?;
                let (run, lazy) = (vm.want_run, vm.lazy);
                vm.want_run = false;
                vm.lazy_bg = lazy;
                if !lazy {
                    vm.last_op_status = OP_DONE;
                }
                vm.st = St::Paused;
                self.raise(slot, EventKind::RestoreReady, 0, 0);
                if !lazy {
                    self.raise(slot, EventKind::RestoreComplete, 0, 0);
                }
                if run && self.run(slot, now_us).is_err() {
                    return Err(VmmDeny::Backend);
                }
                Ok(())
            }
            (VmmReport::RestoreReady { ok: false }, St::Restoring) => {
                self.snap_restored(slot);
                self.stop_vm(slot, StopReason::RestoreFailed);
                Ok(())
            }
            // 5.1: "everything is loaded" is believed only when no chunk is deferred any more
            (VmmReport::RestoreComplete, St::Running | St::Paused) if vm.lazy_bg && vm.deferred == 0 => {
                let window = vm.lazy_fault;
                vm.lazy_bg = false;
                vm.lazy_fault = false;
                vm.last_op_status = OP_DONE;
                if window {
                    self.snap_restored(slot);
                }
                self.raise(slot, EventKind::RestoreComplete, 0, 0);
                Ok(())
            }
            // 5.1: the VMM found damaged snapshot data while loading the rest: the guest must not
            // run on (it has run on the part that was sound; `docs/SNAP_CELL_51.md` §3.3)
            (VmmReport::RestoreReady { ok: false }, St::Running | St::Paused) if vm.lazy_bg && vm.lazy_fault => {
                self.stop_vm(slot, StopReason::RestoreFailed);
                Ok(())
            }
            (VmmReport::VcpusApplied { online }, St::Running | St::Paused | St::Snapshotting)
                if vm.vcpu_pending && online == vm.vcpu_target =>
            {
                if vm.vcpu_target < vm.vcpu_online {
                    return self.vcpus_down_done(slot).map_err(|_| VmmDeny::Backend);
                }
                vm.vcpu_pending = false;
                self.raise(slot, EventKind::VcpusDone, 0, u64::from(online));
                Ok(())
            }
            (VmmReport::GuestPoweroff, St::Running | St::Paused | St::Snapshotting) => {
                self.stop_vm(slot, StopReason::GuestPoweroff);
                Ok(())
            }
            (VmmReport::GuestReboot, St::Running | St::Paused | St::Snapshotting) => {
                self.stop_vm(slot, StopReason::GuestReboot);
                Ok(())
            }
            // a restore under a profile the host does not cover, or a cold boot under one
            (VmmReport::CpuRefused { reason }, St::Restoring | St::Running | St::Paused) => {
                self.stop_vm_arg(slot, StopReason::CpuProfile, reason);
                Ok(())
            }
            // (1.4) the VMM is not believed beyond the contract: bits it was not asked for, a code it
            // does not have, or "applied" that is not everything are refused like a report out of place
            (VmmReport::IdentityDone { code, applied }, St::Restoring | St::Running | St::Paused | St::Snapshotting)
                if vm.identity_state == IDENTITY_IN_PROGRESS
                    && applied & !vm.identity_mask == 0
                    && code <= IDENTITY_DONE_UNSUPPORTED
                    && (code == IDENTITY_DONE_APPLIED) == (applied == vm.identity_mask) =>
            {
                vm.identity_applied = applied;
                vm.identity_code = code;
                vm.identity_state = IDENTITY_DONE;
                self.raise(slot, EventKind::IdentityDone, code, u64::from(applied));
                Ok(())
            }
            (VmmReport::PowerUndelivered, St::Running | St::Paused | St::Snapshotting) if vm.power.is_some() => {
                vm.power = None;
                let ms = ms_since(now_us, vm.power_since_us);
                if vm.power_deadline_us != 0 {
                    vm.power_deadline_us = 0;
                    self.power_waits = self.power_waits.saturating_sub(1);
                }
                self.raise(slot, EventKind::PowerDone, POWER_DONE_UNDELIVERED, ms);
                Ok(())
            }
            _ => Err(VmmDeny::BadState),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Kernel fault endpoints
    // -----------------------------------------------------------------------------------------

    /// The VM's VMM cell faulted (or its fault handler gave up): the VM is stopped, nobody else
    /// is touched.
    pub fn vm_fault(&mut self, slot: Slot) {
        self.stop_vm(slot, StopReason::VmmFault);
    }

    /// A vCPU ran out of budget in its period (MCS timeout fault).
    pub fn budget_timeout(&mut self, slot: Slot, vcpu: u16) {
        let Some(vm) = self.vms.get_mut(usize::from(slot)) else {
            return;
        };
        if !vm.st.live() || vm.st == St::Stopped || vcpu >= vm.vcpu_online {
            return;
        }
        vm.throttled = vm.throttled.saturating_add(1);
        self.raise(slot, EventKind::BudgetExhausted, 0, u64::from(vcpu));
    }

    // -----------------------------------------------------------------------------------------
    // Background work
    // -----------------------------------------------------------------------------------------

    /// Reclaim the memory of destroyed VMs: a bounded number of revokes and of scanned pool
    /// entries per call. A slot is free again as soon as its last chunk is back. `true` if there
    /// is more to do (call again when idle).
    pub fn tick(&mut self, now_us: u64) -> bool {
        self.clock(now_us);
        self.drain_iommu_log();
        if self.mem_waits > 0 {
            self.mem_deadlines(now_us);
        }
        if self.power_waits > 0 {
            self.power_deadlines(now_us);
        }
        let mut revokes = self.cfg.reclaim_chunks_per_tick;
        let mut scan = self.cfg.reclaim_scan_per_tick;
        if self.snaps_dying > 0 {
            self.snap_reclaim(&mut revokes, &mut scan);
            if self.destroying == 0 {
                self.pool_watermark();
            }
        }
        if self.destroying == 0 {
            return self.snaps_dying > 0;
        }
        'table: for at in 0..MAX_VMS {
            let Ok(slot) = Slot::try_from(at) else {
                break;
            };
            loop {
                let Some(vm) = self.vms.get_mut(at) else {
                    break;
                };
                if vm.st != St::Destroying {
                    break;
                }
                if vm.shared > 0 {
                    // F1: the shared chunks first, while the backend still knows where they are mapped
                    if revokes == 0 || scan == 0 {
                        break 'table;
                    }
                    scan -= 1;
                    let dropped = match self.backend.ram_next(slot, vm.share_cursor) {
                        Some((gpa, chunk)) if gpa >= vm.share_cursor && gpa < vm.mem_possible => {
                            vm.share_cursor = gpa + 1;
                            match self.pool.shared_refs(chunk) {
                                // its own chunk: the scan of the pool below takes it
                                None => continue,
                                Some(0) => false,
                                Some(_) => {
                                    if self.backend.ram_unshare(slot, gpa).is_err() {
                                        false
                                    } else {
                                        vm.shared -= 1;
                                        match self.pool.share_drop(chunk) {
                                            Some(0) => {
                                                revokes -= 1;
                                                self.backend.chunk_revoke(slot, chunk).is_ok()
                                                    && self.pool.release_shared(chunk)
                                            }
                                            Some(_) => true,
                                            None => false,
                                        }
                                    }
                                }
                            }
                        }
                        // fewer shared chunks mapped than the VM holds references to
                        _ => false,
                    };
                    if !dropped {
                        // references that cannot be dropped, or a chunk that could not be revoked:
                        // held back for good, like memory a revoke failed on
                        vm.st = St::Quarantined;
                        self.destroying = self.destroying.saturating_sub(1);
                        self.quarantined += 1;
                    }
                    continue;
                }
                if vm.owned == 0 {
                    // Every chunk is back in the pool: the slot is free again.
                    self.backend.vm_forget(slot);
                    *vm = Vm::FREE;
                    self.destroying = self.destroying.saturating_sub(1);
                    break;
                }
                if revokes == 0 || scan == 0 {
                    break 'table;
                }
                let found = match self.pool.next_owned(slot, vm.reclaim_cursor, scan) {
                    Scan::Budget(next) => {
                        vm.reclaim_cursor = next;
                        scan = 0;
                        continue;
                    }
                    Scan::Found(chunk) => Some(chunk),
                    // The pool has nothing more for this slot although the count says it should.
                    Scan::End => None,
                };
                let reclaimed = match found {
                    Some(chunk) => {
                        scan = scan.saturating_sub(chunk.saturating_sub(vm.reclaim_cursor).saturating_add(1));
                        vm.reclaim_cursor = chunk.saturating_add(1);
                        self.backend.chunk_revoke(slot, chunk).is_ok() && self.pool.release(chunk, slot)
                    }
                    None => false,
                };
                if reclaimed {
                    revokes -= 1;
                    vm.owned = vm.owned.saturating_sub(1);
                } else {
                    // Memory that could not be revoked is never handed out again: the slot and
                    // whatever it still owns are held back for good.
                    vm.st = St::Quarantined;
                    self.destroying = self.destroying.saturating_sub(1);
                    self.quarantined += 1;
                }
            }
        }
        self.pool_watermark();
        self.destroying > 0 || self.snaps_dying > 0
    }

    /// Give up every `SET_MEM_MAX` whose running guest has made no progress by its deadline. A VM
    /// that cannot run (paused, snapshotting, not started) is not held to it: its deadline starts
    /// anew when it runs again.
    fn mem_deadlines(&mut self, now_us: u64) {
        for at in 0..MAX_VMS {
            let Some(vm) = self.vms.get(at) else {
                break;
            };
            if vm.mem_deadline_us == 0 || vm.st != St::Running || now_us < vm.mem_deadline_us {
                continue;
            }
            if let Ok(slot) = Slot::try_from(at) {
                self.mem_give_up(slot, MEM_DONE_STALLED);
            }
        }
    }

    /// Stop every VM whose `POWER` grace has run out (1.3): the guest did not power off or reset in
    /// time. Paused or not: the grace is wall-clock time.
    fn power_deadlines(&mut self, now_us: u64) {
        for at in 0..MAX_VMS {
            let Some(vm) = self.vms.get(at) else {
                break;
            };
            if vm.power_deadline_us == 0 || now_us < vm.power_deadline_us {
                continue;
            }
            if let Ok(slot) = Slot::try_from(at) {
                self.stop_vm(slot, StopReason::PowerForced);
            }
        }
    }

    /// The earliest time [`Manager::tick`] has something to do by the clock, if any: a `SET_MEM_MAX`
    /// to give up, a `POWER` grace that runs out. The caller should call it then (or earlier).
    pub fn next_deadline_us(&self) -> Option<u64> {
        if self.mem_waits == 0 && self.power_waits == 0 {
            return None;
        }
        let mem = self.vms.iter().filter(|vm| vm.mem_deadline_us != 0 && vm.st == St::Running).map(|vm| vm.mem_deadline_us);
        let power = self.vms.iter().filter(|vm| vm.power_deadline_us != 0).map(|vm| vm.power_deadline_us);
        mem.chain(power).min()
    }

    /// Remember the latest time an entry point was called with (the clock never goes back).
    fn clock(&mut self, now_us: u64) {
        self.now_us = self.now_us.max(now_us);
    }

    // -----------------------------------------------------------------------------------------
    // Introspection (tests, and the manager's own debug output)
    // -----------------------------------------------------------------------------------------

    /// State of the live VM with this id.
    pub fn vm_state(&self, vm_id: u64) -> Option<VmState> {
        let slot = self.find(vm_id)?;
        self.vms.get(usize::from(slot))?.st.wire()
    }

    /// Slot of the live VM with this id (how the backend and the VMM entry points name it).
    pub fn slot_of(&self, vm_id: u64) -> Option<Slot> {
        self.find(vm_id)
    }

    /// Event records waiting for `EVENT`.
    pub fn events_pending(&self) -> u32 {
        self.ev_total
    }

    /// The accounting, for "is it back where it started" comparisons.
    pub fn accounting(&self) -> Accounting {
        Accounting {
            pool_free: self.pool.free(),
            committed_chunks: self.committed,
            core_ppm: self.core_ppm,
            rings_in_use: self.rings.iter().map(|w| w.count_ones()).sum(),
            live: self.live,
            destroying: self.destroying,
            quarantined: self.quarantined,
            events_pending: self.ev_total,
        }
    }

    /// Recompute every derived number from the VM table and the pool and compare. O(pool); for
    /// tests and fuzzing. `Err` names the first invariant that does not hold.
    pub fn check_invariants(&mut self) -> Result<(), &'static str> {
        let mut mem_waits = 0u32;
        let mut power_waits = 0u32;
        if !self.pool.is_consistent() {
            return Err("pool: a chunk is lost or listed twice");
        }
        // C5.1: the snapshot windows' pseudo-slots after the VM slots
        let mut ram = [0u32; MAX_VMS + MAX_SNAPS];
        let mut meta = [0u32; MAX_VMS + MAX_SNAPS];
        self.pool.count_owned(&mut ram, &mut meta);
        let mut dying = 0u32;
        for (w, win) in self.snaps.iter().enumerate() {
            let (Some(r), Some(m)) = (ram.get(MAX_VMS + w), meta.get(MAX_VMS + w)) else {
                return Err("table: snapshot window out of range");
            };
            if *r != win.n || *m != 0 || (win.st == SnapSt::Free && win.n != 0) {
                return Err("a snapshot window's chunk count differs from what the pool says it owns");
            }
            if win.st == SnapSt::Dying {
                dying += 1;
            }
            if matches!(win.st, SnapSt::Saving | SnapSt::Restoring | SnapSt::Filling) {
                let ok = match self.vms.get(usize::from(win.slot)).map(|vm| (vm.st, vm.lazy_bg && vm.lazy_fault)) {
                    Some((St::Snapshotting, _)) => win.st == SnapSt::Saving,
                    Some((St::Restoring, _)) => matches!(win.st, SnapSt::Restoring | SnapSt::Filling),
                    // 5.1: the rest of the snapshot is still being loaded from it
                    Some((St::Running | St::Paused, true)) => win.st == SnapSt::Restoring,
                    _ => false,
                };
                if !ok {
                    return Err("a snapshot window is mapped into a VM that is not saving or restoring");
                }
            }
            if win.bound && !self.vms.get(usize::from(win.slot)).is_some_and(|vm| vm.st.live()) {
                return Err("a snapshot window is bound to a VM that is gone");
            }
            // R5: in the service VM only while it is written to a file or filled from one
            let svm_ok = match win.svm {
                None => win.st != SnapSt::Filling && win.gen == 0,
                Some(SnapFileOp::Save) => matches!(win.st, SnapSt::Ready | SnapSt::Restoring) && win.gen != 0,
                Some(SnapFileOp::Restore) => win.st == SnapSt::Filling && win.gen != 0,
            };
            if !svm_ok || (win.st == SnapSt::Filling) != win.restore.is_some() {
                return Err("a snapshot window is in the service VM in a state that does not allow it");
            }
        }
        if dying != self.snaps_dying {
            return Err("dying snapshot windows: count");
        }
        // gap 5.1 step 5: a fork's state window is the fork's alone: saved by the source, then read
        // by the child it names
        for win in self.snaps.iter().filter(|w| w.committed()) {
            let Some(link) = win.fork else {
                if win.handle == FORK_HANDLE {
                    return Err("a snapshot window with the fork's handle that is no fork's");
                }
                continue;
            };
            if win.handle != FORK_HANDLE || win.file || win.svm.is_some() || win.restore.is_some() {
                return Err("a fork's state window is used as a snapshot");
            }
            let ok = match win.st {
                SnapSt::Saving => true,
                SnapSt::Restoring => win.slot == link.child && win.bound,
                _ => false,
            };
            if !ok {
                return Err("a fork's state window outside its fork");
            }
        }
        let owned: u64 = ram.iter().chain(meta.iter()).map(|n| u64::from(*n)).sum();
        let (shared_chunks, shared_refs) = self.pool.count_shared();
        if owned + u64::from(shared_chunks) + u64::from(self.pool.free()) != u64::from(self.pool.total()) {
            return Err("pool: free + owned + shared != total");
        }
        let held: u64 = self.vms.iter().map(|vm| u64::from(vm.shared)).sum();
        if held != u64::from(shared_refs) {
            return Err("references to shared chunks differ from what the VMs hold");
        }

        let (mut live, mut destroying, mut quarantined) = (0u32, 0u32, 0u32);
        let mut committed = 0u64;
        let mut core_ppm = [0u32; MAX_CORES];
        let mut rings = [0u64; RING_WORDS];
        let mut events = u32::from(self.pool_ev.pending);
        for (at, vm) in self.vms.iter().enumerate() {
            let (Some(own_ram), Some(own_meta)) = (ram.get(at), meta.get(at)) else {
                return Err("table: slot out of range");
            };
            // step 5: the child of a fork under way waits for exactly one state window
            if vm.st == St::Restoring && vm.last_op == Opcode::Fork.wire() {
                let me = ForkLink { child: at as Slot, incarnation: vm.incarnation };
                let windows = self
                    .snaps
                    .iter()
                    .filter(|w| match w.st {
                        SnapSt::Saving => w.fork == Some(me),
                        SnapSt::Restoring => w.fork.is_some() && w.slot == me.child,
                        _ => false,
                    })
                    .count();
                if windows != 1 || vm.lazy_fault || vm.lazy {
                    return Err("the child of a fork under way without its one state window");
                }
            }
            // §4 of SNAP_CELL_51: POPULATE (5.1) and copy on write (F1) never meet on one VM's RAM
            if vm.st.live() && vm.shared != 0 && (vm.deferred != 0 || vm.lazy_fault || vm.lazy_bg) {
                return Err("RAM shared by a fork in a VM whose RAM is still loaded from a snapshot");
            }
            if *own_ram + *own_meta != vm.owned {
                return Err("a slot's chunk count differs from what the pool says it owns");
            }
            match vm.st {
                St::Free => {
                    if *own_ram != 0 || *own_meta != 0 || vm.shared != 0 || vm.stray != 0 {
                        return Err("a free slot owns memory");
                    }
                    if vm.ev_mask != 0 {
                        return Err("a free slot has events");
                    }
                    continue;
                }
                St::Destroying => {
                    destroying += 1;
                    if vm.ev_mask != 0 {
                        return Err("a destroyed VM has events");
                    }
                    continue;
                }
                St::Quarantined => {
                    quarantined += 1;
                    continue;
                }
                _ => live += 1,
            }
            if u64::from(*own_ram) + u64::from(vm.shared) != u64::from(vm.ram) + u64::from(vm.stray)
                || *own_meta != vm.meta
            {
                return Err("a VM's RAM or metadata count differs from what the pool says it owns");
            }
            if vm.stray != 0 && vm.st != St::Stopped {
                return Err("a stray chunk on a VM that is not stopped");
            }
            if vm.ram > vm.mem_max || vm.mem_max > vm.mem_possible {
                return Err("ram <= mem_max <= mem_possible");
            }
            if vm.mem_target == 0 || vm.mem_target > vm.mem_max {
                return Err("0 < mem_target <= mem_max");
            }
            if vm.mem_max != vm.mem_target && vm.mem_max != vm.ram {
                return Err("a ceiling above the target that is not the RAM held");
            }
            if vm.mem_floor > vm.mem_target {
                return Err("a target below the RAM the guest boots with");
            }
            if vm.mem_deadline_us != 0 {
                mem_waits += 1;
                if vm.mem_floor == 0 || vm.st == St::Stopped {
                    return Err("SET_MEM_MAX under way on a VM that does not plug memory or is stopped");
                }
            }
            if vm.power_deadline_us != 0 {
                power_waits += 1;
            }
            if vm.power_deadline_us != 0 && vm.power.is_none() {
                return Err("a POWER grace without a POWER under way");
            }
            if vm.power.is_some() && !matches!(vm.st, St::Running | St::Paused | St::Snapshotting) {
                return Err("POWER under way in a wrong state");
            }
            if vm.stop_arg != 0 && vm.stop_reason != StopReason::CpuProfile {
                return Err("a stop detail without a CPU profile refusal");
            }
            if vm.identity_state > IDENTITY_DONE
                || (vm.identity_state == IDENTITY_NONE) != (vm.identity_mask == 0)
                || vm.identity_applied & !vm.identity_mask != 0
                || (vm.identity_state != IDENTITY_DONE && vm.identity_code != 0)
                || (vm.identity_state == IDENTITY_DONE
                    && (vm.identity_code == IDENTITY_DONE_APPLIED) != (vm.identity_applied == vm.identity_mask))
            {
                return Err("identity change bookkeeping disagrees with itself");
            }
            if vm.identity_state != IDENTITY_NONE
                && ((vm.boot_mode != BootMode::Snapshot && !vm.identity_fork) || vm.st == St::Created)
            {
                return Err("identity change on a VM that was not restored");
            }
            if vm.identity_fork && (vm.identity_state == IDENTITY_NONE || vm.identity_mask & !(IDENTITY_MAC | IDENTITY_IPV4) != 0) {
                return Err("a fork's identity change with bits a FORK does not ask for");
            }
            if !vm.identity_fork && vm.identity_mask & IDENTITY_IPV4 != 0 {
                return Err("the IPv4 bit of identity on a VM that is no fork's child");
            }
            let [_, _, _, console_window] = vm.rings;
            if (vm.console_ring != 0) != (console_window != RING_NONE) {
                return Err("console ring and its window disagree");
            }
            if vm.vcpu_target == 0
                || vm.vcpu_target > vm.vcpu_online
                || vm.vcpu_online > vm.vcpu_possible
                || vm.vcpu_possible > MAX_VCPUS
            {
                return Err("1 <= vcpu_target <= vcpu_online <= vcpu_possible <= 64");
            }
            match vm.budget.per_vcpu_us(vm.vcpu_target) {
                Some(each) if ppm_of(each, vm.budget.period_us) == vm.vcpu_ppm => {}
                _ => return Err("per-vCPU budget is not quota / N"),
            }
            let leaving = match vm.budget.per_vcpu_us(vm.vcpu_online) {
                Some(each) if vm.vcpu_target < vm.vcpu_online => ppm_of(each, vm.budget.period_us),
                _ => 0,
            };
            if vm.leave_ppm != leaving {
                return Err("vCPUs on their way out are not charged what they hold");
            }
            if vm.vcpu_target < vm.vcpu_online && !vm.vcpu_pending {
                return Err("vCPUs on their way out and no SET_VCPUS in progress");
            }
            if vm.vcpu_pending && !matches!(vm.st, St::Running | St::Paused | St::Snapshotting | St::Stopped) {
                return Err("SET_VCPUS in progress in a wrong state");
            }
            if vm.id == 0 || vm.incarnation == 0 || vm.incarnation >= self.next_incarnation {
                return Err("VM id or incarnation");
            }
            if self.vms.iter().take(at).any(|other| other.st.live() && other.id == vm.id) {
                return Err("two live VMs with one id");
            }
            if vm.balloon == 0 || vm.balloon > vm.mem_max {
                return Err("balloon target above the ceiling");
            }
            committed += u64::from(vm.meta) + u64::from(vm.mem_max);
            for (v, c) in vm.core.iter().take(usize::from(vm.vcpu_online)).enumerate() {
                if u16::from(*c) >= self.cfg.cores {
                    return Err("a vCPU on a core that does not exist");
                }
                let charge = if v < usize::from(vm.vcpu_target) { vm.vcpu_ppm } else { vm.leave_ppm };
                match core_ppm.get_mut(usize::from(*c)) {
                    Some(l) => *l += charge,
                    None => return Err("core out of range"),
                }
            }
            for ring in vm.rings {
                if ring == RING_NONE {
                    continue;
                }
                if ring >= RING_WINDOWS || ring_used(&rings, ring) {
                    return Err("a ring window used twice");
                }
                ring_set(&mut rings, ring, true);
            }
            if vm.st == St::Stopped && vm.stop_reason == StopReason::None {
                return Err("stopped without a reason");
            }
            if vm.st != St::Stopped && vm.stop_reason != StopReason::None {
                return Err("a stop reason on a VM that is not stopped");
            }
            if vm.lazy_bg && !matches!(vm.st, St::Running | St::Paused) {
                return Err("lazy restore in the background in a wrong state");
            }
            // 5.1: deferred RAM only under a lazy restore that defers, never more than the VM holds
            if vm.deferred != 0 && !vm.lazy_fault {
                return Err("deferred RAM without a lazy restore");
            }
            if matches!(vm.st, St::Restoring | St::Running | St::Paused) {
                if vm.deferred > vm.ram {
                    return Err("more deferred RAM chunks than RAM chunks");
                }
                if vm.deferred != 0 && vm.st != St::Restoring && !vm.lazy_bg {
                    return Err("deferred RAM in a VM whose restore is over");
                }
                if vm.lazy_fault && vm.st != St::Restoring && !vm.lazy_bg {
                    return Err("a deferring restore that is neither under way nor in the background");
                }
            }
            if (vm.last_op_status == OP_IN_PROGRESS)
                != (matches!(vm.st, St::Restoring | St::Snapshotting) || vm.lazy_bg)
            {
                return Err("operation in progress does not match the state");
            }
            events += vm.ev_mask.count_ones();
        }
        if live != self.live || destroying != self.destroying || quarantined != self.quarantined {
            return Err("VM counters");
        }
        if mem_waits != self.mem_waits {
            return Err("SET_MEM_MAX under way: count");
        }
        if power_waits != self.power_waits {
            return Err("POWER grace running: count");
        }
        committed += self.snaps.iter().filter(|w| w.committed()).map(|w| u64::from(w.n)).sum::<u64>();
        if committed != self.committed {
            return Err("committed memory");
        }
        if committed > self.cfg.commit_limit_chunks {
            return Err("commit limit exceeded");
        }
        if core_ppm != self.core_ppm {
            return Err("per-core CPU load");
        }
        if self.cfg.core_cap_ppm != u32::MAX && core_ppm.iter().any(|l| *l > self.cfg.core_cap_ppm) {
            return Err("core cap exceeded");
        }
        if rings != self.rings {
            return Err("ring windows");
        }
        if events != self.ev_total {
            return Err("pending event count");
        }
        Ok(())
    }
}

/// Whole milliseconds from `since_us` to `now_us` (0 if the clock reads earlier).
fn ms_since(now_us: u64, since_us: u64) -> u64 {
    now_us.saturating_sub(since_us) / 1_000
}

/// `now + span`, never 0 (0 means "no deadline").
fn deadline(now_us: u64, span_us: u64) -> u64 {
    now_us.saturating_add(span_us).max(1)
}

/// Add (`add`) or take off the load a VM's vCPUs put on their cores: `vcpu_ppm` for each of
/// `0..vcpu_target`, `leave_ppm` for each of `vcpu_target..vcpu_online`.
fn cpu_charge(load: &mut [u32; MAX_CORES], vm: &Vm, add: bool) {
    for (v, c) in vm.core.iter().take(usize::from(vm.vcpu_online)).enumerate() {
        let charge = if v < usize::from(vm.vcpu_target) { vm.vcpu_ppm } else { vm.leave_ppm };
        if let Some(l) = load.get_mut(usize::from(*c)) {
            *l = if add { l.saturating_add(charge) } else { l.saturating_sub(charge) };
        }
    }
}

/// The least loaded of the first `cores` cores (the lowest-numbered one on a tie).
fn least_loaded(load: &[u32; MAX_CORES], cores: u16) -> Option<usize> {
    let mut best: Option<(usize, u32)> = None;
    for (core, l) in load.iter().enumerate().take(usize::from(cores)) {
        match best {
            Some((_, least)) if least <= *l => {}
            _ => best = Some((core, *l)),
        }
    }
    best.map(|(core, _)| core)
}
