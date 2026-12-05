// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The real [`vm_model::Backend`]: VM cells built from seL4 objects (docs/M1_BACKEND_DESIGN.md).
//!
//! One cell = one thread (on x86 the VMM thread is also the vCPU: it calls `seL4_VMEnter`) with
//! its own VSpace, a CSpace laid out for an unmodified libmicrokit program, a scheduling context,
//! and — for VMM images — a VCPU object and nested page tables (EPT object types, NPT on AMD).
//! A VM with several vCPUs (stage M2, the SMP VMM image) has one more thread per vCPU in the same
//! address space and CSpace, laid out as libvmm's X2 code expects (x2/patches/libvmm, smp.h): the
//! main thread serves the channels, each vCPU thread enters the guest; each vCPU thread has its
//! own scheduling context, the vCPU's share of the VM's quota (docs/M1_BACKEND_DESIGN.md §9).
//! Every object comes from the cell's arena (`uno_arena`); destroying a cell is suspending its
//! threads and revoking its chunks.
use uno_arena::{Arena, Chunk as AChunk, Kernel, Obj, SlotBlocks, CHUNK_BITS};

use vm_model::{Backend, BackendError, Chunk, IommuEvent, Slot, VmSpec, VmmCmd};

/// I/O page tables a device's domain gets at I/O address 0 (see `dev_attach`).
#[cfg(not(feature = "vt-d"))]
const IOPT_AT_ZERO: usize = 3;
#[cfg(feature = "vt-d")]
const IOPT_AT_ZERO: usize = 2;

use crate::cellcfg::{
    self, CFG_CMD_SEQ, CFG_GUEST_IP4, CFG_GUEST_MAC, CFG_MEM_TARGET, CFG_POWER, CFG_SNAP_DRAIN_MS, CFG_SNAP_HVA,
    CFG_SNAP_OP, CFG_SNAP_SIZE, CFG_VCPU_TARGET,
};
/// `.cell_config` (its layout and writes: cellcfg.rs, proved in manager/seams).
pub use crate::cellcfg::{CellConfig, CFG_CAPS};
use crate::cfg::{MgrConfig, MAX_BARS, MAX_DEV, NO_CHANNEL};
use crate::println;
use crate::image::{self, Image, LARGE, LARGE_BITS};
use crate::k::{self, rights, Cptr, Kern};
use crate::ucon;

mod ring_win;
mod svm_cell;
pub use svm_cell::{SvmWindow, SVM_SLOT};

/// The model's VM slots, and one more: the service VM's cell (`svm_cell`, R1 of gap 2.3), which the
/// model never sees.
pub const MAX_CELLS: usize = vm_model::MAX_VMS + 1;
/// Most 2 MiB chunks the manager's untypeds are carved into (24 GiB).
pub const MAX_CHUNKS: usize = 12288;
/// Most guest RAM per cell this build keeps a table for, in chunks (17 GiB, boot RAM and RAM to plug
/// together, B3).
pub const RAM_MAX: usize = 8704;
pub const MAX_IMAGES: usize = 5;
pub const IMAGE_VMM: usize = 0;
pub const IMAGE_TEST: usize = 1;
/// The VMM for guests with several vCPUs (libvmm with the X2 patch; manager/sys/cell_smp.mk).
pub const IMAGE_VMM_SMP: usize = 2;
/// The VMM whose guest gets RAM above its boot RAM by plugging (virtio-mem; B3,
/// manager/sys/cell_mem.mk). With it built in the manager announces `SET_MEM_MAX`.
pub const IMAGE_VMM_MEM: usize = 3;
/// R1 of gap 2.3: the VMM of the service VM (svm/svm_vmm.c), for its cell only (`svm_cell`).
pub const IMAGE_SVM: usize = 4;
/// B3, the guest-physical layout of the virtio-mem VMM (manager/sys/cell.h `CELL_VMEM_*`, the same
/// numbers; gap 4.3): boot RAM below 3 GiB, the rest of it from 4 GiB (3..4 GiB: the PCI window, the
/// IOAPIC, HPET and local APIC), then the plug region at the next 128 MiB above it. Chunks of 2 MiB.
pub const CELL_VMEM_LOW_CHUNKS: u32 = 1536;
pub const CELL_VMEM_HIGH_CHUNK: u32 = 2048;
pub const CELL_VMEM_ALIGN_CHUNKS: u32 = 64;

/// B3: guest-physical chunk where the plug region of a guest that boots with `boot` chunks starts.
pub const fn vmem_region_chunk(boot: u32) -> u32 {
    let high = boot.saturating_sub(CELL_VMEM_LOW_CHUNKS);
    CELL_VMEM_HIGH_CHUNK + high.div_ceil(CELL_VMEM_ALIGN_CHUNKS) * CELL_VMEM_ALIGN_CHUNKS
}

/// B3: guest-physical chunk of dense RAM index `g` (the model's numbering) of such a guest: boot RAM
/// `g < boot` below 3 GiB, then from 4 GiB; `boot + b` is block `b` of the plug region.
pub const fn vmem_gpa_chunk(boot: u32, g: u32) -> u32 {
    if g >= boot {
        vmem_region_chunk(boot) + (g - boot)
    } else if g >= CELL_VMEM_LOW_CHUNKS {
        CELL_VMEM_HIGH_CHUNK + (g - CELL_VMEM_LOW_CHUNKS)
    } else {
        g
    }
}

/// B3: the inverse of [`vmem_gpa_chunk`]: the RAM index at guest-physical chunk `at`, if any.
pub const fn vmem_index_at(boot: u32, at: u32) -> Option<u32> {
    let low = if boot < CELL_VMEM_LOW_CHUNKS { boot } else { CELL_VMEM_LOW_CHUNKS };
    let high = boot - low;
    let region = vmem_region_chunk(boot);
    if at < low {
        Some(at)
    } else if at >= CELL_VMEM_HIGH_CHUNK && at - CELL_VMEM_HIGH_CHUNK < high {
        Some(low + (at - CELL_VMEM_HIGH_CHUNK))
    } else if at >= region {
        boot.checked_add(at - region)
    } else {
        None
    }
}
/// vCPUs per VM this build can create (GUEST_MAX_NUM_VCPUS of the SMP VMM image).
pub const CELL_MAX_VCPUS: usize = 8;

/// Slots of M: 0 is M's self capability, 1..CHUNK_BASE are unused, then one slot per chunk (its
/// untyped), then two per chunk (a RAM frame retyped from it and the copy the guest's nested page
/// tables map: fixed slots, so that plugging and unplugging RAM for ever uses no arena slots; the
/// chunk's `Revoke` empties them), then the slot blocks the arenas take.
const CHUNK_BASE: u32 = 256;
const BLOCK_SLOTS: u32 = 256;
const MAX_BLOCKS: usize = 4096;

// The manager's own CSpace (libmicrokit slots of the Microkit CNode).
const MK_VSPACE: Cptr = 3;
pub const MK_REPLY: Cptr = 4;
pub const MK_BASE_NTFN: Cptr = 10;
pub const MK_BASE_EP: Cptr = 74;

// A cell's CSpace: what libmicrokit expects (microkit.h).
const CELL_ROOT_BITS: u8 = 6;
const CELL_CNODE_BITS: u8 = 9;
const CELL_INPUT: u32 = 1;
const CELL_REPLY: u32 = 4;
const CELL_BASE_EP: u32 = 74;
const CELL_BASE_VM_TCB: u32 = 266;
const CELL_BASE_VCPU: u32 = 330;
// Several vCPUs (libvmm smp.h, the X2 Microkit tool patch): notifications of the vCPU threads,
// the VMM's lock. The vCPUs' scheduling contexts are deliberately *not* given to the cell: with
// them the VMM could bind a budget the manager took away back to a thread.
const CELL_VCPU_NTFN: u32 = 394 + 64;
const CELL_VMM_LOCK: u32 = CELL_VCPU_NTFN + 32;
/// IPC buffer of vCPU thread `v`: this far below the main thread's, one page every two.
const VCPU_IPCBUF_BELOW: u64 = 0x2000_0000;
/// Channel numbers inside a cell.
pub const CELL_CH_MANAGER: u32 = 0;
pub const CELL_CH_TIMER: u32 = 1;
/// Notification only: "a command is in your configuration" (`vmm_command`, M2).
pub const CELL_CH_CMD: u32 = 2;

// A cell's address space.
const STACK_PAGES: u32 = 16;
/// Guest RAM (and the RAM of test cells) as the cell sees it.
pub const RAM_HVA: u64 = 0x1_0000_0000;
/// Where the manager maps a 2 MiB frame to fill it before the cell gets it.
const SCRATCH: u64 = 0x40_0000_0000;

const CELL_PRIO: u64 = 100;
const DEFAULT_PERIOD_US: u64 = 10_000;
const SC_BITS: usize = 8;

/// Badges of the capabilities to the manager's endpoint that cells hold.
pub const BADGE_CALL: u64 = 1 << 63;
pub const BADGE_FAULT: u64 = 1 << 62;
pub const BADGE_KIND_SHIFT: u32 = 56;
pub const KIND_CONTROL: u64 = 0;
pub const KIND_TIMER: u64 = 1;

/// Backend error codes above the seL4 error numbers.
pub const ERR_ARENA_MEMORY: u32 = 0x1000_0001;
pub const ERR_ARENA_SLOTS: u32 = 0x1000_0002;
pub const ERR_ARENA_LIMIT: u32 = 0x1000_0003;
pub const ERR_BAD_SLOT: u32 = 0x1000_0010;
pub const ERR_BAD_STATE: u32 = 0x1000_0011;
pub const ERR_NO_IMAGE: u32 = 0x1000_0012;
pub const ERR_RANGE: u32 = 0x1000_0013;
pub const ERR_UNSUPPORTED: u32 = 0x1000_0014;
pub const ERR_CONFIG: u32 = 0x1000_0015;
pub const ERR_IMAGE: u32 = 0x1000_0016;
pub const ERR_DEVICE: u32 = 0x1000_0017;

fn kerr(e: u32) -> BackendError {
    BackendError(e)
}

fn aerr(e: uno_arena::Error<u32>) -> BackendError {
    BackendError(match e {
        uno_arena::Error::OutOfMemory => ERR_ARENA_MEMORY,
        uno_arena::Error::OutOfSlots => ERR_ARENA_SLOTS,
        uno_arena::Error::Limit => ERR_ARENA_LIMIT,
        uno_arena::Error::Kernel(e) => e,
    })
}

fn obj(bp: sel4::ObjectBlueprint) -> Obj {
    Obj {
        ty: bp.ty().into_sys() as u32,
        api_size_bits: bp.api_size_bits().unwrap_or(0) as u8,
        size_bits: bp.physical_size_bits() as u8,
    }
}

fn x86(o: sel4::ObjectBlueprintX86) -> Obj {
    obj(sel4::ObjectBlueprint::Arch(o))
}

fn x64(o: sel4::ObjectBlueprintX64) -> Obj {
    x86(sel4::ObjectBlueprintX86::SeL4Arch(o))
}

/// `CellConfig::guest_mac` / `guest_ip4` words: frame byte 0 in the low byte (manager/sys/cell.h).
fn mac_word(mac: [u8; 6]) -> u64 {
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0])
}
fn ip4_word(ip: [u8; 4]) -> u64 {
    u64::from(u32::from_le_bytes(ip))
}

fn large_frame() -> Obj {
    x86(sel4::ObjectBlueprintX86::LargePage)
}

/// The arena's view of the kernel: chunk `c` is the untyped in slot `CHUNK_BASE + c` of M.
pub struct KArena {
    kern: Kern,
    pub retypes: u64,
    pub revokes: u64,
}

impl Kernel for KArena {
    type Error = u32;
    fn retype(&mut self, chunk: AChunk, o: Obj, dest: u32, count: u32) -> Result<(), u32> {
        self.retypes += 1;
        self.kern.retype(self.kern.cptr(CHUNK_BASE + chunk), o.ty, o.api_size_bits, dest, count)
    }
    fn revoke(&mut self, chunk: AChunk) -> Result<(), u32> {
        self.revokes += 1;
        self.kern.revoke(CHUNK_BASE + chunk)
    }
    fn delete(&mut self, slot: u32) -> Result<(), u32> {
        self.kern.delete(slot)
    }
}

// metadata chunks a cell may be given: the model's 4 + 1 per GiB of `mem_possible` (B3: up to RAM_MAX =
// 17 GiB -> 21), with room
type CellArena = Arena<32, 32, 40>;
const _: () = assert!(4 + RAM_MAX.div_ceil(512) <= 32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellState {
    /// Nothing.
    Empty,
    /// Has chunks, no thread yet (or creation failed part-way).
    Granted,
    /// Objects exist; the thread is stopped or running.
    Built,
    /// Killed: waiting for its chunks to be revoked.
    Dead,
}

pub struct Cell {
    arena: CellArena,
    pub state: CellState,
    /// Bumped every time the slot is forgotten: stale badges are recognised by it.
    pub generation: u32,
    vm: bool,
    tcb: u32,
    sc: u32,
    vspace: u32,
    ept: u32,
    /// A capability to the cell's notification with the timer channel's badge.
    ntfn_timer: u32,
    /// One bit per GiB of the RAM window that has a page directory (VSpace / nested tables).
    hva_pd: u64,
    ept_pd: u64,
    cpu_us: u64,
    /// A VM with one thread per vCPU (the SMP VMM image).
    smp: bool,
    /// vCPU threads (`smp` only): TCB and scheduling context of each.
    vcpus: u16,
    vcpu_tcb: [u32; CELL_MAX_VCPUS],
    vcpu_sc: [u32; CELL_MAX_VCPUS],
    /// vCPU threads whose scheduling context is configured and bound (bit per vCPU).
    sc_bound: u32,
    /// vCPU threads `vm_pause` suspended that had been started (to resume them, and only them).
    paused: u32,
    /// The manager's own capability to the frame that holds `.cell_config` (commands go there).
    cfg_frame: u32,
    /// A capability to the cell's notification with the command channel's badge.
    ntfn_cmd: u32,
    cmd_seq: u64,
    /// The cell's Microkit CNode and its notification (for capabilities given later: MSI handlers).
    cnode: u32,
    ntfn: u32,
    /// The PCI device given to this VM, if any.
    dev: CellDev,
    /// B3, the virtio-mem VMM image: chunks of RAM the guest boots with (0: another image).
    vmem_boot: u32,
    /// Gap 4.3, a VMM image with `CELL_CAP_RAM_HIGH`: chunks of RAM the guest boots with (0: RAM index =
    /// guest-physical chunk). Dense RAM index `g` is mapped at guest-physical chunk `vmem_gpa_chunk(ram_split, g)`.
    ram_split: u32,
    /// Gap 5.1: the RAM indices that are deferred (mapped for the VMM, their second capability not
    /// yet in the guest's tables).
    deferred: crate::lazy::Deferred,
    /// uno-ctl 1.3: the image's capability word (`CELL_CAP_*`), and the console ring window: the
    /// manager's own capability to its frame (mapped at `console_va(slot)`), how far it has read
    /// (bytes of `head`), whether a valid header has been seen (`MGR|INFO` once).
    caps: u64,
    console_frame: u32,
    console_tail: u64,
    console_seen: bool,
    /// RAM ceiling of the VM, chunks (C5.1: the window a snapshot of it needs).
    ram_chunks: u32,
    /// CELLALL: chunks of the virtio-mem plug region above the boot RAM (0: none); a snapshot stores its plugged blocks.
    plug_chunks: u32,
    /// The main thread is stopped by the manager (built and not started yet, or `vm_pause`d): only
    /// then does `vm_run` resume it (a thread blocked in a call must not be restarted).
    suspended: bool,
    /// C5.1: the VMM holds the guest after a SAVE or a RESTORE until it is told RUN.
    held: bool,
    /// C5.1: page directories of the snapshot window in the cell (bit per GiB), window chunks
    /// mapped into the cell now, and a byte to damage before the next RESTORE maps it (offset + 1).
    snap_pd: u64,
    snap_n: u32,
    snap_damage: u64,
    /// The root CNode of the cell's CSpace (R2: the service VM's ring doorbells go into a CNode in its slot 1).
    root: u32,
    /// R2 of gap 2.3: the VM's disk ring window (backend/ring_win.rs).
    rings: [ring_win::RingMap; ring_win::CELL_RINGS],
}

// ---- PCI devices (uno-ctl 1.2; docs/P2_REPORT.md) --------------------------------------------

/// MSI-X entries of a device the manager issues host vectors for (VMM -> manager `VMM_OP_MSI`).
pub const MAX_MSI: usize = 4;
/// A cell's channels for its device's MSI-X entries: `CELL_CH_MSI + entry`.
pub const CELL_CH_MSI: u32 = 3;
const CELL_BASE_IRQ: u32 = 138;
/// IRQ numbers (IRQControl "vector" arguments) handed out for MSIs; the CPU vector is irq + 0x30.
const MSI_IRQ_FIRST: u64 = 40;
const MSI_IRQ_LAST: u64 = 99;
const CPU_VECTOR_OFFSET: u64 = 0x30;
/// Microkit CNode slot of the first I/O port capability (microkit.h `BASE_IOPORT_CAP`).
pub(crate) const MK_BASE_IOPORT: Cptr = 394;
const PCI_COMMAND: u8 = 0x04;
const CMD_MEMORY: u32 = 0x2;
const CMD_MASTER: u32 = 0x4;
const CMD_INTX_DISABLE: u32 = 0x400;
/// Message Control of MSI-X, in the capability's first dword: enable (bit 31), function mask (30).
const MSIX_MC_BITS: u32 = 0xC000_0000;
/// Where the manager maps one page of a device for the stand's "kick after kill" test.
const SCRATCH_DEV: u64 = SCRATCH + LARGE;
/// uno-ctl 1.3, the stand's console ring (docs/V13_VMM_REPORT.md §2.4): one 2 MiB frame of the VM's
/// metadata, mapped in the cell at `CONSOLE_HVA` (the last 2 MiB of the image area: the same page
/// directory as the image) and in the manager at `console_va(slot)` for the life of the VM.
const CONSOLE_HVA: u64 = image::IMAGE_TOP - LARGE;
const fn console_va(slot: Slot) -> u64 {
    SCRATCH + (2 + slot as u64) * LARGE
}
/// The ring's header (docs/UNO_CTL.md §5.2b): magic "UCON", u32 size, u64 head; data from byte 64.
const UCON_MAGIC: u32 = u32::from_le_bytes(*b"UCON");

/// What `console_read` found in a VM's ring.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleRead {
    /// Bytes copied into the caller's buffer.
    pub n: usize,
    /// Bytes the reader missed (the VMM wrote more than `size` since the last read).
    pub lost: u64,
    /// The data area size the VMM announced (`MGR|INFO` once per VM: `first`).
    pub size: u32,
    pub first: bool,
}

#[derive(Clone, Copy, Default)]
struct Bar {
    index: u8,
    paddr: u64,
    size_bits: u8,
    /// Slot of M with an untyped over the BAR (device memory); its frames are retyped per VM.
    ut: u32,
    /// Guest-physical address, or for the MSI-X table the VMM's virtual address.
    addr: u64,
    msix: bool,
}

#[derive(Clone, Copy)]
struct Dev {
    bdf: u16,
    domain: u16,
    bars: [Bar; MAX_BARS],
    n_bars: usize,
    /// Offset of the MSI-X capability in configuration space (0: none).
    msix_cap: u8,
    owner: Option<Slot>,
}

#[derive(Clone, Copy, Default)]
struct CellDev {
    /// Index into the device table + 1 (0: no device).
    dev: usize,
    /// Slot of M with the device's IOSpace (0 once removed).
    iospace: u32,
    /// Per MSI-X entry: slot of M with the IRQ handler, and its IRQ number (0: not issued).
    msi: [u32; MAX_MSI],
    irq: [u8; MAX_MSI],
    /// Per BAR: the first of its frames' slots.
    frames: [u32; MAX_BARS],
    silenced: bool,
    refused_cfg: u32,
}

fn bdf_str(bdf: u16) -> (u16, u16, u16) {
    (bdf >> 8, (bdf >> 3) & 0x1f, bdf & 7)
}

impl Cell {
    const fn new() -> Self {
        Cell {
            arena: Arena::new(),
            state: CellState::Empty,
            generation: 0,
            vm: false,
            tcb: 0,
            sc: 0,
            vspace: 0,
            ept: 0,
            ntfn_timer: 0,
            hva_pd: 0,
            ept_pd: 0,
            cpu_us: 0,
            smp: false,
            vcpus: 0,
            vcpu_tcb: [0; CELL_MAX_VCPUS],
            vcpu_sc: [0; CELL_MAX_VCPUS],
            sc_bound: 0,
            paused: 0,
            cfg_frame: 0,
            ntfn_cmd: 0,
            cmd_seq: 0,
            cnode: 0,
            ntfn: 0,
            dev: CellDev { dev: 0, iospace: 0, msi: [0; MAX_MSI], irq: [0; MAX_MSI], frames: [0; MAX_BARS], silenced: false, refused_cfg: 0 },
            vmem_boot: 0,
            ram_split: 0,
            deferred: crate::lazy::Deferred::NONE,
            caps: 0,
            console_frame: 0,
            console_tail: 0,
            console_seen: false,
            ram_chunks: 0,
            plug_chunks: 0,
            suspended: false,
            held: false,
            snap_pd: 0,
            snap_n: 0,
            snap_damage: 0,
            root: 0,
            rings: [ring_win::RingMap::NONE; ring_win::CELL_RINGS],
        }
    }
}

/// The manager's TSC tolerance for the cells (`CellConfig::tsc_tol_ppm`): the build's `UNO_TSC_TOL_PPM`
/// (`make M1S_TSC_TOL_PPM=10000` for 1 %), 0 if not set. A bad value fails the build (tsccal::tol_ppm).
pub const TSC_TOL_PPM: u64 = crate::tsccal::tol_ppm(option_env!("UNO_TSC_TOL_PPM"));
/// Whether the cells are given the manager's TSC rate (`CellConfig::tsc_hz`): the build's `UNO_TSC_HANDOVER`
/// (`make M1S_TSC_HANDOVER=0`: no, a check of what every cell's own measurement costs). Yes if not set.
pub const TSC_HANDOVER: bool = crate::tsccal::handover(option_env!("UNO_TSC_HANDOVER"));

/// `CellConfig::caps` (manager/sys/cell.h `CELL_CAP_*`).
pub const CELL_CAP_POWER_ACPI: u64 = 0x1;
pub const CELL_CAP_POWER_KBD: u64 = 0x2;
pub const CELL_CAP_CONSOLE_RING: u64 = 0x4;
pub const CELL_CAP_CPU_PROFILE: u64 = 0x8;
pub const CELL_CAP_GUEST_ADDR: u64 = 0x10;
pub const CELL_CAP_NET_FILTER: u64 = 0x20;
/// C5.1: eager SAVE/RESTORE through the snapshot window.
pub const CELL_CAP_SNAPSHOT: u64 = 0x40;
/// R2 of gap 2.3: virtio-blk on the disk ring window's sDDF queues.
pub const CELL_CAP_DISK_RING: u64 = 0x80;
/// Gap 4.3: the VMM puts guest RAM above 3 GiB at 4 GiB (the `CELL_VMEM_*` layout, `vmem_gpa_chunk`) and has
/// its PCI window at 3 GiB. Without it the window is at 1 GiB: CREATE is refused above `RAM_LOW_MAX`.
pub const CELL_CAP_RAM_HIGH: u64 = 0x100;
/// R4: virtio-net on the network ring window's sDDF queues.
pub const CELL_CAP_NET_RING: u64 = 0x200;
/// uno-ctl 1.6: the VMM's RTC shows `wall_clock_ns` (+ the time since `wall_clock_tsc`).
pub const CELL_CAP_WALL_CLOCK: u64 = 0x400;
/// CELLALL (docs/CELL_VMM_ALL.md): the plain VMM image has one thread per vCPU (SET_VCPUS), as `IMAGE_VMM_SMP`.
pub const CELL_CAP_SMP: u64 = 0x800;
/// CELLALL: the plain VMM image has virtio-mem above the boot RAM (SET_MEM_MAX), as `IMAGE_VMM_MEM`.
pub const CELL_CAP_MEM_PLUG: u64 = 0x1000;
/// CELLALL: its snapshots also take several vCPUs and the plug region (the window covers both).
pub const CELL_CAP_SNAPSHOT_ALL: u64 = 0x2000;
/// Gap 5.1: the image loads the RAM of a lazy RESTORE on first touch and calls `MEM_POPULATE`.
pub const CELL_CAP_SNAP_LAZY: u64 = 0x4000;
/// Gap 5.1 step 5: the image saves a state-only snapshot (`CELL_SNAP_OP_SHARED`) and restores one over
/// RAM the manager already shares with it, read-only (`FORK`, the copy on write of F1: `CELL_COW`).
pub const CELL_CAP_FORK: u64 = 0x8000;
/// Gap 5.1 step 5 (docs/CLONE_IDENTITY.md §6.4, the build's `CELL_VSOCK`): after a `FORK` restore the
/// image hands the child's MAC and IPv4 (`cell_config`) to the guest agent over vsock and reports the end
/// once (`VMM_REPORT_IDENTITY_DONE`).
pub const CELL_CAP_FORK_IDENTITY: u64 = 0x10000;
/// Gap 5.1 step 5, stand mutant (`make M1S_FORK_MUTANT=1`, the build's `UNO_FORK_MUTANT`): write
/// protection and shared mappings leave the RAM writable, so a fork's two guests write into the same
/// chunks. The stand must fail with it (docs/SNAP_CELL_51.md, "Step 5").
pub const FORK_MUTANT_RW: bool = option_env!("UNO_FORK_MUTANT").is_some();
/// Gap 4.3: the most RAM (chunks) a VM on a VMM image without `CELL_CAP_RAM_HIGH` boots with (1 GiB).
pub const RAM_LOW_MAX: u32 = 512;
/// C5.1: where the snapshot window appears in a cell (128 GiB; manager/sys/cell.h `CELL_SNAP_HVA`) and
/// the most it can be (two page directories: a 1 GiB guest's RAM plus the header, state and table).
const CELL_SNAP_HVA: u64 = 0x20_0000_0000;
const SNAP_WINDOW_MAX: u32 = 1024;
const CELL_SNAP_OP_SAVE: u64 = 1;
const CELL_SNAP_OP_RESTORE: u64 = 2;
const CELL_SNAP_OP_RUN: u64 = 3;
const CELL_SNAP_OP_HOLD: u64 = 4;
const CELL_SNAP_OP_LAZY: u64 = 0x100;
/// Gap 5.1 (cell.h): the RAM of this RESTORE is deferred — out of the guest's page tables until the
/// VMM has filled a chunk and called `MEM_POPULATE`. Never set without `CELL_SNAP_OP_LAZY`.
const CELL_SNAP_OP_POPULATE: u64 = 0x200;
/// Gap 5.1 step 5 (cell.h): with SAVE, the state alone (no RAM: it is shared with the fork's child);
/// with RESTORE, the RAM is already there, shared read-only (no `MEM_REQUEST`).
const CELL_SNAP_OP_SHARED: u64 = 0x400;
/// A SAVE's drain deadline where the model gives none, and the most the VMM takes (ms; cell.h).
pub const CELL_SNAP_DRAIN_MS_DEFAULT: u64 = 10000;
pub const CELL_SNAP_DRAIN_MS_MAX: u64 = 600000;
// the model's default is the VMM's, and within what the VMM takes
const _: () = assert!(vm_model::Config::new(1, 1).snap_drain_ms as u64 == CELL_SNAP_DRAIN_MS_DEFAULT);
const _: () = assert!(CELL_SNAP_DRAIN_MS_DEFAULT <= CELL_SNAP_DRAIN_MS_MAX);
/// `boot_arg` bit 9 (`cell_config.mode & 2`, manager/sys/cell_vmm.c CELL_MODE_PAUSE_TEST): the stand's PAUSE test VM.
const BOOT_ARG_PAUSE_TEST: u64 = 2 << 8;
const _: () = assert!(crate::lazy::LAZY_RAM_MAX == SNAP_RAM_MAX);
/// RAM chunks the S1 format takes (s1/snapshot.c MAX_CHUNKS).
const SNAP_RAM_MAX: u32 = 512;
/// `struct s1_header.total_size`, a u64 (cell.h `CELL_SNAP_TOTAL_SIZE_OFF`; the C side asserts the offset
/// and size in cell_vmm.c — the manager has no Rust copy of the header).
const SNAP_TOTAL_SIZE_OFF: u64 = 424;
const _: () = assert!(SNAP_TOTAL_SIZE_OFF == uno_ring::S1_TOTAL_SIZE_OFF as u64);
/// Stand hook of the C5.1 negative test (only with tests bit TEST_C5): a snapshot handle with this tag in bits 63:48 has the last
/// byte of its data flipped before a RESTORE maps it (the VMM must refuse it, the guest never runs).
pub const SNAP_DAMAGE_TAG: u64 = 0xBAD5;
/// Where the manager maps a window chunk for that.
const SNAP_POKE_VA: u64 = SCRATCH + 302 * LARGE;
pub const CELL_MAGIC: u64 = u64::from_le_bytes(*b"UNOCELL1");

static mut CELLS: [Cell; MAX_CELLS] = [const { Cell::new() }; MAX_CELLS];
/// Per cell: RAM index (the model's guest-physical chunk) -> pool chunk + 1.
static mut RAM: [[u16; RAM_MAX]; MAX_CELLS] = [[0; RAM_MAX]; MAX_CELLS];
const _: () = assert!(MAX_CHUNKS < u16::MAX as usize);
/// Per pool chunk: RAM index + 1 it backs (0: not RAM).
static mut CHUNK_GPA: [u32; MAX_CHUNKS] = [0; MAX_CHUNKS];
static mut BLOCK_FREE: [u32; MAX_BLOCKS] = [0; MAX_BLOCKS];
/// F1: RAM indexes below this can be shared by a fork (`ram_share`).
pub const FORK_RAM_MAX: usize = 512;
/// F1, per cell and RAM index: the first of the two slots (in the cell's arena) with the cell's own
/// copies of a shared chunk's frame capability (VSpace, nested page tables); 0: the cell maps the
/// chunk with the chunk's own two slots, as `ram_map` left them.
static mut SHARE: [[u32; FORK_RAM_MAX]; MAX_CELLS] = [[0; FORK_RAM_MAX]; MAX_CELLS];
/// F1: where the manager maps the two chunks of a copy on write.
const COW_SRC_VA: u64 = SCRATCH + 300 * LARGE;
const COW_DST_VA: u64 = SCRATCH + 301 * LARGE;
const _: () = assert!(2 + MAX_CELLS < 300);

/// The numbers a leak check compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inventory {
    pub chunks: u32,
    pub pool_chunks: u32,
    pub blocks_total: u32,
    pub blocks_free: u32,
    pub cells_in_use: u32,
}

pub struct SelBackend {
    pub kern: Kern,
    pub ka: KArena,
    cfg: MgrConfig,
    sb: SlotBlocks<'static>,
    mgr: Arena<2, 8, 1>,
    cells: &'static mut [Cell; MAX_CELLS],
    ram: &'static mut [[u16; RAM_MAX]; MAX_CELLS],
    chunk_gpa: &'static mut [u32; MAX_CHUNKS],
    share: &'static mut [[u32; FORK_RAM_MAX]; MAX_CELLS],
    images: [Option<Image>; MAX_IMAGES],
    /// Slot of the manager's endpoint and of a slot for short-lived capabilities.
    ep: u32,
    scratch: u32,
    n_chunks: u32,
    /// First slot of the arenas' slot blocks (after the chunks' untypeds and RAM frame slots).
    block_base: u32,
    /// Chunks below this belong to the manager itself; the pool starts here.
    pool_base: u32,
    cell_ipc_buffer: u64,
    devs: [Dev; MAX_DEV],
    n_dev: usize,
    /// MSI IRQ numbers in use (bit n = irq n).
    msi_irqs: u128,
    /// R2 of gap 2.3: the service VM's CNode of ring doorbells (0 = no service VM).
    svm_rings: u32,
    /// R3: the first capability of each block of copies of the service VM's sink frame
    /// (`ring_win::SINK_BLOCKS` blocks; copy `2 w + i` maps half `i` of window `w`).
    svm_sink: [u32; ring_win::SINK_BLOCKS],
    /// R3: ring windows the service VM's guest holds (bit w), told by `VMM_OP_RING_HOLD`.
    svm_held: [u64; ring_win::HELD_WORDS],
    /// R5: the sink's copies over the snapshot slots (copy `w * UCTL_SNAP_CHUNKS + j` maps chunk `j`
    /// of slot `w`), the slots the guest holds (bit w), and where the manager sees their headers
    /// (0: no service VM).
    svm_snap_sink: [u32; ring_win::SNAP_SINK_BLOCKS],
    svm_snap_held: u32,
    svm_board: u64,
    /// F-SINK: where the manager sees the ring board (0: no service VM), and the last generation it
    /// gave a ring attach (ring_win.rs; never 0 on the board).
    svm_ring_board: u64,
    ring_gen: u32,
    /// The manager's TSC rate for `CellConfig::tsc_hz` (0 until the calibration: the VMMs measure).
    tsc_hz: u64,
}

impl SelBackend {
    /// Take stock of what the system description gave us: carve the untypeds into 2 MiB chunks,
    /// make every chunk go through one retype + revoke (so that the kernel clears it at its first
    /// real use, see the design note on zeroing), set up the manager's own objects.
    pub fn new(cfg: MgrConfig, cell_ipc_buffer: u64) -> Result<Self, BackendError> {
        let kern = Kern { m_root: cfg.cnode_slot, m_bits: cfg.cnode_bits as u8 };
        let m_slots = 1u32 << kern.m_bits;
        let ut = obj(sel4::ObjectBlueprint::Untyped { size_bits: usize::from(CHUNK_BITS) });
        let mut n_chunks = 0u32;
        for u in cfg.untyped.iter().take(cfg.n_untyped as usize) {
            let mut left = 1u32 << (u[1] - u64::from(CHUNK_BITS)).min(20);
            while left > 0 {
                let n = left.min(256);
                if n_chunks + n > MAX_CHUNKS as u32 || CHUNK_BASE + 3 * (n_chunks + n) > m_slots {
                    return Err(BackendError(ERR_CONFIG));
                }
                kern.retype(k::root_cptr(u[0]), ut.ty, ut.api_size_bits, CHUNK_BASE + n_chunks, n).map_err(kerr)?;
                n_chunks += n;
                left -= n;
            }
        }
        let block_base = (CHUNK_BASE + 3 * n_chunks).next_multiple_of(BLOCK_SLOTS);
        let n_blocks = ((m_slots.saturating_sub(block_base)) / BLOCK_SLOTS).min(MAX_BLOCKS as u32) as usize;
        // SAFETY: `new` is called once, from the manager's only thread; these statics are not
        // referenced anywhere else.
        let (cells, ram, chunk_gpa, block_free, share) = unsafe {
            (
                &mut *core::ptr::addr_of_mut!(CELLS),
                &mut *core::ptr::addr_of_mut!(RAM),
                &mut *core::ptr::addr_of_mut!(CHUNK_GPA),
                &mut *core::ptr::addr_of_mut!(BLOCK_FREE),
                &mut *core::ptr::addr_of_mut!(SHARE),
            )
        };
        let sb = block_free
            .get_mut(..n_blocks)
            .and_then(|f| SlotBlocks::new(f, block_base, BLOCK_SLOTS))
            .ok_or(BackendError(ERR_CONFIG))?;
        let mut be = SelBackend {
            kern,
            ka: KArena { kern, retypes: 0, revokes: 0 },
            cfg,
            sb,
            mgr: Arena::new(),
            cells,
            ram,
            chunk_gpa,
            share,
            images: [None; MAX_IMAGES],
            ep: 0,
            scratch: 0,
            n_chunks,
            block_base,
            pool_base: 0,
            cell_ipc_buffer,
            devs: [Dev { bdf: 0, domain: 0, bars: [Bar::default(); MAX_BARS], n_bars: 0, msix_cap: 0, owner: None }; MAX_DEV],
            n_dev: 0,
            msi_irqs: 0,
            svm_rings: 0,
            svm_sink: [0; ring_win::SINK_BLOCKS],
            svm_held: [0; ring_win::HELD_WORDS],
            svm_snap_sink: [0; ring_win::SNAP_SINK_BLOCKS],
            svm_snap_held: 0,
            svm_board: 0,
            svm_ring_board: 0,
            ring_gen: 0,
            tsc_hz: 0,
        };
        // the manager's own arena: one metadata chunk
        be.scratch = be.mgr.slots::<u32>(&mut be.sb, 2).map_err(aerr)?;
        for c in 0..n_chunks {
            be.prime(c)?;
        }
        be.mgr.grant::<u32>(0).map_err(aerr)?;
        be.pool_base = 1;
        be.ep = be.mgr.alloc(&mut be.ka, &mut be.sb, obj(sel4::ObjectBlueprint::Endpoint), 1).map_err(aerr)?;
        let pd = be
            .mgr
            .alloc(&mut be.ka, &mut be.sb, x86(sel4::ObjectBlueprintX86::PageDirectory), 1)
            .map_err(aerr)?;
        k::pd_map(kern.cptr(pd), MK_VSPACE, SCRATCH).map_err(kerr)?;
        be.devices_init()?;
        Ok(be)
    }

    // ---- PCI devices ----------------------------------------------------------------------

    fn cfg_port(&self) -> Cptr {
        MK_BASE_IOPORT + self.cfg.cfg_ioport
    }

    /// A dword of the device's real configuration space (mechanism #1).
    fn pci_read32(&self, bdf: u16, off: u8) -> u32 {
        let a = 0x8000_0000 | u32::from(bdf) << 8 | u32::from(off & 0xFC);
        if k::ioport_out32(self.cfg_port(), 0xCF8, a).is_err() {
            return u32::MAX;
        }
        k::ioport_in32(self.cfg_port(), 0xCFC).unwrap_or(u32::MAX)
    }

    fn pci_write32(&self, bdf: u16, off: u8, v: u32) {
        let a = 0x8000_0000 | u32::from(bdf) << 8 | u32::from(off & 0xFC);
        if k::ioport_out32(self.cfg_port(), 0xCF8, a).is_ok() {
            let _ = k::ioport_out32(self.cfg_port(), 0xCFC, v);
        }
    }

    /// Take stock of the devices the system description gave: check each is there, find its MSI-X
    /// capability, and turn each BAR's untyped into one in M (so that it can be revoked).
    fn devices_init(&mut self) -> Result<(), BackendError> {
        let kern = self.kern;
        for d in self.cfg.dev.iter().take(self.cfg.n_dev as usize) {
            let bdf = d[0] as u16;
            let mut dev = Dev { bdf, domain: d[1] as u16, bars: [Bar::default(); MAX_BARS], n_bars: d[2] as usize, msix_cap: 0, owner: None };
            let id = self.pci_read32(bdf, 0);
            let (b, dv, f) = bdf_str(bdf);
            if id & 0xFFFF == 0xFFFF {
                println!("MGR|DEV {:02x}:{:02x}.{:x}: no device there, not assignable", b, dv, f);
                continue;
            }
            // the BARs where the firmware put them must be the frames this system was built with
            // (a different machine layout moves them: never hand out frames that are not the device's)
            let mut moved = None;
            for i in 0..dev.n_bars.min(MAX_BARS) {
                let w = d.get(3 + 6 * i..3 + 6 * i + 2).ok_or(BackendError(ERR_CONFIG))?;
                let reg = 0x10 + 4 * (w[0] as u8 & 7);
                let lo = self.pci_read32(bdf, reg);
                let mut at = u64::from(lo & !0xF);
                if lo & 0x7 == 0x4 {
                    at |= u64::from(self.pci_read32(bdf, reg + 4)) << 32;
                }
                if at != w[1] {
                    moved = Some((w[0], at, w[1]));
                    break;
                }
            }
            if let Some((index, at, want)) = moved {
                println!(
                    "MGR|DEV {:02x}:{:02x}.{:x}: BAR{} is at {:#x}, the system was built for {:#x}: not assignable",
                    b, dv, f, index, at, want
                );
                continue;
            }
            for (i, bar) in dev.bars.iter_mut().enumerate().take(dev.n_bars) {
                let w = d.get(3 + 6 * i..3 + 6 * i + 6).ok_or(BackendError(ERR_CONFIG))?;
                *bar = Bar { index: w[0] as u8, paddr: w[1], size_bits: w[2] as u8, ut: 0, addr: w[4], msix: w[5] != 0 };
                bar.ut = self.mgr.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
                let ut = obj(sel4::ObjectBlueprint::Untyped { size_bits: usize::from(bar.size_bits) });
                kern.retype(k::root_cptr(w[3]), ut.ty, ut.api_size_bits, bar.ut, 1).map_err(kerr)?;
            }
            let mut cap = (self.pci_read32(bdf, 0x34) & 0xFC) as u8;
            for _ in 0..48 {
                if cap == 0 {
                    break;
                }
                let h = self.pci_read32(bdf, cap);
                if h & 0xFF == 0x11 {
                    dev.msix_cap = cap;
                }
                cap = ((h >> 8) & 0xFC) as u8;
            }
            println!(
                "MGR|DEV {:02x}:{:02x}.{:x}: vendor {:#06x} device {:#06x}, IOMMU domain {}, {} BARs, MSI-X capability at {:#x}: assignable",
                b, dv, f, id & 0xFFFF, id >> 16, dev.domain, dev.n_bars, dev.msix_cap
            );
            for bar in dev.bars.iter().take(dev.n_bars) {
                println!(
                    "MGR|DEV {:02x}:{:02x}.{:x}: BAR{} at {:#x}, {} KiB -> {} {:#x}",
                    b, dv, f, bar.index, bar.paddr, 1u64 << (bar.size_bits - 10),
                    if bar.msix { "the VMM only (MSI-X table), at" } else { "the guest, GPA" }, bar.addr
                );
            }
            if let Some(slot) = self.devs.get_mut(self.n_dev) {
                *slot = dev;
                self.n_dev += 1;
            }
        }
        if self.n_dev > 0 {
            // a page table for the stand's "kick" mapping next to the fill window
            let pt = self.mgr.alloc(&mut self.ka, &mut self.sb, x86(sel4::ObjectBlueprintX86::PageTable), 1).map_err(aerr)?;
            k::pt_map(kern.cptr(pt), MK_VSPACE, SCRATCH_DEV).map_err(kerr)?;
        }
        Ok(())
    }

    fn dev_index(&self, bdf: u16) -> Option<usize> {
        self.devs.iter().take(self.n_dev).position(|d| d.bdf == bdf)
    }

    /// Give the device to the cell being built: an IOMMU domain over its RAM (mapped by `ram_map`),
    /// its BARs into the guest (the MSI-X table into the VMM only).
    fn dev_attach(&mut self, slot: Slot, bdf: u16) -> Result<(), BackendError> {
        let kern = self.kern;
        let di = self.dev_index(bdf).ok_or(BackendError(ERR_DEVICE))?;
        let dev = self.devs[di];
        if dev.owner.is_some() {
            return Err(BackendError(ERR_DEVICE));
        }
        // the root CNode capability in root slot r is named by r << 58 | r and addresses root slots with
        // depth 58 (manager/sys/meta.py, <cap_root_cnode>)
        let root_cnode = k::root_cptr(self.cfg.root_cnode_slot) | self.cfg.root_cnode_slot;
        let io_master = self.cfg.io_space_slot;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        macro_rules! alloc {
            ($o:expr, $n:expr) => {
                c.arena.alloc(&mut self.ka, &mut self.sb, $o, $n).map_err(aerr)?
            };
        }
        // the device's IOSpace, minted from the master with domain and BDF in the badge
        let ios = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
        kern.mint_from(ios, root_cnode, io_master, 58, u64::from(dev.domain) << 16 | u64::from(bdf)).map_err(kerr)?;
        c.dev = CellDev { dev: di + 1, iospace: ios, ..c.dev };
        // the tables at I/O address 0 down to the one whose entries are 2 MiB frames (RAM is mapped in
        // 2 MiB frames, one entry each): AMD-Vi levels 4, 3, 2 (amdvi/0002); VT-d the 3-level table the
        // kernel picks when the unit can (39-bit; QEMU, the test server), root and directory (vtx/0017).
        // With a 4-level VT-d table the first RAM frame fails to map and the VM is not created.
        for _ in 0..IOPT_AT_ZERO {
            let t = alloc!(x86(sel4::ObjectBlueprintX86::IOPageTable), 1);
            k::iopt_map(kern.cptr(t), kern.cptr(ios), 0).map_err(kerr)?;
        }
        let vs = kern.cptr(c.vspace);
        let ept = kern.cptr(c.ept);
        for (i, bar) in dev.bars.iter().enumerate().take(dev.n_bars) {
            let n = 1u32 << (bar.size_bits - 12);
            let first = c.arena.slots::<u32>(&mut self.sb, n).map_err(aerr)?;
            let small = x86(sel4::ObjectBlueprintX86::_4k);
            kern.retype(kern.cptr(bar.ut), small.ty, small.api_size_bits, first, n).map_err(kerr)?;
            c.dev.frames[i] = first;
            if bar.msix {
                let pt = alloc!(x86(sel4::ObjectBlueprintX86::PageTable), 1);
                k::pt_map(kern.cptr(pt), vs, bar.addr).map_err(kerr)?;
                for p in 0..n {
                    k::page_map_device(kern.cptr(first + p), vs, bar.addr + u64::from(p) * 0x1000).map_err(kerr)?;
                }
            } else {
                let gib = bar.addr >> 30;
                if gib >= 64 {
                    return Err(BackendError(ERR_RANGE));
                }
                if c.ept_pd & (1 << gib) == 0 {
                    let pd = alloc!(x86(sel4::ObjectBlueprintX86::EPTPageDirectory), 1);
                    k::ept_pd_map(kern.cptr(pd), ept, gib << 30).map_err(kerr)?;
                    c.ept_pd |= 1 << gib;
                }
                let pt = alloc!(x86(sel4::ObjectBlueprintX86::EPTPageTable), 1);
                k::ept_pt_map(kern.cptr(pt), ept, bar.addr & !(LARGE - 1)).map_err(kerr)?;
                for p in 0..n {
                    k::ept_page_map_device(kern.cptr(first + p), ept, bar.addr + u64::from(p) * 0x1000).map_err(kerr)?;
                }
            }
        }
        self.devs[di].owner = Some(slot);
        let (b, d, f) = bdf_str(bdf);
        println!(
            "MGR|DEV {:02x}:{:02x}.{:x} given to the VM in slot {}: IOMMU domain {} over its RAM, BARs mapped, configuration space and MSI through the manager",
            b, d, f, slot, dev.domain
        );
        Ok(())
    }

    /// VMM -> manager `VMM_OP_PCI_CFG`: one access to the configuration space of the cell's own
    /// device. Reads: anything. Writes: Command (memory, bus master, INTx disable) and the MSI-X
    /// enable and function mask only; BARs, capabilities and the rest stay the manager's.
    pub fn dev_cfg(&mut self, slot: Slot, mr0: u64, mr1: u64) -> (u64, u64) {
        use crate::svc::{VMM_E_BAD_ARG, VMM_E_DENIED, VMM_OK};
        let Some(c) = self.cells.get(usize::from(slot)) else { return (VMM_E_DENIED, 0) };
        let cd = c.dev;
        let Some(dev) = cd.dev.checked_sub(1).and_then(|i| self.devs.get(i)).copied() else { return (VMM_E_DENIED, 0) };
        if cd.silenced || c.state != CellState::Built {
            return (VMM_E_DENIED, 0);
        }
        let (off, width, write) = ((mr0 & 0xFF) as u8, ((mr0 >> 8) & 0xFF) as u8, (mr0 >> 16) & 1 == 1);
        if mr0 >> 17 != 0 || !matches!(width, 1 | 2 | 4) || (off % 4) + width > 4 || mr1 >> (8 * u32::from(width)) != 0 {
            return (VMM_E_BAD_ARG, 0);
        }
        let shift = 8 * u32::from(off % 4);
        let mask = if width == 4 { u32::MAX } else { ((1u32 << (8 * u32::from(width))) - 1) << shift };
        let cur = self.pci_read32(dev.bdf, off);
        if !write {
            return (VMM_OK, u64::from((cur & mask) >> shift));
        }
        let new = (cur & !mask) | ((mr1 as u32) << shift & mask);
        let dword = off & 0xFC;
        let allowed = if dword == PCI_COMMAND {
            // the guest's bits of Command; Status (RW1C) is written as 0
            Some((cur & 0xFFFF & !(CMD_MEMORY | CMD_MASTER | CMD_INTX_DISABLE)) | (new & (CMD_MEMORY | CMD_MASTER | CMD_INTX_DISABLE)))
        } else if dev.msix_cap != 0 && dword == dev.msix_cap {
            Some((cur & !MSIX_MC_BITS) | (new & MSIX_MC_BITS))
        } else {
            None
        };
        match allowed {
            Some(v) => {
                self.pci_write32(dev.bdf, dword, v);
                (VMM_OK, 0)
            }
            None => {
                if let Some(c) = self.cells.get_mut(usize::from(slot)) {
                    c.dev.refused_cfg += 1;
                    if c.dev.refused_cfg <= 4 {
                        println!("MGR|DEV write to configuration offset {:#x} by the VMM in slot {} refused", off, slot);
                    }
                }
                (VMM_E_DENIED, 0)
            }
        }
    }

    /// VMM -> manager `VMM_OP_MSI`: a host vector for MSI-X entry `entry` of the cell's device. The
    /// handler (IRQControl_GetMSI with this device's BDF: the kernel enables exactly the remapping
    /// entry (device, vector)) goes into the cell's CNode for channel `CELL_CH_MSI + entry`. Returns
    /// the CPU vector the VMM writes into the real table.
    pub fn dev_msi(&mut self, slot: Slot, entry: u64) -> (u64, u64) {
        use crate::svc::{VMM_E_BAD_ARG, VMM_E_DENIED, VMM_E_NO_MEMORY, VMM_OK};
        let kern = self.kern;
        let irq_control = k::root_cptr(self.cfg.irq_control_slot);
        let Some(c) = self.cells.get_mut(usize::from(slot)) else { return (VMM_E_DENIED, 0) };
        let Some(dev) = c.dev.dev.checked_sub(1).and_then(|i| self.devs.get(i)).copied() else { return (VMM_E_DENIED, 0) };
        if c.dev.silenced || c.state != CellState::Built {
            return (VMM_E_DENIED, 0);
        }
        let Some(e) = usize::try_from(entry).ok().filter(|e| *e < MAX_MSI) else { return (VMM_E_BAD_ARG, 0) };
        if c.dev.irq[e] != 0 {
            return (VMM_OK, u64::from(c.dev.irq[e]) + CPU_VECTOR_OFFSET);
        }
        let Some(irq) = (MSI_IRQ_FIRST..=MSI_IRQ_LAST).find(|i| self.msi_irqs & (1u128 << i) == 0) else {
            return (VMM_E_NO_MEMORY, 0);
        };
        let r = (|| {
            let h = c.arena.slots::<u32>(&mut self.sb, 1).map_err(|_| 0u32)?;
            k::irq_get_msi(irq_control, kern.m(), h, kern.m_bits, dev.bdf, entry, irq)?;
            c.dev.msi[e] = h;
            c.dev.irq[e] = irq as u8;
            let ch = CELL_CH_MSI + e as u32;
            let n = c.arena.slots::<u32>(&mut self.sb, 1).map_err(|_| 0u32)?;
            kern.mint(n, c.ntfn, rights(false, true, false), 1 << ch)?;
            k::irq_set_notification(kern.cptr(h), kern.cptr(n))?;
            kern.copy_into(c.cnode, CELL_CNODE_BITS, CELL_BASE_IRQ + ch, h, rights(true, true, true))
        })();
        match r {
            Ok(()) => {
                self.msi_irqs |= 1u128 << irq;
                let (b, d, f) = bdf_str(dev.bdf);
                println!(
                    "MGR|DEV {:02x}:{:02x}.{:x} MSI-X entry {} of the VM in slot {}: host vector {:#x} issued (remapping entry on)",
                    b, d, f, e, slot, irq + CPU_VECTOR_OFFSET
                );
                (VMM_OK, irq + CPU_VECTOR_OFFSET)
            }
            Err(err) => {
                println!("MGR|DEV MSI for entry {} of the VM in slot {} failed: {}", e, slot, err);
                (VMM_E_DENIED, 0)
            }
        }
    }

    /// First phase of taking a device back, on the kill path: every MSI handler deleted (the kernel
    /// clears the remapping entries), the device's IOSpace deleted (its IOMMU entry goes back to
    /// "deny": any DMA is refused and logged), bus mastering and MSI-X off. Memory and the BAR frames
    /// come back later (`vm_forget`).
    fn dev_silence(&mut self, slot: Slot) {
        let kern = self.kern;
        let pt_test = self.cfg.pt_test != 0;
        let scratch = self.scratch;
        let Some(c) = self.cells.get_mut(usize::from(slot)) else { return };
        let Some(di) = c.dev.dev.checked_sub(1) else { return };
        if c.dev.silenced {
            return;
        }
        let Some(dev) = self.devs.get(di).copied() else { return };
        let mut handlers = 0;
        for e in 0..MAX_MSI {
            if c.dev.msi[e] != 0 {
                let _ = kern.revoke(c.dev.msi[e]);
                let _ = kern.delete(c.dev.msi[e]);
                self.msi_irqs &= !(1u128 << c.dev.irq[e]);
                c.dev.msi[e] = 0;
                c.dev.irq[e] = 0;
                handlers += 1;
            }
        }
        if c.dev.iospace != 0 {
            let _ = kern.delete(c.dev.iospace);
            c.dev.iospace = 0;
        }
        c.dev.silenced = true;
        let cmd = self.pci_read32(dev.bdf, PCI_COMMAND);
        let (b, d, f) = bdf_str(dev.bdf);
        println!(
            "MGR|DEV {:02x}:{:02x}.{:x} of the killed VM in slot {} silenced: {} MSI handlers deleted (remapping entries off), IOMMU domain removed (DMA refused)",
            b, d, f, slot, handlers
        );
        let Some(c) = self.cells.get(usize::from(slot)) else { return };
        // Stand only: the device still has bus mastering and its queues point into the dead guest's
        // memory. Ring its first doorbell (virtio: BAR offset 0x3000, queue 0): it reads the queue, and
        // the IOMMU must refuse that and log it.
        let mut kicked = false;
        if pt_test {
            // (virtio: the device with an MSI-X table; another device's registers are left alone)
            let virtio = dev.msix_cap != 0;
            if let Some((i, bar)) = dev.bars.iter().enumerate().take(dev.n_bars).find(|(_, b)| virtio && !b.msix && b.size_bits >= 14) {
                let frame = c.dev.frames[i] + 3;
                let s = scratch + 1;
                if kern.copy(s, frame, rights(true, true, false)).is_ok() {
                    if k::page_map_device(kern.cptr(s), MK_VSPACE, SCRATCH_DEV).is_ok() {
                        // SAFETY: SCRATCH_DEV is now mapped uncached to the device's doorbell page;
                        // a 16-bit write is how a virtio driver notifies queue 0.
                        unsafe { core::ptr::write_volatile(SCRATCH_DEV as *mut u16, 0) };
                        kicked = true;
                        let _ = k::page_unmap(kern.cptr(s));
                    }
                    let _ = kern.delete(s);
                }
                let _ = bar;
            }
        }
        self.pci_write32(dev.bdf, PCI_COMMAND, cmd & 0xFFFF & !CMD_MASTER);
        if dev.msix_cap != 0 {
            let mc = self.pci_read32(dev.bdf, dev.msix_cap);
            self.pci_write32(dev.bdf, dev.msix_cap, mc & !MSIX_MC_BITS | 0x4000_0000);
        }
        println!(
            "MGR|DEV {:02x}:{:02x}.{:x} of the killed VM in slot {}: bus mastering off, MSI-X off{}",
            b, d, f, slot, if kicked { "; test: its doorbell was rung after the domain was removed" } else { "" }
        );
    }

    /// Second phase: the BAR frames (and with them every mapping of the device's memory) are revoked
    /// and the device is free for another VM.
    fn dev_release(&mut self, slot: Slot) {
        let kern = self.kern;
        let Some(c) = self.cells.get(usize::from(slot)) else { return };
        let Some(di) = c.dev.dev.checked_sub(1) else { return };
        if !c.dev.silenced {
            self.dev_silence(slot);
        }
        let Some(dev) = self.devs.get_mut(di) else { return };
        let mut ok = true;
        for bar in dev.bars.iter().take(dev.n_bars) {
            ok &= kern.revoke(bar.ut).is_ok();
        }
        dev.owner = None;
        let (b, d, f) = bdf_str(dev.bdf);
        println!("MGR|DEV {:02x}:{:02x}.{:x} taken back from slot {}: BAR frames revoked{}; free for another VM", b, d, f, slot, if ok { "" } else { " (revoke FAILED)" });
        if let Some(c) = self.cells.get_mut(usize::from(slot)) {
            c.dev = Cell::new().dev;
        }
    }

    /// Retype the whole chunk once and revoke it: the kernel now holds a non-zero watermark for
    /// it and clears all of it at the next retype. Also proves the chunk is completely free.
    fn prime(&mut self, chunk: u32) -> Result<(), BackendError> {
        self.ka.retype(chunk, large_frame(), self.scratch, 1).map_err(kerr)?;
        self.ka.revoke(chunk).map_err(kerr)
    }

    /// Kernel-side leak check of one pool chunk: a chunk with anything left in it cannot be
    /// retyped whole.
    pub fn chunk_is_free(&mut self, chunk: Chunk) -> bool {
        self.prime(self.pool_base + chunk).is_ok()
    }

    /// Number of capability slots in free slot blocks that are not empty (debug kernels; must be 0).
    pub fn stray_caps(&self) -> Option<u32> {
        if k::cap_identify(self.kern.m()) == u32::MAX {
            return None;
        }
        // Slots of blocks in use are skipped by looking at who owns them: the manager and the
        // live cells. With no live cell this sweeps everything but the manager's blocks.
        let mut stray = 0;
        // RAM frame slots: every chunk's revoke empties its two
        for s in CHUNK_BASE + self.n_chunks..CHUNK_BASE + 3 * self.n_chunks {
            if k::cap_identify(self.kern.cptr(s)) != 0 {
                stray += 1;
            }
        }
        let base = self.block_base;
        let mgr_slots = self.mgr.usage().blocks * BLOCK_SLOTS;
        for s in base + mgr_slots..base + self.sb.total() * BLOCK_SLOTS {
            if k::cap_identify(self.kern.cptr(s)) != 0 {
                stray += 1;
            }
        }
        Some(stray)
    }

    /// Chunks the pool (the model's `Pool`) may hand out.
    pub fn pool_chunks(&self) -> u32 {
        self.n_chunks - self.pool_base
    }

    pub fn inventory(&self) -> Inventory {
        Inventory {
            chunks: self.n_chunks,
            pool_chunks: self.pool_chunks(),
            blocks_total: self.sb.total(),
            blocks_free: self.sb.free(),
            cells_in_use: self.cells.iter().filter(|c| c.state != CellState::Empty).count() as u32,
        }
    }

    pub fn endpoint(&self) -> Cptr {
        self.kern.cptr(self.ep)
    }

    pub fn cell_usage(&self, slot: Slot) -> uno_arena::Usage {
        self.cells.get(usize::from(slot)).map(|c| c.arena.usage()).unwrap_or_default()
    }

    /// Register a built-in image: check it and build the shared frames of its read-only
    /// segments from chunks the manager keeps for good. Only before the pool is in use.
    pub fn add_image(&mut self, index: usize, elf: &'static [u8], vm: bool) -> Result<(), BackendError> {
        let mut img = image::parse(elf, vm).map_err(|_| BackendError(ERR_IMAGE))?;
        // CELLALL: an image with CELL_CAP_SMP is an SMP VMM wherever it sits (IMAGE_VMM)
        img.smp = index == IMAGE_VMM_SMP || img.caps & CELL_CAP_SMP != 0;
        for seg in img.segs.iter_mut().flatten().filter(|s| !s.writable) {
            if self.pool_base + seg.pages > self.n_chunks {
                return Err(BackendError(ERR_ARENA_MEMORY));
            }
            seg.slot = self.mgr.slots::<u32>(&mut self.sb, seg.pages).map_err(aerr)?;
            for p in 0..seg.pages {
                let chunk = self.pool_base;
                self.pool_base += 1;
                self.ka.retype(chunk, large_frame(), seg.slot + p, 1).map_err(kerr)?;
                let from = (u64::from(p) * LARGE) as usize;
                let bytes = seg.file.get(from..).unwrap_or(&[]);
                let bytes = bytes.get(..bytes.len().min(LARGE as usize)).unwrap_or(&[]);
                self.fill(seg.slot + p, bytes, None)?;
            }
        }
        *self.images.get_mut(index).ok_or(BackendError(ERR_IMAGE))? = Some(img);
        Ok(())
    }

    /// Map the (fresh, kernel-zeroed) 2 MiB frame in `slot` into the manager, copy `bytes` to its
    /// start, optionally put a cell configuration there, and unmap it again.
    fn fill(&mut self, slot: u32, bytes: &[u8], config: Option<&CellConfig>) -> Result<(), BackendError> {
        let frame = self.kern.cptr(slot);
        k::page_map(frame, MK_VSPACE, SCRATCH, true).map_err(kerr)?;
        // SAFETY: SCRATCH..SCRATCH + 2 MiB is now mapped writable to a frame nobody else has
        // mapped; `bytes` is at most 2 MiB (callers slice it) and does not overlap the frame.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), SCRATCH as *mut u8, bytes.len().min(LARGE as usize));
            if let Some(c) = config {
                cellcfg::put_config(SCRATCH as *mut u8, *c);
            }
        }
        k::page_unmap(frame).map_err(kerr)
    }

    // ---- F1: forks (docs/F1_FORK_DESIGN.md). Variant A of §2 (unmap and map again with other
    // rights), so the backend needs no kernel patch; the flag WRITE_PROTECT of DIRTY_LOG (svm/0015)
    // replaces it for the nested page tables once the VMM side exists.

    /// Where RAM index `gpa_chunk` of a built cell goes, its guest-physical address (B3: above the
    /// boot RAM, in the plug region), with the page directories for it in the cell's VSpace and
    /// nested page tables made on the way. Refuses an index that is already backed.
    fn ram_place(&mut self, slot: Slot, gpa_chunk: u32) -> Result<u64, BackendError> {
        let kern = self.kern;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let row = self.ram.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let entry = row.get_mut(gpa_chunk as usize).ok_or(BackendError(ERR_RANGE))?;
        if c.state != CellState::Built || *entry != 0 {
            return Err(BackendError(ERR_BAD_STATE));
        }
        let at = if c.ram_split != 0 { vmem_gpa_chunk(c.ram_split, gpa_chunk) } else { gpa_chunk };
        let gib = u64::from(at) >> 9;
        if gib >= 64 {
            return Err(BackendError(ERR_RANGE));
        }
        let vs = kern.cptr(c.vspace);
        let gpa = u64::from(at) << LARGE_BITS;
        if c.hva_pd & (1 << gib) == 0 {
            let pd = c
                .arena
                .alloc(&mut self.ka, &mut self.sb, x86(sel4::ObjectBlueprintX86::PageDirectory), 1)
                .map_err(aerr)?;
            k::pd_map(kern.cptr(pd), vs, RAM_HVA + (gib << 30)).map_err(kerr)?;
            c.hva_pd |= 1 << gib;
        }
        if c.vm && c.ept_pd & (1 << gib) == 0 {
            let pd = c
                .arena
                .alloc(&mut self.ka, &mut self.sb, x86(sel4::ObjectBlueprintX86::EPTPageDirectory), 1)
                .map_err(aerr)?;
            k::ept_pd_map(kern.cptr(pd), kern.cptr(c.ept), gib << 30).map_err(kerr)?;
            c.ept_pd |= 1 << gib;
        }
        Ok(gpa)
    }

    /// The two slots with which `slot` maps the chunk at `gpa_chunk`: its own copies of a shared
    /// chunk, or the chunk's own slots.
    fn frames_of(&self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(u32, u32), BackendError> {
        let own = self.share.get(usize::from(slot)).and_then(|r| r.get(gpa_chunk as usize)).copied().unwrap_or(0);
        if own != 0 {
            return Ok((own, own + 1));
        }
        let abs = self.pool_base + chunk;
        if abs >= self.n_chunks {
            return Err(BackendError(ERR_RANGE));
        }
        let f = CHUNK_BASE + self.n_chunks + 2 * abs;
        Ok((f, f + 1))
    }

    /// `Backend::ram_map`, and (5.1) `Backend::ram_map_deferred` with `deferred`: the chunk becomes a
    /// frame mapped in the cell's VSpace; its second capability goes into the nested page tables
    /// now, or stays unmapped and marked until `ram_populate`.
    fn ram_map_how(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk, deferred: bool) -> Result<(), BackendError> {
        let kern = self.kern;
        let abs = self.pool_base + chunk;
        if abs >= self.n_chunks {
            return Err(BackendError(ERR_RANGE));
        }
        let gpa = self.ram_place(slot, gpa_chunk)?;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let entry = self
            .ram
            .get_mut(usize::from(slot))
            .and_then(|row| row.get_mut(gpa_chunk as usize))
            .ok_or(BackendError(ERR_RANGE))?;
        let vs = kern.cptr(c.vspace);
        // the chunk's own two slots (empty: the chunk was revoked before it came to this cell)
        let f = CHUNK_BASE + self.n_chunks + 2 * abs;
        self.ka.retype(abs, large_frame(), f, 1).map_err(kerr)?;
        k::page_map(kern.cptr(f), vs, RAM_HVA + gpa, true).map_err(kerr)?;
        if c.vm {
            // a second capability to the same frame: one mapping per capability
            let f2 = f + 1;
            kern.copy(f2, f, rights(true, true, false)).map_err(kerr)?;
            if deferred {
                // 5.1: the guest's half waits for MEM_POPULATE (`ram_populate`)
                if !c.deferred.set(gpa_chunk) {
                    return Err(BackendError(ERR_RANGE));
                }
            } else {
                k::ept_page_map(kern.cptr(f2), kern.cptr(c.ept), gpa, true).map_err(kerr)?;
            }
            if c.dev.iospace != 0 && !c.dev.silenced {
                // and a third: the device's DMA reaches this chunk at I/O address = guest-physical
                let f3 = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
                kern.copy(f3, f, rights(true, true, false)).map_err(kerr)?;
                k::page_map_io(kern.cptr(f3), kern.cptr(c.dev.iospace), gpa).map_err(kerr)?;
            }
        }
        *entry = (chunk + 1) as u16;
        if let Some(g) = self.chunk_gpa.get_mut(chunk as usize) {
            *g = gpa_chunk + 1;
        }
        Ok(())
    }

    /// The guest-physical address of a backed RAM index (as `ram_place` chose it).
    fn ram_addr(&self, slot: Slot, gpa_chunk: u32) -> Result<u64, BackendError> {
        let c = self.cells.get(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let at = if c.ram_split != 0 { vmem_gpa_chunk(c.ram_split, gpa_chunk) } else { gpa_chunk };
        Ok(u64::from(at) << LARGE_BITS)
    }

    /// Map the chunk at `gpa_chunk` again, writable or not, in the cell's VSpace and nested page
    /// tables.
    fn ram_remap(&mut self, slot: Slot, gpa_chunk: u32, write: bool) -> Result<(), BackendError> {
        let kern = self.kern;
        let chunk = self.ram_lookup(slot, gpa_chunk).ok_or(BackendError(ERR_BAD_STATE))?;
        let (f, f2) = self.frames_of(slot, gpa_chunk, chunk)?;
        let gpa = self.ram_addr(slot, gpa_chunk)?;
        let c = self.cells.get(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        // 5.1: a deferred chunk has no mapping in the nested page tables to change (and is never
        // shared: the model forks no VM whose restore is still under way)
        if c.state != CellState::Built || c.dev.iospace != 0 || c.deferred.get(gpa_chunk) {
            return Err(BackendError(ERR_BAD_STATE));
        }
        let (vs, ept) = (kern.cptr(c.vspace), kern.cptr(c.ept));
        // on failure the mapping goes back to the rights it had
        k::page_unmap(kern.cptr(f)).map_err(kerr)?;
        if let Err(e) = k::page_map(kern.cptr(f), vs, RAM_HVA + gpa, write) {
            let _ = k::page_map(kern.cptr(f), vs, RAM_HVA + gpa, !write);
            return Err(kerr(e));
        }
        if c.vm {
            let back = |e: u32| {
                let _ = k::page_unmap(kern.cptr(f));
                let _ = k::page_map(kern.cptr(f), vs, RAM_HVA + gpa, !write);
                kerr(e)
            };
            k::page_unmap(kern.cptr(f2)).map_err(back)?;
            if let Err(e) = k::ept_page_map(kern.cptr(f2), ept, gpa, write) {
                let _ = k::ept_page_map(kern.cptr(f2), ept, gpa, !write);
                return Err(back(e));
            }
        }
        Ok(())
    }

    /// Take the cell's mappings of the chunk at `gpa_chunk` away (its own copies are deleted, the
    /// chunk's own slots only unmapped: the chunk's `Revoke` empties them).
    fn ram_drop(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        let kern = self.kern;
        let (f, f2) = self.frames_of(slot, gpa_chunk, chunk)?;
        let vm = self.cells.get(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?.vm;
        let own = self.share.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa_chunk as usize));
        match own {
            Some(e) if *e != 0 => {
                // deleting a mapped frame capability unmaps it
                kern.delete(f).map_err(kerr)?;
                kern.delete(f2).map_err(kerr)?;
                *e = 0;
            }
            _ => {
                k::page_unmap(kern.cptr(f)).map_err(kerr)?;
                if vm {
                    k::page_unmap(kern.cptr(f2)).map_err(kerr)?;
                }
            }
        }
        Ok(())
    }

    fn badge(&self, slot: Slot) -> u64 {
        let generation = self.cells.get(usize::from(slot)).map_or(0, |c| c.generation);
        u64::from(slot) | u64::from(generation) << 16
    }

    /// Slot and message kind of a badge from a cell, if the cell it names still exists.
    pub fn decode_badge(&self, badge: u64) -> Option<(Slot, u64)> {
        let slot = (badge & 0xffff) as Slot;
        let generation = (badge >> 16) as u32;
        let c = self.cells.get(usize::from(slot))?;
        (c.generation == generation && c.state == CellState::Built)
            .then_some((slot, (badge >> BADGE_KIND_SHIFT) & 0xf))
    }

    /// Conservative upper bound on CNode capability slots a cell of `img` and `spec` will take
    /// across `build()` plus on-demand startup/RAM mappings (`ram_place` page directories and PCI
    /// IOMMU frame copies), including block-boundary slack for multi-slot contiguous allocations.
    fn slots_needed(&self, img: &Image, spec: &VmSpec) -> Option<u32> {
        let index = (spec.boot_arg & 0xff) as usize;
        let vmem = index == IMAGE_VMM_MEM || img.caps & CELL_CAP_MEM_PLUG != 0;
        let ram_high = img.vm && img.caps & CELL_CAP_RAM_HIGH != 0;
        // Base cell objects in build(): root, cnode, tcb, sc, reply, ntfn, ntfn_timer, vspace,
        // 2*(pdpt+pd), pt, ipc, STACK_PAGES, plus (STACK_PAGES - 1) contiguous-block slack.
        let mut slots: u32 = 14u32
            .checked_add(STACK_PAGES)?
            .checked_add(STACK_PAGES.saturating_sub(1))?;
        if spec.console_ring.is_some() {
            slots = slots.checked_add(2)?;
        }
        for seg in img.segs.iter().flatten() {
            slots = slots.checked_add(seg.pages)?;
            if seg.writable {
                slots = slots.checked_add(1)?; // cfg_frame
            }
        }
        if img.smp && spec.vcpu_possible > 1 {
            // lock + up to 2 IPC page tables + 5 objects per vCPU (ipc, tcb, sc, ntfn, vcpu)
            let smp = 3u32.checked_add(u32::from(spec.vcpu_possible).checked_mul(5)?)?;
            slots = slots.checked_add(smp)?;
        }
        if img.vm {
            // ept + ept_pdpt + single-vCPU vcpu + ntfn_cmd
            slots = slots.checked_add(4)?;
        }
        let rings = self.ring_wanted(0, spec, img.caps);
        let n_rings = rings.iter().filter(|r| r.is_some()).count() as u32;
        if n_rings > 0 {
            // 1 ring PD + per ring: 3 contiguous copies (+2 slack) + 2 large frames
            slots = slots.checked_add(1)?.checked_add(n_rings.checked_mul(7)?)?;
        }
        // On-demand RAM page directories in ram_place (hva_pd + ept_pd per GiB touched).
        // Add +1 GiB slack when boot/plug RAM can cross the 3..4 GiB hole or alignment boundary.
        let gibs = spec.mem_possible_chunks.div_ceil(512).checked_add(if vmem || ram_high { 1 } else { 0 })?;
        let pd_per_gib = if img.vm { 2 } else { 1 };
        slots = slots.checked_add(gibs.checked_mul(pd_per_gib)?)?;
        if let Some(bdf) = spec.pci_dev {
            if let Some(di) = self.dev_index(bdf) {
                let dev = self.devs[di];
                // IOSpace + IOPT levels + MSI handlers (2 slots each) + per-RAM-chunk IOMMU copy f3
                slots = slots
                    .checked_add(1 + IOPT_AT_ZERO as u32)?
                    .checked_add(2 * MAX_MSI as u32)?
                    .checked_add(spec.mem_possible_chunks)?;
                for bar in dev.bars.iter().take(dev.n_bars) {
                    if bar.size_bits < 12 || bar.size_bits >= 32 {
                        return None;
                    }
                    let n = 1u32 << (bar.size_bits - 12);
                    // n contiguous frames + (n - 1) slack + up to 2 page tables (PD + PT)
                    slots = slots.checked_add(n)?.checked_add(n.saturating_sub(1))?.checked_add(2)?;
                }
            }
        }
        Some(slots)
    }

    fn build(&mut self, slot: Slot, spec: &VmSpec) -> Result<(), BackendError> {
        let r = self.build_inner(slot, spec);
        if r.is_err() {
            if let Some(c) = self.cells.get_mut(usize::from(slot)) {
                c.arena.unreserve(&mut self.sb);
            }
        }
        r
    }

    fn build_inner(&mut self, slot: Slot, spec: &VmSpec) -> Result<(), BackendError> {
        let kern = self.kern;
        let index = (spec.boot_arg & 0xff) as usize;
        let img = (*self.images.get(index).ok_or(BackendError(ERR_NO_IMAGE))?).ok_or(BackendError(ERR_NO_IMAGE))?;
        let needed_slots = self.slots_needed(&img, spec).ok_or(BackendError(ERR_ARENA_SLOTS))?;
        // B3: the virtio-mem VMM boots the guest with the ceiling (below 3 GiB, the rest from 4 GiB) and
        // plugs the rest of `possible` above it
        // (CELLALL: or an image with CELL_CAP_MEM_PLUG, the plain one)
        let vmem = index == IMAGE_VMM_MEM || img.caps & CELL_CAP_MEM_PLUG != 0;
        // The stand's PAUSE test VM (only with tests bit TEST_PAUSE; boot_arg bit 9 on the plain VMM image,
        // manager/sel4/ctl/src/pause.rs): no snapshots, so its PAUSE is TCB_Suspend as on every other image
        let pause_test =
            self.cfg.tests & crate::cfg::TEST_PAUSE != 0 && index == IMAGE_VMM && spec.boot_arg & BOOT_ARG_PAUSE_TEST != 0;
        if vmem && spec.mem_possible_chunks as usize > RAM_MAX {
            return Err(BackendError(ERR_RANGE));
        }
        // R2/R4 of gap 2.3: the disk and network ring windows, where the service VM can serve them and the
        // image has virtio-blk / virtio-net on them
        let rings = self.ring_wanted(slot, spec, img.caps);
        let badge = self.badge(slot);
        let scratch = self.scratch;
        let ep = self.ep;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        if c.state != CellState::Granted {
            return Err(BackendError(ERR_BAD_STATE));
        }
        // several vCPUs need the SMP VMM; the SMP VMM takes any number up to its build limit
        if spec.vcpu_possible > 1 && !img.smp {
            return Err(BackendError(ERR_UNSUPPORTED));
        }
        if usize::from(spec.vcpu_possible) > CELL_MAX_VCPUS || spec.vcpu_online > spec.vcpu_possible {
            return Err(BackendError(ERR_RANGE));
        }
        // uno-ctl 1.3: a profile or a console ring only on a VMM image that can do them (the model asks
        // by `features()`, which looks at the default VMM image; another image may lack them)
        if spec.cpu_profile != 0 && img.caps & CELL_CAP_CPU_PROFILE == 0 {
            return Err(BackendError(ERR_UNSUPPORTED));
        }
        if spec.console_ring.is_some() && img.caps & CELL_CAP_CONSOLE_RING == 0 {
            return Err(BackendError(ERR_UNSUPPORTED));
        }
        if spec.console_ring.is_some() && img.segs.iter().flatten().any(|s| s.vaddr + u64::from(s.pages) * LARGE > CONSOLE_HVA) {
            return Err(BackendError(ERR_CONFIG));
        }
        // G9c: reserve the full upper bound of slot blocks (build + on-demand ram_place/IOMMU)
        // so back-to-back CREATEs cannot overcommit SlotBlocks before first MEM_REQUEST.
        c.arena.reserve_slots::<u32>(&mut self.sb, needed_slots).map_err(aerr)?;
        c.vm = img.vm;
        c.caps = if pause_test { img.caps & !CELL_CAP_SNAPSHOT } else { img.caps };
        // A VM with one possible vCPU is laid out as on the single-vCPU VMM even on an SMP image (CELLALL:
        // IMAGE_VMM itself has CELL_CAP_SMP): libvmm keeps that vCPU on the PD's main thread, which enters
        // the guest from libmicrokit's loop (x2 smp.h, vmm_smp_start_threads() starts no thread for one),
        // so its VCPU object must be bound to the main thread. A vCPU thread for it instead left the main
        // thread's VMEnter without a VCPU: the VMM faulted at the guest's first entry (cellall,
        // R2/R4 VMs with 1 vCPU stopped with reason VMM_FAULT).
        c.smp = img.smp && spec.vcpu_possible > 1;
        c.vmem_boot = if vmem { spec.mem_max_chunks } else { 0 };
        c.ram_split = if img.vm && img.caps & CELL_CAP_RAM_HIGH != 0 { spec.mem_max_chunks } else { 0 };
        c.vcpus = if c.smp { spec.vcpu_possible } else { 0 };
        c.ram_chunks = spec.mem_max_chunks;
        // CELLALL: the plug region the VMM puts above the boot RAM (cell_vmm.c vmem_init: `possible - boot`
        // rounded up to the 128 MiB of CELL_VMEM_ALIGN_CHUNKS); a snapshot window covers it too
        c.plug_chunks = if vmem && spec.mem_possible_chunks > spec.mem_max_chunks {
            (spec.mem_possible_chunks - spec.mem_max_chunks).div_ceil(CELL_VMEM_ALIGN_CHUNKS) * CELL_VMEM_ALIGN_CHUNKS
        } else {
            0
        };
        // not started: RESUME (a cold boot) or RESTORE (C5.1) starts the main thread
        c.suspended = true;
        macro_rules! alloc {
            ($o:expr, $n:expr) => {
                c.arena.alloc(&mut self.ka, &mut self.sb, $o, $n).map_err(aerr)?
            };
        }
        let all = || rights(true, true, true);

        // CSpace: root CNode whose slot 0 leads to the Microkit CNode behind a guard
        let root = alloc!(obj(sel4::ObjectBlueprint::CNode { size_bits: usize::from(CELL_ROOT_BITS) }), 1);
        let cnode = alloc!(obj(sel4::ObjectBlueprint::CNode { size_bits: usize::from(CELL_CNODE_BITS) }), 1);
        let guard = sel4::CNodeCapData::new(0, usize::from(64 - CELL_ROOT_BITS - CELL_CNODE_BITS)).into_word();
        kern.mint_into(root, CELL_ROOT_BITS, 0, cnode, all(), guard).map_err(kerr)?;
        c.root = root;

        let tcb = alloc!(obj(sel4::ObjectBlueprint::Tcb), 1);
        let sc = alloc!(obj(sel4::ObjectBlueprint::SchedContext { size_bits: SC_BITS }), 1);
        let reply = alloc!(obj(sel4::ObjectBlueprint::Reply), 1);
        let ntfn = alloc!(obj(sel4::ObjectBlueprint::Notification), 1);
        c.tcb = tcb;
        c.sc = sc;
        c.cnode = cnode;
        c.ntfn = ntfn;
        // derived from the cell's own notification: goes away with the arena
        let ntfn_timer = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
        kern.mint(ntfn_timer, ntfn, rights(false, true, false), 1 << CELL_CH_TIMER).map_err(kerr)?;
        c.ntfn_timer = ntfn_timer;

        // VSpace: the image area (first GiB), the RAM window (on demand), the top (stack, IPC buffer)
        let vspace = alloc!(x64(sel4::ObjectBlueprintX64::PML4), 1);
        c.vspace = vspace;
        let vs = kern.cptr(vspace);
        k::asid_assign(k::root_cptr(self.cfg.asid_pool_slot), vs).map_err(kerr)?;
        let ipc_buf = self.cell_ipc_buffer;
        let stack_top = ipc_buf - 0x1000;
        for base in [0u64, ipc_buf] {
            let pdpt = alloc!(x64(sel4::ObjectBlueprintX64::PDPT), 1);
            k::pdpt_map(kern.cptr(pdpt), vs, base).map_err(kerr)?;
            let pd = alloc!(x86(sel4::ObjectBlueprintX86::PageDirectory), 1);
            k::pd_map(kern.cptr(pd), vs, base).map_err(kerr)?;
        }
        let pt = alloc!(x86(sel4::ObjectBlueprintX86::PageTable), 1);
        k::pt_map(kern.cptr(pt), vs, ipc_buf).map_err(kerr)?;
        let small = x86(sel4::ObjectBlueprintX86::_4k);
        let ipc = alloc!(small, 1);
        k::page_map(kern.cptr(ipc), vs, ipc_buf, true).map_err(kerr)?;
        let stack = alloc!(small, STACK_PAGES);
        for i in 0..STACK_PAGES {
            let va = stack_top - u64::from(STACK_PAGES - i) * 0x1000;
            k::page_map(kern.cptr(stack + i), vs, va, true).map_err(kerr)?;
        }

        // the image: shared read-only frames, private writable ones
        let config = CellConfig {
            magic: CELL_MAGIC,
            vm_id: spec.vm_id,
            incarnation: spec.incarnation,
            mode: (spec.boot_arg >> 8) & 0xff,
            arg: spec.boot_arg >> 16,
            ram_hva: RAM_HVA,
            ram_max: u64::from(spec.mem_max_chunks) << CHUNK_BITS,
            ram_possible: u64::from(spec.mem_possible_chunks) << CHUNK_BITS,
            vcpu_possible: u64::from(spec.vcpu_possible),
            vcpu_target: u64::from(spec.vcpu_online),
            cmd_seq: 0,
            pci_dev: spec.pci_dev.map_or(0, |d| 0x8000_0000 | u64::from(d)),
            mem_target: u64::from(spec.mem_max_chunks) << CHUNK_BITS,
            caps: img.caps,
            power: 0,
            guest_mac: mac_word(spec.guest_mac),
            guest_ip4: ip4_word(spec.guest_ip4),
            console_hva: if spec.console_ring.is_some() { CONSOLE_HVA } else { 0 },
            console_size: if spec.console_ring.is_some() { LARGE } else { 0 },
            cpu_profile: spec.cpu_profile,
            snap_hva: 0,
            snap_size: 0,
            snap_op: 0,
            disk_ring_hva: if rings[0].is_some() { ring_win::ring_hva(0) } else { 0 },
            net_ring_hva: if rings[1].is_some() { ring_win::ring_hva(1) } else { 0 },
            snap_drain_ms: 0,
            // the TSC now: the VMM counts the time since from here (one TSC for the whole machine)
            wall_clock_ns: spec.wall_clock_ns,
            wall_clock_tsc: if spec.wall_clock_ns != 0 { k::rdtsc() } else { 0 },
            tsc_hz: self.tsc_hz,
            tsc_tol_ppm: TSC_TOL_PPM,
        };
        // uno-ctl 1.3: the console ring window (the stand's substitute for the service VM's pages):
        // a metadata chunk as one large frame, in the cell and in the manager (its own capability)
        if spec.console_ring.is_some() {
            let chunk = c.arena.take_meta().ok_or(BackendError(ERR_ARENA_MEMORY))?;
            let f = c.arena.alloc_whole(&mut self.ka, &mut self.sb, chunk, large_frame()).map_err(aerr)?;
            k::page_map(kern.cptr(f), vs, CONSOLE_HVA, true).map_err(kerr)?;
            let cf = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
            kern.copy(cf, f, rights(true, true, false)).map_err(kerr)?;
            k::page_map(kern.cptr(cf), MK_VSPACE, console_va(slot), true).map_err(kerr)?;
            c.console_frame = cf;
            c.console_tail = 0;
            c.console_seen = false;
        }
        for seg in img.segs.iter().flatten() {
            for p in 0..seg.pages {
                let va = seg.vaddr + u64::from(p) * LARGE;
                if seg.writable {
                    let chunk = c.arena.take_meta().ok_or(BackendError(ERR_ARENA_MEMORY))?;
                    let f = c.arena.alloc_whole(&mut self.ka, &mut self.sb, chunk, large_frame()).map_err(aerr)?;
                    let from = (u64::from(p) * LARGE) as usize;
                    let bytes = seg.file.get(from..).unwrap_or(&[]);
                    let bytes = bytes.get(..bytes.len().min(LARGE as usize)).unwrap_or(&[]);
                    // (inlined `fill`: `c` borrows `self.cells`)
                    let frame = kern.cptr(f);
                    k::page_map(frame, MK_VSPACE, SCRATCH, true).map_err(kerr)?;
                    // SAFETY: as in `fill`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), SCRATCH as *mut u8, bytes.len());
                        if p == 0 {
                            cellcfg::put_config(SCRATCH as *mut u8, config);
                        }
                    }
                    k::page_unmap(frame).map_err(kerr)?;
                    k::page_map(frame, vs, va, true).map_err(kerr)?;
                    if p == 0 {
                        // the manager's own capability to the configuration frame, for commands
                        let cf = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
                        kern.copy(cf, f, rights(true, true, false)).map_err(kerr)?;
                        c.cfg_frame = cf;
                    }
                } else {
                    let s = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
                    if !c.arena.foreign_room() {
                        return Err(BackendError(ERR_ARENA_LIMIT));
                    }
                    kern.copy(s, seg.slot + p, rights(true, false, false)).map_err(kerr)?;
                    c.arena.note_foreign::<u32>(s).map_err(aerr)?;
                    k::page_map(kern.cptr(s), vs, va, false).map_err(kerr)?;
                }
            }
        }

        // vCPU threads (SMP VMM): TCB, scheduling context, bound notification, IPC buffer, VCPU
        let smp_vcpus = usize::from(c.vcpus);
        let mut vcpu_objs = [(0u32, 0u32, 0u32, 0u32, 0u32); CELL_MAX_VCPUS];
        if smp_vcpus > 0 {
            let lock = alloc!(obj(sel4::ObjectBlueprint::Notification), 1);
            kern.copy_into(cnode, CELL_CNODE_BITS, CELL_VMM_LOCK, lock, rights(true, true, false)).map_err(kerr)?;
            let mut pt_at = [u64::MAX; 2];
            for (v, o) in vcpu_objs.iter_mut().enumerate().take(smp_vcpus) {
                let va = ipc_buf - VCPU_IPCBUF_BELOW + v as u64 * 0x2000;
                if va >> 30 != ipc_buf >> 30 {
                    return Err(BackendError(ERR_CONFIG));
                }
                let region = va >> 21;
                if !pt_at.contains(&region) {
                    let free = pt_at.iter_mut().find(|r| **r == u64::MAX).ok_or(BackendError(ERR_CONFIG))?;
                    let pt = alloc!(x86(sel4::ObjectBlueprintX86::PageTable), 1);
                    k::pt_map(kern.cptr(pt), vs, va).map_err(kerr)?;
                    *free = region;
                }
                let ipcf = alloc!(small, 1);
                k::page_map(kern.cptr(ipcf), vs, va, true).map_err(kerr)?;
                let vt = alloc!(obj(sel4::ObjectBlueprint::Tcb), 1);
                let vsc = alloc!(obj(sel4::ObjectBlueprint::SchedContext { size_bits: SC_BITS }), 1);
                let vn = alloc!(obj(sel4::ObjectBlueprint::Notification), 1);
                let vc = alloc!(x86(sel4::ObjectBlueprintX86::VCpu), 1);
                *o = (vt, vsc, vn, vc, ipcf);
                c.vcpu_tcb[v] = vt;
                c.vcpu_sc[v] = vsc;
            }
        }

        // the threads
        let fault_ep = kern.cptr(scratch);
        kern.mint(scratch, ep, rights(false, true, true), BADGE_FAULT | badge).map_err(kerr)?;
        let r = (|| {
            k::tcb_set_space(kern.cptr(tcb), fault_ep, kern.cptr(root), vs)?;
            k::sched_configure(
                k::root_cptr(self.cfg.sched_control_slot),
                kern.cptr(sc),
                DEFAULT_PERIOD_US,
                DEFAULT_PERIOD_US,
                u64::from(slot),
            )?;
            k::tcb_set_sched_params(
                kern.cptr(tcb),
                k::root_cptr(self.cfg.tcb_slot),
                0,
                if slot == SVM_SLOT { svm_cell::SVM_PRIO } else { CELL_PRIO },
                kern.cptr(sc),
                fault_ep,
            )?;
            // vCPU threads get no scheduling context here: a vCPU runs only once `vcpu_configure`
            // has given it a budget (an unconfigured one must not be bound to a thread)
            for (vt, ..) in vcpu_objs.iter().take(smp_vcpus) {
                k::tcb_set_space(kern.cptr(*vt), fault_ep, kern.cptr(root), vs)?;
                k::tcb_set_sched_params(kern.cptr(*vt), k::root_cptr(self.cfg.tcb_slot), 0, CELL_PRIO, 0, fault_ep)?;
            }
            Ok(())
        })();
        let _ = kern.delete(scratch);
        r.map_err(kerr)?;
        k::tcb_set_ipc_buffer(kern.cptr(tcb), ipc_buf, kern.cptr(ipc)).map_err(kerr)?;
        k::tcb_bind_notification(kern.cptr(tcb), kern.cptr(ntfn)).map_err(kerr)?;

        // what the cell can name: its notification, a reply object, the manager (two channels)
        kern.copy_into(cnode, CELL_CNODE_BITS, CELL_INPUT, ntfn, rights(true, false, false)).map_err(kerr)?;
        kern.copy_into(cnode, CELL_CNODE_BITS, CELL_REPLY, reply, all()).map_err(kerr)?;
        for (ch, kind) in [(CELL_CH_MANAGER, KIND_CONTROL), (CELL_CH_TIMER, KIND_TIMER)] {
            let b = BADGE_CALL | kind << BADGE_KIND_SHIFT | badge;
            kern.mint_into(cnode, CELL_CNODE_BITS, CELL_BASE_EP + ch, ep, rights(false, true, true), b)
                .map_err(kerr)?;
        }

        if img.vm {
            let ept = alloc!(x64(sel4::ObjectBlueprintX64::EPTPML4), 1);
            c.ept = ept;
            k::asid_assign(k::root_cptr(self.cfg.asid_pool_slot), kern.cptr(ept)).map_err(kerr)?;
            let pdpt = alloc!(x64(sel4::ObjectBlueprintX64::EPTPDPT), 1);
            k::ept_pdpt_map(kern.cptr(pdpt), kern.cptr(ept), 0).map_err(kerr)?;
            if smp_vcpus == 0 {
                // one vCPU: the main thread enters the guest
                let vcpu = alloc!(x86(sel4::ObjectBlueprintX86::VCpu), 1);
                k::vcpu_set_tcb(kern.cptr(vcpu), kern.cptr(tcb)).map_err(kerr)?;
                k::tcb_set_ept_root(kern.cptr(tcb), kern.cptr(ept)).map_err(kerr)?;
                kern.copy_into(cnode, CELL_CNODE_BITS, CELL_BASE_VCPU, vcpu, all()).map_err(kerr)?;
            }
            // several: every vCPU on its own thread, in the slots libvmm's smp.h names
            for (v, (vt, _, vn, vc, ipcf)) in vcpu_objs.iter().enumerate().take(smp_vcpus) {
                let (v, va) = (v as u32, ipc_buf - VCPU_IPCBUF_BELOW + v as u64 * 0x2000);
                k::tcb_set_ipc_buffer(kern.cptr(*vt), va, kern.cptr(*ipcf)).map_err(kerr)?;
                k::tcb_bind_notification(kern.cptr(*vt), kern.cptr(*vn)).map_err(kerr)?;
                k::vcpu_set_tcb(kern.cptr(*vc), kern.cptr(*vt)).map_err(kerr)?;
                k::tcb_set_ept_root(kern.cptr(*vt), kern.cptr(ept)).map_err(kerr)?;
                kern.copy_into(cnode, CELL_CNODE_BITS, CELL_BASE_VM_TCB + v, *vt, all()).map_err(kerr)?;
                kern.copy_into(cnode, CELL_CNODE_BITS, CELL_BASE_VCPU + v, *vc, all()).map_err(kerr)?;
                kern.copy_into(cnode, CELL_CNODE_BITS, CELL_VCPU_NTFN + v, *vn, rights(true, true, false))
                    .map_err(kerr)?;
            }
            // commands (SET_VCPUS, SET_MEM_MAX): every VMM has the channel
            let nc = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
            kern.mint(nc, ntfn, rights(false, true, false), 1 << CELL_CH_CMD).map_err(kerr)?;
            c.ntfn_cmd = nc;
        }

        k::tcb_start_regs(kern.cptr(tcb), img.entry, stack_top, 0).map_err(kerr)?;
        c.state = CellState::Built;
        self.rings_attach(slot, rings, spec)?;
        if let Some(bdf) = spec.pci_dev {
            if !img.vm {
                return Err(BackendError(ERR_DEVICE));
            }
            self.dev_attach(slot, bdf)?;
        }
        Ok(())
    }

    /// Signal the timer channel of a cell (the sDDF timer protocol's "timeout" notification).
    pub fn notify_timer(&self, slot: Slot) {
        if let Some(c) = self.cells.get(usize::from(slot)) {
            if c.state == CellState::Built && c.ntfn_timer != 0 {
                k::signal(self.kern.cptr(c.ntfn_timer));
            }
        }
    }

    /// The manager's TSC rate, once calibrated (selftest.rs): for the cells built from now on
    /// (`CellConfig::tsc_hz` at CREATE), and written into the cells already built (at boot: only the
    /// service VM's, which has not started yet; its VMM reads the word at start).
    pub fn set_tsc_hz(&mut self, hz: u64) {
        self.tsc_hz = hz;
        for slot in 0..MAX_CELLS {
            let built = self.cells.get(slot).is_some_and(|c| c.state == CellState::Built && c.cfg_frame != 0);
            if built {
                let _ = self.cfg_write(slot as Slot, &[cellcfg::tsc_hz_word(hz)]);
            }
        }
    }

    /// Write one word of a cell's configuration while the cell runs (map the frame for a moment).
    fn cfg_write(&mut self, slot: Slot, words: &[(u64, u64)]) -> Result<(), BackendError> {
        let kern = self.kern;
        let c = self.cells.get(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        if c.state != CellState::Built || c.cfg_frame == 0 {
            return Err(BackendError(ERR_BAD_STATE));
        }
        let frame = kern.cptr(c.cfg_frame);
        k::page_map(frame, MK_VSPACE, SCRATCH, true).map_err(kerr)?;
        // SAFETY: SCRATCH..SCRATCH + 2 MiB is mapped writable to the cell's configuration frame;
        // every offset is inside `CellConfig` at its start, 8-byte aligned. The cell reads these
        // words concurrently, which volatile single-word writes tolerate (it reads `cmd_seq`
        // first and the rest after; we write the rest first and `cmd_seq` last).
        unsafe { cellcfg::put_words(SCRATCH as *mut u8, words) }
        k::page_unmap(frame).map_err(kerr)
    }

    /// uno-ctl 1.3: new bytes of a VM's console ring (docs/V13_VMM_REPORT.md §2.4), as many as fit
    /// `out`; `None` if the VM has no ring or the VMM has not written a valid header yet. The reader
    /// that fell behind by more than the ring skips to the oldest byte still there (`lost`).
    pub fn console_read(&mut self, slot: Slot, out: &mut [u8]) -> Option<ConsoleRead> {
        let c = self.cells.get_mut(usize::from(slot))?;
        if c.state != CellState::Built || c.console_frame == 0 {
            return None;
        }
        let base = console_va(slot);
        // SAFETY: `base..base + 2 MiB` is mapped to the ring frame for as long as `console_frame`
        // is set (vm_forget unmaps it first). The VMM writes concurrently: header words are read
        // volatile, `head` before the data it covers (the VMM stores `head` after the data).
        let (magic, size, head) = unsafe {
            (
                core::ptr::read_volatile(base as *const u32),
                core::ptr::read_volatile((base + 4) as *const u32),
                core::ptr::read_volatile((base + 8) as *const u64),
            )
        };
        if magic != UCON_MAGIC {
            return None;
        }
        // the header words are the VMM's (hostile): ucon::plan checks them, proved by Kani
        let p = ucon::plan(size, head, c.console_tail, out.len(), LARGE)?;
        let first = !c.console_seen;
        c.console_seen = true;
        for (i, b) in out.iter_mut().enumerate().take(p.n) {
            let at = base + ucon::offset(&p, i, size);
            // SAFETY: inside the data area of the mapped frame: ucon::offset < 64 + size <= 2 MiB
            // for every i < p.n (manager/seams, harness ucon_plan_total).
            *b = unsafe { core::ptr::read_volatile(at as *const u8) };
        }
        c.console_tail = ucon::next_tail(&p);
        Some(ConsoleRead { n: p.n, lost: p.lost, size, first })
    }

    /// vCPU threads of a cell and their state, for the stand's diagnostics.
    pub fn vcpu_info(&self, slot: Slot) -> (u16, u32, u32) {
        self.cells.get(usize::from(slot)).map_or((0, 0, 0), |c| (c.vcpus, c.sc_bound, c.paused))
    }

    /// True if the slot holds a VMM cell (as opposed to a test payload).
    /// F1: the RAM index whose chunk a fault of `slot`'s threads at `addr` hit, if `addr` is in its
    /// RAM window (the inverse of `ram_place`).
    pub fn ram_index_at(&self, slot: Slot, addr: u64) -> Option<u32> {
        let c = self.cells.get(usize::from(slot))?;
        let at = u32::try_from(addr.checked_sub(RAM_HVA)? >> LARGE_BITS).ok()?;
        if c.ram_split != 0 {
            vmem_index_at(c.ram_split, at)
        } else {
            Some(at)
        }
    }

    pub fn is_vm(&self, slot: Slot) -> bool {
        self.cells.get(usize::from(slot)).is_some_and(|c| c.state == CellState::Built && c.vm)
    }

    fn cell_mut(&mut self, slot: Slot) -> Result<&mut Cell, BackendError> {
        self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))
    }

    /// C5.1: write a snapshot operation into the cell's configuration (the window and, for a SAVE,
    /// the drain deadline; the operation with the command counter, then `cmd_seq`) and signal the
    /// command channel.
    fn snap_tell(&mut self, slot: Slot, op: u64, hva: u64, size: u64, drain_ms: u64) -> Result<(), BackendError> {
        let c = self.cells.get(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let (seq, ntfn) = (c.cmd_seq + 1, c.ntfn_cmd);
        let words = [
            (CFG_SNAP_HVA, hva),
            (CFG_SNAP_SIZE, size),
            (CFG_SNAP_DRAIN_MS, drain_ms.min(CELL_SNAP_DRAIN_MS_MAX)),
            (CFG_SNAP_OP, op | seq << 16),
            (CFG_CMD_SEQ, seq),
        ];
        // RUN and HOLD keep the window words as they are
        let words = if op == CELL_SNAP_OP_RUN || op == CELL_SNAP_OP_HOLD { &words[3..] } else { &words[..] };
        self.cfg_write(slot, words)?;
        if let Ok(c) = self.cell_mut(slot) {
            c.cmd_seq = seq;
        }
        k::signal(self.kern.cptr(ntfn));
        Ok(())
    }

    /// C5.1: SAVE or RESTORE into/from the window mapped now; the VMM's thread runs for it.
    /// `drain_ms`: a SAVE's drain deadline (0 for a RESTORE, and = the VMM's default).
    fn snap_start(&mut self, slot: Slot, op: u64, drain_ms: u64) -> Result<(), BackendError> {
        let kern = self.kern;
        let n = self.cells.get(usize::from(slot)).map_or(0, |c| c.snap_n);
        self.snap_tell(slot, op, CELL_SNAP_HVA, u64::from(n) * LARGE, drain_ms)?;
        let c = self.cell_mut(slot)?;
        c.held = true;
        if c.suspended {
            k::tcb_resume(kern.cptr(c.tcb)).map_err(kerr)?;
            c.suspended = false;
        }
        Ok(())
    }

    /// The frame slot of a window chunk (the chunk's own first slot, as for RAM).
    fn snap_frame(&self, chunk: Chunk) -> Result<u32, BackendError> {
        let abs = self.pool_base + chunk;
        if abs >= self.n_chunks {
            return Err(BackendError(ERR_RANGE));
        }
        Ok(CHUNK_BASE + self.n_chunks + 2 * abs)
    }

    /// Stand hook (negative test): with `at` = `Some(off)`, flip the byte at `off` of the frame;
    /// with `None`, read the window's `total_size` from its header.
    fn snap_poke(&mut self, f: u32, at: Option<u64>) -> Result<u64, BackendError> {
        let kern = self.kern;
        let tmp = self.scratch + 1;
        kern.copy(tmp, f, rights(true, true, false)).map_err(kerr)?;
        let r = k::page_map(kern.cptr(tmp), MK_VSPACE, SNAP_POKE_VA, true).map(|()| {
            // SAFETY: SNAP_POKE_VA..+2 MiB is mapped writable to the window frame for this moment
            // (the window is in no cell yet); both offsets are inside the 2 MiB.
            unsafe {
                match at {
                    Some(off) => {
                        let p = (SNAP_POKE_VA + (off % LARGE)) as *mut u8;
                        core::ptr::write_volatile(p, !core::ptr::read_volatile(p));
                        0
                    }
                    None => core::ptr::read_volatile((SNAP_POKE_VA + SNAP_TOTAL_SIZE_OFF) as *const u64),
                }
            }
        });
        let _ = k::page_unmap(kern.cptr(tmp));
        let _ = kern.delete(tmp);
        r.map_err(kerr)
    }
}

impl Backend for SelBackend {
    fn features(&self) -> u64 {
        // SET_VCPUS: with the SMP VMM image. SET_MEM_MAX: with the virtio-mem VMM image (B3).
        // CELLALL: or the default VMM image itself has them (CELL_CAP_SMP, CELL_CAP_MEM_PLUG)
        let all = self.images.get(IMAGE_VMM).and_then(|i| i.as_ref()).map_or(0, |i| i.caps);
        let smp = if self.images.get(IMAGE_VMM_SMP).is_some_and(|i| i.is_some()) || all & CELL_CAP_SMP != 0 {
            uno_ctl::FEATURE_SET_VCPUS
        } else {
            0
        };
        let mem = if self.mem_plug() { uno_ctl::FEATURE_SET_MEM_MAX } else { 0 };
        // uno-ctl 1.2: PCI devices to give to VMs (the system description named some, and they are there)
        let pt = if self.n_dev > 0 { uno_ctl::FEATURE_PCI_PASSTHROUGH } else { 0 };
        // uno-ctl 1.3: by what the default VMM image can do (docs/V13_VMM_REPORT.md §2.1, §2.6). The
        // GUEST_ADDR bit: the VMM takes the addresses; whether it also has a virtio-net to filter is
        // the image's business (CELL_CAP_NET_FILTER) — open question 2 of the report.
        let caps = self.images.get(IMAGE_VMM).and_then(|i| i.as_ref()).map_or(0, |i| i.caps);
        let power = if caps & (CELL_CAP_POWER_ACPI | CELL_CAP_POWER_KBD) != 0 { uno_ctl::FEATURE_POWER } else { 0 };
        let addr = if caps & (CELL_CAP_GUEST_ADDR | CELL_CAP_NET_FILTER) != 0 { uno_ctl::FEATURE_GUEST_ADDR } else { 0 };
        let con = if caps & CELL_CAP_CONSOLE_RING != 0 { uno_ctl::FEATURE_CONSOLE_RING } else { 0 };
        let prof = if caps & CELL_CAP_CPU_PROFILE != 0 { uno_ctl::FEATURE_CPU_PROFILE } else { 0 };
        // uno-ctl 1.6: the default VMM image's RTC shows CREATE's real time (another image ignores it
        // and runs its RTC as before: a wrong date, never a refused VM)
        let wall = if caps & CELL_CAP_WALL_CLOCK != 0 { uno_ctl::FEATURE_WALL_CLOCK } else { 0 };
        // uno-ctl 1.4 (bit 7, RESTORE{FRESH_IDENTITY}): deliberately absent — no cell VMM changes the
        // identity yet (docs/CLONE_IDENTITY.md §4).
        smp | mem | pt | power | addr | con | prof | wall
    }

    /// B3: guests get RAM above their boot RAM by plugging it (virtio-mem). A VM of another image
    /// never asks for more: a `SET_MEM_MAX` up on it is given up as stalled.
    fn mem_plug(&self) -> bool {
        self.images.get(IMAGE_VMM_MEM).is_some_and(|i| i.is_some())
            || self.images.get(IMAGE_VMM).and_then(|i| i.as_ref()).is_some_and(|i| i.caps & CELL_CAP_MEM_PLUG != 0)
    }

    /// Gap 4.3: a VMM image without `CELL_CAP_RAM_HIGH` (its PCI window at 1 GiB) boots a guest with at
    /// most `RAM_LOW_MAX`; the others (and the test payloads) are limited by the RAM table only.
    fn boot_ram_limit(&self, boot_arg: u64) -> Option<u32> {
        let img = (*self.images.get((boot_arg & 0xff) as usize)?)?;
        (img.vm && img.caps & CELL_CAP_RAM_HIGH == 0).then_some(RAM_LOW_MAX)
    }

    /// G9: check before `CREATE`/`FORK` commit that the manager's CNode `SlotBlocks` can satisfy
    /// both `build()` and on-demand startup/RAM mappings (`ram_place` page directories, ring
    /// windows, and PCI device IOMMU frame copies) without hitting `ERR_ARENA_SLOTS`.
    fn can_alloc_slots(&self, spec: &VmSpec) -> bool {
        const CELL_ARENA_MAX_BLOCKS: u32 = 32;
        let index = (spec.boot_arg & 0xff) as usize;
        let Some(Some(img)) = self.images.get(index) else {
            // Missing image is reported by build() as ERR_NO_IMAGE, not NoSlots.
            return true;
        };
        let Some(needed) = self.slots_needed(img, spec) else {
            return false;
        };
        self.sb.blocks_for_slots(needed) <= CELL_ARENA_MAX_BLOCKS && self.sb.has_room_for_slots(needed)
    }

    fn vcpu_park(&mut self, slot: Slot, vcpu: u16) -> Result<(), BackendError> {
        let kern = self.kern;
        let c = self.cell_mut(slot)?;
        let v = usize::from(vcpu);
        if c.state != CellState::Built || !c.smp || vcpu == 0 || v >= usize::from(c.vcpus) {
            return Err(BackendError(ERR_BAD_STATE));
        }
        if c.sc_bound & (1 << v) != 0 {
            // the CPU time it used so far still counts for the VM
            if let Ok(us) = k::sched_consumed(kern.cptr(c.vcpu_sc[v])) {
                c.cpu_us = c.cpu_us.saturating_add(us);
            }
            k::sc_unbind(kern.cptr(c.vcpu_sc[v])).map_err(kerr)?;
            c.sc_bound &= !(1 << v);
        }
        Ok(())
    }

    fn arena_grant(&mut self, slot: Slot, chunk: Chunk) -> Result<(), BackendError> {
        let abs = self.pool_base + chunk;
        if abs >= self.n_chunks {
            return Err(BackendError(ERR_RANGE));
        }
        let c = self.cell_mut(slot)?;
        if !matches!(c.state, CellState::Empty | CellState::Granted) {
            return Err(BackendError(ERR_BAD_STATE));
        }
        c.arena.grant::<u32>(abs).map_err(aerr)?;
        c.state = CellState::Granted;
        Ok(())
    }

    fn vm_create(&mut self, slot: Slot, spec: &VmSpec) -> Result<(), BackendError> {
        self.build(slot, spec)
    }

    fn vcpu_configure(
        &mut self,
        slot: Slot,
        vcpu: u16,
        _core: u16,
        budget_us: u32,
        period_us: u32,
    ) -> Result<(), BackendError> {
        let sched_control = k::root_cptr(self.cfg.sched_control_slot);
        let kern = self.kern;
        let c = self.cell_mut(slot)?;
        if c.state != CellState::Built {
            return Err(BackendError(ERR_BAD_STATE));
        }
        if !c.smp {
            // one thread: the VMM is the vCPU
            return k::sched_configure(sched_control, kern.cptr(c.sc), u64::from(budget_us), u64::from(period_us), u64::from(slot))
                .map_err(kerr);
        }
        // several: the vCPU's own thread; the main thread keeps its own (channels, not the guest)
        let v = usize::from(vcpu);
        if v >= usize::from(c.vcpus) {
            return Err(BackendError(ERR_RANGE));
        }
        let sc = kern.cptr(c.vcpu_sc[v]);
        let badge = u64::from(slot) | (v as u64 + 1) << 16;
        k::sched_configure(sched_control, sc, u64::from(budget_us), u64::from(period_us), badge).map_err(kerr)?;
        if c.sc_bound & (1 << v) == 0 {
            k::sc_bind(sc, kern.cptr(c.vcpu_tcb[v])).map_err(kerr)?;
            c.sc_bound |= 1 << v;
        }
        Ok(())
    }

    fn vm_run(&mut self, slot: Slot) -> Result<(), BackendError> {
        #[cfg(feature = "quiet-wake")]
        crate::dbg::vstart::run(slot);
        let kern = self.kern;
        let c = self.cell_mut(slot)?;
        if c.state != CellState::Built {
            return Err(BackendError(ERR_BAD_STATE));
        }
        // after a pause: the vCPU threads the VMM had started, then the main thread
        for v in 0..usize::from(c.vcpus) {
            if c.paused & (1 << v) != 0 {
                k::tcb_resume(kern.cptr(c.vcpu_tcb[v])).map_err(kerr)?;
            }
        }
        c.paused = 0;
        // Only a thread we stopped is resumed: resuming one that waits in a call or for a signal
        // would restart its system call (C5.1: after a SAVE or a RESTORE the VMM is not stopped, it
        // holds the guest, and the RUN below lets it go — maybe while its report call is open).
        if c.suspended {
            k::tcb_resume(kern.cptr(c.tcb)).map_err(kerr)?;
            c.suspended = false;
        }
        if c.held {
            c.held = false;
            return self.snap_tell(slot, CELL_SNAP_OP_RUN, 0, 0, 0);
        }
        Ok(())
    }

    fn vm_pause(&mut self, slot: Slot) -> Result<(), BackendError> {
        let kern = self.kern;
        let c = self.cell_mut(slot)?;
        if c.state != CellState::Built {
            return Err(BackendError(ERR_BAD_STATE));
        }
        // C5.1: a VMM that can hold its guest is asked to (cell.h CELL_SNAP_OP_HOLD): TCB_Suspend of
        // its thread inside VMEnter would put the guest back at that VMEnter's RIP on resume, and
        // a snapshot of such a guest re-runs code after the restore. The stand found it (a restored
        // guest crashed in 1 of ~140 cycles). Other images: TCB_Suspend; the kernel now keeps a guest
        // suspended inside VMEnter where it is (kernel-patches/svm/0016, docs/PAUSE_REWIND_FIX.md).
        // CELLALL (CELL_CAP_SNAPSHOT_ALL): the VMM parks every vCPU thread itself (vmm_smp_pause_all)
        if c.caps & CELL_CAP_SNAPSHOT != 0 && (!c.smp || c.caps & CELL_CAP_SNAPSHOT_ALL != 0) && !c.suspended {
            c.held = true;
            return self.snap_tell(slot, CELL_SNAP_OP_HOLD, 0, 0, 0);
        }
        // vCPU threads first (a thread the VMM never started has no instruction pointer yet and
        // must not be resumed later), then the main thread
        for v in 0..usize::from(c.vcpus) {
            let t = kern.cptr(c.vcpu_tcb[v]);
            if k::tcb_rip(t).map_err(kerr)? != 0 {
                k::tcb_suspend(t).map_err(kerr)?;
                c.paused |= 1 << v;
            }
        }
        k::tcb_suspend(kern.cptr(c.tcb)).map_err(kerr)?;
        c.suspended = true;
        Ok(())
    }

    fn vm_kill(&mut self, slot: Slot) {
        let kern = self.kern;
        // R2: the service VM loses the VM's ring windows first, then the cell stops
        self.ring_detach(slot);
        if let Ok(c) = self.cell_mut(slot) {
            if c.state == CellState::Built {
                // One system call per thread: on x86 the guest runs in the VMM's threads.
                let _ = k::tcb_suspend(kern.cptr(c.tcb));
                for v in 0..usize::from(c.vcpus) {
                    let _ = k::tcb_suspend(kern.cptr(c.vcpu_tcb[v]));
                }
            }
            if c.state != CellState::Empty {
                c.state = CellState::Dead;
            }
        }
        // its device: no interrupt, no DMA from here on (the memory comes back later)
        self.dev_silence(slot);
    }

    fn ram_map(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        self.ram_map_how(slot, gpa_chunk, chunk, false)
    }

    // Gap 5.1 (docs/SNAP_CELL_51.md §2.2): the lazy restore — the default for `RESTORE{lazy}` since
    // step 3 (no node switch). Only a cell that could be restored at all (`snap_window_chunks`: a
    // single-vCPU image with snapshots, RAM within the format, no virtio-mem), whose image loads
    // RAM on first touch, and that has no device: a device's DMA would reach RAM the VMM has not
    // filled yet. Any other cell gets the eager restore it always had.
    fn ram_lazy(&self, slot: Slot) -> bool {
        self.snap_window_chunks(slot).is_some()
            && self.cells.get(usize::from(slot)).is_some_and(|c| {
                c.vm && c.caps & CELL_CAP_SNAP_LAZY != 0 && c.dev.dev == 0 && c.dev.iospace == 0
            })
    }

    fn ram_map_deferred(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        if !self.ram_lazy(slot) || gpa_chunk >= crate::lazy::LAZY_RAM_MAX {
            return Err(BackendError(ERR_UNSUPPORTED));
        }
        self.ram_map_how(slot, gpa_chunk, chunk, true)
    }

    fn ram_deferred(&self, slot: Slot, gpa_chunk: u32) -> bool {
        self.cells.get(usize::from(slot)).is_some_and(|c| c.deferred.get(gpa_chunk))
    }

    /// The chunk's second capability (made by `ram_map_deferred`, mapped nowhere) goes into the
    /// guest's nested page tables. The mark is taken first: whatever the kernel answers, this index
    /// is never mapped for the guest a second time (on an error the model stops the VM).
    fn ram_populate(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        let kern = self.kern;
        let chunk = self.ram_lookup(slot, gpa_chunk).ok_or(BackendError(ERR_BAD_STATE))?;
        let (_, f2) = self.frames_of(slot, gpa_chunk, chunk)?;
        let gpa = self.ram_addr(slot, gpa_chunk)?;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        if c.state != CellState::Built || !c.vm {
            return Err(BackendError(ERR_BAD_STATE));
        }
        if !c.deferred.take(gpa_chunk) {
            return Err(BackendError(ERR_BAD_STATE));
        }
        k::ept_page_map(kern.cptr(f2), kern.cptr(c.ept), gpa, true).map_err(kerr)
    }

    fn ram_lookup(&self, slot: Slot, gpa_chunk: u32) -> Option<Chunk> {
        u32::from(*self.ram.get(usize::from(slot))?.get(gpa_chunk as usize)?).checked_sub(1)
    }

    fn ram_next(&self, slot: Slot, from: u32) -> Option<(u32, Chunk)> {
        let row = self.ram.get(usize::from(slot))?;
        let tail = row.get(from as usize..)?;
        let i = tail.iter().position(|e| *e != 0)?;
        Some((from + i as u32, u32::from(*tail.get(i)?) - 1))
    }

    fn ram_write_protect(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        if FORK_MUTANT_RW {
            return Ok(());
        }
        self.ram_remap(slot, gpa_chunk, false)
    }

    fn ram_share(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError> {
        let kern = self.kern;
        if gpa_chunk as usize >= FORK_RAM_MAX {
            return Err(BackendError(ERR_RANGE));
        }
        let abs = self.pool_base + chunk;
        if abs >= self.n_chunks {
            return Err(BackendError(ERR_RANGE));
        }
        let gpa = self.ram_place(slot, gpa_chunk)?;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        if c.dev.iospace != 0 {
            return Err(BackendError(ERR_BAD_STATE));
        }
        let own = CHUNK_BASE + self.n_chunks + 2 * abs;
        // the cell's own two copies, mapped read-only; full rights in the manager's CSpace so that
        // the last holder can map the chunk writable again without a copy
        let s = c.arena.slots::<u32>(&mut self.sb, 2).map_err(aerr)?;
        let mapped = kern
            .copy(s, own, rights(true, true, false))
            .and_then(|()| k::page_map(kern.cptr(s), kern.cptr(c.vspace), RAM_HVA + gpa, FORK_MUTANT_RW))
            .and_then(|()| {
                if !c.vm {
                    return Ok(());
                }
                kern.copy(s + 1, own, rights(true, true, false))
                    .and_then(|()| k::ept_page_map(kern.cptr(s + 1), kern.cptr(c.ept), gpa, FORK_MUTANT_RW))
            });
        if let Err(e) = mapped {
            // nothing of it stays: deleting a mapped copy unmaps it
            let _ = kern.delete(s);
            let _ = kern.delete(s + 1);
            return Err(kerr(e));
        }
        if let Some(e) = self.share.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa_chunk as usize)) {
            *e = s;
        }
        if let Some(e) = self.ram.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa_chunk as usize)) {
            *e = (chunk + 1) as u16;
        }
        Ok(())
    }

    fn ram_unshare(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        let chunk = self.ram_lookup(slot, gpa_chunk).ok_or(BackendError(ERR_BAD_STATE))?;
        self.ram_drop(slot, gpa_chunk, chunk)?;
        if let Some(e) = self.ram.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa_chunk as usize)) {
            *e = 0;
        }
        Ok(())
    }

    fn ram_cow(&mut self, slot: Slot, gpa_chunk: u32, old: Chunk, new: Chunk) -> Result<(), BackendError> {
        let kern = self.kern;
        let (abs_old, abs_new) = (self.pool_base + old, self.pool_base + new);
        if abs_old >= self.n_chunks || abs_new >= self.n_chunks || self.ram_lookup(slot, gpa_chunk) != Some(old) {
            return Err(BackendError(ERR_RANGE));
        }
        let gpa = self.ram_addr(slot, gpa_chunk)?;
        if self.cells.get(usize::from(slot)).is_none_or(|c| c.state != CellState::Built || c.dev.iospace != 0) {
            return Err(BackendError(ERR_BAD_STATE));
        }
        let f_old = CHUNK_BASE + self.n_chunks + 2 * abs_old;
        let f_new = CHUNK_BASE + self.n_chunks + 2 * abs_new;
        // 1. the copy, through two windows of the manager (the old chunk through a short-lived
        // read-only copy of its capability: every mapping needs a capability of its own)
        self.ka.retype(abs_new, large_frame(), f_new, 1).map_err(kerr)?;
        let tmp = self.scratch + 1;
        kern.copy(tmp, f_old, rights(true, false, false)).map_err(kerr)?;
        let copied = k::page_map(kern.cptr(tmp), MK_VSPACE, COW_SRC_VA, false).and_then(|()| {
            k::page_map(kern.cptr(f_new), MK_VSPACE, COW_DST_VA, true).map(|()| {
                // SAFETY: both windows are mapped now, 2 MiB each, to two different frames; the
                // destination frame is mapped nowhere else.
                unsafe { core::ptr::copy_nonoverlapping(COW_SRC_VA as *const u8, COW_DST_VA as *mut u8, LARGE as usize) };
            })
        });
        let _ = k::page_unmap(kern.cptr(f_new));
        let _ = kern.delete(tmp);
        copied.map_err(kerr)?;
        // 2. the cell maps the copy writable in place of the old chunk; on failure it keeps the old one
        let (o, o2) = self.frames_of(slot, gpa_chunk, old)?;
        let c = self.cells.get(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let (vs, ept, vm) = (kern.cptr(c.vspace), kern.cptr(c.ept), c.vm);
        k::page_unmap(kern.cptr(o)).map_err(kerr)?;
        if vm {
            k::page_unmap(kern.cptr(o2)).map_err(kerr)?;
        }
        let mapped = k::page_map(kern.cptr(f_new), vs, RAM_HVA + gpa, true).and_then(|()| {
            if !vm {
                return Ok(());
            }
            kern.copy(f_new + 1, f_new, rights(true, true, false))
                .and_then(|()| k::ept_page_map(kern.cptr(f_new + 1), ept, gpa, true))
        });
        if let Err(e) = mapped {
            // back as it was; the copy is the caller's to revoke
            let _ = k::page_unmap(kern.cptr(f_new));
            let _ = kern.delete(f_new + 1);
            let _ = k::page_map(kern.cptr(o), vs, RAM_HVA + gpa, false);
            if vm {
                let _ = k::ept_page_map(kern.cptr(o2), ept, gpa, false);
            }
            return Err(kerr(e));
        }
        // the cell's own copies of the old frame go (the chunk's own slots stay, unmapped, for the
        // other holders and the chunk's Revoke)
        if let Some(e) = self.share.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa_chunk as usize)) {
            if *e != 0 {
                let _ = kern.delete(o);
                let _ = kern.delete(o2);
                *e = 0;
            }
        }
        if let Some(e) = self.ram.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa_chunk as usize)) {
            *e = (new + 1) as u16;
        }
        if let Some(g) = self.chunk_gpa.get_mut(new as usize) {
            *g = gpa_chunk + 1;
        }
        Ok(())
    }

    fn ram_make_writable(&mut self, slot: Slot, gpa_chunk: u32) -> Result<(), BackendError> {
        self.ram_remap(slot, gpa_chunk, true)
    }

    fn chunk_revoke(&mut self, slot: Slot, chunk: Chunk) -> Result<(), BackendError> {
        let abs = self.pool_base + chunk;
        if abs >= self.n_chunks {
            return Err(BackendError(ERR_RANGE));
        }
        self.ka.revoke(abs).map_err(kerr)?;
        if let Some(g) = self.chunk_gpa.get_mut(chunk as usize) {
            if let Some(gpa) = g.checked_sub(1) {
                if let Some(e) = self.ram.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa as usize)) {
                    if u32::from(*e) == chunk + 1 {
                        *e = 0;
                        // 5.1: the Revoke took the unmapped second capability of a deferred chunk too
                        if let Some(c) = self.cells.get_mut(usize::from(slot)) {
                            c.deferred.take(gpa);
                        }
                        // its own copies of the frame went with the Revoke
                        if let Some(o) = self.share.get_mut(usize::from(slot)).and_then(|r| r.get_mut(gpa as usize)) {
                            *o = 0;
                        }
                    }
                }
            }
            *g = 0;
        }
        Ok(())
    }

    fn vm_forget(&mut self, slot: Slot) {
        self.ring_detach(slot);
        self.dev_release(slot);
        let Some(c) = self.cells.get_mut(usize::from(slot)) else { return };
        if c.state == CellState::Empty {
            return;
        }
        // the console ring window leaves the manager's address space with the VM
        if c.console_frame != 0 {
            let _ = k::page_unmap(self.kern.cptr(c.console_frame));
            c.console_frame = 0;
        }
        // Return any unused slot-block reservation even if delete_foreign/release quarantines.
        c.arena.unreserve(&mut self.sb);
        // Copies of the shared image frames are the only capabilities Revoke left behind.
        if c.arena.delete_foreign(&mut self.ka).is_err() || !c.arena.release(&mut self.sb) {
            // keep the slot blocks: something is still in them (never expected)
            c.state = CellState::Dead;
            return;
        }
        let generation = c.generation.wrapping_add(1);
        *c = Cell::new();
        c.generation = generation;
        if let Some(r) = self.share.get_mut(usize::from(slot)) {
            r.fill(0);
        }
    }

    fn vmm_command(&mut self, slot: Slot, cmd: VmmCmd) -> Result<(), BackendError> {
        let c = self.cells.get(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let (seq, ntfn) = (c.cmd_seq + 1, c.ntfn_cmd);
        // the words of the command, then `cmd_seq`
        let mut words = [(CFG_CMD_SEQ, seq); 3];
        let n = match cmd {
            VmmCmd::SetVcpus { online } => {
                if !c.smp || online == 0 || online > c.vcpus {
                    return Err(BackendError(ERR_UNSUPPORTED));
                }
                words[0] = (CFG_VCPU_TARGET, u64::from(online));
                2
            }
            VmmCmd::SetMemMax { chunks } => {
                if c.state != CellState::Built {
                    return Err(BackendError(ERR_BAD_STATE));
                }
                if c.vmem_boot == 0 {
                    // a VMM without virtio-mem (or a test cell): nothing to tell, its guest never
                    // asks for more; the manager gives the change up
                    return Ok(());
                }
                words[0] = (CFG_MEM_TARGET, u64::from(chunks) << CHUNK_BITS);
                2
            }
            // uno-ctl 1.3 (docs/V13_VMM_REPORT.md §2.2): the action and a counter, so that the VMM
            // tells two equal actions apart. An image that cannot deliver the action at all is the
            // VMM's to report (POWER_UNDELIVERED): the model does not know images.
            VmmCmd::Power { action } => {
                if c.state != CellState::Built || c.caps & (CELL_CAP_POWER_ACPI | CELL_CAP_POWER_KBD) == 0 {
                    return Err(BackendError(ERR_UNSUPPORTED));
                }
                words[0] = (CFG_POWER, u64::from(action as u8) | seq << 8);
                2
            }
            // §2.3: both address words. A cell that is not built yet gets them with its spec at
            // build time (the model's record is updated); every image has the words (cell.h), a
            // VMM that does not filter keeps them.
            VmmCmd::SetGuestAddr { mac, ip4 } => {
                if c.state != CellState::Built {
                    return Ok(());
                }
                words[0] = (CFG_GUEST_MAC, mac_word(mac));
                words[1] = (CFG_GUEST_IP4, ip4_word(ip4));
                3
            }
            // C5.1 (docs/C5_CELL_SNAPSHOT_DESIGN.md §2.1): eager, a full copy, through the window the
            // model mapped. The model paused a running VM; the VMM must run to save, so a stopped
            // thread is resumed, and the VMM holds the guest until RUN (`vm_run`).
            VmmCmd::Snapshot { incremental: false, parent: 0, drain_ms, .. } => {
                if c.state != CellState::Built || c.caps & CELL_CAP_SNAPSHOT == 0 || c.snap_n == 0 {
                    return Err(BackendError(ERR_UNSUPPORTED));
                }
                return self.snap_start(slot, CELL_SNAP_OP_SAVE, u64::from(drain_ms));
            }
            // RESTORE into a cell built for it (not started yet): the VMM restores instead of
            // booting Linux and holds the guest until RUN. The 1.4 fresh-identity fields: no VMM side
            // yet (FEATURE_FRESH_IDENTITY is not announced; CLONE_IDENTITY.md §6.1 p.2).
            VmmCmd::Restore { lazy, guest_mac: [0, 0, 0, 0, 0, 0], identity_mask: 0, .. } => {
                if c.state != CellState::Built || c.caps & CELL_CAP_SNAPSHOT == 0 || c.snap_n == 0 || !c.suspended {
                    return Err(BackendError(ERR_UNSUPPORTED));
                }
                // 5.1: with POPULATE the VMM leaves RAM in the window until it is touched; the model
                // asked the same `ram_lazy` and defers what this VMM is about to ask for
                let how = match (lazy, lazy && self.ram_lazy(slot)) {
                    (_, true) => CELL_SNAP_OP_LAZY | CELL_SNAP_OP_POPULATE,
                    (true, false) => CELL_SNAP_OP_LAZY,
                    (false, false) => 0,
                };
                #[cfg(feature = "quiet-wake")]
                crate::dbg::vstart::restore_cmd(slot);
                return self.snap_start(slot, CELL_SNAP_OP_RESTORE | how, 0);
            }
            // gap 5.1 step 5: the state of a fork's source, no RAM, into the window the model mapped
            // (the source is paused; its VMM drains the disk, saves, holds the guest until RUN)
            VmmCmd::ForkSave { drain_ms } => {
                if c.state != CellState::Built || c.caps & CELL_CAP_FORK == 0 || c.snap_n == 0 {
                    return Err(BackendError(ERR_UNSUPPORTED));
                }
                return self.snap_start(slot, CELL_SNAP_OP_SAVE | CELL_SNAP_OP_SHARED, u64::from(drain_ms));
            }
            // the child's cell (built, never started) starts from the window, over the source's RAM
            // the model shared into it; its MAC is the child's (cell_config.guest_mac from its spec:
            // the VMM gives it to the restored NIC)
            VmmCmd::ForkRestore { guest_mac } => {
                if c.state != CellState::Built || c.caps & CELL_CAP_FORK == 0 || c.snap_n == 0 || !c.suspended {
                    return Err(BackendError(ERR_UNSUPPORTED));
                }
                self.cfg_write(slot, &[(CFG_GUEST_MAC, mac_word(guest_mac))])?;
                #[cfg(feature = "quiet-wake")]
                crate::dbg::vstart::restore_cmd(slot);
                return self.snap_start(slot, CELL_SNAP_OP_RESTORE | CELL_SNAP_OP_SHARED, 0);
            }
            // incremental snapshots, the identity of a clone, the balloon: no VMM side yet
            _ => return Err(BackendError(ERR_UNSUPPORTED)),
        };
        self.cfg_write(slot, &words[..n])?;
        if let Ok(c) = self.cell_mut(slot) {
            c.cmd_seq = seq;
        }
        k::signal(self.kern.cptr(ntfn));
        Ok(())
    }

    // C5.1: snapshot windows (vm-model Backend; docs/C5_CELL_SNAPSHOT_DESIGN.md §2.1). Eager, a
    // single-vCPU VMM image with the capability, RAM without virtio-mem, up to the format's limit.
    fn snap_window_chunks(&self, slot: Slot) -> Option<u32> {
        let c = self.cells.get(usize::from(slot))?;
        // CELLALL (CELL_CAP_SNAPSHOT_ALL): also with several vCPUs and virtio-mem; the plug region's blocks are
        // chunks of the snapshot too (s1/snapshot.c: RAM chunks, then the hot-plug blocks, at most SNAP_RAM_MAX)
        let all = c.caps & CELL_CAP_SNAPSHOT_ALL != 0;
        let ok = c.caps & CELL_CAP_SNAPSHOT != 0 && (all || (!c.smp && c.vmem_boot == 0));
        let chunks = c.ram_chunks + if all { c.plug_chunks } else { 0 };
        // the header, the CPU state and the chunk table take the one chunk above the RAM's
        (ok && (1..=SNAP_RAM_MAX).contains(&chunks)).then_some(chunks + 1).filter(|n| *n <= SNAP_WINDOW_MAX)
    }

    // Gap 5.1 step 5: FORK of a VM on a VMM image that can (CELL_CAP_FORK), through a one-chunk state
    // window; single-vCPU cells without virtio-mem or a device, RAM within the share table.
    fn fork_supported(&self) -> bool {
        self.images.get(IMAGE_VMM).and_then(|i| i.as_ref()).is_some_and(|i| i.caps & CELL_CAP_FORK != 0)
    }

    fn fork_window_chunks(&self, src: Slot) -> Option<u32> {
        let c = self.cells.get(usize::from(src))?;
        let need = CELL_CAP_SNAPSHOT | CELL_CAP_FORK;
        let ok = c.vm
            && c.caps & need == need
            && !c.smp
            && c.vmem_boot == 0
            && c.dev.iospace == 0
            && (1..=FORK_RAM_MAX).contains(&(c.ram_chunks as usize));
        Some(u32::from(ok))
    }

    // CLONE_IDENTITY §6.4: the child's image says it reports the identity change of a FORK
    fn fork_identity(&self, child: Slot) -> bool {
        let need = CELL_CAP_FORK | CELL_CAP_FORK_IDENTITY;
        self.cells.get(usize::from(child)).is_some_and(|c| c.vm && c.caps & need == need)
    }

    fn snap_chunk_init(&mut self, chunk: Chunk) -> Result<(), BackendError> {
        let f = self.snap_frame(chunk)?;
        self.ka.retype(self.pool_base + chunk, large_frame(), f, 1).map_err(kerr)
    }

    fn snap_window_map(&mut self, slot: Slot, index: u32, chunk: Chunk, write: bool, handle: u64) -> Result<(), BackendError> {
        let kern = self.kern;
        let f = self.snap_frame(chunk)?;
        if index >= SNAP_WINDOW_MAX {
            return Err(BackendError(ERR_RANGE));
        }
        // the negative test of the stand: damage the middle byte of the snapshot's data. Only on a
        // stand that runs the C5 script (`.mgr_config` tests bit TEST_C5): elsewhere the tag is just
        // part of the handle and nothing is touched. Not the last byte: the top of guest RAM holds the
        // VM generation ID page (G41), which the VMM reads while restoring, so a lazy restore would fail
        // before RESTORE_READY instead of when the guest or the background loader reaches the damage
        if !write && self.cfg.tests & crate::cfg::TEST_C5 != 0 && handle >> 48 == SNAP_DAMAGE_TAG {
            if index == 0 {
                let total = self.snap_poke(f, None)?;
                self.cell_mut(slot)?.snap_damage = total / 2 + 1;
                println!("MGR|INFO: C5 slot {} restore window damaged at byte {} (stand test)", slot, total.wrapping_sub(1));
            }
            let at = self.cell_mut(slot)?.snap_damage.wrapping_sub(1);
            if at / LARGE == u64::from(index) {
                self.snap_poke(f, Some(at))?;
            }
        }
        let va = CELL_SNAP_HVA + u64::from(index) * LARGE;
        let gib = u64::from(index) >> 9;
        let c = self.cells.get_mut(usize::from(slot)).ok_or(BackendError(ERR_BAD_SLOT))?;
        if c.state != CellState::Built {
            return Err(BackendError(ERR_BAD_STATE));
        }
        let vs = kern.cptr(c.vspace);
        if c.snap_pd & (1 << gib) == 0 {
            let pd = c
                .arena
                .alloc(&mut self.ka, &mut self.sb, x86(sel4::ObjectBlueprintX86::PageDirectory), 1)
                .map_err(aerr)?;
            k::pd_map(kern.cptr(pd), vs, CELL_SNAP_HVA + (gib << 30)).map_err(kerr)?;
            c.snap_pd |= 1 << gib;
        }
        k::page_map(kern.cptr(f), vs, va, write).map_err(kerr)?;
        // the model maps a window from index 0 up
        c.snap_n = if index == 0 { 1 } else { c.snap_n.max(index + 1) };
        Ok(())
    }

    fn snap_window_unmap(&mut self, chunk: Chunk) -> Result<(), BackendError> {
        let f = self.snap_frame(chunk)?;
        k::page_unmap(self.kern.cptr(f)).map_err(kerr)
    }

    // R5 of gap 2.3: the snapshot slots of the service VM (ring_win.rs)
    fn snap_svm(&self) -> bool {
        self.svm_board != 0 && self.is_svm(SVM_SLOT)
    }

    fn snap_svm_held(&self, w: u32) -> bool {
        w < 32 && self.svm_snap_held & (1 << w) != 0
    }

    fn snap_svm_map(&mut self, w: u32, index: u32, chunk: Chunk, write: bool) -> Result<(), BackendError> {
        self.svm_snap_map(w, index, chunk, write)
    }

    fn snap_svm_unmap(&mut self, w: u32, index: u32, chunk: Chunk) {
        self.svm_snap_unmap(w, index, chunk)
    }

    fn snap_svm_board(&mut self, w: u32, board: Option<vm_model::SnapBoard>) {
        if let Some(b) = board {
            // docs/X1_G1_HW.md day 3: a restore's lines are held off its wake (feature quiet-wake)
            #[cfg(feature = "quiet-wake")]
            if b.op != vm_model::SnapFileOp::Save {
                crate::dbg::quiet::hold();
            }
            println!(
                "MGR|INFO: R5 snapshot window {} in the service VM: {} handle {:#x}, {} chunks, VM {} (gen {})",
                w,
                if b.op == vm_model::SnapFileOp::Save { "save" } else { "restore" },
                b.handle,
                b.chunks,
                b.vm_id,
                b.gen
            );
        }
        self.svm_snap_board(w, board)
    }

    fn cpu_consumed_us(&mut self, slot: Slot) -> u64 {
        let kern = self.kern;
        let Ok(c) = self.cell_mut(slot) else { return 0 };
        if matches!(c.state, CellState::Built | CellState::Dead) && c.sc != 0 {
            // a VM with vCPU threads: the guest's time is on their scheduling contexts (the main
            // thread serves devices and timers and is not counted)
            if c.smp {
                for v in 0..usize::from(c.vcpus) {
                    if c.sc_bound & (1 << v) != 0 {
                        if let Ok(us) = k::sched_consumed(kern.cptr(c.vcpu_sc[v])) {
                            c.cpu_us = c.cpu_us.saturating_add(us);
                        }
                    }
                }
            } else if let Ok(us) = k::sched_consumed(kern.cptr(c.sc)) {
                c.cpu_us = c.cpu_us.saturating_add(us);
            }
        }
        c.cpu_us
    }

    fn signal_events(&mut self) {
        if self.cfg.ctl_ch != NO_CHANNEL {
            k::signal(MK_BASE_NTFN + self.cfg.ctl_ch);
        }
    }

    fn dev_assignable(&self, bdf: u16) -> bool {
        self.dev_index(bdf).is_some()
    }

    fn ring_held(&self, ring: u32) -> bool {
        self.ring_is_held(ring)
    }

    fn iommu_event(&mut self) -> Option<IommuEvent> {
        if self.cfg.n_dev == 0 {
            return None;
        }
        let (status, lo, hi) = k::iospace_get_event(k::root_cptr(self.cfg.io_space_slot)).ok()?;
        if status & 1 == 0 {
            return None;
        }
        let e = iommu_record(lo, hi);
        let (b, d, f) = bdf_str(e.bdf);
        let name = iommu_kind_name(e.kind);
        let hi = e.addr;
        let what = iommu_addr_label(e.kind);
        let whose = self.dev_index(e.bdf).and_then(|i| self.devs.get(i)).and_then(|d| d.owner);
        match whose.and_then(|s| self.cells.get(usize::from(s)).map(|c| (s, c.dev.silenced))) {
            Some((s, true)) => println!(
                "MGR|IOMMU event {} ({}) device {:02x}:{:02x}.{:x} {} {:#x}{}: device of the killed VM in slot {}, refused",
                e.kind, name, b, d, f, what, hi, if status & 2 != 0 { " (log overflowed)" } else { "" }, s
            ),
            Some((s, false)) => println!("MGR|IOMMU event {} ({}) device {:02x}:{:02x}.{:x} {} {:#x}: VM in slot {}", e.kind, name, b, d, f, what, hi, s),
            None => println!("MGR|IOMMU event {} ({}) device {:02x}:{:02x}.{:x} {} {:#x}: no VM has it", e.kind, name, b, d, f, what, hi),
        }
        Some(e)
    }
}

/// AMD-Vi event log entry: device in bits 15:0 and type in bits 63:60 of the first word, address in the
/// second (docs/UNO_CTL.md, IOMMU_FAULT).
#[cfg(not(feature = "vt-d"))]
fn iommu_record(lo: u64, hi: u64) -> IommuEvent {
    IommuEvent { bdf: (lo & 0xFFFF) as u16, kind: ((lo >> 60) & 0xF) as u16, addr: hi }
}

#[cfg(not(feature = "vt-d"))]
fn iommu_kind_name(kind: u16) -> &'static str {
    match kind {
        1 => "ILLEGAL_DEV_TABLE_ENTRY",
        2 => "IO_PAGE_FAULT",
        8 => "INVALID_DEVICE_REQUEST",
        _ => "other",
    }
}

/// VT-d fault record (sel4/arch/vtd_ir.h): source ID in bits 15:0 and fault reason in bits 39:32 of
/// the high word; the low word is the page address of a DMA fault, the table index (bits 63:48) of an
/// interrupt request. The kind is 0x100 | reason, apart from AMD-Vi's codes (docs/UNO_CTL.md).
#[cfg(feature = "vt-d")]
fn iommu_record(lo: u64, hi: u64) -> IommuEvent {
    let reason = (hi >> 32) & 0xFF;
    let addr = if reason >= 0x20 { lo >> 48 } else { lo & !0xFFF };
    IommuEvent { bdf: (hi & 0xFFFF) as u16, kind: 0x100 | reason as u16, addr }
}

/// What the record's number is: an address, or (VT-d interrupt requests) the remapping table index.
fn iommu_addr_label(kind: u16) -> &'static str {
    if cfg!(feature = "vt-d") && kind & 0xFF >= 0x20 { "remapping index" } else { "address" }
}

#[cfg(feature = "vt-d")]
fn iommu_kind_name(kind: u16) -> &'static str {
    match kind & 0xFF {
        0x02 => "DMA_NO_DOMAIN",
        0x05 => "DMA_WRITE_REFUSED",
        0x06 => "DMA_READ_REFUSED",
        0x21 => "IR_INDEX_OVER",
        0x22 => "IR_ENTRY_NOT_PRESENT",
        0x25 => "IR_COMPAT_BLOCKED",
        0x26 => "IR_SOURCE_MISMATCH",
        _ => "other",
    }
}
