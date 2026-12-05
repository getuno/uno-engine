// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! `.cell_config`: the configuration the manager writes for each cell and the cell's VMM (C, another
//! protection domain: manager/sys/cell.h `struct cell_config`, `_Static_assert`ed there) reads. The
//! layout and the manager's two ways of writing it, without seL4: the whole struct at CREATE
//! (`put_config`) and single words while the cell runs (`put_words`). backend.rs calls them on its
//! scratch mapping of the frame; manager/seams builds this same file for the host, where Kani proves
//! the writes on a 256-byte `.cell_config` (seams/src/kani_cellcfg.rs, docs/FFI_SEAMS_1110.md X2).

/// What the test payload and the VMM find at the start of their writable segment.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CellConfig {
    pub magic: u64,
    pub vm_id: u64,
    pub incarnation: u64,
    /// Test payload: what to do and its argument (from `boot_arg`).
    pub mode: u64,
    pub arg: u64,
    pub ram_hva: u64,
    /// Guest RAM ceiling and guest-physical span, bytes.
    pub ram_max: u64,
    pub ram_possible: u64,
    /// M2: vCPU threads the cell has, and how many the guest may run (at boot: `vcpu_online`;
    /// afterwards the latest `SET_VCPUS`, with `cmd_seq` bumped and the command channel signalled).
    pub vcpu_possible: u64,
    pub vcpu_target: u64,
    pub cmd_seq: u64,
    /// The PCI device given to the VM: 0, or 0x8000_0000 | bus/device/function (manager/sys/cell.h).
    pub pci_dev: u64,
    /// B3: the RAM the guest is to have, bytes (at boot: the ceiling; afterwards the latest
    /// `SET_MEM_MAX`, with `cmd_seq` bumped and the command channel signalled).
    pub mem_target: u64,
    /// uno-ctl 1.3 (docs/V13_VMM_REPORT.md §2.1). `caps` is the image's (`CELL_CAP_*`, read from its
    /// file and written back as it is); the manager writes the rest: at CREATE, and `power`,
    /// `guest_mac`, `guest_ip4` with commands (`cmd_seq` bumped, command channel signalled).
    pub caps: u64,
    /// Bits 7:0 the `POWER` action, bits 63:8 a counter (two equal actions in a row are told apart).
    pub power: u64,
    /// Frame byte 0 in the low byte; 0 = not armed by MAC. IPv4 in network order, low 32 bits.
    pub guest_mac: u64,
    pub guest_ip4: u64,
    /// The console ring window in the cell and its size in bytes (0, 0 = no ring).
    pub console_hva: u64,
    pub console_size: u64,
    /// CPU profile hash (0 = the VMM build's default).
    pub cpu_profile: u64,
    /// C5.1: the snapshot window in the cell (0 = none mapped), its size in bytes, and the operation
    /// (`CELL_SNAP_OP_*` in bits 7:0, bit 8 lazy, a counter in bits 63:16), written before `cmd_seq`.
    pub snap_hva: u64,
    pub snap_size: u64,
    pub snap_op: u64,
    /// R2 of gap 2.3: the disk ring window in the cell (`CELL_RING_HVA`), 0 = no disk.
    pub disk_ring_hva: u64,
    /// R4: the network ring window in the cell (`CELL_RING_HVA` + one window), 0 = none.
    pub net_ring_hva: u64,
    /// Snapshot tail: a SAVE's drain deadline, ms (`VmmCmd::Snapshot::drain_ms`), written with
    /// `snap_op`; 0 = the VMM's default (cell.h `CELL_SNAP_DRAIN_MS_DEFAULT`).
    pub snap_drain_ms: u64,
    /// uno-ctl 1.6 (docs/GUEST_TIME.md): real time, ns since the Unix epoch (`CREATE.wall_clock_ns`;
    /// for the service VM the manager's reading of the machine's RTC), and the TSC when the manager
    /// wrote it: the VMM's RTC shows `wall_clock_ns` + the TSC ticks since `wall_clock_tsc`. Written at
    /// CREATE, for the life of the VM; 0, 0 = unknown (the RTC runs as before 1.6).
    pub wall_clock_ns: u64,
    pub wall_clock_tsc: u64,
    /// The host's TSC rate, Hz: the manager's own calibration (selftest.rs, tsccal.rs), the one its clock
    /// runs on. Written at CREATE (the service VM's: `set_tsc_hz`, before it starts); the VMM gives it to
    /// libvmm instead of measuring (~0.1 s at every start and RESTORE). 0 = not known: the VMM measures.
    /// docs/TSC_FROM_MANAGER.md.
    pub tsc_hz: u64,
    /// The TSC tolerance of a RESTORE, ppm (docs/TSC_TOLERANCE.md): beyond it the VMM scales the guest's TSC
    /// or, on a host without TSC scaling, refuses (`CPU_REFUSED_TSC_NO_SCALING`: the node-agent cold-boots).
    /// The manager's setting `backend::TSC_TOL_PPM`, written at CREATE; 0 = the VMM's default (500 ppm, 1 % under TCG).
    pub tsc_tol_ppm: u64,
}

/// Offset of `caps` in the writable segment's file bytes (`image::parse` reads it from there).
pub const CFG_CAPS: usize = 104;

/// Offsets in `CellConfig` the manager rewrites while the cell runs.
pub const CFG_VCPU_TARGET: u64 = 72;
pub const CFG_CMD_SEQ: u64 = 80;
pub const CFG_MEM_TARGET: u64 = 96;
pub const CFG_POWER: u64 = 112;
pub const CFG_GUEST_MAC: u64 = 120;
pub const CFG_GUEST_IP4: u64 = 128;
pub const CFG_SNAP_HVA: u64 = 160;
pub const CFG_SNAP_SIZE: u64 = 168;
pub const CFG_SNAP_OP: u64 = 176;
pub const CFG_SNAP_DRAIN_MS: u64 = 200;
pub const CFG_TSC_HZ: u64 = 224;
pub const CFG_TSC_TOL_PPM: u64 = 232;
const _: () = assert!(core::mem::offset_of!(CellConfig, snap_hva) == CFG_SNAP_HVA as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, snap_size) == CFG_SNAP_SIZE as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, snap_op) == CFG_SNAP_OP as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, caps) == CFG_CAPS);
const _: () = assert!(core::mem::offset_of!(CellConfig, power) == CFG_POWER as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, guest_mac) == CFG_GUEST_MAC as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, guest_ip4) == CFG_GUEST_IP4 as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, cpu_profile) == 152);
// the whole struct, as manager/sys/cell.h asserts it on the C side (docs/FFI_SEAMS_1110.md, X2)
const _: () = assert!(core::mem::size_of::<CellConfig>() == 240);
const _: () = assert!(core::mem::offset_of!(CellConfig, wall_clock_ns) == 208);
const _: () = assert!(core::mem::offset_of!(CellConfig, wall_clock_tsc) == 216);
const _: () = assert!(core::mem::offset_of!(CellConfig, tsc_hz) == CFG_TSC_HZ as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, tsc_tol_ppm) == CFG_TSC_TOL_PPM as usize);
// an image built before tsc_hz has 256 bytes of .cell_config (cell.ld: ALIGN(64)): the config fits in it
const _: () = assert!(core::mem::size_of::<CellConfig>() <= 256);
const _: () = assert!(core::mem::offset_of!(CellConfig, snap_drain_ms) == CFG_SNAP_DRAIN_MS as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, net_ring_hva) == 192);
const _: () = assert!(core::mem::offset_of!(CellConfig, disk_ring_hva) == 184);
const _: () = assert!(core::mem::offset_of!(CellConfig, mem_target) == CFG_MEM_TARGET as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, cmd_seq) == CFG_CMD_SEQ as usize);
const _: () = assert!(core::mem::offset_of!(CellConfig, vcpu_target) == CFG_VCPU_TARGET as usize);

/// The size of `.cell_config` in every cell image: cell.ld rounds the section up to 64 bytes, so an image
/// built for the 208-byte struct (before `tsc_hz`) has 256 there, and so does one built for 240. Whatever
/// the manager writes must stay inside: past it is the image's `.init_array`.
pub const CELL_CONFIG_SECTION: usize = 256;
const _: () = assert!(core::mem::size_of::<CellConfig>() <= CELL_CONFIG_SECTION);
const _: () = assert!(core::mem::align_of::<CellConfig>() == 8);

/// CREATE: the whole configuration at the start of `.cell_config` (over what the image's file had there).
///
/// # Safety
/// `base` is 8-byte aligned and writable for [`CELL_CONFIG_SECTION`] bytes.
pub unsafe fn put_config(base: *mut u8, config: CellConfig) {
    // SAFETY: the caller's; size_of::<CellConfig>() <= CELL_CONFIG_SECTION, align 8 (asserted above).
    unsafe { core::ptr::write_volatile(base.cast::<CellConfig>(), config) }
}

/// While the cell runs: `(offset, value)` words in this order, each a volatile single-word write followed
/// by a compiler fence. The cell reads them concurrently: it reads `cmd_seq` first and the rest after, so a
/// caller that changes a command puts `(CFG_CMD_SEQ, seq)` last.
///
/// # Safety
/// `base` is 8-byte aligned and writable for [`CELL_CONFIG_SECTION`] bytes; every offset is a multiple of
/// 8 and at most `size_of::<CellConfig>() - 8` (the `CFG_*` constants are).
pub unsafe fn put_words(base: *mut u8, words: &[(u64, u64)]) {
    for &(off, val) in words {
        // SAFETY: the caller's.
        unsafe { core::ptr::write_volatile(base.wrapping_add(off as usize).cast::<u64>(), val) };
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// The word `SelBackend::set_tsc_hz` writes into a cell already built: the rate as the calibration gave
/// it, any value, no range check here. 0 = not known (no calibration): the VMM measures. The range the
/// VMM takes, 100 MHz..20 GHz, is checked by the reader (libvmm `tsc_set_host_hz`,
/// v13/patches/libvmm/0011): outside it, measured as before.
pub const fn tsc_hz_word(hz: u64) -> (u64, u64) {
    (CFG_TSC_HZ, hz)
}
