// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What the system description gives the manager: written by manager/sys/meta.py into the
//! `.mgr_config` section of the manager's ELF (the same way sdfgen configures sDDF components).

pub const MAGIC: u64 = u64::from_le_bytes(*b"UNOMGR01");
pub const NO_CHANNEL: u64 = 0xff;
pub const MAX_UNTYPED: usize = 8;
/// PCI devices the manager can give to VMs (uno-ctl 1.1), and BARs of each.
pub const MAX_DEV: usize = 2;
pub const MAX_BARS: usize = 2;
/// Words per device in [`MgrConfig::dev`]: bdf, IOMMU domain id, number of BARs, then per BAR:
/// index, physical address, log2 size, root slot of its untyped, guest-physical address (or, for the
/// BAR with the MSI-X table, the VMM's virtual address), 1 if it holds the MSI-X table.
pub const DEV_WORDS: usize = 3 + 6 * MAX_BARS;

/// Test selection bits in [`MgrConfig::tests`].
pub const TEST_CELLS: u64 = 1;
pub const TEST_VM: u64 = 2;
pub const TEST_CTL: u64 = 4;
/// M2: the controller's resize scenario (SET_VCPUS on a guest with several vCPUs); also starts
/// the uno-ctl server.
pub const TEST_M2: u64 = 8;
/// B3: the controller's memory resize scenario (SET_MEM_MAX on guests with virtio-mem); also
/// starts the uno-ctl server.
pub const TEST_B3: u64 = 16;
/// C5.1: the controller's snapshot scenario (SNAPSHOT, DESTROY, RESTORE into a new cell, cycles);
/// also starts the uno-ctl server.
pub const TEST_C5: u64 = 32;
/// 2.2: the service VM (svm/) is the uno-ctl client, through /dev/uno-ctl; starts the uno-ctl server.
pub const TEST_SVM: u64 = 64;
/// The controller's PAUSE script (manager/sel4/ctl/src/pause.rs): PAUSE/RESUME of a busy guest by TCB_Suspend.
pub const TEST_PAUSE: u64 = 128;
// Bit 256 was the node switch of the lazy restore (gap 5.1 steps 1-2, `LAZY_RESTORE`); since step 3
// every `RESTORE{lazy}` into a cell that can is lazy (docs/SNAP_CELL_51.md §3.1). The bit is not read.
/// NVMe (docs/NVME_STAND.md): the stand has sDDF's NVMe driver PD, the manager its only client
/// (`blk.rs`); the self-test identifies the disk, reads, writes and reads back (`selftest::t_nvme`).
pub const TEST_NVME: u64 = 512;
/// The installer's stand (docs/INSTALLER.md; with `TEST_NVME`): the GPT of docs/AB_SLOTS.md §5 is written
/// to the disk, read back and parsed (`selftest::t_install`).
pub const TEST_INSTALL: u64 = 1024;
/// docs/AB_STAND.md: the A/B flow after the self-tests (needs TEST_NVME): booted slot, health, a staged update, reset.
pub const TEST_AB: u64 = 2048;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MgrConfig {
    pub magic: u64,
    /// Root-CNode slot and log2 size of the big CNode (`<cap_cnode>`).
    pub cnode_slot: u64,
    pub cnode_bits: u64,
    /// Root-CNode slots of `<cap_asid_pool>`, `<cap_sched_control>`, `<cap_tcb pd=self>`.
    pub asid_pool_slot: u64,
    pub sched_control_slot: u64,
    pub tcb_slot: u64,
    /// `<cap_untyped>`: root slot and size_bits of each.
    pub n_untyped: u64,
    pub untyped: [[u64; 2]; MAX_UNTYPED],
    /// Channel to the sDDF timer driver (`NO_CHANNEL`: none).
    pub timer_ch: u64,
    /// Channel to the uno-ctl controller (`NO_CHANNEL`: none).
    pub ctl_ch: u64,
    /// Which self-tests to run at start.
    pub tests: u64,
    /// Cell test: create/destroy cycles with one cell, then cycles with several cells at once.
    pub churn_cycles: u64,
    pub churn_wide_cycles: u64,
    pub churn_wide_cells: u64,
    /// Where the uno-ctl request page (read-only) and response page are mapped.
    pub ctl_req_vaddr: u64,
    pub ctl_rsp_vaddr: u64,
    /// uno-ctl rate limit of this stand: requests per second, burst, and refusals in a row after
    /// which the channel is muted (0: the model's defaults).
    pub ctl_rate_per_s: u64,
    pub ctl_burst: u64,
    pub ctl_mute_strikes: u64,
    /// Test stand only (0: none, the rate limit of uno-ctl runs on the real clock): where the
    /// controller's clock-hold word is mapped read-only. While the controller keeps it non-zero,
    /// time stands still for the rate limit and the mute of uno-ctl (server.rs, `CtlClock`), so
    /// that the flood test does not depend on how fast the emulator happens to run.
    pub ctl_clock_vaddr: u64,
    /// uno-vmm P2 (0 / `NO_CHANNEL`: none): root slots of `<cap_irq_control>`, `<cap_io_space>` (the
    /// IOMMU's master IOSpace) and `<cap_root_cnode>`; the Microkit I/O port id of the PCI
    /// configuration mechanism #1 (0xCF8-0xCFF).
    pub irq_control_slot: u64,
    pub io_space_slot: u64,
    pub root_cnode_slot: u64,
    pub cfg_ioport: u64,
    /// Test stand: right after a killed VM's device is cut off from the IOMMU, ring its doorbell once,
    /// so that it tries a DMA that must be refused (and logged).
    pub pt_test: u64,
    pub n_dev: u64,
    pub dev: [[u64; DEV_WORDS]; MAX_DEV],
    /// uno-ctl 1.6 (docs/GUEST_TIME.md; `NO_CHANNEL`: none): the Microkit I/O port id of the
    /// machine's RTC (0x70-0x71), read once at start for the service VM's clock (`rtc.rs`).
    pub rtc_ioport: u64,
    /// The chipset watchdog (docs/TCO_WATCHDOG.md; `tco_ioport` `NO_CHANNEL`: none): the Microkit I/O
    /// port id of the TCO window (32 ports from `tco_base`), the chipset generation (2 or 6), for
    /// version 2 where the page RCBA + 0x3000 is mapped (GCS at +0x410), the timeouts (seconds from a
    /// reload to the reset) armed at start and when the serving loop starts, and — test builds only —
    /// after how many seconds of serving the manager stops reloading, to prove the reset (0: never);
    /// last, the build's RCBA (version 2; 0 for 6), checked against the chipset's own before arming.
    pub tco_ioport: u64,
    pub tco_base: u64,
    pub tco_ver: u64,
    pub tco_gcs_vaddr: u64,
    pub tco_boot_s: u64,
    pub tco_run_s: u64,
    pub tco_stop_s: u64,
    pub tco_rcba: u64,
    /// NVMe (docs/NVME_STAND.md; `NO_CHANNEL`: no block driver): the channel to the sDDF block
    /// driver, where its storage_info page (read-only), request queue and response queue are mapped,
    /// the queues' capacity, and the manager's data window: its virtual and physical address (what
    /// goes into a request's io_or_offset: the driver's DMA) and size.
    pub blk_ch: u64,
    pub blk_info_vaddr: u64,
    pub blk_req_vaddr: u64,
    pub blk_resp_vaddr: u64,
    pub blk_queue_cap: u64,
    pub blk_data_vaddr: u64,
    pub blk_data_paddr: u64,
    pub blk_data_size: u64,
    /// A/B (docs/AB_SLOTS.md §4, docs/AB_STAND.md; `reset_ioport` `NO_CHANNEL`: no A/B): seconds of stable
    /// serving before the running slot may be marked healthy; for a pending slot, seconds to wait for the
    /// gateway link before the manager resets the machine (0: the link is not required — the product until
    /// the broker→manager channel exists, lead 26.11); the stand's stub of that link (1: confirmed, 0:
    /// never — the "bad update" image); the Microkit I/O port id of the reset port and the port itself: 0xCF9
    /// (PIIX/ICH reset control) or 0x64 (the keyboard controller's reset line, when the NVMe driver owns
    /// 0xCF8–0xCFB for its PCI configuration access — Microkit gives one port to one PD).
    pub ab_stable_s: u64,
    pub ab_link_s: u64,
    pub ab_link: u64,
    pub reset_ioport: u64,
    pub reset_port: u64,
    /// The installer's keyboard (docs/INSTALLER_KEYBOARD.md; `NO_CHANNEL`: none, the stand's stub confirms the erase):
    /// the channel to the keyboard PD and where its event page (usb/kbd_ring.h, `kbd.rs`) is mapped read-write.
    pub kbd_ch: u64,
    pub kbd_ring_vaddr: u64,
}

#[no_mangle]
#[used]
#[link_section = ".mgr_config"]
static mut MGR_CONFIG: MgrConfig = MgrConfig {
    magic: 0,
    cnode_slot: 0,
    cnode_bits: 0,
    asid_pool_slot: 0,
    sched_control_slot: 0,
    tcb_slot: 0,
    n_untyped: 0,
    untyped: [[0; 2]; MAX_UNTYPED],
    timer_ch: NO_CHANNEL,
    ctl_ch: NO_CHANNEL,
    tests: 0,
    churn_cycles: 0,
    churn_wide_cycles: 0,
    churn_wide_cells: 0,
    ctl_req_vaddr: 0,
    ctl_rsp_vaddr: 0,
    ctl_rate_per_s: 0,
    ctl_burst: 0,
    ctl_mute_strikes: 0,
    ctl_clock_vaddr: 0,
    irq_control_slot: 0,
    io_space_slot: 0,
    root_cnode_slot: 0,
    cfg_ioport: NO_CHANNEL,
    pt_test: 0,
    n_dev: 0,
    dev: [[0; DEV_WORDS]; MAX_DEV],
    rtc_ioport: NO_CHANNEL,
    tco_ioport: NO_CHANNEL,
    tco_base: 0,
    tco_ver: 0,
    tco_gcs_vaddr: 0,
    tco_boot_s: 0,
    tco_run_s: 0,
    tco_stop_s: 0,
    tco_rcba: 0,
    blk_ch: NO_CHANNEL,
    blk_info_vaddr: 0,
    blk_req_vaddr: 0,
    blk_resp_vaddr: 0,
    blk_queue_cap: 0,
    blk_data_vaddr: 0,
    blk_data_paddr: 0,
    blk_data_size: 0,
    ab_stable_s: 0,
    ab_link_s: 0,
    ab_link: 0,
    reset_ioport: NO_CHANNEL,
    reset_port: 0,
    kbd_ch: NO_CHANNEL,
    kbd_ring_vaddr: 0,
};

/// The configuration as patched into the ELF. `None` if the section was never filled in or
/// describes something this build cannot be.
pub fn get() -> Option<MgrConfig> {
    // SAFETY: the static is only ever written by the build (objcopy --update-section); the
    // volatile read keeps the compiler from assuming its initialiser.
    validate(unsafe { core::ptr::read_volatile(core::ptr::addr_of!(MGR_CONFIG)) })
}

/// The checks `get` applies to what the build wrote (meta.py, through objcopy): every count is in
/// range for its array and every slot is a root-CNode slot, so the manager can index with them.
/// Proved panic-free for every bit pattern by Kani (manager/seams, harness `cfg_validate_total`).
pub fn validate(c: MgrConfig) -> Option<MgrConfig> {
    let ok = c.magic == MAGIC
        && (1..64).contains(&c.cnode_slot)
        && (10..=20).contains(&c.cnode_bits)
        && c.n_untyped as usize <= MAX_UNTYPED
        && c.untyped.iter().take(c.n_untyped as usize).all(|u| (1..64).contains(&u[0]) && (21..=47).contains(&u[1]))
        && c.n_dev as usize <= MAX_DEV
        && (c.n_dev == 0
            || [c.irq_control_slot, c.io_space_slot, c.root_cnode_slot].iter().all(|s| (1..64).contains(s))
                && c.cfg_ioport != NO_CHANNEL)
        && c.dev.iter().take(c.n_dev as usize).all(|d| {
            (1..=MAX_BARS as u64).contains(&d[2])
                && d.get(3..).is_some_and(|b| {
                    b.chunks(6).take(d[2] as usize).all(|bar| (12..=30).contains(&bar[2]) && (1..64).contains(&bar[3]))
                })
        })
        && (c.rtc_ioport == NO_CHANNEL || c.rtc_ioport < 64)
        && (c.tco_ioport == NO_CHANNEL || tco_ok(&c))
        && (c.blk_ch == NO_CHANNEL
            || c.blk_ch < 63
                && (1..=1024).contains(&c.blk_queue_cap)
                && [c.blk_info_vaddr, c.blk_req_vaddr, c.blk_resp_vaddr, c.blk_data_vaddr, c.blk_data_paddr]
                    .iter()
                    .all(|a| *a != 0 && a % 0x1000 == 0)
                && c.blk_data_size >= 0x2000
                && c.blk_data_size % 0x1000 == 0
                && c.blk_data_size <= 1 << 30)
        && (c.reset_ioport == NO_CHANNEL
            || c.reset_ioport < 64
                && matches!(c.reset_port, 0xCF9 | 0x64)
                && (1..=3600).contains(&c.ab_stable_s)
                && c.ab_link_s <= 3600
                && c.ab_link <= 1)
        && (c.kbd_ch == NO_CHANNEL || c.kbd_ch < 63 && c.kbd_ring_vaddr != 0 && c.kbd_ring_vaddr % 0x1000 == 0);
    ok.then_some(c)
}

/// A watchdog the manager can drive: a port slot, a 32-aligned base below 64 Ki, a known generation,
/// for version 2 a page-aligned GCS mapping, timeouts the timer can count, a test stop of at most a day.
fn tco_ok(c: &MgrConfig) -> bool {
    let t = crate::tco::MIN_TIMEOUT_S..=crate::tco::MAX_TIMEOUT_S;
    c.tco_ioport < 64
        && c.tco_base != 0
        && c.tco_base % 0x20 == 0
        && c.tco_base <= 0x1_0000 - u64::from(crate::tco::PORTS)
        && match crate::tco::Ver::from_u64(c.tco_ver) {
            Some(crate::tco::Ver::V2) => {
                c.tco_gcs_vaddr != 0
                    && c.tco_gcs_vaddr % 0x1000 == 0
                    && c.tco_rcba != 0
                    && c.tco_rcba % 0x4000 == 0
                    && c.tco_rcba <= 0xffff_c000
            }
            Some(crate::tco::Ver::V6) => c.tco_gcs_vaddr == 0 && c.tco_rcba == 0,
            None => false,
        }
        && t.contains(&c.tco_boot_s)
        && t.contains(&c.tco_run_s)
        && c.tco_stop_s <= 86_400
}
