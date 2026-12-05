// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! R1 of gap 2.3 (docs/RING_CONTRACT_1110.md, "The main decision"): the service VM is a cell of the
//! manager, not a static protection domain of the system description, so that the manager can map
//! ring windows into its guest later (the same `ept_page_map` RAM is given with) and put doorbell
//! capabilities into its VMM's CSpace.
//!
//! A special cell. The model never sees it: its slot is the backend's extra one (`SVM_SLOT` =
//! `MAX_VMS`, past the model's VM table), so it is not in LIST or STATS and uno-ctl cannot touch it.
//! It is built once at start, before the pool is handed to the model, from chunks the manager keeps
//! for good (its arena and all of its RAM: mapped at once, not on touch), started by the uno-ctl
//! server, and never destroyed.
//!
//! The uno-ctl window (docs/UNO_CTL.md §2) is two 4 KiB frames of the cell's arena: in the manager
//! at `SVM_WIN_VA` (request read-only, response read-write), in the guest at `UCTL_DEV_GPA`
//! (request read-write, response read-only; svm/uctl_dev.h, checked against crate::svm by
//! scripts/m1/check-consts.py). The doorbell of the guest arrives as `VMM_OP_UCTL_RING` on the
//! cell's manager channel; the manager's signal is the cell's command channel (`CELL_CH_CMD`).
use super::*;
use crate::svm::{UCTL_DEV_GPA, UCTL_DEV_REQ_OFF, UCTL_DEV_RSP_OFF, UCTL_RING_BOARD_OFF, UCTL_SNAP_BOARD_OFF};

/// The service VM's cell: one past the model's slots.
pub const SVM_SLOT: Slot = vm_model::MAX_VMS as Slot;
const _: () = assert!(vm_model::MAX_VMS < MAX_CELLS && vm_model::MAX_VMS <= 0xffff);
/// Its thread's priority: what the static PD had (below the manager's 200, above the VM cells' 100).
pub(super) const SVM_PRIO: u64 = 150;
/// Metadata chunks of its arena: the image's writable segment and the kernel objects.
const SVM_META_CHUNKS: u32 = 8;
/// Where the manager maps the window (a page table of its own in the scratch area, after the
/// console windows of the cells and the COW / snapshot scratch pages).
const SVM_WIN_VA: u64 = SCRATCH + 303 * LARGE;
const _: () = assert!(SNAP_POKE_VA < SVM_WIN_VA && SVM_WIN_VA + LARGE <= SCRATCH + (1 << 30));
const _: () = assert!(UCTL_DEV_RSP_OFF == UCTL_DEV_REQ_OFF + 0x1000 && UCTL_DEV_GPA % LARGE == 0);
// R5: the headers of the snapshot slots, after the register page
const _: () = assert!(UCTL_SNAP_BOARD_OFF == UCTL_DEV_RSP_OFF + 0x2000);
// F-SINK: the ring board, after them
const _: () = assert!(UCTL_RING_BOARD_OFF == UCTL_SNAP_BOARD_OFF + 0x1000);

/// Where the manager sees the uno-ctl window of the service VM.
#[derive(Clone, Copy, Debug)]
pub struct SvmWindow {
    pub req: u64,
    pub rsp: u64,
}

impl SelBackend {
    /// Build the service VM's cell from image `IMAGE_SVM` with `ram_chunks` of RAM, before the pool
    /// is made (`pool_chunks` is smaller by what it took). Not started: `svm_start`.
    pub fn svm_create(&mut self, ram_chunks: u32) -> Result<SvmWindow, BackendError> {
        // + 1: R3's sink frame for the ring windows (and R5's snapshot slots) without a VM (ring_win.rs)
        let need = SVM_META_CHUNKS + ram_chunks + 1;
        if self.images.get(IMAGE_SVM).copied().flatten().is_none() {
            return Err(BackendError(ERR_NO_IMAGE));
        }
        if ram_chunks == 0 || ram_chunks as usize > RAM_MAX || self.pool_base + need > self.n_chunks {
            return Err(BackendError(ERR_ARENA_MEMORY));
        }
        if self.cells.get(usize::from(SVM_SLOT)).map(|c| c.state) != Some(CellState::Empty) {
            return Err(BackendError(ERR_BAD_STATE));
        }
        // chunks right above the pool's start, which then moves past them
        for i in 0..SVM_META_CHUNKS {
            self.arena_grant(SVM_SLOT, i)?;
        }
        let spec = VmSpec {
            vm_id: 0,
            incarnation: 1,
            tenant: 0,
            vcpu_online: 1,
            vcpu_possible: 1,
            mem_max_chunks: ram_chunks,
            mem_possible_chunks: ram_chunks,
            boot_mode: uno_ctl::BootMode::Boot,
            // the image; `cell_config.arg`: the window's guest page, which the VMM checks against its build
            boot_arg: IMAGE_SVM as u64 | (UCTL_DEV_GPA >> 12) << 16,
            rings: [uno_ctl::RING_NONE; 3],
            guest_mac: [0; 6],
            guest_ip4: [0; 4],
            console_ring: None,
            cpu_profile: 0,
            pci_dev: None,
            // uno-ctl 1.6 (docs/GUEST_TIME.md): its clock is the machine's RTC (0: none, the VMM's fake one)
            wall_clock_ns: self.machine_rtc_ns(),
        };
        self.build(SVM_SLOT, &spec)?;
        for g in 0..ram_chunks {
            self.svm_ram(g, self.pool_base + SVM_META_CHUNKS + g)?;
        }
        let w = self.svm_window()?;
        // R2 of gap 2.3: where the VMs' ring windows and doorbells will go
        self.svm_rings_init(self.pool_base + SVM_META_CHUNKS + ram_chunks)?;
        // Service VM has mapped all of its RAM; release any slack slot-block reservation.
        self.cells[usize::from(SVM_SLOT)].arena.unreserve(&mut self.sb);
        self.pool_base += need;
        Ok(w)
    }

    /// uno-ctl 1.6 (docs/GUEST_TIME.md): the machine's RTC in Unix nanoseconds (whole seconds), or 0
    /// when the manager has no I/O ports 0x70/0x71 or the clock reads no valid time. Waits out an
    /// update in progress (register A, UIP) and reads the time twice until both reads agree.
    fn machine_rtc_ns(&self) -> u64 {
        use crate::rtc::*;
        if self.cfg.rtc_ioport == NO_CHANNEL {
            return 0;
        }
        let port = MK_BASE_IOPORT + self.cfg.rtc_ioport;
        let rd = |reg: u8| -> Option<u8> {
            k::ioport_out8(port, 0x70, reg).ok()?;
            k::ioport_in8(port, 0x71).ok()
        };
        let read = || -> Option<RtcRegs> {
            // UIP: at most ~2 ms per second; bounded, a broken clock must not hang the start
            let mut n = 0u32;
            while rd(REG_A)? & A_UIP != 0 {
                n += 1;
                if n > 1_000_000 {
                    return None;
                }
            }
            Some(RtcRegs {
                sec: rd(REG_SECONDS)?,
                min: rd(REG_MINUTES)?,
                hour: rd(REG_HOURS)?,
                day: rd(REG_DAY)?,
                month: rd(REG_MONTH)?,
                year: rd(REG_YEAR)?,
                b: rd(REG_B)?,
            })
        };
        for _ in 0..4 {
            let (Some(a), Some(b)) = (read(), read()) else { return 0 };
            if a == b {
                let s = unix_seconds(a).unwrap_or(0);
                println!("MGR|INFO: the machine's RTC: {} s (Unix), the service VM's clock", s);
                return s.saturating_mul(1_000_000_000);
            }
        }
        0
    }

    /// RAM chunk `g` of the service VM from chunk `abs`, at guest-physical `g` x 2 MiB (and at
    /// `RAM_HVA` + that in its VMM). Not in the RAM table: the model's operations never see it.
    fn svm_ram(&mut self, g: u32, abs: u32) -> Result<(), BackendError> {
        let kern = self.kern;
        let gpa = self.ram_place(SVM_SLOT, g)?;
        let c = self.cells.get(usize::from(SVM_SLOT)).ok_or(BackendError(ERR_BAD_SLOT))?;
        let f = CHUNK_BASE + self.n_chunks + 2 * abs;
        self.ka.retype(abs, large_frame(), f, 1).map_err(kerr)?;
        k::page_map(kern.cptr(f), kern.cptr(c.vspace), RAM_HVA + gpa, true).map_err(kerr)?;
        kern.copy(f + 1, f, rights(true, true, false)).map_err(kerr)?;
        k::ept_page_map(kern.cptr(f + 1), kern.cptr(c.ept), gpa, true).map_err(kerr)
    }

    /// The uno-ctl window: two frames of the cell's arena, mapped into the guest and the manager.
    fn svm_window(&mut self) -> Result<SvmWindow, BackendError> {
        let kern = self.kern;
        let c = self.cells.get_mut(usize::from(SVM_SLOT)).ok_or(BackendError(ERR_BAD_SLOT))?;
        macro_rules! alloc {
            ($o:expr, $n:expr) => {
                c.arena.alloc(&mut self.ka, &mut self.sb, $o, $n).map_err(aerr)?
            };
        }
        let ept = kern.cptr(c.ept);
        // request = `frames`, response = `frames + 1`
        let frames = alloc!(x86(sel4::ObjectBlueprintX86::_4k), 2);
        let gib = UCTL_DEV_GPA >> 30;
        if c.ept_pd & (1 << gib) == 0 {
            let pd = alloc!(x86(sel4::ObjectBlueprintX86::EPTPageDirectory), 1);
            k::ept_pd_map(kern.cptr(pd), ept, gib << 30).map_err(kerr)?;
            c.ept_pd |= 1 << gib;
        }
        let pt = alloc!(x86(sel4::ObjectBlueprintX86::EPTPageTable), 1);
        k::ept_pt_map(kern.cptr(pt), ept, UCTL_DEV_GPA).map_err(kerr)?;
        // the guest: the request page writable, the response page read-only (its writes fault into
        // the VMM, which drops them); the register page after them stays unmapped (trapped)
        k::ept_page_map(kern.cptr(frames), ept, UCTL_DEV_GPA + UCTL_DEV_REQ_OFF, true).map_err(kerr)?;
        k::ept_page_map(kern.cptr(frames + 1), ept, UCTL_DEV_GPA + UCTL_DEV_RSP_OFF, false).map_err(kerr)?;
        // the manager: its own capabilities (one mapping per capability), request read-only
        let own = c.arena.slots::<u32>(&mut self.sb, 2).map_err(aerr)?;
        kern.copy(own, frames, rights(true, false, false)).map_err(kerr)?;
        kern.copy(own + 1, frames + 1, rights(true, true, false)).map_err(kerr)?;
        let mpt = alloc!(x86(sel4::ObjectBlueprintX86::PageTable), 1);
        k::pt_map(kern.cptr(mpt), MK_VSPACE, SVM_WIN_VA).map_err(kerr)?;
        k::page_map(kern.cptr(own), MK_VSPACE, SVM_WIN_VA, false).map_err(kerr)?;
        k::page_map(kern.cptr(own + 1), MK_VSPACE, SVM_WIN_VA + 0x1000, true).map_err(kerr)?;
        // R5: the headers of the snapshot slots (ring_win.rs): read-only in the guest after the
        // register page, writable for the manager after the response page (zeroed: every slot empty)
        let board = c.arena.alloc(&mut self.ka, &mut self.sb, x86(sel4::ObjectBlueprintX86::_4k), 1).map_err(aerr)?;
        let own_board = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
        k::ept_page_map(kern.cptr(board), ept, UCTL_DEV_GPA + UCTL_SNAP_BOARD_OFF, false).map_err(kerr)?;
        kern.copy(own_board, board, rights(true, true, false)).map_err(kerr)?;
        k::page_map(kern.cptr(own_board), MK_VSPACE, SVM_WIN_VA + 0x2000, true).map_err(kerr)?;
        self.svm_board = SVM_WIN_VA + 0x2000;
        // F-SINK: the ring board (ring_win.rs): one word per ring window, the generation of its
        // attach or 0 (zeroed: no window has a VM). Read-only in the guest, so neither the guest nor
        // a late disk read into the sink can make a window look like a VM's; writable for the manager
        let ring_board = alloc!(x86(sel4::ObjectBlueprintX86::_4k), 1);
        let own_ring_board = c.arena.slots::<u32>(&mut self.sb, 1).map_err(aerr)?;
        k::ept_page_map(kern.cptr(ring_board), ept, UCTL_DEV_GPA + UCTL_RING_BOARD_OFF, false).map_err(kerr)?;
        kern.copy(own_ring_board, ring_board, rights(true, true, false)).map_err(kerr)?;
        k::page_map(kern.cptr(own_ring_board), MK_VSPACE, SVM_WIN_VA + 0x3000, true).map_err(kerr)?;
        self.svm_ring_board = SVM_WIN_VA + 0x3000;
        Ok(SvmWindow { req: SVM_WIN_VA, rsp: SVM_WIN_VA + 0x1000 })
    }

    /// Start the service VM's VMM (once).
    pub fn svm_start(&mut self) -> Result<(), BackendError> {
        self.vm_run(SVM_SLOT)
    }

    /// Is `slot` the service VM's cell?
    pub fn is_svm(&self, slot: Slot) -> bool {
        slot == SVM_SLOT && self.cells.get(usize::from(slot)).is_some_and(|c| c.state == CellState::Built)
    }

    /// The manager's signal to the uno-ctl client in the service VM (a response, or "listening").
    pub fn svm_signal(&self) {
        if let Some(c) = self.cells.get(usize::from(SVM_SLOT)) {
            if c.state == CellState::Built && c.ntfn_cmd != 0 {
                k::signal(self.kern.cptr(c.ntfn_cmd));
            }
        }
    }
}
