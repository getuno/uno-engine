// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! R1 of gap 2.3: what the manager and the service VM's side agree on about the uno-ctl device
//! (svm/uctl_dev.h; the VMM, the DSDT and the Linux driver use the same header). The manager maps
//! the two window pages into the guest at these addresses (backend/svm_cell.rs). Equal to the C
//! side by scripts/m1/check-consts.py, run on svm/uctl_dev.h at every M1 build.
pub const UCTL_DEV_GPA: u64 = 0xFE00_0000;
pub const UCTL_DEV_REQ_OFF: u64 = 0x0000;
pub const UCTL_DEV_RSP_OFF: u64 = 0x1000;

/// R2 of gap 2.3 (docs/RING_CONTRACT_1110.md §2-§3): ring window `w` in the service VM's guest at
/// `UCTL_RING_GPA + w * UCTL_RING_WINDOW` (svm/uctl_dev.h); a cell rings its group `w % UCTL_RING_GROUPS`.
pub const UCTL_RING_GPA: u64 = 0x1_0000_0000;
pub const UCTL_RING_WINDOW: u64 = 0x40_0000;
pub const UCTL_RING_WINDOWS: u32 = 1024;
pub const UCTL_RING_GROUPS: u32 = 16;
const _: () = assert!(UCTL_RING_WINDOW == uno_ring::WINDOW && UCTL_RING_WINDOWS == vm_model::RING_WINDOWS);
const _: () = assert!(crate::vmmcall::RING_HOLD_WINDOWS == UCTL_RING_WINDOWS as u64);
/// Finding F-SINK (docs/RING_CONTRACT_1110.md §2): the ring board, page 4 of the uno-ctl device (guest
/// read-only, written only by the manager, backend/ring_win.rs). Window `w`'s word, at
/// `UCTL_RING_BOARD_OFF + w * UCTL_RING_BOARD_WORD`, is the generation of its attach while it has a VM
/// and 0 from before DESTROY puts the sink there; the backends trust it, not the window's bytes.
pub const UCTL_RING_BOARD_OFF: u64 = 0x4000;
pub const UCTL_RING_BOARD_WORD: u64 = 4;
const _: () = assert!(UCTL_RING_BOARD_WORD == uno_ring::RING_BOARD_WORD && UCTL_RING_WINDOWS == uno_ring::RING_WINDOWS);
const _: () = assert!(UCTL_RING_BOARD_WORD * UCTL_RING_WINDOWS as u64 <= 0x1000 && UCTL_RING_BOARD_OFF == UCTL_SNAP_BOARD_OFF + 0x1000);
/// The same in the cells (manager/sys/cell.h): where a VM's windows are in its cell, the cell's channel
/// of its disk window, the service VM's channels of the ring groups, and its CNode of doorbells to the cells.
pub const CELL_RING_HVA: u64 = 0x30_0000_0000;
pub const CELL_CH_RING_DISK: u32 = 7;
/// R4: the cell's channel of its network window.
pub const CELL_CH_RING_NET: u32 = 8;
pub const CELL_CH_RING_GROUP: u32 = 32;
pub const CELL_RING_CAP_ROOT: u32 = 1;
pub const CELL_RING_CAP_BITS: u8 = 10;
const _: () = assert!(CELL_CH_RING_GROUP + UCTL_RING_GROUPS <= 63 && 1 << CELL_RING_CAP_BITS == UCTL_RING_WINDOWS);

/// R5 of gap 2.3 (svm/uctl_dev.h): the snapshot slots of the service VM. The headers: page 3 of the
/// uno-ctl device (guest read-only), `UCTL_SNAP_HDR_SIZE` bytes each; slot `w`'s chunk `j` at
/// `UCTL_SNAP_GPA + w * UCTL_SNAP_STRIDE + j * 2 MiB`, `j < UCTL_SNAP_CHUNKS`.
pub const UCTL_SNAP_BOARD_OFF: u64 = 0x3000;
pub const UCTL_SNAP_HDR_SIZE: u64 = 0x200;
pub const UCTL_SNAP_GPA: u64 = 0x4_0000_0000;
pub const UCTL_SNAP_STRIDE: u64 = 0x8000_0000;
pub const UCTL_SNAP_SLOTS: u32 = 8;
pub const UCTL_SNAP_CHUNKS: u32 = 513;
const _: () = assert!(UCTL_SNAP_SLOTS as usize == vm_model::MAX_SNAPS && UCTL_SNAP_SLOTS as u64 == crate::vmmcall::SNAP_SLOTS);
const _: () = assert!(UCTL_SNAP_HDR_SIZE * UCTL_SNAP_SLOTS as u64 <= 0x1000 && UCTL_SNAP_HDR_SIZE as usize >= uno_ring::SNAP_HDR_LEN);
// above the ring range, each slot within its stride, all below 512 GiB (the EPT's first PDPT)
const _: () = assert!(UCTL_RING_GPA + UCTL_RING_WINDOWS as u64 * UCTL_RING_WINDOW <= UCTL_SNAP_GPA);
const _: () = assert!((UCTL_SNAP_CHUNKS as u64) << 21 <= UCTL_SNAP_STRIDE && UCTL_SNAP_GPA % (1 << 30) == 0);
const _: () = assert!(UCTL_SNAP_GPA + UCTL_SNAP_SLOTS as u64 * UCTL_SNAP_STRIDE <= 1 << 39);
const _: () = assert!(uno_ring::SNAP_CHUNKS_MAX == UCTL_SNAP_CHUNKS && uno_ring::SNAP_GEN_MAX == vm_model::SNAP_GEN_MAX);

/// RAM of the service VM: 384 MiB, mapped at once (2.2's static PD had 256; R5: the snapshot files
/// of the stand's VMs live in its tmpfs).
pub const SVM_RAM_CHUNKS: u32 = 192;

use crate::vmmcall::{Call, VMM_E_BAD_OP, VMM_E_DENIED};

/// What a call of a cell comes to, by who made it: the service VM's VMM rings the uno-ctl doorbell,
/// tells which ring windows (R3) and snapshot slots (R5) its guest holds, that a snapshot file is
/// written or loaded (R5), and may report its failure, nothing else (it is not
/// the model's VM: no RAM, reports or devices); no other cell may do either. Pure (`call` is
/// `vmmcall::decode`'s).
pub fn calls(svm_cell: bool, call: Call) -> Call {
    match (svm_cell, call) {
        (true, Call::UctlRing | Call::RingHold { .. } | Call::SnapFile { .. } | Call::VmmFailed { .. } | Call::Refuse(_)) => call,
        (true, _) => Call::Refuse(VMM_E_DENIED),
        (false, Call::UctlRing | Call::RingHold { .. } | Call::SnapFile { .. }) => Call::Refuse(VMM_E_BAD_OP),
        (false, _) => call,
    }
}
