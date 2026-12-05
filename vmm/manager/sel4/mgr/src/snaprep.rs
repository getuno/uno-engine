// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! C5.1: the arguments of the snapshot reports of a cell VMM (`VMM_OP_REPORT`, manager/sys/cell.h
//! `VMM_REPORT_SNAPSHOT_DONE` / `VMM_REPORT_RESTORED`), decoded. Pure (no seL4, no pointers): the
//! Rust/C seam is the IPC message; this is all the manager reads from it (provable in manager/seams).

/// cell.h `VMM_SNAP_DONE_DRAIN_TIMEOUT`: with `FAILED` only, the save was given up because the
/// VM's disk backend did not drain in time (uno-ctl 1.5 `SNAPSHOT_DONE` code 2).
pub const VMM_SNAP_DONE_DRAIN_TIMEOUT: u64 = 1 << 48;

/// `VMM_REPORT_SNAPSHOT_DONE` mr1: bit 63 = the save failed, bit 48 = ... because the disk did not
/// drain in time (only with bit 63), bits 47:0 = RAM pages stored; bits 62:49 must be zero.
/// `(ok, pages, drain_timeout)`; `None`: a malformed report (refused as a bad argument).
pub fn snapshot_done(mr1: u64) -> Option<(bool, u64, bool)> {
    const FAILED: u64 = 1 << 63;
    const PAGES: u64 = (1 << 48) - 1;
    if mr1 & !(FAILED | VMM_SNAP_DONE_DRAIN_TIMEOUT | PAGES) != 0 {
        return None;
    }
    let ok = mr1 & FAILED == 0;
    let drain = mr1 & VMM_SNAP_DONE_DRAIN_TIMEOUT != 0;
    // a failed save stores nothing; only a failed one has a reason
    if (!ok && mr1 & PAGES != 0) || (ok && drain) {
        return None;
    }
    Some((ok, mr1 & PAGES, drain))
}

/// `VMM_REPORT_RESTORED` mr1: 1 = the guest state is in place, 0 = the restore failed.
pub fn restored(mr1: u64) -> Option<bool> {
    match mr1 {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}
