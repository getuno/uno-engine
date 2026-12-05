// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! What a cell's VMM (a C program in another protection domain, possibly taken over by its guest)
//! may ask of the manager: the call's label, length and message registers, decoded into a [`Call`]
//! with every argument in range, or the error code the manager replies with. Pure: no seL4, no
//! pointers — the Rust/C seam is the IPC message (docs/FFI_SEAMS_1110.md, seam X3), and this is all
//! of it the manager reads. Proved total by Kani: manager/seams, harness `vmmcall_decode_total`.
use vm_model::VmmReport;

// VMM -> manager interface (manager/sys/cell.h).
pub const VMM_OP_MEM_REQUEST: u64 = 1;
pub const VMM_OP_MEM_RELEASE: u64 = 2;
pub const VMM_OP_REPORT: u64 = 3;
pub const VMM_OP_CONSOLE: u64 = 4;
/// uno-vmm P2: mr0 = offset | width << 8 | write << 16, mr1 = value; reply mr0 = value read.
pub const VMM_OP_PCI_CFG: u64 = 5;
/// uno-vmm P2: mr0 = MSI-X entry; reply mr0 = the host (CPU) vector issued for it.
pub const VMM_OP_MSI: u64 = 6;
/// F1: mr0 = RAM index of a shared chunk the guest writes to; on VMM_OK the VM has its own copy,
/// writable (docs/F1_FORK_DESIGN.md §4).
pub const VMM_OP_MEM_COW: u64 = 7;
/// R1 of gap 2.3: the doorbell of the uno-ctl window, from the service VM's VMM only (no arguments).
pub const VMM_OP_UCTL_RING: u64 = 8;
/// R3 of gap 2.3: from the service VM's VMM only, mr0 = ring window (< `RING_HOLD_WINDOWS`), mr1 = 1
/// when its guest opened the window's device the first time, 0 when the last user let go of it. A held
/// window is not given to a new VM (`E_RING_BUSY`, docs/RING_CONTRACT_1110.md §5 R3).
pub const VMM_OP_RING_HOLD: u64 = 9;
/// The ring windows of uno-ctl (= `vm_model::RING_WINDOWS`, svm.rs checks).
pub const RING_HOLD_WINDOWS: u64 = 1024;
/// R5 of gap 2.3: `RING_HOLD` of `RING_HOLD_WINDOWS + w` (w < `SNAP_SLOTS`) is the service VM's
/// snapshot slot `w` (`/dev/uno-snap<w>`): a held slot gets no snapshot window.
pub const SNAP_SLOTS: u64 = vm_model::MAX_SNAPS as u64;
/// R5 of gap 2.3: from the service VM's VMM only, mr0 = snapshot slot (< `SNAP_SLOTS`), mr1 = the
/// generation its header said (u32, non-zero), mr2 = 1 the pair's file is written / the window is
/// filled from it, 0 = the backend could not (`vm_model::Manager::snap_file_done`).
pub const VMM_OP_SNAP_FILE: u64 = 10;
/// Gap 5.1 (docs/SNAP_CELL_51.md §3.2): mr0 = RAM index of a deferred chunk the VMM of a lazily
/// restored VM has filled from the snapshot; on VMM_OK the guest sees it. Once per chunk.
pub const VMM_OP_MEM_POPULATE: u64 = 11;
pub const VMM_REPORT_GUEST_POWEROFF: u64 = 1;
pub const VMM_REPORT_GUEST_REBOOT: u64 = 2;
pub const VMM_REPORT_GUEST_READY: u64 = 3;
pub const VMM_REPORT_VMM_FAILED: u64 = 4;
/// M2: the guest runs exactly vCPUs 0..mr1 (the answer to a SET_VCPUS command).
pub const VMM_REPORT_VCPUS: u64 = 5;
/// uno-ctl 1.3: the VMM refused the CPU profile (restore or cold boot); mr1 = `CPU_REFUSED_*` code.
/// No cell VMM sends it yet.
pub const VMM_REPORT_CPU_REFUSED: u64 = 6;
/// uno-ctl 1.3: the VMM could not deliver a POWER command. No cell VMM sends it yet.
pub const VMM_REPORT_POWER_UNDELIVERED: u64 = 7;
/// C5.1 (manager/sys/cell.h): SAVE into the snapshot window done; mr1 bits 47:0 = RAM pages stored,
/// bit 63 = failed, bit 48 = the disk did not drain in time (1.5; decoded in snaprep.rs).
pub const VMM_REPORT_SNAPSHOT_DONE: u64 = 8;
/// C5.1: RESTORE from the window; mr1 = 1 the guest state is in place (held until RUN), 0 = failed.
pub const VMM_REPORT_RESTORED: u64 = 9;
/// C5.1: a lazy RESTORE has all of RAM in.
pub const VMM_REPORT_RESTORE_COMPLETE: u64 = 10;
/// Gap 5.1 step 5 (docs/CLONE_IDENTITY.md §6.4, `CELL_CAP_FORK_IDENTITY`): the identity change of a
/// `FORK` child is over. mr1 bits 15:0 = code (`IDENTITY_DONE_*`, 0..=2), bits 47:16 = the identity bits
/// applied (`IDENTITY_MAC`, `vm_model::IDENTITY_IPV4`), bits 63:48 = 0; anything else is refused.
pub const VMM_REPORT_IDENTITY_DONE: u64 = 11;
/// The highest `IDENTITY_DONE` code (`uno_ctl::IDENTITY_DONE_UNSUPPORTED`).
pub const IDENTITY_DONE_CODE_MAX: u64 = 2;
pub const VMM_OK: u64 = 0;
pub const VMM_E_BAD_OP: u64 = 1;
pub const VMM_E_BAD_ARG: u64 = 2;
pub const VMM_E_DENIED: u64 = 3;
pub const VMM_E_NO_MEMORY: u64 = 4;
pub const VMM_E_RATE: u64 = 5;

// Test payload (manager/sys/cell_test.c).
pub const OP_HELLO: u64 = 0x100;
pub const OP_TICK: u64 = 0x101;
pub const OP_RAM: u64 = 0x102;


/// A decoded call of a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    /// A call of the test payload (manager/sys/cell_test.c): answered `VMM_OK`.
    TestOk,
    MemRequest(u32),
    MemCow(u32),
    MemRelease(u32),
    /// 5.1: `MEM_POPULATE` of this RAM index.
    MemPopulate(u32),
    /// uno-ctl 1.3: `CONSOLE` with no bytes — the VMM wrote its console ring.
    ConsoleKick,
    /// `CONSOLE` with bytes: mr0 = count, mr1..mr3 the bytes (checked by `Consoles::bytes`).
    Console,
    Report(VmmReport),
    /// `REPORT GUEST_READY`: `first` when mr1 = 0 (userland is up; else a heartbeat).
    GuestReady { first: bool },
    /// `REPORT VMM_FAILED` with the VMM's reason code.
    VmmFailed { code: u64 },
    /// P2, the VM's own PCI device: answered with a value (the backend checks the arguments).
    PciCfg { op: u64, value: u64 },
    Msi { entry: u64 },
    /// R1: the uno-ctl client rang (the server takes it from the service VM's cell only).
    UctlRing,
    /// R3: the service VM's guest holds ring window `window` (`held`), or let go of it; R5: or
    /// snapshot slot `window - RING_HOLD_WINDOWS`.
    RingHold { window: u32, held: bool },
    /// R5: the service VM is done with snapshot slot `slot` of generation `gen`.
    SnapFile { slot: u32, gen: u32, ok: bool },
    /// Refused with this reply code.
    Refuse(u64),
}

/// `control`: the call came on the cell's control endpoint (not its timer); `vm`: the cell runs a
/// VMM (not the test payload). `len` is the message length the kernel reported; words of `mr`
/// beyond it are zero.
pub fn decode(control: bool, vm: bool, label: u64, len: u64, mr: &[u64; 4]) -> Call {
    if control && vm && matches!((label, len), (VMM_OP_PCI_CFG, 2) | (VMM_OP_MSI, 1)) {
        return if label == VMM_OP_PCI_CFG { Call::PciCfg { op: mr[0], value: mr[1] } } else { Call::Msi { entry: mr[0] } };
    }
    if !control {
        return Call::Refuse(VMM_E_BAD_OP);
    }
    let ram = |f: fn(u32) -> Call| u32::try_from(mr[0]).map_or(Call::Refuse(VMM_E_BAD_ARG), f);
    match (label, len) {
        (OP_HELLO | OP_TICK | OP_RAM, _) if !vm => Call::TestOk,
        (VMM_OP_MEM_REQUEST, 1) if vm => ram(Call::MemRequest),
        (VMM_OP_MEM_COW, 1) if vm => ram(Call::MemCow),
        (VMM_OP_MEM_RELEASE, 1) if vm => ram(Call::MemRelease),
        (VMM_OP_MEM_POPULATE, 1) if vm => ram(Call::MemPopulate),
        (VMM_OP_UCTL_RING, 0) if vm => Call::UctlRing,
        (VMM_OP_RING_HOLD, 2) if vm => match (mr[0], mr[1]) {
            (w, h @ (0 | 1)) if w < RING_HOLD_WINDOWS + SNAP_SLOTS => Call::RingHold { window: w as u32, held: h == 1 },
            _ => Call::Refuse(VMM_E_BAD_ARG),
        },
        (VMM_OP_SNAP_FILE, 3) if vm => match (mr[0], u32::try_from(mr[1]), mr[2]) {
            (w, Ok(gen), ok @ (0 | 1)) if w < SNAP_SLOTS && gen != 0 => Call::SnapFile { slot: w as u32, gen, ok: ok == 1 },
            _ => Call::Refuse(VMM_E_BAD_ARG),
        },
        (VMM_OP_CONSOLE, 4) if vm && mr[0] == 0 => Call::ConsoleKick,
        (VMM_OP_CONSOLE, 4) if vm => Call::Console,
        (VMM_OP_REPORT, 2) if vm => report(mr[0], mr[1]),
        (VMM_OP_MEM_REQUEST..=VMM_OP_MEM_COW | VMM_OP_MEM_POPULATE, _) if vm => Call::Refuse(VMM_E_BAD_ARG),
        _ => Call::Refuse(VMM_E_BAD_OP),
    }
}

fn report(kind: u64, arg: u64) -> Call {
    let r = match kind {
        VMM_REPORT_GUEST_POWEROFF => VmmReport::GuestPoweroff,
        VMM_REPORT_GUEST_REBOOT => VmmReport::GuestReboot,
        VMM_REPORT_GUEST_READY => return Call::GuestReady { first: arg == 0 },
        VMM_REPORT_VCPUS => match u16::try_from(arg) {
            Ok(online) => VmmReport::VcpusApplied { online },
            Err(_) => return Call::Refuse(VMM_E_BAD_ARG),
        },
        VMM_REPORT_CPU_REFUSED => VmmReport::CpuRefused { reason: arg },
        VMM_REPORT_POWER_UNDELIVERED => VmmReport::PowerUndelivered,
        VMM_REPORT_SNAPSHOT_DONE => match crate::snaprep::snapshot_done(arg) {
            Some((false, _, true)) => VmmReport::SnapshotDrainTimeout,
            Some((ok, pages, _)) => VmmReport::SnapshotDone { ok, pages },
            None => return Call::Refuse(VMM_E_BAD_ARG),
        },
        VMM_REPORT_RESTORED => match crate::snaprep::restored(arg) {
            Some(ok) => VmmReport::RestoreReady { ok },
            None => return Call::Refuse(VMM_E_BAD_ARG),
        },
        VMM_REPORT_RESTORE_COMPLETE => VmmReport::RestoreComplete,
        VMM_REPORT_IDENTITY_DONE => match (arg & 0xFFFF, (arg >> 16) & 0xFFFF_FFFF, arg >> 48) {
            (code, applied, 0) if code <= IDENTITY_DONE_CODE_MAX => {
                VmmReport::IdentityDone { code: code as u16, applied: applied as u32 }
            }
            _ => return Call::Refuse(VMM_E_BAD_ARG),
        },
        VMM_REPORT_VMM_FAILED => return Call::VmmFailed { code: arg },
        _ => return Call::Refuse(VMM_E_BAD_ARG),
    };
    Call::Report(r)
}
