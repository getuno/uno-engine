// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The boundary between the manager's decisions and the kernel objects.
//!
//! The trait is shaped after "arena + `Revoke`" (VMM_PLAN §5, the Spark cell manager):
//!
//! * the pool is a set of 2 MiB untyped chunks whose capabilities stay in the manager's CSpace;
//! * a VM's **arena** is the set of chunks the manager has assigned to it: metadata chunks
//!   ([`Backend::arena_grant`]) from which its CNode, VMM cell, vCPUs and page tables are retyped
//!   ([`Backend::vm_create`]), and RAM chunks retyped into 2 MiB frames on first touch
//!   ([`Backend::ram_map`]);
//! * nothing is ever freed object by object: a chunk goes back to the pool only through
//!   [`Backend::chunk_revoke`] (`seL4_CNode_Revoke` on the chunk's untyped), after which every
//!   object derived from it is gone and the kernel zeroes the memory on the next retype;
//! * destroying a VM is: stop it ([`Backend::vm_kill`], cheap, on the reply path), then revoke its
//!   chunks one by one in the background.
//!
//! The manager never trusts the backend for *accounting*: which chunk belongs to which VM is
//! recorded in the pool before the backend is told, and checked again on the way back.

use crate::pool::Chunk;
use uno_ctl::{BootMode, PowerAction};

/// Index of a VM in the manager's table (`< MAX_VMS`). Also names the VM towards the backend.
pub type Slot = u16;

/// A backend failure with an opaque code (on seL4: the `seL4_Error`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendError(pub u32);

/// What the backend needs to build a VM (the contents of the VMM's `vmm_config`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmSpec {
    pub vm_id: u64,
    pub incarnation: u64,
    pub tenant: u64,
    pub vcpu_online: u16,
    pub vcpu_possible: u16,
    /// Guest RAM ceiling, 2 MiB chunks.
    pub mem_max_chunks: u32,
    /// Size of the guest-physical RAM span, 2 MiB chunks.
    pub mem_possible_chunks: u32,
    pub boot_mode: BootMode,
    pub boot_arg: u64,
    /// Ring windows to map into the service VM: disk, net, second disk (`RING_NONE` = absent).
    pub rings: [u32; 3],
    /// Addresses for the VMM's frame filter; all zero = not filtered by that address until
    /// [`VmmCmd::SetGuestAddr`] (uno-ctl 1.3).
    pub guest_mac: [u8; 6],
    pub guest_ip4: [u8; 4],
    /// (uno-ctl 1.3) Ring window the VMM writes the guest's console into (only where the backend
    /// announces `FEATURE_CONSOLE_RING`).
    pub console_ring: Option<u32>,
    /// (uno-ctl 1.3) CPU profile hash the VMM shows the guest; 0 = the node's default (only where the
    /// backend announces `FEATURE_CPU_PROFILE`).
    pub cpu_profile: u64,
    /// PCI device given to the VM (bus/device/function), checked with [`Backend::dev_assignable`]
    /// and free of other VMs (the manager's registry).
    pub pci_dev: Option<u16>,
    /// (uno-ctl 1.6) The client's real time at `CREATE`, ns since the Unix epoch; 0 = unknown. The
    /// backend stamps it with its own monotonic clock when it hands it to the VMM, whose RTC then
    /// shows this time plus what passed since (also to a guest restored into the VM later).
    pub wall_clock_ns: u64,
}

/// One record of the IOMMU's event log (a DMA or an interrupt of a device the IOMMU refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuEvent {
    /// Requester: bus/device/function.
    pub bdf: u16,
    /// Event type code of the IOMMU's log (AMD-Vi: 2 IO_PAGE_FAULT, 1 ILLEGAL_DEV_TABLE_ENTRY, ...).
    pub kind: u16,
    /// Faulting address (QEMU 11.1.2 reports 0).
    pub addr: u64,
}

/// R5 of gap 2.3: what a snapshot window in the service VM is for (`SnapBoard::op`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapFileOp {
    /// The window holds a snapshot (mapped read-only): the service VM writes it to the pair's file.
    Save,
    /// The window is empty (mapped writable): the service VM fills it from the file, then the
    /// `RESTORE` goes on in the VM's cell.
    Restore,
}

/// R5 of gap 2.3: the header of snapshot slot `w` the service VM's backend reads (the manager's
/// words, written by [`Backend::snap_svm_board`]; docs/RING_CONTRACT_1110.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapBoard {
    pub op: SnapFileOp,
    /// The snapshot's handle (`SNAPSHOT.snapshot_handle` / `RESTORE.snapshot_handle`).
    pub handle: u64,
    /// Chunks of the window mapped at the slot (from index 0).
    pub chunks: u32,
    /// The VM the window was saved from (`Save`) or is restored into (`Restore`).
    pub vm_id: u64,
    pub incarnation: u64,
    pub slot: Slot,
    /// Changes with every publication; the service VM names it in its answer, so an answer meant
    /// for an earlier operation of the slot does nothing.
    pub gen: u32,
}

/// A command for a VM's VMM cell, delivered without waiting for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmCmd {
    /// `SNAPSHOT`. `drain_ms` ([`crate::Config::snap_drain_ms`]): how long the VMM may wait for the VM's
    /// disk to finish the requests in flight before it gives the snapshot up
    /// ([`crate::VmmReport::SnapshotDrainTimeout`]); 0 = the VMM's own default.
    Snapshot { handle: u64, parent: u64, incremental: bool, drain_ms: u32 },
    /// `RESTORE`. (uno-ctl 1.4) `guest_mac` non-zero: the guest's NIC gets this MAC (device config
    /// and the frame filter's MAC half); `identity_mask` non-zero (`uno_ctl::IDENTITY_*`): hand it to
    /// the guest agent once the guest runs and answer with [`crate::VmmReport::IdentityDone`]. Both
    /// zero: an exact copy of the snapshot, as before 1.4.
    Restore { handle: u64, lazy: bool, guest_mac: [u8; 6], identity_mask: u32 },
    BalloonTarget { chunks: u32 },
    /// `SET_VCPUS` (uno-ctl 1.1): from now on the guest may run vCPUs `0..online` and no others.
    /// Up: the new vCPUs already have their budget; the VMM allows them and the guest's agent
    /// brings them online. Down: the guest's agent takes the CPUs above `online` offline, the VMM
    /// forbids them and reports [`crate::VmmReport::VcpusApplied`]; only then the manager takes
    /// their budget away ([`Backend::vcpu_park`]). The VMM answers with that report either way.
    SetVcpus { online: u16 },
    /// `SET_MEM_MAX` (uno-ctl 1.1): the guest RAM ceiling is now `chunks`. Up: the VMM may ask for
    /// chunks up to it (virtio-mem plug). Down: the VMM asks the guest to give memory back and
    /// releases chunks as the guest does ([`crate::Manager::vmm_mem_release`]). Also sent when the
    /// manager gives a change up ([`Backend::mem_plug`]): then `chunks` is what the VM holds, and
    /// the VMM stops asking the guest for more or less.
    SetMemMax { chunks: u32 },
    /// `POWER` (uno-ctl 1.3): press the ACPI power button or Ctrl+Alt+Del for the guest. The VMM
    /// answers only if it cannot deliver ([`crate::VmmReport::PowerUndelivered`]); otherwise the
    /// guest's own power-off or reset is the answer ([`crate::VmmReport::GuestPoweroff`],
    /// [`crate::VmmReport::GuestReboot`]). Sent to a paused VM too: the guest sees it when it runs.
    Power { action: PowerAction },
    /// `SET_GUEST_ADDR` (uno-ctl 1.3): the frame filter holds these addresses from now on (zero = not
    /// filtered by that address).
    SetGuestAddr { mac: [u8; 6], ip4: [u8; 4] },
    /// Gap 5.1 step 5 (`FORK` where the state is the VMM's, [`Backend::fork_window_chunks`]): save the
    /// paused source's vCPU and device state, *no RAM*, into the window mapped writable into its cell
    /// (the S1 format with `S1_FLAG_SHARED_RAM`), as a `SNAPSHOT` does (the disk drained first,
    /// `drain_ms`); answered with [`crate::VmmReport::SnapshotDone`]. The RAM goes to the child by
    /// sharing ([`Backend::ram_share`]) once the state is saved.
    ForkSave { drain_ms: u32 },
    /// Gap 5.1 step 5: start the child's cell from the state window mapped read-only into it, over
    /// the source's RAM already mapped read-only in it (no `MEM_REQUEST`); the guest's NIC gets
    /// `guest_mac` (the child's, from `FORK`) and a new VM generation ID. Answered with
    /// [`crate::VmmReport::RestoreReady`]; where [`Backend::fork_identity`] says so, the VMM then
    /// hands the child's MAC and IPv4 to its guest agent once the guest runs and answers with
    /// [`crate::VmmReport::IdentityDone`] as well.
    ForkRestore { guest_mac: [u8; 6] },
}

/// Kernel-object operations. Every method must return without waiting for another protection
/// domain (the service VM, a VMM, a guest).
pub trait Backend {
    /// The optional uno-ctl functions this backend can carry out (`uno_ctl::FEATURE_*`): the
    /// manager announces them in `HELLO` and answers `NOT_IMPLEMENTED` to the others.
    fn features(&self) -> u64;

    /// How the guest gets RAM above what it booted with (B3). `false` (the default): on first
    /// touch, up to the ceiling — a `SET_MEM_MAX` up is complete as soon as the ceiling is raised.
    /// `true`: by **plugging** (virtio-mem). The guest boots with the `CREATE` ceiling (the VM's
    /// floor: `SET_MEM_MAX` below it is refused) and the VMM asks for every chunk above it only
    /// when the guest's driver plugs a block, so a `SET_MEM_MAX` either way is complete when the
    /// RAM held equals the target, and is given up when the guest stops making progress.
    fn mem_plug(&self) -> bool {
        false
    }

    /// The largest `CREATE` ceiling (chunks) the guest of the image `boot_arg` chooses can boot with,
    /// if the image has one (gap 4.3: the seL4 backend's VMM images whose PCI window is at 1 GiB have
    /// 1 GiB; those with RAM from 4 GiB, none). `CREATE` above it is refused (`E_INVALID_ARG`,
    /// `mem_max`) before anything is allocated.
    fn boot_ram_limit(&self, _boot_arg: u64) -> Option<u32> {
        None
    }

    /// Can the backend allocate the CNode capability slots needed to build and run a VM with
    /// `spec` (including on-demand RAM page directories and device IOMMU mappings)? Checked by
    /// `CREATE` and `FORK` before committing any state (`Status::NoSlots` when `false`).
    /// The default (`true`) is for backends without a finite CNode slot pool.
    fn can_alloc_slots(&self, _spec: &VmSpec) -> bool {
        true
    }

    /// Add a metadata chunk to the VM's arena.
    fn arena_grant(&mut self, slot: Slot, chunk: Chunk) -> Result<(), BackendError>;

    /// Create the VM's objects from its arena: CNode, VMM cell (TCB, VSpace, SC), one VCPU + TCB +
    /// SC per possible vCPU, the EPT/NPT root and ASID, notifications; map its ring windows into
    /// the service VM. Everything is created stopped.
    fn vm_create(&mut self, slot: Slot, spec: &VmSpec) -> Result<(), BackendError>;

    /// Bind a vCPU's scheduling context to a core with a budget (`SchedControl_ConfigureFlags`).
    fn vcpu_configure(
        &mut self,
        slot: Slot,
        vcpu: u16,
        core: u16,
        budget_us: u32,
        period_us: u32,
    ) -> Result<(), BackendError>;

    /// Take the budget away from a vCPU (`SET_VCPUS` down, after its VMM reported the vCPU
    /// stopped): whatever its thread does, it gets no CPU time until [`Backend::vcpu_configure`]
    /// gives it a budget again. Never called for vCPU 0.
    fn vcpu_park(&mut self, slot: Slot, vcpu: u16) -> Result<(), BackendError>;

    /// Let the online vCPUs run.
    fn vm_run(&mut self, slot: Slot) -> Result<(), BackendError>;

    /// Suspend the vCPUs. The VMM cell keeps running (it writes the snapshot).
    fn vm_pause(&mut self, slot: Slot) -> Result<(), BackendError>;

    /// Stop the VM for good: suspend every thread (vCPUs and VMM) and unmap its ring windows from
    /// the service VM. Must not fail, must be idempotent, and must cost O(vCPUs): it is on the
    /// reply path of `DESTROY`. No memory is reclaimed here.
    fn vm_kill(&mut self, slot: Slot);

    /// Retype a RAM chunk into a 2 MiB frame and map it at guest-physical chunk `gpa_chunk`.
    fn ram_map(&mut self, slot: Slot, gpa_chunk: u32, chunk: Chunk) -> Result<(), BackendError>;

    /// The chunk mapped at `gpa_chunk`, if any.
    fn ram_lookup(&self, slot: Slot, gpa_chunk: u32) -> Option<Chunk>;

    // ---- Gap 5.1, the lazy restore (`docs/SNAP_CELL_51.md` §2.2). The manager owns every mapping,
    // the VMM owns the contents: RAM a lazily restored VM's VMM asks for is *deferred* — a frame the
    // VMM can write (it fills it from the snapshot window), which the guest does not see until the
    // VMM says the chunk is filled ([`crate::Manager::vmm_mem_populate`]). A backend that answers
    // `true` to [`Backend::ram_lazy`] implements the three below.

    /// Does a `RESTORE{lazy}` into this VM defer its RAM (its VMM image loads RAM on first touch and
    /// calls `MEM_POPULATE`)? The default: no — the VMM loads everything before the guest runs.
    fn ram_lazy(&self, _slot: Slot) -> bool {
        false
    }

    /// [`Backend::ram_map`] without the guest's half: the chunk becomes a frame mapped into the VMM
    /// only. [`Backend::ram_lookup`] finds it like any other chunk of the VM.
    fn ram_map_deferred(&mut self, _slot: Slot, _gpa_chunk: u32, _chunk: Chunk) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// Is the chunk at `gpa_chunk` deferred (backed, not in the guest's page tables)?
    fn ram_deferred(&self, _slot: Slot, _gpa_chunk: u32) -> bool {
        false
    }

    /// Map the deferred chunk at `gpa_chunk` into the guest's page tables, writable. It is not
    /// deferred any more: a second call for the same chunk is an error and maps nothing.
    fn ram_populate(&mut self, _slot: Slot, _gpa_chunk: u32) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    // ---- F1, the fork of a running VM (`docs/F1_FORK_DESIGN.md`). A backend that answers `true` to
    // [`Backend::fork_supported`] implements all of the below. Every one of them either does all it
    // says or, on `Err`, leaves the mappings as they were. A chunk shared by several VMs is mapped
    // read-only in every one of them (NPT/EPT and the VMM's own mapping) and is revoked only after
    // the last of them has let go of it ([`Backend::ram_unshare`]).

    /// Can this backend fork VMs? The default: no (`FORK` is answered `NOT_IMPLEMENTED`).
    fn fork_supported(&self) -> bool {
        false
    }

    /// The first backed guest-physical chunk at or after `from`, with its chunk (the walk over a
    /// VM's RAM for a fork and for the reclaim of shared chunks).
    fn ram_next(&self, _slot: Slot, _from: u32) -> Option<(u32, Chunk)> {
        None
    }

    /// Take write access to the RAM chunk at `gpa_chunk` away from the VM (the `WRITE_PROTECT` flag
    /// of `DIRTY_LOG`, kernel-patches/svm/0015; the VMM's mapping read-only too).
    fn ram_write_protect(&mut self, _slot: Slot, _gpa_chunk: u32) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// Map shared chunk `chunk` read-only at `gpa_chunk` of the VM (a copy of the source's frame
    /// capability, `CNode_Copy`, then `Map` with read rights).
    fn ram_share(&mut self, _slot: Slot, _gpa_chunk: u32, _chunk: Chunk) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// The VM lets go of the shared chunk at `gpa_chunk`: unmap it and delete its copy of the frame
    /// capability (DESTROY, `MEM_RELEASE`).
    fn ram_unshare(&mut self, _slot: Slot, _gpa_chunk: u32) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// Copy on write: retype `new` into a frame, copy the 2 MiB of shared chunk `old` into it, and map
    /// it writable at `gpa_chunk` in place of `old` (whose copy of the capability is deleted).
    fn ram_cow(&mut self, _slot: Slot, _gpa_chunk: u32, _old: Chunk, _new: Chunk) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// The VM is the last holder of the shared chunk at `gpa_chunk`: give it write access again
    /// (remap with the rights of its capability), no copy.
    fn ram_make_writable(&mut self, _slot: Slot, _gpa_chunk: u32) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// Hand the paused source's vCPU and device state to the child, built stopped from its own
    /// arena (the S1 snapshot format, in memory; `CLONE_IDENTITY.md` for the new MAC and IPv4).
    fn vm_fork_state(&mut self, _src: Slot, _child: Slot, _spec: &VmSpec) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// Gap 5.1 step 5: where the vCPU and device state of a VM is its VMM's (a cell), `FORK` is done
    /// through a state-only snapshot window of this many chunks instead of
    /// [`Backend::vm_fork_state`]: the source's VMM saves its state ([`VmmCmd::ForkSave`]), then the
    /// RAM is shared and the child's VMM starts from the window ([`VmmCmd::ForkRestore`]). `None`
    /// (the default): `vm_fork_state`, at once. `Some(0)`: not this VM (`FORK` is `NOT_IMPLEMENTED`).
    fn fork_window_chunks(&self, _src: Slot) -> Option<u32> {
        None
    }

    /// Gap 5.1 step 5 (`docs/CLONE_IDENTITY.md` §6.4): after [`VmmCmd::ForkRestore`] the child's
    /// VMM gives its guest agent the child's addresses (MAC if non-zero, IPv4 if non-zero) and
    /// reports the end ([`crate::VmmReport::IdentityDone`], once). The default: no — the child
    /// keeps the source's addresses inside the guest and no report comes.
    fn fork_identity(&self, _child: Slot) -> bool {
        false
    }

    /// `Revoke` the chunk: every object and mapping derived from it is gone. Must accept a chunk
    /// that was granted, mapped, or never successfully used. After `Ok` the manager may give the
    /// chunk to anyone; after `Err` it never will.
    fn chunk_revoke(&mut self, slot: Slot, chunk: Chunk) -> Result<(), BackendError>;

    /// The last chunk of the VM has been revoked: drop the per-slot bookkeeping.
    fn vm_forget(&mut self, slot: Slot);

    /// Notify the VM's VMM cell (a notification plus a word in its config page; never blocks).
    fn vmm_command(&mut self, slot: Slot, cmd: VmmCmd) -> Result<(), BackendError>;

    /// CPU time consumed by all vCPUs of the VM (`SchedContext_Consumed`), microseconds.
    fn cpu_consumed_us(&mut self, slot: Slot) -> u64;

    /// Ring the service VM's doorbell: events are waiting (`seL4_Signal`, never blocks).
    fn signal_events(&mut self);

    /// R3 of gap 2.3: is ring window `ring` still held by the service VM (a backend of an earlier VM
    /// has its device open)? A held window is not given to a new VM (`E_RING_BUSY`), even when no
    /// VM has it any more. The default: no service VM, nothing held.
    fn ring_held(&self, _ring: u32) -> bool {
        false
    }

    // ---- PCI devices (uno-ctl 1.1). A VM's device is attached by `vm_create` (an IOMMU domain for
    // the device over the VM's RAM, its BAR in the guest, its configuration space through the VMM
    // interface), silenced by `vm_kill` (interrupt handlers deleted, the IOMMU domain removed so any
    // DMA is refused, bus mastering off) and given back by `vm_forget`. The manager guarantees a
    // device belongs to at most one VM slot from `CREATE` until `vm_forget`.

    /// Can `bdf` be given to a VM on this node? The default: no devices at all.
    fn dev_assignable(&self, _bdf: u16) -> bool {
        false
    }

    /// The next unread record of the IOMMU's event log, if any. Called from [`crate::Manager::tick`].
    fn iommu_event(&mut self) -> Option<IommuEvent> {
        None
    }

    // ---- C5.1 snapshot windows (docs/C5_CELL_SNAPSHOT_DESIGN.md §2.1). A snapshot lives in pool
    // chunks the manager owns (the "window"), counted to no VM slot but committed like VM memory.
    // The manager allocates them, the backend turns each into a 2 MiB frame and maps the window
    // into a VMM cell only for one SAVE (writable) or one RESTORE (read-only); the chunks go back
    // through [`Backend::chunk_revoke`] like any other.

    /// Chunks of the snapshot window a `SNAPSHOT` of this VM (or a `RESTORE` into it) needs. The
    /// default `Some(0)`: no window, the backend keeps snapshots its own way (the mocks of the model
    /// tests). `None`: this VM's VMM cannot take or restore snapshots (`NOT_IMPLEMENTED`).
    fn snap_window_chunks(&self, _slot: Slot) -> Option<u32> {
        Some(0)
    }

    /// A newly allocated window chunk: make it a frame (once, before it is mapped anywhere).
    fn snap_chunk_init(&mut self, _chunk: Chunk) -> Result<(), BackendError> {
        Ok(())
    }

    /// Map window chunk `chunk` as the `index`-th 2 MiB of the window into the VM's VMM cell.
    /// The window in the cell is `index` 0.. in ascending order; it is unmapped before it is mapped
    /// into another cell.
    /// `handle`: the snapshot's (the backend may log it; on the M1 stand a tagged handle makes the
    /// seL4 backend damage one byte of the window before a RESTORE, the negative test).
    fn snap_window_map(
        &mut self,
        _slot: Slot,
        _index: u32,
        _chunk: Chunk,
        _write: bool,
        _handle: u64,
    ) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// Unmap a window chunk from whatever cell it is mapped into (no-op if it is not mapped).
    fn snap_window_unmap(&mut self, _chunk: Chunk) -> Result<(), BackendError> {
        Ok(())
    }

    // ---- R5 of gap 2.3: snapshot files in the service VM. Slot `w` of the service VM (one per
    // window, `w` < `MAX_SNAPS`) is where window `w` goes into its guest: after a `SNAPSHOT`
    // (read-only, the backend writes the pair's file) or for a `RESTORE` that has no window in
    // memory (writable, the backend fills it from the file). The service VM answers
    // [`crate::Manager::snap_file_done`].

    /// Does a service VM take snapshot files? The default: no (snapshots stay in memory).
    fn snap_svm(&self) -> bool {
        false
    }

    /// Is the service VM's slot `w` still held by its guest (a backend of an earlier operation has
    /// its device open)? A held slot gets no window (`E_RING_BUSY` when every free one is held).
    fn snap_svm_held(&self, _w: u32) -> bool {
        false
    }

    /// Map window chunk `chunk` as the `index`-th 2 MiB of slot `w` in the service VM's guest
    /// (`write`: writable). The slot is empty before (`snap_svm_unmap` of every index).
    fn snap_svm_map(&mut self, _w: u32, _index: u32, _chunk: Chunk, _write: bool) -> Result<(), BackendError> {
        Err(BackendError(0))
    }

    /// Take the `index`-th chunk of slot `w` out of the service VM's guest. Idempotent.
    fn snap_svm_unmap(&mut self, _w: u32, _index: u32, _chunk: Chunk) {}

    /// Write the header of slot `w` (`None`: the slot is empty). Before the mappings go, after
    /// they came.
    fn snap_svm_board(&mut self, _w: u32, _board: Option<SnapBoard>) {}
}
