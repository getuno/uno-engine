// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Message types, the request parser, the response serialiser, and their client-side mirrors.
//!
//! Layouts are the tables of `docs/UNO_CTL.md` §3–§5. Every field is read by the cursor in layout
//! order, so the code below *is* the layout: the offset in each comment is where the cursor stands.

use crate::wire::{Rd, Short, Wr};

// ---------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------

/// Size of a request, bytes. Fixed for the life of major version 1. The command occupies the
/// first [`REQ_CMD_SIZE`] bytes; the rest is the reserved authentication area.
pub const REQ_SIZE: usize = 256;
/// The part of a request that commands may use: header and payload. Bytes from here to
/// `REQ_SIZE` are reserved for a signature of the command (stage T1: commands signed by the
/// console) and must be zero in version 1.0.
pub const REQ_CMD_SIZE: usize = 128;
/// Size of a response, bytes. Fixed for the life of major version 1.
pub const RSP_SIZE: usize = 256;
/// Size of the request header and of the response header, bytes.
pub const HDR_SIZE: usize = 32;
/// Request magic: the bytes `U C T L`.
pub const REQ_MAGIC: u32 = u32::from_le_bytes(*b"UCTL");
/// Response magic: the bytes `U C T R`.
pub const RSP_MAGIC: u32 = u32::from_le_bytes(*b"UCTR");
/// Protocol major version. A request with another major is refused with [`Status::Version`].
pub const VERSION_MAJOR: u16 = 1;
/// Protocol minor version. Minor versions only add things (see the specification, §9).
/// 1.1: `SET_VCPUS` and `SET_MEM_MAX` work; `HELLO.features`; events `VCPUS_DONE`, `MEM_DONE`;
/// `STATS` of a VM gains `vcpu_target` and `mem_target_bytes` in its former reserve.
/// 1.2 (uno-vmm P2): `CREATE.pci_dev` (a PCI device for the VM), status `DEVICE_BUSY`, event
/// `IOMMU_FAULT`, `STATS`: `pci_dev`, `iommu_faults` of a VM and `iommu_events` of the node,
/// `HELLO.features` bit 2.
/// 1.3 (B4): `POWER` (ask the guest to shut down, event `POWER_DONE`), `SET_GUEST_ADDR` (arm the
/// VMM's frame filter after a wake from a golden snapshot), `CREATE.console_ring` and
/// `CREATE.cpu_profile` in the former reserve, stop reasons `CPU_PROFILE` and `POWER_FORCED`
/// (with `STATS.stop_arg`: why a CPU profile was refused), `HELLO.features` bits 3–6.
/// 1.4 (I1, `docs/CLONE_IDENTITY.md`): `RESTORE` flag `FRESH_IDENTITY` with `guest_mac` and
/// `identity_mask` in the former reserve (a clone gets a new MAC, machine-id, DHCP identity, SSH
/// host keys on request; by default it is an exact copy), event `IDENTITY_DONE`, `STATS` fields
/// 192–203, `HELLO.features` bit 7.
/// 1.5 (snapshot tail, `docs/UNO_CTL.md` §5.4): command `SNAPSHOT_DROP` (frees a snapshot the
/// manager holds in memory, e.g. one whose file could not be written), `HELLO.features` bit 8, and
/// `SNAPSHOT_DONE` code 2 (the disk backend did not drain in time; the snapshot was not taken).
/// 1.6 (guest clock, `docs/GUEST_TIME.md`): `CREATE.wall_clock_ns` in the former reserve (the
/// client's real time; the VMM's RTC shows the guest that time plus what passed since, also after a
/// `RESTORE` into that VM), `HELLO.features` bit 9.
pub const VERSION_MINOR: u16 = 6;

/// `HELLO.features`: `SET_VCPUS` is implemented on this node.
pub const FEATURE_SET_VCPUS: u64 = 1 << 0;
/// `HELLO.features`: `SET_MEM_MAX` is implemented on this node.
pub const FEATURE_SET_MEM_MAX: u64 = 1 << 1;
/// `HELLO.features` (1.2): the manager can give PCI devices to VMs (`CREATE.pci_dev`).
pub const FEATURE_PCI_PASSTHROUGH: u64 = 1 << 2;
/// `HELLO.features` (1.3): `POWER` reaches the guest (the VMM has an ACPI power button or a
/// keyboard controller for Ctrl+Alt+Del).
pub const FEATURE_POWER: u64 = 1 << 3;
/// `HELLO.features` (1.3): the VMM filters the guest's frames by MAC/IPv4 and `SET_GUEST_ADDR` works.
pub const FEATURE_GUEST_ADDR: u64 = 1 << 4;
/// `HELLO.features` (1.3): `CREATE.console_ring` is honoured (the VMM writes the guest's console there).
pub const FEATURE_CONSOLE_RING: u64 = 1 << 5;
/// `HELLO.features` (1.3): `CREATE.cpu_profile` is honoured (the VMM shows the guest that CPU profile).
pub const FEATURE_CPU_PROFILE: u64 = 1 << 6;
/// `HELLO.features` (1.4): `RESTORE{FRESH_IDENTITY}` is honoured (the VMM gives the clone's NIC the
/// new MAC and hands the identity mask to the guest agent; `IDENTITY_DONE` follows).
pub const FEATURE_FRESH_IDENTITY: u64 = 1 << 7;
/// `HELLO.features` (1.5): `SNAPSHOT_DROP` is implemented on this node.
pub const FEATURE_SNAPSHOT_DROP: u64 = 1 << 8;
/// `HELLO.features` (1.6): `CREATE.wall_clock_ns` is honoured (the VMM's RTC gives the guest real time).
pub const FEATURE_WALL_CLOCK: u64 = 1 << 9;
/// Every feature bit defined in this version.
pub const FEATURES_KNOWN: u64 = FEATURE_SET_VCPUS
    | FEATURE_SET_MEM_MAX
    | FEATURE_PCI_PASSTHROUGH
    | FEATURE_POWER
    | FEATURE_GUEST_ADDR
    | FEATURE_CONSOLE_RING
    | FEATURE_CPU_PROFILE
    | FEATURE_FRESH_IDENTITY
    | FEATURE_SNAPSHOT_DROP
    | FEATURE_WALL_CLOCK;

/// `SNAPSHOT_DONE.code`: the snapshot was written.
pub const SNAPSHOT_DONE_OK: u16 = 0;
/// `SNAPSHOT_DONE.code`: the snapshot failed (no memory, the VMM could not write it).
pub const SNAPSHOT_DONE_FAILED: u16 = 1;
/// `SNAPSHOT_DONE.code` (1.5): the snapshot failed because the disk backend did not finish the
/// requests in flight within the drain deadline; the VM continues as `SNAPSHOT` asked. Also the
/// `STATS.last_op_arg` of such a failed `SNAPSHOT`.
pub const SNAPSHOT_DONE_DRAIN_TIMEOUT: u16 = 2;

/// The unit of guest memory: 2 MiB. Every memory size on the wire is a multiple of it.
pub const CHUNK_BYTES: u64 = 2 * 1024 * 1024;
/// Upper bound of any memory size on the wire (1 TiB). Keeps chunk counts well inside `u32`.
pub const MEM_LIMIT_BYTES: u64 = 1 << 40;
/// Upper bound of `vcpu_possible` (seL4 x86 supports at most 64 cores).
pub const MAX_VCPUS: u16 = 64;
/// "No ring" in a ring-window field.
pub const RING_NONE: u32 = u32::MAX;
/// Shortest scheduling period, microseconds.
pub const PERIOD_MIN_US: u32 = 1_000;
/// Longest scheduling period, microseconds.
pub const PERIOD_MAX_US: u32 = 1_000_000;
/// Smallest per-vCPU budget, microseconds.
pub const BUDGET_MIN_US: u32 = 100;
/// Entries in one `LIST` response.
pub const LIST_MAX: usize = 9;
/// Records in one `EVENT` response.
pub const EVENT_MAX: usize = 6;
/// `CREATE.pci_dev`: a PCI device is given to the VM (bits 15:0 = bus/device/function).
pub const PCI_DEV_PRESENT: u32 = 1 << 31;
/// `CREATE.console_ring` (1.3): the VM has a console ring (bits 30:0 = ring window). 0 = no console.
pub const CONSOLE_RING_PRESENT: u32 = 1 << 31;
/// `POWER.grace_ms` upper bound: ten minutes.
pub const POWER_GRACE_MAX_MS: u32 = 600_000;

/// `SNAPSHOT` flag: resume the VM when the snapshot is written.
pub const SNAPSHOT_F_RESUME_AFTER: u16 = 1 << 0;
/// `SNAPSHOT` flag: write only the pages changed since `parent_handle`.
pub const SNAPSHOT_F_INCREMENTAL: u16 = 1 << 1;
/// `RESTORE` flag: lazy restore (state and working set first, the rest on demand).
pub const RESTORE_F_LAZY: u16 = 1 << 0;
/// `RESTORE` flag (1.4): the clone gets a new identity — what exactly is in `Restore::identity_mask`
/// (`IDENTITY_*`), the new MAC in `Restore::guest_mac`. Without the flag the clone is an exact copy
/// and both fields must be zero.
pub const RESTORE_F_FRESH_IDENTITY: u16 = 1 << 1;
/// Every `RESTORE` flag defined in this version.
pub const RESTORE_FLAGS_KNOWN: u16 = RESTORE_F_LAZY | RESTORE_F_FRESH_IDENTITY;

/// `identity_mask` (1.4): the guest's NIC gets `Restore::guest_mac` (the VMM changes the device's
/// MAC, the guest agent applies it to the interface). Set if and only if `guest_mac` is non-zero.
pub const IDENTITY_MAC: u32 = 1 << 0;
/// `identity_mask` (1.4): the guest agent generates a new `/etc/machine-id`.
pub const IDENTITY_MACHINE_ID: u32 = 1 << 1;
/// `identity_mask` (1.4): the guest agent drops DHCP leases and client identifiers and asks again.
pub const IDENTITY_DHCP: u32 = 1 << 2;
/// `identity_mask` (1.4): the guest agent generates new SSH host keys.
pub const IDENTITY_SSH_HOST_KEYS: u32 = 1 << 3;
/// Every `identity_mask` bit defined in this version.
pub const IDENTITY_MASK_KNOWN: u32 = IDENTITY_MAC | IDENTITY_MACHINE_ID | IDENTITY_DHCP | IDENTITY_SSH_HOST_KEYS;
/// `FORK` flag (reserved command): leave the child paused.
pub const FORK_F_CHILD_PAUSED: u16 = 1 << 0;
/// Response flag: more entries or events are available, ask again.
pub const RSP_F_MORE: u16 = 1 << 0;

/// `STATS` response scope tag: one VM.
pub const STATS_SCOPE_VM: u32 = 1;
/// `STATS` response scope tag: the node.
pub const STATS_SCOPE_NODE: u32 = 2;

/// `last_op_status`: no asynchronous operation has been started.
pub const OP_NONE: u32 = 0;
/// `last_op_status`: the operation is in progress.
pub const OP_IN_PROGRESS: u32 = 1;
/// `last_op_status`: the operation finished successfully.
pub const OP_DONE: u32 = 2;
/// `last_op_status`: the operation failed.
pub const OP_FAILED: u32 = 3;

macro_rules! wire_enum {
    ($(#[$m:meta])* $vis:vis enum $name:ident : $repr:ident {
        $($(#[$vm:meta])* $var:ident = $val:expr,)+
    }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr($repr)]
        $vis enum $name { $($(#[$vm])* $var = $val,)+ }

        impl $name {
            /// Every defined value.
            pub const ALL: &'static [$name] = &[$($name::$var,)+];

            /// The value with this wire encoding, if it is defined.
            pub const fn from_wire(v: $repr) -> Option<Self> {
                $(if v == $val { return Some($name::$var); })+
                None
            }

            /// The wire encoding.
            pub const fn wire(self) -> $repr {
                self as $repr
            }
        }
    };
}

wire_enum! {
    /// Command numbers. `Fork` and `DirtyLog` are reserved: their number and layout are frozen
    /// and the parser validates them, but the manager answers `NotImplemented`. `SetVcpus` and
    /// `SetMemMax` were reserved in 1.0 and work since 1.1 where `HELLO.features` says so.
    pub enum Opcode: u16 {
        Hello = 0x01,
        Create = 0x10,
        Destroy = 0x11,
        Pause = 0x12,
        Resume = 0x13,
        /// 1.3: ask the guest to shut down (where `HELLO.features` has `FEATURE_POWER`).
        Power = 0x14,
        Snapshot = 0x20,
        Restore = 0x21,
        Fork = 0x22,
        DirtyLog = 0x23,
        /// 1.5: free a snapshot held in the manager's memory (where `FEATURE_SNAPSHOT_DROP`).
        SnapshotDrop = 0x24,
        SetBudget = 0x30,
        BalloonTarget = 0x31,
        SetVcpus = 0x32,
        SetMemMax = 0x33,
        /// 1.3: the guest's MAC/IPv4 for the VMM's frame filter (where `FEATURE_GUEST_ADDR`).
        SetGuestAddr = 0x34,
        Stats = 0x40,
        List = 0x41,
        Event = 0x42,
    }
}

wire_enum! {
    /// Response status.
    pub enum Status: u16 {
        Ok = 0,
        /// The request does not start with the magic.
        BadMagic = 1,
        /// Major version mismatch; `detail` = `major << 16 | minor` of the manager.
        Version = 2,
        /// Unknown command number.
        UnknownCmd = 3,
        /// A reserved command: known layout, not implemented in this version.
        NotImplemented = 4,
        /// The request is not exactly `REQ_SIZE` bytes long (cannot happen on the shared page).
        BadLength = 5,
        /// A reserved byte or an unknown flag is not zero; `detail` = field.
        ReservedNonZero = 6,
        /// A field is out of range; `detail` = field.
        InvalidArg = 7,
        /// No VM with this id.
        NoSuchVm = 8,
        /// `CREATE`: a VM with this id already exists.
        Exists = 9,
        /// The incarnation in the request is not the current one.
        Stale = 10,
        /// The command is not allowed in the VM's current state; `detail` = state.
        BadState = 11,
        /// The VM table is full.
        NoSlots = 12,
        /// The memory pool cannot supply the chunks needed right now.
        NoMemory = 13,
        /// The sum of memory ceilings would exceed the node's commit limit.
        Overcommit = 14,
        /// A ring window is already in use; `detail` = field.
        RingBusy = 15,
        /// Too many requests; `detail` = microseconds until the next one is accepted.
        RateLimited = 16,
        /// The kernel-object backend refused; `detail` = its code. The VM is stopped or gone.
        Backend = 17,
        /// An asynchronous operation on this VM is still in progress.
        Busy = 18,
        /// No core has room for the requested CPU budget.
        NoCpu = 19,
        /// `CREATE` (1.2): the PCI device is given to another VM, or still being taken back from one.
        DeviceBusy = 20,
    }
}

wire_enum! {
    /// Field numbers used in `detail` of `InvalidArg`, `ReservedNonZero` and `RingBusy`.
    pub enum Field: u32 {
        None = 0,
        Length = 1,
        Flags = 2,
        VmId = 3,
        Incarnation = 4,
        Reserved = 5,
        Tenant = 6,
        MemMax = 7,
        MemPossible = 8,
        CpuQuota = 9,
        CpuPeriod = 10,
        VcpuOnline = 11,
        VcpuPossible = 12,
        BootMode = 13,
        DiskRing = 14,
        NetRing = 15,
        Disk2Ring = 16,
        BootArg = 17,
        SnapshotHandle = 18,
        ParentHandle = 19,
        BalloonTarget = 20,
        Cursor = 21,
        ChildId = 22,
        DirtyOp = 23,
        PciDev = 24,
        /// 1.3
        ConsoleRing = 25,
        CpuProfile = 26,
        PowerAction = 27,
        PowerGrace = 28,
        GuestMac = 29,
        GuestIp4 = 30,
        /// 1.4
        IdentityMask = 31,
        /// 1.6
        WallClock = 32,
    }
}

wire_enum! {
    /// `POWER` (1.3): how the guest is asked to shut down.
    pub enum PowerAction: u8 {
        /// ACPI power button (an SCI with `PWRBTN_STS`): the guest powers off (systemd/acpid).
        AcpiButton = 1,
        /// Ctrl+Alt+Del on the keyboard controller: a Linux guest without ACPI reboots by default
        /// (`reboot=k`), which is what Firecracker's `SendCtrlAltDel` relies on.
        CtrlAltDel = 2,
    }
}

wire_enum! {
    /// How a VM created by `CREATE` gets its first state.
    pub enum BootMode: u8 {
        /// Cold boot: the VMM loads the kernel named by `boot_arg`; started by `RESUME`.
        Boot = 1,
        /// The VM waits for `RESTORE`.
        Snapshot = 2,
    }
}

wire_enum! {
    /// VM state as seen by the service VM.
    pub enum VmState: u8 {
        /// Created, never ran.
        Created = 1,
        /// `RESTORE` accepted, the VMM is loading the state.
        Restoring = 2,
        Running = 3,
        Paused = 4,
        /// `SNAPSHOT` accepted, the VMM is writing it.
        Snapshotting = 5,
        /// Stopped for good (see [`StopReason`]); only `DESTROY`, `STATS`, `LIST` apply.
        Stopped = 6,
    }
}

wire_enum! {
    /// Why a VM is in [`VmState::Stopped`].
    pub enum StopReason: u8 {
        None = 0,
        GuestPoweroff = 1,
        GuestReboot = 2,
        /// The VM's VMM cell faulted.
        VmmFault = 3,
        /// The VM's VMM flooded the manager and was cut off.
        Flood = 4,
        /// A kernel-object operation on the VM failed.
        Backend = 5,
        /// The VMM could not restore the snapshot.
        RestoreFailed = 6,
        /// (1.3) The VMM refused to run the guest on this host's CPU: the CPU profile of the snapshot
        /// (`RESTORE`) or of the VM (cold boot) is not covered by the host. `STATS.stop_arg` and the
        /// `arg` of `VM_CRASHED` say why (`CPU_REFUSED_*`). The node-agent cold-boots instead.
        CpuProfile = 7,
        /// (1.3) `POWER` with a grace period: the guest did not stop in time and the manager stopped it.
        PowerForced = 8,
    }
}

/// `STATS.stop_arg` and `VM_CRASHED.arg` with [`StopReason::CpuProfile`] (1.3): why the CPU
/// profile was refused. Bits 63:56 are the class (`CPU_REFUSED_*`), bits 55:0 its detail.
pub const fn cpu_refused_class(arg: u64) -> u8 {
    (arg >> 56) as u8
}

/// The CPU profile named by `CREATE.cpu_profile` (or by the snapshot) is not known on this node.
pub const CPU_REFUSED_UNKNOWN: u8 = 1;
/// The snapshot's profile hash does not match the profile of that name and version on this node.
pub const CPU_REFUSED_HASH: u8 = 2;
/// The snapshot was taken under another profile than the one this VM was created with.
pub const CPU_REFUSED_NOT_THIS_VM: u8 = 3;
/// The CPU vendor differs (an Intel snapshot on AMD or the other way round).
pub const CPU_REFUSED_VENDOR: u8 = 4;
/// The host lacks a CPUID bit the profile shows the guest: detail = [`cpu_refused_cpuid`].
pub const CPU_REFUSED_CPUID: u8 = 5;
/// The XSAVE area of the host is smaller than the profile's: bits 47:24 host, 23:0 profile, bytes.
pub const CPU_REFUSED_XSAVE_SIZE: u8 = 6;
/// The XSAVE layout (offset of a component) differs: bits 7:0 = component number.
pub const CPU_REFUSED_XSAVE_LAYOUT: u8 = 7;
/// The host has fewer physical address bits than the profile: bits 15:8 host, 7:0 profile.
pub const CPU_REFUSED_ADDR_BITS: u8 = 8;
/// The TSC frequency differs and the kernel cannot scale the guest's TSC: [`cpu_refused_tsc`].
pub const CPU_REFUSED_TSC_NO_SCALING: u8 = 9;
/// The TSC ratio needed is out of the hardware's range: [`cpu_refused_tsc`].
pub const CPU_REFUSED_TSC_RATIO: u8 = 10;

/// A refusal of class `class` with `detail` (the low 56 bits).
pub const fn cpu_refused(class: u8, detail: u64) -> u64 {
    ((class as u64) << 56) | (detail & 0x00FF_FFFF_FFFF_FFFF)
}

/// [`CPU_REFUSED_CPUID`]: leaf in bits 55:24, subleaf (low 8 bits) in 23:16, register (0 EAX, 1 EBX,
/// 2 ECX, 3 EDX) in 15:8, bit number in 7:0.
pub const fn cpu_refused_cpuid(leaf: u32, subleaf: u8, reg: u8, bit: u8) -> u64 {
    cpu_refused(
        CPU_REFUSED_CPUID,
        ((leaf as u64) << 24) | ((subleaf as u64) << 16) | ((reg as u64) << 8) | bit as u64,
    )
}

/// [`CPU_REFUSED_TSC_NO_SCALING`], [`CPU_REFUSED_TSC_RATIO`]: host TSC kHz in bits 55:28, the
/// snapshot's in 27:0 (each saturates at 2^28 - 1 kHz).
pub const fn cpu_refused_tsc(class: u8, host_khz: u32, snap_khz: u32) -> u64 {
    const MAX: u64 = (1 << 28) - 1;
    let h = if (host_khz as u64) > MAX { MAX } else { host_khz as u64 };
    let s = if (snap_khz as u64) > MAX { MAX } else { snap_khz as u64 };
    cpu_refused(class, (h << 28) | s)
}

wire_enum! {
    /// Event kinds.
    pub enum EventKind: u16 {
        /// The VM stopped abnormally; `code` = [`StopReason`].
        VmCrashed = 1,
        /// The guest powered off or asked for a reboot; `code` = [`StopReason`].
        GuestShutdown = 2,
        /// A vCPU ran out of budget in a period; `count` = how many times since the last report.
        BudgetExhausted = 3,
        /// The memory pool is low (`code` 1) or a request could not be served (`code` 2);
        /// `arg` = free bytes; `vm_id` = 0.
        PoolLow = 4,
        /// `SNAPSHOT` finished; `code` 0 = written, 1 = failed, 2 (1.5) = failed because the disk
        /// backend did not finish its requests in time ([`SNAPSHOT_DONE_DRAIN_TIMEOUT`]);
        /// `arg` = pages written.
        SnapshotDone = 5,
        /// `RESTORE`: the VM is ready to run (or already running).
        RestoreReady = 6,
        /// `RESTORE{lazy}`: every page is loaded, the snapshot is no longer a page source.
        RestoreComplete = 7,
        /// `SET_VCPUS` is complete (1.1): the vCPUs above the target are stopped and have lost their
        /// budget, the ones below it are allowed; `arg` = vCPUs online now.
        VcpusDone = 8,
        /// `SET_MEM_MAX` is over (1.1): the RAM ceiling equals the target; `arg` = ceiling, bytes.
        /// `code` ([`MEM_DONE_OK`], [`MEM_DONE_STALLED`], [`MEM_DONE_NO_MEMORY`]): whether the target
        /// was reached or the change was given up where it stood (the ceiling and target are then
        /// what the VM holds, `arg`).
        MemDone = 9,
        /// (1.2) The IOMMU refused a DMA or interrupt of the VM's PCI device; `code` = event type of the
        /// IOMMU log, `count` = how many since the last report, `arg` = `bdf << 48 | address` (low 48 bits).
        IommuFault = 10,
        /// (1.3) A `POWER` is over. `code` = the stop reason the VM ended with (1 powered off,
        /// 2 rebooted, 8 the grace ran out and the manager stopped it, any other: stopped for another
        /// reason meanwhile) or 0 ([`POWER_DONE_UNDELIVERED`]): the VMM could not deliver it and the
        /// VM runs on. `arg` = milliseconds since the `POWER`.
        PowerDone = 11,
        /// (1.4) The identity change asked for by `RESTORE{FRESH_IDENTITY}` is over. `code`:
        /// [`IDENTITY_DONE_APPLIED`], [`IDENTITY_DONE_NO_AGENT`] or [`IDENTITY_DONE_UNSUPPORTED`];
        /// `arg` = the `IDENTITY_*` bits actually applied.
        IdentityDone = 12,
    }
}

/// `IdentityDone.code`: everything in `identity_mask` was applied.
pub const IDENTITY_DONE_APPLIED: u16 = 0;
/// `IdentityDone.code`: the guest agent did not answer (no agent, no vsock, or it ran out of time):
/// only what the VMM does itself (the device's MAC) was applied — see `arg`.
pub const IDENTITY_DONE_NO_AGENT: u16 = 1;
/// `IdentityDone.code`: the guest agent answered but could not apply everything (an agent that does
/// not know identity requests, a tool missing in the image) — `arg` says what was applied.
pub const IDENTITY_DONE_UNSUPPORTED: u16 = 2;

/// `PowerDone.code`: the VMM could not deliver the request (no ACPI in the guest, no keyboard
/// controller); the VM runs on and nothing else is pending.
pub const POWER_DONE_UNDELIVERED: u16 = 0;

/// `PoolLow.code`: free memory fell below the low watermark.
pub const POOL_LOW: u16 = 1;
/// `PoolLow.code`: a chunk was needed and the pool had none.
pub const POOL_EXHAUSTED: u16 = 2;

/// `MemDone.code`: the target is reached.
pub const MEM_DONE_OK: u16 = 0;
/// `MemDone.code`: the guest stopped plugging or unplugging memory before the target; the change
/// was given up where it stood (a guest that does not give memory back, or has no driver).
pub const MEM_DONE_STALLED: u16 = 1;
/// `MemDone.code`: on the way up the pool ran out of chunks; the change was given up where it stood.
pub const MEM_DONE_NO_MEMORY: u16 = 2;

wire_enum! {
    /// `DIRTY_LOG` operation (reserved command).
    pub enum DirtyOp: u8 {
        Start = 1,
        Stop = 2,
        FetchAndClear = 3,
    }
}

// ---------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------

/// The request header fields the receiver keeps (magic, major, opcode, flags live elsewhere).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Minor version of the sender. Informational.
    pub ver_minor: u16,
    /// Request number. A request is new if its `seq` differs from the last one answered.
    pub seq: u32,
    /// Target VM; 0 where the command has no target.
    pub vm_id: u64,
    /// Expected incarnation of the target; 0 = any.
    pub incarnation: u64,
}

/// CPU limit of a whole VM, `cpu.max` style: `quota_us` of CPU time per `period_us`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub quota_us: u32,
    pub period_us: u32,
}

impl Budget {
    /// `true` if the period is in range and the quota is not zero.
    pub const fn shape_ok(&self) -> bool {
        self.period_us >= PERIOD_MIN_US && self.period_us <= PERIOD_MAX_US && self.quota_us > 0
    }

    /// Budget of one vCPU when `vcpus` are online: `quota / vcpus` (rounded down — the plan's
    /// "quota / N"). `None` if that is below [`BUDGET_MIN_US`] or above the period (one vCPU
    /// cannot use more than one core), or if the period is out of range.
    pub const fn per_vcpu_us(&self, vcpus: u16) -> Option<u32> {
        if vcpus == 0 || !self.shape_ok() {
            return None;
        }
        let each = self.quota_us / (vcpus as u32);
        if each < BUDGET_MIN_US || each > self.period_us {
            return None;
        }
        Some(each)
    }
}

/// `CREATE` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Create {
    /// Account the VM belongs to. Opaque; never 0.
    pub tenant: u64,
    /// Ceiling of guest RAM now, bytes.
    pub mem_max_bytes: u64,
    /// The largest ceiling `SET_MEM_MAX` may ever set for this VM, bytes.
    pub mem_possible_bytes: u64,
    pub budget: Budget,
    pub vcpu_online: u16,
    pub vcpu_possible: u16,
    pub boot_mode: BootMode,
    /// Ring window of the first disk.
    pub disk_ring: u32,
    /// Ring window of the network device, or [`RING_NONE`].
    pub net_ring: u32,
    /// Ring window of the second disk, or [`RING_NONE`].
    pub disk2_ring: u32,
    /// Opaque boot image name for the VMM (`Boot`); must be 0 for `Snapshot`.
    pub boot_arg: u64,
    /// Guest MAC for the VMM's frame filter. Opaque to the manager. All zero (1.3): the filter is
    /// not armed by MAC until `SET_GUEST_ADDR`.
    pub guest_mac: [u8; 6],
    /// Guest IPv4 address for the VMM's frame filter. Opaque to the manager. All zero (1.3): the
    /// filter is not armed by IPv4 until `SET_GUEST_ADDR`.
    pub guest_ip4: [u8; 4],
    /// (1.2) A PCI device for the VM: 0 none, else [`PCI_DEV_PRESENT`] | bus/device/function.
    pub pci_dev: u32,
    /// (1.3) A console ring: 0 none, else [`CONSOLE_RING_PRESENT`] | ring window.
    pub console_ring: u32,
    /// (1.3) The CPU profile the guest sees (the profile's 64-bit hash, `docs/SNAPSHOT_CPU_PROFILE.md`);
    /// 0 = the node's default.
    pub cpu_profile: u64,
    /// (1.6) The client's real time, nanoseconds since the Unix epoch (UTC), taken right before the
    /// request; 0 = unknown (the VMM's RTC runs as before 1.6).
    pub wall_clock_ns: u64,
}

impl Create {
    /// The console ring window, if the VM has one.
    pub const fn console_window(&self) -> Option<u32> {
        if self.console_ring & CONSOLE_RING_PRESENT != 0 {
            Some(self.console_ring & !CONSOLE_RING_PRESENT)
        } else {
            None
        }
    }
}

/// `SET_GUEST_ADDR` and the address fields of `CREATE`: a MAC the filter may hold. All zero = not
/// filtered by MAC; otherwise a unicast address (bit 0 of the first byte clear).
pub const fn guest_mac_ok(mac: &[u8; 6]) -> bool {
    let [first, ..] = *mac;
    first & 1 == 0
}

/// An IPv4 address the filter may hold: all zero (= not filtered by IPv4), or a unicast address
/// outside 0/8, 127/8 and 224/3 (multicast, reserved, broadcast).
pub const fn guest_ip4_ok(ip: &[u8; 4]) -> bool {
    let [a, b, c, d] = *ip;
    if a == 0 && b == 0 && c == 0 && d == 0 {
        return true;
    }
    a != 0 && a != 127 && a < 224
}

/// `SNAPSHOT` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub resume_after: bool,
    pub incremental: bool,
    /// Opaque name of the snapshot at the ring backend; never 0.
    pub snapshot_handle: u64,
    /// Parent snapshot for `incremental`; 0 otherwise.
    pub parent_handle: u64,
}

/// `RESTORE` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restore {
    pub lazy: bool,
    /// Opaque name of the snapshot at the ring backend; never 0.
    pub snapshot_handle: u64,
    /// (1.4) New MAC of the guest's NIC, zero = keep the snapshot's. Non-zero only with
    /// `FRESH_IDENTITY` and `IDENTITY_MAC` in the mask (and then it must be unicast).
    pub guest_mac: [u8; 6],
    /// (1.4) What the clone gets anew (`IDENTITY_*`); the `FRESH_IDENTITY` flag is set exactly
    /// when this is non-zero. Zero = an exact copy of the snapshot, as in 1.3.
    pub identity_mask: u32,
}

impl Restore {
    /// A plain restore: an exact copy of the snapshot (1.3 semantics).
    pub const fn plain(lazy: bool, snapshot_handle: u64) -> Self {
        Restore { lazy, snapshot_handle, guest_mac: [0; 6], identity_mask: 0 }
    }

    /// Whether the `FRESH_IDENTITY` flag is set.
    pub const fn fresh(&self) -> bool {
        self.identity_mask != 0
    }
}

/// `FORK` payload (reserved command). The header's `vm_id` is the source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fork {
    pub child_paused: bool,
    pub child_id: u64,
    pub disk_ring: u32,
    pub net_ring: u32,
    pub disk2_ring: u32,
    pub guest_mac: [u8; 6],
    pub guest_ip4: [u8; 4],
}

/// `DIRTY_LOG` payload (reserved command).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirtyLog {
    pub op: DirtyOp,
    /// Opaque name of the bitmap at the ring backend (for `FetchAndClear`).
    pub handle: u64,
}

/// A command with its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Hello,
    Create(Create),
    Destroy,
    Pause,
    Resume,
    Snapshot(Snapshot),
    Restore(Restore),
    SetBudget(Budget),
    BalloonTarget { target_bytes: u64 },
    /// VM statistics; with `vm_id` 0 — node statistics.
    Stats,
    List { cursor: u32 },
    Event,
    Fork(Fork),
    DirtyLog(DirtyLog),
    SetVcpus { vcpu_online: u16 },
    SetMemMax { mem_max_bytes: u64 },
    /// 1.3: ask the guest to shut down; `grace_ms` > 0: stop it after that long if it has not.
    Power { action: PowerAction, grace_ms: u32 },
    /// 1.3: the guest's addresses for the VMM's frame filter (zero = not filtered by that address).
    SetGuestAddr { guest_mac: [u8; 6], guest_ip4: [u8; 4] },
    /// 1.5: free the snapshot `snapshot_handle` held in the manager's memory (node-wide: `vm_id` 0).
    SnapshotDrop { snapshot_handle: u64 },
}

impl Command {
    /// The command number.
    pub const fn opcode(&self) -> Opcode {
        match self {
            Command::Hello => Opcode::Hello,
            Command::Create(_) => Opcode::Create,
            Command::Destroy => Opcode::Destroy,
            Command::Pause => Opcode::Pause,
            Command::Resume => Opcode::Resume,
            Command::Snapshot(_) => Opcode::Snapshot,
            Command::Restore(_) => Opcode::Restore,
            Command::SetBudget(_) => Opcode::SetBudget,
            Command::BalloonTarget { .. } => Opcode::BalloonTarget,
            Command::Stats => Opcode::Stats,
            Command::List { .. } => Opcode::List,
            Command::Event => Opcode::Event,
            Command::Fork(_) => Opcode::Fork,
            Command::DirtyLog(_) => Opcode::DirtyLog,
            Command::SetVcpus { .. } => Opcode::SetVcpus,
            Command::SetMemMax { .. } => Opcode::SetMemMax,
            Command::Power { .. } => Opcode::Power,
            Command::SetGuestAddr { .. } => Opcode::SetGuestAddr,
            Command::SnapshotDrop { .. } => Opcode::SnapshotDrop,
        }
    }

    /// The header `flags` this command encodes to.
    pub const fn flags(&self) -> u16 {
        match self {
            Command::Snapshot(s) => {
                (if s.resume_after { SNAPSHOT_F_RESUME_AFTER } else { 0 })
                    | (if s.incremental { SNAPSHOT_F_INCREMENTAL } else { 0 })
            }
            Command::Restore(r) => {
                (if r.lazy { RESTORE_F_LAZY } else { 0 }) | (if r.fresh() { RESTORE_F_FRESH_IDENTITY } else { 0 })
            }
            Command::Fork(f) => {
                if f.child_paused {
                    FORK_F_CHILD_PAUSED
                } else {
                    0
                }
            }
            _ => 0,
        }
    }
}

/// A parsed, validated request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub hdr: Header,
    pub cmd: Command,
}

/// Why a request was refused by the parser, with what is needed to answer it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reject {
    pub status: Status,
    pub detail: u32,
    /// `seq` of the request (0 if the buffer was too short to hold one).
    pub seq: u32,
    /// Raw command number of the request (0 if the buffer was too short).
    pub opcode: u16,
}

/// Internal parse failure: status and the field it is about.
struct Bad(Status, Field);

impl From<Short> for Bad {
    fn from(_: Short) -> Self {
        Bad(Status::BadLength, Field::Length)
    }
}

const fn invalid(field: Field) -> Bad {
    Bad(Status::InvalidArg, field)
}

const fn reserved(field: Field) -> Bad {
    Bad(Status::ReservedNonZero, field)
}

/// A memory size is valid if it is a non-zero multiple of 2 MiB not above 1 TiB.
pub const fn mem_size_ok(bytes: u64) -> bool {
    bytes != 0 && bytes % CHUNK_BYTES == 0 && bytes <= MEM_LIMIT_BYTES
}

/// The `seq` of a request, read from the private copy. Never fails: the offset is fixed.
pub fn peek_seq(raw: &[u8; REQ_SIZE]) -> u32 {
    let mut r = Rd::new(raw);
    let _ = r.u64();
    r.u32().unwrap_or(0)
}

/// The raw command number of a request, read from the private copy.
pub fn peek_opcode(raw: &[u8; REQ_SIZE]) -> u16 {
    let mut r = Rd::new(raw);
    let _ = r.u64();
    let _ = r.u32();
    r.u16().unwrap_or(0)
}

/// Parse and validate one request from a **private** copy of the request slot.
///
/// Accepts exactly `REQ_SIZE` bytes. Never panics and never allocates. A request is accepted
/// only if every byte of it is understood: reserved bytes and unknown flags must be zero, so
/// `parse(x) == Ok(r)` implies `r.encode() == x`.
pub fn parse(raw: &[u8]) -> Result<Request, Reject> {
    let len = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    let too_short = Reject { status: Status::BadLength, detail: len, seq: 0, opcode: 0 };
    let mut r = Rd::new(raw);

    // The frozen prefix: these offsets never change, in any version.
    let magic = r.u32().map_err(|_| too_short)?; //          0
    let ver_major = r.u16().map_err(|_| too_short)?; //      4
    let ver_minor = r.u16().map_err(|_| too_short)?; //      6
    let seq = r.u32().map_err(|_| too_short)?; //            8
    let opcode = r.u16().map_err(|_| too_short)?; //        12
    let flags = r.u16().map_err(|_| too_short)?; //         14
    let vm_id = r.u64().map_err(|_| too_short)?; //         16
    let incarnation = r.u64().map_err(|_| too_short)?; //   24

    let reject = |status: Status, detail: u32| Reject { status, detail, seq, opcode };

    if raw.len() != REQ_SIZE {
        return Err(reject(Status::BadLength, len));
    }
    if magic != REQ_MAGIC {
        return Err(reject(Status::BadMagic, 0));
    }
    if ver_major != VERSION_MAJOR {
        let ours = (u32::from(VERSION_MAJOR) << 16) | u32::from(VERSION_MINOR);
        return Err(reject(Status::Version, ours));
    }
    let Some(op) = Opcode::from_wire(opcode) else {
        return Err(reject(Status::UnknownCmd, 0));
    };

    let hdr = Header { ver_minor, seq, vm_id, incarnation };
    let cmd = match parse_command(op, flags, &hdr, &mut r) {
        Ok(cmd) => cmd,
        Err(Bad(status, field)) => return Err(reject(status, field.wire())),
    };
    // Everything after the last field of the command is reserved: the rest of the command area and
    // the authentication area (128..256).
    if !r.rest_is_zero() {
        return Err(reject(Status::ReservedNonZero, Field::Reserved.wire()));
    }
    Ok(Request { hdr, cmd })
}

/// Header rules shared by the commands that address one VM.
fn vm_target(hdr: &Header) -> Result<(), Bad> {
    if hdr.vm_id == 0 {
        return Err(invalid(Field::VmId));
    }
    Ok(())
}

/// Header rules of the commands that address nothing.
fn no_target(hdr: &Header) -> Result<(), Bad> {
    if hdr.vm_id != 0 {
        return Err(invalid(Field::VmId));
    }
    if hdr.incarnation != 0 {
        return Err(invalid(Field::Incarnation));
    }
    Ok(())
}

fn no_flags(flags: u16) -> Result<(), Bad> {
    if flags != 0 {
        return Err(reserved(Field::Flags));
    }
    Ok(())
}

/// Ring windows of one VM: the first disk is mandatory, the others optional, all distinct.
fn rings_ok(disk: u32, net: u32, disk2: u32) -> Result<(), Bad> {
    if disk == RING_NONE {
        return Err(invalid(Field::DiskRing));
    }
    if net != RING_NONE && net == disk {
        return Err(invalid(Field::NetRing));
    }
    if disk2 != RING_NONE && (disk2 == disk || disk2 == net) {
        return Err(invalid(Field::Disk2Ring));
    }
    Ok(())
}

fn parse_command(op: Opcode, flags: u16, hdr: &Header, r: &mut Rd<'_>) -> Result<Command, Bad> {
    match op {
        Opcode::Hello => {
            no_flags(flags)?;
            no_target(hdr)?;
            Ok(Command::Hello)
        }
        Opcode::Create => parse_create(flags, hdr, r),
        Opcode::Destroy => {
            no_flags(flags)?;
            vm_target(hdr)?;
            Ok(Command::Destroy)
        }
        Opcode::Pause => {
            no_flags(flags)?;
            vm_target(hdr)?;
            Ok(Command::Pause)
        }
        Opcode::Resume => {
            no_flags(flags)?;
            vm_target(hdr)?;
            Ok(Command::Resume)
        }
        Opcode::Snapshot => {
            if flags & !(SNAPSHOT_F_RESUME_AFTER | SNAPSHOT_F_INCREMENTAL) != 0 {
                return Err(reserved(Field::Flags));
            }
            vm_target(hdr)?;
            let snapshot_handle = r.u64()?; //   32
            let parent_handle = r.u64()?; //     40
            let incremental = flags & SNAPSHOT_F_INCREMENTAL != 0;
            if snapshot_handle == 0 {
                return Err(invalid(Field::SnapshotHandle));
            }
            // A parent is given exactly when the snapshot is incremental, and is another snapshot.
            if incremental != (parent_handle != 0) || parent_handle == snapshot_handle {
                return Err(invalid(Field::ParentHandle));
            }
            Ok(Command::Snapshot(Snapshot {
                resume_after: flags & SNAPSHOT_F_RESUME_AFTER != 0,
                incremental,
                snapshot_handle,
                parent_handle,
            }))
        }
        Opcode::Restore => {
            if flags & !RESTORE_FLAGS_KNOWN != 0 {
                return Err(reserved(Field::Flags));
            }
            vm_target(hdr)?;
            let snapshot_handle = r.u64()?; //   32
            if snapshot_handle == 0 {
                return Err(invalid(Field::SnapshotHandle));
            }
            let guest_mac = r.bytes::<6>()?; //  40 (1.4; reserved before)
            if !r.zeros(2)? {
                //                               46
                return Err(reserved(Field::Reserved));
            }
            let identity_mask = r.u32()?; //     48 (1.4; reserved before)
            let fresh = flags & RESTORE_F_FRESH_IDENTITY != 0;
            if !fresh {
                // Without the flag the 1.4 fields are reserve for this request (rule 3).
                if guest_mac != [0; 6] {
                    return Err(reserved(Field::GuestMac));
                }
                if identity_mask != 0 {
                    return Err(reserved(Field::IdentityMask));
                }
            } else {
                if identity_mask & !IDENTITY_MASK_KNOWN != 0 {
                    return Err(reserved(Field::IdentityMask));
                }
                // The flag without anything to change, or the MAC and its mask bit disagreeing, is
                // a contradiction we refuse rather than interpret.
                if identity_mask == 0 || (identity_mask & IDENTITY_MAC != 0) != (guest_mac != [0; 6]) {
                    return Err(invalid(Field::IdentityMask));
                }
                if guest_mac != [0; 6] && !guest_mac_ok(&guest_mac) {
                    return Err(invalid(Field::GuestMac));
                }
            }
            Ok(Command::Restore(Restore {
                lazy: flags & RESTORE_F_LAZY != 0,
                snapshot_handle,
                guest_mac,
                identity_mask,
            }))
        }
        Opcode::SetBudget => {
            no_flags(flags)?;
            vm_target(hdr)?;
            let quota_us = r.u32()?; //          32
            let period_us = r.u32()?; //         36
            if period_us < PERIOD_MIN_US || period_us > PERIOD_MAX_US {
                return Err(invalid(Field::CpuPeriod));
            }
            // The per-vCPU split depends on the VM (how many vCPUs are online): the manager
            // checks it. Here: the quota must be enough for at least one vCPU.
            if quota_us < BUDGET_MIN_US {
                return Err(invalid(Field::CpuQuota));
            }
            Ok(Command::SetBudget(Budget { quota_us, period_us }))
        }
        Opcode::BalloonTarget => {
            no_flags(flags)?;
            vm_target(hdr)?;
            let target_bytes = r.u64()?; //      32
            if !mem_size_ok(target_bytes) {
                return Err(invalid(Field::BalloonTarget));
            }
            Ok(Command::BalloonTarget { target_bytes })
        }
        Opcode::Stats => {
            no_flags(flags)?;
            // vm_id 0 = the node; then there is no incarnation to check.
            if hdr.vm_id == 0 && hdr.incarnation != 0 {
                return Err(invalid(Field::Incarnation));
            }
            Ok(Command::Stats)
        }
        Opcode::List => {
            no_flags(flags)?;
            no_target(hdr)?;
            let cursor = r.u32()?; //            32
            Ok(Command::List { cursor })
        }
        Opcode::Event => {
            no_flags(flags)?;
            no_target(hdr)?;
            Ok(Command::Event)
        }
        Opcode::Fork => {
            if flags & !FORK_F_CHILD_PAUSED != 0 {
                return Err(reserved(Field::Flags));
            }
            vm_target(hdr)?;
            let child_id = r.u64()?; //          32
            let disk_ring = r.u32()?; //         40
            let net_ring = r.u32()?; //          44
            let disk2_ring = r.u32()?; //        48
            if r.u32()? != 0 {
                //                               52
                return Err(reserved(Field::Reserved));
            }
            let guest_mac = r.bytes::<6>()?; //  56
            if !r.zeros(2)? {
                //                               62
                return Err(reserved(Field::Reserved));
            }
            let guest_ip4 = r.bytes::<4>()?; //  64
            if child_id == 0 || child_id == hdr.vm_id {
                return Err(invalid(Field::ChildId));
            }
            rings_ok(disk_ring, net_ring, disk2_ring)?;
            Ok(Command::Fork(Fork {
                child_paused: flags & FORK_F_CHILD_PAUSED != 0,
                child_id,
                disk_ring,
                net_ring,
                disk2_ring,
                guest_mac,
                guest_ip4,
            }))
        }
        Opcode::DirtyLog => {
            no_flags(flags)?;
            vm_target(hdr)?;
            let op_raw = r.u8()?; //             32
            if !r.zeros(7)? {
                //                               33
                return Err(reserved(Field::Reserved));
            }
            let handle = r.u64()?; //            40
            let Some(op) = DirtyOp::from_wire(op_raw) else {
                return Err(invalid(Field::DirtyOp));
            };
            // Only a fetch names a bitmap.
            if matches!(op, DirtyOp::FetchAndClear) != (handle != 0) {
                return Err(invalid(Field::SnapshotHandle));
            }
            Ok(Command::DirtyLog(DirtyLog { op, handle }))
        }
        Opcode::SnapshotDrop => {
            no_flags(flags)?;
            no_target(hdr)?;
            let snapshot_handle = r.u64()?; //   32
            if snapshot_handle == 0 {
                return Err(invalid(Field::SnapshotHandle));
            }
            Ok(Command::SnapshotDrop { snapshot_handle })
        }
        Opcode::SetVcpus => {
            no_flags(flags)?;
            vm_target(hdr)?;
            let vcpu_online = r.u16()?; //       32
            if vcpu_online == 0 || vcpu_online > MAX_VCPUS {
                return Err(invalid(Field::VcpuOnline));
            }
            Ok(Command::SetVcpus { vcpu_online })
        }
        Opcode::SetMemMax => {
            no_flags(flags)?;
            vm_target(hdr)?;
            let mem_max_bytes = r.u64()?; //     32
            if !mem_size_ok(mem_max_bytes) {
                return Err(invalid(Field::MemMax));
            }
            Ok(Command::SetMemMax { mem_max_bytes })
        }
        Opcode::Power => {
            no_flags(flags)?;
            vm_target(hdr)?;
            let action_raw = r.u8()?; //         32
            if !r.zeros(3)? {
                //                               33
                return Err(reserved(Field::Reserved));
            }
            let grace_ms = r.u32()?; //          36
            let Some(action) = PowerAction::from_wire(action_raw) else {
                return Err(invalid(Field::PowerAction));
            };
            if grace_ms > POWER_GRACE_MAX_MS {
                return Err(invalid(Field::PowerGrace));
            }
            Ok(Command::Power { action, grace_ms })
        }
        Opcode::SetGuestAddr => {
            no_flags(flags)?;
            vm_target(hdr)?;
            let guest_mac = r.bytes::<6>()?; //  32
            if !r.zeros(2)? {
                //                               38
                return Err(reserved(Field::Reserved));
            }
            let guest_ip4 = r.bytes::<4>()?; //  40
            if !guest_mac_ok(&guest_mac) {
                return Err(invalid(Field::GuestMac));
            }
            if !guest_ip4_ok(&guest_ip4) {
                return Err(invalid(Field::GuestIp4));
            }
            Ok(Command::SetGuestAddr { guest_mac, guest_ip4 })
        }
    }
}

fn parse_create(flags: u16, hdr: &Header, r: &mut Rd<'_>) -> Result<Command, Bad> {
    no_flags(flags)?;
    vm_target(hdr)?;
    if hdr.incarnation != 0 {
        // The incarnation is assigned by the manager and returned in the response.
        return Err(invalid(Field::Incarnation));
    }
    let tenant = r.u64()?; //                    32
    let mem_max_bytes = r.u64()?; //             40
    let mem_possible_bytes = r.u64()?; //        48
    let quota_us = r.u32()?; //                  56
    let period_us = r.u32()?; //                 60
    let vcpu_online = r.u16()?; //               64
    let vcpu_possible = r.u16()?; //             66
    let boot_mode_raw = r.u8()?; //              68
    if !r.zeros(3)? {
        //                                       69
        return Err(reserved(Field::Reserved));
    }
    let disk_ring = r.u32()?; //                 72
    let net_ring = r.u32()?; //                  76
    let disk2_ring = r.u32()?; //                80
    let pci_dev = r.u32()?; //                   84 (1.2; reserved before)
    let boot_arg = r.u64()?; //                  88
    let guest_mac = r.bytes::<6>()?; //          96
    if !r.zeros(2)? {
        //                                      102
        return Err(reserved(Field::Reserved));
    }
    let guest_ip4 = r.bytes::<4>()?; //         104
    let console_ring = r.u32()?; //             108 (1.3; reserved before)
    let cpu_profile = r.u64()?; //              112 (1.3; reserved before)
    let wall_clock_ns = r.u64()?; //            120 (1.6; reserved before)
                                  //            128..256 authentication area: checked by the caller

    if tenant == 0 {
        return Err(invalid(Field::Tenant));
    }
    if !mem_size_ok(mem_max_bytes) {
        return Err(invalid(Field::MemMax));
    }
    if !mem_size_ok(mem_possible_bytes) || mem_possible_bytes < mem_max_bytes {
        return Err(invalid(Field::MemPossible));
    }
    if vcpu_possible == 0 || vcpu_possible > MAX_VCPUS {
        return Err(invalid(Field::VcpuPossible));
    }
    if vcpu_online == 0 || vcpu_online > vcpu_possible {
        return Err(invalid(Field::VcpuOnline));
    }
    let budget = Budget { quota_us, period_us };
    if period_us < PERIOD_MIN_US || period_us > PERIOD_MAX_US {
        return Err(invalid(Field::CpuPeriod));
    }
    if budget.per_vcpu_us(vcpu_online).is_none() {
        return Err(invalid(Field::CpuQuota));
    }
    let Some(boot_mode) = BootMode::from_wire(boot_mode_raw) else {
        return Err(invalid(Field::BootMode));
    };
    if matches!(boot_mode, BootMode::Snapshot) && boot_arg != 0 {
        return Err(invalid(Field::BootArg));
    }
    rings_ok(disk_ring, net_ring, disk2_ring)?;
    // 0, or PCI_DEV_PRESENT | bus/device/function; bits 30:16 (segment) are zero
    if pci_dev != 0 && (pci_dev & PCI_DEV_PRESENT == 0 || pci_dev & 0x7FFF_0000 != 0) {
        return Err(invalid(Field::PciDev));
    }
    // 0, or CONSOLE_RING_PRESENT | window (bits 30:0); a window no other ring of the VM uses
    if console_ring != 0 {
        let window = console_ring & !CONSOLE_RING_PRESENT;
        if console_ring & CONSOLE_RING_PRESENT == 0
            || window == disk_ring
            || window == net_ring
            || window == disk2_ring
        {
            return Err(invalid(Field::ConsoleRing));
        }
    }

    Ok(Command::Create(Create {
        tenant,
        mem_max_bytes,
        mem_possible_bytes,
        budget,
        vcpu_online,
        vcpu_possible,
        boot_mode,
        disk_ring,
        net_ring,
        disk2_ring,
        boot_arg,
        guest_mac,
        guest_ip4,
        pci_dev,
        console_ring,
        cpu_profile,
        wall_clock_ns,
    }))
}

impl Request {
    /// Serialise (the client side; also the inverse of [`parse`] in the tests).
    pub fn encode(&self) -> [u8; REQ_SIZE] {
        let mut buf = [0u8; REQ_SIZE];
        let mut w = Wr::new(&mut buf);
        w.u32(REQ_MAGIC);
        w.u16(VERSION_MAJOR);
        w.u16(self.hdr.ver_minor);
        w.u32(self.hdr.seq);
        w.u16(self.cmd.opcode().wire());
        w.u16(self.cmd.flags());
        w.u64(self.hdr.vm_id);
        w.u64(self.hdr.incarnation);
        match &self.cmd {
            Command::Hello
            | Command::Destroy
            | Command::Pause
            | Command::Resume
            | Command::Stats
            | Command::Event => {}
            Command::Create(c) => {
                w.u64(c.tenant);
                w.u64(c.mem_max_bytes);
                w.u64(c.mem_possible_bytes);
                w.u32(c.budget.quota_us);
                w.u32(c.budget.period_us);
                w.u16(c.vcpu_online);
                w.u16(c.vcpu_possible);
                w.u8(c.boot_mode.wire());
                w.skip(3);
                w.u32(c.disk_ring);
                w.u32(c.net_ring);
                w.u32(c.disk2_ring);
                w.u32(c.pci_dev);
                w.u64(c.boot_arg);
                w.bytes(c.guest_mac);
                w.skip(2);
                w.bytes(c.guest_ip4);
                w.u32(c.console_ring);
                w.u64(c.cpu_profile);
                w.u64(c.wall_clock_ns);
            }
            Command::Snapshot(s) => {
                w.u64(s.snapshot_handle);
                w.u64(s.parent_handle);
            }
            Command::Restore(s) => {
                w.u64(s.snapshot_handle); //    32
                w.bytes(s.guest_mac); //        40 (1.4)
                w.skip(2); //                   46
                w.u32(s.identity_mask); //      48 (1.4)
            }
            Command::SetBudget(b) => {
                w.u32(b.quota_us);
                w.u32(b.period_us);
            }
            Command::BalloonTarget { target_bytes } => w.u64(*target_bytes),
            Command::List { cursor } => w.u32(*cursor),
            Command::Fork(f) => {
                w.u64(f.child_id);
                w.u32(f.disk_ring);
                w.u32(f.net_ring);
                w.u32(f.disk2_ring);
                w.skip(4);
                w.bytes(f.guest_mac);
                w.skip(2);
                w.bytes(f.guest_ip4);
            }
            Command::DirtyLog(d) => {
                w.u8(d.op.wire());
                w.skip(7);
                w.u64(d.handle);
            }
            Command::SetVcpus { vcpu_online } => w.u16(*vcpu_online),
            Command::SetMemMax { mem_max_bytes } => w.u64(*mem_max_bytes),
            Command::Power { action, grace_ms } => {
                w.u8(action.wire());
                w.skip(3);
                w.u32(*grace_ms);
            }
            Command::SetGuestAddr { guest_mac, guest_ip4 } => {
                w.bytes(*guest_mac);
                w.skip(2);
                w.bytes(*guest_ip4);
            }
            Command::SnapshotDrop { snapshot_handle } => w.u64(*snapshot_handle),
        }
        debug_assert!(w.ok());
        buf
    }
}

// ---------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------

/// `HELLO` response: what this manager speaks and its limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    pub req_size: u16,
    pub rsp_size: u16,
    pub max_vcpus: u16,
    pub max_vms: u32,
    pub ring_windows: u32,
    pub chunk_bytes: u64,
    /// One bit per optional feature (`FEATURE_*`); none were defined in 1.0.
    pub features: u64,
}

/// `STATS` response for one VM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmStats {
    pub state: VmState,
    pub stop_reason: StopReason,
    /// Command number of the last asynchronous operation (`SNAPSHOT`, `RESTORE`), 0 if none.
    pub last_op: u16,
    /// One of `OP_NONE`, `OP_IN_PROGRESS`, `OP_DONE`, `OP_FAILED`.
    pub last_op_status: u32,
    /// vCPUs that hold a budget and may run. Above `vcpu_target` while a `SET_VCPUS` down is in
    /// progress (the guest has not let go of the CPUs yet).
    pub vcpu_online: u16,
    pub vcpu_possible: u16,
    pub tenant: u64,
    /// Guest RAM actually backed by memory now.
    pub mem_ram_bytes: u64,
    /// Memory under the VM's kernel objects, VMM and page tables.
    pub mem_meta_bytes: u64,
    pub mem_max_bytes: u64,
    pub mem_possible_bytes: u64,
    pub balloon_target_bytes: u64,
    pub cpu_consumed_us: u64,
    /// How many times a vCPU ran out of budget.
    pub cpu_throttled: u64,
    pub budget: Budget,
    /// Result detail of the last asynchronous operation (pages written by `SNAPSHOT`).
    pub last_op_arg: u64,
    /// 1.1: vCPUs asked for by the last `SET_VCPUS` (or `CREATE`).
    pub vcpu_target: u16,
    /// 1.1: RAM ceiling asked for by the last `SET_MEM_MAX` (or `CREATE`). Below `mem_max_bytes`
    /// while the guest still holds more than that.
    pub mem_target_bytes: u64,
    /// (1.2) The VM's PCI device as in `CREATE`, 0 if none.
    pub pci_dev: u32,
    /// (1.2) IOMMU refusals attributed to the VM's device.
    pub iommu_faults: u32,
    /// (1.3) The console ring as in `CREATE`, 0 if none.
    pub console_ring: u32,
    /// (1.3) A `POWER` is under way: its action (until `POWER_DONE`).
    pub power_pending: Option<PowerAction>,
    /// (1.3) `CREATE.cpu_profile`.
    pub cpu_profile: u64,
    /// (1.3) The addresses the VMM's frame filter holds (`CREATE` or the last `SET_GUEST_ADDR`;
    /// zero = not filtered by that address).
    pub guest_mac: [u8; 6],
    pub guest_ip4: [u8; 4],
    /// (1.3) Detail of the stop reason: for [`StopReason::CpuProfile`] why (`CPU_REFUSED_*`), else 0.
    pub stop_arg: u64,
    /// (1.4) What `RESTORE{FRESH_IDENTITY}` asked for (`IDENTITY_*`); 0 = an exact copy.
    pub identity_mask: u32,
    /// (1.4) What has been applied so far (as `IDENTITY_DONE.arg`).
    pub identity_applied: u32,
    /// (1.4) The `IDENTITY_DONE` code, once `identity_state` is [`IDENTITY_DONE`].
    pub identity_code: u16,
    /// (1.4) [`IDENTITY_NONE`], [`IDENTITY_IN_PROGRESS`] or [`IDENTITY_DONE`].
    pub identity_state: u8,
}

/// `VmStats::identity_state`: no identity change was asked for.
pub const IDENTITY_NONE: u8 = 0;
/// `VmStats::identity_state`: the change is under way (the VMM has not reported yet).
pub const IDENTITY_IN_PROGRESS: u8 = 1;
/// `VmStats::identity_state`: `IDENTITY_DONE` was raised; `identity_code` says how it ended.
pub const IDENTITY_DONE: u8 = 2;

/// `STATS` response for the node (`vm_id` 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeStats {
    pub slots_total: u32,
    pub vms_live: u32,
    /// Destroyed VMs whose memory is still being reclaimed.
    pub vms_destroying: u32,
    /// VMs whose reclaim failed; their memory is held back for good.
    pub vms_quarantined: u32,
    pub cores: u32,
    pub pool_total_bytes: u64,
    pub pool_free_bytes: u64,
    /// Sum of the memory ceilings (plus metadata) of the live VMs.
    pub committed_bytes: u64,
    pub commit_limit_bytes: u64,
    /// Sum of per-vCPU budgets over all cores, parts per million of one core.
    pub cpu_committed_ppm: u64,
    /// Requests refused by the flood limiter.
    pub rate_limited: u64,
    /// Events merged into an already pending one.
    pub events_coalesced: u64,
    /// VMs created since the manager started.
    pub creates_total: u64,
    /// (1.2) Records read from the IOMMU's event log since the manager started.
    pub iommu_events: u64,
}

/// One `LIST` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListEntry {
    pub vm_id: u64,
    pub incarnation: u64,
    pub state: VmState,
    pub stop_reason: StopReason,
    pub vcpu_online: u16,
}

impl ListEntry {
    /// Filler for the unused tail of a page.
    pub const EMPTY: ListEntry = ListEntry {
        vm_id: 0,
        incarnation: 0,
        state: VmState::Created,
        stop_reason: StopReason::None,
        vcpu_online: 0,
    };
}

/// `LIST` response: up to [`LIST_MAX`] entries and where to continue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListPage {
    /// Cursor for the next request; meaningful when the response has `more`.
    pub next_cursor: u32,
    pub count: u16,
    pub entries: [ListEntry; LIST_MAX],
}

impl ListPage {
    /// An empty page.
    pub const EMPTY: ListPage = ListPage { next_cursor: 0, count: 0, entries: [ListEntry::EMPTY; LIST_MAX] };

    /// The entries that are filled in.
    pub fn as_slice(&self) -> &[ListEntry] {
        self.entries.get(..usize::from(self.count)).unwrap_or(&[])
    }

    /// Append an entry; `false` if the page is full.
    pub fn push(&mut self, e: ListEntry) -> bool {
        match self.entries.get_mut(usize::from(self.count)) {
            Some(slot) => {
                *slot = e;
                self.count = self.count.saturating_add(1);
                true
            }
            None => false,
        }
    }
}

/// One event record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRecord {
    /// 0 for node-wide events.
    pub vm_id: u64,
    pub incarnation: u64,
    pub kind: EventKind,
    pub code: u16,
    /// How many occurrences this record stands for.
    pub count: u32,
    pub arg: u64,
}

impl EventRecord {
    /// Filler for the unused tail of a page.
    pub const EMPTY: EventRecord =
        EventRecord { vm_id: 0, incarnation: 0, kind: EventKind::VmCrashed, code: 0, count: 0, arg: 0 };
}

/// `EVENT` response: up to [`EVENT_MAX`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventPage {
    pub count: u16,
    pub records: [EventRecord; EVENT_MAX],
}

impl EventPage {
    /// An empty page.
    pub const EMPTY: EventPage = EventPage { count: 0, records: [EventRecord::EMPTY; EVENT_MAX] };

    /// The records that are filled in.
    pub fn as_slice(&self) -> &[EventRecord] {
        self.records.get(..usize::from(self.count)).unwrap_or(&[])
    }

    /// `true` if another record fits.
    pub fn has_room(&self) -> bool {
        usize::from(self.count) < EVENT_MAX
    }

    /// Append a record; `false` if the page is full.
    pub fn push(&mut self, e: EventRecord) -> bool {
        match self.records.get_mut(usize::from(self.count)) {
            Some(slot) => {
                *slot = e;
                self.count = self.count.saturating_add(1);
                true
            }
            None => false,
        }
    }
}

/// Response payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    None,
    Hello(Hello),
    /// `CREATE`: memory charged for the VM's metadata, bytes.
    Created { meta_bytes: u64 },
    VmStats(VmStats),
    NodeStats(NodeStats),
    List(ListPage),
    Events(EventPage),
}

/// A response. Always serialises to exactly `RSP_SIZE` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    /// `seq` of the request this answers.
    pub seq: u32,
    /// Raw command number of the request (0 if it could not be read).
    pub opcode: u16,
    pub status: Status,
    /// Status-specific detail (see [`Status`]).
    pub detail: u32,
    /// Event records waiting to be fetched with `EVENT` (saturating).
    pub events_pending: u16,
    /// More list entries or events are available.
    pub more: bool,
    /// Incarnation of the VM the request addressed, 0 if none.
    pub incarnation: u64,
    pub body: Body,
}

impl Response {
    /// An empty successful response.
    pub const fn ok(seq: u32, opcode: u16) -> Self {
        Response {
            seq,
            opcode,
            status: Status::Ok,
            detail: 0,
            events_pending: 0,
            more: false,
            incarnation: 0,
            body: Body::None,
        }
    }

    /// An error response.
    pub const fn error(seq: u32, opcode: u16, status: Status, detail: u32) -> Self {
        Response {
            seq,
            opcode,
            status,
            detail,
            events_pending: 0,
            more: false,
            incarnation: 0,
            body: Body::None,
        }
    }

    /// The answer to a request the parser refused.
    pub const fn from_reject(r: &Reject) -> Self {
        Response::error(r.seq, r.opcode, r.status, r.detail)
    }

    /// Serialise. The result is always `RSP_SIZE` bytes; unused bytes are zero.
    pub fn encode(&self) -> [u8; RSP_SIZE] {
        let mut buf = [0u8; RSP_SIZE];
        let mut w = Wr::new(&mut buf);
        w.u32(RSP_MAGIC); //                                  0
        w.u16(VERSION_MAJOR); //                              4
        w.u16(VERSION_MINOR); //                              6
        w.u32(self.seq); //                                   8
        w.u16(self.status.wire()); //                        12
        w.u16(self.opcode); //                               14
        w.u32(self.detail); //                               16
        w.u16(self.events_pending); //                       20
        w.u16(if self.more { RSP_F_MORE } else { 0 }); //    22
        w.u64(self.incarnation); //                          24
        match &self.body {
            Body::None => {}
            Body::Hello(h) => {
                w.u16(h.req_size); //                        32
                w.u16(h.rsp_size); //                        34
                w.u16(h.max_vcpus); //                       36
                w.skip(2); //                                38
                w.u32(h.max_vms); //                         40
                w.u32(h.ring_windows); //                    44
                w.u64(h.chunk_bytes); //                     48
                w.u64(h.features); //                        56
            }
            Body::Created { meta_bytes } => w.u64(*meta_bytes), // 32
            Body::VmStats(s) => {
                w.u32(STATS_SCOPE_VM); //                    32
                w.u8(s.state.wire()); //                     36
                w.u8(s.stop_reason.wire()); //               37
                w.u16(s.last_op); //                         38
                w.u32(s.last_op_status); //                  40
                w.u16(s.vcpu_online); //                     44
                w.u16(s.vcpu_possible); //                   46
                w.u64(s.tenant); //                          48
                w.u64(s.mem_ram_bytes); //                   56
                w.u64(s.mem_meta_bytes); //                  64
                w.u64(s.mem_max_bytes); //                   72
                w.u64(s.mem_possible_bytes); //              80
                w.u64(s.balloon_target_bytes); //            88
                w.u64(s.cpu_consumed_us); //                 96
                w.u64(s.cpu_throttled); //                  104
                w.u32(s.budget.quota_us); //                112
                w.u32(s.budget.period_us); //               116
                w.u64(s.last_op_arg); //                    120
                w.u16(s.vcpu_target); //                    128 (1.1)
                w.skip(6); //                               130
                w.u64(s.mem_target_bytes); //               136 (1.1)
                w.u32(s.pci_dev); //                        144 (1.2)
                w.u32(s.iommu_faults); //                   148 (1.2)
                w.u32(s.console_ring); //                   152 (1.3)
                w.u8(match s.power_pending {
                    //                                      156 (1.3)
                    Some(a) => a.wire(),
                    None => 0,
                });
                w.skip(3); //                               157
                w.u64(s.cpu_profile); //                    160 (1.3)
                w.bytes(s.guest_mac); //                    168 (1.3)
                w.skip(2); //                               174
                w.bytes(s.guest_ip4); //                    176 (1.3)
                w.skip(4); //                               180
                w.u64(s.stop_arg); //                       184 (1.3)
                w.u32(s.identity_mask); //                  192 (1.4)
                w.u32(s.identity_applied); //               196 (1.4)
                w.u16(s.identity_code); //                  200 (1.4)
                w.u8(s.identity_state); //                  202 (1.4)
            }
            Body::NodeStats(s) => {
                w.u32(STATS_SCOPE_NODE); //                  32
                w.u32(s.slots_total); //                     36
                w.u32(s.vms_live); //                        40
                w.u32(s.vms_destroying); //                  44
                w.u32(s.vms_quarantined); //                 48
                w.u32(s.cores); //                           52
                w.u64(s.pool_total_bytes); //                56
                w.u64(s.pool_free_bytes); //                 64
                w.u64(s.committed_bytes); //                 72
                w.u64(s.commit_limit_bytes); //              80
                w.u64(s.cpu_committed_ppm); //               88
                w.u64(s.rate_limited); //                    96
                w.u64(s.events_coalesced); //               104
                w.u64(s.creates_total); //                  112
                w.u64(s.iommu_events); //                   120 (1.2)
            }
            Body::List(p) => {
                w.u32(p.next_cursor); //                     32
                w.u16(p.count); //                           36
                w.skip(2); //                                38
                for e in p.as_slice() {
                    //                                       40 + 24 * i
                    w.u64(e.vm_id);
                    w.u64(e.incarnation);
                    w.u8(e.state.wire());
                    w.u8(e.stop_reason.wire());
                    w.u16(e.vcpu_online);
                    w.skip(4);
                }
            }
            Body::Events(p) => {
                w.u16(p.count); //                           32
                w.skip(6); //                                34
                for e in p.as_slice() {
                    //                                       40 + 32 * i
                    w.u64(e.vm_id);
                    w.u64(e.incarnation);
                    w.u16(e.kind.wire());
                    w.u16(e.code);
                    w.u32(e.count);
                    w.u64(e.arg);
                }
            }
        }
        debug_assert!(w.ok());
        buf
    }

    /// Parse a response (the client side). The manager is trusted by its clients, but this is
    /// written like the request parser anyway: bounds-checked, no panics.
    pub fn decode(raw: &[u8]) -> Result<Response, DecodeError> {
        if raw.len() != RSP_SIZE {
            return Err(DecodeError::Length);
        }
        let mut r = Rd::new(raw);
        let magic = r.u32()?;
        let ver_major = r.u16()?;
        let _ver_minor = r.u16()?;
        let seq = r.u32()?;
        let status_raw = r.u16()?;
        let opcode = r.u16()?;
        let detail = r.u32()?;
        let events_pending = r.u16()?;
        let rflags = r.u16()?;
        let incarnation = r.u64()?;
        if magic != RSP_MAGIC {
            return Err(DecodeError::Magic);
        }
        if ver_major != VERSION_MAJOR {
            return Err(DecodeError::Version);
        }
        let status = Status::from_wire(status_raw).ok_or(DecodeError::Value)?;
        if rflags & !RSP_F_MORE != 0 {
            return Err(DecodeError::Value);
        }
        let body = if matches!(status, Status::Ok) {
            match Opcode::from_wire(opcode) {
                Some(Opcode::Hello) => Body::Hello(decode_hello(&mut r)?),
                Some(Opcode::Create) => Body::Created { meta_bytes: r.u64()? },
                Some(Opcode::Stats) => match r.u32()? {
                    STATS_SCOPE_VM => Body::VmStats(decode_vm_stats(&mut r)?),
                    STATS_SCOPE_NODE => Body::NodeStats(decode_node_stats(&mut r)?),
                    _ => return Err(DecodeError::Value),
                },
                Some(Opcode::List) => Body::List(decode_list(&mut r)?),
                Some(Opcode::Event) => Body::Events(decode_events(&mut r)?),
                _ => Body::None,
            }
        } else {
            Body::None
        };
        if !r.rest_is_zero() {
            return Err(DecodeError::Value);
        }
        Ok(Response {
            seq,
            opcode,
            status,
            detail,
            events_pending,
            more: rflags & RSP_F_MORE != 0,
            incarnation,
            body,
        })
    }
}

/// Why a response could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Not `RSP_SIZE` bytes.
    Length,
    Magic,
    Version,
    /// An undefined enum value, a count out of range, or non-zero reserved bytes.
    Value,
}

impl From<Short> for DecodeError {
    fn from(_: Short) -> Self {
        DecodeError::Length
    }
}

fn decode_hello(r: &mut Rd<'_>) -> Result<Hello, DecodeError> {
    let req_size = r.u16()?;
    let rsp_size = r.u16()?;
    let max_vcpus = r.u16()?;
    if !r.zeros(2)? {
        return Err(DecodeError::Value);
    }
    let max_vms = r.u32()?;
    let ring_windows = r.u32()?;
    let chunk_bytes = r.u64()?;
    let features = r.u64()?;
    Ok(Hello { req_size, rsp_size, max_vcpus, max_vms, ring_windows, chunk_bytes, features })
}

fn decode_vm_stats(r: &mut Rd<'_>) -> Result<VmStats, DecodeError> {
    let state = VmState::from_wire(r.u8()?).ok_or(DecodeError::Value)?;
    let stop_reason = StopReason::from_wire(r.u8()?).ok_or(DecodeError::Value)?;
    let last_op = r.u16()?;
    let last_op_status = r.u32()?;
    let vcpu_online = r.u16()?;
    let vcpu_possible = r.u16()?;
    let tenant = r.u64()?;
    let mem_ram_bytes = r.u64()?;
    let mem_meta_bytes = r.u64()?;
    let mem_max_bytes = r.u64()?;
    let mem_possible_bytes = r.u64()?;
    let balloon_target_bytes = r.u64()?;
    let cpu_consumed_us = r.u64()?;
    let cpu_throttled = r.u64()?;
    let quota_us = r.u32()?;
    let period_us = r.u32()?;
    let last_op_arg = r.u64()?;
    let vcpu_target = r.u16()?;
    if !r.zeros(6)? {
        return Err(DecodeError::Value);
    }
    let mem_target_bytes = r.u64()?;
    let pci_dev = r.u32()?;
    let iommu_faults = r.u32()?;
    let console_ring = r.u32()?;
    let power_raw = r.u8()?;
    let power_pending = match power_raw {
        0 => None,
        v => Some(PowerAction::from_wire(v).ok_or(DecodeError::Value)?),
    };
    if !r.zeros(3)? {
        return Err(DecodeError::Value);
    }
    let cpu_profile = r.u64()?;
    let guest_mac = r.bytes::<6>()?;
    if !r.zeros(2)? {
        return Err(DecodeError::Value);
    }
    let guest_ip4 = r.bytes::<4>()?;
    if !r.zeros(4)? {
        return Err(DecodeError::Value);
    }
    let stop_arg = r.u64()?;
    let identity_mask = r.u32()?;
    let identity_applied = r.u32()?;
    let identity_code = r.u16()?;
    let identity_state = r.u8()?;
    if identity_state > IDENTITY_DONE
        || (identity_state == IDENTITY_NONE) != (identity_mask == 0)
        || identity_applied & !identity_mask != 0
        || (identity_state != IDENTITY_DONE && identity_code != 0)
        || (identity_state == IDENTITY_DONE
            && (identity_code > IDENTITY_DONE_UNSUPPORTED
                || (identity_code == IDENTITY_DONE_APPLIED) != (identity_applied == identity_mask)))
    {
        return Err(DecodeError::Value);
    }
    Ok(VmStats {
        state,
        stop_reason,
        last_op,
        last_op_status,
        vcpu_online,
        vcpu_possible,
        tenant,
        mem_ram_bytes,
        mem_meta_bytes,
        mem_max_bytes,
        mem_possible_bytes,
        balloon_target_bytes,
        cpu_consumed_us,
        cpu_throttled,
        budget: Budget { quota_us, period_us },
        last_op_arg,
        vcpu_target,
        mem_target_bytes,
        pci_dev,
        iommu_faults,
        console_ring,
        power_pending,
        cpu_profile,
        guest_mac,
        guest_ip4,
        stop_arg,
        identity_mask,
        identity_applied,
        identity_code,
        identity_state,
    })
}

fn decode_node_stats(r: &mut Rd<'_>) -> Result<NodeStats, DecodeError> {
    let slots_total = r.u32()?;
    let vms_live = r.u32()?;
    let vms_destroying = r.u32()?;
    let vms_quarantined = r.u32()?;
    let cores = r.u32()?;
    let pool_total_bytes = r.u64()?;
    let pool_free_bytes = r.u64()?;
    let committed_bytes = r.u64()?;
    let commit_limit_bytes = r.u64()?;
    let cpu_committed_ppm = r.u64()?;
    let rate_limited = r.u64()?;
    let events_coalesced = r.u64()?;
    let creates_total = r.u64()?;
    let iommu_events = r.u64()?;
    Ok(NodeStats {
        slots_total,
        vms_live,
        vms_destroying,
        vms_quarantined,
        cores,
        pool_total_bytes,
        pool_free_bytes,
        committed_bytes,
        commit_limit_bytes,
        cpu_committed_ppm,
        rate_limited,
        events_coalesced,
        creates_total,
        iommu_events,
    })
}

fn decode_list(r: &mut Rd<'_>) -> Result<ListPage, DecodeError> {
    let mut page = ListPage::EMPTY;
    page.next_cursor = r.u32()?;
    let count = r.u16()?;
    if !r.zeros(2)? || usize::from(count) > LIST_MAX {
        return Err(DecodeError::Value);
    }
    for _ in 0..count {
        let vm_id = r.u64()?;
        let incarnation = r.u64()?;
        let state = VmState::from_wire(r.u8()?).ok_or(DecodeError::Value)?;
        let stop_reason = StopReason::from_wire(r.u8()?).ok_or(DecodeError::Value)?;
        let vcpu_online = r.u16()?;
        if !r.zeros(4)? {
            return Err(DecodeError::Value);
        }
        page.push(ListEntry { vm_id, incarnation, state, stop_reason, vcpu_online });
    }
    Ok(page)
}

fn decode_events(r: &mut Rd<'_>) -> Result<EventPage, DecodeError> {
    let mut page = EventPage::EMPTY;
    let count = r.u16()?;
    if !r.zeros(6)? || usize::from(count) > EVENT_MAX {
        return Err(DecodeError::Value);
    }
    for _ in 0..count {
        let vm_id = r.u64()?;
        let incarnation = r.u64()?;
        let kind = EventKind::from_wire(r.u16()?).ok_or(DecodeError::Value)?;
        let code = r.u16()?;
        let count = r.u32()?;
        let arg = r.u64()?;
        page.push(EventRecord { vm_id, incarnation, kind, code, count, arg });
    }
    Ok(page)
}
