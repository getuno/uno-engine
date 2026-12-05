/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm M1: what a cell and the VM manager agree on (docs/M1_BACKEND_DESIGN.md).
 * Kept in step with manager/sel4/mgr/src/backend.rs (CellConfig, channels) by hand.
 */
#pragma once
#include <stdint.h>

#define CELL_MAGIC 0x314c4c45434f4e55ull /* "UNOCELL1" */

/* Filled in by the manager at the start of the cell's writable segment (.cell_config). */
struct cell_config {
    uint64_t magic;
    uint64_t vm_id;
    uint64_t incarnation;
    uint64_t mode; /* test payload only */
    uint64_t arg;
    uint64_t ram_hva;      /* where guest RAM chunks appear in the cell */
    uint64_t ram_max;      /* RAM ceiling, bytes */
    uint64_t ram_possible; /* guest-physical RAM span, bytes */
    /* M2, VMs with several vCPUs (the SMP VMM image): */
    uint64_t vcpu_possible; /* vCPU threads the manager created */
    uint64_t vcpu_target;   /* vCPUs the guest may run: at boot, and after every command */
    uint64_t cmd_seq;       /* bumped by the manager with every command (written last) */
    uint64_t pci_dev;      /* P2: the PCI device given to the VM, 0 or 0x80000000 | bus/device/function */
    /* B3, the virtio-mem VMM: RAM the guest is to have, bytes (at boot the ceiling = boot RAM;
     * afterwards every SET_MEM_MAX, with cmd_seq bumped) */
    uint64_t mem_target;
    /* uno-ctl 1.3 (docs/V13_VMM_REPORT.md §2.1). `caps` is the image's: CELL_CAP_* of what this VMM
     * build can do, set by its initialiser and copied by the manager as it is; the rest the manager
     * writes: at CREATE, and (power, guest_mac, guest_ip4) with every command, cmd_seq bumped. */
    uint64_t caps;
    uint64_t power;        /* bits 7:0 POWER action (1 ACPI button, 2 Ctrl+Alt+Del), bits 63:8 command counter */
    uint64_t guest_mac;    /* MAC of the guest (frame byte 0 in the low byte); 0 = not armed by MAC */
    uint64_t guest_ip4;    /* IPv4 of the guest (network order in the low 32 bits); 0 = not armed by IPv4 */
    uint64_t console_hva;  /* the console ring window in the cell, 0 = none */
    uint64_t console_size; /* its size, bytes (header + data) */
    uint64_t cpu_profile;  /* CPU profile hash the VM must run under, 0 = this build's default */
    /* C5.1, the snapshot window (docs/C5_CELL_SNAPSHOT_DESIGN.md §2.1): frames the manager owns,
     * mapped into the cell at CELL_SNAP_HVA only for the time of one SAVE or RESTORE. The manager
     * writes snap_hva/snap_size, then snap_op, then bumps cmd_seq and signals CELL_CH_CMD. */
    uint64_t snap_hva;     /* the window in the cell, 0 = none mapped */
    uint64_t snap_size;    /* its size, bytes */
    uint64_t snap_op;      /* bits 7:0 CELL_SNAP_OP_*, bit 8 lazy (RESTORE), bit 9 RAM deferred (5.1), bits 63:16 command counter */
    /* R2 of gap 2.3 (docs/RING_CONTRACT_1110.md §2): the disk ring window (layout: manager/ring/uno_ring.h)
     * in the cell, CELL_RING_HVA, or 0 = the VM has no disk (no service VM, or an image without
     * CELL_CAP_DISK_RING). Written at CREATE, for the life of the VM. */
    uint64_t disk_ring_hva;
    /* R4: the network ring window in the cell, CELL_RING_HVA + 4 MiB, or 0 = the VM has no network on a
     * ring (no service VM, no net_ring in its CREATE, or an image without CELL_CAP_NET_RING). */
    uint64_t net_ring_hva;
    /* Snapshot tail (docs/RING_CONTRACT_1110.md §4): how long a SAVE waits for the disk to drain, ms, written
     * with snap_op; past it the VMM gives the SAVE up (SNAPSHOT_DONE failed | VMM_SNAP_DONE_DRAIN_TIMEOUT) and
     * the guest goes on. 0 = the VMM's built-in default (CELL_SNAP_DRAIN_MS_DEFAULT). */
    uint64_t snap_drain_ms;
    /* uno-ctl 1.6 (docs/GUEST_TIME.md): the wall clock, Unix ns, at the host TSC `wall_clock_tsc` (both
     * written at CREATE, CREATE(SNAPSHOT) too). The VMM's CMOS RTC shows wall_clock_ns plus the TSC time
     * since (CELL_CAP_WALL_CLOCK). 0 = unknown: the RTC as before (the VMM's own idea of the time). */
    uint64_t wall_clock_ns;
    uint64_t wall_clock_tsc;
    /* The host's TSC rate, Hz, as the manager calibrated its own clock against the HPET at boot
     * (docs/TSC_FROM_MANAGER.md). Written at CREATE (the service VM's: before it starts). The VMM gives it
     * to libvmm (v13/patches/libvmm/0011) instead of measuring it, ~0.1 s at every start and RESTORE.
     * 0 = not known (an older manager, no timer): the VMM measures, as before. */
    uint64_t tsc_hz;
    /* The TSC tolerance of a RESTORE, ppm (docs/TSC_TOLERANCE.md): a snapshot whose TSC rate differs from this
     * host's by more is scaled (TSC scaling) or, on a host without it, refused (CPU_REFUSED_TSC_NO_SCALING: the
     * node-agent cold-boots). Written at CREATE from the manager's setting (M1S_TSC_TOL_PPM). 0 = the VMM's
     * built-in default: 500 ppm, 10000 (1 %) in a build for QEMU TCG (-DCELL_QEMU_TCG); cut to 100000. */
    uint64_t tsc_tol_ppm;
};

/* The manager writes this struct from Rust (manager/sel4/mgr/src/cellcfg.rs, `CellConfig`, which
 * asserts the same offsets): a field moved on one side only breaks the build, not the cell
 * (docs/FFI_SEAMS_1110.md, seam X2). */
#include <stddef.h>
_Static_assert(offsetof(struct cell_config, magic) == 0, "cell_config layout: magic");
_Static_assert(offsetof(struct cell_config, vm_id) == 8, "cell_config layout: vm_id");
_Static_assert(offsetof(struct cell_config, incarnation) == 16, "cell_config layout: incarnation");
_Static_assert(offsetof(struct cell_config, mode) == 24, "cell_config layout: mode");
_Static_assert(offsetof(struct cell_config, arg) == 32, "cell_config layout: arg");
_Static_assert(offsetof(struct cell_config, ram_hva) == 40, "cell_config layout: ram_hva");
_Static_assert(offsetof(struct cell_config, ram_max) == 48, "cell_config layout: ram_max");
_Static_assert(offsetof(struct cell_config, ram_possible) == 56, "cell_config layout: ram_possible");
_Static_assert(offsetof(struct cell_config, vcpu_possible) == 64, "cell_config layout: vcpu_possible");
_Static_assert(offsetof(struct cell_config, vcpu_target) == 72, "cell_config layout: vcpu_target");
_Static_assert(offsetof(struct cell_config, cmd_seq) == 80, "cell_config layout: cmd_seq");
_Static_assert(offsetof(struct cell_config, pci_dev) == 88, "cell_config layout: pci_dev");
_Static_assert(offsetof(struct cell_config, mem_target) == 96, "cell_config layout: mem_target");
_Static_assert(offsetof(struct cell_config, caps) == 104, "cell_config layout: caps");
_Static_assert(offsetof(struct cell_config, power) == 112, "cell_config layout: power");
_Static_assert(offsetof(struct cell_config, guest_mac) == 120, "cell_config layout: guest_mac");
_Static_assert(offsetof(struct cell_config, guest_ip4) == 128, "cell_config layout: guest_ip4");
_Static_assert(offsetof(struct cell_config, console_hva) == 136, "cell_config layout: console_hva");
_Static_assert(offsetof(struct cell_config, console_size) == 144, "cell_config layout: console_size");
_Static_assert(offsetof(struct cell_config, cpu_profile) == 152, "cell_config layout: cpu_profile");
_Static_assert(offsetof(struct cell_config, snap_hva) == 160, "cell_config layout: snap_hva");
_Static_assert(offsetof(struct cell_config, snap_size) == 168, "cell_config layout: snap_size");
_Static_assert(offsetof(struct cell_config, snap_op) == 176, "cell_config layout: snap_op");
_Static_assert(offsetof(struct cell_config, disk_ring_hva) == 184, "cell_config layout: disk_ring_hva");
_Static_assert(offsetof(struct cell_config, net_ring_hva) == 192, "cell_config layout: net_ring_hva");
_Static_assert(offsetof(struct cell_config, snap_drain_ms) == 200, "cell_config layout: snap_drain_ms");
_Static_assert(offsetof(struct cell_config, wall_clock_ns) == 208, "cell_config layout: wall_clock_ns");
_Static_assert(offsetof(struct cell_config, wall_clock_tsc) == 216, "cell_config layout: wall_clock_tsc");
_Static_assert(offsetof(struct cell_config, tsc_hz) == 224, "cell_config layout: tsc_hz");
_Static_assert(offsetof(struct cell_config, tsc_tol_ppm) == 232, "cell_config layout: tsc_tol_ppm");
_Static_assert(sizeof(struct cell_config) == 240, "cell_config layout: size");
/* cell.ld rounds .cell_config up to 64 bytes: an image built for 208 bytes has 256 there, so a manager that
 * writes 240 does not reach the image's next section (.init_array). Past 256 that no longer holds. */
_Static_assert(sizeof(struct cell_config) <= 256, "cell_config layout: within an older image's .cell_config");

#define CELL_SNAP_HVA 0x2000000000ull /* 128 GiB: where the manager maps the snapshot window */
#define CELL_SNAP_OP_SAVE 1    /* the VM is paused by the manager: save it into the window (RW) */
#define CELL_SNAP_OP_RESTORE 2 /* boot_mode SNAPSHOT: restore from the window (RO) instead of booting */
#define CELL_SNAP_OP_RUN 3     /* the guest may run again (after SAVE with resume, or after RESTORE) */
/* PAUSE of a running guest (the VMM holds it until RUN). Cooperative on purpose: TCB_Suspend of a thread
 * inside VMEnter and TCB_Resume later restart the VMEnter system call with its old message registers,
 * which puts the guest back at the RIP (and EVENTINJ) of that VMEnter: the guest re-runs code it ran. */
#define CELL_SNAP_OP_HOLD 4
#define CELL_SNAP_OP_LAZY 0x100
/* Gap 5.1 (docs/SNAP_CELL_51.md §3.2), with RESTORE | LAZY only: the manager deferred this VM's RAM — the chunks the
 * VMM asks for are in its own address space but not in the guest's nested page tables. The VMM leaves RAM in the
 * window, loads a chunk when the guest (or the VMM itself) first touches it and then calls VMM_OP_MEM_POPULATE;
 * VMM_REPORT_RESTORE_COMPLETE when all of them are in. Without the bit (a manager that does not defer, a VM not
 * created for it: CREATE.boot_arg bit 10, cell_config.mode & 4) LAZY is loaded eagerly, as before. */
#define CELL_SNAP_OP_POPULATE 0x200
/* Gap 5.1 step 5 (docs/SNAP_CELL_51.md, FORK; CELL_CAP_FORK). With SAVE: the state alone, no RAM (s1_save_state, S1_FLAG_SHARED_RAM):
 * the manager shares the RAM with the fork's child once the SAVE is done. With RESTORE (the child): the RAM is already
 * the source's, mapped read-only by the manager — no VMM_OP_MEM_REQUEST, nothing loaded; every write to it (the guest's
 * or the VMM's, the new VM generation ID among them) is a copy on write; the NIC gets cell_config.guest_mac. */
#define CELL_SNAP_OP_SHARED 0x400
/* SAVE's drain deadline when cell_config.snap_drain_ms is 0, and the most it may be (ms) */
#define CELL_SNAP_DRAIN_MS_DEFAULT 10000
#define CELL_SNAP_DRAIN_MS_MAX 600000
/* where the manager finds struct s1_header.total_size in the window (the negative test of the stand
 * damages the last byte of the snapshot; s1/snapshot.h, checked by cell_vmm.c) */
#define CELL_SNAP_TOTAL_SIZE_OFF 424

/* Channels of a cell (libmicrokit channel numbers). Both are protected calls into the manager. */
/* struct cell_config.caps */
#define CELL_CAP_POWER_ACPI 0x1   /* ACPI power button (GED); \_S5 and the reset register noticed */
#define CELL_CAP_POWER_KBD 0x2    /* i8042: Ctrl+Alt+Del, 0xFE reset */
#define CELL_CAP_CONSOLE_RING 0x4 /* writes the UCON console ring */
#define CELL_CAP_CPU_PROFILE 0x8  /* checks cpu_profile against the host at cold boot */
#define CELL_CAP_GUEST_ADDR 0x10  /* takes guest_mac/guest_ip4 (filter state; CELL_CAP_NET_FILTER: and filters) */
#define CELL_CAP_NET_FILTER 0x20  /* virtio-net with the TX frame filter (v13/frame_filter.c) */
#define CELL_CAP_SNAPSHOT 0x40    /* C5.1: eager SAVE/RESTORE through the snapshot window (S1 format) */
#define CELL_CAP_DISK_RING 0x80   /* R2: virtio-blk on the sDDF queues of the disk ring window */
#define CELL_CAP_RAM_HIGH 0x100   /* gap 4.3: RAM above 3 GiB at 4 GiB, the PCI window at 3 GiB (CELL_VMEM_* layout) */
#define CELL_CAP_NET_RING 0x200   /* R4: virtio-net on the sDDF queues of the network ring window */
#define CELL_CAP_WALL_CLOCK 0x400 /* uno-ctl 1.6: the CMOS RTC shows wall_clock_ns + TSC time since */
/* CELLALL (docs/CELL_VMM_ALL.md): the one VMM image with everything (IMAGE_VMM built with -DCELL_ALL) */
#define CELL_CAP_SMP 0x800       /* one thread per vCPU, SET_VCPUS (as the SMP image IMAGE_VMM_SMP) */
#define CELL_CAP_MEM_PLUG 0x1000  /* virtio-mem above the boot RAM, SET_MEM_MAX (as IMAGE_VMM_MEM) */
#define CELL_CAP_SNAPSHOT_ALL 0x2000 /* snapshots also with several vCPUs and with the plug region (S1_SMP) */
#define CELL_CAP_SNAP_LAZY 0x4000 /* gap 5.1: loads the RAM of a lazy RESTORE on first touch (VMM_OP_MEM_POPULATE) */
#define CELL_CAP_FORK 0x8000      /* gap 5.1 step 5: SAVE/RESTORE | CELL_SNAP_OP_SHARED (FORK over shared RAM, CELL_COW) */
#define CELL_CAP_FORK_IDENTITY 0x10000 /* CLONE_IDENTITY §6.4 (CELL_VSOCK): after a FORK restore the guest agent gets
                                       * guest_mac/guest_ip4 over vsock; the end is VMM_REPORT_IDENTITY_DONE, once */

/* R2 of gap 2.3: ring windows (docs/RING_CONTRACT_1110.md §2-§3) */
#define CELL_RING_HVA 0x3000000000ull /* 192 GiB: the VM's windows in its cell: disk, net, second disk, 4 MiB apart */
#define CELL_CH_RING_DISK 7    /* notification both ways with the service VM's VMM: the disk window has work */
#define CELL_CH_RING_NET 8     /* R4: the same for the network window */
/* The service VM's VMM: a cell of a window in ring group g (window % UCTL_RING_GROUPS) rang = channel
 * CELL_CH_RING_GROUP + g; it rings window w's cell by seL4_NBSend on cptr CELL_RING_CAP_ROOT << 58 | w
 * (a CNode of 2^CELL_RING_CAP_BITS slots in slot 1 of its root CNode; an empty slot is a no-op). */
#define CELL_CH_RING_GROUP 32
#define CELL_RING_CAP_ROOT 1
#define CELL_RING_CAP_BITS 10

#define CELL_CH_MANAGER 0 /* the VMM -> manager interface */
#define CELL_CH_TIMER 1   /* sDDF timer protocol, served by the manager (M1 stand-in) */
#define CELL_CH_CMD 2     /* notification only: a new command is in .cell_config (M2, B3) */

/* Guest-physical layout of the VMMs with CELL_CAP_RAM_HIGH (the virtio-mem VMM, B3, and the plain and SMP VMMs of
 * the stand; gap 4.3 of docs/GAPS_FLEET_1109.md), in chunks of 2 MiB:
 * boot RAM index g < CELL_VMEM_LOW_CHUNKS is at chunk g (below 3 GiB), the rest of the boot RAM from
 * CELL_VMEM_HIGH_CHUNK (4 GiB) on; 3..4 GiB is the hole for the PCI window (0xC0000000, d1/dsdt.dsl with
 * CELL_VMEM_PCI_HIGH, manager/sys/cell_dsdt.dsl, the SMP VMM's DSDT made by cell_smp.mk), the IOAPIC, HPET and local
 * APIC. A VMM without the capability has its PCI window at 1 GiB: the manager refuses CREATE above 1 GiB for it.
 * Virtio-mem only: the plug region starts at the next multiple of
 * CELL_VMEM_ALIGN_CHUNKS (a Linux memory block, 128 MiB) above the boot RAM, at 4 GiB if it all fits below 3 GiB.
 * The manager's side: backend.rs `vmem_gpa_chunk` / `vmem_index_at`. */
#define CELL_VMEM_LOW_CHUNKS 1536
#define CELL_VMEM_HIGH_CHUNK 2048
#define CELL_VMEM_ALIGN_CHUNKS 64

/* VMM -> manager requests: message label; arguments in message registers. */
/* RAM index: the guest-physical chunk number for the plain VMM images; with the virtio-mem VMM (B3) boot
 * RAM is 0..boot-1 (below 3 GiB, then from 4 GiB: CELL_VMEM_* above) and block b of the plug region is
 * boot + b */
#define VMM_OP_MEM_REQUEST 1   /* mr0 = RAM index */
#define VMM_OP_MEM_RELEASE 2   /* mr0 = RAM index */
#define VMM_OP_REPORT 3        /* mr0 = VMM_REPORT_*, mr1 = argument */
#define VMM_OP_CONSOLE 4       /* mr0 = number of bytes (1..24), mr1..mr3 = bytes, little-endian */
/* P2: the VM's PCI device (only its own; the manager checks) */
#define VMM_OP_PCI_CFG 5       /* mr0 = offset | width << 8 | write << 16, mr1 = value; reply mr0 = value read */
#define VMM_OP_MEM_COW 7       /* F1: mr0 = RAM index of a shared chunk the guest writes: the VMM gets its own copy */
#define VMM_OP_MSI 6           /* mr0 = MSI-X entry; reply mr0 = host vector, delivered on channel CELL_CH_MSI + entry */
#define VMM_OP_UCTL_RING 8     /* R1 of gap 2.3, the service VM's VMM only: the uno-ctl doorbell (no arguments) */
#define VMM_OP_RING_HOLD 9     /* R3, the service VM's VMM only: mr0 = ring window, mr1 = 1 held by its guest / 0 let go;
                                * R5: mr0 = UCTL_RING_WINDOWS + w is snapshot slot w */
#define VMM_OP_SNAP_FILE 10    /* R5, the service VM's VMM only: mr0 = snapshot slot, mr1 = generation, mr2 = 1 done / 0 failed */
#define VMM_OP_MEM_POPULATE 11 /* gap 5.1: mr0 = RAM index of a deferred chunk the VMM has filled from the snapshot:
                                * the manager maps it for the guest. Once per chunk (again: VMM_E_DENIED) */
#define CELL_CH_MSI 3         /* channels 3..6: MSI-X entries 0..3 of the VM's PCI device */

#define VMM_REPORT_GUEST_POWEROFF 1
#define VMM_REPORT_GUEST_REBOOT 2
#define VMM_REPORT_GUEST_READY 3 /* test hook: mr1 = 0 guest userland is up, else heartbeat number */
#define VMM_REPORT_VMM_FAILED 4  /* the VMM cannot run the guest */
#define VMM_REPORT_VCPUS 5       /* M2: the guest runs exactly vCPUs 0..mr1, the others are stopped */
/* uno-ctl 1.3 (B4). The manager accepts these; no cell VMM sends them yet (no restore, no CPU
 * profile check, no power button in the cell VMM; docs/UNO_CTL.md §5.11-§5.13). */
#define VMM_REPORT_CPU_REFUSED 6       /* the CPU profile is not covered by the host: mr1 = CPU_REFUSED_* code */
#define VMM_REPORT_POWER_UNDELIVERED 7 /* the POWER command could not be delivered to the guest */
/* C5.1 (CELL_CAP_SNAPSHOT). The guest is held (not run) after each of them until CELL_SNAP_OP_RUN. */
#define VMM_REPORT_SNAPSHOT_DONE 8    /* SAVE done: mr1 bits 47:0 = RAM pages stored, bit 63 = failed, bit 48 = drain timeout */
#define VMM_REPORT_RESTORED 9         /* RESTORE: mr1 = 1 the guest state is in place, 0 = refused/failed; gap 5.1: 0 again
                                       * after 1 = a chunk loaded later is damaged, the guest is stopped (RESTORE_FAILED) */
#define VMM_REPORT_RESTORE_COMPLETE 10 /* RESTORE lazy only: all of RAM is in (eager: RESTORED says it); with deferred RAM
                                       * the manager takes it only when every chunk was populated */
/* CLONE_IDENTITY §6.4 (CELL_CAP_FORK_IDENTITY): the identity change of a FORK child is over (the UNO_ID DONE line).
 * mr1 bits 15:0 = code (UNO_IDENTITY_DONE_*: 0 applied, 1 no agent, 2 not everything), bits 47:16 = the bits applied
 * (UNO_IDENTITY_MAC 0x1, UNO_IDENTITY_IPV4 0x10), bits 63:48 = 0. Once, after the child's RUN; the manager takes it
 * only while it waits for one, with applied within what it expects (MAC if guest_mac != 0, IPv4 if guest_ip4 != 0) */
#define VMM_REPORT_IDENTITY_DONE 11
#define VMM_SNAP_DONE_FAILED (1ull << 63)
/* with FAILED only: the disk backend did not drain within cell_config.snap_drain_ms (uno-ctl 1.5 SNAPSHOT_DONE code 2) */
#define VMM_SNAP_DONE_DRAIN_TIMEOUT (1ull << 48)

/* Reply labels. */
#define VMM_OK 0
#define VMM_E_BAD_OP 1
#define VMM_E_BAD_ARG 2
#define VMM_E_DENIED 3
#define VMM_E_NO_MEMORY 4
#define VMM_E_RATE 5

/* Test payload (cell_test.c) only; refused for VMM cells. */
#define TEST_OP_HELLO 0x100
#define TEST_OP_TICK 0x101
#define TEST_OP_RAM 0x102
