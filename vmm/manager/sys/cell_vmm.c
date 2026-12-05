/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm M1: the VMM of a client VM, as a cell the VM manager creates at run time (AMD SVM; Intel VT-x
 * for the P3 passthrough stand, and since gap 1.1 the plain image on VT-x too: docs/M1_VTX.md).
 * Derived from v5/client_vmm.c (itself libvmm d2e3716 examples/virtio_pci). libvmm is unchanged;
 * what differs from the static V5a VMM is where things come from:
 *  - identity and RAM size: the cell configuration the manager wrote (.cell_config), not sdfgen;
 *  - guest RAM: asked from the manager chunk by chunk (2 MiB) over the VMM -> manager interface
 *    before the guest starts; the manager maps each chunk into this cell and into the guest;
 *  - timer: the sDDF timer protocol on channel 1 is answered by the manager;
 *  - no virtio devices and no sDDF queues: the guest's only output is COM1, which this VMM
 *    forwards to the manager line by line (the manager prints it on the debug console);
 *  - the guest kernel and initrd are in the read-only part of the image, shared by all VMs.
 * The guest reports through an I/O port (CELL_STATUS_PORT): 'R' = userland is up, 'H' = heartbeat.
 *
 * Built with -DCELL_SMP against libvmm with the X2 patch (x2/patches/libvmm), this is the VMM of a
 * guest with several vCPUs (stage M2, docs/M2_REPORT.md): one thread per vCPU, created by the
 * manager in the slots libvmm's smp.h names; this (main) thread only serves the channels. The
 * manager's SET_VCPUS arrives as a word in .cell_config plus a notification on CELL_CH_CMD; the
 * guest's agent learns the target from an I/O port (CELL_VCPU_PORT) and tells the VMM there when
 * the guest runs exactly that many CPUs; the VMM then forbids the others and, once their threads
 * have stopped (outside the VMM lock), reports to the manager, which only then takes their budget.
 *
 * Built with -DCELL_VMEM against libvmm with the D1 patches (virtio-mem) and the B3 patch, this is the
 * VMM of a guest whose RAM is resized without a reboot (uno-ctl SET_MEM_MAX, docs/B3_REPORT.md). The
 * guest boots with the RAM of the cell configuration (the VM's ceiling at CREATE: up to 3 GiB below the
 * PCI hole, the rest from 4 GiB, cell.h CELL_VMEM_*; gap 4.3); above it a virtio-mem device offers the
 * rest of the VM's possible RAM in blocks of one chunk (2 MiB). The manager's SET_MEM_MAX arrives as
 * `mem_target` in .cell_config plus a notification on CELL_CH_CMD; the VMM sets the device's requested
 * size to `mem_target` minus the boot RAM; the guest's driver plugs blocks (the VMM asks the manager for
 * the chunk: VMM_OP_MEM_REQUEST with RAM index boot + block) or unplugs them (VMM_OP_MEM_RELEASE: the manager revokes the chunk,
 * which takes it out of the guest and out of this VMM). The manager decides when the change is over:
 * when the RAM the VM holds equals the target, or when the guest stops making progress.
 *
 * uno-ctl 1.3 (V13, docs/V13_VMM_REPORT.md): the words the manager added to .cell_config —
 *  - console_hva/console_size: the VMM writes the guest's COM1 output into the UCON ring there and
 *    kicks the manager (a CONSOLE call with no bytes) instead of sending the bytes;
 *  - power (with cmd_seq): action 1 pulses the Generic Event Device (GED1, IOAPIC pin 20, built with
 *    -DCELL_ACPI_POWER on a libvmm tree with d1/patches 0001: \_S5 and the reset register call back
 *    here, the guest's power-off / reset is reported as GUEST_POWEROFF / GUEST_REBOOT); action 2 types
 *    Ctrl+Alt+Del on the i8042 model (v13/i8042.c, -DCELL_KBD; its 0xFE reset is GUEST_REBOOT too).
 *    Not deliverable (no device in this build, the guest has the IRQ masked): POWER_UNDELIVERED;
 *  - guest_mac/guest_ip4 (at boot and with cmd_seq): the frame filter's state (v13/frame_filter.c;
 *    this VMM has no virtio-net to filter, it keeps and logs the state);
 *  - cpu_profile (-DCELL_CPU_PROFILE, cpuprof/ on a tree with s4/patches 0001): the profile the guest
 *    runs under; checked against this host before the guest starts, a refusal is CPU_REFUSED with
 *    the class and detail of UNO_CTL §6.1 and the guest never starts.
 * The image tells the manager what it can do in cell_config.caps (CELL_CAPS below).
 *
 * C5.1 (-DCELL_SNAP, docs/C5_CELL_SNAPSHOT_DESIGN.md): eager snapshots in the S1 format (s1/snapshot.c)
 * through the manager's snapshot window (cell_config.snap_*): SAVE holds the guest, writes the snapshot
 * into the window and reports SNAPSHOT_DONE; a cell started for RESTORE does not boot Linux but loads
 * the window (CPU profile from its header), reports RESTORED and holds the guest; RUN lets it go on.
 * One vCPU, no virtio-mem (the manager offers the window to this image only, up to 1 GiB of RAM). The guest's beat counter
 * (port 0x5e1, manager/sys/guest_init) is part of the snapshot: after a restore the VMM checks that
 * the guest continues it (UNO_C5 RESUMED ... continued) and did not start again.
 * R5 of gap 2.3 (docs/RING_CONTRACT_1110.md §4): a VM with a disk and a network window is snapshotted too. The
 * devices' guest-facing state (PCI config, virtio registers and queue positions) goes into the snapshot's PCI and
 * VIRTIO records; their sDDF side (the ring windows) is not saved: the restored VM gets new windows with fresh
 * queues and its own backends. That is exact only if nothing of the guest's is in a window, so SAVE first drains
 * the disk with the vCPU off (the backend serves what was taken, libvmm answers the guest; nothing new can come)
 * and plugs it only once no request id is owed (cell_disk_idle(): the fence, the backend then shows its quiesced
 * file); the network needs no drain (libvmm copies a frame and answers the guest in one pass). The drain has a
 * deadline (cell_config.snap_drain_ms, 0 = CELL_SNAP_DRAIN_MS_DEFAULT): this VMM, not the manager, owns it, because
 * only this single thread knows whether it is still waiting or already writing into the window (a manager-side
 * timeout would race s1_save and take the window away under it). The deadline uses the cell's sDDF timer directly
 * (libvmm's guest timeouts are part of the snapshot); a backend that has not answered by then: the fence goes back
 * on (plugged, as on PAUSE), SNAPSHOT_DONE failed | VMM_SNAP_DONE_DRAIN_TIMEOUT, nothing written, the window
 * untouched; the guest stays held until RUN like after any SAVE, and libvmm re-arms its timer at RUN. A restored
 * VM brings its devices up on the new windows before the snapshot is loaded over them, plugged until RUN.
 *
 * Gap 4.3 (CELL_RAM_HIGH: the virtio-mem VMM, and the plain and SMP VMMs built with -DCELL_PCI_HIGH against a DSDT
 * whose PCI window is at 3 GiB): guest RAM up to 3 GiB at 0, the rest from 4 GiB (a second RAM region in the E820
 * map; cell.h CELL_VMEM_*, where the manager maps RAM index g: backend.rs vmem_gpa_chunk), 3..4 GiB the hole for
 * the PCI window, IOAPIC, HPET and local APIC; the image says so with CELL_CAP_RAM_HIGH. Without it the window is
 * at 1 GiB and the manager refuses CREATE above 1 GiB. The guest learns its RAM from uno_ram_mib= on the command
 * line (manager/sys/guest_init, m2_guest_init and b3agent.c compare what Linux got with it).
 *
 * CELLALL (-DCELL_ALL, manager/sys/cell_all.mk, docs/CELL_VMM_ALL.md; written 11.11.2026 in light mode, not built yet):
 * the one image with all of it at once, on the libvmm tree of scripts/cellall/prepare-libvmm.sh (X2 + S3/S4/S5 + D1
 * + V13 + TSC bracket + CMOS wall clock + B3) — CELL_SMP, CELL_VMEM and the plain image's set (CELL_SNAP, CELL_DISK,
 * CELL_NET, CELL_VMGENID, ...). It is the default image (IMAGE_VMM) and says so with CELL_CAP_SMP | CELL_CAP_MEM_PLUG
 * | CELL_CAP_SNAPSHOT_ALL. Differences from the single-purpose images:
 *  - the channels are served under the VMM lock (with several vCPUs this thread enters no guest); with one vCPU
 *    the lock does nothing and the PD's thread is the vCPU, as in the plain image;
 *  - SAVE and HOLD park every vCPU thread (vmm_smp_pause_all; S3's API, AMD tree); each saves its own registers
 *    on its thread (s1_smp_save_vcpu, s1/snapshot.c built with -DS1_SMP), the last one to park writes the
 *    snapshot (after the R5 disk drain); RUN resumes them. With one vCPU the vCPU is also switched off as before;
 *  - RESTORE (a fresh cell): RAM, devices, local APICs, time and the SMP state on this thread before the vCPU
 *    threads start; then every vCPU thread writes its own registers (vmm_smp_each_parked) and the last one
 *    commits the new VM generation ID and reports RESTORED; the vCPUs stay parked until RUN;
 *  - a snapshot has, besides the C5 record, the virtio-mem record (blocks plugged) and CELL_REC_ALL (vCPU and
 *    memory targets); the plugged blocks' pages are chunks after the RAM's (S1 hot-plug chunks). The manager's
 *    window covers RAM + plug region + 1 chunk (backend.rs snap_window_chunks); a RESTORE must be CREATEd with
 *    the snapshot's online vCPUs, and (until the model raises the ceiling at RESTORE) with nothing plugged;
 *  - SET_VCPUS and SET_MEM_MAX that come while the guest is held are applied at RUN.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/tsc.h> /* LIBVMM_TSC_SET_HOST_HZ: the libvmm trees with v13/patches/libvmm/0011 */
#include <libvmm/arch/x86_64/cmos.h>
#if defined(CELL_SNAP) && defined(CELL_DISK)
#include <sddf/timer/client.h> /* the SAVE's drain deadline (snap_drain_arm) */
#endif
#include <libvmm/arch/x86_64/ioports.h>
#if defined(CONFIG_X86_SVM)
#include <libvmm/arch/x86_64/svm.h>
#define cell_exit_stats_print svm_exit_stats_print
#else
/* uno-vmm P3: the same cell on Intel VT-x (board x86_64_generic_vtx, libvmm's VMX backend) */
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/vmcs.h> /* LIBVMM_VMX_HLT_EXIT: libvmm m1v/0001 (gap 1.1) */
#define cell_exit_stats_print vmx_exit_stats_print
#endif
#if defined(CELL_SMP)
#include <libvmm/arch/x86_64/apic.h>
#include <libvmm/arch/x86_64/smp.h>
#endif
#include <sddf/util/printf.h>
#if defined(CELL_COW)
#include <libvmm/arch/x86_64/snapshot.h> /* svm_npf_hook; VT-x: vmx_ept_hook (libvmm s2/0001) */
#endif
#include "cell.h"
#if defined(CELL_VMEM)
#include <libvmm/guest_ram.h>
#include <libvmm/arch/x86_64/linux.h>
#include <libvmm/virtio/mem.h>
#endif
#if defined(P2_PT)
#include <libvmm/arch/x86_64/acpi.h>
#include "passthrough.h"
#include "msix.h"
#endif
#if (defined(CELL_ACPI_POWER) || defined(CELL_SNAP)) && !defined(P2_PT)
#include <libvmm/arch/x86_64/acpi.h>
#endif
#if defined(CELL_KBD)
#include "i8042.h"
#endif
#if defined(CELL_CPU_PROFILE)
#include "cpu_profile.h"
#endif
#include "frame_filter.h"
#if defined(CELL_DISK)
#include "cell_disk.h" /* R2 of gap 2.3: virtio-blk on the disk ring window */
#endif
#if defined(CELL_NET)
#include "cell_net.h" /* R4 of gap 2.3: virtio-net on the network ring window */
#endif
#if defined(CELL_VMGENID)
/* Gap 4.1: D2's ACPI VM Generation ID (d2/vmgenid.c; \_SB.VGEN and \_SB.GED0 in manager/sys/cell_dsdt.dsl): a new
 * ID and a notification at every RESTORE, so a restored VM reseeds its RNG (docs/D2_REPORT.md) */
#if (defined(CELL_SMP) || defined(CELL_VMEM)) && !defined(CELL_ALL)
#error "CELL_VMGENID: the plain VMM only (the ID page is in the first RAM region, the GED pin is 19)"
#endif
#include "vmgenid.h" /* d2/ */
#endif
#if defined(CELL_VSOCK)
/* CLONE_IDENTITY §6.4 (19.11; m1.mk M1_VSOCK=1, the top-level M1S_FORK64=1): virtio-vsock (PCI slot 6, IOAPIC pin 16,
 * guest CID 3; manager/sys/cell_dsdt.dsl with iasl -DCELL_VSOCK) and D1's exec / identity sessions — d1/devices.c
 * built with -DD1_VSOCK_ONLY, the same code U1 ran (and whose answer parser CBMC checks, formal/cbmc/harness_uxr1.c).
 * A fork's child asks the guest agent (d1/guest/uno-agent.c) to take FORK's MAC and IPv4 (UXI2, mask 0x11): with the
 * old ones the V13 filter cuts the child off from everything, MMDS and DHCP included. The device is in the snapshot
 * (S1_REC_VSOCK and its virtio record): the single-vCPU snapshot image only. */
#if defined(CELL_SMP) || defined(CELL_VMEM) || defined(CELL_ALL) || defined(P2_PT) || !defined(CELL_SNAP)
#error "CELL_VSOCK: the single-vCPU snapshot image only (CELL_SNAP; not CELL_SMP, CELL_VMEM, CELL_ALL, P2_PT)"
#endif
#include "d1.h"           /* d1/ */
#include "identity_args.h" /* d1/ */
#endif
#if defined(CELL_SNAP)
#if ((defined(CELL_SMP) || defined(CELL_VMEM)) && !defined(CELL_ALL)) || defined(P2_PT) || !defined(CELL_CPU_PROFILE) \
    || (!defined(CONFIG_X86_SVM) && (defined(CELL_ALL) || !defined(CONFIG_X86_VTX_SNAPSHOT)))
#error "CELL_SNAP: the single-vCPU VMM with CPU profiles only (C5.1; VT-x: a kernel with KernelX86VTXSnapshot), or CELLALL (CELL_ALL, SVM)"
#endif
#include <stddef.h>
#include "snapshot.h" /* s1/ */
#include "snapshot_profile.h" /* s1/: the TSC tolerance and its refusal (docs/TSC_TOLERANCE.md) */
#include "cell_npt.h" /* gap 5.1: the lazy RESTORE by the manager's 2 MiB chunks */
/* layouts shared with the manager (Rust: backend.rs CFG_SNAP_* / SNAP_TOTAL_SIZE_OFF, offset_of! asserts there) */
_Static_assert(offsetof(struct s1_header, total_size) == CELL_SNAP_TOTAL_SIZE_OFF, "the manager reads total_size");
_Static_assert(sizeof(((struct s1_header *)0)->total_size) == 8, "the manager reads total_size as a u64");
_Static_assert(offsetof(struct cell_config, snap_hva) == 160, "backend.rs CFG_SNAP_HVA");
_Static_assert(offsetof(struct cell_config, snap_size) == 168, "backend.rs CFG_SNAP_SIZE");
_Static_assert(offsetof(struct cell_config, snap_op) == 176, "backend.rs CFG_SNAP_OP");
#endif
/* docs/X1_G1_HW.md day 2 (M1S_WAKE_TRACE=1, in M1_VMM_CFLAGS of every cell): only the plain VMM with snapshots, the
 * network and its frame filter traces a restored VM's wake (wake_start) */
#if defined(CELL_WAKE_TRACE) && (!defined(CELL_SNAP) || !defined(CELL_NET) || !defined(CELL_NET_FILTER) || defined(CELL_SMP))
#undef CELL_WAKE_TRACE
#endif

#if defined(CELL_QUIET_WAKE)
/* docs/X1_G1_HW.md day 2 (M1S_QUIET_WAKE=1: manager/sys/m1.mk links this VMM with --wrap=_sddf_putchar): the debug
 * console costs ~57 us a character under nested KVM and ~87 us at 115200 baud on hardware (docs/M1_HW.md), and a
 * restore's start prints ~2000 of them before the guest runs: ~115 ms (~175 ms on hardware) of every wake was this
 * VMM's console (20.11, stand 64 under nested KVM: this VMM's start to the vCPU on 198 -> 113 ms p50, RESUME
 * returned -> RUN 231 -> 146 ms). A VMM started for a RESTORE holds what it prints and puts it out once the guest is back: at its
 * first beat (UNO_C5 RESUMED; a FORK's child: its first beat too), at a PAUSE or SAVE, when start() fails, when the
 * buffer is full, or (day 3) at the first event of this VMM (a guest exit, a notification, a command) CON_HOLD_MAX_MS
 * after its start: a guest that never comes back after its RESTORE still gets its VMM's lines out, before the
 * stand's timeouts (a VM held and destroyed without any event in between loses them: nothing runs here then). The
 * lines are the same, only later (after the service VM's lines of the same wake). */
void __real__sddf_putchar(char character);
static char wq_held[16384];
static size_t wq_len;
static bool wq_hold;

static void wq_release(void)
{
    wq_hold = false;
    for (size_t i = 0; i < wq_len; i++) {
        __real__sddf_putchar(wq_held[i]);
    }
    wq_len = 0;
}

void __wrap__sddf_putchar(char character)
{
    if (wq_hold) {
        if (wq_len < sizeof(wq_held)) {
            wq_held[wq_len++] = character;
            return;
        }
        wq_release();
    }
    __real__sddf_putchar(character);
}
#define CON_HOLD(on) (wq_hold = (on))
#define CON_RELEASE() (wq_hold || wq_len ? wq_release() : (void)0)
/* past the wake (p50 ~0.45 s, max ~0.9 s under nested KVM on the Intel reference machine, 20.11; ~0.1 s on hardware) and the first
 * beat, well before any of the stand's timeouts */
#define CON_HOLD_MAX_MS 3000
#if defined(CELL_SNAP)
static void wq_tick(void);
#define CON_TICK() (wq_hold ? wq_tick() : (void)0)
#else
#define CON_TICK() ((void)0)
#endif
#else
#define CON_HOLD(on) ((void)0)
#define CON_RELEASE() ((void)0)
#define CON_TICK() ((void)0)
#endif

#if defined(CELL_ALL)
#if !defined(CELL_SMP) || !defined(CELL_VMEM) || !defined(CELL_SNAP) || !defined(S1_SMP) || !defined(CELL_VMGENID) \
    || !defined(CELL_DISK) || !defined(CELL_NET)
#error "CELL_ALL: built by manager/sys/cell_all.mk (CELL_SMP, CELL_VMEM, CELL_SNAP with S1_SMP, CELL_VMGENID, CELL_DISK, CELL_NET)"
#endif
#define CELL_CAPS_ALL (CELL_CAP_SMP | CELL_CAP_MEM_PLUG | CELL_CAP_SNAPSHOT_ALL)
#else
#define CELL_CAPS_ALL 0
#endif

/* uno-ctl 1.3: what this build can do (cell_config.caps, read by the manager from the image) */
#if defined(CELL_ACPI_POWER)
#define CELL_CAPS_ACPI CELL_CAP_POWER_ACPI
#else
#define CELL_CAPS_ACPI 0
#endif
#if defined(CELL_KBD)
#define CELL_CAPS_KBD CELL_CAP_POWER_KBD
#else
#define CELL_CAPS_KBD 0
#endif
#if defined(CELL_CPU_PROFILE)
#define CELL_CAPS_PROFILE CELL_CAP_CPU_PROFILE
#else
#define CELL_CAPS_PROFILE 0
#endif
/* CELL_NET_FILTER: libvmm has the TX hook (v13/patches/libvmm/0001), the filter is enforced; otherwise the
 * addresses are only kept and logged (CELL_CAP_GUEST_ADDR alone) */
#if defined(CELL_NET_FILTER)
#define CELL_CAPS_FILTER CELL_CAP_NET_FILTER
#else
#define CELL_CAPS_FILTER 0
#endif
#if defined(CELL_SNAP) && defined(CELL_ALL)
/* gap 5.1 step 1 is the single-vCPU VMM's (docs/SNAP_CELL_51.md §1: no lazy RESTORE of SMP or virtio-mem cells
 * yet, and cell_all.mk links libvmm's guest_ram, not s1/guest_ram_lazy.c): no CELL_CAP_SNAP_LAZY, so the
 * manager never defers this VM's RAM */
#define CELL_CAPS_SNAP CELL_CAP_SNAPSHOT
#elif defined(CELL_SNAP)
/* gap 5.1: and the RAM of a lazy RESTORE on first touch, where the manager deferred it (CELL_SNAP_OP_POPULATE); step 5:
 * FORK, a state-only SAVE and a RESTORE over RAM shared read-only (CELL_SNAP_OP_SHARED), with copy on write: on SVM
 * through svm_npf_hook, on VT-x through vmx_ept_hook (cell_ept below); the VCPU record is the arch's (s1/snapshot.c) */
#if defined(CELL_COW)
#define CELL_CAPS_SNAP (CELL_CAP_SNAPSHOT | CELL_CAP_SNAP_LAZY | CELL_CAP_FORK)
#else
#define CELL_CAPS_SNAP (CELL_CAP_SNAPSHOT | CELL_CAP_SNAP_LAZY)
#endif
#else
#define CELL_CAPS_SNAP 0
#endif
#if defined(CELL_DISK)
#define CELL_CAPS_DISK CELL_CAP_DISK_RING
#else
#define CELL_CAPS_DISK 0
#endif
#if defined(CELL_NET)
#if !defined(CELL_NET_FILTER)
#error "CELL_NET: the network window's frames go through the V13 filter (CELL_NET_FILTER)"
#endif
#define CELL_CAPS_NET CELL_CAP_NET_RING
#else
#define CELL_CAPS_NET 0
#endif
#if defined(CELL_VMEM) || defined(CELL_PCI_HIGH)
#define CELL_RAM_HIGH 1
#define CELL_CAPS_RAM_HIGH CELL_CAP_RAM_HIGH
#else
#define CELL_CAPS_RAM_HIGH 0
#endif
/* uno-ctl 1.6 (docs/GUEST_TIME.md): the CMOS RTC shows cell_config.wall_clock_ns (v13/patches/libvmm/0010) */
#if defined(CMOS_WALL_CLOCK)
#define CELL_CAPS_WALL CELL_CAP_WALL_CLOCK
#else
#define CELL_CAPS_WALL 0
#endif
/* CLONE_IDENTITY §6.4: a FORK child's addresses go to its guest agent over vsock, the end is VMM_REPORT_IDENTITY_DONE */
#if defined(CELL_VSOCK) && defined(CELL_SNAP) && (CELL_CAPS_SNAP & CELL_CAP_FORK)
#define CELL_CAPS_IDENT CELL_CAP_FORK_IDENTITY
#else
#define CELL_CAPS_IDENT 0
#endif
#define CELL_CAPS                                                                                             \
    (CELL_CAP_CONSOLE_RING | CELL_CAP_GUEST_ADDR | CELL_CAPS_ACPI | CELL_CAPS_KBD | CELL_CAPS_PROFILE          \
     | CELL_CAPS_FILTER | CELL_CAPS_SNAP | CELL_CAPS_DISK | CELL_CAPS_NET | CELL_CAPS_RAM_HIGH | CELL_CAPS_WALL \
     | CELL_CAPS_ALL | CELL_CAPS_IDENT)
/* the Generic Event Device of the power button and the keyboard's IRQ (manager/sys/cell_dsdt.dsl, d1/dsdt.dsl) */
#define CELL_GED_PIN 20
#define CELL_KBD_IRQ 1

/* gap 1.1 (docs/M1_VTX.md): on VT-x the plain single-vCPU image (the stand's M1S_VTX=1) and P3's; not the SMP,
 * virtio-mem or CELLALL images yet (their libvmm trees are SVM ones) */
#if !defined(CONFIG_X86_SVM) && !(defined(CONFIG_VTX) && (defined(P2_PT) || !(defined(CELL_SMP) || defined(CELL_VMEM))))
#error "uno-vmm M1 cell VMM: needs a seL4 kernel with KernelX86SVM (board x86_64_generic_svm); VT-x: the plain image or P3 (P2_PT)"
#endif

/* QEMU TCG only (the stand's M1S_TCG=1, -DCELL_QEMU_TCG; never in an image for hardware): with two guests
 * at once the emulator delivers the first 8254 ticks too late for Linux's timer_irq_works() and the guest
 * panics "IO-APIC + timer doesn't work!" (dev machine, 23.10); no_timer_check skips that probe. */
#if defined(CELL_QEMU_TCG)
#define GUEST_CMDLINE_TCG " no_timer_check"
#else
#define GUEST_CMDLINE_TCG ""
#endif
/* Gap 4.1 (-DCELL_G41, M1S_G41=1, docs/GUEST_KERNEL_41.md): the VM boots the product guest kernel; its init
 * (manager/sys/guest_init) checks that kernel under this VMM and reports UNO_G41|TEST lines */
#if defined(CELL_G41)
#define GUEST_CMDLINE_G41 " uno_g41=1"
#else
#define GUEST_CMDLINE_G41 ""
#endif
/* Gap 4.1 (docs/GUEST_KERNEL_41.md §1): net.ifnames=0 keeps the guest's network interface eth0 — under PCI
 * systemd/udev (Ubuntu, the Work rootfs) would name it enp0s4 and the guest's network setup and MMDS config
 * (network_interfaces ["eth0"]) would miss it. The busybox guest of the stand has no udev: it passes it on. */
#if defined(CELL_BENCH)
/* docs/BENCH_PER_CLIENT.md (the "our VM" row, M1S_BENCH): the guest the Firecracker and QEMU rows boot - the same
 * product kernel, no initrd, the root the shared read-only squashfs on the disk window, /agent as PID 1 (its language
 * and ticker from the root's /bench/<k>, its address from uno_net=), the console quiet (loglevel=3: the
 * agent's few lines through /dev/kmsg at level 2; the early console stays: on this VMM it is the only one that
 * reaches the log) */
#define GUEST_CMDLINE "earlyprintk=serial,ttyS0,115200 keep_bootcon console=ttyS0 quiet loglevel=3 tsc=nowatchdog" \
    " net.ifnames=0 root=/dev/vda ro rootfstype=squashfs init=/agent" GUEST_CMDLINE_TCG
#else
#define GUEST_CMDLINE "earlyprintk=serial,ttyS0,115200 keep_bootcon loglevel=5 tsc=nowatchdog net.ifnames=0" \
    GUEST_CMDLINE_TCG GUEST_CMDLINE_G41
#endif
/* V13 stand: boot_arg bit 8 (cell_config.mode & 1) = a guest that does not answer the power button
 * (manager/sys/guest_init does not start pwrbtn): POWER ends by its grace period */
#define GUEST_CMDLINE_DEAF " uno_deaf=1"
/* The stand's PAUSE test (boot_arg bit 9 = cell_config.mode & 2, manager/sel4/ctl/src/pause.rs): the guest
 * keeps its vCPU busy (manager/sys/guest_init), the VMM checks every beat on port 0x5e1 is the last one + 1
 * and that the guest's userland does not start again (UNO_PAUSE FAIL), and says how many it saw */
#define CELL_MODE_PAUSE_TEST 2
#define GUEST_CMDLINE_BUSY " uno_busy=1"
#if !defined(CELL_SMP) && !defined(CELL_VMEM)
#define CELL_PAUSE_TEST (cell_config.mode & CELL_MODE_PAUSE_TEST) /* (other images: mode means other things) */
#else
#define CELL_PAUSE_TEST 0
#endif
#if defined(CELL_SMP)
/* tsc=reliable: one TSC for all vCPUs, no 20 ms TSC warp check at every CPU bring-up (X2) */
#define GUEST_CMDLINE_SMP GUEST_CMDLINE " tsc=reliable maxcpus="
/* QEMU TCG only: a local APIC timer fires at most this often (docs/X2_SMP_DESIGN.md §9); 0 = exact */
#ifndef CELL_TICK_MIN_US
#define CELL_TICK_MIN_US 0
#endif
/* read: bits 6..0 = vCPUs the manager allows, bit 7 = "reported to the manager";
 * write N: "the guest runs exactly CPUs 0..N-1" (the guest's agent) */
#define CELL_VCPU_PORT 0x5e3
#endif

/* Matches the DSDT (CELL_RAM_HIGH, the window at 3 GiB above the RAM's low part: d1/dsdt.dsl built with
 * CELL_VMEM_PCI_HIGH, manager/sys/cell_dsdt.dsl, cell_smp.mk's copy of libvmm virtio_pci_dsdt.dsl; otherwise libvmm
 * virtio_pci_dsdt.dsl as it is, the window at 1 GiB) */
#if defined(CELL_RAM_HIGH)
#define PCI_MMIO_APERATURE_GPA ((uint64_t)CELL_VMEM_LOW_CHUNKS << 21)
_Static_assert(((uint64_t)CELL_VMEM_LOW_CHUNKS << 21) == 0xC0000000ull, "the DSDTs of CELL_RAM_HIGH: the window");
/* the RAM above the PCI hole (cell.h CELL_VMEM_*, the manager maps RAM index g where backend.rs vmem_gpa_chunk says) */
#define RAM_HIGH_GPA ((uint64_t)CELL_VMEM_HIGH_CHUNK << 21)
#else
#define PCI_MMIO_APERATURE_GPA 0x40000000
#endif
#define PCI_MMIO_APERATURE_SIZE 0x80000
/* the RAM the manager gave, MiB (the guest compares what Linux sees with it: guest_init, m2_guest_init, b3agent.c) */
#define GUEST_CMDLINE_RAM " uno_ram_mib="
/* R4: a VM with a network window and an IPv4 address from CREATE: the test guest's agent configures eth0 */
#define GUEST_CMDLINE_NET " uno_net="

#if defined(CELL_VMEM)
/* the plug region above the boot RAM; PCI slot and GSI of the device as in the D1 DSDT (d1/dsdt.dsl) */
#define VMEM_BLOCK (1ul << 21)
/* Linux adds hot-plugged memory in memory blocks of 128 MiB: the region is a multiple of that */
#define VMEM_ALIGN (128ul << 20)
#define VMEM_PCI_SLOT 7
#define VMEM_IOAPIC_PIN 17
#define GUEST_CMDLINE_VMEM GUEST_CMDLINE " uno_b3="
/* mode 2 of the test guest: no virtio-mem driver (the manager must give a change up) */
#define GUEST_NO_VMEM_DRIVER " initcall_blacklist=virtio_mem_driver_init"
#endif
#if defined(CELL_ALL)
/* the guest's init (manager/sys/guest_init) starts the agents of all three: m2agent (vCPUs), b3agent mode 3 (it only
 * reports MemTotal; the virtio-mem driver plugs by itself) and pwrbtn; uno_all=1 is the stand's task switch */
#define GUEST_CMDLINE_ALL " uno_all=1 uno_b3=3"
#endif

#define CELL_STATUS_PORT 0x5e0
/* the guest's beat counter, mod 256, after every 'H' (manager/sys/guest_init); C5.1 checks it */
#define CELL_BEAT_PORT 0x5e1
#define COM1_PORT 0x3f8
#define CHUNK_BITS 21

__attribute__((section(".cell_config"), used)) volatile struct cell_config cell_config = { .caps = CELL_CAPS };

/* Guest images (cell_guest_images.S), read-only */
extern char _guest_kernel_image[];
extern char _guest_kernel_image_end[];
extern char _guest_dsdt_aml[];
extern char _guest_dsdt_aml_end[];
extern char _guest_initrd_image[];
extern char _guest_initrd_image_end[];

static linux_x86_setup_ret_t linux_setup;
static seL4_VCPUContext initial_regs;
static uint64_t heartbeats;
static bool failure_reported; /* start() told the manager why (CPU_REFUSED): no VMM_FAILED on top */

/* ---- uno-ctl 1.3 (V13) state */
static volatile uint8_t *ucon;   /* the console ring (header + data), or NULL */
static uint32_t ucon_size;       /* data bytes, a power of two */
static uint64_t ucon_head;
static uint64_t power_seen;      /* cell_config.power as last acted on */
static uint64_t guest_mac_seen, guest_ip4_seen;
static struct frame_filter filter;
#if defined(CELL_KBD)
static struct i8042 kbd;
#endif
#if !defined(CELL_SMP) && !defined(CELL_VMEM)
static char guest_cmdline[sizeof(GUEST_CMDLINE) + sizeof(GUEST_CMDLINE_DEAF) + sizeof(GUEST_CMDLINE_BUSY)
                          + sizeof(GUEST_CMDLINE_RAM) + 8 + sizeof(GUEST_CMDLINE_NET) + 16];
#endif
static uint64_t pause_beats; /* PAUSE test: beats seen, all in order */
static uint8_t pause_beat;   /* ... the last one */
static bool pause_ready;     /* ... 'R' seen */

#if defined(CELL_SMP)
/* All under the VMM lock. */
static uint64_t cmd_seq_seen;
static size_t vcpu_target;    /* the manager's latest word */
static bool vcpu_reported;    /* ... and the guest's answer has been passed on */
static uint64_t vcpu_cmd_tsc; /* when that word came */
#if !defined(CELL_ALL)
static char guest_cmdline[sizeof(GUEST_CMDLINE_SMP) + 4 + sizeof(GUEST_CMDLINE_RAM) + 8];
#endif
#endif
#if defined(CELL_VMEM)
static struct virtio_mem_device vmem;
static bool vmem_on; /* the device exists (the VM has RAM to plug) */
static uint64_t vmem_boot_chunks;
static uint64_t vmem_seq_seen; /* (CELLALL: cmd_seq_seen is the vCPU command's) */
static uint64_t vmem_cmd_tsc;  /* when the latest target came */
static bool vmem_settled;      /* plugged = requested since then (logged once) */
/* blocks backed by a chunk of the manager (a release the manager refused leaves one backed) */
static uint64_t vmem_held[(VIRTIO_MEM_MAX_BLOCKS + 63) / 64];
static uint64_t vmem_requests, vmem_releases, vmem_rate_waits, vmem_refusals;
static uint64_t vmem_gpa; /* where the plug region starts */
#if !defined(CELL_ALL)
static char guest_cmdline[sizeof(GUEST_CMDLINE_VMEM) + 4 + sizeof(GUEST_CMDLINE_RAM) + 8 + sizeof(GUEST_NO_VMEM_DRIVER)];
#endif
#endif
#if defined(CELL_ALL)
static char guest_cmdline[sizeof(GUEST_CMDLINE_SMP) + 4 + sizeof(GUEST_CMDLINE_ALL) + sizeof(GUEST_CMDLINE_RAM) + 8
                          + sizeof(GUEST_CMDLINE_NET) + 16];
#endif

static uint64_t mgr_call(uint64_t op, uint16_t count, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3)
{
    microkit_mr_set(0, a0);
    microkit_mr_set(1, a1);
    microkit_mr_set(2, a2);
    microkit_mr_set(3, a3);
    return microkit_msginfo_get_label(microkit_ppcall(CELL_CH_MANAGER, microkit_msginfo_new(op, count)));
}

#if defined(P2_PT)
/* P2: the passed-through device (p1/passthrough.c, p1/msix.c) through the manager. Its configuration
 * space: only this VM's device, writes only to Command and MSI-X Message Control (the manager refuses
 * the rest). Same QEMU device and addresses as the static stand (p1/meta.py), so the BARs are known. */
uint32_t p1_host_cfg_read32(uint8_t off)
{
    if (mgr_call(VMM_OP_PCI_CFG, 2, (off & 0xFC) | 4 << 8, 0, 0, 0) != VMM_OK) {
        return 0xFFFFFFFFu;
    }
    return microkit_mr_get(0);
}

void p1_host_cfg_write32(uint8_t off, uint32_t val)
{
    uint64_t r = mgr_call(VMM_OP_PCI_CFG, 2, (off & 0xFC) | 4 << 8 | 1 << 16, val, 0, 0);
    static int refused;
    if (r != VMM_OK && refused++ < 4) {
        LOG_VMM_ERR("P2: the manager refused a write to configuration offset 0x%x (%lu)\n", off, r);
    }
}

void p1_cell_bars(struct p1_bar bars[6])
{
    bars[4] = (struct p1_bar) { .addr = P1_PT_BAR_PADDR, .size = 0x4000, .is64 = true };
    bars[1] = (struct p1_bar) { .addr = P1_MSIX_PADDR, .size = 0x1000 };
}

uint8_t p1_msix_issue(int entry)
{
    if (mgr_call(VMM_OP_MSI, 1, entry, 0, 0, 0) != VMM_OK) {
        return 0;
    }
    return microkit_mr_get(0);
}
#endif

/* ---- uno-ctl 1.3: the console ring (docs/UNO_CTL.md §5.2b): header 64 bytes — "UCON", u32 size, u64 head
 * (bytes written in all; stored after the data it covers) — then the data, byte n at 64 + n mod size.
 * Only this VMM writes; a reader that falls behind by more than `size` sees it by `head`. */
static void ucon_init(void)
{
    uint64_t hva = cell_config.console_hva, bytes = cell_config.console_size;
    if (hva == 0 || bytes < 64 + 4096) {
        return;
    }
    uint32_t size = 1u << 31;
    while ((uint64_t)size > bytes - 64) {
        size >>= 1;
    }
    volatile uint8_t *r = (volatile uint8_t *)hva;
    for (unsigned i = 0; i < 64; i++) {
        r[i] = 0;
    }
    *(volatile uint32_t *)(r + 4) = size;
    __atomic_store_n((volatile uint32_t *)r, 0x4e4f4355u /* "UCON" */, __ATOMIC_RELEASE);
    ucon = r;
    ucon_size = size;
    ucon_head = 0;
    LOG_VMM("UNO_V13 console ring at 0x%lx: %u bytes of data (window %lu bytes)\n", hva, size, bytes);
}

static void ucon_putc(uint8_t c)
{
    ucon[64 + (ucon_head & (ucon_size - 1))] = c;
    ucon_head++;
    __atomic_store_n((volatile uint64_t *)(ucon + 8), ucon_head, __ATOMIC_RELEASE);
}

/* COM1 output of the guest: into the console ring (then a kick: a CONSOLE call with no bytes, for the
 * stand's reader), or sent to the manager up to 24 bytes at a time. */
static uint8_t con_buf[24];
static unsigned con_len;

static void console_flush(void)
{
    uint64_t w[3] = { 0, 0, 0 };
    if (con_len == 0) {
        return;
    }
    if (ucon) {
        con_len = 0;
        mgr_call(VMM_OP_CONSOLE, 4, 0, 0, 0, 0);
        return;
    }
    for (unsigned i = 0; i < con_len; i++) {
        w[i / 8] |= (uint64_t)con_buf[i] << (8 * (i % 8));
    }
    mgr_call(VMM_OP_CONSOLE, 4, con_len, w[0], w[1], w[2]);
    con_len = 0;
}

static void console_putc(uint8_t c)
{
    if (ucon) {
        ucon_putc(c);
    } else {
        con_buf[con_len] = c;
    }
    con_len++;
    if (c == '\n' || con_len == sizeof(con_buf)) {
        console_flush();
    }
}

/* ---- uno-ctl 1.3: POWER. The guest's own power-off / reset ends the VM: the manager kills this cell
 * inside the report call (as with the heartbeat test hook below). */
static void report_guest_power(unsigned req, const char *source)
{
    LOG_VMM("UNO_V13 EVENT guest_%s source=\"%s\"\n", req == 1 ? "poweroff" : "reboot", source);
    uint64_t r = mgr_call(VMM_OP_REPORT, 2, req == 1 ? VMM_REPORT_GUEST_POWEROFF : VMM_REPORT_GUEST_REBOOT, 0, 0, 0);
    LOG_VMM_ERR("UNO_V13: the manager did not stop this VM on its %s (%lu)\n", req == 1 ? "power-off" : "reset", r);
}

#if defined(CELL_ACPI_POWER)
/* d1/patches/libvmm/0001: \_S5 written to PM1a_CNT, the reset register, a triple fault (inside the VM exit) */
static void guest_power(enum acpi_guest_power_request req, const char *source)
{
    report_guest_power(req == ACPI_GUEST_POWER_OFF ? 1 : 2, source);
}
#endif

#if defined(CELL_KBD)
static bool kbd_irq(void *cookie)
{
    return virq_inject(X86_IOAPIC_IRQ_ROUTE(0, CELL_KBD_IRQ));
}

/* ports 0x60 and 0x64 (one handler each: cookie = the port) */
static bool kbd_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx, void *cookie)
{
    uint16_t port = (uint16_t)(uintptr_t)cookie;
    if (pio_fault_is_write(qualification)) {
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        i8042_write(&kbd, port, v & 0xff);
        if (i8042_take_reset(&kbd)) {
            report_guest_power(2, "i8042 pulse reset");
        }
    } else {
        pio_emulate_read(qualification, vctx, i8042_read(&kbd, port));
    }
    return true;
}
#endif

static void power_undelivered(const char *why)
{
    LOG_VMM("UNO_V13 POWER %lu not delivered: %s\n", cell_config.power & 0xff, why);
    mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_POWER_UNDELIVERED, 0, 0, 0);
}

/* A new `power` word (with cmd_seq): press the button the manager names. */
static void power_command(void)
{
    uint64_t w = cell_config.power;
    if (w == power_seen) {
        return;
    }
    power_seen = w;
    unsigned action = w & 0xff;
    if (action == 1) {
#if defined(CELL_ACPI_POWER)
        /* edge (GED1 _CRS): false if the guest has the pin masked (no GED driver yet) */
        if (virq_inject(X86_IOAPIC_IRQ_ROUTE(0, CELL_GED_PIN))) {
            LOG_VMM("UNO_V13 POWER 1 (command %lu): ACPI power button pressed (GED1, pin %d)\n", w >> 8, CELL_GED_PIN);
        } else {
            power_undelivered("the guest has the GED pin masked");
        }
#else
        power_undelivered("this VMM build has no ACPI power button");
#endif
    } else if (action == 2) {
#if defined(CELL_KBD)
        enum i8042_press r = i8042_ctrl_alt_del(&kbd);
        if (r == I8042_DELIVERED) {
            LOG_VMM("UNO_V13 POWER 2 (command %lu): Ctrl+Alt+Del typed on the i8042\n", w >> 8);
        } else {
            power_undelivered(r == I8042_NO_DRIVER ? "the guest has no keyboard driver up"
                              : r == I8042_FIFO_FULL ? "the guest does not read its keyboard" : "the guest has IRQ 1 masked");
        }
#else
        power_undelivered("this VMM build has no keyboard controller");
#endif
    } else {
        power_undelivered("unknown action");
    }
}

/* ---- uno-ctl 1.3: SET_GUEST_ADDR (and the addresses of CREATE): the frame filter's state (v13/frame_filter.c).
 * With CELL_NET_FILTER libvmm's virtio-net asks uno_net_tx_filter() about every frame the guest transmits
 * (v13/patches/libvmm/0001); on the M1 stand that is the network ring window's virtio-net (R4, CELL_NET),
 * whose window's header gets the drop counters too (the per-reason counters are logged with the stop). */
#if defined(CELL_WAKE_TRACE)
static void wake_tx(const uint8_t *f, size_t len);
#endif
#if defined(CELL_NET_FILTER)
bool uno_net_tx_filter(const void *frame, size_t len)
{
    enum frame_filter_drop v = frame_filter_check(&filter, frame, len);
#if defined(CELL_WAKE_TRACE)
    wake_tx(frame, len);
#endif
#if defined(CELL_NET)
    if (v != FF_PASS) {
        cell_net_dropped(v);
    }
#endif
    return v == FF_PASS;
}
#endif

static void addr_command(bool boot)
{
    uint64_t mac = cell_config.guest_mac, ip = cell_config.guest_ip4;
    if (!boot && mac == guest_mac_seen && ip == guest_ip4_seen) {
        return;
    }
    guest_mac_seen = mac;
    guest_ip4_seen = ip;
    uint8_t m[6], i4[4];
    for (unsigned i = 0; i < 6; i++) {
        m[i] = mac >> (8 * i);
    }
    for (unsigned i = 0; i < 4; i++) {
        i4[i] = ip >> (8 * i);
    }
    frame_filter_set(&filter, m, i4);
#if defined(CELL_NET)
    if (!boot && filter.mac_armed) {
        cell_net_set_mac(m); /* the device shows the new address (I1) */
    }
#endif
    LOG_VMM("UNO_V13 filter mac=%02x:%02x:%02x:%02x:%02x:%02x ip=%u.%u.%u.%u %s%s\n", m[0], m[1], m[2], m[3], m[4], m[5],
            i4[0], i4[1], i4[2], i4[3],
            frame_filter_armed(&filter) ? "armed" : (filter.mac_armed || filter.ip4_armed) ? "half" : "unarmed",
            boot ? " (boot)" : "");
}

/* A command notification: the 1.3 words (every variant), then the image's own (SET_VCPUS, SET_MEM_MAX). */
static void v13_command(void)
{
    power_command();
    addr_command(false);
}

#if defined(CELL_CPU_PROFILE) && !defined(CELL_SNAP)
/* cpuprof/cpu_profile.c hashes with s1_hash() of s1/snapshot.c, which this VMM does not link: the same
 * function (64-bit words, murmur-style mixing; cpuprof/gen.py computes it in Python). With CELL_SNAP
 * s1/snapshot.c is linked and has the original. */
uint64_t s1_hash(const void *p, size_t n, uint64_t seed)
{
    const uint64_t *w = p;
    uint64_t h = seed ^ 0x9e3779b97f4a7c15ull ^ (n * 0xff51afd7ed558ccdull);
    for (size_t i = 0; i < n / 8; i++) {
        uint64_t k = w[i] * 0x87c37b91114253d5ull;
        k = (k << 31) | (k >> 33);
        h ^= k * 0x4cf5ad432745937full;
        h = ((h << 27) | (h >> 37)) * 5 + 0x52dce729;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ull;
    h ^= h >> 33;
    return h;
}
#endif

#if defined(CELL_CPU_PROFILE)
/* Before guest_init(): the profile CREATE named (by hash; 0 = the build's default; C5.1 restore: the
 * snapshot's unless CREATE named one), and whether this host covers it. A refusal goes to the manager
 * with its class and detail (UNO_CTL §6.1): the VM stops with reason 7, the guest never starts. */
static bool profile_start(uint64_t want)
{
    char why[CPU_PROFILE_WHY];
    const char *name = NULL;
    uint32_t version = 0;
    if (want != 0) {
        const struct cpu_profile *p = cpu_profile_by_hash(want);
        if (!p) {
            char known[128];
            cpu_profile_known(known, sizeof(known));
            LOG_VMM_ERR("CPU_PROFILE_UNSUPPORTED: no profile with hash 0x%016lx on this VMM (knows %s)\n", want, known);
            mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_CPU_REFUSED, (uint64_t)CPU_PROFILE_REFUSED_UNKNOWN << 56, 0, 0);
            failure_reported = true;
            return false;
        }
        name = p->name;
        version = p->version;
    }
    if (!cpu_profile_select(name, version, why) || !cpu_profile_host_covers(cpu_profile_current(), why)) {
        LOG_VMM_ERR("CPU_PROFILE_UNSUPPORTED: %s\n", why);
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_CPU_REFUSED, cpu_profile_refusal(), 0, 0);
        failure_reported = true;
        return false;
    }
    cpu_profile_print();
    LOG_VMM("UNO_V13 CPU profile %s v%u hash 0x%016lx: %s\n", cpu_profile_current()->name, cpu_profile_current()->version,
            cpu_profile_hash(cpu_profile_current()),
            want == cell_config.cpu_profile ? (want ? "named by CREATE" : "the build's default") : "the snapshot's");
    return true;
}
#endif

/* Just enough of a 16550 for Linux's earlyprintk=serial: THR writes go out, LSR says "transmitter empty". */
static bool com1_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                        void *cookie)
{
    static uint8_t lcr;
    if (pio_fault_is_write(qualification)) {
        uint32_t v;
        pio_get_write_data(qualification, vctx, &v);
        if (port_offset == 0 && !(lcr & 0x80)) {
            console_putc(v & 0xff);
        } else if (port_offset == 3) {
            lcr = v;
        }
    } else {
        uint32_t v = 0;
        if (port_offset == 5) {
            v = 0x60;
        } else if (port_offset == 3) {
            v = lcr;
        }
        pio_emulate_read(qualification, vctx, v);
    }
    return true;
}

#if defined(CELL_SNAP)
static void snap_beat(uint8_t v);
static void snap_guest_ready(void);
#endif

static bool status_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                               void *cookie)
{
    if (pio_fault_is_write(qualification) && port_offset == CELL_BEAT_PORT - CELL_STATUS_PORT) {
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        if (CELL_PAUSE_TEST) {
            if (pause_beats != 0 && (uint8_t)v != (uint8_t)(pause_beat + 1)) {
                LOG_VMM_ERR("UNO_PAUSE FAIL: guest beat %u after %u (after %lu in order)\n", v & 0xff, pause_beat,
                            pause_beats);
            }
            pause_beat = v;
            if (++pause_beats % 8 == 0) {
                LOG_VMM("UNO_PAUSE beat %lu: every beat the last one + 1\n", pause_beats);
            }
        }
#if defined(CELL_SNAP)
        snap_beat(v & 0xff);
#endif
    } else if (pio_fault_is_write(qualification)) {
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        if ((v & 0xff) == 'R' && CELL_PAUSE_TEST && pause_ready) {
            LOG_VMM_ERR("UNO_PAUSE FAIL: the guest's userland started again\n");
        }
        if ((v & 0xff) == 'R') {
            pause_ready = true;
#if defined(CELL_SNAP)
            snap_guest_ready();
#endif
            mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_GUEST_READY, 0, 0, 0);
        } else if ((v & 0xff) == 'H') {
            mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_GUEST_READY, ++heartbeats, 0, 0);
            /* Test hook (cell_config.arg = N): report the guest as powered off after N heartbeats.
             * A real power-off (ACPI S5) is not modelled by libvmm on x86 yet. */
            if (cell_config.arg != 0 && heartbeats == cell_config.arg) {
                mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_GUEST_POWEROFF, 0, 0, 0);
            }
        } else {
            cell_exit_stats_print();
        }
    } else {
        pio_emulate_read(qualification, vctx, port_offset == 0 ? 0x5e : 0);
    }
    return true;
}

#if defined(CELL_SMP) || defined(CELL_VMEM)
static uint64_t tsc_to_us(uint64_t tsc)
{
    return tsc * 1000 / (guest_time_tsc_hz() / 1000);
}
#endif

#if defined(CELL_VMEM)
/* A call about RAM index `index`; the manager's rate limit for VMMs (20 000/s, burst 8 192) is
 * waited out here: a refused plug would make Linux try again only after 50 s or more. */
static uint64_t vmem_call(uint64_t op, uint64_t index)
{
    for (int tries = 0;; tries++) {
        uint64_t r = mgr_call(op, 1, index, 0, 0, 0);
        if (r != VMM_E_RATE || tries >= 100) {
            return r;
        }
        vmem_rate_waits++;
        uint64_t until = guest_time_tsc_now() + guest_time_tsc_hz() / 2000; /* 0.5 ms: 10 tokens */
        while (guest_time_tsc_now() < until) {
        }
    }
}

static bool vmem_is_held(uint32_t b)
{
    return (vmem_held[b / 64] >> (b % 64)) & 1;
}

/* After every exit of the guest: a plug or unplug request may have reached the target. */
static void vmem_progress(void)
{
    if (vmem_on && !vmem_settled && vmem.config.plugged_size == vmem.config.requested_size) {
        vmem_settled = true;
        LOG_VMM("B3 MEM %lu MiB plugged = requested: guest RAM %lu MiB, %lu us after the manager's command "
                "(TCG emulation, not hardware); calls: %lu requests, %lu releases, %lu rate waits, %lu refused\n",
                vmem.config.plugged_size >> 20, (vmem_boot_chunks << CHUNK_BITS >> 20) + (vmem.config.plugged_size >> 20),
                tsc_to_us(guest_time_tsc_now() - vmem_cmd_tsc), vmem_requests, vmem_releases, vmem_rate_waits,
                vmem_refusals);
    }
}

/* virtio-mem: the guest plugs block b — back it with a chunk of the manager */
static bool vmem_plug(struct virtio_mem_device *dev, uint32_t b)
{
    if (vmem_is_held(b)) {
        return true;
    }
    uint64_t r = vmem_call(VMM_OP_MEM_REQUEST, vmem_boot_chunks + b);
    if (r != VMM_OK) {
        /* the ceiling (the manager has not raised it, or gave the change up), the pool */
        if (vmem_refusals++ < 8) {
            LOG_VMM_ERR("B3: the manager refused RAM for block %u: %lu\n", b, r);
        }
        return false;
    }
    vmem_requests++;
    vmem_held[b / 64] |= 1ull << (b % 64);
    return true;
}

/* virtio-mem: the guest unplugged block b — give the chunk back (the manager revokes it: it is gone
 * from the guest and from this VMM) */
static void vmem_unplug(struct virtio_mem_device *dev, uint32_t b)
{
    if (!vmem_is_held(b)) {
        return;
    }
    uint64_t r = vmem_call(VMM_OP_MEM_RELEASE, vmem_boot_chunks + b);
    if (r != VMM_OK) {
        if (vmem_refusals++ < 8) {
            LOG_VMM_ERR("B3: the manager refused the release of block %u: %lu\n", b, r);
        }
        return;
    }
    vmem_releases++;
    vmem_held[b / 64] &= ~(1ull << (b % 64));
}

static const struct virtio_mem_ops vmem_ops = { .plug = vmem_plug, .unplug = vmem_unplug };

/* The device's requested size for a target of `bytes` of guest RAM. */
static void vmem_set_target(uint64_t bytes)
{
    uint64_t boot = vmem_boot_chunks << CHUNK_BITS;
    uint64_t want = bytes > boot ? bytes - boot : 0;
    if (want > vmem.config.usable_region_size) {
        want = vmem.config.usable_region_size;
    }
    want &= ~(VMEM_BLOCK - 1);
    vmem_cmd_tsc = guest_time_tsc_now();
    vmem_settled = false;
    if (!virtio_mem_set_requested_size(&vmem, want)) {
        LOG_VMM_ERR("B3: requested size 0x%lx refused by the device\n", want);
        return;
    }
    LOG_VMM("B3 MEM SET target %lu MiB (command %lu): requested %lu MiB above the boot RAM, %lu MiB plugged now\n",
            bytes >> 20, vmem_seq_seen, want >> 20, vmem.config.plugged_size >> 20);
    vmem_progress();
}

static void vmem_command(void)
{
    uint64_t seq = cell_config.cmd_seq;
    if (seq == vmem_seq_seen) {
        return;
    }
    vmem_seq_seen = seq;
    /* a command of another kind (POWER, SET_GUEST_ADDR) bumps cmd_seq too: only a new target is ours */
    static uint64_t mem_target_seen;
    if (vmem_on && cell_config.mem_target != mem_target_seen) {
        mem_target_seen = cell_config.mem_target;
        vmem_set_target(mem_target_seen);
    }
}

/* The guest-physical start of the plug region of a guest that boots with `boot_chunks` (backend.rs
 * vmem_region_chunk). */
static uint64_t vmem_region_gpa(uint64_t boot_chunks)
{
    uint64_t high = boot_chunks > CELL_VMEM_LOW_CHUNKS ? boot_chunks - CELL_VMEM_LOW_CHUNKS : 0;
    uint64_t align = CELL_VMEM_ALIGN_CHUNKS;
    return RAM_HIGH_GPA + (((high + align - 1) / align * align) << CHUNK_BITS);
}

/* After guest_init, before the images (the E820 map must have the boot RAM, not the region). */
static bool vmem_init(void)
{
    uint64_t possible = cell_config.ram_possible, boot = cell_config.ram_max;
    vmem_boot_chunks = boot >> CHUNK_BITS;
    vmem_gpa = vmem_region_gpa(vmem_boot_chunks);
    /* guest RAM regions: 0 below 3 GiB, 1 (if the boot RAM is larger) from 4 GiB — both in the E820
     * map — then the plug region, which is not */
    linux_e820_max_ram_regions = vmem_boot_chunks > CELL_VMEM_LOW_CHUNKS ? 2 : 1;
    if (possible <= boot) {
        LOG_VMM("B3: guest boots with %lu MiB (%lu MiB of it from 4 GiB); no RAM to plug (possible = boot)\n",
                boot >> 20, boot > PCI_MMIO_APERATURE_GPA ? (boot - PCI_MMIO_APERATURE_GPA) >> 20 : 0);
        return true;
    }
    uint64_t usable = possible - boot;
    uint64_t region = (usable + VMEM_ALIGN - 1) & ~(VMEM_ALIGN - 1);
    if (region / VMEM_BLOCK > VIRTIO_MEM_MAX_BLOCKS) {
        LOG_VMM_ERR("B3: %lu MiB to plug, the device takes %lu at most\n", usable >> 20,
                    (uint64_t)VIRTIO_MEM_MAX_BLOCKS * (VMEM_BLOCK >> 20));
        return false;
    }
    if (!guest_ram_add_region((struct guest_ram_region) {
            .gpa_start = vmem_gpa, .size = region, .vmm_vaddr = (void *)(cell_config.ram_hva + vmem_gpa) })) {
        LOG_VMM_ERR("B3: no room for the plug region\n");
        return false;
    }
    if (!virtio_pci_mem_init(&vmem, 0, VMEM_PCI_SLOT, X86_IOAPIC_IRQ_ROUTE(0, VMEM_IOAPIC_PIN), vmem_gpa, region,
                             VMEM_BLOCK, &vmem_ops, NULL)) {
        LOG_VMM_ERR("B3: virtio-mem device not created\n");
        return false;
    }
    vmem.config.usable_region_size = usable;
    vmem_on = true;
    vmem_seq_seen = cell_config.cmd_seq;
    LOG_VMM("B3: guest boots with %lu MiB (%lu MiB of it from 4 GiB); virtio-mem region %lu MiB at 0x%lx (%lu MiB "
            "usable, blocks of 2 MiB)\n",
            boot >> 20, boot > PCI_MMIO_APERATURE_GPA ? (boot - PCI_MMIO_APERATURE_GPA) >> 20 : 0, region >> 20,
            vmem_gpa, usable >> 20);
    /* a SET_MEM_MAX before the guest's driver is up: the driver reads the size when it starts */
    vmem_set_target(cell_config.mem_target);
    return true;
}
#endif

#if defined(CELL_ALL)
/* CELLALL: with several vCPUs fault() is not called (each vCPU thread handles its own exits): a plug or unplug
 * that reached the target is seen before every VMEnter instead (libvmm's weak hook; vCPU thread, lock held) */
void vmm_vcpu_before_enter(size_t v)
{
    vmem_progress();
    /* a vCPU started by a SIPI after a RESTORE: the guest's TSC offset (and ratio, restored dormant) */
    s1_smp_vcpu_enters(v);
}
#endif

#if defined(CELL_SMP)
/* A new command from the manager (main thread, VMM lock held). Up: the new vCPUs already have
 * their budget; allow them now, the guest's agent brings them online. Down: nothing yet, the
 * guest must let go of the CPUs first. */
static void vcpu_command(void)
{
    uint64_t seq = cell_config.cmd_seq;
    if (seq == cmd_seq_seen) {
        return;
    }
    cmd_seq_seen = seq;
    size_t n = cell_config.vcpu_target;
    if (n == vcpu_target) {
        return; /* a command of another kind (POWER, SET_GUEST_ADDR) bumps cmd_seq too */
    }
    if (n < 1 || n > x86_num_vcpus) {
        LOG_VMM_ERR("M2: the manager asks for %lu vCPUs of %lu\n", n, x86_num_vcpus);
        return;
    }
    vcpu_target = n;
    vcpu_reported = false;
    vcpu_cmd_tsc = guest_time_tsc_now();
    for (size_t v = 1; v < n; v++) {
        if (!x86_vcpus[v].allowed) {
            vmm_vcpu_set_allowed(v, true);
        }
    }
    LOG_VMM("M2 SET_VCPUS %lu (command %lu): vCPUs 0..%lu allowed, waiting for the guest\n", n, seq, n - 1);
}

/* The guest's agent (a vCPU thread, VMM lock held). */
static bool vcpu_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                             void *cookie)
{
    if (!pio_fault_is_write(qualification)) {
        pio_emulate_read(qualification, vctx, (vcpu_target & 0x7f) | (vcpu_reported ? 0x80 : 0));
        return true;
    }
    uint32_t w = 0;
    pio_get_write_data(qualification, vctx, &w);
    size_t n = w & 0x7f;
    if (n != vcpu_target || vcpu_reported) {
        return true;
    }
    /* the guest has taken the CPUs above n offline: forbid them; a forbidden vCPU's thread stops
     * it (as an INIT would) the next time it runs, outside the guest */
    size_t ready = 0;
    for (size_t v = 0; v < x86_num_vcpus; v++) {
        struct x86_vcpu *c = &x86_vcpus[v];
        if (v < n) {
            ready += vmm_vcpu_is_started(v);
        } else {
            if (c->allowed) {
                vmm_vcpu_set_allowed(v, false);
            }
            ready += c->wait_sipi;
        }
    }
    if (ready != x86_num_vcpus) {
        /* not yet: the agent asks again; every vCPU above n must have stopped first, so that the
         * manager, which takes their budget away on our report, never stops a thread that holds
         * the VMM lock */
        return true;
    }
    vcpu_reported = true;
    uint64_t us = tsc_to_us(guest_time_tsc_now() - vcpu_cmd_tsc);
    LOG_VMM("M2 VCPUS %lu applied: the guest runs CPUs 0..%lu, the others are stopped; %lu us after the manager's "
            "command (TCG emulation, not hardware)\n", n, n - 1, us);
    uint64_t r = mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_VCPUS, n, 0, 0);
    if (r != VMM_OK) {
        LOG_VMM_ERR("M2: the manager refused the vCPU report: %lu\n", r);
    }
    return true;
}
#endif

#if defined(CELL_SNAP)
/* ---- C5.1: snapshots through the manager's window ---- */
#define CELL_REC_C5 17 /* s1_ext_rec type: this VMM's own state (above the U1 records 15, 16) */
#if defined(CELL_ALL)
#define CELL_REC_ALL 18 /* CELLALL: the vCPU and memory targets of the guest at the snapshot */
struct cell_all_state {
    uint64_t vcpu_target;   /* vCPUs the guest runs (the manager's last SET_VCPUS, or CREATE's online) */
    uint64_t vcpu_possible; /* x86_num_vcpus */
    uint64_t boot_chunks;   /* RAM the guest booted with (below the plug region) */
    uint64_t plugged;       /* bytes of the plug region plugged */
};
static struct cell_all_state all_rec;
static struct d1_vmem_state vmem_rec;
static bool save_wanted;     /* SAVE came while the vCPUs were still parking: the last one to park saves */
static bool restore_failed;  /* a vCPU refused its registers at RESTORE */
#endif
struct c5_state {
    uint64_t guest_beat; /* the guest's beat counter (port 0x5e1), unwrapped */
    uint64_t heartbeats; /* 'H' seen */
    uint64_t flags;      /* bit 0: a beat seen, bit 1: 'R' seen */
    uint64_t seq;        /* snapshots in this guest's lineage */
};
static struct c5_state c5_rec;
static uint64_t guest_beat;
static bool beat_seen, ready_seen;
static uint64_t snap_seq;
static uint64_t snap_op_seen;
static bool held;          /* the manager holds the guest (SAVE, RESTORE until RUN) */
static bool held_was_on;   /* ... and the vCPU was running (not halted) when it was taken */
static bool check_pending; /* restored: the guest's next beat must continue the snapshot's */
static uint64_t beat_at_save;
static bool beat_at_save_seen;
/* gap 5.1 step 5: this VM is a fork's source or child since its last FORK: every beat must be the last + 1 (the first
 * one after the fork: as after a RESTORE). A guest whose RAM another one writes (the copy on write broken) does not
 * count on: "UNO_F5 FAIL" (or its kernel dies). */
enum { FORK_NONE, FORK_SOURCE, FORK_CHILD };
static unsigned fork_role;
static bool fork_first;     /* the next beat is the first since the fork */
static bool fork_bad;       /* a beat out of order since the fork */
static uint64_t fork_beats; /* beats since the fork, in order */
static const char *const fork_name[] = { "-", "source", "child" };
static struct s1_vmm_devices snap_devs;
#if defined(CELL_DISK)
static bool save_pending; /* R5: SAVE waits for the disk to drain */
static uint64_t drain_deadline_tsc; /* ... until then (guest_time_tsc_now()), then it is given up */
static uint64_t drain_ms;           /* ... the deadline it was given, ms (for the log) */
static bool timer_borrowed;         /* the sDDF timer was armed here: libvmm's idea of it is stale until RUN */
#endif

static bool c5_save(void *buf)
{
    struct c5_state *r = buf;
    *r = (struct c5_state) { .guest_beat = guest_beat, .heartbeats = heartbeats,
                             .flags = (beat_seen ? 1 : 0) | (ready_seen ? 2 : 0), .seq = snap_seq + 1 };
    return true;
}

static bool c5_restore(const void *buf)
{
    const struct c5_state *r = buf;
    if (r->flags & ~3ull) {
        return false;
    }
    guest_beat = r->guest_beat;
    heartbeats = r->heartbeats;
    beat_seen = r->flags & 1;
    ready_seen = r->flags & 2;
    return true;
}

static uint64_t snap_us(uint64_t ticks)
{
    return s1_stats.hz ? ticks * 1000000 / s1_stats.hz : 0;
}

/* ---- gap 5.1: the lazy RESTORE (docs/SNAP_CELL_51.md §2.2). The manager deferred this VM's RAM (snap_op bit
 * CELL_SNAP_OP_POPULATE): the chunks are in this VMM's address space, not in the guest's nested page tables. The
 * VMM owns their contents until it hands a chunk over: it loads the chunk from the window (hash checked,
 * s1/snapshot.c) and calls VMM_OP_MEM_POPULATE — at the guest's first touch (a nested page fault on a page that is
 * not there: lazy_npf), with the VMM's own accesses (s1/guest_ram_lazy.c loads the pages it reads or writes; the chunk
 * goes over when its last page is in), and in the background. Step 2: the background runs on a timer of the VMM's
 * own (a libvmm guest timeout, LAZY_BG_TICK_US), so a guest that idles in HLT with no timers of its own is loaded
 * as fast as a busy one: at most LAZY_BG_IDLE_CHUNKS chunks per tick while the vCPU is halted, one while it runs
 * (the guest's own faults come on top). The bound: all of RAM in ram_chunks / chunks-per-tick ticks plus the copies,
 * whatever the guest does (a VM restored and not yet resumed loads nothing; a PAUSE loads the rest, below). The
 * timer is never in a SAVE (the timeout table is part of the snapshot, s1 names only the guest's timeouts):
 * snap_hold() cancels it, and a SNAPSHOT is E_BUSY until RESTORE_COMPLETE anyway. Without a free timeout slot the
 * background falls back to step 1's: after a VM exit or a notification, never more often than LAZY_BG_GAP_US.
 * A PAUSE of a guest that has run (the manager's HOLD) loads the rest at once (lazy_finish): a paused VM's timer is
 * off, and PAUSE -> SNAPSHOT (the engine's, node-agent's) must not wait for a RESUME that never comes. ---- */
_Static_assert(LOW_RAM_START_GPA == 0, "gap 5.1: RAM index = guest-physical chunk = s1 chunk");
_Static_assert((1u << (CHUNK_BITS - 12)) == CELL_NPT_CHUNK_PAGES, "gap 5.1: the manager's chunk is cell_npt.c's");
#define LAZY_BG_TICK_US 2000   /* the background's timer */
#define LAZY_BG_GAP_US 2000    /* without the timer: at most one background step in this time, on exits */
#define LAZY_BG_IDLE_CHUNKS 8  /* chunks per step while the vCPU is halted (a running guest: one) */
enum { LAZY_BY_VMM, LAZY_BY_FAULT, LAZY_BY_BG, LAZY_BY_TIMER, LAZY_BY_PAUSE, LAZY_CAUSES };
static bool lazy_on;       /* this VM was restored lazily with deferred RAM */
static bool lazy_reported; /* ... and how that ended was reported (complete, or failed) */
static int lazy_cause = LAZY_BY_VMM;
static uint64_t lazy_chunks[LAZY_CAUSES]; /* chunks handed to the guest, by what loaded their last page */
static uint64_t lazy_run_tsc, lazy_bg_tsc, lazy_bg_next;
static bool lazy_ran;
static guest_timeout_handle_t lazy_timer = TIMEOUT_HANDLE_INVALID; /* the background's timeout, while armed */
static bool lazy_timer_due;  /* it fired: the next lazy_poll() takes a step */
static bool lazy_timer_none; /* no timeout slot was free: the background is step 1's (on exits) */
static uint64_t lazy_ticks;  /* background steps taken on the timer */

/* cell_npt.c: every page of the chunk is loaded */
static bool lazy_populate(uint64_t chunk)
{
    uint64_t r = mgr_call(VMM_OP_MEM_POPULATE, 1, chunk, 0, 0, 0);
    if (r != VMM_OK) {
        LOG_VMM_ERR("UNO_C5 LAZY: the manager refused RAM chunk %lu: %lu\n", chunk, r);
        return false;
    }
    lazy_chunks[lazy_cause]++;
    return true;
}

static void lazy_load_chunk(uint64_t chunk, int cause)
{
    lazy_cause = cause;
    s1_lazy_touch(chunk << CHUNK_BITS, 1ull << CHUNK_BITS);
    lazy_cause = LAZY_BY_VMM;
}

/* the timeout's callback (from guest_time_maintenance() or the timer's notification): the step itself is
 * lazy_poll()'s, which comes right after either */
static void lazy_timer_fired(size_t cookie)
{
    (void)cookie;
    lazy_timer = TIMEOUT_HANDLE_INVALID;
    lazy_timer_due = true;
}

static void lazy_timer_stop(void)
{
    if (lazy_timer != TIMEOUT_HANDLE_INVALID) {
        guest_time_cancel_timeout(lazy_timer);
        lazy_timer = TIMEOUT_HANDLE_INVALID;
    }
    lazy_timer_due = false;
}

/* while there is something to load and the guest may run: the next tick is armed */
static void lazy_timer_arm(void)
{
    if (!lazy_on || lazy_reported || held || !s1_lazy_active || lazy_timer != TIMEOUT_HANDLE_INVALID || lazy_timer_due
        || lazy_timer_none) {
        return;
    }
    lazy_timer = guest_time_request_timeout(guest_time_tsc_hz() / 1000000 * LAZY_BG_TICK_US, lazy_timer_fired, 0);
    if (lazy_timer == TIMEOUT_HANDLE_INVALID) {
        lazy_timer_none = true;
        LOG_VMM_ERR("UNO_C5 LAZY seq=%lu: no timeout slot for the background: it goes on between the guest's exits\n",
                    snap_seq);
    }
}

/* How the lazy restore ended, once: all of RAM is with the guest; or a chunk of the snapshot is damaged (s1 has
 * stopped the vCPU: the guest must not run on) or the manager refused a chunk. */
static void lazy_check(void)
{
    if (!lazy_on || lazy_reported) {
        return;
    }
    uint64_t all = cell_config.ram_max >> CHUNK_BITS;
    if (s1_dead) {
        lazy_reported = true;
        lazy_timer_stop();
        LOG_VMM_ERR("UNO_C5 LAZY failed seq=%lu: damaged snapshot data, %lu of %lu RAM chunks were still to come: the "
                    "guest is stopped\n", snap_seq, cell_npt_chunks_left(), all);
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_RESTORED, 0, 0, 0);
    } else if (cell_npt_failed()) {
        lazy_reported = true;
        lazy_timer_stop();
        microkit_vcpu_x86_off();
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_VMM_FAILED, 2, 0, 0);
    } else if (!s1_lazy_active && cell_npt_chunks_left() == 0) {
        lazy_reported = true;
        lazy_timer_stop();
        LOG_VMM("UNO_C5 LAZY complete seq=%lu: %lu RAM chunks: %lu at guest faults, %lu in the background (%lu on the "
                "VMM's timer, %lu ticks), %lu at a PAUSE, %lu with the VMM's own accesses; %lu ms after RUN\n", snap_seq,
                all, lazy_chunks[LAZY_BY_FAULT], lazy_chunks[LAZY_BY_BG] + lazy_chunks[LAZY_BY_TIMER],
                lazy_chunks[LAZY_BY_TIMER], lazy_ticks, lazy_chunks[LAZY_BY_PAUSE], lazy_chunks[LAZY_BY_VMM],
                lazy_ran ? snap_us(guest_time_tsc_now() - lazy_run_tsc) / 1000 : 0);
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_RESTORE_COMPLETE, 0, 0, 0);
    }
}

#if defined(CELL_LAZY_MUTANT_MAP_BEFORE_COPY)
/* The stand's mutant (M1S_LAZY_MUTANT=1, docs/SNAP_CELL_51.md §5 step 2): "map at the fault, copy later" — the
 * chunk the guest touched goes to it at once, before its pages are copied from the snapshot. The stand must
 * FAIL with this. Never in a real image. */
#warning "CELL_LAZY_MUTANT_MAP_BEFORE_COPY: the guest gets RAM chunks before they are loaded (a stand mutant)"
#endif

/* svm_npf_hook: the guest touched RAM that is not in its page tables yet. true: loaded and handed over (the
 * instruction is retried), or the guest is stopped. */
static bool lazy_npf(uint64_t gpa, uint64_t info1)
{
    if (!lazy_on || !s1_lazy_active || (info1 & 1) || gpa >= cell_config.ram_max) { /* bit 0: the page is present */
        return false;
    }
    uint64_t chunk = gpa >> CHUNK_BITS;
    if (cell_npt_chunk_mapped(chunk)) {
        return false;
    }
#if defined(CELL_LAZY_MUTANT_MAP_BEFORE_COPY)
    lazy_cause = LAZY_BY_FAULT;
    cell_npt_mutant_hand_over(chunk);
    lazy_cause = LAZY_BY_VMM;
#else
    lazy_load_chunk(chunk, LAZY_BY_FAULT);
#endif
    lazy_check();
    return true;
}

/* After a VM exit or a notification: what the VMM's own accesses ended, then a background step if the timer
 * says so (or, without the timer, if the last one is LAZY_BG_GAP_US ago). Not while the manager holds the guest:
 * its timer is off (snap_hold), and a PAUSE has loaded the rest already (lazy_finish). */
static void lazy_poll(void)
{
    if (!lazy_on || lazy_reported) {
        return;
    }
    lazy_check();
    if (lazy_reported || held || !s1_lazy_active) {
        return;
    }
    uint64_t now = guest_time_tsc_now();
    bool tick = lazy_timer_due;
    if (!tick && (!lazy_timer_none || now - lazy_bg_tsc < guest_time_tsc_hz() / 1000000 * LAZY_BG_GAP_US)) {
        lazy_timer_arm();
        return;
    }
    lazy_timer_due = false;
    lazy_ticks += tick;
    for (unsigned n = microkit_x86_vcpu_state.is_on ? 1 : LAZY_BG_IDLE_CHUNKS; n && s1_lazy_active; n--) {
        uint64_t chunk = cell_npt_next_unmapped(lazy_bg_next);
        if (chunk == UINT64_MAX) {
            break;
        }
        lazy_load_chunk(chunk, tick ? LAZY_BY_TIMER : LAZY_BY_BG);
        lazy_bg_next = chunk + 1;
    }
    lazy_bg_tsc = guest_time_tsc_now();
    lazy_check();
    lazy_timer_arm();
}

/* the manager's HOLD (a PAUSE: it comes only after a RESUME, which may not have reached this VMM as RUN yet): the
 * rest of the RAM is loaded now, in one go (as an eager RESTORE would have: the vCPU is off), so RESTORE_COMPLETE
 * comes while the VM is paused. A VM restored and never resumed gets no HOLD and loads nothing (RESUME starts it,
 * DESTROY gives everything back). */
static void lazy_finish(void)
{
    if (!lazy_on || lazy_reported || !s1_lazy_active) {
        return;
    }
    uint64_t left = cell_npt_chunks_left(), t0 = guest_time_tsc_now();
    for (uint64_t chunk; s1_lazy_active && !s1_dead && !cell_npt_failed()
                         && (chunk = cell_npt_next_unmapped(lazy_bg_next)) != UINT64_MAX;) {
        lazy_load_chunk(chunk, LAZY_BY_PAUSE);
        lazy_bg_next = chunk + 1;
    }
    LOG_VMM("UNO_C5 LAZY seq=%lu: PAUSE with %lu RAM chunks still in the snapshot: loaded in %lu us\n", snap_seq, left,
            snap_us(guest_time_tsc_now() - t0));
    lazy_check();
}

#if defined(CELL_ALL)
static bool all_save(void *buf)
{
    struct cell_all_state *r = buf;
    *r = (struct cell_all_state) { .vcpu_target = vcpu_target, .vcpu_possible = x86_num_vcpus,
                                   .boot_chunks = vmem_boot_chunks, .plugged = vmem_on ? vmem.config.plugged_size : 0 };
    return true;
}

static bool all_restore(const void *buf)
{
    const struct cell_all_state *r = buf;
    if (r->vcpu_possible != x86_num_vcpus || r->boot_chunks != vmem_boot_chunks) {
        LOG_VMM_ERR("CELLALL RESTORE: the snapshot's guest has %lu vCPUs and %lu MiB of boot RAM, this VM %lu and %lu\n",
                    r->vcpu_possible, r->boot_chunks << CHUNK_BITS >> 20, x86_num_vcpus, vmem_boot_chunks << CHUNK_BITS >> 20);
        return false;
    }
    /* the manager's idea of the online vCPUs is CREATE's: it must be the snapshot's (the guest runs that many) */
    if (r->vcpu_target != cell_config.vcpu_target) {
        LOG_VMM_ERR("CELLALL RESTORE: the snapshot's guest runs %lu vCPUs, CREATE named %lu online: CREATE the restore "
                    "with vcpu_online = %lu\n", r->vcpu_target, cell_config.vcpu_target, r->vcpu_target);
        return false;
    }
    vcpu_target = r->vcpu_target;
    vcpu_reported = true;
    return true;
}

static bool vmem_rec_save(void *buf)
{
    return virtio_mem_state_save(&vmem, buf);
}

/* the snapshot's blocks are plugged through vmem_plug (VMM_OP_MEM_REQUEST), within the manager's ceiling like any
 * plug. The restored VM is CREATEd with the snapshot's boot RAM (mem_max: this VMM's layout) and mem_possible (the
 * plug region), so the ceiling above the boot RAM is the control plane's: a SET_MEM_MAX on the Created VM before
 * RESTORE, at least boot + plugged (the engine sends mem_possible; docs/MEM_SNAPSHOT_RESTORE.md). Its target is in
 * mem_target already. Without it nothing is asked for: the snapshot is refused here, with the size to raise to. */
static bool vmem_rec_restore(const void *buf)
{
    const struct d1_vmem_state *r = buf;
    uint64_t room = cell_config.mem_target > cell_config.ram_max ? cell_config.mem_target - cell_config.ram_max : 0;
    if (r->config.plugged_size > room) {
        LOG_VMM_ERR("CELLALL RESTORE: the snapshot has %lu MiB plugged above the boot RAM, the manager's ceiling allows "
                    "%lu: SET_MEM_MAX to at least %lu MiB between CREATE{SNAPSHOT} and RESTORE\n",
                    r->config.plugged_size >> 20, room >> 20, (cell_config.ram_max + r->config.plugged_size) >> 20);
        return false;
    }
    if (!virtio_mem_state_restore(&vmem, buf)) {
        return false;
    }
    LOG_VMM("CELLALL RESTORE: %lu MiB plugged above %lu MiB of boot RAM restored (ceiling %lu MiB)\n",
            vmem.config.plugged_size >> 20, cell_config.ram_max >> 20, cell_config.mem_target >> 20);
    return true;
}

static bool vmem_block_plugged(uint32_t b)
{
    return virtio_mem_block_plugged(&vmem, b);
}

/* the snapshot's chunk table: the RAM (one region below the PCI hole) and the plug region, 1 GiB at most (s1's
 * MAX_CHUNKS; the manager offers no larger window) */
static bool snap_fits(void)
{
    uint64_t chunks = (cell_config.ram_max >> CHUNK_BITS) + (vmem_on ? vmem.nr_blocks : 0);
    if (cell_config.ram_max > PCI_MMIO_APERATURE_GPA || chunks > 512) {
        LOG_VMM_ERR("CELLALL: no snapshots of this VM (%lu MiB boot RAM, %lu chunks with the plug region; at most 512)\n",
                    cell_config.ram_max >> 20, chunks);
        return false;
    }
    return true;
}
#endif

static void snap_init_store(void)
{
    /* R5: the devices in a fixed order (S1 matches the records by position): the disk, then the network */
    int n = 0;
#if defined(CELL_DISK)
    if (cell_disk_virtio()) {
        snap_devs.virtio[n++] = cell_disk_virtio();
    }
    snap_devs.blk = cell_disk_blk();
#endif
#if defined(CELL_NET)
    if (cell_net_virtio()) {
        snap_devs.virtio[n++] = cell_net_virtio();
    }
#endif
#if defined(CELL_ALL)
    /* CELLALL: then virtio-mem (its queue registers; the plugged blocks: S1_REC_VIRTIO_MEM and the hot-plug chunks) */
    if (vmem_on) {
        snap_devs.virtio[n++] = &vmem.virtio_device;
        snap_devs.ext[1] = (struct s1_ext_rec) { .type = S1_REC_VIRTIO_MEM, .size = sizeof(vmem_rec), .buf = &vmem_rec,
                                                 .save = vmem_rec_save, .restore = vmem_rec_restore };
        snap_devs.hotplug = (struct s1_hotplug) { .vaddr = cell_config.ram_hva + vmem_gpa, .gpa = vmem_gpa,
                                                  .nr_blocks = vmem.nr_blocks, .plugged = vmem_block_plugged };
    }
    snap_devs.ext[vmem_on ? 2 : 1] = (struct s1_ext_rec) { .type = CELL_REC_ALL, .size = sizeof(all_rec), .buf = &all_rec,
                                                           .save = all_save, .restore = all_restore };
#endif
#if defined(CELL_VSOCK)
    /* CLONE_IDENTITY §6.4: then vsock (its queue registers) and its connection state (S1_REC_VSOCK; a restore resets
     * the connections and queues TRANSPORT_RESET for the guest, d1/devices.c snap_vsock_restore) */
    n += d1_virtio_devices(&snap_devs.virtio[n], S1_MAX_VIRTIO - 1 - n);
    if (d1_snapshot_records(&snap_devs.ext[1], 1) != 1) {
        LOG_VMM_ERR("UNO_ID: no vsock snapshot record\n");
    }
#endif
    snap_devs.virtio[n] = NULL;
    snap_devs.ext[0] = (struct s1_ext_rec) { .type = CELL_REC_C5, .size = sizeof(c5_rec), .buf = &c5_rec,
                                             .save = c5_save, .restore = c5_restore };
    s1_init(&snap_devs, cell_config.ram_hva, LOW_RAM_START_GPA, cell_config.ram_max, cell_config.snap_hva,
            cell_config.snap_size);
}

#if defined(CELL_ALL)
static void snap_save_parked(void);

/* CELLALL: a vCPU thread at its pause point (on the PD's thread with one vCPU): its registers, for a SAVE */
static void all_on_parked(size_t v)
{
    if (!s1_smp_save_vcpu(v)) {
        LOG_VMM_ERR("CELLALL: vCPU %lu not saved\n", v);
    }
}

/* the last vCPU parked: a SAVE that came meanwhile goes on */
static void all_parked(void)
{
    if (save_wanted) {
        save_wanted = false;
        snap_save_parked();
    }
}
#endif

#if defined(CELL_WAKE_TRACE)
/* docs/X1_G1_HW.md, day 2 (M1S_WAKE_TRACE=1): where a restored VM's wake goes, on this VMM's TSC. From the first
 * RUN after a RESTORE to the guest's first ICMP echo reply: when the guest first exited (it ran), when the backend
 * first had frames for it, its first frame out, its first beat (guest_init's shell), how long its vCPU was halted
 * and how many RAM chunks were still in the snapshot at each point; one UNO_WAKE line at the echo reply. */
static struct {
    bool on;
    bool was_on;
    uint64_t run, exit1, rx1, tx1, beat1, echo;
    uint64_t left_rx1, left_tx1, left_echo;
    uint64_t halt_at, halted, halts, events, rx_bells;
    uint64_t run_end; /* snap_run done: the vCPU is on */
    bool say;         /* the echo reply went: the lines are due (wake_say, once the frame is with the backend) */
    uint16_t tx1_type;
    uint8_t tx1_proto, tx1_icmp;
} wk;

/* this VMM's start for the RESTORE (start(), TSC): [0] started, [1] its first log line out, [2] all RAM chunks asked
 * for, [3] guest_init() done, [4] the devices set up, [5] snap_restore() done, [6] RESTORED reported */
static uint64_t wk_boot[7];
#define WAKE_MARK(i) (wk_boot[i] = rdtsc())

static uint64_t wake_us(uint64_t at)
{
    return at ? snap_us(at - wk.run) : 0;
}

/* RUN of a VM that was restored (snap_run, before the vCPU goes on) */
static void wake_start(void)
{
    memset(&wk, 0, sizeof(wk));
    wk.on = wk.was_on = true;
    wk.run = guest_time_tsc_now();
}

static void wake_say(void);

/* after every exit (`exit`) or notification: is the vCPU halted now (HLT exiting) */
static void wake_event(bool exit)
{
    if (wk.say) {
        wake_say();
    }
    if (!wk.on || held) {
        return;
    }
    uint64_t now = guest_time_tsc_now();
    if (exit && !wk.exit1) {
        wk.exit1 = now;
    }
    wk.events++;
    bool on = microkit_x86_vcpu_state.is_on;
    if (wk.was_on && !on) {
        wk.halt_at = now;
        wk.halts++;
    } else if (!wk.was_on && on) {
        wk.halted += now - wk.halt_at;
    }
    wk.was_on = on;
}

/* the network's doorbell: frames from the backend for the guest */
static void wake_rx(void)
{
    if (!wk.on || held || !cell_net_rx_waiting()) {
        return;
    }
    wk.rx_bells++;
    if (!wk.rx1) {
        wk.rx1 = guest_time_tsc_now();
        wk.left_rx1 = lazy_on ? cell_npt_chunks_left() : 0;
    }
}

static void wake_beat(void)
{
    if (wk.on && !wk.beat1) {
        wk.beat1 = guest_time_tsc_now();
    }
}

/* a frame the guest transmits (the V13 filter's hook) */
static void wake_tx(const uint8_t *f, size_t len)
{
    if (!wk.on || len < 14) {
        return;
    }
    uint64_t now = guest_time_tsc_now();
    uint16_t type = (uint16_t)(f[12] << 8 | f[13]);
    size_t ihl = len > 14 ? (size_t)(f[14] & 15) * 4 : 0;
    uint8_t proto = type == 0x0800 && len >= 34 ? f[23] : 0;
    uint8_t icmp = proto == 1 && len > 14 + ihl ? f[14 + ihl] : 0xff;
    if (!wk.tx1) {
        wk.tx1 = now;
        wk.tx1_type = type;
        wk.tx1_proto = proto;
        wk.tx1_icmp = icmp;
        wk.left_tx1 = lazy_on ? cell_npt_chunks_left() : 0;
    }
    if (proto != 1 || icmp != 0) {
        return;
    }
    wk.echo = now;
    wk.left_echo = lazy_on ? cell_npt_chunks_left() : 0;
    if (!wk.was_on) {
        wk.halted += now - wk.halt_at;
    }
    wk.on = false;
    wk.say = true; /* not here: this hook runs before the frame goes to the backend, a line now would delay it */
}

/* the wake's lines, after the exit or notification in which the echo reply went out. The first line's own time on
 * the console (printf's count of characters) is in the second: what each line on the wake's path costs this VMM */
static void wake_say(void)
{
    wk.say = false;
    uint64_t t0 = rdtsc();
    int chars = printf("%s|INFO: ", microkit_name);
    chars += printf("UNO_WAKE seq=%lu: from RUN (TSC %lu), us: first exit %lu, first frames for the guest %lu (%lu RAM chunks "
            "left), its first frame %lu (type 0x%04x proto %u icmp %u, %lu left), first beat %lu, echo reply %lu (%lu "
            "left; chunks so far: %lu at guest faults, %lu in the background); vCPU halted %lu us in %lu HLTs, %lu "
            "events, %lu rx doorbells\n", snap_seq, wk.run, wake_us(wk.exit1), wake_us(wk.rx1), wk.left_rx1,
            wake_us(wk.tx1), wk.tx1_type, wk.tx1_proto, wk.tx1_icmp, wk.left_tx1, wake_us(wk.beat1), wake_us(wk.echo),
            wk.left_echo, lazy_chunks[LAZY_BY_FAULT], lazy_chunks[LAZY_BY_BG] + lazy_chunks[LAZY_BY_TIMER],
            snap_us(wk.halted), wk.halts, wk.events, wk.rx_bells);
    uint64_t t1 = rdtsc();
    uint64_t b = wk_boot[0];
#define WK_B(i) (wk_boot[i] ? snap_us(wk_boot[i] - b) : 0)
    LOG_VMM("UNO_WAKE start seq=%lu: us since this VMM started: its first log line out %lu, RAM asked for "
            "%lu, guest_init %lu, devices %lu, snapshot restored %lu, RESTORED reported %lu, RUN %lu, the vCPU on %lu; "
            "the line above: %d characters in %lu us on the console\n",
            snap_seq, WK_B(1), WK_B(2), WK_B(3), WK_B(4), WK_B(5), WK_B(6), b ? snap_us(wk.run - b) : 0,
            b && wk.run_end ? snap_us(wk.run_end - b) : 0, chars, snap_us(t1 - t0));
#undef WK_B
}
#else
#define WAKE_MARK(i) ((void)0)
#endif

/* take the guest away from the vCPU until RUN */
static void snap_hold(void)
{
    if (!held) {
#if defined(CELL_ALL)
        held = true;
        if (x86_num_vcpus == 1) {
            held_was_on = microkit_x86_vcpu_state.is_on;
            microkit_vcpu_x86_off();
        }
        /* S1 learns the vCPU count in s1_init(): before the threads save themselves at their pause point (else
         * vCPU 1 and up are refused: "CELLALL: vCPU 1 not saved", the SAVE fails). s1_init() again is harmless. */
        if (cell_config.snap_hva && cell_config.snap_size && snap_fits()) {
            snap_init_store();
        }
        /* every vCPU thread parks at its next pass (one vCPU: at once, here) */
        vmm_smp_pause_all(all_on_parked, all_parked);
#else
        held_was_on = microkit_x86_vcpu_state.is_on;
        microkit_vcpu_x86_off();
        held = true;
#endif
        lazy_timer_stop(); /* gap 5.1: a held VM loads nothing, and no timeout of the VMM's may be in a SAVE */
        CON_RELEASE();
#if defined(CELL_WAKE_TRACE)
        wk.on = false;
#endif
#if defined(CELL_DISK)
        cell_disk_plug(true); /* R3: the fence on pause */
#endif
#if defined(CELL_NET)
        cell_net_plug(true); /* R4: no frame taken or given while held */
#endif
    }
}

/* the guest stays off while held (a device's interrupt may have woken it: it runs at RUN); parked vCPU threads
 * (CELLALL, several vCPUs) do not enter the guest anyway */
static void snap_keep_held(void)
{
#if defined(CELL_ALL)
    if (x86_num_vcpus > 1) {
        return;
    }
#endif
    if (held && microkit_x86_vcpu_state.is_on) {
        held_was_on = true;
        microkit_vcpu_x86_off();
    }
}

static void snap_save_now(void)
{
    bool ok = false;
    uint64_t pages = 0;
#if defined(CELL_ALL)
    if (cell_config.snap_hva && cell_config.snap_size && snap_fits()) {
#else
    if (cell_config.snap_hva && cell_config.snap_size) {
#endif
        snap_init_store();
#if defined(CELL_DISK)
        if (cell_disk_active() && !s1_quiescent()) {
            /* not reached: SAVE waits for cell_disk_idle() */
            LOG_VMM_ERR("UNO_C5 SAVE refused: %u disk requests in flight\n", cell_disk_in_flight());
        } else
#endif
#if defined(CELL_ALL)
        /* one vCPU: it is the PD's thread, which went on serving the devices while held (the SAVE's disk drain), so an
         * interrupt they raised went from its local APIC into its VMCB after all_on_parked() saved it - the snapshot had
         * the vector in service in the local APIC but never delivered, and the restored guest waited on it for ever
         * (R5). Saved again now, with the local APIC s1_save() writes, as the single-vCPU image does. Several vCPUs:
         * their threads are parked and take nothing from their local APICs. */
        if (x86_num_vcpus == 1 && !s1_smp_save_vcpu(0)) {
            LOG_VMM_ERR("CELLALL: vCPU 0 not saved\n");
        } else
#endif
        if (snap_op_seen & CELL_SNAP_OP_SHARED) {
            /* gap 5.1 step 5: FORK, the state alone; the RAM goes to the child shared, as it is now */
            ok = s1_save_state(0, cell_config.snap_size, snap_seq + 1);
        } else {
            ok = s1_save(0, cell_config.snap_size, snap_seq + 1);
        }
    }
    if (ok && (snap_op_seen & CELL_SNAP_OP_SHARED)) {
        snap_seq++;
        LOG_VMM("UNO_F5 FORK SAVE seq=%lu: the state alone (%lu KiB, no RAM: shared with the child) in %lu us; guest beat %lu%s\n",
                snap_seq, s1_stats.save_bytes >> 10, snap_us(s1_stats.t_save_end - s1_stats.t_save_start), guest_beat,
                beat_seen ? "" : " (no beat yet)");
        fork_role = FORK_SOURCE;
        fork_first = true;
        fork_bad = false;
        fork_beats = 0;
        beat_at_save = guest_beat;
        beat_at_save_seen = beat_seen;
    } else if (ok) {
        snap_seq++;
        pages = s1_stats.save_pages_stored;
        LOG_VMM("UNO_C5 SAVE seq=%lu: %lu of %lu RAM pages stored, %lu KiB of the %lu KiB window, in %lu us "
                "(state %lu us, pages %lu us); guest beat %lu%s\n",
                snap_seq, pages, cell_config.ram_max >> 12, s1_stats.save_bytes >> 10, cell_config.snap_size >> 10,
                snap_us(s1_stats.t_save_end - s1_stats.t_save_start), snap_us(s1_stats.t_state - s1_stats.t_save_start),
                snap_us(s1_stats.t_pages - s1_stats.t_state), guest_beat, beat_seen ? "" : " (no beat yet)");
    } else {
        LOG_VMM_ERR("UNO_C5 SAVE failed (window 0x%lx, %lu bytes)\n", cell_config.snap_hva, cell_config.snap_size);
    }
    mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_SNAPSHOT_DONE, ok ? pages : VMM_SNAP_DONE_FAILED, 0, 0);
}

#if defined(CELL_DISK)
/* R5: SAVE waits here for the disk: once nothing is owed, the fence (plugged), then the snapshot */
static void snap_drain_check(void)
{
    snap_keep_held();
    if (save_pending && cell_disk_idle()) {
        save_pending = false;
        cell_disk_plug(true);
        LOG_VMM("UNO_R5 SAVE: the disk drained, plugged\n");
        snap_save_now();
    }
}

/* the drain's deadline on the cell's sDDF timer (one timeout per client: this replaces libvmm's, which is not
 * served while held anyway; snap_run gives libvmm the timer back) */
static void snap_drain_arm(uint64_t now_tsc)
{
    uint64_t left = drain_deadline_tsc > now_tsc ? drain_deadline_tsc - now_tsc : 0;
    uint64_t hz = guest_time_tsc_hz();
    /* no 128-bit division here: exact for TSC rates below 18 GHz */
    uint64_t ns = hz ? (left / hz) * 1000000000ull + ((left % hz) * 1000000000ull) / hz : 0;
    sddf_timer_set_timeout(CELL_CH_TIMER, ns < 1000000 ? 1000000 : ns);
    timer_borrowed = true;
}

/* start waiting for the disk, until the deadline */
static void snap_drain_start(void)
{
    drain_ms = cell_config.snap_drain_ms ? cell_config.snap_drain_ms : CELL_SNAP_DRAIN_MS_DEFAULT;
    if (drain_ms > CELL_SNAP_DRAIN_MS_MAX) {
        drain_ms = CELL_SNAP_DRAIN_MS_MAX;
    }
    uint64_t now = guest_time_tsc_now();
    drain_deadline_tsc = now + drain_ms * (guest_time_tsc_hz() / 1000);
    save_pending = true;
    snap_drain_arm(now);
}

/* a timer notification while held: the drain's deadline (or an early or stale one: armed again) */
static void snap_drain_timer(void)
{
    if (!save_pending) {
        return;
    }
    uint64_t now = guest_time_tsc_now();
    if (now < drain_deadline_tsc) {
        snap_drain_arm(now);
        return;
    }
    /* given up: the fence back on (the backend finishes what it took, its answers wait for RUN as on PAUSE),
     * nothing written into the window, the manager told; the VM goes on as its SNAPSHOT asked */
    save_pending = false;
    cell_disk_plug(true);
    LOG_VMM_ERR("UNO_R5 SAVE: the disk did not drain in %lu ms (%u requests in flight): given up, plugged\n",
                drain_ms, cell_disk_in_flight());
    mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_SNAPSHOT_DONE, VMM_SNAP_DONE_FAILED | VMM_SNAP_DONE_DRAIN_TIMEOUT, 0, 0);
}
#endif

/* every vCPU stopped (held; CELLALL: all parked and saved): drain the disk, then the snapshot */
static void snap_save_parked(void)
{
#if defined(CELL_DISK)
    if (!cell_disk_idle()) {
        /* requests of the guest are in the window or owed: let the backend serve them (the vCPU is off, so the
         * guest adds none), answer them, and save when it is still (snap_drain_check, on the disk's doorbell) */
        LOG_VMM("UNO_R5 SAVE: %u disk requests in flight: draining before the snapshot\n", cell_disk_in_flight());
        snap_drain_start();
        cell_disk_plug(false);
        snap_drain_check();
        return;
    }
#endif
    snap_save_now();
}

static void snap_save(void)
{
    snap_hold();
#if defined(CELL_ALL)
    if (!vmm_smp_all_parked()) {
        save_wanted = true; /* the last vCPU to park goes on (all_parked) */
        return;
    }
#endif
    snap_save_parked();
}

static void snap_run(void)
{
    if (!held) {
        return;
    }
    held = false;
#if defined(CELL_WAKE_TRACE)
    if (check_pending) {
        wake_start(); /* the first RUN since a RESTORE */
    }
#endif
    if (lazy_on && !lazy_ran && !lazy_reported) { /* (a PAUSE before the first RUN may have loaded it all) */
        lazy_ran = true;
        lazy_run_tsc = lazy_bg_tsc = guest_time_tsc_now();
        LOG_VMM("UNO_C5 LAZY seq=%lu: the guest runs with %lu of %lu RAM chunks still in the snapshot\n", snap_seq,
                cell_npt_chunks_left(), cell_config.ram_max >> CHUNK_BITS);
    }
    lazy_timer_arm(); /* gap 5.1: the background goes on (from its first RUN, and after a PAUSE) */
#if defined(CELL_DISK)
    cell_disk_plug(false);
#endif
#if defined(CELL_NET)
    cell_net_plug(false);
#endif
#if defined(CELL_ALL)
    save_wanted = false;
    s1_smp_forget_vcpus(); /* the guest runs: the next SAVE saves the vCPUs again */
    vmm_smp_resume_all(NULL, NULL);
    if (x86_num_vcpus == 1 && held_was_on) {
        microkit_vcpu_x86_on();
    }
    /* SET_VCPUS / SET_MEM_MAX that came while held */
    vcpu_command();
    vmem_command();
#else
    if (held_was_on) {
        microkit_vcpu_x86_on();
    }
#endif
    /* timer notifications were not served while held: what is due now, and the next deadline */
#if defined(CELL_DISK) && defined(CONFIG_X86_SVM)
    if (timer_borrowed) {
        /* the driver's timeout was the drain's, not libvmm's: as after a notification, libvmm arms its own */
        timer_borrowed = false;
        guest_time_handle_timer_ntfn();
        return;
    }
#endif
    guest_time_maintenance();
#if defined(CELL_WAKE_TRACE)
    if (wk.on) {
        wk.run_end = rdtsc();
    }
#endif
}

/* A command notification: a new snap_op word (counter in bits 63:16) is one operation. */
static void snap_command(void)
{
    uint64_t op = cell_config.snap_op;
    if (op == snap_op_seen) {
        return;
    }
    snap_op_seen = op;
    switch (op & 0xff) {
    case CELL_SNAP_OP_SAVE:
        snap_save();
        break;
    case CELL_SNAP_OP_RUN:
        snap_run();
        break;
    case CELL_SNAP_OP_HOLD:
        snap_hold();
        lazy_finish(); /* gap 5.1 */
        break;
    default:
        LOG_VMM_ERR("UNO_C5 snapshot operation 0x%lx not understood here\n", op);
        break;
    }
}

/* port 0x5e1: the guest's beat counter mod 256 */
static void snap_beat(uint8_t v)
{
    CON_RELEASE(); /* the restored guest is back (a FORK's child too): what this VMM printed meanwhile */
    uint64_t before = guest_beat;
    bool seen_before = beat_seen;
    guest_beat = beat_seen ? guest_beat + (uint8_t)(v - (uint8_t)guest_beat) : v;
    beat_seen = true;
#if defined(CELL_WAKE_TRACE)
    wake_beat();
#endif
    if (fork_role != FORK_NONE) {
        uint64_t d = guest_beat - before;
        const char *who = fork_name[fork_role];
        if (fork_first) {
            fork_first = false;
            if (!seen_before || (d >= 1 && d <= 3)) {
                LOG_VMM("UNO_F5 CONTINUED %s seq=%lu: guest beat %lu after %lu at the fork\n", who, snap_seq, guest_beat,
                        before);
            } else {
                fork_bad = true;
                LOG_VMM_ERR("UNO_F5 FAIL %s seq=%lu: guest beat %u after %lu at the fork\n", who, snap_seq, v, before);
            }
        } else if (d != 1) {
            if (!fork_bad) {
                LOG_VMM_ERR("UNO_F5 FAIL %s seq=%lu: guest beat %u after %lu (%lu in order since the fork): its RAM is not "
                            "its own\n", who, snap_seq, v, before, fork_beats);
            }
            fork_bad = true;
        } else if (!fork_bad && ++fork_beats % 4 == 0) {
            LOG_VMM("UNO_F5 BEATS %s seq=%lu: %lu beats since the fork, every one the last + 1 (beat %lu)\n", who, snap_seq,
                    fork_beats, guest_beat);
        }
    }
    if (!check_pending) {
        return;
    }
    check_pending = false;
    uint64_t d = guest_beat - before;
    if (!beat_at_save_seen) {
        LOG_VMM("UNO_C5 RESUMED seq=%lu: guest beat %lu (the snapshot was taken before the first beat)\n", snap_seq,
                guest_beat);
    } else if (d >= 1 && d <= 3) {
        LOG_VMM("UNO_C5 RESUMED seq=%lu: guest beat %lu after %lu: continued\n", snap_seq, guest_beat, before);
    } else {
        LOG_VMM_ERR("UNO_C5 FAIL seq=%lu: guest beat %u after %lu: the guest did not continue\n", snap_seq, v, before);
    }
}

static void snap_guest_ready(void)
{
    if (ready_seen && snap_seq != 0) {
        LOG_VMM_ERR("UNO_C5 FAIL seq=%lu: the guest's userland started again after a restore\n", snap_seq);
    }
    ready_seen = true;
}

/* A cell started for RESTORE: the header's CPU profile (the header is checked again, fully, by
 * s1_restore()). false: not a usable snapshot. */
static bool snap_header_profile(uint64_t *profile)
{
    if (!cell_config.snap_hva || cell_config.snap_size < S1_PAGE_SIZE) {
        LOG_VMM_ERR("UNO_C5 RESTORE: no snapshot window\n");
        return false;
    }
    static uint64_t page[S1_PAGE_SIZE / 8];
    memcpy(page, (const void *)cell_config.snap_hva, S1_PAGE_SIZE);
    struct s1_header *h = (struct s1_header *)page;
    uint64_t want = h->header_hash;
    h->header_hash = 0;
    if (memcmp(h->magic, "UNOS1SNP", 8) || s1_hash(page, S1_PAGE_SIZE, 0) != want) {
        LOG_VMM_ERR("UNO_C5 RESTORE: the window holds no valid snapshot header\n");
        return false;
    }
    if (*profile == 0) {
        *profile = h->cpu_profile_hash;
    }
    return true;
}

/* TSC at the start of start(): the RESTORE line says how long the VMM took from there (its RAM requests,
 * guest_init() with the TSC rate, the devices, the snapshot), which "RAM pages loaded in" does not cover. */
static uint64_t vmm_start_tsc;

#if defined(CELL_QUIET_WAKE) /* (within CELL_SNAP) */
/* the held lines go out CON_HOLD_MAX_MS after this VMM started, at its next event (the TSC rate: guest_init's) */
static void wq_tick(void)
{
    uint64_t hz = guest_time_host_tsc_hz();
    if (hz && rdtsc() - vmm_start_tsc >= hz / 1000 * CON_HOLD_MAX_MS) {
        wq_release();
    }
}
#endif

#if defined(CELL_ALL)
/* CELLALL RESTORE, on each vCPU's thread (parked; one vCPU: the PD's thread): its registers */
static void all_restore_vcpu(size_t v)
{
    if (!s1_smp_restore_vcpu(v)) {
        restore_failed = true;
    }
}

/* the last vCPU has its registers back (none enters the guest: parked until RUN): the new VM generation ID, the
 * devices fenced until RUN, RESTORED to the manager */
static void all_restore_done(void)
{
    bool ok = !restore_failed;
    if (ok && !d2_vmgenid_commit()) {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: no VM generation ID in the snapshot\n");
        ok = false;
    }
    if (ok) {
        held = true;
        if (x86_num_vcpus == 1) {
            held_was_on = microkit_x86_vcpu_state.is_on;
            microkit_vcpu_x86_off();
        }
        check_pending = true;
        beat_at_save = guest_beat;
        beat_at_save_seen = beat_seen;
        size_t on = 0;
        for (size_t v = 0; v < x86_num_vcpus; v++) {
            on += x86_num_vcpus == 1 ? held_was_on : x86_vcpus[v].entry->is_on;
        }
        LOG_VMM("UNO_C5 RESTORE seq=%lu: %lu RAM pages and %lu of plugged blocks loaded in %lu us (header and state "
                "checked in %lu us), guest beat %lu at the snapshot, %lu of %lu vCPUs running, %lu online; %lu us since the VMM "
                "started\n",
                snap_seq, s1_stats.pages_loaded_eager, s1_stats.hotplug_pages_loaded,
                snap_us(s1_stats.t_devices - s1_stats.t_restore_start), snap_us(s1_stats.t_checked - s1_stats.t_restore_start),
                guest_beat, on, x86_num_vcpus, vcpu_target, snap_us(rdtsc() - vmm_start_tsc));
        /* each vCPU as the snapshot left it: one waiting for a SIPI (offline) must be off (review CELLALL must-fix 1;
         * the stand's 2-of-3 case looks for "vCPU 2: waits for a SIPI, off") */
        for (size_t v = 0; x86_num_vcpus > 1 && v < x86_num_vcpus; v++) {
            const struct x86_vcpu *c = &x86_vcpus[v];
            LOG_VMM("UNO_C5 RESTORE vCPU %lu: %s, %s\n", v,
                    c->wait_sipi ? "waits for a SIPI" : c->allowed ? "started" : "not allowed",
                    c->entry->is_on ? "enters the guest" : "off");
        }
    } else {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: a vCPU refused its state\n");
    }
    failure_reported = !ok;
    mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_RESTORED, ok, 0, 0);
    if (ok && (snap_op_seen & CELL_SNAP_OP_LAZY)) {
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_RESTORE_COMPLETE, 0, 0, 0);
    }
}
#endif

/* After guest_init(): load the snapshot instead of booting; the guest is held until RUN. CELLALL: the vCPUs' registers
 * and the report come from all_restore_done() (true here: under way). */
#if defined(CELL_VSOCK)
/* ---- CLONE_IDENTITY §6.4: the fork's child gets FORK's MAC and IPv4 from its agent over vsock ---- */
/* cell_config has no prefix length (cell.h): /24, the stand's (10.77.56.0/24) and the product's VM subnets */
#define CELL_VSOCK_PREFIX 24
/* as U1 (u1/client_vmm.c IDENT_QUIET_WAIT_MS): the session opens once the guest has handled the TRANSPORT_RESET
 * of the restore (d1_vsock_quiet: it refilled its event queue), or this long after the child's first exit */
#define CELL_IDENT_QUIET_WAIT_MS 5000
static struct {
    bool pending;       /* armed by a FORK's restore (snap_restore), started after RUN */
    bool reporting;     /* the session is started, VMM_REPORT_IDENTITY_DONE not sent yet (once per FORK) */
    uint32_t mask;      /* UNO_IDENTITY_MAC | UNO_IDENTITY_IPV4, the ones FORK gave */
    uint8_t mac[6];
    uint8_t ip4[4];
    uint64_t since_tsc; /* the child's first event after RUN; 0: none yet */
} ident;

static uint64_t ident_ms(uint64_t tsc)
{
    return tsc / (guest_time_tsc_hz() / 1000);
}

/* snap_restore() of a FORK: what the child is to take. guest_mac: frame byte 0 in the low byte; guest_ip4: network
 * order in the low 32 bits (cell.h) — both as FORK wrote them, the filter has them since start(). */
static void ident_arm(void)
{
    uint64_t mac = cell_config.guest_mac, ip = cell_config.guest_ip4;
    for (unsigned i = 0; i < 6; i++) {
        ident.mac[i] = mac >> (8 * i);
    }
    for (unsigned i = 0; i < 4; i++) {
        ident.ip4[i] = ip >> (8 * i);
    }
    ident.mask = (uno_mac_is_zero(ident.mac) ? 0 : UNO_IDENTITY_MAC) | ((uint32_t)ip ? UNO_IDENTITY_IPV4 : 0);
    ident.since_tsc = 0;
    ident.reporting = false;
    ident.pending = ident.mask != 0;
    if (!ident.pending) {
        LOG_VMM("UNO_ID: FORK without a MAC and an IPv4 address: nothing to ask the agent\n");
    }
}

/* The end of the FORK's identity change (CLONE_IDENTITY §6.4, CELL_CAP_FORK_IDENTITY): after its UNO_ID DONE line, once,
 * mr1 = code | applied << 16 (cell.h VMM_REPORT_IDENTITY_DONE). d1_identity_done (d1/devices.c) or the not-started path. */
static void ident_report(uint16_t code, uint32_t applied)
{
    if (!ident.reporting) {
        return;
    }
    ident.reporting = false;
    uint64_t r = mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_IDENTITY_DONE, (uint64_t)code | (uint64_t)applied << 16, 0, 0);
    if (r != VMM_OK) {
        LOG_VMM_ERR("UNO_ID: the manager refused IDENTITY_DONE code=%u applied=0x%x (reply %lu)\n", code, applied, r);
    }
}

/* After every event while the guest runs (fault(), notified()): vsock's deadlines and queues, then the pending
 * identity request — on the child's first exit after its RUN (the vCPU ran: its vsock driver serves the queues). */
static void cell_vsock_after_event(void)
{
    if (held) {
        return; /* SAVE / RESTORE until RUN: the guest's queues are not served, nothing is sent */
    }
    d1_after_event();
    if (!ident.pending) {
        return;
    }
    uint64_t now = guest_time_tsc_now();
    if (!ident.since_tsc) {
        ident.since_tsc = now;
    }
    uint64_t waited = ident_ms(now - ident.since_tsc);
    bool quiet = d1_vsock_quiet();
    if (!quiet && waited < CELL_IDENT_QUIET_WAIT_MS) {
        return;
    }
    ident.pending = false;
    LOG_VMM("UNO_ID start mask=0x%x mac=%02x:%02x:%02x:%02x:%02x:%02x ip4=%u.%u.%u.%u/%u (FORK child, %lu ms after "
            "its first exit, vsock %s)\n", ident.mask, ident.mac[0], ident.mac[1], ident.mac[2], ident.mac[3],
            ident.mac[4], ident.mac[5], ident.ip4[0], ident.ip4[1], ident.ip4[2], ident.ip4[3],
            (ident.mask & UNO_IDENTITY_IPV4) ? CELL_VSOCK_PREFIX : 0, waited, quiet ? "quiet" : "not quiet");
    /* vmm_applied = 0, unlike U1: snap_restore() did put FORK's MAC into the device (cell_net_set_mac), but a running
     * Linux keeps the MAC it read at probe — the child's live address is the agent's work, and only that counts.
     * Without bit 4 the IPv4 fields are zero (uno_identity_args2_ok). */
    static const uint8_t no_ip4[4];
    bool v4 = ident.mask & UNO_IDENTITY_IPV4;
    /* the result goes to the manager as VMM_REPORT_IDENTITY_DONE (ident_report: from d1_identity_done at the session's
     * UNO_ID DONE line — possibly inside d1_identity_start2 already — or here, when no session started), and the
     * manager raises the child's IDENTITY_DONE event (CLONE_IDENTITY §6.4); the UNO_ID DONE line stays for the stand */
    d1_identity_done = ident_report;
    ident.reporting = true;
    if (!d1_identity_start2(ident.mask, ident.mac, v4 ? ident.ip4 : no_ip4, v4 ? CELL_VSOCK_PREFIX : 0, 0)) {
        LOG_VMM("UNO_ID DONE code=%u applied=0x0 ms=0 result=not-started agent_kind=-1 agent_code=-1 out_len=0 "
                "err_len=0\n", UNO_IDENTITY_DONE_NO_AGENT);
        ident_report(UNO_IDENTITY_DONE_NO_AGENT, 0);
    }
}
#endif

static bool snap_restore(void)
{
#if defined(CELL_ALL)
    if (!snap_fits()) {
        return false;
    }
    /* the vCPU threads park when they start (one vCPU: parked at once) */
    vmm_smp_pause_all(NULL, NULL);
#endif
    snap_init_store();
    s1_take_cpu_profile();
    /* the TSC tolerance (docs/TSC_TOLERANCE.md): the manager's for this node, 0 = this build's (500 ppm on
     * hardware, 1 % under TCG) */
    s1_tsc_set_tolerance_ppm(cell_config.tsc_tol_ppm);
    uint64_t seq = 0;
#if defined(CELL_VMGENID)
    /* every restore is a new VM generation; no entropy for a new ID: no restore (d2/vmgenid.h) */
    if (!d2_vmgenid_prepare()) {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: no new VM generation ID\n");
        return false;
    }
#endif
    /* gap 5.1: lazily only where the manager deferred the RAM; LAZY alone (an older manager, a VM not created for
     * it) is loaded eagerly as before */
#if defined(CELL_ALL)
    const bool lazy = false; /* no CELL_CAP_SNAP_LAZY in this image: RESTORE{lazy} is loaded eagerly */
#else
    const uint64_t deferred = CELL_SNAP_OP_LAZY | CELL_SNAP_OP_POPULATE;
    bool lazy = (snap_op_seen & deferred) == deferred;
#endif
    if (lazy && !cell_npt_lazy_start(cell_config.ram_max >> 12, lazy_populate)) {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: %lu bytes of RAM cannot be restored lazily\n", cell_config.ram_max);
        return false;
    }
    /* gap 5.1 step 5: a fork's child, over the source's RAM (never lazy: the manager does not defer it) */
    const bool shared = (CELL_CAPS_SNAP & CELL_CAP_FORK) && (snap_op_seen & CELL_SNAP_OP_SHARED);
    enum s1_restore_mode mode = shared ? S1_RESTORE_SHARED : lazy ? S1_RESTORE_LAZY : S1_RESTORE_EAGER;
    if (shared && lazy) {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: a fork's RAM is not deferred\n");
        return false;
    }
    if (!s1_restore(0, cell_config.snap_size, mode, true, &seq)) {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: the guest does not run\n");
        return false;
    }
#if defined(CELL_NET)
    if (shared) {
        /* the child's own MAC (FORK's, in cell_config since the cell was built; the filter has it since start()) on
         * the restored NIC, before the devices run */
        uint8_t m[6];
        for (unsigned i = 0; i < 6; i++) {
            m[i] = cell_config.guest_mac >> (8 * i);
        }
        cell_net_set_mac(m);
    }
#endif
#if defined(CELL_ALL)
    snap_seq = seq;
    restore_failed = false;
    /* R5: the devices wait for RUN as after a PAUSE (as the single-vCPU path below) */
#if defined(CELL_DISK)
    cell_disk_plug(true);
#endif
#if defined(CELL_NET)
    cell_net_plug(true);
#endif
    /* each vCPU thread its own registers; the last one reports (one vCPU: both here, now) */
    return vmm_smp_each_parked(all_restore_vcpu, all_restore_done);
#endif
#if defined(CELL_VMGENID)
    /* the new ID into the restored guest's page (lazy: gpa_to_hva loads that page from the window first) and the
     * GED pulse (taken when the vCPU runs at RUN); a snapshot of a guest booted without the device is not woken */
    if (!d2_vmgenid_commit()) {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: no VM generation ID in the snapshot\n");
        return false;
    }
#endif
    lazy_on = lazy;
    snap_seq = seq;
    held_was_on = microkit_x86_vcpu_state.is_on;
    microkit_vcpu_x86_off();
    held = true;
    /* R5: the devices wait for RUN as after a PAUSE (unplugging then serves what the guest had queued) */
#if defined(CELL_DISK)
    cell_disk_plug(true);
#endif
#if defined(CELL_NET)
    cell_net_plug(true);
#endif
    check_pending = !shared; /* a fork's child: its own beat check (fork_role) */
    beat_at_save = guest_beat;
    beat_at_save_seen = beat_seen;
    if (shared) {
#if defined(CELL_VSOCK)
        ident_arm();
#endif
        fork_role = FORK_CHILD;
        fork_first = true;
        fork_bad = false;
        fork_beats = 0;
        uint64_t mac = cell_config.guest_mac;
        LOG_VMM("UNO_F5 FORK RESTORE seq=%lu: the state in %lu us over %lu MiB of the source's RAM (shared, read-only; "
                "written: copied), MAC %02lx:%02lx:%02lx:%02lx:%02lx:%02lx, %s, guest beat %lu at the fork, vCPU %s; %lu us "
                "since the VMM started\n",
                snap_seq, snap_us(s1_stats.t_devices - s1_stats.t_restore_start), cell_config.ram_max >> 20, mac & 0xff,
                (mac >> 8) & 0xff, (mac >> 16) & 0xff, (mac >> 24) & 0xff, (mac >> 32) & 0xff, (mac >> 40) & 0xff,
#if defined(CELL_VMGENID)
                "a new VM generation ID",
#else
                "no VM generation ID device in this image",
#endif
                guest_beat, held_was_on ? "running" : "halted", snap_us(rdtsc() - vmm_start_tsc));
        return true;
    }
    if (lazy_on) {
        LOG_VMM("UNO_C5 RESTORE seq=%lu: lazy, state in %lu us (header and state checked in %lu us), %lu of %lu RAM "
                "chunks left in the snapshot, guest beat %lu at the snapshot, vCPU %s; %lu us since the VMM started\n",
                snap_seq, snap_us(s1_stats.t_devices - s1_stats.t_restore_start),
                snap_us(s1_stats.t_checked - s1_stats.t_restore_start), cell_npt_chunks_left(),
                cell_config.ram_max >> CHUNK_BITS, guest_beat, held_was_on ? "running" : "halted",
                snap_us(rdtsc() - vmm_start_tsc));
        return true;
    }
    LOG_VMM("UNO_C5 RESTORE seq=%lu: %lu RAM pages loaded in %lu us (header and state checked in %lu us), "
            "guest beat %lu at the snapshot, vCPU %s; %lu us since the VMM started\n",
            snap_seq, s1_stats.pages_loaded_eager, snap_us(s1_stats.t_devices - s1_stats.t_restore_start),
            snap_us(s1_stats.t_checked - s1_stats.t_restore_start), guest_beat, held_was_on ? "running" : "halted",
            snap_us(rdtsc() - vmm_start_tsc));
    return true;
}
#endif
#if !defined(WAKE_MARK)
/* the VMM without CELL_SNAP (P2, the plain cells): start() marks nothing */
#define WAKE_MARK(i) ((void)0)
#endif

/* Append " uno_ram_mib=<RAM in MiB>" to the command line in `buf` (room for it: the buffers above); its new length. */
static size_t cmdline_ram_mib(char *buf, uint64_t ram_bytes)
{
    size_t at = 0;
    while (buf[at]) {
        at++;
    }
    memcpy(buf + at, GUEST_CMDLINE_RAM, sizeof(GUEST_CMDLINE_RAM));
    at += sizeof(GUEST_CMDLINE_RAM) - 1;
    char mib[8];
    int digits = 0;
    for (uint64_t v = ram_bytes >> 20; digits == 0 || v != 0; v /= 10) {
        mib[digits++] = '0' + v % 10; /* at most 7: the manager's RAM table is 17 GiB */
    }
    while (digits > 0) {
        buf[at++] = mib[--digits];
    }
    buf[at] = 0;
    return at;
}

#if defined(CELL_NET)
/* R4: a VM with a network window and an IPv4 address from CREATE: append " uno_net=<a.b.c.d>" at buf + cl (room
 * for it: the buffers above) */
static void cmdline_net(char *buf, size_t cl)
{
    if (!cell_config.net_ring_hva || (uint32_t)cell_config.guest_ip4 == 0) {
        return;
    }
    memcpy(buf + cl, GUEST_CMDLINE_NET, sizeof(GUEST_CMDLINE_NET));
    cl += sizeof(GUEST_CMDLINE_NET) - 1;
    for (unsigned i = 0; i < 4; i++) {
        unsigned b = (cell_config.guest_ip4 >> (8 * i)) & 0xff;
        if (b >= 100) {
            buf[cl++] = '0' + b / 100;
        }
        if (b >= 10) {
            buf[cl++] = '0' + b / 10 % 10;
        }
        buf[cl++] = '0' + b % 10;
        buf[cl++] = i < 3 ? '.' : 0;
    }
}
#endif

static bool start(void)
{
#if defined(CELL_SNAP)
    vmm_start_tsc = rdtsc();
    CON_HOLD((cell_config.snap_op & 0xff) == CELL_SNAP_OP_RESTORE);
#endif
    WAKE_MARK(0);
    uint64_t ram_bytes = cell_config.ram_max;
    uint64_t ram_hva = cell_config.ram_hva;

    if (cell_config.magic != CELL_MAGIC || ram_bytes == 0) {
        LOG_VMM_ERR("no cell configuration\n");
        return false;
    }
#if defined(CELL_SNAP) && (CELL_CAPS_SNAP & CELL_CAP_FORK)
    /* gap 5.1 step 5: a fork's child: its RAM is the source's, already mapped (read-only) by the manager */
    const bool ram_shared = (cell_config.snap_op & 0xff) == CELL_SNAP_OP_RESTORE && (cell_config.snap_op & CELL_SNAP_OP_SHARED);
#else
    const bool ram_shared = false;
#endif
    if (ram_shared) {
        LOG_VMM("VM %lu (incarnation %lu): a fork: %lu MiB of guest RAM shared with the source, read-only\n",
                cell_config.vm_id, cell_config.incarnation, ram_bytes >> 20);
    } else {
        LOG_VMM("VM %lu (incarnation %lu): asking the manager for %lu MiB of guest RAM\n", cell_config.vm_id,
                cell_config.incarnation, ram_bytes >> 20);
    }
    WAKE_MARK(1);
    for (uint64_t chunk = 0; !ram_shared && chunk < ram_bytes >> CHUNK_BITS; chunk++) {
        uint64_t r = mgr_call(VMM_OP_MEM_REQUEST, 1, chunk, 0, 0, 0);
        if (r != VMM_OK) {
            LOG_VMM_ERR("manager refused RAM chunk %lu: %lu\n", chunk, r);
            return false;
        }
    }
    WAKE_MARK(2);

#if defined(CELL_SNAP)
    /* C5.1: started for RESTORE (boot_mode SNAPSHOT): the guest comes from the window, not from Linux.
     * Only a RESTORE is taken as seen here: a HOLD or SAVE the manager wrote while this VMM was still
     * starting (a SNAPSHOT right after RESUME, B1_DESIGN §3.4 p.6) is served once the guest is set up
     * (init: snap_command), not lost as "seen". */
    bool restoring = (cell_config.snap_op & 0xff) == CELL_SNAP_OP_RESTORE;
    if (restoring) {
        snap_op_seen = cell_config.snap_op;
    }
    uint64_t profile = cell_config.cpu_profile;
    if (restoring && !snap_header_profile(&profile)) {
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_RESTORED, 0, 0, 0);
        failure_reported = true;
        return false;
    }
#else
    const bool restoring = false;
    uint64_t profile = cell_config.cpu_profile;
    (void)profile;
#endif
#if defined(CELL_CPU_PROFILE)
    if (!profile_start(profile)) {
        return false;
    }
#elif !defined(CELL_SMP)
    if (cell_config.cpu_profile != 0) {
        /* the manager does not send one to an image without CELL_CAP_CPU_PROFILE; a belt for the braces */
        LOG_VMM_ERR("CPU_PROFILE_UNSUPPORTED: this VMM build has no CPU profiles (hash 0x%016lx asked)\n",
                    cell_config.cpu_profile);
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_CPU_REFUSED, (uint64_t)1 << 56, 0, 0);
        failure_reported = true;
        return false;
    }
#endif
    ucon_init();
    addr_command(true);
    power_seen = cell_config.power;

#if defined(CELL_RAM_HIGH)
    /* gap 4.3: the (boot) RAM below the PCI hole at 3 GiB, the rest of it from 4 GiB (where the manager
     * maps those RAM indices: backend.rs vmem_gpa_chunk) */
    uint64_t ram_low = ram_bytes < PCI_MMIO_APERATURE_GPA ? ram_bytes : PCI_MMIO_APERATURE_GPA;
#if !defined(CELL_VMEM)
    if (ram_low < ram_bytes) {
        LOG_VMM("RAM: guest boots with %lu MiB (%lu MiB of it from 4 GiB)\n", ram_bytes >> 20, (ram_bytes - ram_low) >> 20);
    }
#endif
#else
    uint64_t ram_low = ram_bytes;
#endif
    arch_guest_init_t args = {
#if defined(CELL_SMP)
        .num_vcpus = cell_config.vcpu_possible,
#endif
        .bsp = true,
        .timer_ch = CELL_CH_TIMER,
        .num_guest_ram_regions = ram_low < ram_bytes ? 2 : 1,
        .guest_ram_regions = {
            (struct guest_ram_region) { .gpa_start = LOW_RAM_START_GPA, .size = ram_low, .vmm_vaddr = (void *)ram_hva },
#if defined(CELL_RAM_HIGH)
            (struct guest_ram_region) {
                .gpa_start = RAM_HIGH_GPA, .size = ram_bytes - ram_low, .vmm_vaddr = (void *)(ram_hva + RAM_HIGH_GPA) },
#endif
        },
        .pci_init = (struct guest_pci_init) {
            .ecam_gpa = 0,
            .ecam_size = 0,
            .mmio_aperature_gpa = PCI_MMIO_APERATURE_GPA,
            .mmio_aperature_size = PCI_MMIO_APERATURE_SIZE,
        },
    };
#if defined(LIBVMM_TSC_SET_HOST_HZ)
    /* the manager's TSC rate, the one its clock runs on (docs/TSC_FROM_MANAGER.md): guest_init() takes it
     * instead of measuring for ~0.1 s; 0 (an older manager): measured as before */
    tsc_set_host_hz(cell_config.tsc_hz);
#endif
    if (!guest_init(args)) {
        LOG_VMM_ERR("Failed to initialise VMM\n");
        return false;
    }
    WAKE_MARK(3);
#if defined(CELL_VMGENID)
    /* the ID at the start of the second-to-last 4 KiB page below the PCI hole (in RAM, so in every snapshot;
     * as S1 places it, s1/client_vmm.c D2_VMGENID_PAGE_GPA): its ADDR ports and GED pin, at boot and at restore */
    if (!d2_vmgenid_init(LOW_RAM_START_GPA + ram_low - 0x2000)) {
        return false;
    }
#endif
#if defined(CMOS_WALL_CLOCK)
    /* uno-ctl 1.6: the wall clock of this CREATE (a restore's too: the snapshot does not carry it), counted
     * on the host TSC from the manager's reading; guest_time_tsc_hz() is still the host's rate here (a
     * restore sets the snapshot's later) */
    if (cell_config.wall_clock_ns) {
        cmos_set_wall_clock(cell_config.wall_clock_ns, cell_config.wall_clock_tsc, guest_time_tsc_hz());
        LOG_VMM("UNO_TIME RTC wall clock %lu s (Unix) from CREATE%s\n", (unsigned long)(cell_config.wall_clock_ns / 1000000000ull),
                restoring ? ", for the restored guest" : "");
    }
#endif
#if defined(CELL_SNAP)
    if (!restoring) {
        s1_take_cpu_profile(); /* the virtual CPU's fingerprint, for the snapshots of this guest */
    }
#endif

    char *cmdline = (char *)GUEST_CMDLINE;
#if !defined(CELL_SMP) && !defined(CELL_VMEM)
    memcpy(guest_cmdline, GUEST_CMDLINE, sizeof(GUEST_CMDLINE));
    if (cell_config.mode & 1) {
        memcpy(guest_cmdline + sizeof(GUEST_CMDLINE) - 1, GUEST_CMDLINE_DEAF, sizeof(GUEST_CMDLINE_DEAF));
    }
    if (cell_config.mode & CELL_MODE_PAUSE_TEST) {
        size_t at = sizeof(GUEST_CMDLINE) - 1 + ((cell_config.mode & 1) ? sizeof(GUEST_CMDLINE_DEAF) - 1 : 0);
        memcpy(guest_cmdline + at, GUEST_CMDLINE_BUSY, sizeof(GUEST_CMDLINE_BUSY));
    }
    size_t cl = cmdline_ram_mib(guest_cmdline, ram_bytes);
#if defined(CELL_NET)
    cmdline_net(guest_cmdline, cl);
#else
    (void)cl;
#endif
    cmdline = guest_cmdline;
#endif
#if defined(CELL_VMEM)
    if (!vmem_init()) {
        return false;
    }
#if !defined(CELL_ALL)
    /* the test guest's mode (boot_arg bits 8..15): its agent reads it from the command line */
    memcpy(guest_cmdline, GUEST_CMDLINE_VMEM, sizeof(GUEST_CMDLINE_VMEM));
    size_t at = sizeof(GUEST_CMDLINE_VMEM) - 1;
    guest_cmdline[at++] = '0' + cell_config.mode % 10;
    guest_cmdline[at] = 0;
    at = cmdline_ram_mib(guest_cmdline, ram_bytes);
    if (cell_config.mode == 2) {
        memcpy(guest_cmdline + at, GUEST_NO_VMEM_DRIVER, sizeof(GUEST_NO_VMEM_DRIVER));
    }
    cmdline = guest_cmdline;
#endif
#endif
#if defined(CELL_SMP)
    /* all possible vCPUs are in the MADT, the guest boots with the ones it may run (X2) */
    cmd_seq_seen = cell_config.cmd_seq;
    vcpu_target = cell_config.vcpu_target;
    if (vcpu_target < 1 || vcpu_target > x86_num_vcpus) {
        LOG_VMM_ERR("M2: %lu of %lu vCPUs at boot\n", vcpu_target, x86_num_vcpus);
        return false;
    }
    /* a SET_VCPUS that came before the boot is answered like any other, once the guest confirms */
    vcpu_reported = cmd_seq_seen == 0;
    vcpu_cmd_tsc = 0;
    for (size_t v = vcpu_target; v < x86_num_vcpus; v++) {
        x86_vcpus[v].allowed = false;
    }
    memcpy(guest_cmdline, GUEST_CMDLINE_SMP, sizeof(GUEST_CMDLINE_SMP));
    size_t at = sizeof(GUEST_CMDLINE_SMP) - 1;
    if (vcpu_target >= 10) {
        guest_cmdline[at++] = '0' + vcpu_target / 10;
    }
    guest_cmdline[at++] = '0' + vcpu_target % 10;
    guest_cmdline[at] = 0;
#if defined(CELL_ALL)
    /* CELLALL: "... maxcpus=N uno_all=1 uno_b3=3 uno_ram_mib=M [uno_net=a.b.c.d]" (the boot RAM; the plug region is
     * not in the E820 map, the virtio-mem driver adds it) */
    memcpy(guest_cmdline + at, GUEST_CMDLINE_ALL, sizeof(GUEST_CMDLINE_ALL));
    cmdline_net(guest_cmdline, cmdline_ram_mib(guest_cmdline, ram_bytes));
#else
    cmdline_ram_mib(guest_cmdline, ram_bytes);
#endif
    cmdline = guest_cmdline;
#if CELL_TICK_MIN_US > 0
    lapic_timer_set_min_delay(guest_time_tsc_hz() / 1000000 * CELL_TICK_MIN_US);
#endif
    if (!fault_register_pio_exception_handler(CELL_VCPU_PORT, 1, vcpu_port_access, NULL)) {
        return false;
    }
    LOG_VMM("M2: %lu vCPUs (one thread each), %lu online at boot; local APIC timers at most every %d us (TCG aid)\n",
            x86_num_vcpus, vcpu_target, CELL_TICK_MIN_US);
#endif
    size_t kernel_size = _guest_kernel_image_end - _guest_kernel_image;
#if defined(CELL_BENCH)
    size_t initrd_size = 0; /* the root is the disk (GUEST_CMDLINE above) */
#else
    size_t initrd_size = _guest_initrd_image_end - _guest_initrd_image;
#endif
    size_t dsdt_aml_size = _guest_dsdt_aml_end - _guest_dsdt_aml;
    if (!restoring
        && !linux_setup_images((uintptr_t)_guest_kernel_image, kernel_size, (uintptr_t)_guest_initrd_image,
                               initrd_size, _guest_dsdt_aml, dsdt_aml_size, cmdline, &initial_regs, &linux_setup)) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        return false;
    }
#if defined(CELL_SNAP)
    /* A restored guest has its ACPI tables in its RAM already (no linux_setup_images()), but libvmm registers the I/O
     * ports of the FADT (PM1a event and control - the guest's \_S5 power-off -, the PM timer, SMI command, the reset
     * register) only when it builds the FADT: without them the restored guest's power-off was a no-op (it went on
     * with "reboot: Power down" and a kernel warning, CELLALL POWER after a RESTORE). A FADT built into a
     * scratch buffer registers them; their state is the snapshot's (acpi_pm_state_restore). */
    static struct fadt restore_fadt;
    if (restoring && !fadt_build(&restore_fadt, 0, 0)) {
        LOG_VMM_ERR("UNO_C5 RESTORE failed: the ACPI I/O ports of the restored guest\n");
        return false;
    }
#endif
#if defined(CELL_VMGENID)
    /* a fresh boot: the page reserved in the E820 map of the zero page, the first ID written */
    if (!restoring && !d2_vmgenid_boot(initial_regs.esi)) {
        return false;
    }
#endif
    if (!fault_register_pio_exception_handler(CELL_STATUS_PORT, 2, status_port_access, NULL)
        || !fault_register_pio_exception_handler(COM1_PORT, 8, com1_access, NULL)) {
        return false;
    }
#if defined(CELL_ACPI_POWER)
    acpi_set_guest_power_handler(guest_power);
    if (!virq_register(X86_IOAPIC_IRQ_ROUTE(0, CELL_GED_PIN), NULL, NULL)) {
        LOG_VMM_ERR("UNO_V13: cannot register IOAPIC pin %d for the power button\n", CELL_GED_PIN);
        return false;
    }
#endif
#if defined(CELL_KBD)
    i8042_init(&kbd, kbd_irq, NULL);
    if (!fault_register_pio_exception_handler(I8042_DATA_PORT, 1, kbd_access, (void *)(uintptr_t)I8042_DATA_PORT)
        || !fault_register_pio_exception_handler(I8042_CMD_PORT, 1, kbd_access, (void *)(uintptr_t)I8042_CMD_PORT)
        || !virq_register(X86_IOAPIC_IRQ_ROUTE(0, CELL_KBD_IRQ), NULL, NULL)) {
        LOG_VMM_ERR("UNO_V13: cannot set up the keyboard controller\n");
        return false;
    }
#endif
    LOG_VMM("UNO_V13 caps 0x%lx: console ring %s, power button %s, keyboard %s, CPU profiles %s\n", (uint64_t)CELL_CAPS,
            ucon ? "on" : "off", (CELL_CAPS & CELL_CAP_POWER_ACPI) ? "yes" : "no", (CELL_CAPS & CELL_CAP_POWER_KBD) ? "yes" : "no",
            (CELL_CAPS & CELL_CAP_CPU_PROFILE) ? "yes" : "no");
#if defined(P2_PT)
    if (cell_config.pci_dev && !p1_passthrough_init()) {
        LOG_VMM_ERR("P2: the PCI device given by the manager could not be set up\n");
        return false;
    }
#endif
#if defined(CELL_DISK)
    /* R5: a restored VM's disk is up before the snapshot is loaded over it (its virtio state comes from there) */
    if (cell_config.disk_ring_hva && !cell_disk_init(cell_config.disk_ring_hva, cell_config.vm_id, cell_config.incarnation)) {
        return false;
    }
#endif
#if defined(CELL_NET)
    /* R4: the network window, with the address of CREATE (the filter's, armed by addr_command(true)) */
    if (cell_config.net_ring_hva) {
        uint8_t mac[6];
        for (unsigned i = 0; i < 6; i++) {
            mac[i] = cell_config.guest_mac >> (8 * i);
        }
        if (!cell_net_init(cell_config.net_ring_hva, cell_config.vm_id, cell_config.incarnation, mac)) {
            return false;
        }
    }
#endif
#if defined(CELL_VSOCK)
    /* CLONE_IDENTITY §6.4: vsock, in every VM of this image (booted or restored: a snapshot has its record), before
     * the snapshot is loaded over it */
    if (!d1_devices_init()) {
        return false;
    }
#endif
#if defined(CELL_ALL)
    if (restoring) {
        if (!snap_restore()) {
            /* a TSC refusal (docs/TSC_TOLERANCE.md) is decided in s1_restore() before the vCPUs' registers, so
             * all_restore_done() never sees it: CPU_REFUSED here, so the node-agent cold-boots (CELL_VMM_ALL §9.1) */
            uint64_t refused = s1_tsc_refusal_arg();
            mgr_call(VMM_OP_REPORT, 2, refused ? VMM_REPORT_CPU_REFUSED : VMM_REPORT_RESTORED, refused, 0, 0);
            failure_reported = true;
            return false;
        }
        /* RESTORED comes from all_restore_done() (one vCPU: it came already); the vCPU threads start parked */
        return vmm_smp_start_threads();
    }
#elif defined(CELL_SNAP)
    if (restoring) {
        WAKE_MARK(4);
        bool ok = snap_restore();
        WAKE_MARK(5);
        uint64_t refused = ok ? 0 : s1_tsc_refusal_arg();
        if (refused) {
            /* the snapshot cannot run on this host's CPU (its TSC rate, docs/TSC_TOLERANCE.md): stop reason
             * CPU_PROFILE with the class and the rates, not RESTORE_FAILED, so the node-agent cold-boots */
            mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_CPU_REFUSED, refused, 0, 0);
            failure_reported = true;
            return false;
        }
        mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_RESTORED, ok, 0, 0);
        WAKE_MARK(6);
        if (ok && lazy_on) {
            /* gap 5.1: RESTORE_COMPLETE when the last chunk is with the guest (lazy_check) */
            lazy_check();
        } else if (ok && (snap_op_seen & CELL_SNAP_OP_LAZY)) {
            /* asked for lazily, done eagerly: everything is in already */
            mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_RESTORE_COMPLETE, 0, 0, 0);
        }
        failure_reported = !ok;
        return ok;
    }
#endif
    if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                               linux_setup.gdt_limit, &initial_regs)) {
        LOG_VMM_ERR("Failed to start guest\n");
        return false;
    }
    return true;
}

#if defined(CELL_COW)
/* F1 (docs/F1_FORK_DESIGN.md §4): RAM shared with a fork is read-only in the nested page tables. A
 * write of the guest to it is a nested page fault on a present page: the manager gives this VM its
 * own copy of the chunk (VMM_OP_MEM_COW), then the instruction is retried. Anything else (MMIO, a
 * missing page) goes on to libvmm as before. The VMM's own writes to such RAM fault in the manager,
 * which does the same without a call. */
static uint64_t cow_refusals;

static bool cow_npf(uint64_t gpa, uint64_t info1)
{
    if ((info1 & 3) != 3) { /* bit 0: the page is present, bit 1: a write */
        return false;
    }
    uint64_t boot = cell_config.ram_max >> CHUNK_BITS, index;
#if defined(CELL_RAM_HIGH)
    uint64_t low = boot < CELL_VMEM_LOW_CHUNKS ? boot : CELL_VMEM_LOW_CHUNKS;
    if ((gpa >> CHUNK_BITS) < low) {
        index = gpa >> CHUNK_BITS;
    } else if (gpa >= RAM_HIGH_GPA && ((gpa - RAM_HIGH_GPA) >> CHUNK_BITS) < boot - low) {
        index = low + ((gpa - RAM_HIGH_GPA) >> CHUNK_BITS);
#if defined(CELL_VMEM)
    } else if (gpa >= vmem_gpa) {
        index = boot + ((gpa - vmem_gpa) >> CHUNK_BITS);
#endif
    } else {
        return false;
    }
#else
    if ((gpa >> CHUNK_BITS) < boot) {
        index = gpa >> CHUNK_BITS;
    } else {
        return false;
    }
#endif
    uint64_t r = mgr_call(VMM_OP_MEM_COW, 1, index, 0, 0, 0);
    if (r != VMM_OK) {
        if (cow_refusals++ < 8) {
            LOG_VMM_ERR("F1: the manager refused a copy of RAM index %lu (GPA 0x%lx): %lu\n", index, gpa, r);
        }
        return false;
    }
    return true;
}
#endif

#if defined(CELL_SNAP) && defined(CELL_COW)
/* One hook for both: a page that is not there yet (gap 5.1, the lazy RESTORE), then a write to a shared one (F1). */
static bool cell_npf(uint64_t gpa, uint64_t info1)
{
    return lazy_npf(gpa, info1) || cow_npf(gpa, info1);
}
#endif

#if defined(CELL_COW) && !defined(CONFIG_X86_SVM)
/* Gap 1.1, VT-x: libvmm's EPT violation hook (s2/patches/libvmm/0001) gets the exit qualification, not SVM's EXITINFO1.
 * The hooks above read SVM's bits (bit 0: the page is present, bit 1: a write), so the qualification is put into
 * them: "present" = the EPT entry grants any of read/write/execute (bits 3..5, SDM Vol. 3C Table 28-7), "write" =
 * the access was a data write (bit 1). */
static bool cell_ept(uint64_t gpa, uint64_t qual)
{
    uint64_t info1 = ((qual & 0x38) ? 1u : 0u) | ((qual & 0x2) ? 2u : 0u);
#if defined(CELL_SNAP)
    return cell_npf(gpa, info1);
#else
    return cow_npf(gpa, info1);
#endif
}
#endif

void init(void)
{
#if defined(P2_PT)
    acpi_guest_msi = true; /* the passed-through device may get MSI-X */
#endif
#if defined(CELL_SNAP) && defined(CELL_COW) && defined(CONFIG_X86_SVM)
    svm_npf_hook = cell_npf;
#elif defined(CELL_COW) && defined(CONFIG_X86_SVM)
    svm_npf_hook = cow_npf;
#elif defined(CELL_COW)
    vmx_ept_hook = cell_ept; /* gap 1.1: VT-x */
#endif
    if (!start()) {
        CON_RELEASE();
        if (!failure_reported) {
            mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_VMM_FAILED, 0, 0, 0);
        }
        return;
    }
#if defined(CELL_SNAP) && (!defined(CELL_SMP) || defined(CELL_ALL))
    /* a snapshot operation written while starting (its doorbell may have come before this point, and is
     * also served by notified(): the same word twice is one operation); CELLALL: the vCPU threads run now */
#if defined(CELL_ALL)
    vmm_lock();
#endif
    snap_command();
#if defined(CELL_ALL)
    vmm_unlock();
#endif
#endif
}

#if !defined(CONFIG_X86_SVM) && !defined(LIBVMM_VMX_HLT_EXIT)
/* VT-x without HLT exits (libvmm m1v/0001): guest timeouts use the VMX-preemption timer; the timer
 * channel is only read (ppcall), a notification on it is a leftover and is ignored. With HLT exits
 * libvmm's guest_time_handle_notification() serves the timeouts of a halted VCPU. */
static bool guest_time_handle_notification(microkit_channel ch)
{
    return ch == CELL_CH_TIMER;
}
#endif

#if !defined(CELL_SMP) || defined(CELL_ALL)
static void cell_notified(microkit_channel ch);
#endif

void notified(microkit_channel ch)
{
    CON_TICK(); /* docs/X1_G1_HW.md day 3: held lines of a restore past CON_HOLD_MAX_MS */
#if defined(P2_PT)
    if (p1_passthrough_notified(ch)) {
        return;
    }
#endif
#if defined(CELL_ALL)
    /* CELLALL: everything under the VMM lock (with several vCPUs this thread enters no guest) */
    vmm_lock();
    cell_notified(ch);
    vmm_unlock();
#elif defined(CELL_SMP)
    /* With several vCPUs this thread enters no guest: it serves the channels under the VMM lock. */
    vmm_lock();
    if (ch == CELL_CH_CMD) {
        v13_command();
        vcpu_command();
    } else if (!guest_time_handle_notification(ch)) {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
    vmm_unlock();
#else
    cell_notified(ch);
#if defined(CELL_VSOCK)
    cell_vsock_after_event();
#endif
#if defined(CELL_WAKE_TRACE)
    wake_event(false);
#endif
#endif
}

#if !defined(CELL_SMP) || defined(CELL_ALL)
/* The channels of the plain image (and of CELLALL, lock held). */
static void cell_notified(microkit_channel ch)
{
    if (ch == CELL_CH_CMD) {
        v13_command();
#if defined(CELL_ALL)
        /* applied at RUN while the guest is held (snap_run) */
        if (!held) {
            vcpu_command();
            vmem_command();
        }
#elif defined(CELL_VMEM)
        vmem_command();
#endif
#if defined(CELL_SNAP)
        snap_command();
        /* a device woke the held guest (a POWER while held): it runs at RUN */
        snap_keep_held();
        lazy_poll(); /* gap 5.1: a tick that came due while RUN served the guest's timeouts */
#endif
        return;
    }
#if defined(CELL_SNAP)
    if (held && ch == CELL_CH_TIMER) {
#if defined(CELL_DISK)
        snap_drain_timer(); /* the SAVE's drain deadline */
#endif
        return; /* the guest's: served at RUN (guest_time_maintenance) */
    }
#endif
#if defined(CELL_DISK)
    if (cell_disk_notified(ch)) {
#if defined(CELL_SNAP)
        snap_drain_check();
        lazy_poll();
#endif
        return;
    }
#endif
#if defined(CELL_NET)
#if defined(CELL_WAKE_TRACE)
    if (ch == CELL_CH_RING_NET) {
        wake_rx();
    }
#endif
    if (cell_net_notified(ch)) {
#if defined(CELL_SNAP)
        lazy_poll();
#endif
        return;
    }
#endif
    if (!guest_time_handle_notification(ch)) {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
#if defined(CELL_SNAP)
    lazy_poll();
#endif
}
#endif

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    CON_TICK(); /* docs/X1_G1_HW.md day 3: held lines of a restore past CON_HOLD_MAX_MS */
    if (fault_handle(child, msginfo)) {
#if defined(CELL_VMEM)
        vmem_progress();
#endif
#if defined(CELL_SNAP) && !defined(CELL_SMP)
        lazy_poll(); /* gap 5.1: the lazy RESTORE goes on between the guest's exits */
#endif
#if defined(CELL_WAKE_TRACE)
        wake_event(true);
#endif
#if defined(CELL_VSOCK)
        cell_vsock_after_event();
#endif
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    mgr_call(VMM_OP_REPORT, 2, VMM_REPORT_VMM_FAILED, 1, 0, 0);
    return seL4_False;
}
