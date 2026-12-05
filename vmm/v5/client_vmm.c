/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm V5a: VMM of a Linux guest on AMD SVM (seL4 KernelX86SVM + libvmm SVM backend).
 * Derived from libvmm d2e3716 examples/virtio_pci/client_vmm.c and client_vm/x86_64/
 * guest_arch_init.c (merged, same devices and memory layout). Changes for SVM:
 *  - the sDDF timer channel also carries the guest's timeouts (no VMX preemption timer on SVM):
 *    notified() hands it to guest_time_handle_notification();
 *  - a "VMM status" I/O port (V5_STATUS_PORT): any byte written there by the guest (e.g. through
 *    /dev/port) prints the VM-exit statistics, used by the test to report exit counts;
 *  - optional early serial console (-DV5_EARLYCON): bytes the guest writes to COM1 go to the
 *    seL4 debug console, for debugging boot failures before virtio-console is up;
 *  - VCPU snapshot self-test (test hook): the guest writes 'S' (run it after this VM exit) or
 *    'N' (run it about 0.3 s later from the timer notification, with the VMEnter interrupted
 *    while the guest was running) to the status port. The VMM saves the complete VCPU state,
 *    overwrites all of it (VMCB fields, GPRs, FPU/SSE registers, RIP/EVENTINJ), restores the
 *    saved state, saves again and compares; the guest then simply continues.
 *  - with -DLIBVMM_SVM_DEADLINE on a kernel with KernelX86SVMDeadline (make V5_DEADLINE=1, the
 *    default; docs/SVM_DEADLINE_DESIGN.md): guest timeouts ride on VMEnter as a deadline, the timer
 *    driver only wakes a halted VCPU. The 'N' test then asks the driver for its notification itself.
 *  - kernel entries per guest timer tick (test hook): 'T' / 'U' on the status port print the VMM's
 *    counters (and, through seL4_DebugDumpScheduler, the kernel's entry counters if the kernel was
 *    built with tests/svm/count-entries.patch) at the start / end of a measurement window.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/svm.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/config.h>
#include <sddf/network/queue.h>
#include <sddf/network/config.h>
#include <sddf/network/constants.h>
#include <sddf/timer/config.h>
#include <sddf/timer/client.h>
#include <sddf/util/printf.h>

#if !defined(CONFIG_X86_SVM)
#error "uno-vmm V5a VMM: needs a seL4 kernel with KernelX86SVM (board x86_64_generic_svm)"
#endif

#ifdef NETWORK_HW_HAS_CHECKSUM
#define HAVE_CSUM_OFFLOAD (true)
#else
#define HAVE_CSUM_OFFLOAD (false)
#endif

/* Device slots and IOAPIC pins: must match v5/... DSDT (libvmm virtio_pci_dsdt.dsl) */
#define VIRTIO_CONSOLE_PCI_DEVICE_SLOT 3
#define VIRTIO_CONSOLE_PCI_IOAPIC_PIN 9
#define VIRTIO_NET_PCI_DEVICE_SLOT 4
#define VIRTIO_NET_PCI_IOAPIC_PIN 10
#define VIRTIO_BLK_PCI_DEVICE_SLOT 5
#define VIRTIO_BLK_PCI_IOAPIC_PIN 11

#ifndef V5_GUEST_CMDLINE
#if defined(V5_EARLYCON)
#define V5_GUEST_CMDLINE "earlyprintk=serial,ttyS0,115200 keep_bootcon console=hvc0 loglevel=8 tsc=nowatchdog"
#else
#define V5_GUEST_CMDLINE "console=hvc0 loglevel=7 tsc=nowatchdog"
#endif
#endif
#define GUEST_RAM_SIZE 0x10000000
#define GUEST_RAM_HVA 0x20000000

/* Matches the DSDT */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000

#define V5_STATUS_PORT 0x5e0
#define COM1_PORT 0x3f8

/* Data from sdfgen */
__attribute__((__section__(".serial_client_config"))) serial_client_config_t serial_config;
__attribute__((__section__(".blk_client_config"))) blk_client_config_t blk_config;
__attribute__((__section__(".net_client_config"))) net_client_config_t net_config;
__attribute__((__section__(".vmm_config"))) vmm_config_t vmm_config;
__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;

/* Guest images (package_guest_images.S) */
extern char _guest_kernel_image[];
extern char _guest_kernel_image_end[];
extern char _guest_dsdt_aml[];
extern char _guest_dsdt_aml_end[];
extern char _guest_initrd_image[];
extern char _guest_initrd_image_end[];

/* sDDF data */
serial_queue_handle_t serial_rx_queue;
serial_queue_handle_t serial_tx_queue;
blk_queue_handle_t blk_queue;
net_queue_handle_t net_rx_queue;
net_queue_handle_t net_tx_queue;

/* Bookkeeping structures for virtio devices */
struct virtio_console_device virtio_console;
struct virtio_blk_device virtio_blk;
struct virtio_net_device virtio_net;

static linux_x86_setup_ret_t linux_setup;
static seL4_VCPUContext initial_regs;

/* ---- VCPU snapshot self-test ---- */

enum {
    SELFTEST_NONE,
    SELFTEST_AFTER_EXIT, /* 'S': run at the end of the VM exit being handled */
    SELFTEST_ARMED,      /* 'N': waiting for the timer */
    SELFTEST_FROM_NTFN,  /* 'N': timer fired in notified(), run at its end */
};
static int selftest_state;
static struct svm_vcpu_snapshot snap_a, snap_b;
/* In notified(), i.e. a VMEnter was interrupted or the VCPU is halted (no VM exit in between) */
static bool in_notified;
/* Guest RIP the VCPU was last resumed with: a different RIP in notified() means the guest
 * executed code before the notification interrupted it. */
static uint64_t resume_rip;
static int selftest_retries;
#define SELFTEST_MAX_RETRIES 2000

static void selftest_timer(size_t cookie);

#if defined(SVM_DEADLINE)
/* Guest timeouts end VMEnter as deadline exits (VM exits), never as notifications: the 'N' test
 * asks the timer driver for a notification itself. The driver keeps one timeout per client, so this
 * may replace guest_time's wake-up of a halted VCPU; its notification re-arms guest_time. */
static void selftest_arm_ntfn(uint64_t ns)
{
    selftest_state = SELFTEST_ARMED;
    sddf_timer_set_timeout(timer_config.driver_id, ns);
}
#endif

static void selftest_retry(void)
{
    selftest_retries++;
#if defined(SVM_DEADLINE)
    selftest_arm_ntfn(1000000);
#else
    selftest_state = SELFTEST_ARMED;
    guest_time_request_timeout(guest_time_tsc_hz() / 1000, selftest_timer, 0);
#endif
}

/* Guest timeouts are serviced from the timer notification and also after every VM exit
 * (guest_time_maintenance()). The 'N' test wants the first path only. */
static void selftest_timer(size_t cookie)
{
    if (!in_notified && selftest_retries < SELFTEST_MAX_RETRIES) {
        selftest_retry();
        return;
    }
    selftest_state = SELFTEST_FROM_NTFN;
}

static uint64_t snap_field(const struct svm_vcpu_snapshot *snap, uint16_t field)
{
    for (int i = 0; i < SVM_SNAPSHOT_NUM_FIELDS; i++) {
        if (svm_snapshot_fields[i] == field) {
            return snap->vmcb[i];
        }
    }
    return ~0ull;
}

/* Only with the VCPU stopped and no VM exit being handled (end of fault(), notified()). */
static void snapshot_selftest(const char *where)
{
    seL4_CPtr vcpu = BASE_VCPU_CAP + GUEST_BOOT_VCPU_ID;

    selftest_state = SELFTEST_NONE;
    uint64_t t_save = guest_time_tsc_now();
    if (!svm_vcpu_save(&snap_a)) {
        LOG_VMM_ERR("SNAPSHOT SELFTEST FAIL: save\n");
        return;
    }
    t_save = guest_time_tsc_now() - t_save;

    /* 1. Overwrite everything the snapshot covers. The values need not be valid for VMRUN: the
     * guest does not run before the restore. Bit 0 is flipped too (INT_STATE has only that one). */
    for (int i = 0; i < SVM_SNAPSHOT_NUM_FIELDS; i++) {
        svm_vmcb_write(svm_snapshot_fields[i], snap_a.vmcb[i] ^ 0x5a5a5a5a5a5a5a5bull);
    }
    seL4_VCPUContext junk;
    for (int i = 0; i < sizeof(junk) / sizeof(uint64_t); i++) {
        ((uint64_t *)&junk)[i] = ~((uint64_t *)&snap_a.gprs)[i];
    }
    microkit_vcpu_x86_write_regs(GUEST_BOOT_VCPU_ID, &junk);
    /* The XSAVE image (64-bit words): x87 control/status/tag/pointers (0..2), ST0-7 (4..19) and
     * XMM0-15 (20..51) are inverted. Where the kernel refuses values XRSTOR would fault on, one
     * valid bit is flipped: MXCSR flush-to-zero (word 3), XSTATE_BV SSE (word 64). The rest of
     * the XSAVE header (65..71) must stay zero; 52..63 are reserved bytes of the legacy area. */
    for (int c = 0; c < SVM_SNAPSHOT_FPU_WORDS / SEL4_SVM_FPU_CHUNK_WORDS; c++) {
        uint64_t w[SEL4_SVM_FPU_CHUNK_WORDS];
        for (int i = 0; i < SEL4_SVM_FPU_CHUNK_WORDS; i++) {
            int idx = c * SEL4_SVM_FPU_CHUNK_WORDS + i;
            w[i] = snap_a.fpu[idx];
            if (idx < 52 && idx != 3) {
                w[i] = ~w[i];
            } else if (idx == 3) {
                w[i] ^= 0x8000;
            } else if (idx == 64) {
                w[i] ^= 2;
            }
        }
        seL4_Error err = seL4_X86_VCPU_WriteFPU(vcpu, c, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
        if (err != seL4_NoError) {
            LOG_VMM_ERR("SNAPSHOT SELFTEST FAIL: overwriting FPU chunk %d: error %d\n", c, (int)err);
            return;
        }
    }
    microkit_x86_vcpu_state.rip = ~snap_a.rip;
    microkit_x86_vcpu_state.prim_proc_ctl = ~snap_a.intercepts;
    microkit_x86_vcpu_state.irq_info = ~snap_a.eventinj;
    for (int i = 0; i < 4; i++) {
        svm_guest_dr[i] = ~svm_guest_dr[i];
    }

    /* 2. Every single item must now read back different from the saved one, otherwise the
     * comparison after the restore would prove nothing for it. */
    if (!svm_vcpu_save(&snap_b)) {
        LOG_VMM_ERR("SNAPSHOT SELFTEST FAIL: save of the overwritten state\n");
        return;
    }
    int same = 0;
    for (int i = 0; i < SVM_SNAPSHOT_NUM_FIELDS; i++) {
        if (snap_a.vmcb[i] == snap_b.vmcb[i]) {
            LOG_VMM_ERR("VMCB field 0x%x was not overwritten (0x%lx)\n", svm_snapshot_fields[i], snap_a.vmcb[i]);
            same++;
        }
    }
    for (int i = 0; i < sizeof(junk) / sizeof(uint64_t); i++) {
        same += ((uint64_t *)&snap_a.gprs)[i] == ((uint64_t *)&snap_b.gprs)[i];
    }
    for (int idx = 0; idx < SVM_SNAPSHOT_FPU_WORDS; idx++) {
        if (idx < 52 || idx == 64) {
            same += snap_a.fpu[idx] == snap_b.fpu[idx];
        }
    }
    same += snap_a.rip == snap_b.rip;
    same += snap_a.intercepts == snap_b.intercepts;
    same += snap_a.eventinj == snap_b.eventinj;
    for (int i = 0; i < 4; i++) {
        same += snap_a.dr[i] == snap_b.dr[i];
    }
    if (same) {
        LOG_VMM_ERR("SNAPSHOT SELFTEST FAIL: %d items were not overwritten\n", same);
        return;
    }

    /* 3. Restore, save again, compare. */
    uint64_t t_restore = guest_time_tsc_now();
    bool restored = svm_vcpu_restore(&snap_a);
    t_restore = guest_time_tsc_now() - t_restore;
    if (!restored || !svm_vcpu_save(&snap_b)) {
        LOG_VMM_ERR("SNAPSHOT SELFTEST FAIL: restore\n");
        return;
    }
    int bad = 0;
    for (int i = 0; i < SVM_SNAPSHOT_NUM_FIELDS; i++) {
        if (snap_a.vmcb[i] != snap_b.vmcb[i]) {
            LOG_VMM_ERR("VMCB field 0x%x: saved 0x%lx, after restore 0x%lx\n", svm_snapshot_fields[i], snap_a.vmcb[i],
                        snap_b.vmcb[i]);
            bad++;
        }
    }
    bad += memcmp(&snap_a.gprs, &snap_b.gprs, sizeof(snap_a.gprs)) != 0;
    bad += memcmp(&snap_a.fpu, &snap_b.fpu, sizeof(snap_a.fpu)) != 0;
    bad += snap_a.rip != snap_b.rip || snap_a.eventinj != snap_b.eventinj || snap_a.intercepts != snap_b.intercepts;
    bad += memcmp(snap_a.dr, snap_b.dr, sizeof(snap_a.dr)) != 0 || snap_a.halted != snap_b.halted;
    bad += snap_a.xcr0 != snap_b.xcr0 || snap_a.int_ctl_vmm != snap_b.int_ctl_vmm;
    if (bad) {
        LOG_VMM_ERR("SNAPSHOT SELFTEST FAIL: %d mismatches after restore\n", bad);
        return;
    }
    LOG_VMM("SNAPSHOT SELFTEST OK (%s): %d VMCB fields, 15 GPRs (RIP 0x%lx, RSP 0x%lx, CPL %lu), %d FPU/XSAVE words, "
            "EVENTINJ 0x%lx, DR0-3, halted=%d: each overwritten, restored, identical; %lu bytes, save %lu us, "
            "restore %lu us\n",
            where, SVM_SNAPSHOT_NUM_FIELDS, snap_a.rip, snap_field(&snap_a, SEL4_SVM_VMCB_RSP),
            snap_field(&snap_a, SEL4_SVM_VMCB_CPL),
            SVM_SNAPSHOT_FPU_WORDS, snap_a.eventinj, snap_a.halted, sizeof(snap_a),
            t_save * 1000000 / guest_time_tsc_hz(), t_restore * 1000000 / guest_time_tsc_hz());
}

/* Measurement window (test hook): counters at its start ('T') and end ('U'); scripts compute the
 * differences. Guest timer ticks are the injected interrupts of vector 0xec (Linux's local APIC
 * timer); notifications: those of the timer channel. */
static uint64_t timer_ntfns;
extern uint64_t svm_injected[256];
#if defined(SVM_DEADLINE)
extern uint64_t svm_deadline_exits, svm_driver_arms;
#endif
static void tick_window(bool begin)
{
    uint64_t dl_exits = 0, arms = 0;
#if defined(SVM_DEADLINE)
    dl_exits = svm_deadline_exits;
    arms = svm_driver_arms;
#endif
    LOG_VMM("TICK_WINDOW %s tsc %lu timer_irqs %lu deadline_exits %lu timer_ntfns %lu driver_arms %lu deadline_mode %d\n",
            begin ? "begin" : "end", guest_time_tsc_now(), svm_injected[0xec], dl_exits, timer_ntfns, arms,
#if defined(SVM_DEADLINE)
            1
#else
            0
#endif
           );
    svm_exit_stats_print();
#if defined(CONFIG_DEBUG_BUILD)
    seL4_DebugDumpScheduler();
#endif
}

static bool status_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                               void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        if ((v & 0xff) == 'S') {
            selftest_state = SELFTEST_AFTER_EXIT;
        } else if ((v & 0xff) == 'N') {
            selftest_retries = 0;
#if defined(SVM_DEADLINE)
            selftest_arm_ntfn(300000000);
#else
            selftest_state = SELFTEST_ARMED;
            guest_time_request_timeout(guest_time_tsc_hz() * 3 / 10, selftest_timer, 0);
#endif
        } else if ((v & 0xff) == 'T' || (v & 0xff) == 'U') {
            tick_window((v & 0xff) == 'T');
        } else {
            svm_exit_stats_print();
        }
    } else {
        pio_emulate_read(qualification, vctx, 0x5e);
    }
    return true;
}

#if defined(V5_EARLYCON)
/* Just enough of a 16550 for Linux's earlyprintk=serial: THR writes are printed, LSR says
 * "transmitter empty". Debug kernels only (seL4_DebugPutChar). */
static bool com1_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                        void *cookie)
{
    static uint8_t lcr;
    if (pio_fault_is_write(qualification)) {
        uint32_t v;
        pio_get_write_data(qualification, vctx, &v);
        if (port_offset == 0 && !(lcr & 0x80)) {
            microkit_dbg_putc(v & 0xff);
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
#endif

#if defined(V5_HEARTBEAT)
/* Debug: every ~2 s of TSC, print the VCPU / local APIC state (uses one guest-time slot). */
#include <libvmm/arch/x86_64/apic.h>
static void heartbeat(size_t cookie)
{
    LOG_VMM("heartbeat: halted %d, rflags 0x%lx, eventinj 0x%lx, icpt 0x%lx | LAPIC TPR 0x%x SVR 0x%x LVTT 0x%x "
            "ICNT 0x%x DCR 0x%x\n", svm_vcpu_is_halted(), vcpu_exit_get_rflags(), microkit_x86_vcpu_state.irq_info,
            microkit_x86_vcpu_state.prim_proc_ctl, lapic_read_reg(REG_LAPIC_TPR), lapic_read_reg(REG_LAPIC_SVR),
            lapic_read_reg(REG_LAPIC_TIMER), lapic_read_reg(REG_LAPIC_INIT_CNT), lapic_read_reg(REG_LAPIC_DCR));
    printf("  IRR");
    for (int i = 7; i >= 0; i--) {
        printf(" %08x", lapic_read_reg(REG_LAPIC_IRR_0 + i * 0x10));
    }
    printf("\n  ISR");
    for (int i = 7; i >= 0; i--) {
        printf(" %08x", lapic_read_reg(REG_LAPIC_ISR_0 + i * 0x10));
    }
    printf("\n");
    svm_exit_stats_print();
    guest_time_request_timeout(2 * guest_time_tsc_hz(), heartbeat, 0);
}
#endif

static bool guest_arch_init(void)
{
    assert(timer_config_check_magic(&timer_config));

    arch_guest_init_t args = {
        .bsp = true,
        .timer_ch = timer_config.driver_id,
        .num_guest_ram_regions = 1,
        .guest_ram_regions = { (struct guest_ram_region) {
            .gpa_start = LOW_RAM_START_GPA, .size = GUEST_RAM_SIZE, .vmm_vaddr = (void *)GUEST_RAM_HVA },
        },
        .pci_init = (struct guest_pci_init) {
            .ecam_gpa = 0,
            .ecam_size = 0,
            .mmio_aperature_gpa = PCI_MMIO_APERATURE_GPA,
            .mmio_aperature_size = PCI_MMIO_APERATURE_SIZE,
        },
    };
    if (!guest_init(args)) {
        LOG_VMM_ERR("Failed to initialise VMM\n");
        return false;
    }

    size_t kernel_size = _guest_kernel_image_end - _guest_kernel_image;
    size_t initrd_size = _guest_initrd_image_end - _guest_initrd_image;
    size_t dsdt_aml_size = _guest_dsdt_aml_end - _guest_dsdt_aml;
    if (!kernel_size || !initrd_size || !dsdt_aml_size) {
        LOG_VMM_ERR("guest image missing (kernel %zu, initrd %zu, DSDT %zu bytes)\n", kernel_size, initrd_size,
                    dsdt_aml_size);
        return false;
    }

    if (!linux_setup_images((uintptr_t)_guest_kernel_image, kernel_size, (uintptr_t)_guest_initrd_image, initrd_size,
                            _guest_dsdt_aml, dsdt_aml_size, V5_GUEST_CMDLINE, &initial_regs, &linux_setup)) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        return false;
    }

#if defined(V5_HEARTBEAT)
    guest_time_request_timeout(2 * guest_time_tsc_hz(), heartbeat, 0);
#endif
    if (!fault_register_pio_exception_handler(V5_STATUS_PORT, 1, status_port_access, NULL)) {
        return false;
    }
#if defined(V5_EARLYCON)
    if (!fault_register_pio_exception_handler(COM1_PORT, 8, com1_access, NULL)) {
        return false;
    }
#endif
    return true;
}

static bool virtio_arch_init(void)
{
    if (!virtio_pci_console_init(&virtio_console, 0, VIRTIO_CONSOLE_PCI_DEVICE_SLOT,
                                 X86_IOAPIC_IRQ_ROUTE(0, VIRTIO_CONSOLE_PCI_IOAPIC_PIN), &serial_rx_queue,
                                 &serial_tx_queue, serial_config.tx.id, serial_config.rx.id)) {
        LOG_VMM_ERR("Failed to initialise virtIO PCI Console device\n");
        return false;
    }

    blk_storage_info_t *storage_info = blk_config.virt.storage_info.vaddr;
    if (!virtio_pci_blk_init(&virtio_blk, 0, VIRTIO_BLK_PCI_DEVICE_SLOT,
                             X86_IOAPIC_IRQ_ROUTE(0, VIRTIO_BLK_PCI_IOAPIC_PIN), (uintptr_t)blk_config.data.vaddr,
                             blk_config.data.size, storage_info, &blk_queue, blk_config.virt.num_buffers,
                             blk_config.virt.id)) {
        LOG_VMM_ERR("Failed to initialise virtIO PCI Block device\n");
        return false;
    }

    if (!virtio_pci_net_init(&virtio_net, 0, VIRTIO_NET_PCI_DEVICE_SLOT,
                             X86_IOAPIC_IRQ_ROUTE(0, VIRTIO_NET_PCI_IOAPIC_PIN), &net_rx_queue, &net_tx_queue,
                             (uintptr_t)net_config.rx_data.vaddr, (uintptr_t)net_config.tx_data.vaddr, net_config.rx.id,
                             net_config.tx.id, net_config.mac_addr.addr, HAVE_CSUM_OFFLOAD)) {
        LOG_VMM_ERR("Failed to initialise virtIO PCI Network device\n");
        return false;
    }
    return true;
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    assert(blk_config_check_magic(&blk_config));
    assert(vmm_config_check_magic(&vmm_config));
    assert(net_config_check_magic(&net_config));

    LOG_VMM("starting \"%s\" (AMD SVM)\n", microkit_name);

    if (!guest_arch_init()) {
        LOG_VMM_ERR("Failed to initialise guest\n");
        return;
    }

    blk_queue_init(&blk_queue, blk_config.virt.req_queue.vaddr, blk_config.virt.resp_queue.vaddr,
                   blk_config.virt.num_buffers);
    /* Busy wait until blk device is ready */
    blk_storage_info_t *storage_info = blk_config.virt.storage_info.vaddr;
    while (!blk_storage_is_ready(storage_info));

    serial_queue_init(&serial_rx_queue, serial_config.rx.queue.vaddr, serial_config.rx.data.size,
                      serial_config.rx.data.vaddr);
    serial_queue_init(&serial_tx_queue, serial_config.tx.queue.vaddr, serial_config.tx.data.size,
                      serial_config.tx.data.vaddr);

    net_queue_init(&net_rx_queue, net_config.rx.free_queue.vaddr, net_config.rx.active_queue.vaddr,
                   net_config.rx.num_buffers);
    net_queue_init(&net_tx_queue, net_config.tx.free_queue.vaddr, net_config.tx.active_queue.vaddr,
                   net_config.tx.num_buffers);
    net_buffers_init(&net_tx_queue, 0);

    if (!virtio_arch_init()) {
        LOG_VMM_ERR("Failed to initialise virtIO devices\n");
        return;
    }

    if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                               linux_setup.gdt_limit, &initial_regs)) {
        LOG_VMM_ERR("Failed to start guest\n");
        return;
    }
    resume_rip = microkit_x86_vcpu_state.rip;
    LOG_VMM("%s is ready\n", microkit_name);
}

void notified(microkit_channel ch)
{
    bool was_halted = svm_vcpu_is_halted();
    /* libmicrokit has put the RIP at which the VMEnter was interrupted into the VCPU state */
    bool guest_ran = !was_halted && microkit_x86_vcpu_state.rip != resume_rip;
    in_notified = true;
    if (ch == timer_config.driver_id) {
        timer_ntfns++;
#if defined(SVM_DEADLINE)
        if (selftest_state == SELFTEST_ARMED) {
            selftest_state = SELFTEST_FROM_NTFN;
        }
#endif
    }
    if (guest_time_handle_notification(ch)) {
        /* guest timeouts (LAPIC timer, HPET comparators) */
    } else if (ch == serial_config.rx.id) {
        virtio_console_queue_notify(&virtio_console);
    } else if (ch == serial_config.tx.id || ch == net_config.tx.id) {
        /* Nothing to do */
    } else if (ch == blk_config.virt.id) {
        virtio_blk_handle_resp(&virtio_blk);
    } else if (ch == net_config.rx.id) {
        virtio_net_handle_rx(&virtio_net);
    } else {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
    in_notified = false;
    if (selftest_state == SELFTEST_FROM_NTFN) {
        if (!guest_ran && selftest_retries < SELFTEST_MAX_RETRIES) {
            /* The VCPU was halted, or the notification was already pending when the VMM asked to
             * enter the guest: not the case this test is after. Try again in a millisecond. */
            selftest_retry();
        } else {
            snapshot_selftest(guest_ran ? "notification, VCPU was running"
                              : was_halted ? "notification, VCPU halted" : "notification, VCPU had not run");
        }
    }
    resume_rip = microkit_x86_vcpu_state.rip;
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    bool success = fault_handle(child, msginfo);
    if (success && selftest_state == SELFTEST_AFTER_EXIT) {
        snapshot_selftest("after a VM exit");
    }
    resume_rip = microkit_x86_vcpu_state.rip;
    if (success) {
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    return seL4_False;
}
