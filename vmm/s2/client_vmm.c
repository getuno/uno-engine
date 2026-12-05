/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm S2: VMM of a Linux guest on Intel VT-x with memory snapshots (docs/S2_REPORT.md).
 * S1's VMM (s1/client_vmm.c, AMD SVM) on the X1 stand (x1/client_vmm.c: our seL4 with KernelVTX,
 * libvmm's VMX backend), with the VMX VCPU state (kernel option KernelX86VTXSnapshot, libvmm
 * s2/patches/libvmm). Differences from S1: guest timeouts use the VMX preemption timer (the sDDF
 * timer channel is not used for them), EPT violations go to the lazy restore through
 * vmx_ept_hook, the console and log lines are the same ("UNO_S1 ...": scripts/s1/s1_run.py reads
 * them). Below, S1's description.
 * The V5a VMM (v5/client_vmm.c: libvmm virtio_pci example, SVM backend) plus:
 *  - guest RAM is mapped into the VM's nested page tables by the VMM itself (npt.c), so that a
 *    snapshot can be restored lazily;
 *  - the "store" (s1_store_vaddr): memory shared with the host, on the QEMU stand an ivshmem
 *    region backed by a host file. Page 0 is the control page (what to do at start: boot Linux or
 *    restore a snapshot eagerly/lazily; results), the snapshot is at S1_SNAP_OFF;
 *  - control on the console: Ctrl-] + letter is taken out of the guest's input
 *      h  hibernate: snapshot into the store, the guest stays stopped (the host may stop QEMU)
 *      s  snapshot into the store, the guest continues
 *      x  destroy the stopped guest (poison RAM, VCPU, device state) - test of the restore
 *      e  restore eagerly from the store over the stopped guest and run it
 *      l  restore lazily (pages on first touch) from the store over the stopped guest and run it
 *      p  print VM exit statistics
 *      v  (make d2, -DUNO_D2_VMGENID) the VM generation ID's counters (d2/vmgenid.h)
 *    Ctrl-] Ctrl-] passes one Ctrl-] to the guest.
 *  - "UNO_S1 ..." lines on the debug console report what happened, with times (S2: QEMU + KVM,
 *    nested VT-x: emulator, not hardware).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/snapshot.h>
#include <libvmm/arch/x86_64/vmcs.h>
#include <libvmm/virtio/config.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/config.h>
#include <sddf/network/queue.h>
#include <sddf/network/config.h>
#include <sddf/network/constants.h>
#include <sddf/timer/config.h>
#include <sddf/util/printf.h>
#include "snapshot.h"
#include "cpu_profile.h"
#include "../s1/npt.h"
#if defined(UNO_D2_VMGENID)
#include "../d2/vmgenid.h"
#endif

#if !defined(CONFIG_VTX) || defined(CONFIG_X86_SVM) || !defined(CONFIG_X86_VTX_SNAPSHOT)
#error "uno-vmm S2 VMM: needs a seL4 kernel with KernelVTX, KernelX86VTXSnapshot, without KernelX86SVM"
#endif

#ifdef NETWORK_HW_HAS_CHECKSUM
#define HAVE_CSUM_OFFLOAD (true)
#else
#define HAVE_CSUM_OFFLOAD (false)
#endif

/* Device slots and IOAPIC pins: must match the DSDT (libvmm virtio_pci_dsdt.dsl) */
#define VIRTIO_CONSOLE_PCI_DEVICE_SLOT 3
#define VIRTIO_CONSOLE_PCI_IOAPIC_PIN 9
#define VIRTIO_NET_PCI_DEVICE_SLOT 4
#define VIRTIO_NET_PCI_IOAPIC_PIN 10
#define VIRTIO_BLK_PCI_DEVICE_SLOT 5
#define VIRTIO_BLK_PCI_IOAPIC_PIN 11

#ifndef S1_GUEST_CMDLINE
#define S1_GUEST_CMDLINE "console=hvc0 loglevel=7 tsc=nowatchdog"
#endif
#define GUEST_RAM_SIZE 0x10000000
#define GUEST_RAM_HVA 0x20000000
/* D2 (make d2): the VM generation ID in the second-to-last page of guest RAM, reserved in the E820 map.
 * Not the last page: a reserved page above the last RAM page lies above Linux's high_memory, and the
 * guest's /dev/mem (the tests' d2probe) refuses it (EFAULT); the vmgenid driver itself would not care. */
#define D2_VMGENID_PAGE_GPA (LOW_RAM_START_GPA + GUEST_RAM_SIZE - 0x2000)

/* Matches the DSDT */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000

#define S1_STATUS_PORT 0x5e0

/* The store (s1/meta.py): page 0 control, the snapshot from S1_SNAP_OFF */
#define S1_STORE_SIZE 0x20000000ul
#define S1_SNAP_OFF 0x200000ul
#define S1_SNAP_MAX (S1_STORE_SIZE - S1_SNAP_OFF)
uintptr_t s1_store_vaddr;

enum { S1_ACTION_BOOT = 0, S1_ACTION_RESTORE_EAGER = 1, S1_ACTION_RESTORE_LAZY = 2 };
struct s1_ctl {
    char magic[8];       /* "UNOS1CTL", written by the host */
    uint32_t version;    /* 1 */
    uint32_t action;     /* at start: S1_ACTION_* (host) */
    /* written by the VMM */
    uint64_t saves, restores;
    uint64_t last_seq, last_size, last_pages;
    uint64_t status;     /* 1 = the snapshot at S1_SNAP_OFF is complete */
};

#define ESC 0x1d /* Ctrl-] */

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

/* The guest's console input: what is left of the serial input after the control sequences */
#define CONSOLE_RX_SIZE 0x1000
static serial_queue_t console_rx_q;
static char console_rx_data[CONSOLE_RX_SIZE];
static serial_queue_handle_t console_rx;

/* Bookkeeping structures for virtio devices */
struct virtio_console_device virtio_console;
struct virtio_blk_device virtio_blk;
struct virtio_net_device virtio_net;

static linux_x86_setup_ret_t linux_setup;
static seL4_VCPUContext initial_regs;

static struct s1_ctl *ctl;
static bool guest_stopped;   /* hibernated or destroyed: no event may touch it */
static bool esc_pending;
static char pending_cmd;     /* a snapshot command waiting for in-flight block requests */
static uint64_t pending_since;
static uint64_t seq;         /* snapshots taken in this guest's lineage */

static uint64_t ms_since(uint64_t t0)
{
    return (guest_time_host_tsc_now() - t0) * 1000 / s1_stats.hz;
}

static bool status_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                               void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        vmx_exit_stats_print();
    } else {
        pio_emulate_read(qualification, vctx, 0x5e);
    }
    return true;
}

static bool guest_arch_init(bool load_linux)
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

    /* A restore brings the guest's RAM; images loaded now would only be overwritten. */
    if (load_linux) {
        size_t kernel_size = _guest_kernel_image_end - _guest_kernel_image;
        size_t initrd_size = _guest_initrd_image_end - _guest_initrd_image;
        size_t dsdt_aml_size = _guest_dsdt_aml_end - _guest_dsdt_aml;
        if (!linux_setup_images((uintptr_t)_guest_kernel_image, kernel_size, (uintptr_t)_guest_initrd_image,
                                initrd_size, _guest_dsdt_aml, dsdt_aml_size, S1_GUEST_CMDLINE, &initial_regs,
                                &linux_setup)) {
            LOG_VMM_ERR("Failed to initialise guest images\n");
            return false;
        }
    }
    return fault_register_pio_exception_handler(S1_STATUS_PORT, 1, status_port_access, NULL);
}

static bool virtio_arch_init(void)
{
    if (!virtio_pci_console_init(&virtio_console, 0, VIRTIO_CONSOLE_PCI_DEVICE_SLOT,
                                 X86_IOAPIC_IRQ_ROUTE(0, VIRTIO_CONSOLE_PCI_IOAPIC_PIN), &console_rx,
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

/* ---- snapshot commands ---- */

static void console_deliver(void)
{
    if (!guest_stopped) {
        virtio_console_queue_notify(&virtio_console);
    }
}

/* After a restore: let the devices look at their queues once (as on aarch64). */
static void kick_devices(void)
{
    if (virtio_console.virtio_device.regs.status & VIRTIO_CONFIG_S_DRIVER_OK) {
        virtio_console_queue_notify(&virtio_console);
    }
    if (virtio_net.virtio_device.regs.status & VIRTIO_CONFIG_S_DRIVER_OK) {
        virtio_net_handle_rx(&virtio_net);
    }
}

static void store_result(void)
{
    ctl->saves++;
    ctl->last_seq = seq;
    ctl->last_size = s1_stats.save_bytes;
    ctl->last_pages = s1_stats.save_pages_stored;
    ctl->status = 1;
}

static bool do_save(bool stop)
{
    ctl->status = 0;
    if (!s1_save(S1_SNAP_OFF, S1_SNAP_MAX, seq + 1)) {
        LOG_VMM_ERR("UNO_S1 SAVE FAILED\n");
        return false;
    }
    seq++;
    store_result();
    s1_print_stats("save");
    if (stop) {
        guest_stopped = true;
        microkit_vcpu_x86_off();
    }
    LOG_VMM("UNO_S1 %s seq=%lu bytes=%lu pages=%lu guest_tsc=%lu\n", stop ? "HIBERNATED" : "SNAPSHOT", seq,
            s1_stats.save_bytes, s1_stats.save_pages_stored, s1_stats.save_guest_tsc);
    return true;
}

static void do_restore(enum s1_restore_mode mode, bool fresh)
{
    uint64_t snap_seq;
#if defined(UNO_D2_VMGENID)
    /* D2: every restore is a new VM generation (in place too: the guest rolls back to the snapshot and
     * would hand out again what it handed out after it). No new ID: no restore. */
    if (!d2_vmgenid_prepare()) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED (no new VM generation ID)\n");
        guest_stopped = true;
        microkit_vcpu_x86_off();
        return;
    }
#endif
    if (!s1_restore(S1_SNAP_OFF, S1_SNAP_MAX, mode, fresh, &snap_seq)) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED\n");
        guest_stopped = true;
        microkit_vcpu_x86_off();
        return;
    }
#if defined(UNO_D2_VMGENID)
    /* the new ID into the guest page (lazily: loads it first), then the GED interrupt; a snapshot of a
     * guest without the device is not woken */
    if (!d2_vmgenid_commit()) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED (no VM generation ID in the snapshot)\n");
        guest_stopped = true;
        microkit_vcpu_x86_off();
        return;
    }
#endif
    seq = snap_seq;
    ctl->restores++;
    guest_stopped = false;
    kick_devices();
    s1_print_stats("restore");
    s1_mark_resumed(serial_tx_queue.queue->tail, net_tx_queue.active->tail);
    LOG_VMM("UNO_S1 RESUMED %s %s seq=%lu\n", mode == S1_RESTORE_LAZY ? "lazy" : "eager", fresh ? "new-instance" : "in-place",
            seq);
}

static void run_command(char c)
{
    switch (c) {
    case 'h':
    case 's':
        if (guest_stopped) {
            LOG_VMM_ERR("UNO_S1 no running guest to snapshot\n");
        } else if (!s1_quiescent()) {
            pending_cmd = c; /* block requests in flight: after they complete */
            pending_since = guest_time_host_tsc_now();
        } else {
            do_save(c == 'h');
        }
        break;
    case 'x':
        if (!guest_stopped) {
            LOG_VMM_ERR("UNO_S1 destroy needs a stopped guest (h first)\n");
            break;
        }
        s1_destroy();
        LOG_VMM("UNO_S1 DESTROYED (RAM, VCPU, local/IO APIC, virtio, timers poisoned)\n");
        break;
    case 'e':
    case 'l':
        if (!guest_stopped) {
            LOG_VMM_ERR("UNO_S1 restore needs a stopped guest (h first)\n");
            break;
        }
        do_restore(c == 'l' ? S1_RESTORE_LAZY : S1_RESTORE_EAGER, false);
        break;
    case 'p':
        vmx_exit_stats_print();
        break;
#if defined(UNO_D2_VMGENID)
    case 'v':
        d2_vmgenid_print();
        break;
#endif
    default:
        LOG_VMM_ERR("UNO_S1 unknown command '%c'\n", c);
    }
}

static void console_input(void)
{
    char c;
    while (serial_dequeue(&serial_rx_queue, &c) == 0) {
        if (esc_pending) {
            esc_pending = false;
            if (c == ESC) {
                serial_enqueue(&console_rx, c);
            } else {
                console_deliver(); /* what came before the command reaches the guest first */
                run_command(c);
            }
        } else if (c == ESC) {
            esc_pending = true;
        } else if (serial_enqueue(&console_rx, c) != 0) {
            LOG_VMM_ERR("console input dropped\n");
        }
    }
    if (serial_require_consumer_signal(&serial_rx_queue)) {
        serial_cancel_consumer_signal(&serial_rx_queue);
        microkit_notify(serial_config.rx.id);
    }
    console_deliver();
}

/* End of every event: commands waiting for quiescence, first output after a resume. */
static void after_event(void)
{
    if (s1_dead && !guest_stopped) {
        guest_stopped = true;
        microkit_vcpu_x86_off();
    }
    if (pending_cmd && !guest_stopped) {
        if (s1_quiescent()) {
            char c = pending_cmd;
            pending_cmd = 0;
            do_save(c == 'h');
        } else if (ms_since(pending_since) > 2000) {
            pending_cmd = 0;
            LOG_VMM_ERR("UNO_S1 SAVE FAILED: block requests still in flight after 2 s\n");
        }
    }
    s1_after_event(serial_tx_queue.queue->tail, net_tx_queue.active->tail);
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    assert(blk_config_check_magic(&blk_config));
    assert(vmm_config_check_magic(&vmm_config));
    assert(net_config_check_magic(&net_config));

    LOG_VMM("starting \"%s\" (Intel VT-x%s, S2 snapshots)\n", microkit_name,
            hypervisor_present() ? ", under a hypervisor: nested, NOT hardware" : ", bare metal");

    ctl = (struct s1_ctl *)s1_store_vaddr;
    uint32_t action = S1_ACTION_BOOT;
    if (!memcmp(ctl->magic, "UNOS1CTL", 8) && ctl->version == 1) {
        action = ctl->action;
    } else {
        memset(ctl, 0, sizeof(*ctl));
        memcpy(ctl->magic, "UNOS1CTL", 8);
        ctl->version = 1;
    }
    if (action > S1_ACTION_RESTORE_LAZY) {
        LOG_VMM_ERR("UNO_S1 unknown start action %u\n", action);
        return;
    }
    ctl->action = S1_ACTION_BOOT; /* one-shot */
    /* uno-vmm S4: the guest's CPU profile, before guest_init() (docs/SNAPSHOT_CPU_PROFILE.md) */
    if (!cpu_profile_vm_start((const void *)s1_store_vaddr, action == S1_ACTION_BOOT)) {
        return;
    }
    uint64_t t_init = guest_time_host_tsc_now();

    if (!guest_arch_init(action == S1_ACTION_BOOT)) {
        LOG_VMM_ERR("Failed to initialise guest\n");
        return;
    }
#if defined(UNO_D2_VMGENID)
    if (!d2_vmgenid_init(D2_VMGENID_PAGE_GPA)
        || (action == S1_ACTION_BOOT && !d2_vmgenid_boot(initial_regs.esi))) {
        LOG_VMM_ERR("UNO_D2 VMGENID: device not set up\n");
        return;
    }
#endif

    blk_queue_init(&blk_queue, blk_config.virt.req_queue.vaddr, blk_config.virt.resp_queue.vaddr,
                   blk_config.virt.num_buffers);
    /* Busy wait until blk device is ready */
    blk_storage_info_t *storage_info = blk_config.virt.storage_info.vaddr;
    while (!blk_storage_is_ready(storage_info));

    serial_queue_init(&serial_rx_queue, serial_config.rx.queue.vaddr, serial_config.rx.data.size,
                      serial_config.rx.data.vaddr);
    serial_queue_init(&serial_tx_queue, serial_config.tx.queue.vaddr, serial_config.tx.data.size,
                      serial_config.tx.data.vaddr);
    serial_queue_init(&console_rx, &console_rx_q, CONSOLE_RX_SIZE, console_rx_data);

    net_queue_init(&net_rx_queue, net_config.rx.free_queue.vaddr, net_config.rx.active_queue.vaddr,
                   net_config.rx.num_buffers);
    net_queue_init(&net_tx_queue, net_config.tx.free_queue.vaddr, net_config.tx.active_queue.vaddr,
                   net_config.tx.num_buffers);
    net_buffers_init(&net_tx_queue, 0);

    if (!virtio_arch_init()) {
        LOG_VMM_ERR("Failed to initialise virtIO devices\n");
        return;
    }

    struct s1_vmm_devices devs = {
        .virtio = { &virtio_console.virtio_device, &virtio_blk.virtio_device, &virtio_net.virtio_device },
        .blk = &virtio_blk,
    };
    s1_init(&devs, GUEST_RAM_HVA, LOW_RAM_START_GPA, GUEST_RAM_SIZE, s1_store_vaddr, S1_STORE_SIZE);
    s1_take_cpu_profile();
    vmx_ept_hook = s1_lazy_npf;

    /* NPT: tables now; pages now unless the guest comes lazily from a snapshot */
    uint64_t t0 = guest_time_host_tsc_now();
    if (!npt_init(LOW_RAM_START_GPA, GUEST_RAM_SIZE / 0x1000)) {
        return;
    }
    if (action != S1_ACTION_RESTORE_LAZY && !npt_map_all()) {
        return;
    }
    /* S3: guest deadlines on VMEnter (make s2 S2_DEADLINE=1: kernel KernelX86VTXDeadline, libvmm
     * -DLIBVMM_VMX_DEADLINE) or the VMX-preemption timer written by the VMM; scripts/s1/s1_run.py
     * --vmx-deadline checks this line */
#if defined(VMX_DEADLINE)
    LOG_VMM("UNO_S1 guest timer: deadline on VMEnter\n");
#else
    LOG_VMM("UNO_S1 guest timer: VMX-preemption timer written by the VMM\n");
#endif
    LOG_VMM("UNO_S1 VMM ready in %lu ms (EPT: %lu tables, %lu pages mapped in %lu ms)\n", ms_since(t_init),
            npt_nr_tables(), npt_nr_mapped(), ms_since(t0));

    if (action == S1_ACTION_BOOT) {
        if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                                   linux_setup.gdt_limit, &initial_regs)) {
            LOG_VMM_ERR("Failed to start guest\n");
            return;
        }
        LOG_VMM("%s is ready\n", microkit_name);
    } else {
        LOG_VMM("UNO_S1 WAKE start (%s)\n", action == S1_ACTION_RESTORE_LAZY ? "lazy" : "eager");
        do_restore(action == S1_ACTION_RESTORE_LAZY ? S1_RESTORE_LAZY : S1_RESTORE_EAGER, true);
    }
}

void notified(microkit_channel ch)
{
    if (ch == timer_config.driver_id) {
        /* VMX: guest timeouts are the preemption timer's; nothing comes on this channel */
    } else if (ch == serial_config.rx.id) {
        console_input();
    } else if (ch == serial_config.tx.id || ch == net_config.tx.id) {
        /* Nothing to do */
    } else if (ch == blk_config.virt.id) {
        virtio_blk_handle_resp(&virtio_blk);
    } else if (ch == net_config.rx.id) {
        if (!guest_stopped) {
            virtio_net_handle_rx(&virtio_net);
        }
    } else {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
    after_event();
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    bool success = fault_handle(child, msginfo);
    after_event();
    if (success) {
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    return seL4_False;
}
