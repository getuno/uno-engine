/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm X1: VMM of a Linux guest on Intel VT-x (our seL4 with KernelVTX, libvmm VMX backend).
 * Derived from v5/client_vmm.c (the AMD SVM one), i.e. libvmm d2e3716 examples/virtio_pci/
 * client_vmm.c and client_vm/x86_64/guest_arch_init.c merged, same devices and memory layout:
 *  - guest timeouts use the VMX preemption timer (libvmm), the sDDF timer channel is only read;
 *  - a "VMM status" I/O port (X1_STATUS_PORT): any byte written there by the guest (e.g. through
 *    /dev/port) prints the VM-exit statistics, used by the test to report exit counts; 'T' / 'U'
 *    open and close a measurement window (kernel entries per guest timer tick);
 *  - with -DLIBVMM_VMX_DEADLINE (make X1_DEADLINE=1, the default) guest deadlines ride on VMEnter
 *    (kernel-patches/vtx/0013, x1/patches/libvmm/0009) instead of WriteVMCS of the timer;
 *  - optional early serial console (-DX1_EARLYCON): bytes the guest writes to COM1 go to the
 *    seL4 debug console, for debugging boot failures before virtio-console is up.
 */
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/vmcs.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/config.h>
#include <sddf/network/queue.h>
#include <sddf/network/config.h>
#include <sddf/network/constants.h>
#include <sddf/timer/config.h>
#include <sddf/util/printf.h>

#if !defined(CONFIG_VTX) || defined(CONFIG_X86_SVM)
#error "uno-vmm X1 VMM: needs a seL4 kernel with KernelVTX and without KernelX86SVM (board x86_64_generic_vtx)"
#endif

#ifdef NETWORK_HW_HAS_CHECKSUM
#define HAVE_CSUM_OFFLOAD (true)
#else
#define HAVE_CSUM_OFFLOAD (false)
#endif

/* Device slots and IOAPIC pins of the virtual machine: must match the DSDT (libvmm virtio_pci_dsdt.dsl) */
#define VIRTIO_CONSOLE_PCI_DEVICE_SLOT 3
#define VIRTIO_CONSOLE_PCI_IOAPIC_PIN 9
#define VIRTIO_NET_PCI_DEVICE_SLOT 4
#define VIRTIO_NET_PCI_IOAPIC_PIN 10
#define VIRTIO_BLK_PCI_DEVICE_SLOT 5
#define VIRTIO_BLK_PCI_IOAPIC_PIN 11

/* tsc=nowatchdog: the guest's HPET is emulated by the VMM from the TSC (every read is a VM exit),
 * so Linux's clocksource watchdog has nothing independent to compare against; under nested
 * virtualisation the slow HPET read makes it complain. Kept on hardware too for the same reason. */
/* -DX1_NO_TIMER_CHECK (test only, scripts/s5/ioapic-load.sh): + no_timer_check, the guest skips its boot-time
 * test of the IO-APIC timer IRQ, which panics when the host is too loaded (docs/SNAPSHOT_CPU_PROFILE.md §8) */
#if defined(X1_NO_TIMER_CHECK)
#define X1_CMDLINE_EXTRA " no_timer_check"
#else
#define X1_CMDLINE_EXTRA ""
#endif
#ifndef X1_GUEST_CMDLINE
#if defined(X1_EARLYCON)
#define X1_GUEST_CMDLINE "earlyprintk=serial,ttyS0,115200 keep_bootcon console=hvc0 loglevel=8 tsc=nowatchdog" X1_CMDLINE_EXTRA
#else
#define X1_GUEST_CMDLINE "console=hvc0 loglevel=7 tsc=nowatchdog" X1_CMDLINE_EXTRA
#endif
#endif
#define GUEST_RAM_SIZE 0x10000000
#define GUEST_RAM_HVA 0x20000000

/* Matches the DSDT */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000

#define X1_STATUS_PORT 0x5e0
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

/* Measurement window (test hook, as v5/client_vmm.c): 'T' / 'U' on the status port print the
 * counters at its start and end; scripts/x1/deadline-measure.sh computes the differences. Guest timer
 * ticks are the injected interrupts of vector 0xec (Linux's local APIC timer); timer exits: VM exits
 * with reason VMX-preemption timer (deadline exits with VMX_DEADLINE); timer WriteVMCS: the system
 * calls that wrote the VMX-preemption timer (0 with VMX_DEADLINE). */
extern uint64_t vmx_injected_by_vector[256];
extern uint64_t vmx_timer_exits, vmx_timer_vmcs_writes;
static void tick_window(bool begin)
{
    LOG_VMM("TICK_WINDOW %s tsc %lu timer_irqs %lu timer_exits %lu timer_vmcs_writes %lu deadline_mode %d\n",
            begin ? "begin" : "end", guest_time_tsc_now(), vmx_injected_by_vector[0xec], vmx_timer_exits,
            vmx_timer_vmcs_writes,
#if defined(VMX_DEADLINE)
            1
#else
            0
#endif
           );
    vmx_exit_stats_print();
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
        if ((v & 0xff) == 'T' || (v & 0xff) == 'U') {
            tick_window((v & 0xff) == 'T');
        } else {
            vmx_exit_stats_print();
        }
    } else {
        pio_emulate_read(qualification, vctx, 0x5e);
    }
    return true;
}

#if defined(X1_EARLYCON)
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
                            _guest_dsdt_aml, dsdt_aml_size, X1_GUEST_CMDLINE, &initial_regs, &linux_setup)) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        return false;
    }

    if (!fault_register_pio_exception_handler(X1_STATUS_PORT, 1, status_port_access, NULL)) {
        return false;
    }
#if defined(X1_EARLYCON)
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

    LOG_VMM("starting \"%s\" (Intel VT-x%s)\n", microkit_name,
            hypervisor_present() ? ", under a hypervisor: nested, NOT hardware" : ", bare metal");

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
    LOG_VMM("%s is ready\n", microkit_name);
}

void notified(microkit_channel ch)
{
    if (ch == serial_config.rx.id) {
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
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    bool success = fault_handle(child, msginfo);
    if (success) {
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    return seL4_False;
}
