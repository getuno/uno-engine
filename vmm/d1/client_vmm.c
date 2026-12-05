/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm D1: VMM of a Linux guest on AMD SVM with the devices of stage D1 (docs/D1_REPORT.md).
 * Derived from the V5a VMM (v5/client_vmm.c: libvmm d2e3716 examples/virtio_pci, merged with
 * guest_arch_init.c), without its VCPU-snapshot self-test. Added:
 *
 *  - guest power-off and reboot through ACPI (libvmm d1/0001: \_S5 + PM1a_CNT, FADT reset register,
 *    triple fault). The request is noted inside the VM exit; after the exit the VMM stops the VCPU,
 *    waits until no block request is in flight, and resets the machine: device models (local APIC,
 *    I/O APIC, HPET, CMOS, ACPI PM, MTRR, guest timeouts) back to the state they had at power-on
 *    (taken with the S1 save functions, libvmm s1/0001, right before the first VMEnter), virtio
 *    devices reset, RAM zeroed and the kernel, initrd and ACPI tables loaded again, VCPU state of
 *    power-on. Reboot: the guest starts again in the same VMM (D1_REBOOT_IN_PLACE=1, default), or the
 *    VMM only reports it and stays off (0: what the manager of M1 does today, it re-creates the VM).
 *    Power-off: the VMM reports it and stays off; Ctrl-] P powers the machine on again.
 *    Every event is one console line "UNO_D1 EVENT ..." (the manager's GUEST_SHUTDOWN, uno-ctl
 *    EVENT kind 2: code 1 power-off, 2 reboot).
 *  - control on the console (as in S1): Ctrl-] + letter is taken out of the guest's input:
 *    P power on, S statistics. Ctrl-] Ctrl-] passes one Ctrl-] to the guest.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/acpi.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/svm.h>
#include <libvmm/arch/x86_64/snapshot.h>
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
#include "d1.h"

#if !defined(CONFIG_X86_SVM)
#error "uno-vmm D1 VMM: needs a seL4 kernel with KernelX86SVM (board x86_64_generic_svm)"
#endif

#ifdef NETWORK_HW_HAS_CHECKSUM
#define HAVE_CSUM_OFFLOAD (true)
#else
#define HAVE_CSUM_OFFLOAD (false)
#endif

#ifndef D1_REBOOT_IN_PLACE
#define D1_REBOOT_IN_PLACE 1
#endif

/* Device slots and IOAPIC pins: must match d1/dsdt.dsl */
#define VIRTIO_CONSOLE_PCI_DEVICE_SLOT 3
#define VIRTIO_CONSOLE_PCI_IOAPIC_PIN 9
#define VIRTIO_NET_PCI_DEVICE_SLOT 4
#define VIRTIO_NET_PCI_IOAPIC_PIN 10
#define VIRTIO_BLK_PCI_DEVICE_SLOT 5
#define VIRTIO_BLK_PCI_IOAPIC_PIN 11

#ifndef D1_GUEST_CMDLINE
#define D1_GUEST_CMDLINE "console=hvc0 loglevel=7 tsc=nowatchdog"
#endif
#define GUEST_RAM_SIZE 0x10000000
#define GUEST_RAM_HVA 0x20000000

/* Matches the DSDT */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000

#define D1_STATUS_PORT 0x5e0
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

struct d1_stats d1_stats;

/* ---- power ---- */

/* State of the machine at power-on, taken right before the first VMEnter */
static struct {
    struct s1_lapic_state lapic;
    struct s1_ioapic_state ioapic;
    struct s1_hpet_state hpet;
    struct s1_cmos_state cmos;
    struct s1_acpi_pm_state acpi;
    struct s1_mtrr_state mtrr;
    struct s1_guest_time_state time;
    struct svm_vcpu_snapshot vcpu;
} power_on;

static enum acpi_guest_power_request power_req; /* noted in the VM exit, acted on after it */
static const char *power_src;
static bool guest_off;      /* the VCPU does not run: powered off, or a reset waits for the disk */
static bool reset_pending;  /* the machine has to be reset (after the block requests in flight) */
static bool restart_after_reset;
static uint64_t reset_since;

/* Called inside a VM exit (libvmm acpi.c / svm_fault.c): only note it */
static void guest_power(enum acpi_guest_power_request req, const char *source)
{
    if (!power_req) {
        power_req = req;
        power_src = source;
    }
}

static uint64_t ms_since(uint64_t t0)
{
    return (guest_time_host_tsc_now() - t0) * 1000 / guest_time_tsc_hz();
}

static void vcpu_off(void)
{
    guest_off = true;
    microkit_vcpu_x86_off();
}

static bool blk_quiescent(void)
{
    return ialloc_num_free(&virtio_blk.ialloc) == SDDF_MAX_QUEUE_CAPACITY;
}

static bool load_guest_images(void)
{
    size_t kernel_size = _guest_kernel_image_end - _guest_kernel_image;
    size_t initrd_size = _guest_initrd_image_end - _guest_initrd_image;
    size_t dsdt_aml_size = _guest_dsdt_aml_end - _guest_dsdt_aml;
    if (!kernel_size || !initrd_size || !dsdt_aml_size) {
        LOG_VMM_ERR("guest image missing (kernel %zu, initrd %zu, DSDT %zu bytes)\n", kernel_size, initrd_size,
                    dsdt_aml_size);
        return false;
    }
    return linux_setup_images((uintptr_t)_guest_kernel_image, kernel_size, (uintptr_t)_guest_initrd_image,
                              initrd_size, _guest_dsdt_aml, dsdt_aml_size, D1_GUEST_CMDLINE, &initial_regs,
                              &linux_setup);
}

static bool take_power_on_state(void)
{
    return lapic_state_save(&power_on.lapic) && ioapic_state_save(&power_on.ioapic) && hpet_state_save(&power_on.hpet)
        && cmos_state_save(&power_on.cmos) && acpi_pm_state_save(&power_on.acpi) && mtrr_state_save(&power_on.mtrr)
        && guest_time_state_save(&power_on.time) && svm_vcpu_save(&power_on.vcpu);
}

static void virtio_reset(struct virtio_device *dev)
{
    if (dev->regs.status != 0 || dev->features_happy) {
        dev->funs->device_reset(dev);
    }
    dev->features_happy = false;
}

/* The machine as at power-on. Only with the VCPU stopped, no VM exit being handled and no block
 * request in flight. PCI configuration (BARs the guest assigned, command register) is kept, as a
 * firmware that assigned the BARs would leave it: Linux takes them over. */
static bool machine_reset(void)
{
    uint64_t t0 = guest_time_host_tsc_now();
    virtio_reset(&virtio_console.virtio_device);
    virtio_reset(&virtio_blk.virtio_device);
    virtio_reset(&virtio_net.virtio_device);
    d1_devices_reset();
    if (!ioapic_state_restore(&power_on.ioapic) || !lapic_state_restore(&power_on.lapic)
        || !hpet_state_restore(&power_on.hpet) || !cmos_state_restore(&power_on.cmos)
        || !acpi_pm_state_restore(&power_on.acpi) || !mtrr_state_restore(&power_on.mtrr)) {
        LOG_VMM_ERR("UNO_D1 RESET FAILED: device models\n");
        return false;
    }
    if (!guest_time_state_restore(&power_on.time)) {
        LOG_VMM_ERR("UNO_D1 RESET FAILED: guest time\n");
        return false;
    }
    memset((void *)GUEST_RAM_HVA, 0, GUEST_RAM_SIZE);
    if (!load_guest_images()) {
        LOG_VMM_ERR("UNO_D1 RESET FAILED: guest images\n");
        return false;
    }
    if (!svm_vcpu_restore(&power_on.vcpu)) {
        LOG_VMM_ERR("UNO_D1 RESET FAILED: VCPU\n");
        return false;
    }
    svm_vmcb_write(SEL4_SVM_VMCB_TSC_OFFSET, (uint64_t)guest_time_tsc_offset());
    /* console input typed while the machine was off is dropped */
    char c;
    while (serial_dequeue(&console_rx, &c) == 0);
    d1_stats.resets++;
    d1_stats.last_reset_ms = ms_since(t0);
    return true;
}

static void power_on_guest(void)
{
    guest_off = false;
    d1_stats.boots++;
    microkit_vcpu_x86_on();
    LOG_VMM("UNO_D1 EVENT power_on boot=%lu\n", d1_stats.boots);
}

/* After every event (end of fault() and notified()) */
static void power_maintenance(void)
{
    if (power_req) {
        enum acpi_guest_power_request req = power_req;
        power_req = 0;
        vcpu_off();
        if (req == ACPI_GUEST_POWER_OFF) {
            d1_stats.poweroffs++;
            LOG_VMM("UNO_D1 EVENT guest_shutdown code=1 kind=poweroff source=\"%s\" boot=%lu\n", power_src,
                    d1_stats.boots);
            restart_after_reset = false;
        } else {
            d1_stats.reboots++;
            LOG_VMM("UNO_D1 EVENT guest_shutdown code=2 kind=reboot source=\"%s\" boot=%lu in_place=%d\n", power_src,
                    d1_stats.boots, D1_REBOOT_IN_PLACE);
            restart_after_reset = D1_REBOOT_IN_PLACE;
        }
        reset_pending = true;
        reset_since = guest_time_host_tsc_now();
    }
    if (reset_pending) {
        if (!blk_quiescent()) {
            if (ms_since(reset_since) > 5000) {
                LOG_VMM_ERR("UNO_D1 RESET FAILED: block requests in flight for 5 s\n");
                reset_pending = false;
            }
            return;
        }
        reset_pending = false;
        if (!machine_reset()) {
            return; /* stays off */
        }
        LOG_VMM("UNO_D1 EVENT machine_reset ms=%lu resets=%lu\n", d1_stats.last_reset_ms, d1_stats.resets);
        if (restart_after_reset) {
            power_on_guest();
        }
    }
}

/* ---- console control ---- */

static void print_stats(void)
{
    LOG_VMM("UNO_D1 STATS boots=%lu poweroffs=%lu reboots=%lu resets=%lu off=%d\n", d1_stats.boots,
            d1_stats.poweroffs, d1_stats.reboots, d1_stats.resets, guest_off);
    d1_devices_print_stats();
}

static void run_command(char c)
{
    switch (c) {
    case 'P':
        if (!guest_off || reset_pending) {
            LOG_VMM_ERR("UNO_D1 power on: the machine is %s\n", guest_off ? "still resetting" : "on");
        } else {
            power_on_guest();
        }
        break;
    case 'S':
        print_stats();
        break;
    default:
        if (!d1_command(c)) {
            LOG_VMM_ERR("UNO_D1 unknown command '%c'\n", c);
        }
    }
}

static void console_deliver(void)
{
    if (!guest_off) {
        virtio_console_queue_notify(&virtio_console);
    }
}

static bool esc_pending;

static void console_input(void)
{
    char c;
    while (serial_dequeue(&serial_rx_queue, &c) == 0) {
        if (d1_command_line_active()) {
            d1_command_line_char(c);
        } else if (esc_pending) {
            esc_pending = false;
            if (c == ESC) {
                serial_enqueue(&console_rx, c);
            } else {
                console_deliver(); /* what came before the command reaches the guest first */
                run_command(c);
            }
        } else if (c == ESC) {
            esc_pending = true;
        } else if (!guest_off && serial_enqueue(&console_rx, c) != 0) {
            LOG_VMM_ERR("console input dropped\n");
        }
    }
    if (serial_require_consumer_signal(&serial_rx_queue)) {
        serial_cancel_consumer_signal(&serial_rx_queue);
        microkit_notify(serial_config.rx.id);
    }
    console_deliver();
}

/* ---- setup ---- */

static bool status_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                               void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        svm_exit_stats_print();
    } else {
        pio_emulate_read(qualification, vctx, 0x5e);
    }
    return true;
}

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
    if (!load_guest_images()) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        return false;
    }
    acpi_set_guest_power_handler(guest_power);
    return fault_register_pio_exception_handler(D1_STATUS_PORT, 1, status_port_access, NULL);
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
    return d1_devices_init();
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    assert(blk_config_check_magic(&blk_config));
    assert(vmm_config_check_magic(&vmm_config));
    assert(net_config_check_magic(&net_config));

    LOG_VMM("starting \"%s\" (AMD SVM, D1 devices)\n", microkit_name);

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

    if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                               linux_setup.gdt_limit, &initial_regs)) {
        LOG_VMM_ERR("Failed to start guest\n");
        return;
    }
    if (!take_power_on_state()) {
        LOG_VMM_ERR("UNO_D1 cannot save the power-on state\n");
        vcpu_off();
        return;
    }
    d1_stats.boots = 1;
    LOG_VMM("%s is ready (reboot %s)\n", microkit_name, D1_REBOOT_IN_PLACE ? "in place" : "reported, VMM stays off");
}

void notified(microkit_channel ch)
{
    if (ch == timer_config.driver_id) {
        if (!guest_off) {
            guest_time_handle_notification(ch);
        }
    } else if (ch == serial_config.rx.id) {
        console_input();
    } else if (ch == serial_config.tx.id || ch == net_config.tx.id) {
        /* Nothing to do */
    } else if (ch == blk_config.virt.id) {
        virtio_blk_handle_resp(&virtio_blk);
    } else if (ch == net_config.rx.id) {
        if (!guest_off) {
            virtio_net_handle_rx(&virtio_net);
        }
    } else if (!d1_notified(ch)) {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
    power_maintenance();
    if (!guest_off) {
        d1_after_event();
    }
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    bool success = fault_handle(child, msginfo);
    power_maintenance();
    if (!guest_off) {
        d1_after_event();
    }
    if (success) {
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    return seL4_False;
}
