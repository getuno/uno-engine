/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm S3: VMM of a Linux guest with several VCPUs on Intel VT-x with memory snapshots
 * (docs/S3_REPORT.md). S2's VMM (s2/client_vmm.c: S1's snapshot store, console commands and
 * "UNO_S1 ..." lines, read by scripts/s1/s1_run.py) on X2's VMM (x2/client_vmm.c: one VMM thread
 * per VCPU, libvmm smp.h; the VCPU threads may run on several host cores). What a snapshot takes
 * with several VCPUs:
 *  - every VCPU is stopped first: vmm_smp_pause_all() parks each VCPU thread at the top of its
 *    loop, where it saves its own VCPU (only the thread of a VCPU may touch it); the last one to
 *    park saves the rest (SMP state, local APICs, devices, time, RAM) once no block request is in
 *    flight. "h" keeps the VCPUs parked, "s" lets them go on;
 *  - a restore puts back RAM, devices, local APICs, time and the SMP state of every VCPU (started,
 *    halted, waiting for a SIPI, allowed, INIT/SIPI/NMI pending) with the VCPUs parked, then every
 *    VCPU thread writes its own registers and TSC offset (vmm_smp_resume_all) and none enters the
 *    guest before all have. A new instance starts its VCPU threads with that restore pending.
 * Console commands (Ctrl-] + letter), the store and its control page are S2's:
 *      h  hibernate: snapshot into the store, the guest stays stopped
 *      s  snapshot into the store, the guest continues
 *      x  destroy the stopped guest (poison RAM, every VCPU, local APICs, devices, SMP state)
 *      e  restore eagerly from the store over the stopped guest and run it
 *      l  restore lazily (pages on first touch) from the store over the stopped guest and run it
 *      p  print VM exit statistics and the state of every VCPU
 *      v  (make d2-s3, -DUNO_D2_VMGENID) the VM generation ID's counters (d2/vmgenid.h)
 * X2's "VMM state ports" stay (the guest's x2load uses them to switch VCPUs on and off):
 *      0x5e0 write: statistics; 0x5e1: allow / forbid a VCPU; 0x5e2: mark; 0x5e4..7: TSC kHz.
 * Everything here runs in QEMU + KVM with nested VT-x: emulator, not hardware.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/arch/x86_64/guest_time.h>
#include <libvmm/arch/x86_64/ioports.h>
#include <libvmm/arch/x86_64/apic.h>
#include <libvmm/arch/x86_64/smp.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/vcpu.h>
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
#error "uno-vmm S3 VMM: needs a seL4 kernel with KernelVTX, KernelX86VTXSnapshot, without KernelX86SVM"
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

#ifndef S3_NUM_VCPUS
#define S3_NUM_VCPUS 2
#endif
_Static_assert(S3_NUM_VCPUS >= 1 && S3_NUM_VCPUS <= GUEST_MAX_NUM_VCPUS, "S3_NUM_VCPUS");

/* tsc=reliable: every VCPU has the same TSC offset (also after a restore), so Linux may skip its
 * TSC warp test at CPU bring-up (as X2); the host checks the TSCs across CPUs itself (x2load tsc) */
#ifndef S3_GUEST_CMDLINE
#define S3_GUEST_CMDLINE "console=hvc0 loglevel=7 tsc=reliable"
#endif
#define GUEST_RAM_SIZE 0x10000000
#define GUEST_RAM_HVA 0x20000000
/* D2 (make d2-s3): the VM generation ID in the second-to-last page of guest RAM, reserved in the E820 map
 * (s2/client_vmm.c: why not the last page) */
#define D2_VMGENID_PAGE_GPA (LOW_RAM_START_GPA + GUEST_RAM_SIZE - 0x2000)

/* Matches the DSDT */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000

#define X2_STATUS_PORT 0x5e0
#define X2_VCPU_CTL_PORT 0x5e1
#define X2_MARK_PORT 0x5e2
#define X2_TSC_KHZ_PORT 0x5e4

/* The store (s3/meta.py = s1/meta.py): page 0 control, the snapshot from S1_SNAP_OFF */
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
static bool guest_stopped;   /* hibernated, destroyed or a failed restore: VCPUs parked for good */
static bool esc_pending;
static uint64_t seq;         /* snapshots taken in this guest's lineage */

/* a save or restore in progress (its steps run on the VCPU threads) */
static bool busy;
static bool save_stop;       /* h: the guest stays stopped */
static bool save_failed;     /* a VCPU's registers could not be read */
static bool save_waiting;    /* all VCPUs parked, block requests still in flight */
static uint64_t save_since;
static bool restore_failed;
static enum s1_restore_mode restore_mode;
static bool restore_fresh;
static uint64_t restore_seq;

/* TSC at the last VCPU control command and what it was (X2's ports) */
static uint64_t ctl_tsc;
static uint8_t ctl_cmd;

static uint64_t ms_since(uint64_t t0)
{
    return (guest_time_host_tsc_now() - t0) * 1000 / s1_stats.hz;
}

static uint64_t tsc_to_us(uint64_t tsc)
{
    return tsc * 1000 / (guest_time_tsc_hz() / 1000);
}

static void print_vcpus(void)
{
    for (size_t v = 0; v < x86_num_vcpus; v++) {
        struct x86_vcpu *c = &x86_vcpus[v];
        LOG_VMM("X2 VCPU %lu: %s%s%s%s, %lu SIPI starts, %lu VM exits on its thread, %lu kicks\n", v,
                c->allowed ? "allowed" : "forbidden", c->wait_sipi ? ", waiting for SIPI" : ", started",
                c->wait_sipi ? "" : (c->entry->is_on ? ", running" : ", halted"),
                vmm_vcpu_parked(v) ? ", parked" : "", c->starts, c->exits, c->kicks);
    }
}

/* With one VCPU (S3_NUM_VCPUS=1) the PD's thread is VCPU 0 and libmicrokit resumes it unless it
 * is off; with several, parked VCPU threads stay parked. */
static void guest_stop(void)
{
    guest_stopped = true;
    if (x86_num_vcpus == 1) {
        microkit_vcpu_x86_off();
    }
}

/* ---- the VMM's console lines with several VCPUs ----
 * With several host cores a VCPU thread on core 1.. would print at the same time as the drivers
 * and the other PDs on core 0; seL4's debug output goes a character at a time, so the lines mix
 * (the test harness then misses "UNO_S1 RESUMED" and the like). What a VCPU thread prints goes into
 * a ring instead, and the PD's thread (core 0, with everything else that prints) writes it out:
 * at its next print or event, or from a timeout of no VCPU (the timer driver notifies the PD)
 * that log_kick() requests. The ring is written with the VMM lock held, as everything else. */
#define LOG_RING_SIZE 0x8000
static char log_ring[LOG_RING_SIZE];
static uint64_t log_head, log_tail, log_lost;
static uint64_t log_line_start; /* where the line a VCPU thread is printing began in the ring */
static bool log_flush_pending;
static char log_line[0x1000 + 1];
static uint32_t log_line_len;

static bool on_vcpu_thread(void)
{
    uintptr_t off = (uintptr_t)__builtin_frame_address(0) - (uintptr_t)vmm_vcpu_stacks;
    return off < VMM_VCPU_STACKS_SIZE;
}

/* replace sDDF's putchar_debug.c (both of its functions: that member is never linked) */
void _sddf_dbg_puts(const char *str)
{
#ifdef CONFIG_PRINTING
    while (*str) {
        seL4_DebugPutChar(*str++);
    }
#endif
}

static void log_out(char c)
{
    log_line[log_line_len++] = c;
    if (c == '\n' || log_line_len == sizeof(log_line) - 1) {
        log_line[log_line_len] = 0;
        _sddf_dbg_puts(log_line);
        log_line_len = 0;
    }
}

static void log_drain(void)
{
    while (log_tail != log_head) {
        log_out(log_ring[log_tail++ % LOG_RING_SIZE]);
    }
    log_line_start = log_head;
    if (log_lost) {
        uint64_t n = log_lost;
        log_lost = 0;
        LOG_VMM_ERR("%lu characters printed by VCPU threads were lost (ring full)\n", n);
    }
}

/* Lines that go out at once from the VCPU thread (with all before them):
 *  - "Failed assertion '...'" (sDDF's and libvmm's assert) is followed by a trap: that VCPU thread
 *    then holds the VMM lock for good and the PD's thread never writes the ring out;
 *  - "RESTORE FAILED": the guest is stopped (nothing of it prints any more), the VMM may be next. */
static const char *const log_urgent[] = { "Failed assertion", "RESTORE FAILED" };

/* does the ring from `from` to log_head contain s? */
static bool log_ring_has(uint64_t from, const char *s)
{
    for (uint64_t p = from; p < log_head; p++) {
        uint64_t i = 0;
        while (s[i] && p + i < log_head && log_ring[(p + i) % LOG_RING_SIZE] == s[i]) {
            i++;
        }
        if (!s[i]) {
            return true;
        }
    }
    return false;
}

void _sddf_putchar(char c)
{
    if (on_vcpu_thread()) {
        if (log_head - log_tail < LOG_RING_SIZE) {
            log_ring[log_head++ % LOG_RING_SIZE] = c;
        } else {
            log_lost++;
        }
        if (c == '\n') {
            bool urgent = false;
            uint64_t from = log_line_start > log_tail ? log_line_start : log_tail;
            for (size_t u = 0; u < sizeof(log_urgent) / sizeof(log_urgent[0]) && !urgent; u++) {
                urgent = log_ring_has(from, log_urgent[u]);
            }
            log_line_start = log_head;
            if (urgent) {
                log_drain();
            }
        }
        return;
    }
    log_drain();
    log_out(c);
}

/* The flush timeout belongs to no VCPU, but libvmm runs due timeouts at the VM exits of any VCPU
 * thread too: there it asks again (the PD's thread takes it when the timer driver notifies; a
 * VCPU thread writing out would mix its characters with the guest's console on core 0). */
#define LOG_FLUSH_RETRY_US 200

static void log_flush(size_t cookie)
{
    if (on_vcpu_thread()) {
        log_flush_pending = guest_time_request_timeout_on(VMM_NO_VCPU, LOG_FLUSH_RETRY_US * guest_time_tsc_hz() / 1000000,
                                                          log_flush, 0) != TIMEOUT_HANDLE_INVALID;
        return;
    }
    log_flush_pending = false;
    log_drain();
}

/* On a VCPU thread, lock held: have the PD's thread write out what this thread printed. */
static void log_kick(void)
{
    if (on_vcpu_thread() && log_head != log_tail && !log_flush_pending) {
        log_flush_pending = guest_time_request_timeout_on(VMM_NO_VCPU, LOG_FLUSH_RETRY_US * guest_time_tsc_hz() / 1000000,
                                                          log_flush, 0) != TIMEOUT_HANDLE_INVALID;
    }
}

/* ---- X2's VMM state ports ---- */

static bool status_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                               void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        vmx_exit_stats_print();
        print_vcpus();
    } else {
        pio_emulate_read(qualification, vctx, 0x5e);
    }
    return true;
}

static bool vcpu_ctl_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                                 void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        size_t n = v & 0x3f;
        bool allow = v & 0x80;
        ctl_tsc = guest_time_tsc_now();
        ctl_cmd = v;
        if (!vmm_vcpu_set_allowed(n, allow)) {
            LOG_VMM_ERR("X2 CTL: VCPU %lu cannot be %s\n", n, allow ? "allowed" : "forbidden");
        }
    } else {
        uint32_t started = 0;
        for (size_t v = 0; v < x86_num_vcpus; v++) {
            started += vmm_vcpu_is_started(v);
        }
        pio_emulate_read(qualification, vctx, started);
    }
    return true;
}

static bool mark_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                             void *cookie)
{
    if (pio_fault_is_write(qualification)) {
        uint64_t now = guest_time_tsc_now();
        uint32_t v = 0;
        pio_get_write_data(qualification, vctx, &v);
        LOG_VMM("X2 MARK 0x%02x on the thread of VCPU %u: %lu us after control command 0x%02x (emulator)\n", v & 0xff,
                vmm_vcpu_self(), tsc_to_us(now - ctl_tsc), ctl_cmd);
    } else {
        pio_emulate_read(qualification, vctx, 0);
    }
    return true;
}

static bool tsc_khz_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                                void *cookie)
{
    if (!pio_fault_is_write(qualification)) {
        uint32_t khz = guest_time_tsc_hz() / 1000;
        pio_emulate_read(qualification, vctx, (khz >> (8 * port_offset)) & 0xff);
    }
    return true;
}

static bool guest_arch_init(bool load_linux)
{
    assert(timer_config_check_magic(&timer_config));

    arch_guest_init_t args = {
        .num_vcpus = S3_NUM_VCPUS,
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
                                initrd_size, _guest_dsdt_aml, dsdt_aml_size, S3_GUEST_CMDLINE, &initial_regs,
                                &linux_setup)) {
            LOG_VMM_ERR("Failed to initialise guest images\n");
            return false;
        }
    }
#if defined(X2_PAUSE_YIELD)
    /* VCPU threads sharing a host core: a spinning VCPU yields (PAUSE exits, vcpu.h) */
    vmx_pause_yield = true;
    LOG_VMM("PAUSE exits and yields the host core (VCPU threads share it)\n");
#endif
    return fault_register_pio_exception_handler(X2_STATUS_PORT, 1, status_port_access, NULL) &&
           fault_register_pio_exception_handler(X2_VCPU_CTL_PORT, 1, vcpu_ctl_port_access, NULL) &&
           fault_register_pio_exception_handler(X2_MARK_PORT, 1, mark_port_access, NULL) &&
           fault_register_pio_exception_handler(X2_TSC_KHZ_PORT, 4, tsc_khz_port_access, NULL);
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

/* ---- snapshot commands (lock held; the steps on the VCPU threads too) ---- */

static void console_deliver(void)
{
    if (!guest_stopped && !s1_dead) {
        virtio_console_queue_notify(&virtio_console);
    }
}

/* After a restore: let the devices look at their queues once (as on aarch64). Not when the
 * guest touched damaged snapshot data (s1_dead): its RAM is not to be used, gpa_to_hva() gives
 * NULL there. (When the VMM's own access in the virtio code is the one that finds the damage, that
 * code still faults on the NULL, after the refusal is printed: as in S1/S2.) */
static void kick_devices(void)
{
    if (s1_dead) {
        return;
    }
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

/* every VCPU parked and saved, no block request in flight: the rest of the snapshot */
static void save_finish(void)
{
    save_waiting = false;
    busy = false;
    ctl->status = 0;
    if (save_failed || !s3_save(S1_SNAP_OFF, S1_SNAP_MAX, seq + 1)) {
        LOG_VMM_ERR("UNO_S1 SAVE FAILED\n");
        /* nothing was changed: the guest goes on */
        vmm_smp_resume_all(NULL, NULL);
        return;
    }
    seq++;
    store_result();
    s1_print_stats("save");
    if (save_stop) {
        guest_stop();
    } else {
        vmm_smp_resume_all(NULL, NULL);
    }
    LOG_VMM("UNO_S1 %s seq=%lu bytes=%lu pages=%lu guest_tsc=%lu vcpus=%lu\n", save_stop ? "HIBERNATED" : "SNAPSHOT",
            seq, s1_stats.save_bytes, s1_stats.save_pages_stored, s1_stats.save_guest_tsc, x86_num_vcpus);
    log_kick();
}

static void save_on_parked(size_t v)
{
    if (!s3_save_vcpu(v)) {
        save_failed = true;
    }
}

static void save_all_parked(void)
{
    save_waiting = true;
    save_since = guest_time_host_tsc_now();
    if (s1_quiescent()) {
        save_finish();
    }
    log_kick();
}

static void do_save(bool stop)
{
    busy = true;
    save_stop = stop;
    save_failed = false;
    save_waiting = false;
    vmm_smp_pause_all(save_on_parked, save_all_parked);
}

static void restore_on_resume(size_t v)
{
    if (!s3_restore_vcpu(v)) {
        restore_failed = true;
    }
}

/* every VCPU has its registers back; none has entered the guest yet */
static void restore_all_resumed(void)
{
    busy = false;
#if defined(UNO_D2_VMGENID)
    /* the new ID into the guest page (lazily: loads it first), then the GED interrupt; here, where the
     * devices are kicked too: every VCPU has its registers back, none has entered the guest yet. A
     * snapshot of a guest without the device is not woken. */
    if (!restore_failed && !d2_vmgenid_commit()) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED (no VM generation ID in the snapshot)\n");
        restore_failed = true;
    }
#endif
    if (restore_failed) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED\n");
        guest_stop();
        vmm_smp_pause_all(NULL, NULL);
        log_kick();
        return;
    }
    seq = restore_seq;
    ctl->restores++;
    guest_stopped = false;
    kick_devices();
    s1_stats.t_devices = guest_time_host_tsc_now();
    s1_print_stats("restore");
    s1_mark_resumed(serial_tx_queue.queue->tail, net_tx_queue.active->tail);
    LOG_VMM("UNO_S1 RESUMED %s %s seq=%lu vcpus=%lu\n", restore_mode == S1_RESTORE_LAZY ? "lazy" : "eager",
            restore_fresh ? "new-instance" : "in-place", seq, x86_num_vcpus);
    log_kick();
}

/* Every VCPU parked (or its thread not started yet: a new instance). */
static void do_restore(enum s1_restore_mode mode, bool fresh)
{
#if defined(UNO_D2_VMGENID)
    /* D2: every restore is a new VM generation (in place too: the guest rolls back to the snapshot and
     * would hand out again what it handed out after it). No new ID: no restore. */
    if (!d2_vmgenid_prepare()) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED (no new VM generation ID)\n");
        guest_stop();
        return;
    }
#endif
    if (!s3_restore(S1_SNAP_OFF, S1_SNAP_MAX, mode, fresh, &restore_seq)) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED\n");
        guest_stop();
        return;
    }
    busy = true;
    restore_failed = false;
    restore_mode = mode;
    restore_fresh = fresh;
    vmm_smp_resume_all(restore_on_resume, restore_all_resumed);
}

static void destroy_vcpu(size_t v)
{
    s3_destroy_vcpu(v);
}

static void destroyed(void)
{
    busy = false;
    LOG_VMM("UNO_S1 DESTROYED (RAM, %lu VCPUs, local APICs, IO APIC, virtio, timers, SMP state poisoned)\n",
            x86_num_vcpus);
    log_kick();
}

static void run_command(char c)
{
    if (busy && c != 'p') {
        LOG_VMM_ERR("UNO_S1 '%c' while a save or restore is in progress\n", c);
        return;
    }
    switch (c) {
    case 'h':
    case 's':
        if (guest_stopped) {
            LOG_VMM_ERR("UNO_S1 no running guest to snapshot\n");
        } else {
            do_save(c == 'h');
        }
        break;
    case 'x':
        if (!guest_stopped) {
            LOG_VMM_ERR("UNO_S1 destroy needs a stopped guest (h first)\n");
            break;
        }
        s3_destroy();
        busy = true;
        vmm_smp_each_parked(destroy_vcpu, destroyed);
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
        print_vcpus();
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

/* End of every event (notification or VM exit), lock held: a save waiting for block requests,
 * a lazily restored guest that hit damaged data, first output after a resume. */
static void after_event(void)
{
    if (s1_dead && !guest_stopped) {
        guest_stop();
        if (!vmm_smp_pausing()) {
            vmm_smp_pause_all(NULL, NULL);
        }
    }
    if (save_waiting) {
        if (s1_quiescent()) {
            save_finish();
        } else if (ms_since(save_since) > 2000) {
            save_waiting = false;
            busy = false;
            LOG_VMM_ERR("UNO_S1 SAVE FAILED: block requests still in flight after 2 s\n");
            vmm_smp_resume_all(NULL, NULL);
        }
    }
    s1_after_event(serial_tx_queue.queue->tail, net_tx_queue.active->tail);
    if (on_vcpu_thread()) {
        log_kick();
    } else {
        log_drain();
    }
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    assert(blk_config_check_magic(&blk_config));
    assert(vmm_config_check_magic(&vmm_config));
    assert(net_config_check_magic(&net_config));

    LOG_VMM("starting \"%s\" (Intel VT-x%s, %d VCPUs, S3 snapshots)\n", microkit_name,
            hypervisor_present() ? ", under a hypervisor: nested, NOT hardware" : ", bare metal", S3_NUM_VCPUS);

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
    s3_set_num_vcpus(S3_NUM_VCPUS);
    /* the same callback number in every instance: a snapshot may hold a pending one */
    if (guest_time_register_callback(log_flush) < 0) {
        LOG_VMM_ERR("no guest time callback slot for the console lines of the VCPU threads\n");
        return;
    }
    s1_take_cpu_profile();
    vmx_ept_hook = s1_lazy_npf;

    /* EPT: tables now; pages now unless the guest comes lazily from a snapshot */
    uint64_t t0 = guest_time_host_tsc_now();
    if (!npt_init(LOW_RAM_START_GPA, GUEST_RAM_SIZE / 0x1000)) {
        return;
    }
    if (action != S1_ACTION_RESTORE_LAZY && !npt_map_all()) {
        return;
    }
#if defined(VMX_DEADLINE)
    LOG_VMM("UNO_S1 guest timer: deadline on VMEnter\n");
#else
    LOG_VMM("UNO_S1 guest timer: VMX-preemption timer written by the VMM\n");
#endif
    LOG_VMM("UNO_S1 VMM ready in %lu ms (EPT: %lu tables, %lu pages mapped in %lu ms; %d VCPUs)\n", ms_since(t_init),
            npt_nr_tables(), npt_nr_mapped(), ms_since(t0), S3_NUM_VCPUS);

    if (action == S1_ACTION_BOOT) {
        /* starts the VCPU threads (several VCPUs) */
        if (!guest_start_long_mode(linux_setup.kernel_entry_gpa, linux_setup.pml4_gpa, linux_setup.gdt_gpa,
                                   linux_setup.gdt_limit, &initial_regs)) {
            LOG_VMM_ERR("Failed to start guest\n");
            return;
        }
        vmm_lock(); /* the VCPU threads run from here on */
        LOG_VMM("%s is ready\n", microkit_name);
        vmm_unlock();
    } else {
        LOG_VMM("UNO_S1 WAKE start (%s)\n", action == S1_ACTION_RESTORE_LAZY ? "lazy" : "eager");
        /* the VCPU threads park as soon as they start; each then writes its own registers back */
        vmm_smp_pause_all(NULL, NULL);
        do_restore(action == S1_ACTION_RESTORE_LAZY ? S1_RESTORE_LAZY : S1_RESTORE_EAGER, true);
        if (!vmm_smp_start_threads()) {
            LOG_VMM_ERR("Failed to start the VCPU threads\n");
        }
    }
}

/* With several VCPUs this thread enters no guest: it serves the channels. */
void notified(microkit_channel ch)
{
    vmm_lock();
    if (guest_time_handle_notification(ch)) {
        /* guest timeouts of VCPUs that do not carry them into the guest (halted, parked) */
    } else if (ch == serial_config.rx.id) {
        console_input();
    } else if (ch == serial_config.tx.id || ch == net_config.tx.id) {
        /* Nothing to do */
    } else if (ch == blk_config.virt.id) {
        if (!s1_dead) {
            virtio_blk_handle_resp(&virtio_blk);
        }
    } else if (ch == net_config.rx.id) {
        if (!guest_stopped && !s1_dead) {
            virtio_net_handle_rx(&virtio_net);
        }
    } else {
        LOG_VMM_ERR("Unexpected channel, ch: 0x%x\n", ch);
    }
    after_event();
    vmm_unlock();
}

/* Several VCPUs: after every VM exit a VCPU thread handled (lock held). */
void vmm_vcpu_exit_hook(size_t vcpu, bool handled)
{
    after_event();
}

/* Only with one VCPU (S3_NUM_VCPUS=1): then the VCPU is bound to this thread, as in S2. */
seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    x86_vcpus[0].exits++;
    bool success = fault_handle(child, msginfo);
    after_event();
    if (success) {
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }
    return seL4_False;
}
