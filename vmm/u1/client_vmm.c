/*
 * Copyright 2025, UNSW
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * uno-vmm U1: one VMM with the S1 memory snapshots (s1/, docs/S1_X86_SNAPSHOT_DESIGN.md) and the D1 devices
 * (d1/: ACPI power-off/reboot, virtio-vsock with the exec/identity agent, virtio-mem, virtio-rng), so that a
 * clone woken from a snapshot is a complete machine with its own identity (docs/CLONE_IDENTITY.md §7,
 * docs/U1_UNIFIED_VMM.md). The D1 VMM (d1/client_vmm.c) is the base; from S1 come the store, the snapshot
 * commands and the VMM-owned NPT mapping of guest RAM (npt.c, lazy restore).
 *
 * Console (Ctrl-] + letter is taken out of the guest's input; Ctrl-] Ctrl-] passes one Ctrl-] to the guest):
 *   S1:  h hibernate  s snapshot  x destroy  e/l restore eagerly/lazily  p VM exit statistics
 *        R [e|l] [mac=xx:xx:xx:xx:xx:xx] [mask=0xM]  restore with a new identity (CLONE_IDENTITY §6): the MAC
 *        goes into the virtio-net device, then — once the guest runs again and its vsock driver has taken the
 *        TRANSPORT_RESET — the agent is asked for the rest (d1_identity_start); mask ⊆ {MAC}: no agent call.
 *        Without mask= (and mac=) the clone is an exact copy: no UNO_ID line at all.
 *   D1:  P power on  S statistics  E/K exec  M memory  I identity (no restore)  V vsock stats  Z self-test
 * A new instance started on a store with action restore (control page, s1_run.py) may also carry the identity
 * in the control page (identity_mask, guest_mac at offset 64): the VMM applies it like R.
 * The images (kernel, initrd, DSDT) are loaded and the power-on state taken in every instance, also one that
 * starts from a snapshot: reboot and power-off of the clone then work as in D1 (the restore writes zero
 * chunks explicitly, fresh = false).
 * "UNO_S1 …", "UNO_D1 …", "UNO_ID …" lines on the debug console report what happened (QEMU TCG here).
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
#include <libvmm/virtio/config.h>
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
#include "snapshot.h"
#include "cpu_profile.h"
#include "npt.h"
#include "d1.h"
#include "memplug.h"
#include "identity_args.h"

#if !defined(CONFIG_X86_SVM)
#error "uno-vmm U1 VMM: needs a seL4 kernel with KernelX86SVM (board x86_64_generic_svm)"
#endif
#if !defined(UNO_U1)
#error "uno-vmm U1 VMM: build with -DUNO_U1 (u1/u1.mk)"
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

#ifndef U1_GUEST_CMDLINE
#define U1_GUEST_CMDLINE "console=hvc0 loglevel=7 tsc=nowatchdog"
#endif
#define GUEST_RAM_SIZE 0x10000000
#define GUEST_RAM_HVA 0x20000000

/* Matches the DSDT */
#define PCI_MMIO_APERATURE_GPA 0x40000000
#define PCI_MMIO_APERATURE_SIZE 0x80000

#define U1_STATUS_PORT 0x5e0
#define ESC 0x1d /* Ctrl-] */

/* The store (u1/meta.py = s1/meta.py): page 0 control, the snapshot from S1_SNAP_OFF */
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
    /* U1 (offset 64): identity of the instance that starts from the snapshot (host; zero = exact copy),
     * cleared by the VMM once read */
    uint32_t identity_mask;
    uint8_t guest_mac[6];
    uint8_t reserved[6];
};
_Static_assert(offsetof(struct s1_ctl, identity_mask) == 64, "U1 control page layout");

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

/* libvmm v5/0001 (svm.c): the long-mode VCPU set-up of guest_start_long_mode() without starting the VCPU */
bool vcpu_set_up_long_mode(uint64_t cr3, uint64_t gdt_gpa, uint64_t gdt_limit);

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

static struct s1_ctl *ctl;
static bool guest_off;       /* the VCPU does not run: hibernated, destroyed, powered off, or a reset waits */
static bool esc_pending;
static char pending_cmd;     /* a snapshot command waiting for in-flight block requests */
static uint64_t pending_since;
static uint64_t seq;         /* snapshots taken in this guest's lineage */
/* a command that takes the rest of the line (R) */
#define LINE_MAX 128
static char line_cmd;
static char line_buf[LINE_MAX];
static size_t line_len;

/* identity asked for with a restore: the agent is asked once the guest runs and vsock is quiet (U1 §2.4) */
static struct {
    bool pending;
    uint32_t mask;
    uint8_t mac[6];
    uint32_t vmm_applied;
    uint64_t since;
} ident;
#define IDENT_QUIET_WAIT_MS 5000

static uint64_t ms_since(uint64_t t0)
{
    return (guest_time_host_tsc_now() - t0) * 1000 / guest_time_tsc_hz();
}

static void vcpu_off(void)
{
    guest_off = true;
    microkit_vcpu_x86_off();
}

/* ---- power (D1) ---- */

/* State of the machine at power-on, taken before the first VMEnter */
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
                              initrd_size, _guest_dsdt_aml, dsdt_aml_size, U1_GUEST_CMDLINE, &initial_regs,
                              &linux_setup);
}

/* guest_start_long_mode() (libvmm v5/0001) without the microkit_vcpu_x86_on(): the VCPU is set up to enter
 * the kernel but does not run yet, so that the power-on state below is really the one before the first
 * VMEnter, and an instance that starts from a snapshot never runs the boot images. */
static bool prepare_long_mode(void)
{
    if (!vcpu_set_up_long_mode(linux_setup.pml4_gpa, linux_setup.gdt_gpa, linux_setup.gdt_limit)) {
        LOG_VMM_ERR("Failed to set up virtual CPU\n");
        return false;
    }
    microkit_vcpu_x86_write_regs(GUEST_BOOT_VCPU_ID, &initial_regs);
    microkit_x86_vcpu_state.rip = linux_setup.kernel_entry_gpa;
    microkit_x86_vcpu_state.prim_proc_ctl = SVM_VMM_INTERCEPTS;
    microkit_x86_vcpu_state.irq_info = 0;
    return true;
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
 * firmware that assigned the BARs would leave it: Linux takes them over. The virtio-net MAC stays
 * what it is (a clone's new MAC survives the reboot: CLONE_IDENTITY §7 item 3). */
static bool machine_reset(void)
{
    uint64_t t0 = guest_time_host_tsc_now();
    virtio_reset(&virtio_console.virtio_device);
    virtio_reset(&virtio_blk.virtio_device);
    virtio_reset(&virtio_net.virtio_device);
    d1_devices_reset();
    ident.pending = false;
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
    /* a lazy restore still under way: the snapshot is no source any more, every page is the guest's */
    if (!s1_lazy_abandon()) {
        LOG_VMM_ERR("UNO_D1 RESET FAILED: NPT\n");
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
    microkit_vcpu_x86_off(); /* svm_vcpu_restore turned it on; power_on_guest() does that */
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
        if (!s1_quiescent()) {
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

/* ---- snapshots (S1) ---- */

static void console_deliver(void)
{
    if (!guest_off) {
        virtio_console_queue_notify(&virtio_console);
    }
}

/* After a restore: let the devices look at their queues once (as on aarch64). The D1 devices poll
 * themselves at the end of the event (d1_after_event: vsock, virtio-mem). */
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
        vcpu_off();
    }
    LOG_VMM("UNO_S1 %s seq=%lu bytes=%lu pages=%lu guest_tsc=%lu\n", stop ? "HIBERNATED" : "SNAPSHOT", seq,
            s1_stats.save_bytes, s1_stats.save_pages_stored, s1_stats.save_guest_tsc);
    return true;
}

/* The identity the restore asked for: the agent's part, once the guest runs and its vsock driver has taken
 * the TRANSPORT_RESET of the restore (a connection opened before that would be reset with the old ones) */
static void identity_maintenance(void)
{
    if (!ident.pending || guest_off) {
        return;
    }
    if (!d1_vsock_quiet() && ms_since(ident.since) < IDENT_QUIET_WAIT_MS) {
        return;
    }
    ident.pending = false;
    LOG_VMM("UNO_ID start mask=0x%x vmm_applied=0x%x %lu ms after resume (vsock %s)\n", ident.mask,
            ident.vmm_applied, ms_since(ident.since), d1_vsock_quiet() ? "quiet" : "still resetting");
    if (!d1_identity_start(ident.mask, ident.mac, ident.vmm_applied)) {
        uint32_t applied;
        uint16_t code = uno_identity_outcome(ident.mask, ident.vmm_applied, UNO_AGENT_SILENT, -1, 0, &applied);
        LOG_VMM("UNO_ID DONE code=%u applied=0x%x ms=0 result=not-started agent_kind=-1 agent_code=-1 out_len=0 "
                "err_len=0\n", code, applied);
    }
}

/* mac = the clone's new MAC (NULL or zero: keep the snapshot's), mask = RESTORE's identity_mask (0: an exact
 * copy). The MAC goes into the device between the restore and the first kick of the devices; the agent's part
 * follows (identity_maintenance). Over a stopped guest, a destroyed one or a powered-off machine (after the
 * reset: RAM zero, images loaded — the restore writes every chunk, fresh = false). */
static void do_restore(enum s1_restore_mode mode, const uint8_t *mac, uint32_t mask)
{
    uint64_t snap_seq;
    ident.pending = false;
    if (!s1_restore(S1_SNAP_OFF, S1_SNAP_MAX, mode, false, &snap_seq)) {
        LOG_VMM_ERR("UNO_S1 RESTORE FAILED\n");
        vcpu_off();
        return;
    }
    uint32_t vmm_applied = 0;
    if (mac && !uno_mac_is_zero(mac)) {
        char str[18];
        uno_format_mac(str, mac);
        if (s1_set_guest_mac(mac)) {
            vmm_applied = UNO_IDENTITY_MAC;
            LOG_VMM("UNO_S1 GUEST MAC %s (virtio-net config; the guest's live address is the agent's job)\n", str);
        } else {
            LOG_VMM_ERR("UNO_S1 GUEST MAC %s not set: no network device\n", str);
        }
    }
    seq = snap_seq;
    ctl->restores++;
    guest_off = false;
    power_req = 0;
    reset_pending = false;
    kick_devices();
    s1_print_stats("restore");
    s1_mark_resumed(serial_tx_queue.queue->tail, net_tx_queue.active->tail);
    LOG_VMM("UNO_S1 RESUMED %s in-place seq=%lu\n", mode == S1_RESTORE_LAZY ? "lazy" : "eager", seq);
    if (mask && (mask & ~vmm_applied) == 0) {
        d1_identity_start(mask, mac, vmm_applied); /* everything the VMM did itself: DONE now, no agent (§7 item 4) */
    } else if (mask) {
        ident.pending = true;
        ident.mask = mask;
        memcpy(ident.mac, mac, sizeof(ident.mac));
        ident.vmm_applied = vmm_applied;
        ident.since = guest_time_host_tsc_now();
    }
}

static bool restore_allowed(const char *what)
{
    if (!guest_off) {
        LOG_VMM_ERR("UNO_S1 %s needs a stopped guest (h first) or a powered-off machine\n", what);
        return false;
    }
    if (reset_pending) {
        LOG_VMM_ERR("UNO_S1 %s: the machine is still resetting\n", what);
        return false;
    }
    return true;
}

/* R [e|l] [mac=xx:xx:xx:xx:xx:xx] [mask=0xM] */
static void run_restore_line(char *line)
{
    enum s1_restore_mode mode = S1_RESTORE_EAGER;
    uint8_t mac[6] = { 0 };
    uint32_t mask = 0;
    const char *p = line;
    while (*p) {
        while (*p == ' ') {
            p++;
        }
        if (!*p) {
            break;
        }
        size_t n;
        if ((p[0] == 'e' || p[0] == 'l') && (p[1] == ' ' || p[1] == 0)) {
            mode = p[0] == 'l' ? S1_RESTORE_LAZY : S1_RESTORE_EAGER;
            p++;
        } else if (!strncmp(p, "mac=", 4) && (n = uno_parse_mac(p + 4, mac)) != 0) {
            p += 4 + n;
        } else if (!strncmp(p, "mask=", 5) && (n = uno_parse_hex32(p + 5, &mask)) != 0) {
            p += 5 + n;
        } else {
            LOG_VMM_ERR("UNO_S1 R: R [e|l] [mac=xx:xx:xx:xx:xx:xx] [mask=0xM]\n");
            return;
        }
        if (*p && *p != ' ') {
            LOG_VMM_ERR("UNO_S1 R: unexpected '%c'\n", *p);
            return;
        }
    }
    if (!mask && !uno_mac_is_zero(mac)) {
        mask = UNO_IDENTITY_MAC;
    }
    if (mask && !uno_identity_args_ok(mask, mac)) {
        LOG_VMM_ERR("UNO_S1 R: mask=0x%x and the MAC do not fit UNO_CTL §5.5 (bits 0..3; bit 0 with a unicast MAC)\n",
                    mask);
        return;
    }
    if (!restore_allowed("restore")) {
        return;
    }
    do_restore(mode, mac, mask);
}

/* ---- console control ---- */

static void print_stats(void)
{
    LOG_VMM("UNO_D1 STATS boots=%lu poweroffs=%lu reboots=%lu resets=%lu off=%d\n", d1_stats.boots,
            d1_stats.poweroffs, d1_stats.reboots, d1_stats.resets, guest_off);
    LOG_VMM("UNO_S1 STATS saves=%lu restores=%lu seq=%lu lazy=%d identity_pending=%d\n", ctl->saves, ctl->restores,
            seq, s1_lazy_active, ident.pending);
    d1_devices_print_stats();
}

static void run_command(char c)
{
    switch (c) {
    case 'h':
    case 's':
        if (guest_off) {
            LOG_VMM_ERR("UNO_S1 no running guest to snapshot\n");
        } else if (!s1_quiescent()) {
            pending_cmd = c; /* block requests in flight: after they complete */
            pending_since = guest_time_host_tsc_now();
        } else {
            do_save(c == 'h');
        }
        break;
    case 'x':
        if (!restore_allowed("destroy")) {
            break;
        }
        s1_destroy();
        LOG_VMM("UNO_S1 DESTROYED (RAM, VCPU, local/IO APIC, virtio, timers poisoned)\n");
        break;
    case 'e':
    case 'l':
        if (!restore_allowed("restore")) {
            break;
        }
        do_restore(c == 'l' ? S1_RESTORE_LAZY : S1_RESTORE_EAGER, NULL, 0);
        break;
    case 'R':
        line_cmd = c; /* the rest of the line follows (console_input) */
        line_len = 0;
        break;
    case 'p':
        svm_exit_stats_print();
        break;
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
            LOG_VMM_ERR("UNO_U1 unknown command '%c'\n", c);
        }
    }
}

static void console_input(void)
{
    char c;
    while (serial_dequeue(&serial_rx_queue, &c) == 0) {
        if (line_cmd) {
            if (c == '\r') {
                continue;
            }
            if (c != '\n') {
                if (line_len < LINE_MAX - 1) {
                    line_buf[line_len++] = c;
                }
                continue;
            }
            line_buf[line_len] = 0;
            line_cmd = 0;
            run_restore_line(line_buf);
        } else if (d1_command_line_active()) {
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

/* End of every event: power requests, commands waiting for quiescence, the identity after a restore,
 * the D1 devices' timers, first output after a resume. */
static void after_event(void)
{
    if (s1_dead && !guest_off) {
        vcpu_off();
    }
    power_maintenance();
    if (pending_cmd && !guest_off) {
        if (s1_quiescent()) {
            char c = pending_cmd;
            pending_cmd = 0;
            do_save(c == 'h');
        } else if (ms_since(pending_since) > 2000) {
            pending_cmd = 0;
            LOG_VMM_ERR("UNO_S1 SAVE FAILED: block requests still in flight after 2 s\n");
        }
    }
    if (!guest_off) {
        d1_after_event();
        identity_maintenance();
    }
    s1_after_event(serial_tx_queue.queue->tail, net_tx_queue.active->tail);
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
    /* always, also when starting from a snapshot: the power-on state (machine_reset) needs them */
    if (!load_guest_images()) {
        LOG_VMM_ERR("Failed to initialise guest images\n");
        return false;
    }
    acpi_set_guest_power_handler(guest_power);
    return fault_register_pio_exception_handler(U1_STATUS_PORT, 1, status_port_access, NULL);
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
    /* vsock, the hot-plug region (memplug_init: its PD under the PDPT npt_init made), virtio-mem, rng */
    return d1_devices_init();
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    assert(blk_config_check_magic(&blk_config));
    assert(vmm_config_check_magic(&vmm_config));
    assert(net_config_check_magic(&net_config));

    LOG_VMM("starting \"%s\" (AMD SVM, U1: S1 snapshots + D1 devices)\n", microkit_name);

    ctl = (struct s1_ctl *)s1_store_vaddr;
    uint32_t action = S1_ACTION_BOOT;
    uint32_t start_mask = 0;
    uint8_t start_mac[6] = { 0 };
    if (!memcmp(ctl->magic, "UNOS1CTL", 8) && ctl->version == 1) {
        action = ctl->action;
        start_mask = ctl->identity_mask;
        memcpy(start_mac, ctl->guest_mac, sizeof(start_mac));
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
    ctl->identity_mask = 0;
    memset(ctl->guest_mac, 0, sizeof(ctl->guest_mac));
    if (!start_mask && !uno_mac_is_zero(start_mac)) {
        start_mask = UNO_IDENTITY_MAC;
    }
    if (start_mask && !uno_identity_args_ok(start_mask, start_mac)) {
        LOG_VMM_ERR("UNO_S1 control page: identity_mask=0x%x and the MAC do not fit UNO_CTL §5.5\n", start_mask);
        return;
    }
    /* uno-vmm S4: the guest's CPU profile, before guest_init() (docs/SNAPSHOT_CPU_PROFILE.md) */
    if (!cpu_profile_vm_start((const void *)s1_store_vaddr, action == S1_ACTION_BOOT)) {
        return;
    }
    uint64_t t_init = guest_time_host_tsc_now();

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

    /* NPT tables of guest RAM first (PDPT of the first 512 GiB): memplug_init (d1_devices_init) hangs the
     * hot-plug region's PD under that PDPT */
    uint64_t t0 = guest_time_host_tsc_now();
    if (!npt_init(LOW_RAM_START_GPA, GUEST_RAM_SIZE / 0x1000)) {
        return;
    }

    if (!virtio_arch_init()) {
        LOG_VMM_ERR("Failed to initialise virtIO devices\n");
        return;
    }

    struct s1_vmm_devices devs = {
        .virtio = { &virtio_console.virtio_device, &virtio_blk.virtio_device, &virtio_net.virtio_device },
        .blk = &virtio_blk,
        .hotplug = { .vaddr = MEMPLUG_VADDR, .gpa = MEMPLUG_GPA, .nr_blocks = MEMPLUG_NR_BLOCKS,
                     .plugged = d1_hotplug_plugged },
    };
    int nv = d1_virtio_devices(&devs.virtio[3], S1_MAX_VIRTIO - 3);
    int ne = d1_snapshot_records(devs.ext, S1_MAX_EXT);
    s1_init(&devs, GUEST_RAM_HVA, LOW_RAM_START_GPA, GUEST_RAM_SIZE, s1_store_vaddr, S1_STORE_SIZE);
    s1_take_cpu_profile();
    svm_npf_hook = s1_lazy_npf;

    /* pages now unless the guest comes lazily from a snapshot */
    if (action != S1_ACTION_RESTORE_LAZY && !npt_map_all()) {
        return;
    }
    LOG_VMM("UNO_S1 VMM ready in %lu ms (NPT: %lu tables, %lu pages mapped in %lu ms; %d virtio devices, "
            "%d state records, %lu hot-plug blocks)\n", ms_since(t_init), npt_nr_tables(), npt_nr_mapped(),
            ms_since(t0), 3 + nv, ne, (unsigned long)MEMPLUG_NR_BLOCKS);

    /* the VCPU set up for the kernel entry, the machine's power-on state taken, the VCPU still off */
    if (!prepare_long_mode()) {
        return;
    }
    if (!take_power_on_state()) {
        LOG_VMM_ERR("UNO_D1 cannot save the power-on state\n");
        return;
    }
    if (action == S1_ACTION_BOOT) {
        LOG_VMM("starting guest in long mode at 0x%lx (AMD SVM)\n", linux_setup.kernel_entry_gpa);
        d1_stats.boots = 1;
        microkit_vcpu_x86_on();
        LOG_VMM("%s is ready (reboot %s)\n", microkit_name, D1_REBOOT_IN_PLACE ? "in place" : "reported, VMM stays off");
    } else {
        guest_off = true;
        LOG_VMM("UNO_S1 WAKE start (%s%s)\n", action == S1_ACTION_RESTORE_LAZY ? "lazy" : "eager",
                start_mask ? ", with identity" : "");
        do_restore(action == S1_ACTION_RESTORE_LAZY ? S1_RESTORE_LAZY : S1_RESTORE_EAGER, start_mac, start_mask);
    }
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
