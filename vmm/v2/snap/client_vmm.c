/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * uno-vmm V2 snapshot spike: VMM for one Linux guest (virtio console/blk/net over sDDF), based on
 * libvmm examples/virtio_mmio/client_vmm.c (Copyright 2025, UNSW, BSD-2-Clause), plus:
 *   - snapshot / restore of the running guest (snapshot.c);
 *   - a control channel on the serial line: Ctrl-] followed by a letter is taken by the VMM and
 *     never reaches the guest console:
 *       s  sleep + wake in place: snapshot to file, destroy the guest, restore from the file, resume
 *       w  same, but the file is first read into a RAM store, then all pages copied (eager, warm)
 *       z  same, pages copied and mapped on the guest's first touch (lazy, warm)
 *       h  hibernate: snapshot to file, then power off QEMU (to be restored by a new instance)
 *   - restore at boot: QEMU semihosting command line restore=<file> | restore-warm=<file> |
 *     restore-lazy=<file>; qemu-counter-wait (see snapshot.c); snapfile=<prefix>.
 *   - guest RAM is mapped into the VM's stage-2 by this VMM (stage2.c), not by the system.
 * The snapshot file lives on the QEMU host (Arm semihosting), see semihost.h.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/virtio/config.h>
#include <sddf/serial/queue.h>
#include <sddf/serial/config.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/config.h>
#include <sddf/network/queue.h>
#include <sddf/network/constants.h>
#include <sddf/network/config.h>
#include <sddf/util/printf.h>
#include "snapshot.h"
#include "semihost.h"
#include "stage2.h"

__attribute__((__section__(".serial_client_config"))) serial_client_config_t serial_config;
__attribute__((__section__(".blk_client_config"))) blk_client_config_t blk_config;
__attribute__((__section__(".net_client_config"))) net_client_config_t net_config;
__attribute__((__section__(".vmm_config"))) vmm_config_t vmm_config;

#define GUEST_RAM_START_GPA 0x40000000

extern char _guest_kernel_image[];
extern char _guest_kernel_image_end[];
extern char _guest_dtb_image[];
extern char _guest_dtb_image_end[];
extern char _guest_initrd_image[];
extern char _guest_initrd_image_end[];
uintptr_t guest_ram_vaddr;

/* Virtio Console. The console reads a VMM-private queue: the VMM moves the bytes from the sDDF
 * serial RX queue into it and takes out the control sequences (Ctrl-] + letter). */
serial_queue_handle_t serial_rx_queue;
serial_queue_handle_t serial_tx_queue;
static serial_queue_handle_t console_rx_queue;
static serial_queue_t console_rx_queue_state;
#define CONSOLE_RX_CAPACITY 4096
static char console_rx_data[CONSOLE_RX_CAPACITY];
static struct virtio_console_device virtio_console;

/* Virtio Block */
static blk_queue_handle_t blk_queue;
static struct virtio_blk_device virtio_blk;

/* Virtio Net */
net_queue_handle_t net_rx_queue;
net_queue_handle_t net_tx_queue;
static struct virtio_net_device virtio_net;

/* Snapshot control */
#define CTRL_ESCAPE 0x1d /* Ctrl-] */
enum snap_request { REQ_NONE = 0, REQ_CYCLE_EAGER, REQ_CYCLE_WARM, REQ_CYCLE_LAZY, REQ_HIBERNATE };
static enum snap_request pending;
static bool escape_seen;
static char snap_path[256] = "uno-v2-snapshot.bin";
static int snap_seq;

static void copy_str(char *dst, const char *src, size_t n)
{
    size_t i = 0;
    for (; i + 1 < n && src[i]; i++) {
        dst[i] = src[i];
    }
    dst[i] = 0;
}

static void parse_cmdline(char *restore_path, size_t len, enum snap_restore_mode *mode)
{
    static char cmdline[512];
    restore_path[0] = 0;
    if (sh_get_cmdline(cmdline, sizeof(cmdline)) < 0) {
        return;
    }
    /* space separated: snapdir=<prefix> restore=<file> restore-lazy=<file> */
    char *p = cmdline;
    while (*p) {
        while (*p == ' ') {
            p++;
        }
        char *tok = p;
        while (*p && *p != ' ') {
            p++;
        }
        char saved = *p;
        *p = 0;
        if (!strncmp(tok, "snapfile=", 9)) {
            copy_str(snap_path, tok + 9, sizeof(snap_path));
        } else if (!strncmp(tok, "restore=", 8)) {
            copy_str(restore_path, tok + 8, len);
            *mode = SNAP_RESTORE_EAGER;
        } else if (!strcmp(tok, "qemu-counter-wait")) {
            snap_wait_for_counter = true;
        } else if (!strcmp(tok, "debug-skip-fpu")) {
            snap_debug_skip_fpu = true;
            LOG_VMM("UNO_SNAP negative control: restores will NOT restore the guest FPU/SIMD state\n");
        } else if (!strcmp(tok, "debug-skip-vgic")) {
            snap_debug_skip_vgic = true;
            LOG_VMM("UNO_SNAP negative control: restores will NOT restore the vGIC list registers\n");
        } else if (!strncmp(tok, "restore-lazy=", 13)) {
            copy_str(restore_path, tok + 13, len);
            *mode = SNAP_RESTORE_LAZY;
        } else if (!strncmp(tok, "restore-warm=", 13)) {
            copy_str(restore_path, tok + 13, len);
            *mode = SNAP_RESTORE_EAGER_WARM;
        }
        *p = saved;
    }
}

/* After a restore, look at every queue once: work the guest published while it was being put to
 * sleep (or RX that arrived meanwhile) must not wait for the next kick. */
static void kick_devices(void)
{
    virtio_console_queue_notify(&virtio_console);
    virtio_net_handle_rx(&virtio_net);
    struct virtio_device *net = &virtio_net.virtio_device;
    if ((net->regs.status & VIRTIO_CONFIG_S_DRIVER_OK) && net->vqs[VIRTIO_NET_TX_VIRTQ].ready) {
        uint32_t sel = net->regs.queue_sel;
        net->regs.queue_sel = VIRTIO_NET_TX_VIRTQ;
        net->funs->queue_notify(net);
        net->regs.queue_sel = sel;
    }
    struct virtio_device *blk = &virtio_blk.virtio_device;
    if ((blk->regs.status & VIRTIO_CONFIG_S_DRIVER_OK) && blk->vqs[0].ready) {
        blk->funs->queue_notify(blk);
    }
}

static void console_rx_filter(void)
{
    char c;
    while (!serial_queue_full(&console_rx_queue, console_rx_queue.queue->tail)
           && serial_dequeue(&serial_rx_queue, &c) == 0) {
        if (escape_seen) {
            escape_seen = false;
            switch (c) {
            case 's':
                pending = REQ_CYCLE_EAGER;
                break;
            case 'w':
                pending = REQ_CYCLE_WARM;
                break;
            case 'z':
                pending = REQ_CYCLE_LAZY;
                break;
            case 'h':
                pending = REQ_HIBERNATE;
                break;
            default:
                LOG_VMM("UNO_SNAP unknown control command 0x%x\n", c);
                continue;
            }
            snap_stats.t_request = cnt_pct();
            LOG_VMM("UNO_SNAP request '%c': will stop the guest at its next exit\n", c);
            continue;
        }
        if (c == CTRL_ESCAPE) {
            escape_seen = true;
            continue;
        }
        serial_enqueue(&console_rx_queue, c);
    }
    if (serial_require_consumer_signal(&serial_rx_queue)) {
        serial_cancel_consumer_signal(&serial_rx_queue);
        microkit_notify(serial_config.rx.id);
    }
}

/* Called with the guest blocked on a handled VM exit and no block I/O in flight. */
static void do_snapshot(enum snap_request req)
{
    microkit_vcpu_stop(GUEST_BOOT_VCPU_ID); /* cancels the pending fault reply */
    snap_stats.t_stopped = cnt_pct();
    char path[300];
    sddf_snprintf(path, sizeof(path), "%s.%d", snap_path, snap_seq++);
    if (!snap_save(path)) {
        LOG_VMM_ERR("UNO_SNAP save failed, resuming the guest as it was\n");
        seL4_TCB_Resume(BASE_VM_TCB_CAP + GUEST_BOOT_VCPU_ID);
        return;
    }
    snap_print_stats("save");
    LOG_VMM("UNO_SNAP file %s\n", path);
    if (req == REQ_HIBERNATE) {
        LOG_VMM("UNO_SNAP hibernated, powering off\n");
        sh_exit(0);
        return; /* not reached under QEMU */
    }
    snap_destroy();
    snap_print_stats("destroy");
    enum snap_restore_mode mode = req == REQ_CYCLE_LAZY   ? SNAP_RESTORE_LAZY
                                : req == REQ_CYCLE_WARM ? SNAP_RESTORE_EAGER_WARM
                                                        : SNAP_RESTORE_EAGER;
    if (mode == SNAP_RESTORE_LAZY) {
        /* sleep side: the guest's RAM leaves its stage-2 */
        snap_stats.t_unmap_start = cnt_pct();
        if (!s2_unmap_all()) {
            LOG_VMM_ERR("UNO_SNAP unmapping guest RAM failed\n");
            return;
        }
        snap_stats.t_unmapped = cnt_pct();
        snap_print_stats("unmap");
    }
    if (mode != SNAP_RESTORE_EAGER) {
        /* the snapshot in RAM, as the node's page cache would hold it */
        if (!snap_store_load(path)) {
            LOG_VMM_ERR("UNO_SNAP loading the store failed\n");
            return;
        }
        snap_print_stats("store");
    }
    if (!snap_restore(path, mode, false)) {
        LOG_VMM_ERR("UNO_SNAP restore failed, the guest stays stopped\n");
        return;
    }
    kick_devices();
    snap_resume();
    snap_print_stats("restore");
    LOG_VMM("UNO_SNAP guest resumed (%s)\n", mode == SNAP_RESTORE_LAZY        ? "lazy"
                                               : mode == SNAP_RESTORE_EAGER_WARM ? "eager-warm"
                                                                                 : "eager");
}

void init(void)
{
    assert(serial_config_check_magic(&serial_config));
    assert(blk_config_check_magic(&blk_config));
    assert(vmm_config_check_magic(&vmm_config));
    assert(net_config_check_magic(&net_config));

    arch_guest_init_t args = {
        .num_vcpus = 1,
        .num_guest_ram_regions = 1,
        .guest_ram_regions = { (struct guest_ram_region) {
            .gpa_start = GUEST_RAM_START_GPA, .size = vmm_config.ram_size, .vmm_vaddr = (void *)vmm_config.ram } },
        .pci_init.mmio_aperature_size = 0,
    };
    bool success = guest_init(args);
    if (!success) {
        LOG_VMM_ERR("Failed to initialise guest\n");
        return;
    }

    blk_queue_init(&blk_queue, blk_config.virt.req_queue.vaddr, blk_config.virt.resp_queue.vaddr,
                   blk_config.virt.num_buffers);
    blk_storage_info_t *storage_info = blk_config.virt.storage_info.vaddr;
    while (!blk_storage_is_ready(storage_info));

    LOG_VMM("starting \"%s\"\n", microkit_name);

    char restore_path[256];
    enum snap_restore_mode restore_mode = SNAP_RESTORE_EAGER;
    parse_cmdline(restore_path, sizeof(restore_path), &restore_mode);

    uintptr_t kernel_pc = 0;
    if (!restore_path[0]) {
        size_t kernel_size = _guest_kernel_image_end - _guest_kernel_image;
        size_t dtb_size = _guest_dtb_image_end - _guest_dtb_image;
        size_t initrd_size = _guest_initrd_image_end - _guest_initrd_image;
        kernel_pc = linux_setup_images(GUEST_RAM_START_GPA, (uintptr_t)_guest_kernel_image, kernel_size,
                                       (uintptr_t)_guest_dtb_image, vmm_config.dtb, dtb_size,
                                       (uintptr_t)_guest_initrd_image, vmm_config.initrd, initrd_size);
        if (!kernel_pc) {
            LOG_VMM_ERR("Failed to initialise guest images\n");
            return;
        }
    }

    int console_vdev_idx = -1;
    int blk_vdev_idx = -1;
    int net_vdev_idx = -1;
    assert(vmm_config.num_virtio_mmio_devices == 3);
    for (int i = 0; i < vmm_config.num_virtio_mmio_devices; i += 1) {
        switch (vmm_config.virtio_mmio_devices[i].type) {
        case VIRTIO_DEVICE_ID_CONSOLE:
            console_vdev_idx = i;
            break;
        case VIRTIO_DEVICE_ID_BLOCK:
            blk_vdev_idx = i;
            break;
        case VIRTIO_DEVICE_ID_NET:
            net_vdev_idx = i;
            break;
        }
    }
    assert(console_vdev_idx != -1);
    assert(blk_vdev_idx != -1);
    assert(net_vdev_idx != -1);

    serial_queue_init(&serial_rx_queue, serial_config.rx.queue.vaddr, serial_config.rx.data.size,
                      serial_config.rx.data.vaddr);
    serial_queue_init(&serial_tx_queue, serial_config.tx.queue.vaddr, serial_config.tx.data.size,
                      serial_config.tx.data.vaddr);
    /* private console RX queue; "producer_signalled" = 1: the VMM itself is the producer */
    console_rx_queue_state.producer_signalled = 1;
    serial_queue_init(&console_rx_queue, &console_rx_queue_state, CONSOLE_RX_CAPACITY, console_rx_data);

    success = virtio_mmio_console_init(
        &virtio_console, vmm_config.virtio_mmio_devices[console_vdev_idx].base,
        vmm_config.virtio_mmio_devices[console_vdev_idx].size,
        ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, vmm_config.virtio_mmio_devices[console_vdev_idx].irq), &console_rx_queue,
        &serial_tx_queue, serial_config.tx.id, serial_config.rx.id);
    assert(success);

    success = virtio_mmio_blk_init(
        &virtio_blk, vmm_config.virtio_mmio_devices[blk_vdev_idx].base,
        vmm_config.virtio_mmio_devices[blk_vdev_idx].size,
        ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, vmm_config.virtio_mmio_devices[blk_vdev_idx].irq),
        (uintptr_t)blk_config.data.vaddr, blk_config.data.size, storage_info, &blk_queue, blk_config.virt.num_buffers,
        blk_config.virt.id);
    assert(success);

    net_queue_init(&net_rx_queue, net_config.rx.free_queue.vaddr, net_config.rx.active_queue.vaddr,
                   net_config.rx.num_buffers);
    net_queue_init(&net_tx_queue, net_config.tx.free_queue.vaddr, net_config.tx.active_queue.vaddr,
                   net_config.tx.num_buffers);
    net_buffers_init(&net_tx_queue, 0);

    bool csum_offload;
#ifdef NETWORK_HW_HAS_CHECKSUM
    csum_offload = true;
#else
    csum_offload = false;
#endif

    success = virtio_mmio_net_init(
        &virtio_net, vmm_config.virtio_mmio_devices[net_vdev_idx].base,
        vmm_config.virtio_mmio_devices[net_vdev_idx].size,
        ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, vmm_config.virtio_mmio_devices[net_vdev_idx].irq), &net_rx_queue,
        &net_tx_queue, (uintptr_t)net_config.rx_data.vaddr, (uintptr_t)net_config.tx_data.vaddr, net_config.rx.id,
        net_config.tx.id, net_config.mac_addr.addr, csum_offload);
    assert(success);

    struct snap_devices devs = {
        .console = &virtio_console,
        .blk = &virtio_blk,
        .net = &virtio_net,
        .serial_tx = &serial_tx_queue,
    };
    snap_init(&devs, vmm_config.ram, GUEST_RAM_START_GPA, vmm_config.ram_size);
    s2_init(GUEST_RAM_START_GPA, vmm_config.ram_size / 0x1000);

    /* Creating the VM: its RAM goes into its stage-2, except for a lazy restore (on demand). */
    if (!(restore_path[0] && restore_mode == SNAP_RESTORE_LAZY)) {
        uint64_t t0 = cnt_pct();
        if (!s2_map_all()) {
            LOG_VMM_ERR("Failed to map guest RAM\n");
            return;
        }
        LOG_VMM("UNO_SNAP VM RAM mapped: %lu pages, %lu page tables, %lu ms\n", s2_nr_mapped(), s2_nr_page_tables(),
                (cnt_pct() - t0) * 1000 / cnt_frq());
    }

    if (restore_path[0]) {
        LOG_VMM("UNO_SNAP restoring %s (%s) instead of booting\n", restore_path,
                restore_mode == SNAP_RESTORE_LAZY        ? "lazy"
                : restore_mode == SNAP_RESTORE_EAGER_WARM ? "eager-warm"
                                                          : "eager");
        if (restore_mode != SNAP_RESTORE_EAGER) {
            if (!snap_store_load(restore_path)) {
                LOG_VMM_ERR("UNO_SNAP loading the store failed\n");
                return;
            }
            snap_print_stats("store");
        }
        if (!snap_restore(restore_path, restore_mode, true)) {
            LOG_VMM_ERR("UNO_SNAP restore at boot failed\n");
            return;
        }
        kick_devices();
        snap_resume();
        snap_print_stats("restore");
        LOG_VMM("UNO_SNAP guest resumed from %s\n", restore_path);
        return;
    }

    guest_start(kernel_pc, vmm_config.dtb, vmm_config.initrd);
    LOG_VMM("%s is ready\n", microkit_name);
}

void notified(microkit_channel ch)
{
    if (ch == serial_config.rx.id) {
        console_rx_filter();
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
    if (microkit_msginfo_get_label(msginfo) == seL4_Fault_VMFault && snap_lazy_fault(microkit_mr_get(seL4_VMFault_Addr))) {
        /* a page of a lazily restored guest: now mapped, retry the access */
        *reply_msginfo = microkit_msginfo_new(0, 0);
        return seL4_True;
    }

    bool success = fault_handle(child, msginfo);
    if (!success) {
        return seL4_False;
    }
    snap_after_exit();

    if (pending != REQ_NONE && snap_quiescent()) {
        enum snap_request req = pending;
        pending = REQ_NONE;
        do_snapshot(req);
        /* The guest was suspended (the fault reply is gone) and, unless it hibernated, resumed
         * from the snapshot: nothing to reply to. */
        return seL4_False;
    }

    *reply_msginfo = microkit_msginfo_new(0, 0);
    return seL4_True;
}
