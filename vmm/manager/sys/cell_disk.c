/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm R2 of gap 2.3 (docs/RING_CONTRACT_1110.md §2-§3): the VM's disk. libvmm's virtio-blk (PCI) runs
 * on the sDDF block queues of the disk ring window, which the manager mapped into this cell at
 * cell_config.disk_ring_hva (CELL_RING_HVA) for the life of the VM; the server of the queues is the
 * backend in the service VM. Doorbells both ways are channel CELL_CH_RING_DISK (cell.h). Data goes
 * through the window's data area (the service VM never sees guest RAM): libvmm copies it.
 *
 * The service VM is not trusted here either: the window's layout is fixed by this build (uno_ring.h,
 * checked against the crate uno-ring), the disk's size is read once at start, and libvmm takes from
 * the response queue only ids it has in flight (v13/patches/libvmm/0003).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/virq.h>
#include <libvmm/virtio/block.h>
#include <sddf/blk/queue.h>
#include <sddf/blk/storage_info.h>
#include "cell.h"
#include "uno_ring.h"
#include "cell_disk.h"

/* PCI slot and I/O APIC pin of the device: the cell's DSDT routes slot 5 to GSI 11 (cell_dsdt.dsl _PRT) */
#define DISK_PCI_SLOT 5
#define DISK_IOAPIC_PIN 11

/* the window's layout as the sDDF structures have it (x86_64) */
_Static_assert(BLK_TRANSFER_SIZE == UNO_RING_BLOCK, "uno_ring.h: block size");
_Static_assert(sizeof(blk_req_t) == UNO_RING_BLK_REQ_SIZE, "uno_ring.h: blk_req_t");
_Static_assert(sizeof(blk_resp_t) == UNO_RING_BLK_RESP_SIZE, "uno_ring.h: blk_resp_t");
_Static_assert(offsetof(blk_req_queue_t, head) == 0 && offsetof(blk_req_queue_t, tail) == 4, "blk_req_queue_t");
_Static_assert(offsetof(blk_resp_queue_t, head) == 0 && offsetof(blk_resp_queue_t, tail) == 4, "blk_resp_queue_t");
_Static_assert(UNO_RING_BLK_REQ_Q_OFF + offsetof(blk_req_queue_t, buffers)
                       + UNO_RING_BLK_QUEUE_CAP * sizeof(blk_req_t) <= UNO_RING_BLK_RESP_Q_OFF,
               "uno_ring.h: request queue");
_Static_assert(UNO_RING_BLK_RESP_Q_OFF + offsetof(blk_resp_queue_t, buffers)
                       + UNO_RING_BLK_QUEUE_CAP * sizeof(blk_resp_t) <= UNO_RING_DATA_OFF,
               "uno_ring.h: response queue");
_Static_assert(offsetof(blk_storage_info_t, ready) == UNO_RING_INFO_READY, "uno_ring.h: storage info ready");
_Static_assert(offsetof(blk_storage_info_t, capacity) == UNO_RING_INFO_CAPACITY, "uno_ring.h: storage info capacity");
_Static_assert(sizeof(blk_storage_info_t) == UNO_RING_INFO_SIZE, "uno_ring.h: storage info size");
_Static_assert(UNO_RING_DATA_OFF + UNO_RING_DATA_SIZE == UNO_RING_WINDOW, "uno_ring.h: data area");

static struct virtio_blk_device disk;
static blk_queue_handle_t disk_queues;
static bool disk_on;
/* R3: the fence on pause (contract §4): while plugged, libvmm is not run on the disk's doorbell, so no
 * new virtio request goes into the window (the vCPU is off too: the guest cannot notify) */
static bool disk_plugged;
static uint64_t disk_hva;

static uint64_t rd64(uint64_t hva, uint64_t off)
{
    return *(volatile uint64_t *)(hva + off);
}

static uint32_t rd32(uint64_t hva, uint64_t off)
{
    return *(volatile uint32_t *)(hva + off);
}

bool cell_disk_init(uint64_t hva, uint64_t vm_id, uint64_t incarnation)
{
    /* the header is the manager's (written before this cell started): a mismatch is a build mismatch */
    uint64_t magic = rd64(hva, UNO_RING_HDR_MAGIC);
    uint32_t window = rd32(hva, UNO_RING_HDR_WINDOW);
    if (magic != 0x31474e49524f4e55ull /* "UNORING1" */ || rd32(hva, UNO_RING_HDR_VERSION) != UNO_RING_VERSION
        || rd32(hva, UNO_RING_HDR_KIND) != UNO_RING_KIND_DISK || rd64(hva, UNO_RING_HDR_VM_ID) != vm_id
        || rd64(hva, UNO_RING_HDR_INCARNATION) != incarnation) {
        LOG_VMM_ERR("R2: the disk window at 0x%lx has no valid header for this VM\n", hva);
        return false;
    }
    blk_storage_info_t *info = (blk_storage_info_t *)(hva + UNO_RING_INFO_OFF);
    /* the backend fills the disk's description before the VM is resumed (contract §2). Not ready: the VM
     * does not start (its VMM fails, VM_CRASHED 3) — a VM created with a disk never runs without it (a guest
     * booted from no root disk, or a restored one whose disk vanished, would be worse than a VM that is not
     * there); the engine sees the crash and respawns (B1_DESIGN §3.4 p.5) */
    if (!blk_storage_is_ready(info)) {
        LOG_VMM_ERR("R2: the backend of disk window %u is not ready: the VM does not start without its disk\n", window);
        return false;
    }
    blk_queue_init(&disk_queues, (blk_req_queue_t *)(hva + UNO_RING_BLK_REQ_Q_OFF),
                   (blk_resp_queue_t *)(hva + UNO_RING_BLK_RESP_Q_OFF), UNO_RING_BLK_QUEUE_CAP);
    uint64_t blocks = info->capacity;
    if (!virtio_pci_blk_init(&disk, 0, DISK_PCI_SLOT, X86_IOAPIC_IRQ_ROUTE(0, DISK_IOAPIC_PIN), hva + UNO_RING_DATA_OFF,
                             UNO_RING_DATA_SIZE, info, &disk_queues, UNO_RING_BLK_QUEUE_CAP, CELL_CH_RING_DISK)) {
        LOG_VMM_ERR("R2: virtio-blk on disk window %u could not be set up\n", window);
        return false;
    }
    disk_on = true;
    disk_hva = hva;
    LOG_VMM("UNO_R2 disk: window %u, %lu blocks of %d bytes, virtio-blk at PCI 00:%02x.0 (GSI %d), queues of %d in the "
            "window, the service VM serves them\n",
            window, blocks, UNO_RING_BLOCK, DISK_PCI_SLOT, DISK_IOAPIC_PIN, UNO_RING_BLK_QUEUE_CAP);
    return true;
}

bool cell_disk_active(void)
{
    return disk_on;
}

struct virtio_device *cell_disk_virtio(void)
{
    return disk_on ? &disk.virtio_device : NULL;
}

void *cell_disk_blk(void)
{
    return disk_on ? &disk : NULL;
}

bool cell_disk_idle(void)
{
    /* every request id is free (none taken from the guest is owed) and no answer waits in the window */
    return !disk_on || (ialloc_num_free(&disk.ialloc) == SDDF_MAX_QUEUE_CAPACITY && blk_queue_empty_resp(&disk_queues));
}

uint32_t cell_disk_in_flight(void)
{
    return disk_on ? SDDF_MAX_QUEUE_CAPACITY - ialloc_num_free(&disk.ialloc) : 0;
}

bool cell_disk_notified(microkit_channel ch)
{
    if (ch != CELL_CH_RING_DISK) {
        return false;
    }
    if (disk_on && !disk_plugged) {
        virtio_blk_handle_resp(&disk);
    }
    return true;
}

void cell_disk_plug(bool on)
{
    if (!disk_on || on == disk_plugged) {
        return;
    }
    disk_plugged = on;
    *(volatile uint32_t *)(disk_hva + UNO_RING_HDR_PLUGGED) = on ? 1 : 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!on && disk.vqs[VIRTIO_BLK_DEFAULT_VIRTQ].ready) {
        /* the answers that came while plugged go to the guest, and what it queued meanwhile is taken
         * (not before the guest's driver has set the queue up: a PAUSE during boot) */
        virtio_blk_handle_resp(&disk);
    }
    /* the backend looks at the word on every doorbell (and at least every 200 ms) */
    microkit_notify(CELL_CH_RING_DISK);
}
