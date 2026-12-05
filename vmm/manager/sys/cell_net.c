/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm R4 of gap 2.3 (docs/RING_CONTRACT_1110.md §2-§4): the VM's network. libvmm's virtio-net (PCI) runs
 * on the four sDDF net queues of the network ring window, which the manager mapped into this cell at
 * cell_config.net_ring_hva (CELL_RING_HVA + 4 MiB) for the life of the VM; the server of the queues is
 * the backend in the service VM (uno-ring-net), which bridges them to a tap device. Doorbells both ways
 * are channel CELL_CH_RING_NET (cell.h). Frames go through the window's rx and tx data areas (the service
 * VM never sees guest RAM): libvmm copies them. What the guest transmits passes the V13 frame filter
 * (cell_vmm.c uno_net_tx_filter) first.
 *
 * This VMM is the sDDF client: it owns the 512 + 512 buffers and offers them in the rx and tx free
 * queues once, here. The service VM is not trusted: the layout is fixed by this build (uno_ring.h,
 * checked against the crate uno-ring), and libvmm checks every descriptor it hands back against the
 * data areas (v13/patches/libvmm/0005, virtio_net_set_untrusted_server).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/virq.h>
#include <libvmm/virtio/net.h>
#include <sddf/network/queue.h>
#include <sddf/network/constants.h>
#include "cell.h"
#include "uno_ring.h"
#include "frame_filter.h"
#include "cell_net.h"

/* PCI slot and I/O APIC pin of the device: the cell's DSDT routes slot 4 to GSI 10 (cell_dsdt.dsl _PRT) */
#define NET_PCI_SLOT 4
#define NET_IOAPIC_PIN 10

/* the window's layout as the sDDF structures have it (x86_64) */
_Static_assert(NET_BUFFER_SIZE == UNO_RING_NET_BUF, "uno_ring.h: net buffer");
_Static_assert(sizeof(net_buff_desc_t) == UNO_RING_NET_DESC_SIZE, "uno_ring.h: net_buff_desc_t");
_Static_assert(offsetof(net_buff_desc_t, io_or_offset) == 0 && offsetof(net_buff_desc_t, len) == 8, "net_buff_desc_t");
_Static_assert(offsetof(net_queue_t, tail) == UNO_RING_NET_Q_TAIL && offsetof(net_queue_t, head) == UNO_RING_NET_Q_HEAD
                       && offsetof(net_queue_t, consumer_signalled) == UNO_RING_NET_Q_SIGNALLED
                       && offsetof(net_queue_t, buffers) == UNO_RING_NET_Q_ENTRIES,
               "uno_ring.h: net_queue_t");
_Static_assert(UNO_RING_NET_Q_ENTRIES + UNO_RING_NET_QUEUE_CAP * UNO_RING_NET_DESC_SIZE <= 0x4000, "uno_ring.h: queue");
_Static_assert(UNO_RING_NET_RX_FREE_OFF == UNO_RING_QUEUES_OFF && UNO_RING_NET_TX_ACTIVE_OFF + 0x4000 <= UNO_RING_DATA_OFF,
               "uno_ring.h: queues");
_Static_assert(UNO_RING_NET_BUFFERS * UNO_RING_NET_BUF <= UNO_RING_NET_RX_DATA_SIZE
                       && UNO_RING_NET_BUFFERS * UNO_RING_NET_BUF <= UNO_RING_NET_TX_DATA_SIZE
                       && UNO_RING_NET_TX_DATA_OFF + UNO_RING_NET_TX_DATA_SIZE == UNO_RING_WINDOW,
               "uno_ring.h: data areas");
_Static_assert(UNO_RING_NET_HDR_DROPPED_IP + 4 <= UNO_RING_INFO_OFF, "uno_ring.h: header counters");

static struct virtio_net_device net;
static net_queue_handle_t net_rx;
static net_queue_handle_t net_tx;
static bool net_on;
static bool net_plugged;
static uint64_t net_hva;

static uint64_t rd64(uint64_t hva, uint64_t off)
{
    return *(volatile uint64_t *)(hva + off);
}

static uint32_t rd32(uint64_t hva, uint64_t off)
{
    return *(volatile uint32_t *)(hva + off);
}

static void wr32(uint64_t hva, uint64_t off, uint32_t v)
{
    *(volatile uint32_t *)(hva + off) = v;
}

bool cell_net_init(uint64_t hva, uint64_t vm_id, uint64_t incarnation, const uint8_t mac_in[6])
{
    uint64_t magic = rd64(hva, UNO_RING_HDR_MAGIC);
    uint32_t window = rd32(hva, UNO_RING_HDR_WINDOW);
    if (magic != 0x31474e49524f4e55ull /* "UNORING1" */ || rd32(hva, UNO_RING_HDR_VERSION) != UNO_RING_VERSION
        || rd32(hva, UNO_RING_HDR_KIND) != UNO_RING_KIND_NET || rd64(hva, UNO_RING_HDR_VM_ID) != vm_id
        || rd64(hva, UNO_RING_HDR_INCARNATION) != incarnation) {
        LOG_VMM_ERR("R4: the network window at 0x%lx has no valid header for this VM\n", hva);
        return false;
    }
    /* the backend says it serves the window before the VM is resumed (contract §2): not ready = no network */
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    if (rd32(hva, UNO_RING_INFO_OFF + UNO_RING_NET_INFO_READY) != 1) {
        LOG_VMM_ERR("R4: the backend of network window %u is not ready: the VM has no network\n", window);
        return false;
    }
    uint32_t mtu = rd32(hva, UNO_RING_INFO_OFF + UNO_RING_NET_INFO_MTU);
    uint8_t mac[6];
    bool any = false;
    for (int i = 0; i < 6; i++) {
        mac[i] = mac_in[i];
        any |= mac[i] != 0;
    }
    if (!any) {
        /* no address from CREATE: a locally administered one of the VM's id */
        mac[0] = 0x02;
        mac[1] = 0x75;
        for (int i = 0; i < 4; i++) {
            mac[2 + i] = (uint8_t)(vm_id >> (24 - 8 * i));
        }
    }
    net_queue_init(&net_rx, (net_queue_t *)(hva + UNO_RING_NET_RX_FREE_OFF), (net_queue_t *)(hva + UNO_RING_NET_RX_ACTIVE_OFF),
                   UNO_RING_NET_QUEUE_CAP);
    net_queue_init(&net_tx, (net_queue_t *)(hva + UNO_RING_NET_TX_FREE_OFF), (net_queue_t *)(hva + UNO_RING_NET_TX_ACTIVE_OFF),
                   UNO_RING_NET_QUEUE_CAP);
    /* the client's buffers (offsets in their area), offered once: rx to be filled for the guest, tx to fill */
    net_buffers_init(&net_rx, 0);
    net_buffers_init(&net_tx, 0);
    /* ask for a doorbell when the backend puts a frame for the guest */
    net_request_signal_active(&net_rx);
    if (!virtio_pci_net_init(&net, 0, NET_PCI_SLOT, X86_IOAPIC_IRQ_ROUTE(0, NET_IOAPIC_PIN), &net_rx, &net_tx,
                             hva + UNO_RING_NET_RX_DATA_OFF, hva + UNO_RING_NET_TX_DATA_OFF, CELL_CH_RING_NET,
                             CELL_CH_RING_NET, mac, false)) {
        LOG_VMM_ERR("R4: virtio-net on network window %u could not be set up\n", window);
        return false;
    }
    virtio_net_set_untrusted_server(&net, UNO_RING_NET_RX_DATA_SIZE, UNO_RING_NET_TX_DATA_SIZE);
    net_on = true;
    net_hva = hva;
    microkit_notify(CELL_CH_RING_NET);
    LOG_VMM("UNO_R4 net: window %u, MAC %02x:%02x:%02x:%02x:%02x:%02x, MTU %u (backend), virtio-net at PCI 00:%02x.0 "
            "(GSI %d), 4 queues of %d and %d+%d buffers of %d bytes in the window, the service VM serves them\n",
            window, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mtu, NET_PCI_SLOT, NET_IOAPIC_PIN,
            UNO_RING_NET_QUEUE_CAP, UNO_RING_NET_BUFFERS, UNO_RING_NET_BUFFERS, UNO_RING_NET_BUF);
    return true;
}

bool cell_net_active(void)
{
    return net_on;
}

struct virtio_device *cell_net_virtio(void)
{
    return net_on ? &net.virtio_device : NULL;
}

bool cell_net_notified(microkit_channel ch)
{
    if (ch != CELL_CH_RING_NET) {
        return false;
    }
    if (net_on && !net_plugged) {
        virtio_net_handle_rx(&net);
        virtio_net_handle_tx(&net);
    }
    return true;
}

void cell_net_plug(bool on)
{
    if (!net_on || on == net_plugged) {
        return;
    }
    net_plugged = on;
    wr32(net_hva, UNO_RING_HDR_PLUGGED, on ? 1 : 0);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!on) {
        /* what came while plugged goes to the guest (dropped if its driver is not up), what it queued is taken */
        virtio_net_handle_rx(&net);
        virtio_net_handle_tx(&net);
    }
    /* the backend looks at the word on every doorbell (and at least every 200 ms) */
    microkit_notify(CELL_CH_RING_NET);
}

bool cell_net_rx_waiting(void)
{
    return net_on && !net_queue_empty_active(&net_rx);
}

void cell_net_set_mac(const uint8_t mac[6])
{
    if (net_on) {
        virtio_net_set_mac(&net, mac);
    }
}

void cell_net_dropped(int why)
{
    if (!net_on) {
        return;
    }
    /* the VMM's own counters (diagnostics for the backend's stats; the service VM may overwrite them) */
    wr32(net_hva, UNO_RING_NET_HDR_DROPPED, rd32(net_hva, UNO_RING_NET_HDR_DROPPED) + 1);
    if (why == FF_SRC_MAC) {
        wr32(net_hva, UNO_RING_NET_HDR_DROPPED_MAC, rd32(net_hva, UNO_RING_NET_HDR_DROPPED_MAC) + 1);
    } else if (why == FF_SRC_IP4) {
        wr32(net_hva, UNO_RING_NET_HDR_DROPPED_IP, rd32(net_hva, UNO_RING_NET_HDR_DROPPED_IP) + 1);
    }
}
