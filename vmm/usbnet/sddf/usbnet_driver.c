/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbnet_driver.c — the sDDF network driver PD for USB Ethernet: sits where eth_driver.elf sits in x1/meta.py
 * (net_virt_rx / net_virt_tx above it, as virtio-net there) and drives a CDC-ECM adapter or an RNDIS phone
 * through usbnet/ over the xHCI host (usbh.h). Frames are copied once each way:
 *   RX: USB buffer -> a free RX DMA buffer of virt_rx (queue: free -> active), signal virt_rx
 *   TX: a client's buffer (virt_tx active queue) -> USB buffer; on completion the descriptor goes back to
 *       the free queue, signal virt_tx
 * With the link down TX frames are dropped (returned to the free queue at once) so the clients never stall.
 * The timer tick (optional) gives RNDIS its timeouts.
 *
 * The in-PD layout: the xHCI driver is linked into this PD and owns the controller (usbh_init /
 * usbh_notified); the two-PD layout links the queue client shim instead — nothing here changes.
 *
 * Behind the multiplexer (.netport_config with its magic, meta.py --nic, docs/V_LIVE.md §5): the queues go to netmux,
 * not the virtualisers, and the port page (nic/netport.h) says what to do. Frames move only while RUNNING (a link and
 * the multiplexer's RUN): otherwise RX frames are dropped, TX frames go straight back, and on STANDBY or a lost link
 * every buffer goes back (RX free ones with len 0) once the USB transfers in flight are done.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <os/sddf.h>
#include <sddf/network/config.h>
#include <sddf/network/queue.h>
#include <sddf/timer/client.h>
#include <sddf/timer/config.h>
#include <sddf/util/printf.h>
#include <sddf/util/util.h>

#include "../usbnet.h"
#include "../usbnet_status.h"
#include "usbnet_config.h"
#include "netport.h"
#include "nic_config.h"

__attribute__((__section__(".net_driver_config"))) net_driver_config_t config;
__attribute__((__section__(".usbnet_config"))) usbnet_config_t uconfig;
__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;
__attribute__((__section__(".netport_config"))) netport_config_t pconfig;

#define NO_TIMER 0xFF
static uint8_t timer_ch = NO_TIMER;

static net_queue_handle_t rx_queue;
static bool broker; /* false: link-only mode, no queues */
static net_queue_handle_t tx_queue;

static struct {
    net_buff_desc_t desc;
    bool busy;
} tx_pending[USBNET_TX_SLOTS];

static struct {
    uint32_t rx_no_buffer, rx_bad_addr, tx_bad_addr, tx_dropped_down;
} gstats;

static bool rx_signal, tx_signal;

/* the port to the multiplexer (nic/netport.h); NULL: the virtualisers are on the other end, as before */
static volatile uno_netport_t *port;
static bool port_running, port_last_up, port_notify;
static uint32_t port_ack, port_link_changes, port_rx, port_tx, port_rx_drop, port_tx_drop;
static uint8_t port_pub_state = 0xFF, port_pub_link = 0xFF;
static uint32_t port_pub_ack = 0xFFFFFFFF, port_pub_held = 0xFFFFFFFF;

static bool frames_move(void)
{
    return usbnet_is_up() && (port == NULL || port_running);
}

static uint32_t tx_held(void)
{
    uint32_t n = 0;
    for (int i = 0; i < USBNET_TX_SLOTS; i++) {
        n += tx_pending[i].busy;
    }
    return n;
}

static void port_publish(void)
{
    volatile uno_netport_drv_t *d = &port->drv;
    bool up = usbnet_is_up();
    uint8_t st = port_running ? NETPORT_RUNNING : up ? NETPORT_UP : NETPORT_DOWN;
    uint32_t held = tx_held();
    netport_write_begin(&d->seq);
    d->state = st;
    d->link = up;
    if (up) {
        const uint8_t *m = usbnet_mac();
        for (int i = 0; i < 6; i++) {
            d->mac[i] = m[i];
        }
    }
    d->speed_mbps = 0;
    d->link_changes = port_link_changes;
    d->ack_seq = port_ack;
    d->held = held;
    d->rx_frames = port_rx;
    d->tx_frames = port_tx;
    d->rx_dropped = port_rx_drop;
    d->tx_dropped = port_tx_drop;
    memcpy((void *)d->name, "usb", 4);
    char line[NETPORT_LINE_LEN];
    sddf_snprintf(line, sizeof line, "usb %s%s%s", up ? usbnet_kind_name(usbnet_kind()) : "no adapter or no link",
                  up ? ", link up" : "", port_running ? ", running" : "");
    memcpy((void *)d->line, line, NETPORT_LINE_LEN);
    netport_write_end(&d->seq);
    if (st != port_pub_state || up != port_pub_link || port_ack != port_pub_ack || held != port_pub_held) {
        port_notify = true; /* the multiplexer looks at the page */
    }
    port_pub_state = st;
    port_pub_link = up;
    port_pub_ack = port_ack;
    port_pub_held = held;
}

/* the multiplexer's command against the link: run, or stop and hand everything back (netport.h rules 3-5) */
static void port_step(void)
{
    if (port == NULL) {
        return;
    }
    /* netmux's half (seqlock, bounded: netport.h): it mid-write → the last consistent copy; it notifies after */
    static uno_netport_mux_t mux_last;
    (void)netport_read(&port->mux.seq, &port->mux, &mux_last, sizeof mux_last);
    uint8_t cmd = mux_last.cmd;
    uint32_t cmd_seq = mux_last.cmd_seq;
    bool up = usbnet_is_up();
    if (up != port_last_up) {
        port_last_up = up;
        port_link_changes++;
    }
    if (port_running && (!up || cmd != NETPORT_CMD_RUN)) {
        port_running = false;
        net_buff_desc_t b;
        while (!net_dequeue_free(&rx_queue, &b)) {
            b.len = 0;
            int err = net_enqueue_active(&rx_queue, b);
            assert(!err);
            rx_signal = true;
        }
        while (!net_dequeue_active(&tx_queue, &b)) {
            b.len = 0;
            int err = net_enqueue_free(&tx_queue, b);
            assert(!err);
            port_tx_drop++;
            tx_signal = true;
        }
        sddf_dprintf("USBNET|port: stopped (%s), buffers handed back, %u USB transfers to finish\n",
                     up ? "standby" : "link lost", tx_held());
    }
    if (!port_running && up && cmd == NETPORT_CMD_RUN) {
        port_running = true;
        sddf_dprintf("USBNET|port: running\n");
    }
    if (cmd == NETPORT_CMD_RUN ? (port_running || !up) : tx_held() == 0) {
        port_ack = cmd_seq; /* RUN carried out (or no link to run on); STANDBY once nothing is held */
    }
    port_publish();
}

/* The stick's UNO-FILES partition (docs/V4_USB_FILES.md): .usb_files_config from meta.py --files names the partition
 * GUID the LBA guard arms on; the mass storage class driver (step 2) reads it. Without the magic nothing is looked for. */
#include "files_config.h"
__attribute__((__section__(".usb_files_config"))) usb_files_config_t files_config;
#ifdef USBNET_FILES
/* usb/files.c: msc → lba_guard → fat32w, brought up and served from the timer tick (files_tick, top level: the mass
 * storage commands are synchronous and spin on usbh_poll). Without the section's magic files_init registers nothing. */
#include "files.h"
static uint64_t files_now_ns(void)
{
    return timer_ch == NO_TIMER ? 0 : sddf_timer_time_now(timer_ch);
}
static bool files_signal;   /* the UFL1 ring wants the broker told (flush_signals, as the keyboard's) */
static void files_notify(void)
{
    files_signal = true;
}
static bool files_ring_on(void)
{
    return files_config.broker_ch != 0xFF && files_config.region_vaddr != 0 && files_ring_attached();
}
#endif

#ifdef USBNET_HID_KBD
/* USB keyboards next to the network (docs/KBD_CHAT.md, agreed with E1): usb/hid_kbd.c is linked into this PD and
 * claims what usbnet does not (it registers after usbnet_init, so a phone or an adapter is usbnet's first); key
 * presses go into the ring of usb/kbd_ring.h for the PD «keys», which applies the layout. The notification is
 * batched into flush_signals() at the end of notified(), as rx/tx. .kbd_config (usb/keys_meta.py) as usb/kbd_pd.c's;
 * without its magic (a system without --keys) the class driver is not registered at all. */
#include "hid_kbd.h"
#include "kbd_ring.h"

typedef struct kbd_config {
    char magic[8];       /* "unokbd01" */
    uint64_t ring_vaddr; /* usb/kbd_ring.h, rw */
    uint8_t keys_ch;     /* the channel to the PD keys */
    uint8_t rsvd[7];
} kbd_config_t;
_Static_assert(sizeof(kbd_config_t) == 24, "kbd_config_t: keys_meta.py packs 24 bytes");
__attribute__((__section__(".kbd_config"))) kbd_config_t kbd_config;

static volatile kbd_ring_t *kbd_ring;
static bool kbd_signal;
static uint32_t kbd_dropped;

static void kbd_on_key(const hid_key_event_t *ev, void *cookie)
{
    (void)cookie;
    if (ev->kind == HID_KBD_ATTACHED || ev->kind == HID_KBD_DETACHED) {
        sddf_dprintf("USBNET|keyboard %u %s (%u attached)\n", ev->kbd,
                     ev->kind == HID_KBD_ATTACHED ? "attached" : "detached", hid_kbd_count());
        kbd_ring->kbds = hid_kbd_count();
        kbd_signal = true;
        return;
    }
    if (ev->kind != HID_KBD_KEY || !ev->pressed) {
        return;
    }
    uint32_t head = kbd_ring->head, tail = __atomic_load_n(&kbd_ring->tail, __ATOMIC_ACQUIRE);
    if (head - tail >= KBD_RING_N && kbd_dropped++ == 0) {
        sddf_dprintf("USBNET|the keys PD does not read: keyboard events are dropped\n");
    }
    volatile kbd_ring_event_t *e = &kbd_ring->ev[head % KBD_RING_N];
    e->kind = ev->kind;
    e->kbd = ev->kbd;
    e->usage = ev->usage;
    e->modifiers = ev->modifiers;
    e->pressed = ev->pressed;
    e->caps_lock = ev->caps_lock;
    e->ascii = (uint8_t)ev->ascii;
    e->rsvd = 0;
    e->t_ns = 0;
    __atomic_store_n(&kbd_ring->head, head + 1, __ATOMIC_RELEASE);
    kbd_signal = true;
}

static void kbd_init(void)
{
    if (memcmp(kbd_config.magic, "unokbd01", 8) != 0) {
        return; /* no --keys: no keyboard class driver */
    }
    kbd_ring = (volatile kbd_ring_t *)kbd_config.ring_vaddr;
    kbd_ring->head = 0;
    kbd_ring->kbds = 0;
    __atomic_store_n(&kbd_ring->magic, KBD_RING_MAGIC, __ATOMIC_RELEASE);
    hid_kbd_register(kbd_on_key, NULL);
    sddf_dprintf("USBNET|USB keyboards too: key presses to the keys PD on channel %u\n", kbd_config.keys_ch);
}
#endif

/* --- address translation --------------------------------------------------------------------------- */

static void *region_vaddr(const usbnet_region_t *r, uint64_t io, uint32_t len)
{
    if (io < r->paddr || io - r->paddr + len > r->size) {
        return NULL;
    }
    return (void *)(uintptr_t)(r->vaddr + (io - r->paddr));
}

static void *tx_vaddr(uint64_t io, uint32_t len)
{
    for (int i = 0; i < uconfig.num_tx && i < USBNET_CONFIG_MAX_TX_REGIONS; i++) {
        void *v = region_vaddr(&uconfig.tx_data[i], io, len);
        if (v) {
            return v;
        }
    }
    return NULL;
}

/* usbh_dma_alloc/usbh_dma_free are the host's (usb/xhci.c heap over its DMA region; usbh_null.c: a static pool). */

/* --- usbnet ops ------------------------------------------------------------------------------------ */

/* The shared "link + MAC" page: written on every link change and every tick (the manager shows its line). */
static void status_publish(void)
{
    if (uconfig.status.vaddr == 0 || uconfig.status.size < sizeof(usbnet_status_t)) {
        return;
    }
    usbnet_status_fill((usbnet_status_t *)(uintptr_t)uconfig.status.vaddr);
}

static void op_link(void *ctx, bool up, const uint8_t mac[6])
{
    (void)ctx;
    sddf_dprintf("USBNET|link %s, MAC %02x:%02x:%02x:%02x:%02x:%02x (%s, %s)\n", up ? "up" : "down", mac[0], mac[1],
                 mac[2], mac[3], mac[4], mac[5], usbnet_kind_name(usbnet_kind()),
                 usbnet_promisc() == USBNET_PROMISC_ON ? "promiscuous"
                 : usbnet_promisc() == USBNET_PROMISC_REFUSED ? "adapter refused promiscuous" : "filter unknown");
    status_publish();
}

static void op_rx(void *ctx, const uint8_t *frame, uint32_t len)
{
    (void)ctx;
    if (!broker) {
        (void)frame;
        (void)len;
        gstats.rx_no_buffer++; /* link-only mode: nowhere to put the frame */
        return;
    }
    net_buff_desc_t buffer;
    if (port != NULL && !port_running) {
        port_rx_drop++; /* not running: no buffers here (netport.h rule 5) */
        return;
    }
    if (net_dequeue_free(&rx_queue, &buffer)) {
        gstats.rx_no_buffer++;
        return;
    }
    void *dst = region_vaddr(&uconfig.rx_data, buffer.io_or_offset, len);
    if (dst == NULL) {
        gstats.rx_bad_addr++;
        net_enqueue_free(&rx_queue, buffer); /* not ours to lose */
        return;
    }
    memcpy(dst, frame, len);
    buffer.len = (uint16_t)len;
    int err = net_enqueue_active(&rx_queue, buffer);
    assert(!err);
    rx_signal = true;
    port_rx++;
}

static void tx_provide(void);

static void op_tx_done(void *ctx, void *cookie, int status)
{
    (void)ctx;
    (void)status;
    uintptr_t i = (uintptr_t)cookie;
    assert(i < USBNET_TX_SLOTS && tx_pending[i].busy);
    tx_pending[i].busy = false;
    tx_pending[i].desc.len = 0;
    port_tx++;
    int err = net_enqueue_free(&tx_queue, tx_pending[i].desc);
    assert(!err);
    tx_signal = true;
    tx_provide();
}

static const usbnet_ops_t ops = { op_link, op_rx, op_tx_done };

/* --- TX: virt_tx active queue -> USB --------------------------------------------------------------- */

static void tx_provide(void)
{
    bool reprocess = true;
    while (reprocess) {
        while (!net_queue_empty_active(&tx_queue)) {
            if (!frames_move()) {
                /* link down (or the port not running): drop, the client must not stall */
                net_buff_desc_t buffer;
                int err = net_dequeue_active(&tx_queue, &buffer);
                assert(!err);
                buffer.len = 0;
                err = net_enqueue_free(&tx_queue, buffer);
                assert(!err);
                gstats.tx_dropped_down++;
                tx_signal = true;
                continue;
            }
            int slot = -1;
            for (int i = 0; i < USBNET_TX_SLOTS; i++) {
                if (!tx_pending[i].busy) {
                    slot = i;
                    break;
                }
            }
            if (slot < 0) {
                break; /* every USB slot busy: tx_done brings us back */
            }
            net_buff_desc_t buffer;
            int err = net_dequeue_active(&tx_queue, &buffer);
            assert(!err);
            const uint8_t *src = tx_vaddr(buffer.io_or_offset, buffer.len);
            int rc = src ? usbnet_tx(src, buffer.len, (void *)(uintptr_t)slot) : -3;
            if (rc == 0) {
                tx_pending[slot].busy = true;
                tx_pending[slot].desc = buffer;
                continue;
            }
            /* bad address / bad length / no slot after all: the buffer goes back */
            if (rc == -3) {
                gstats.tx_bad_addr++;
            }
            buffer.len = 0;
            err = net_enqueue_free(&tx_queue, buffer);
            assert(!err);
            tx_signal = true;
            if (rc == -1) {
                break;
            }
        }
        net_request_signal_active(&tx_queue);
        reprocess = false;
        if (!net_queue_empty_active(&tx_queue) && usbnet_tx_free_slots() > 0) {
            net_cancel_signal_active(&tx_queue);
            reprocess = true;
        }
    }
}

static void flush_signals(void)
{
    if (port_notify) {
        sddf_notify(config.virt_rx.id); /* the page changed: the multiplexer looks (same channel as the queues) */
    } else if (rx_signal && net_require_signal_active(&rx_queue)) {
        net_cancel_signal_active(&rx_queue);
        sddf_notify(config.virt_rx.id);
    }
    if (port_notify && config.virt_tx.id == config.virt_rx.id) {
        tx_signal = false;
    }
    port_notify = false;
    rx_signal = false;
    if (tx_signal && net_require_signal_free(&tx_queue)) {
        net_cancel_signal_free(&tx_queue);
        sddf_notify(config.virt_tx.id);
    }
    tx_signal = false;
#ifdef USBNET_HID_KBD
    if (kbd_signal) {
        sddf_notify(kbd_config.keys_ch);
    }
    kbd_signal = false;
#endif
#ifdef USBNET_FILES
    if (files_signal && files_ring_on()) {
        sddf_notify(files_config.broker_ch);
    }
    files_signal = false;
#endif
}

#define POLL_NS 10000000ull   /* the xHCI event ring, when the host has no interrupt (usbh_poll) */
static uint64_t last_tick_ns;

static uint64_t tick_ns(void)
{
    return ((uint64_t)uconfig.tick_ns_hi << 32) | uconfig.tick_ns_lo;
}

void init(void)
{
    assert(memcmp(uconfig.magic, USBNET_CONFIG_MAGIC, USBNET_CONFIG_MAGIC_LEN) == 0);
    /* Link-only mode (the M1 system until its net broker is in, docs/USBNET.md §6): no .net_driver_config, so no
     * queues — the adapter is brought up, link and MAC are logged and published on the status page, frames from
     * the adapter are counted and dropped, nothing is sent. */
    broker = net_config_check_magic(&config);
    if (broker) {
        net_queue_init(&rx_queue, config.virt_rx.free_queue.vaddr, config.virt_rx.active_queue.vaddr,
                       config.virt_rx.num_buffers);
        net_queue_init(&tx_queue, config.virt_tx.free_queue.vaddr, config.virt_tx.active_queue.vaddr,
                       config.virt_tx.num_buffers);
    } else {
        sddf_dprintf("USBNET|no net broker (.net_driver_config empty): link-only mode\n");
    }
    if (broker && memcmp(pconfig.magic, NETPORT_CONFIG_MAGIC, 8) == 0 && pconfig.port.vaddr) {
        port = (volatile uno_netport_t *)pconfig.port.vaddr;
        sddf_dprintf("USBNET|behind the multiplexer: port page at 0x%lx\n", (unsigned long)pconfig.port.vaddr);
    }
    usbnet_init(&ops, NULL, (usbnet_policy_t)uconfig.policy);
#ifdef USBNET_HID_KBD
    kbd_init();
#endif
#ifdef USBNET_FILES
    files_init(&files_config, files_now_ns);
    if (files_enabled() && files_config.broker_ch != 0xFF && files_config.region_vaddr != 0) {
        /* --files-broker: the UFL1 ring shared with Spark's broker, our end of the channel in broker_ch */
        files_ring_attach((void *)(uintptr_t)files_config.region_vaddr, (uint32_t)files_config.region_size, files_notify);
    }
#endif
    usbh_init();
    if (timer_config_check_magic(&timer_config) && tick_ns() != 0) {
        timer_ch = timer_config.driver_id;
        last_tick_ns = sddf_timer_time_now(timer_ch);
        sddf_timer_set_timeout(timer_ch, usbh_polling() && POLL_NS < tick_ns() ? POLL_NS : tick_ns());
    }
    status_publish();
    port_step();
    flush_signals();
    sddf_dprintf("USBNET|driver PD up, policy %u, %u tx regions, timer %s%s\n", uconfig.policy, uconfig.num_tx,
                 timer_ch == NO_TIMER ? "none" : "on", broker ? "" : ", link-only");
}

/* the polled host's event ring, then the stick's files (a new stick is brought up here; a request is served here) */
static bool usbh_polled_tick(void)
{
    bool polled = usbh_polling();
    usbh_poll();
#ifdef USBNET_FILES
    files_tick();
#endif
    return polled;
}

void notified(sddf_channel ch)
{
    port_step(); /* a command, or the link may have changed: before the queues */
    if (broker && ch == config.virt_tx.id) {
        tx_provide();
    } else if (broker && ch == config.virt_rx.id) {
        /* free RX buffers came back; frames that found none were dropped, nothing to replay */
    } else if (timer_ch != NO_TIMER && ch == timer_ch) {
        /* a host without an interrupt (no 0xCF8 next to NVMe): its event ring every POLL_NS, the class
         * driver's tick (RNDIS counts it) still every tick_ns */
        bool polled = usbh_polled_tick();
        uint64_t now = sddf_timer_time_now(timer_ch);
        if (!polled || now - last_tick_ns + POLL_NS / 2 >= tick_ns()) {
            last_tick_ns = now;
            usbnet_tick();
            status_publish();
        }
        sddf_timer_set_timeout(timer_ch, polled && POLL_NS < tick_ns() ? POLL_NS : tick_ns());
#ifdef USBNET_HID_KBD
    } else if (kbd_ring && ch == kbd_config.keys_ch) {
        /* the keys PD has nothing to say yet (LEDs: later) */
#endif
#ifdef USBNET_FILES
    } else if (files_ring_on() && ch == files_config.broker_ch) {
        /* the broker put a request into the ring: served now (the tick would find it within 10 ms anyway) */
        usbh_poll();
        files_tick();
#endif
    } else if (!usbh_notified(ch)) {
        sddf_dprintf("USBNET|ERROR: notification on unexpected channel %u\n", ch);
    }
    port_step(); /* after the host's events: a link change, finished transfers */
    flush_signals();
}
