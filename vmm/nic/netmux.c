/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * netmux.c — the PD «netmux»: several network driver PDs behind one sDDF net system (E1 27.11, docs/V_LIVE.md §5,
 * the port protocol in nic/netport.h). To the virtualisers it is the driver (.net_driver_config from sdfgen); to
 * each driver PD it is the virtualisers (netmux_port_config_t: the same queue pairs, one channel, a port page).
 *
 * Descriptors pass through, frames are never copied. The active port is the one whose link came up first; it
 * stays while its link lasts. RX free buffers go only to the active port, and only while it says RUNNING; the
 * ones a port hands back (len 0) are kept here for the next. TX frames go to the active port, or straight back
 * (len 0) when there is none. The clients' link page gets a new generation on every change of the network behind
 * them: lib_sddf_lwip restarts DHCP then.
 *
 * The policy (which port, when) is netmux_choose() in nic/netmux_core.c, host-tested (nic/test).
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <os/sddf.h>
#include <sddf/network/config.h>
#include <sddf/network/queue.h>
#include <sddf/util/printf.h>
#include <sddf/util/util.h>

#include "netport.h"
#include "nic_config.h"
#include "netmux_core.h"

__attribute__((__section__(".net_driver_config"))) net_driver_config_t config;
__attribute__((__section__(".netmux_config"))) netmux_config_t mconfig;

#define STASH_MAX 1024

static net_queue_handle_t virt_rx, virt_tx;
static struct port {
    net_queue_handle_t rx, tx;
    volatile uno_netport_t *page;
    uint8_t ch;
    bool notify;                    /* something enqueued for it or a command: notify at the end */
} ports[NETMUX_MAX_PORTS];
static unsigned nports;
static netmux_state_t st;           /* the policy's view (netmux_core.h) */
static volatile uno_netlink_t *link_page;

static net_buff_desc_t stash[STASH_MAX];
static unsigned stash_n;
static bool notify_virt_rx, notify_virt_tx;

static void stash_put(net_buff_desc_t b)
{
    assert(stash_n < STASH_MAX);
    b.len = 0;
    stash[stash_n++] = b;
}

/* the driver's half, consistently (seqlock, bounded: netport.h): the writer mid-write → the last consistent copy */
static uno_netport_drv_t drv_last[NETMUX_MAX_PORTS];
static uint32_t drv_misses[NETMUX_MAX_PORTS];

static void read_drv(unsigned i, uno_netport_drv_t *out)
{
    volatile uno_netport_drv_t *d = &ports[i].page->drv;
    if (!netport_read(&d->seq, d, &drv_last[i], sizeof drv_last[i])) {
        uint32_t n = ++drv_misses[i];
        if ((n & (n - 1)) == 0) {
            sddf_printf("NETMUX|port %u: its driver was mid-write, the last copy kept (%u times)\n", i, n);
        }
    }
    *out = drv_last[i];
}

static void command(unsigned i, uint8_t cmd)
{
    volatile uno_netport_mux_t *m = &ports[i].page->mux;
    netport_write_begin(&m->seq);
    m->cmd = cmd;
    m->cmd_seq = m->cmd_seq + 1;
    netport_write_end(&m->seq);
    ports[i].notify = true;
}

static void link_publish(const uno_netport_drv_t *drv)
{
    if (!link_page) {
        return;
    }
    netport_write_begin(&link_page->seq);
    link_page->gen = st.gen;
    link_page->up = st.active >= 0;
    link_page->port = st.active >= 0 ? (uint8_t)st.active : 0xFF;
    memset((void *)link_page->name, 0, sizeof(link_page->name));
    memset((void *)link_page->line, 0, sizeof(link_page->line));
    if (st.active >= 0) {
        memcpy((void *)link_page->name, drv[st.active].name, NETPORT_NAME_LEN - 1);
        memcpy((void *)link_page->line, drv[st.active].line, NETPORT_LINE_LEN - 1);
    } else {
        memcpy((void *)link_page->line, "net: no port with a link", 24);
    }
    netport_write_end(&link_page->seq);
}

/* the ports' pages → the policy → commands */
static void ports_look(void)
{
    uno_netport_drv_t drv[NETMUX_MAX_PORTS];
    netmux_view_t view[NETMUX_MAX_PORTS];
    for (unsigned i = 0; i < nports; i++) {
        read_drv(i, &drv[i]);
        view[i].state = drv[i].state;
        view[i].link = drv[i].link;
    }
    netmux_change_t ch = netmux_choose(&st, view);
    for (unsigned i = 0; i < nports; i++) {
        if (ch.log[i]) {
            sddf_printf("NETMUX|port %u %s: %s%s%s\n", i, drv[i].name, netmux_state_name(drv[i].state),
                         drv[i].line[0] ? ": " : "", drv[i].line);
        }
    }
    if (ch.standby >= 0) {
        command((unsigned)ch.standby, NETPORT_CMD_STANDBY);
    }
    if (ch.run >= 0) {
        command((unsigned)ch.run, NETPORT_CMD_RUN);
    }
    if (ch.gen_bumped) {
        if (st.active >= 0) {
            sddf_printf("NETMUX|active: port %d %s (network generation %u)\n", st.active, drv[st.active].name, st.gen);
        } else {
            sddf_printf("NETMUX|no port with a link: frames are dropped until one comes up (generation %u)\n", st.gen);
        }
        link_publish(drv);
    }
}

static bool active_running(void)
{
    return st.active >= 0 && st.running[st.active];
}

static void move(void)
{
    net_buff_desc_t b;
    /* RX: received frames from every port; only the active port's reach virt_rx, len 0 = a buffer handed back */
    for (unsigned i = 0; i < nports; i++) {
        while (!net_dequeue_active(&ports[i].rx, &b)) {
            if (b.len != 0 && (int)i == st.active) {
                int err = net_enqueue_active(&virt_rx, b);
                assert(!err);
                notify_virt_rx = true;
            } else {
                stash_put(b);
            }
        }
    }
    /* RX free buffers from virt_rx: all into the stash, then to the active port while it runs */
    while (!net_dequeue_free(&virt_rx, &b)) {
        stash_put(b);
    }
    if (active_running()) {
        struct port *p = &ports[st.active];
        while (stash_n > 0 && !net_queue_full_free(&p->rx)) {
            int err = net_enqueue_free(&p->rx, stash[--stash_n]);
            assert(!err);
            p->notify = true;
        }
    }
    /* TX: the clients' frames to the active port, or straight back */
    while (!net_queue_empty_active(&virt_tx)) {
        if (active_running() && net_queue_full_active(&ports[st.active].tx)) {
            break; /* the port's ring is full: its sent frames bring us back */
        }
        int err = net_dequeue_active(&virt_tx, &b);
        assert(!err);
        if (active_running()) {
            err = net_enqueue_active(&ports[st.active].tx, b);
            assert(!err);
            ports[st.active].notify = true;
        } else {
            b.len = 0;
            err = net_enqueue_free(&virt_tx, b);
            assert(!err);
            notify_virt_tx = true;
            st.tx_dropped++;
        }
    }
    /* sent frames from every port back to virt_tx */
    for (unsigned i = 0; i < nports; i++) {
        while (!net_dequeue_free(&ports[i].tx, &b)) {
            b.len = 0;
            int err = net_enqueue_free(&virt_tx, b);
            assert(!err);
            notify_virt_tx = true;
        }
    }
}

static bool more_to_move(void)
{
    if (!net_queue_empty_free(&virt_rx) || !net_queue_empty_active(&virt_tx)) {
        return true;
    }
    for (unsigned i = 0; i < nports; i++) {
        if (!net_queue_empty_active(&ports[i].rx) || !net_queue_empty_free(&ports[i].tx)) {
            return true;
        }
    }
    return false;
}

static void process(void)
{
    for (;;) {
        ports_look();
        move();
        net_request_signal_free(&virt_rx);
        net_request_signal_active(&virt_tx);
        for (unsigned i = 0; i < nports; i++) {
            net_request_signal_active(&ports[i].rx);
            net_request_signal_free(&ports[i].tx);
        }
        if (!more_to_move()) {
            break;
        }
        net_cancel_signal_free(&virt_rx);
        net_cancel_signal_active(&virt_tx);
        for (unsigned i = 0; i < nports; i++) {
            net_cancel_signal_active(&ports[i].rx);
            net_cancel_signal_free(&ports[i].tx);
        }
    }
    if (notify_virt_rx && net_require_signal_active(&virt_rx)) {
        net_cancel_signal_active(&virt_rx);
        sddf_notify(config.virt_rx.id);
    }
    if (notify_virt_tx && net_require_signal_free(&virt_tx)) {
        net_cancel_signal_free(&virt_tx);
        sddf_notify(config.virt_tx.id);
    }
    notify_virt_rx = notify_virt_tx = false;
    for (unsigned i = 0; i < nports; i++) {
        /* commands and buffers: the driver looks at both on every notification (a few extra are harmless) */
        if (ports[i].notify) {
            sddf_notify(ports[i].ch);
        }
        ports[i].notify = false;
    }
}

void init(void)
{
    assert(net_config_check_magic(&config));
    assert(memcmp(mconfig.magic, NETMUX_MAGIC, 8) == 0);
    assert(mconfig.num_ports >= 1 && mconfig.num_ports <= NETMUX_MAX_PORTS);
    assert(config.virt_rx.num_buffers <= STASH_MAX);
    net_queue_init(&virt_rx, config.virt_rx.free_queue.vaddr, config.virt_rx.active_queue.vaddr,
                   config.virt_rx.num_buffers);
    net_queue_init(&virt_tx, config.virt_tx.free_queue.vaddr, config.virt_tx.active_queue.vaddr,
                   config.virt_tx.num_buffers);
    nports = mconfig.num_ports;
    for (unsigned i = 0; i < nports; i++) {
        netmux_port_config_t *pc = &mconfig.ports[i];
        assert(pc->rx.id == pc->tx.id && pc->port.vaddr && pc->port.size >= sizeof(uno_netport_t));
        net_queue_init(&ports[i].rx, pc->rx.free_queue.vaddr, pc->rx.active_queue.vaddr, pc->rx.num_buffers);
        net_queue_init(&ports[i].tx, pc->tx.free_queue.vaddr, pc->tx.active_queue.vaddr, pc->tx.num_buffers);
        ports[i].ch = pc->rx.id;
        ports[i].page = (volatile uno_netport_t *)pc->port.vaddr;
        volatile uno_netport_mux_t *m = &ports[i].page->mux;
        netport_write_begin(&m->seq);
        m->cmd = NETPORT_CMD_STANDBY;
        memcpy((void *)m->client_mac, mconfig.client_mac, 6);
        netport_write_end(&m->seq);
        memcpy((void *)ports[i].page->magic, NETPORT_MAGIC, sizeof(NETPORT_MAGIC));
    }
    if (mconfig.link.vaddr && mconfig.link.size >= sizeof(uno_netlink_t)) {
        link_page = (volatile uno_netlink_t *)mconfig.link.vaddr;
        memcpy((void *)link_page->magic, NETLINK_MAGIC, sizeof(NETLINK_MAGIC));
    }
    netmux_init(&st, nports);
    sddf_printf("NETMUX|up: %u ports, %u RX / %u TX buffers, clients' link page %s\n", nports,
                 config.virt_rx.num_buffers, config.virt_tx.num_buffers, link_page ? "on" : "none");
    process();
    for (unsigned i = 0; i < nports; i++) {
        sddf_notify(ports[i].ch); /* the commands and the magic are there: drivers may look */
    }
}

void notified(sddf_channel ch)
{
    (void)ch; /* every channel means "look at everything": the ports' pages and all queues */
    process();
}
