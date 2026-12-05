/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * nic_pd.c — the PD «nic»: the laptop's own Ethernet (E1 27.11, docs/V_LIVE.md §5). One PCI Ethernet controller
 * (the first of the class 02:00:00 on the bus: the window the capDL initialiser put at its first memory BAR,
 * docs/PCI_WINDOW.md), the driver for it picked by vendor:device among the linked ones (nic/nic_drv.h), and the
 * port to the multiplexer (nic/netport.h): the sDDF queues of .net_driver_config and the port page.
 *
 * Everything around the driver is here: PCI configuration space (0xCF8: this PD's), the Command register (bus
 * mastering OFF from the start, ON only for a run with a link, OFF again right after the driver stopped), the MSI,
 * the 10 ms tick (the link, and the rings when there is no interrupt), the queues and the page.
 */
#include <stdarg.h>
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

#include "netport.h"
#include "nic_config.h"
#include "nic_drv.h"
#include "pci_bar.h"

/* in sDDF's util/printf.c, named by printf.h's macro but not declared there */
int sddf_vsnprintf_(char *buffer, size_t count, const char *format, va_list va);

__attribute__((__section__(".net_driver_config"))) net_driver_config_t config;
__attribute__((__section__(".nic_config"))) nic_config_t ncfg;
__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;

/* the drivers: e1000e always, the others when linked in (weak) */
extern const nic_drv_t nic_drv_r8169 __attribute__((weak));

#define TICK_NS 10000000ull
#define CLASS_ETHERNET 0x020000u
#define NO_CH 0xFF

static net_queue_handle_t rx_q, tx_q;
static volatile uno_netport_t *page;
static uint8_t timer_ch = NO_CH;
static nic_dev_t dev;
static const nic_drv_t *drv;
static uint8_t state = NETPORT_INIT;
static uint8_t link;
static uint32_t mbps, link_changes, held_rx, held_tx;
static uint32_t rx_frames, tx_frames, rx_dropped, tx_dropped;
static uint32_t acked;
static bool have_rx_spare, have_tx_spare, notify_mux;
static net_buff_desc_t rx_spare, tx_spare;
static char line[NETPORT_LINE_LEN];
static uint16_t cmd_reg_initial;

/* ---- log ---------------------------------------------------------------------------------------------------- */

void nic_log(const char *fmt, ...)
{
    char buf[160];
    va_list ap;
    va_start(ap, fmt);
    sddf_vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    sddf_printf("NIC|%s%s%s", drv ? drv->name : "", drv ? ": " : "", buf);
}

void nic_delay_us(uint32_t us)
{
    if (timer_ch == NO_CH) {
        for (volatile uint64_t i = 0; i < (uint64_t)us * 1000; i++) {
        }
        return;
    }
    uint64_t end = sddf_timer_time_now(timer_ch) + (uint64_t)us * 1000;
    while (sddf_timer_time_now(timer_ch) < end) {
    }
}

/* ---- PCI configuration space (0xCF8, this PD's) --------------------------------------------------------------- */

static uint32_t pci_addr(uint8_t bus, uint8_t d, uint8_t fn, uint8_t off)
{
    return (1u << 31) | ((uint32_t)bus << 16) | ((uint32_t)d << 11) | ((uint32_t)fn << 8) | (off & 0xFC);
}
static uint32_t pci_read32(uint8_t bus, uint8_t d, uint8_t fn, uint8_t off)
{
    microkit_x86_ioport_write_32(ncfg.cfg_ioport_id, 0xCF8, pci_addr(bus, d, fn, off));
    return microkit_x86_ioport_read_32(ncfg.cfg_ioport_id, 0xCFC);
}
static uint16_t pci_read16(uint8_t bus, uint8_t d, uint8_t fn, uint8_t off)
{
    return (pci_read32(bus, d, fn, off) >> ((off & 2) * 8)) & 0xFFFF;
}
static uint8_t pci_read8(uint8_t bus, uint8_t d, uint8_t fn, uint8_t off)
{
    return (pci_read32(bus, d, fn, off) >> ((off & 3) * 8)) & 0xFF;
}
static void pci_write32(uint8_t bus, uint8_t d, uint8_t fn, uint8_t off, uint32_t v)
{
    microkit_x86_ioport_write_32(ncfg.cfg_ioport_id, 0xCF8, pci_addr(bus, d, fn, off));
    microkit_x86_ioport_write_32(ncfg.cfg_ioport_id, 0xCFC, v);
}
static void pci_write16(uint8_t bus, uint8_t d, uint8_t fn, uint8_t off, uint16_t v)
{
    microkit_x86_ioport_write_32(ncfg.cfg_ioport_id, 0xCF8, pci_addr(bus, d, fn, off));
    microkit_x86_ioport_write_16(ncfg.cfg_ioport_id, 0xCFC + (off & 2), v);
}

static uint8_t pci_find_cap(uint8_t bus, uint8_t d, uint8_t fn, uint8_t id)
{
    if (!(pci_read16(bus, d, fn, 0x06) & (1 << 4))) {
        return 0;
    }
    uint8_t off = pci_read8(bus, d, fn, 0x34) & 0xFC;
    for (int guard = 0; off && guard < 48; guard++) {
        if (pci_read8(bus, d, fn, off) == id) {
            return off;
        }
        off = pci_read8(bus, d, fn, off + 1) & 0xFC;
    }
    return 0;
}

/* The first memory BAR with a base (nic/pci_bar.h, E2's: BAR0 on Intel, BAR2 on Realtek 8111 whose BAR0 is I/O and
 * BAR1 reads 0). The initialiser takes the same BAR for the class's window (0002-capdl-pci-window.patch, `any_bar`). */
static uint32_t bar_rd(void *ctx, uint32_t off)
{
    uint32_t bdf = (uint32_t)(uintptr_t)ctx;
    return pci_read32(bdf >> 16, (bdf >> 8) & 0xFF, bdf & 0xFF, (uint8_t)off);
}
static int pci_first_mem_bar_at(uint8_t bus, uint8_t d, uint8_t fn, uint64_t *base)
{
    return pci_first_mem_bar(bar_rd, (void *)(uintptr_t)((uint32_t)bus << 16 | (uint32_t)d << 8 | fn), base);
}

/* The first device of the class the way the capDL initialiser walks (docs/PCI_WINDOW.md): bus 0 device by device,
 * function by function, then the secondary buses of the PCI-PCI bridges met, in that order; a device with no
 * memory BAR with a base does not count (the initialiser's `any_bar` walk for this class). Change one, change both. */
static bool pci_find_class(uint32_t cls, uint8_t *bus_out, uint8_t *dev_out, uint8_t *fn_out)
{
    uint8_t buses[32] = { 0 };
    unsigned n = 1;
    for (unsigned i = 0; i < n; i++) {
        uint8_t bus = buses[i];
        for (int d = 0; d < 32; d++) {
            if (pci_read32(bus, d, 0, 0) == 0xFFFFFFFF) {
                continue;
            }
            int nfunc = (pci_read8(bus, d, 0, 0x0E) & 0x80) ? 8 : 1;
            for (int fn = 0; fn < nfunc; fn++) {
                if (pci_read32(bus, d, fn, 0) == 0xFFFFFFFF) {
                    continue;
                }
                if (pci_read32(bus, d, fn, 0x08) >> 8 == cls) {
                    uint64_t b;
                    if (pci_first_mem_bar_at(bus, d, fn, &b) < 0) {
                        continue;
                    }
                    *bus_out = bus;
                    *dev_out = d;
                    *fn_out = fn;
                    return true;
                }
                if ((pci_read8(bus, d, fn, 0x0E) & 0x7F) == 1 && n < sizeof buses) {
                    uint8_t sec = pci_read8(bus, d, fn, 0x19);
                    bool seen = sec == 0;
                    for (unsigned k = 0; k < n; k++) {
                        seen |= buses[k] == sec;
                    }
                    if (!seen) {
                        buses[n++] = sec;
                    }
                }
            }
        }
    }
    return false;
}

/* bus mastering (Command bit 2) on or off; returns what the device reads back (1 = BME on) */
static unsigned bus_master(bool on)
{
    uint16_t c = pci_read16(dev.bus, dev.dev, dev.func, 0x04);
    uint16_t w = on ? (c | (1 << 2)) : (c & ~(1 << 2));
    if (w != c) {
        pci_write16(dev.bus, dev.dev, dev.func, 0x04, w);
    }
    return (pci_read16(dev.bus, dev.dev, dev.func, 0x04) >> 2) & 1;
}

/* ---- the port page ---------------------------------------------------------------------------------------------- */

static void publish(void)
{
    if (!page) {
        return;
    }
    volatile uno_netport_drv_t *p = &page->drv;
    netport_write_begin(&p->seq);
    p->state = state;
    p->link = link;
    memcpy((void *)p->mac, dev.mac, 6);
    p->speed_mbps = mbps;
    p->link_changes = link_changes;
    p->ack_seq = acked;
    p->held = held_rx + held_tx;
    p->rx_frames = rx_frames;
    p->tx_frames = tx_frames;
    p->rx_dropped = rx_dropped;
    p->tx_dropped = tx_dropped;
    memset((void *)p->name, 0, NETPORT_NAME_LEN);
    const char *nm = drv ? drv->name : "nic";
    memcpy((void *)p->name, nm, strlen(nm) < NETPORT_NAME_LEN ? strlen(nm) : NETPORT_NAME_LEN - 1);
    memcpy((void *)p->line, line, NETPORT_LINE_LEN);
    netport_write_end(&p->seq);
    notify_mux = true;
}

static void set_line(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    sddf_vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
}

static void refuse(const char *why)
{
    state = NETPORT_REFUSED;
    bus_master(false);
    set_line("%s%s%s: REFUSED: %s", drv ? drv->name : "nic", dev.model ? " " : "", dev.model ? dev.model : "", why);
    sddf_printf("NIC|%s\n", line);
    publish();
}

/* netmux's half (seqlock, bounded: netport.h — this PD outranks netmux): it mid-write → the last consistent copy;
 * netmux notifies this PD after every command, so the new one is read then */
static uno_netport_mux_t mux_last;

static void read_cmd(uint8_t *cmd, uint32_t *cmd_seq, uint8_t mac[6])
{
    volatile uno_netport_mux_t *m = &page->mux;
    (void)netport_read(&m->seq, m, &mux_last, sizeof mux_last);
    *cmd = mux_last.cmd;
    *cmd_seq = mux_last.cmd_seq;
    for (int i = 0; i < 6; i++) {
        mac[i] = mux_last.client_mac[i];
    }
}

/* ---- running: the rings ----------------------------------------------------------------------------------------- */

static void return_rx(net_buff_desc_t b)
{
    b.len = 0;
    int err = net_enqueue_active(&rx_q, b);
    assert(!err);
    notify_mux = true;
}

static void return_tx(net_buff_desc_t b)
{
    b.len = 0;
    int err = net_enqueue_free(&tx_q, b);
    assert(!err);
    notify_mux = true;
}

static void rings(void)
{
    uint64_t io;
    uint32_t len;
    /* received frames up */
    while (drv->rx_take(&dev, &io, &len) == 0) {
        held_rx--;
        int err = net_enqueue_active(&rx_q, (net_buff_desc_t){ .io_or_offset = io, .len = (uint16_t)len });
        assert(!err);
        if (len) {
            rx_frames++;
        } else {
            rx_dropped++;
        }
        notify_mux = true;
    }
    /* empty buffers down */
    for (;;) {
        if (!have_rx_spare) {
            if (net_dequeue_free(&rx_q, &rx_spare)) {
                break;
            }
            have_rx_spare = true;
        }
        if (drv->rx_give(&dev, rx_spare.io_or_offset)) {
            break; /* ring full: the spare waits */
        }
        have_rx_spare = false;
        held_rx++;
    }
    /* sent frames back */
    while (drv->tx_done(&dev, &io) == 0) {
        held_tx--;
        tx_frames++;
        return_tx((net_buff_desc_t){ .io_or_offset = io });
    }
    /* frames to send down */
    for (;;) {
        if (!have_tx_spare) {
            if (net_dequeue_active(&tx_q, &tx_spare)) {
                break;
            }
            have_tx_spare = true;
        }
        if (tx_spare.len == 0 || tx_spare.len > 1518 + 4) {
            tx_dropped++;
            return_tx(tx_spare);
            have_tx_spare = false;
            continue;
        }
        if (drv->tx_put(&dev, tx_spare.io_or_offset, tx_spare.len)) {
            break;
        }
        have_tx_spare = false;
        held_tx++;
    }
}

/* rule 4: stop the device's DMA, then every buffer back (the ring's, the spares, the ones waiting in the queues) */
static void stop_run(const char *why)
{
    drv->stop(&dev);
    unsigned bme_off = bus_master(false);
    uint64_t io;
    bool is_tx;
    while (drv->drain(&dev, &io, &is_tx) == 0) {
        if (is_tx) {
            held_tx--;
            tx_dropped++;
            return_tx((net_buff_desc_t){ .io_or_offset = io });
        } else {
            held_rx--;
            return_rx((net_buff_desc_t){ .io_or_offset = io });
        }
    }
    if (have_rx_spare) {
        return_rx(rx_spare);
        have_rx_spare = false;
    }
    if (have_tx_spare) {
        return_tx(tx_spare);
        have_tx_spare = false;
    }
    net_buff_desc_t b;
    while (!net_dequeue_free(&rx_q, &b)) {
        return_rx(b);
    }
    while (!net_dequeue_active(&tx_q, &b)) {
        tx_dropped++;
        return_tx(b);
    }
    if (held_rx || held_tx) {
        nic_log("stopped with %u RX / %u TX buffers unaccounted for (the driver's drain): they stay lost\n", held_rx,
                held_tx);
        held_rx = held_tx = 0;
    }
    state = link ? NETPORT_UP : NETPORT_DOWN;
    nic_log("stopped (%s): DMA off, BME=%u, every buffer handed back\n", why, bme_off);
}

/* the port's life: the link, the multiplexer's command, the rings */
static void step(void)
{
    if (state == NETPORT_REFUSED || state == NETPORT_ABSENT || state == NETPORT_INIT) {
        return;
    }
    uint32_t sp = 0;
    int l = drv->link(&dev, &sp);
    if (l < 0) {
        refuse(dev.why[0] ? dev.why : "the link register reads back wrong");
        return;
    }
    if ((uint8_t)l != link) {
        link = (uint8_t)l;
        mbps = l ? sp : 0;
        link_changes++;
        nic_log("link %s%s\n", l ? "up" : "down", l ? "" : " (cable out?)");
        if (l) {
            sddf_printf("NIC|%s: link up, %u Mb/s, MAC %02x:%02x:%02x:%02x:%02x:%02x\n", drv->name, mbps, dev.mac[0],
                         dev.mac[1], dev.mac[2], dev.mac[3], dev.mac[4], dev.mac[5]);
        }
    }
    uint8_t cmd;
    uint32_t cmd_seq;
    read_cmd(&cmd, &cmd_seq, dev.client_mac);
    if (state == NETPORT_RUNNING && (!link || cmd != NETPORT_CMD_RUN)) {
        stop_run(!link ? "link lost" : "standby");
    }
    if (state != NETPORT_RUNNING && link && cmd == NETPORT_CMD_RUN) {
        /* rule 1: DMA only now — a link on this port and the multiplexer's RUN */
        unsigned bme = bus_master(true);
        if (drv->start(&dev)) {
            drv->stop(&dev);
            refuse(dev.why[0] ? dev.why : "start failed");
            return;
        }
        state = NETPORT_RUNNING;
        nic_log("running: link up and RUN, BME=%u, receive and transmit on (%u Mb/s)\n", bme, mbps);
    }
    if (state != NETPORT_RUNNING) {
        state = link ? NETPORT_UP : NETPORT_DOWN;
    }
    if (cmd == NETPORT_CMD_RUN ? (state == NETPORT_RUNNING || !link) : (held_rx + held_tx == 0)) {
        acked = cmd_seq; /* RUN carried out (or no link to run on); STANDBY once nothing is held */
    }
    if (state == NETPORT_RUNNING) {
        rings();
    }
    set_line("%s %s, %s%s", drv->name, dev.model, link ? "link up" : "no link (cable out)",
             state == NETPORT_RUNNING ? ", running" : "");
    if (link && mbps) {
        size_t n = strlen(line);
        sddf_snprintf(line + n, sizeof line - n, ", %u Mb/s", mbps);
    }
    publish();
}

static void flush(void)
{
    if (notify_mux) {
        sddf_notify(config.virt_rx.id);
    }
    notify_mux = false;
}

/* ---- init: find, check, probe — registers only ------------------------------------------------------------------ */

static void setup(void)
{
    uint8_t b, d, f;
    if (!pci_find_class(CLASS_ETHERNET, &b, &d, &f)) {
        state = NETPORT_ABSENT;
        set_line("nic: no Ethernet controller (class 02:00:00) on the PCI bus");
        sddf_printf("NIC|%s\n", line);
        return;
    }
    dev.bus = b;
    dev.dev = d;
    dev.func = f;
    uint32_t id = pci_read32(b, d, f, 0);
    uint32_t sub = pci_read32(b, d, f, 0x2C);
    dev.vendor = id & 0xFFFF;
    dev.device = id >> 16;
    dev.subvendor = sub & 0xFFFF;
    dev.subdevice = sub >> 16;
    dev.revision = pci_read8(b, d, f, 0x08);
    uint64_t bar = 0;
    int bi = pci_first_mem_bar_at(b, d, f, &bar);
    dev.bar = (int8_t)bi;
    cmd_reg_initial = pci_read16(b, d, f, 0x04);
    sddf_printf("NIC|Ethernet %04x:%04x (sub %04x:%04x rev %02x) at %02x:%02x.%u, BAR%d 0x%lx, command 0x%04x\n",
                 dev.vendor, dev.device, dev.subvendor, dev.subdevice, dev.revision, b, d, f, bi, bar, cmd_reg_initial);
    for (const nic_drv_t *const *p = (const nic_drv_t *const[]){ &nic_drv_e1000e, &nic_drv_r8169, NULL }; *p; p++) {
        unsigned bit = *p == &nic_drv_e1000e ? 1 : 2;
        if (!(ncfg.drivers & bit) || (*p == &nic_drv_r8169 && &nic_drv_r8169 == NULL)) {
            continue;
        }
        const char *m = (*p)->match(dev.vendor, dev.device);
        if (m) {
            drv = *p;
            dev.model = m;
            break;
        }
    }
    if (!drv) {
        state = NETPORT_REFUSED;
        set_line("nic: Ethernet %04x:%04x: no driver for this controller (drivers: %s%s)", dev.vendor, dev.device,
                 ncfg.drivers & 1 ? "e1000e " : "", ncfg.drivers & 2 && &nic_drv_r8169 ? "r8169" : "");
        sddf_printf("NIC|%s\n", line);
        return;
    }
    /* the initialiser switches memory space on only when it put the window at this device's BAR (0002): off means
     * the window's frames are elsewhere (its placeholder) — nothing here may be read or written */
    if (!(cmd_reg_initial & (1 << 1))) {
        refuse("memory space off: the initialiser did not put the window at this device (its 'uno: nic window' line)");
        return;
    }
    /* rule 1: no DMA from this device until a run — the firmware may have left bus mastering on (a UEFI network
     * driver, PXE): off first, before the driver touches anything */
    uint16_t c = cmd_reg_initial;
    c &= ~(1 << 2);
    c |= (1 << 1); /* memory space: the registers */
    if (bar == 0 || (bar & 0xFFF) != 0) {
        refuse("BAR unassigned by the firmware or not 4 KiB-aligned: nothing mapped");
        return;
    }
    if (bar == ncfg.regs_placeholder) {
        refuse("the device's BAR is the window's placeholder: the initialiser did not move the window");
        return;
    }
    if (ncfg.irq_ch != NO_CH) {
        c |= (1 << 10); /* INTx off: MSI */
    }
    pci_write16(b, d, f, 0x04, c);
    if (cmd_reg_initial & (1 << 2)) {
        nic_log("the firmware left bus mastering on: switched off before anything else\n");
    }
    uint16_t c_now = pci_read16(b, d, f, 0x04);
    nic_log("command 0x%04x: memory space %s, BME=%u (no DMA before a link)\n", c_now, c_now & (1 << 1) ? "on" : "OFF",
            (c_now >> 2) & 1);
    if (c_now & (1 << 2)) {
        refuse("bus mastering stays on after it was switched off: no DMA guarantee");
        return;
    }
    dev.regs = (volatile uint8_t *)ncfg.regs_vaddr;
    dev.regs_size = ncfg.regs_size;
    dev.dma = (uint8_t *)ncfg.dma_vaddr;
    dev.dma_io = ncfg.dma_io;
    dev.dma_size = ncfg.dma_size;
    nic_log("%s at %02x:%02x.%u, window %lu KiB at the device's BAR%d 0x%lx\n", dev.model, b, d, f,
            ncfg.regs_size >> 10, bi, bar);
    if (drv->probe(&dev)) {
        refuse(dev.why[0] ? dev.why : "probe failed");
        return;
    }
    if (ncfg.irq_ch != NO_CH) {
        uint8_t cap = pci_find_cap(b, d, f, 0x05);
        if (!cap) {
            nic_log("no MSI capability: polling every 10 ms\n");
            ncfg.irq_ch = NO_CH;
        } else {
            uint16_t ctl = pci_read16(b, d, f, cap + 2);
            bool a64 = ctl & (1 << 7);
            pci_write32(b, d, f, cap + 4, 0xFEE00000u); /* the local APIC of CPU 0 */
            if (a64) {
                pci_write32(b, d, f, cap + 8, 0);
                pci_write16(b, d, f, cap + 12, ncfg.msi_vector);
            } else {
                pci_write16(b, d, f, cap + 8, ncfg.msi_vector);
            }
            pci_write16(b, d, f, cap + 2, (ctl & ~(7 << 4)) | 1);
            nic_log("MSI: vector 0x%02x (capability at 0x%02x)\n", ncfg.msi_vector, cap);
        }
    }
    state = NETPORT_DOWN;
    nic_log("ready, MAC %02x:%02x:%02x:%02x:%02x:%02x; no DMA until a link and the multiplexer's RUN\n", dev.mac[0],
            dev.mac[1], dev.mac[2], dev.mac[3], dev.mac[4], dev.mac[5]);
}

void init(void)
{
    assert(memcmp(ncfg.magic, NIC_CONFIG_MAGIC, 8) == 0);
    assert(net_config_check_magic(&config));
    net_queue_init(&rx_q, config.virt_rx.free_queue.vaddr, config.virt_rx.active_queue.vaddr,
                   config.virt_rx.num_buffers);
    net_queue_init(&tx_q, config.virt_tx.free_queue.vaddr, config.virt_tx.active_queue.vaddr,
                   config.virt_tx.num_buffers);
    if (memcmp(ncfg.port.magic, NETPORT_CONFIG_MAGIC, 8) == 0 && ncfg.port.port.vaddr) {
        page = (volatile uno_netport_t *)ncfg.port.port.vaddr;
    }
    if (timer_config_check_magic(&timer_config)) {
        timer_ch = timer_config.driver_id;
    }
    setup();
    if (state == NETPORT_DOWN) {
        step();
        if (timer_ch != NO_CH) {
            sddf_timer_set_timeout(timer_ch, TICK_NS);
        }
    } else {
        publish();
    }
    flush();
}

void notified(sddf_channel ch)
{
    if (ch == timer_ch) {
        step();
        sddf_timer_set_timeout(timer_ch, TICK_NS);
    } else if (ncfg.irq_ch != NO_CH && ch == ncfg.irq_ch) {
        if (drv && state != NETPORT_REFUSED) {
            drv->irq(&dev);
            step();
        }
        microkit_irq_ack(ch);
    } else if (ch == config.virt_rx.id || ch == config.virt_tx.id) {
        step(); /* the multiplexer: a command, buffers, frames */
    } else {
        sddf_printf("NIC|notification on unexpected channel %u\n", ch);
    }
    flush();
}
