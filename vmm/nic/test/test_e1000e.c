/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * test_e1000e.c — host test of nic/e1000e.c against a fake register file (E1 27.11). The fake "hardware" runs in
 * nic_delay_us(): it finishes a reset, answers MDIO and EERD, reports the bus master idle. The test plays the
 * device's DMA by hand: it writes DD/length/errors into the descriptors the driver gave.
 *
 *   gcc -Wall -Wextra -Werror -I.. test/test_e1000e.c e1000e.c -o /tmp/test_e1000e && /tmp/test_e1000e
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nic_drv.h"

static uint8_t regs[0x20000] __attribute__((aligned(4096)));
static uint8_t dma[16384] __attribute__((aligned(4096)));
static uint16_t phy[32];
static uint16_t nvm[64];
static int reset_sticks, mdio_dead, delays;
static int fails;

#define R32(o) (*(volatile uint32_t *)(regs + (o)))

#define CHECK(c)                                                                                                       \
    do {                                                                                                               \
        if (!(c)) {                                                                                                    \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                                        \
            fails++;                                                                                                   \
        }                                                                                                              \
    } while (0)

static void hw_tick(void)
{
    if ((R32(0x0) & (1u << 26)) && !reset_sticks) {
        R32(0x0) &= ~((1u << 26) | (1u << 2));
        R32(0x5400) = 0; /* the reset loads RAR0 from the NVM... on this fake: not, so the driver reads EERD */
        R32(0x5404) = 0;
        R32(0x10) |= 1u << 9;
    }
    if (R32(0x0) & (1u << 2)) {
        R32(0x8) &= ~(1u << 19);
    }
    uint32_t m = R32(0x20);
    if (!(m & (1u << 28))) {
        unsigned reg = (m >> 16) & 31, op = (m >> 26) & 3, addr = (m >> 21) & 31;
        if (mdio_dead || addr != 1) {
            R32(0x20) = m | (1u << 28) | (1u << 30);
        } else if (op == 2) {
            R32(0x20) = (m & ~0xFFFFu) | (1u << 28) | phy[reg];
        } else {
            phy[reg] = m & 0xFFFF;
            R32(0x20) = m | (1u << 28);
        }
    }
    uint32_t er = R32(0x14);
    if ((er & 1) && !(er & 2)) {
        unsigned w = (er >> 2) & 63;
        R32(0x14) = ((uint32_t)nvm[w] << 16) | (er & 0xFFFC) | 2;
    }
}

void nic_delay_us(uint32_t us)
{
    (void)us;
    delays++;
    hw_tick();
}

void nic_log(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    printf("  log: ");
    vprintf(fmt, ap);
    va_end(ap);
}

typedef struct {
    uint64_t addr;
    uint16_t length, csum;
    uint8_t status, errors;
    uint16_t special;
} rxd;
typedef struct {
    uint64_t addr;
    uint16_t length;
    uint8_t cso, cmd, status, css;
    uint16_t special;
} txd;

static nic_dev_t fresh(uint16_t device)
{
    memset(regs, 0, sizeof regs);
    memset(phy, 0, sizeof phy);
    reset_sticks = mdio_dead = 0;
    R32(0x8) = (1u << 19);                 /* STATUS: bus master enabled, no link */
    R32(0x20) = 1u << 28;                  /* MDIC idle */
    phy[0] = 0x1140;                       /* BMCR: autoneg on */
    phy[2] = 0x0141;
    nvm[0] = 0x5452;
    nvm[1] = 0x1200;
    nvm[2] = 0x5634; /* 52:54:00:12:34:56 */
    nic_dev_t d = { 0 };
    d.regs = regs;
    d.regs_size = sizeof regs;
    d.dma = dma;
    d.dma_io = 0x6E800000;
    d.dma_size = sizeof dma;
    d.vendor = 0x8086;
    d.device = device;
    d.model = nic_drv_e1000e.match(0x8086, device);
    d.bar = 0;
    static const uint8_t cm[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    memcpy(d.client_mac, cm, 6);
    return d;
}

int main(void)
{
    const nic_drv_t *drv = &nic_drv_e1000e;
    /* match */
    CHECK(drv->match(0x8086, 0x10D3) && strcmp(drv->match(0x8086, 0x10D3), "82574L") == 0);
    CHECK(drv->match(0x8086, 0x15BC) != NULL);
    CHECK(drv->match(0x8086, 0x15F3) == NULL); /* I225 (igc): not ours */
    CHECK(drv->match(0x10EC, 0x8168) == NULL);

    /* probe: reset, MAC from the NVM, PHY answers, no DMA */
    nic_dev_t d = fresh(0x10D3);
    CHECK(drv->probe(&d) == 0);
    CHECK(d.mac[0] == 0x52 && d.mac[1] == 0x54 && d.mac[5] == 0x56);
    CHECK((R32(0x5404) & (1u << 31)) && R32(0x5400) == 0x12005452);
    CHECK(!(R32(0x100) & 2) && !(R32(0x400) & 2)); /* RX, TX off */
    CHECK(R32(0x2808) == 0 && R32(0x3808) == 0);    /* no ring programmed */
    CHECK(R32(0x0) & (1u << 6));                    /* SLU */
    uint32_t mbps = 0;
    CHECK(drv->link(&d, &mbps) == 0);
    R32(0x8) |= (1u << 1) | (2u << 6);
    CHECK(drv->link(&d, &mbps) == 1 && mbps == 1000);
    /* not running: nothing goes in */
    CHECK(drv->rx_give(&d, 0x6F100000) == -1 && drv->tx_put(&d, 0x61000000, 60) == -1);

    /* start: rings, filters (RAR1 = the clients' MAC), RX/TX on */
    CHECK(drv->start(&d) == 0);
    CHECK(R32(0x2800) == 0x6E800000 && R32(0x2808) == 4096 && R32(0x3800) == 0x6E801000 && R32(0x3808) == 4096);
    CHECK(R32(0x5408) == 0x00000002 && R32(0x540C) == (0x0100u | (1u << 31)));
    CHECK((R32(0x100) & 2) && (R32(0x100) & (1u << 15)) && (R32(0x400) & 2));
    /* RX: 255 buffers fit (one slot stays empty), the 256th does not */
    int given = 0;
    while (drv->rx_give(&d, 0x6F100000 + 2048ull * given) == 0) {
        given++;
    }
    CHECK(given == 255 && R32(0x2818) == 255);
    rxd *rx = (rxd *)dma;
    CHECK(rx[0].addr == 0x6F100000 && rx[254].addr == 0x6F100000 + 2048ull * 254);
    uint64_t io;
    uint32_t len;
    CHECK(drv->rx_take(&d, &io, &len) == -1); /* nothing received yet */
    rx[0].length = 342;
    rx[0].status = 0x03;
    rx[1].length = 64;
    rx[1].status = 0x03;
    rx[1].errors = 0x01; /* CRC error */
    rx[2].length = 1514;
    rx[2].status = 0x01; /* no EOP: a frame bigger than a buffer */
    CHECK(drv->rx_take(&d, &io, &len) == 0 && io == 0x6F100000 && len == 342);
    CHECK(drv->rx_take(&d, &io, &len) == 0 && io == 0x6F100800 && len == 0);
    CHECK(drv->rx_take(&d, &io, &len) == 0 && io == 0x6F101000 && len == 0);
    CHECK(drv->rx_take(&d, &io, &len) == -1);
    /* the ring wraps */
    CHECK(drv->rx_give(&d, 0x6F200000) == 0 && R32(0x2818) == 0 && rx[255].addr == 0x6F200000);

    /* TX */
    txd *tx = (txd *)(dma + 4096);
    CHECK(drv->tx_put(&d, 0x61000000, 0) == -1);
    CHECK(drv->tx_put(&d, 0x61000000, 342) == 0 && drv->tx_put(&d, 0x61000800, 60) == 0);
    CHECK(R32(0x3818) == 2 && tx[0].addr == 0x61000000 && tx[0].length == 342 && tx[0].cmd == 0x0B);
    CHECK(drv->tx_done(&d, &io) == -1);
    tx[0].status = 1;
    CHECK(drv->tx_done(&d, &io) == 0 && io == 0x61000000);
    CHECK(drv->tx_done(&d, &io) == -1);

    /* stop: RX/TX off, reset, then every buffer back: 253 RX + 1 TX */
    drv->stop(&d);
    CHECK(!(R32(0x100) & 2) && !(R32(0x400) & 2));
    CHECK(drv->rx_give(&d, 0x6F300000) == -1);
    bool is_tx;
    int nrx = 0, ntx = 0;
    while (drv->drain(&d, &io, &is_tx) == 0) {
        if (is_tx) {
            ntx++;
            CHECK(io == 0x61000800);
        } else {
            nrx++;
        }
    }
    CHECK(nrx == 253 && ntx == 1);
    CHECK(R32(0x0) & (1u << 6)); /* still watching the link */
    /* run again after a stop */
    CHECK(drv->start(&d) == 0 && R32(0x2818) == 0 && drv->rx_give(&d, 0x6F100000) == 0);
    drv->stop(&d);
    CHECK(drv->drain(&d, &io, &is_tx) == 0 && !is_tx && drv->drain(&d, &io, &is_tx) == -1);

    /* refusals: no device, a reset that does not finish, a dead PHY, no MAC — and no ring programmed */
    d = fresh(0x10D3);
    R32(0x8) = 0xFFFFFFFF;
    CHECK(drv->probe(&d) == -1 && strstr(d.why, "0xffffffff"));
    d = fresh(0x10D3);
    reset_sticks = 1;
    CHECK(drv->probe(&d) == -1 && strstr(d.why, "reset"));
    d = fresh(0x10D3);
    mdio_dead = 1;
    CHECK(drv->probe(&d) == -1 && strstr(d.why, "PHY"));
    d = fresh(0x10D3);
    nvm[0] = nvm[1] = nvm[2] = 0xFFFF;
    CHECK(drv->probe(&d) == -1 && strstr(d.why, "MAC"));
    CHECK(R32(0x2808) == 0 && !(R32(0x100) & 2));
    nvm[0] = 0x5452;

    d = fresh(0x10D3);
    d.bar = 2;
    CHECK(drv->probe(&d) == -1 && strstr(d.why, "BAR0"));

    /* the PCH path (I219): MAC from RAR0 before the reset, the PHY on MDIO 2 — dead on this fake: refused */
    d = fresh(0x15BC);
    R32(0x5400) = 0x33221100 & 0xFFFFFFFE;
    R32(0x5404) = 0x5544 | (1u << 31);
    CHECK(drv->probe(&d) == -1 && strstr(d.why, "PHY"));
    CHECK(!(R32(0x0) & (1u << 16)));    /* LANPHYPC override released */
    CHECK(!(R32(0xF00) & (1u << 5)));   /* the semaphore released */

    printf("%s (%d delays)\n", fails ? "FAILED" : "PASS test_e1000e", delays);
    return fails ? 1 : 0;
}
