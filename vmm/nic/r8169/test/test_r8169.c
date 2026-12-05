/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * test_r8169.c — host test of nic/r8169/r8169.c over the register model (make r8169-test). The test plays the PD
 * «nic» of nic/nic_drv.h: bus mastering on right before start() (only with a link), stop() then drain() then bus
 * mastering off. Checked: identification and strict refusal, the rule «no DMA before a link on this port», the
 * rings (wraps, EOR, errors, a full ring), stop/drain (every buffer back, no DMA after stop), start again.
 * No seL4, no QEMU (QEMU has no RTL8168).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../r8169.h"
#include "../r8169_regs.h"
#include "r8169_model.h"

static int fails, checks;
#define CHECK(c, ...)                                                                                               \
    do {                                                                                                            \
        checks++;                                                                                                   \
        if (!(c)) {                                                                                                 \
            fails++;                                                                                                \
            printf("  FAIL %s:%d: %s — ", __FILE__, __LINE__, #c);                                                  \
            printf(__VA_ARGS__);                                                                                    \
            printf("\n");                                                                                           \
        }                                                                                                           \
    } while (0)

static const uint8_t MAC[6] = { 0x00, 0xe0, 0x4c, 0x68, 0x01, 0x02 };
#define RING_IO 0x7f00000000ull  /* above 4 GiB: both halves of the ring addresses matter */
#define DATA_IO 0x40000000ull    /* sDDF's buffers */
#define NBUF 1024
#define DATA_SIZE ((size_t)NBUF * R8169_BUF)

static model_t *m;
static r8169_t d;
static uint8_t *rings, *data;

static uint64_t io_of(uint32_t buf) { return DATA_IO + (uint64_t)buf * R8169_BUF; }
static uint8_t *va_of(uint64_t io) { return data + (io - DATA_IO); }

static int probe_with(bool promisc, uint64_t ring_size)
{
    r8169_ops_t ops;
    model_ops(m, &ops);
    model_rings(m, rings, RING_IO, ring_size);
    model_data(m, data, DATA_IO, DATA_SIZE);
    return r8169_probe(&d, &ops, rings, RING_IO, ring_size, promisc);
}

static void fresh(uint16_t xid, bool ocp)
{
    model_init(m, 0x10ec, 0x8168, xid, ocp, MAC);
    memset(rings, 0xa5, R8169_DMA_SIZE);
}

/* the PD: bus mastering only with a link, then start; off again if start refuses */
static int pd_start(void)
{
    uint32_t mbps;
    if (!r8169_link(&d, &mbps)) {
        return -1;
    }
    model_set_bme(m, true);
    if (r8169_start(&d) != 0) {
        model_set_bme(m, false);
        return -1;
    }
    return 0;
}

/* the PD: stop, every buffer back, bus mastering off. Returns how many came back. */
static uint32_t pd_stop(uint64_t *got, bool *got_tx, uint32_t max)
{
    r8169_stop(&d);
    uint32_t n = 0;
    uint64_t io;
    bool tx;
    while (r8169_drain(&d, &io, &tx) == 0) {
        if (n < max) {
            got[n] = io;
            got_tx[n] = tx;
        }
        n++;
    }
    model_set_bme(m, false);
    return n;
}

/* every write of the DMA kind: a ring address, bus mastering on, RX/TX on, a TX poll */
static bool is_dma(const model_ev_t *e)
{
    return (e->kind == EV_BME && e->val) ||
           (e->kind != EV_BME && (e->off == R_TX_DESC_LO || e->off == R_TX_DESC_HI || e->off == R_RX_DESC_LO ||
                                  e->off == R_RX_DESC_HI || e->off == R_TX_POLL)) ||
           (e->kind == EV_WR8 && e->off == R_CHIP_CMD && (e->val & (CMD_RX_EN | CMD_TX_EN)));
}
static int dma_writes(void)
{
    int n = 0;
    for (int i = 0; i < m->ev_n; i++) {
        n += is_dma(&m->ev[i]);
    }
    return n;
}
static bool is_ring(const model_ev_t *e) { return e->kind != EV_BME && (e->off == R_RX_DESC_LO || e->off == R_TX_DESC_LO); }
static bool is_bme(const model_ev_t *e) { return e->kind == EV_BME && e->val; }
static bool is_rxtx(const model_ev_t *e) { return e->kind == EV_WR8 && e->off == R_CHIP_CMD && (e->val & (CMD_RX_EN | CMD_TX_EN)); }
static int first_ev(bool (*pred)(const model_ev_t *), int from)
{
    for (int i = from; i < m->ev_n; i++) {
        if (pred(&m->ev[i])) {
            return i;
        }
    }
    return -1;
}

static bool has_log(const char *s)
{
    for (int i = 0; i < m->log_n; i++) {
        if (strstr(m->log[i], s)) {
            return true;
        }
    }
    return false;
}

static void frame(uint8_t *f, uint32_t len, uint32_t seed)
{
    for (uint32_t i = 0; i < len; i++) {
        f[i] = (uint8_t)(seed * 31 + i * 7);
    }
}

/* ---- 1. match and identification ----------------------------------------------------------------------------- */
static const struct {
    uint16_t xid;
    bool g;
    const char *name;
} driven[] = {
    { 0x480, false, "RTL8111F/8168F" },  { 0x481, false, "RTL8111F/8168F" },    { 0x488, false, "RTL8411" },
    { 0x48c, false, "RTL8411" },         { 0x4c0, true, "RTL8111G/8168G" },     { 0x4c1, true, "RTL8111G/8168G" },
    { 0x509, true, "RTL8111GU/8168GU" }, { 0x5c8, true, "RTL8411B" },           { 0x540, true, "RTL8111H/8168H" },
    { 0x541, true, "RTL8111H/8168H" },   { 0x500, true, "RTL8111EP/8168EP" },   { 0x501, true, "RTL8111EP/8168EP" },
    { 0x502, true, "RTL8111EP/8168EP" }, { 0x571, true, "RTL8111H/8168H" }, /* bits 4..5 vary within a family */
};

static void t_identify(void)
{
    printf("match and identify: the PCI IDs, the driven families, the PHY path of each\n");
    CHECK(r8169_match(0x10ec, 0x8168) && r8169_match(0x10ec, 0x8161), "8168/8161");
    const uint16_t not_mine[][2] = { { 0x10ec, 0x8136 }, { 0x10ec, 0x8125 }, { 0x10ec, 0x8169 }, { 0x8086, 0x10d3 },
                                     { 0x8086, 0x15b8 }, { 0x1af4, 0x1041 }, { 0xffff, 0xffff }, { 0x8168, 0x10ec } };
    for (size_t i = 0; i < sizeof not_mine / sizeof not_mine[0]; i++) {
        CHECK(!r8169_match(not_mine[i][0], not_mine[i][1]), "%04x:%04x matched", not_mine[i][0], not_mine[i][1]);
    }
    for (size_t i = 0; i < sizeof(driven) / sizeof(driven[0]); i++) {
        fresh(driven[i].xid, driven[i].g);
        int r = probe_with(true, R8169_DMA_SIZE);
        CHECK(r == 0, "XID %#x: %s", driven[i].xid, d.why);
        CHECK(d.fam_name && strcmp(d.fam_name, driven[i].name) == 0, "XID %#x: %s", driven[i].xid,
              d.fam_name ? d.fam_name : "-");
        CHECK(d.g_plus == driven[i].g, "XID %#x: G+ %d", driven[i].xid, d.g_plus);
        CHECK(memcmp(d.mac, MAC, 6) == 0, "XID %#x: MAC", driven[i].xid);
        CHECK(d.phyid1 == REALTEK_PHYID1 && d.phyid2 == 0xc800, "XID %#x: PHY %04x:%04x", driven[i].xid, d.phyid1,
              d.phyid2);
        CHECK(m->violations == 0 && dma_writes() == 0, "XID %#x: %s", driven[i].xid, m->violation);
        CHECK(has_log("no DMA until a link"), "XID %#x: the start line", driven[i].xid);
    }
    printf("  e.g.: %s\n", m->log[0]);
}

/* ---- 2. refusals: never any DMA ------------------------------------------------------------------------------- */
static void refused(const char *what, const char *expect)
{
    CHECK(!d.probed, "%s: probed", what);
    CHECK(!expect || strstr(d.why, expect), "%s: why '%s' lacks '%s'", what, d.why, expect);
    CHECK(has_log("refused") && has_log("no DMA"), "%s: the refusal is logged", what);
    m->link = true; /* even with a cable: never */
    uint32_t mbps;
    CHECK(r8169_link(&d, &mbps) == 0, "%s: a refused port has no link", what);
    CHECK(r8169_start(&d) == -1, "%s: start", what);
    CHECK(r8169_rx_give(&d, io_of(0)) == -1 && r8169_tx_put(&d, io_of(1), 100) == -1, "%s: buffers taken", what);
    CHECK(dma_writes() == 0 && m->violations == 0, "%s: %d DMA writes, %s", what, dma_writes(), m->violation);
    for (size_t i = 0; i < R8169_DMA_SIZE; i += 512) {
        if (rings[i] != 0xa5) {
            CHECK(0, "%s: the ring memory written at %#zx", what, i);
            break;
        }
    }
}

static void t_refuse(void)
{
    printf("refuse: versions not driven, E-VL, broken registers, PHY, MAC, ring memory\n");
    const uint16_t bad[] = { 0x2c8, 0x2c9, 0x609, 0x641, 0x54a, 0x2c1, 0x2c0, 0x281, 0x28a, 0x3c0, 0x380, 0x300,
                             0x123, 0x7ff, 0x000, 0x24a };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char what[32];
        snprintf(what, sizeof what, "XID %#x", bad[i]);
        fresh(bad[i], true);
        probe_with(true, R8169_DMA_SIZE);
        refused(what, (bad[i] & 0x7c8) == 0x2c8 ? "E-VL" : "hardware version not driven");
    }
    fresh(0x609, true);
    probe_with(true, R8169_DMA_SIZE);
    refused("8125", "RTL8125A");
    printf("  e.g.: %s\n", m->log[m->log_n - 1]);
    fresh(0x2c8, false);
    probe_with(true, R8169_DMA_SIZE);
    refused("E-VL", "E-VL");

    fresh(0x541, true);
    m->all_ones = true;
    probe_with(true, R8169_DMA_SIZE);
    refused("all ones", "all ones");
    CHECK(m->mmio_writes == 0, "all ones: %d writes into an empty window", m->mmio_writes);

    fresh(0x541, true);
    m->reset_stuck = true;
    probe_with(true, R8169_DMA_SIZE);
    refused("reset stuck", "reset");

    fresh(0x541, false); /* an 8168H whose PHY does not answer on OCP */
    probe_with(true, R8169_DMA_SIZE);
    refused("8168H, no OCP PHY", "PHY");
    fresh(0x480, true); /* an 8168F whose PHY does not answer on PHYAR */
    probe_with(true, R8169_DMA_SIZE);
    refused("8168F, no PHYAR PHY", "PHY");
    fresh(0x541, true);
    m->phy[MII_PHYID1] = 0x0141; /* another vendor's PHY */
    probe_with(true, R8169_DMA_SIZE);
    refused("foreign PHY", "PHYID1");

    const uint8_t bad_macs[][6] = { { 0, 0, 0, 0, 0, 0 }, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, { 0x01, 0, 0x5e, 0, 0, 1 } };
    for (int i = 0; i < 3; i++) {
        fresh(0x541, true);
        memcpy(m->regs + R_IDR0, bad_macs[i], 6);
        probe_with(true, R8169_DMA_SIZE);
        refused("bad MAC", "station address");
    }
    fresh(0x541, true);
    probe_with(true, R8169_DMA_SIZE - 16);
    refused("small ring memory", "DMA memory");
}

/* ---- 3. the rule: no DMA before a link on this port ------------------------------------------------------------ */
static void t_dma_after_link(void)
{
    printf("DMA rule: firmware left RX/TX on; no cable for 10000 ticks; start() asked anyway; then a cable\n");
    fresh(0x541, true);
    m->regs[R_CHIP_CMD] = CMD_RX_EN | CMD_TX_EN; /* UEFI's network stack left the NIC running */
    m->regs[R_RX_CONFIG] = RXCFG_ACCEPT_BCAST | RXCFG_ACCEPT_MY_PHYS;
    m->regs[R_MISC + 2] |= (uint8_t)(MISC_RXDV_GATED >> 16);
    m->regs[R_MCU] = MCU_NOW_IS_OOB;
    CHECK(probe_with(true, R8169_DMA_SIZE) == 0, "%s", d.why);
    CHECK(!(m->regs[R_CHIP_CMD] & (CMD_RX_EN | CMD_TX_EN)), "RX/TX left on: %#x", m->regs[R_CHIP_CMD]);
    CHECK(!(model_rd32(m, R_RX_CONFIG) & RXCFG_ACCEPT_MASK), "the receive filter left open");
    CHECK(!(m->regs[R_MCU] & MCU_NOW_IS_OOB), "the management firmware still owns the MAC");
    int writes0 = m->ev_n;
    uint8_t f[1514];
    frame(f, 100, 1);
    uint32_t mbps = 7;
    for (int t = 0; t < 10000; t++) {
        CHECK(r8169_link(&d, &mbps) == 0 && mbps == 0, "link without a cable");
        if (t % 100 == 0) {
            model_wire_rx(m, f, 100, false);
            CHECK(r8169_rx_give(&d, io_of(t / 100)) == -1, "a buffer taken before start");
            CHECK(r8169_tx_put(&d, io_of(t / 100), 100) == -1, "a frame taken before start");
        }
    }
    CHECK(r8169_start(&d) == -1 && strstr(d.why, "without a link"), "start without a link: %s", d.why);
    CHECK(m->ev_n == writes0, "%d register writes while waiting (polling only reads)", m->ev_n - writes0);
    CHECK(dma_writes() == 0 && m->violations == 0, "%d DMA writes without a link: %s", dma_writes(), m->violation);
    CHECK(m->rx_not_receiving == 100, "rx without a link: %u not received", m->rx_not_receiving);
    for (size_t i = 0; i < R8169_DMA_SIZE; i++) {
        if (rings[i] != 0xa5) {
            CHECK(0, "the ring memory written at %#zx before the link", i);
            break;
        }
    }

    m->link = true;
    CHECK(r8169_link(&d, &mbps) == 1 && mbps == 1000, "link %u", mbps);
    CHECK(pd_start() == 0, "start with a link");
    CHECK(m->violations == 0, "arming: %s", m->violation);
    int ring = first_ev(is_ring, 0), bme = first_ev(is_bme, 0), rxtx = first_ev(is_rxtx, 0);
    CHECK(ring >= 0 && bme >= 0 && rxtx > ring && rxtx > bme, "order: rings %d, bus master %d, RX/TX %d", ring, bme,
          rxtx);
    CHECK(m->ev[ring].link && m->ev[bme].link && m->ev[rxtx].link, "all with the link");
    uint64_t rx = (uint64_t)model_rd32(m, R_RX_DESC_HI) << 32 | model_rd32(m, R_RX_DESC_LO);
    uint64_t tx = (uint64_t)model_rd32(m, R_TX_DESC_HI) << 32 | model_rd32(m, R_TX_DESC_LO);
    CHECK(rx == RING_IO && tx == RING_IO + R8169_RING_BYTES, "rings at %#llx/%#llx", (unsigned long long)rx,
          (unsigned long long)tx);
    CHECK(!(model_rd32(m, R_MISC) & MISC_RXDV_GATED), "8168H: the RXDV gate still closed");
    CHECK(model_rd32(m, R_RX_CONFIG) & RXCFG_ACCEPT_ALL_PHYS, "promiscuous asked");
    /* the rings as armed: no descriptor the NIC's until buffers come, EOR on the last of each */
    bool ok = true;
    for (uint32_t i = 0; i < R8169_RX_N; i++) {
        uint32_t o1;
        memcpy(&o1, rings + 16 * i, 4);
        ok = ok && !(o1 & DESC_OWN) && (bool)(o1 & DESC_EOR) == (i == R8169_RX_N - 1);
        memcpy(&o1, rings + R8169_RING_BYTES + 16 * i, 4);
        ok = ok && !(o1 & DESC_OWN) && (bool)(o1 & DESC_EOR) == (i == R8169_TX_N - 1);
    }
    CHECK(ok, "the rings as armed");
    CHECK(!model_wire_rx(m, f, 100, false) && m->rx_no_desc == 1, "a frame with no buffer given: dropped by the NIC");
    uint64_t got[4];
    bool got_tx[4];
    CHECK(pd_stop(got, got_tx, 4) == 0, "nothing held");
}

/* ---- 4. frames ------------------------------------------------------------------------------------------------- */
static void t_frames(void)
{
    printf("frames: RX and TX over several ring wraps, errors, the ring full both ways\n");
    fresh(0x4c0, true);
    probe_with(true, R8169_DMA_SIZE);
    m->link = true;
    CHECK(pd_start() == 0, "start");
    uint32_t next_buf = 0;
    for (uint32_t i = 0; i < R8169_RX_N; i++) {
        CHECK(r8169_rx_give(&d, io_of(next_buf++ % 512)) == 0, "give %u", i);
    }
    CHECK(r8169_rx_give(&d, io_of(600)) == -1, "a 257th buffer");
    uint8_t f[1514];
    uint32_t taken = 0, bad = 0;
    for (uint32_t k = 0; k < 1000; k++) {
        uint32_t len = 60 + (k * 97) % (1514 - 60 + 1);
        frame(f, len, k);
        bool err = k % 50 == 49;
        CHECK(model_wire_rx(m, f, len, err), "rx %u: no descriptor", k);
        uint64_t io;
        uint32_t n;
        while (r8169_rx_take(&d, &io, &n) == 0) {
            uint32_t kk = taken++;
            uint32_t want = kk % 50 == 49 ? 0 : 60 + (kk * 97) % (1514 - 60 + 1);
            frame(f, want, kk);
            CHECK(n == want && (n == 0 || memcmp(va_of(io), f, n) == 0), "rx frame %u: len %u want %u", kk, n, want);
            bad += n == 0;
            CHECK(r8169_rx_give(&d, io) == 0, "give back");
        }
    }
    CHECK(taken == 1000 && bad == 20 && d.rx_errors == 20, "rx: %u taken, %u errors", taken, bad);

    /* the PD does not give back: after 256 frames the NIC has nowhere to put the next */
    for (uint32_t k = 0; k < R8169_RX_N; k++) {
        frame(f, 200, k);
        CHECK(model_wire_rx(m, f, 200, false), "fill %u", k);
    }
    CHECK(!model_wire_rx(m, f, 200, false), "the 257th has no descriptor");
    uint64_t io;
    uint32_t n;
    for (uint32_t k = 0; k < R8169_RX_N; k++) {
        CHECK(r8169_rx_take(&d, &io, &n) == 0 && n == 200, "take %u", k);
        r8169_rx_give(&d, io);
    }
    CHECK(model_wire_rx(m, f, 200, false), "after the PD gave back");
    r8169_rx_take(&d, &io, &n);
    r8169_rx_give(&d, io);
    CHECK(r8169_rx_give(&d, io_of(700) + 4) == -1, "an unaligned buffer");

    /* TX: 1000 frames from buffers 512.., several wraps, done in order */
    uint32_t sent_done = 0;
    for (uint32_t k = 0; k < 1000; k++) {
        uint32_t len = 14 + (k * 131) % (1514 - 14 + 1);
        uint64_t b = io_of(512 + k % 256);
        frame(va_of(b), len, 5000 + k);
        CHECK(r8169_tx_put(&d, b, len) == 0, "tx %u", k);
        while (r8169_tx_done(&d, &io) == 0) {
            CHECK(io == io_of(512 + sent_done % 256), "tx done %u: io", sent_done);
            sent_done++;
        }
    }
    CHECK(m->tx_n == 1000 && sent_done == 1000, "sent %u, done %u", m->tx_n, sent_done);
    for (uint32_t k = 0; k < MODEL_TX_MAX; k++) { /* the model keeps the first MODEL_TX_MAX */
        uint32_t len = 14 + (k * 131) % (1514 - 14 + 1);
        frame(f, len, 5000 + k);
        CHECK(m->tx_len[k] == len && memcmp(m->tx_frame[k], f, len) == 0, "tx frame %u: %u want %u", k, m->tx_len[k],
              len);
    }
    CHECK(r8169_tx_put(&d, io_of(600), 1515) == -1 && r8169_tx_put(&d, io_of(600), 13) == -1, "bad lengths");

    /* the NIC holds TX: 256 queued, the 257th refused; then all done */
    m->tx_hold = true;
    int ok = 0;
    for (int k = 0; k < R8169_TX_N + 3; k++) {
        ok += r8169_tx_put(&d, io_of(512 + k % 256), 100) == 0;
    }
    CHECK(ok == R8169_TX_N, "full ring: %d queued", ok);
    CHECK(r8169_tx_done(&d, &io) == -1, "done while the NIC holds them");
    model_tx_release(m);
    int done = 0;
    while (r8169_tx_done(&d, &io) == 0) {
        done++;
    }
    CHECK(done == R8169_TX_N, "done %d", done);
    CHECK(m->violations == 0, "%s", m->violation);
}

/* ---- 5. stop and drain; start again; link loss ------------------------------------------------------------------ */
static void t_stop(void)
{
    printf("stop/drain: every buffer back once, no DMA after stop, start again; a stuck FIFO\n");
    fresh(0x541, true);
    probe_with(true, R8169_DMA_SIZE);
    m->link = true;
    pd_start();
    for (uint32_t i = 0; i < 100; i++) {
        r8169_rx_give(&d, io_of(i));
    }
    uint8_t f[200];
    frame(f, 200, 9);
    for (int k = 0; k < 30; k++) {
        model_wire_rx(m, f, 200, false); /* 30 received, not yet taken */
    }
    m->tx_hold = true;
    for (uint32_t i = 0; i < 40; i++) {
        r8169_tx_put(&d, io_of(512 + i), 100);
    }
    /* the link goes: the PD stops the port */
    m->link = false;
    uint64_t got[256];
    bool got_tx[256];
    r8169_stop(&d);
    CHECK(!(m->regs[R_CHIP_CMD] & (CMD_RX_EN | CMD_TX_EN)), "RX/TX on after stop");
    CHECK(model_rd32(m, R_MISC) & MISC_RXDV_GATED, "the RXDV gate open after stop");
    m->link = true; /* even if the cable came back at once and bus mastering is still on: nothing */
    CHECK(!model_wire_rx(m, f, 200, false), "a frame received after stop");
    model_tx_release(m);
    CHECK(m->tx_n == 0, "%u frames sent after stop", m->tx_n);
    m->link = false;
    uint32_t n = 0;
    uint64_t io;
    bool tx;
    while (r8169_drain(&d, &io, &tx) == 0 && n < 256) {
        got[n] = io;
        got_tx[n++] = tx;
    }
    model_set_bme(m, false);
    CHECK(n == 140, "drained %u, want 100 RX + 40 TX", n);
    bool each_once = true;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t want = i < 100 ? io_of(i) : io_of(512 + i - 100);
        each_once = each_once && got[i] == want && got_tx[i] == (i >= 100);
    }
    CHECK(each_once, "every buffer back once, RX then TX");
    CHECK(r8169_drain(&d, &io, &tx) == -1 && r8169_rx_take(&d, &io, &(uint32_t){ 0 }) == -1 &&
              r8169_tx_done(&d, &io) == -1, "nothing left");
    CHECK(r8169_rx_give(&d, io_of(1)) == -1 && r8169_tx_put(&d, io_of(1), 60) == -1, "buffers taken while stopped");

    /* the cable is back: start again, frames flow */
    int ev0 = m->ev_n;
    m->link = true;
    CHECK(pd_start() == 0 && d.starts == 2, "start again");
    CHECK(first_ev(is_ring, ev0) >= 0, "the rings programmed again");
    r8169_rx_give(&d, io_of(3));
    CHECK(model_wire_rx(m, f, 200, false), "rx after the restart");
    uint32_t len;
    CHECK(r8169_rx_take(&d, &io, &len) == 0 && io == io_of(3) && len == 200, "take after the restart");
    CHECK(r8169_tx_put(&d, io_of(600), 60) == 0 && m->tx_n == 1, "tx after the restart");
    CHECK(m->violations == 0, "%s", m->violation);

    /* the FIFOs never say empty: stop waits its 100 ms, notes it, resets anyway */
    m->fifo_stuck = true;
    pd_stop(got, got_tx, 256);
    CHECK(d.stop_slow == 1 && !(m->regs[R_CHIP_CMD] & (CMD_RX_EN | CMD_TX_EN)), "stuck FIFO: %u", d.stop_slow);
    m->fifo_stuck = false;

    /* a reset that never finishes on stop: logged, the PD's bus mastering off is what stops the NIC then */
    pd_start();
    m->reset_stuck = true;
    pd_stop(got, got_tx, 256);
    CHECK(has_log("stop: the soft reset does not finish"), "the stuck reset is logged");
    CHECK(!(m->regs[R_CHIP_CMD] & (CMD_RX_EN | CMD_TX_EN)), "stuck reset: RX/TX still on after stop");
    CHECK(!model_bme(m) && m->violations == 0, "%s", m->violation);
}

/* ---- 6. 8168F: PHYAR, no RXDV gate, the PHY powered up; promiscuous off ---------------------------------------- */
static void t_8168f(void)
{
    printf("8168F: the PHY through PHYAR, powered up by probe; MISC left alone; promiscuous off\n");
    fresh(0x480, false);
    m->phy[MII_BMCR] = BMCR_PDOWN; /* the firmware left the PHY powered down */
    m->regs[R_MISC + 2] |= (uint8_t)(MISC_RXDV_GATED >> 16);
    CHECK(probe_with(false, R8169_DMA_SIZE) == 0, "%s", d.why);
    CHECK((m->phy[MII_BMCR] & (BMCR_PDOWN | BMCR_ANENABLE)) == BMCR_ANENABLE, "BMCR %#x", m->phy[MII_BMCR]);
    m->link = true;
    m->speed_bits = PHYST_100;
    uint32_t mbps;
    CHECK(r8169_link(&d, &mbps) == 1 && mbps == 100, "100 Mb/s");
    CHECK(pd_start() == 0, "start");
    CHECK(!(model_rd32(m, R_RX_CONFIG) & RXCFG_ACCEPT_ALL_PHYS), "promiscuous not asked");
    CHECK(model_rd32(m, R_MISC) & MISC_RXDV_GATED, "8168F: MISC touched");
    r8169_rx_give(&d, io_of(0));
    uint8_t f[64];
    frame(f, 64, 3);
    CHECK(model_wire_rx(m, f, 64, false), "rx");
    r8169_irq(&d);
    CHECK(m->violations == 0, "%s", m->violation);
}

int main(void)
{
    m = calloc(1, sizeof(*m));
    rings = aligned_alloc(4096, R8169_DMA_SIZE);
    data = aligned_alloc(4096, DATA_SIZE);
    if (!m || !rings || !data) {
        return 2;
    }
    t_identify();
    t_refuse();
    t_dma_after_link();
    t_frames();
    t_stop();
    t_8168f();
    printf("r8169 test: %d checks, %s\n", checks, fails ? "FAIL" : "PASS");
    free(data);
    free(rings);
    free(m);
    return fails != 0;
}
