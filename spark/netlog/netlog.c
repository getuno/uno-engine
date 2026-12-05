/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog PD: console over UDP and remote machine reset for an x86
 * server. Driver (igb.c) + ARP/IPv4/UDP and the authenticated pull protocol
 * (proto.c) + the glue to the console owner's log ring (logring.h).
 *
 * The PD never returns from init(): it polls the NIC and then gives up the rest of its MCS budget
 * with seL4_Yield(), which makes it runnable again at the next period (system description:
 * priority 254, budget 250 us, period 1 ms). So it needs no interrupt and no timer driver, keeps
 * answering while lower-priority PDs busy-wait or hang, and a packet flood from the Internet can
 * take at most budget/period of one core.
 *
 * What it can touch (and nothing else): 128 KiB of the NIC's registers, the NIC function's own PCI
 * configuration page, its DMA window (the only memory the NIC can reach, through VT-d), the
 * console ring read-only, its diagnostics page, the TSC frequency, I/O port 0xcf9 (machine reset; or the
 * 8042's 0x64 with reset=kbd, where the PCI configuration ports of an NVMe driver cover 0xcf9).
 *
 * Who resets the machine: the reset ports have one owner per image. Where the batch's watchdog PD is
 * present (cells/manager/b1wdog.c) it is the owner: netlog then has no port, forwards the client's
 * RESET through the nl_reset page, and its dead-man timer is off. Otherwise netlog is the owner. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>
#include "x86hw.h" /* cells/manager: TSC, RDRAND boot id, reset through port 0xcf9 (ioport id 1) */
#include "fmt.h"
#include "igb.h"
#include "iommu_status.h"
#include "linkstat.h"
#include "logring.h"
#include "pktring.h"
#include "proto.h"
#include "netlog_cfg.h" /* generated per build by netcfg.py: addresses, key, options */
#ifndef NL_CFG_FETCH_DNS_PORT
#define NL_CFG_FETCH_DNS_PORT 0 /* 53; only a TESTS ONLY build (netcfg.py fetch_dev_shift) defines it */
#endif

/* set by the Microkit tool (setvar_vaddr in the system description, netcfg.py) */
uintptr_t nl_regs_base = 1, nl_ecam_base = 1, nl_dma_base = 1, nl_ring_base = 1, nl_diag_base = 1;
uintptr_t nl_tsc_base = 1, nl_msix_base = 1, nl_reset_base = 1;
uintptr_t nl_fwd_rx_base = 1, nl_fwd_tx_base = 1; /* phase 2: the packet rings shared with the broker PD */
uintptr_t nl_pub_rx_base = 1, nl_pub_tx_base = 1; /* docs/EDGE_SEL4.md: the packet rings shared with the edge PD */
uintptr_t nl_fetch_rx_base = 1, nl_fetch_tx_base = 1; /* docs/FETCH_NODE.md: the packet rings shared with the fetch PD */
uintptr_t nl_iommu_base = 1; /* the capDL initialiser's record: does the kernel run with an IOMMU (iommu_status.h) */

#define NL_IRQ_CH 1          /* <irq id="1" ...> of the MSI-X self-test */
#define NL_INPUT_CAP 1       /* the PD's endpoint with its notification bound (libmicrokit src/main.c: INPUT_CAP) */
#define POLL_BURST 32        /* frames handled per wake-up */
#define LINK_POLL_MS 50
#define OWNER_RESET_GRACE_MS 3000 /* let a connected client read the tail before an owner-requested reset */
#define NL_BROKER_CH 2       /* phase 2: our end of the channel to the broker PD (netcfg.py) */
#define FWD_TICK_MS 10       /* the broker is woken at least this often: it has no timer of its own */
#define NL_EDGE_CH 3         /* our end of the channel to the edge PD (netcfg.py NETLOG_EDGE_CH) */
#define NL_FETCH_CH 4        /* our end of the channel to the fetch PD (netcfg.py NETLOG_FETCH_CH) */

static struct igb dev;
static struct nl_state st;
static uint8_t rxbuf[IGB_BUF], txbuf[NL_FRAME_MAX + 6];
static uint64_t tsc0, tsc_hz;
#if NL_CFG_FWD_PORT
/* Phase 2: TCP segments for the link port go to the broker PD as IPv4 packets, the
 * broker's packets go out after nl_fwd_tx() has checked them. Nothing else of the NIC is the broker's. */
static struct pkr_end fwd_rx, fwd_tx;
static uint64_t fwd_rx_full;
#endif
#if NL_CFG_PUB_PORT
/* docs/EDGE_SEL4.md: TCP segments for the public port (HTTPS), from anyone, go to the edge PD; its packets go
 * out after nl_pub_tx() has checked them (TCP from our address and that port only). */
static struct pkr_end pub_rx, pub_tx;
static uint64_t pub_rx_full;
#endif
#if NL_CFG_FETCH
/* docs/FETCH_NODE.md: the apps' outgoing fetch. Answers to its ports go to the fetch PD; its packets go out
 * after nl_fetch_tx() has checked them (TCP to the allowed ports of public addresses, DNS to the resolvers). */
static struct pkr_end fetch_rx, fetch_tx;
static uint64_t fetch_rx_full;
#endif
#if NL_CFG_FWD_PORT || NL_CFG_PUB_PORT || NL_CFG_FETCH
static uint8_t pktbuf[PKR_MAX_PKT];
#endif
/* Link diagnostics (linkstat.h): our counters in nl_diag's header page, read by the console owner; its
 * epoch word in nl_ring's header page tells us when to reset the window maxima. */
static volatile uint64_t *ls;
static uint64_t ls_epoch_seen, ls_t_prev;

void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n) { uint8_t *a = d; while (n--) *a++ = (uint8_t)c; return d; }
int memcmp(const void *x, const void *y, size_t n)
{
    const uint8_t *a = x, *b = y;
    for (; n--; a++, b++) if (*a != *b) return *a < *b ? -1 : 1;
    return 0;
}

static uint64_t uptime_ms(void) { return (hw_rdtsc() - tsc0) / (tsc_hz / 1000); }
static uint64_t now_us(void) { return (hw_rdtsc() - tsc0) / (tsc_hz / 1000000); }
#if NL_CFG_FWD_PORT || NL_CFG_PUB_PORT || NL_CFG_FETCH
/* the clock shared with the broker and the edge (linkstat.h): absolute TSC microseconds, low 32 bits */
static uint32_t stamp32(void) { return (uint32_t)ls_us(hw_rdtsc(), tsc_hz); }
#endif

/* A new epoch from the console owner (it has just read the counters): the window maxima start again. */
static void ls_window(bool dev_ok)
{
    uint64_t ep = *(volatile uint64_t *)(nl_ring_base + LS_EPOCH_OFF);
    if (ep == ls_epoch_seen) return;
    ls_epoch_seen = ep;
    ls[NL_GAP_MAX] = ls[NL_ITER_MAX] = ls[NL_RX_BURST_MAX] = ls[NL_TX_WAIT_MAX] = 0;
    ls[NL_TX_ROOM_MIN] = IGB_NDESC;
    if (dev_ok) { /* the NIC's clear-on-read counters: nobody else reads them once a client is connected */
        igb_stats(&dev);
        ls[NL_HW_MISSED] = dev.hw_missed;
        ls[NL_HW_NOBUF] = dev.hw_rx_no_buf;
    }
    ls[NL_EPOCH] = ep;
}
/* Long waits sleep (a yield lasts until our next period, <= 1 ms), short ones spin. */
static void delay_us(uint64_t us)
{
    for (uint64_t end = now_us() + us, now; (now = now_us()) < end;) {
        if (end - now >= 1000) seL4_Yield();
    }
}

static void diag(const char *line)
{
    size_t n = 0;
    while (line[n]) n++;
    nl_diag_write(nl_diag_base, line, n);
    nl_diag_write(nl_diag_base, "\n", 1);
}
static void diag_l(struct nl_line *l) { ln_c(l, 0); l->s[sizeof l->s - 1] = 0; diag(l->s); l->n = 0; }

static size_t log_read(void *ctx, uint64_t *off, uint8_t *dst, size_t max, uint64_t *start, uint64_t *end)
{
    (void)ctx;
    return nl_ring_read(nl_ring_base, off, dst, max, start, end);
}

static void machine_reset(const char *why, bool dev_ok)
{
    struct nl_line l = { .n = 0 };
    ln_s(&l, "netlog: resetting the machine ("); ln_s(&l, why); ln_c(&l, ')');
    diag_l(&l);
    for (uint64_t end = now_us() + 100000; dev_ok && now_us() < end && !igb_tx_idle(&dev);) delay_us(200); /* the last reply leaves first */
#if NL_CFG_RESET_OWNER
#if NL_CFG_RESET_KBD
    /* reset=kbd: the PCI configuration ports (and with them 0xcf9) belong to another PD in this image */
    hw_reset_kbd(tsc_hz);
    diag("netlog: reset through the i8042 (port 0x64) had NO effect");
#else
    hw_reset_cf9(tsc_hz);
    diag("netlog: reset through port 0xcf9 had NO effect");
#endif
#else
    /* the reset ports belong to the watchdog PD in this image: ask it (it looks every 250 ms) */
    nl_reset_ask(nl_reset_base);
    delay_us(2000000);
    diag("netlog: the watchdog PD did NOT reset the machine");
#endif
}

static void status_line(bool link, unsigned speed, bool fd)
{
    struct nl_line l = { .n = 0 };
    igb_stats(&dev);
    uint64_t t = uptime_ms();
    ln_s(&l, "netlog: +"); ln_u(&l, t / 1000); ln_c(&l, '.'); ln_u(&l, t % 1000 / 100); ln_s(&l, " s link ");
    if (link) { ln_s(&l, "up "); ln_u(&l, speed); ln_s(&l, fd ? " Mb/s full" : " Mb/s HALF"); } else ln_s(&l, "DOWN");
    ln_s(&l, ", rx "); ln_u(&l, dev.rx_ok);
    ln_s(&l, " (arp-for-us "); ln_u(&l, st.st.rx_arp_me);
    ln_s(&l, ", udp "); ln_u(&l, st.st.rx_udp_port);
    ln_s(&l, ", auth ok "); ln_u(&l, st.st.rx_auth_ok);
    ln_s(&l, " bad "); ln_u(&l, st.st.rx_auth_bad);
    ln_s(&l, "), tx "); ln_u(&l, dev.tx_ok);
    ln_s(&l, ", gateway ");
    if (st.gw.state == 2 && !st.cfg.gw_mac_pinned) ln_mac(&l, st.gw.mac);
    else if (st.gw.state == 2) ln_s(&l, st.gw.t_seen_ms ? "answers (pinned MAC)" : "pinned MAC, NO ARP reply yet");
    else ln_s(&l, "NO ARP reply");
    if (st.st.gw_mac_mismatch) { ln_s(&l, ", OTHER MAC claims gateway x"); ln_u(&l, st.st.gw_mac_mismatch); }
#if NL_CFG_FWD_PORT
    ln_s(&l, ", tcp in "); ln_u(&l, st.st.fwd_rx); ln_s(&l, " out "); ln_u(&l, st.st.fwd_tx);
    if (st.st.fwd_tx_bad || fwd_rx_full || fwd_rx.peer_bad || fwd_tx.peer_bad) {
        ln_s(&l, " (refused "); ln_u(&l, st.st.fwd_tx_bad); ln_s(&l, ", ring full "); ln_u(&l, fwd_rx_full);
        ln_s(&l, ", ring errors "); ln_u(&l, fwd_rx.peer_bad + fwd_tx.peer_bad); ln_c(&l, ')');
    }
#endif
#if NL_CFG_PUB_PORT
    ln_s(&l, ", public in "); ln_u(&l, st.st.pub_rx); ln_s(&l, " out "); ln_u(&l, st.st.pub_tx);
    if (st.st.pub_tx_bad || pub_rx_full || pub_rx.peer_bad || pub_tx.peer_bad) {
        ln_s(&l, " (refused "); ln_u(&l, st.st.pub_tx_bad); ln_s(&l, ", ring full "); ln_u(&l, pub_rx_full);
        ln_s(&l, ", ring errors "); ln_u(&l, pub_rx.peer_bad + pub_tx.peer_bad); ln_c(&l, ')');
    }
#endif
#if NL_CFG_FETCH
    ln_s(&l, ", fetch in "); ln_u(&l, st.st.fetch_rx); ln_s(&l, " out "); ln_u(&l, st.st.fetch_tx);
    if (st.st.fetch_tx_bad || fetch_rx_full || fetch_rx.peer_bad || fetch_tx.peer_bad) {
        ln_s(&l, " (refused "); ln_u(&l, st.st.fetch_tx_bad); ln_s(&l, ", ring full "); ln_u(&l, fetch_rx_full);
        ln_s(&l, ", ring errors "); ln_u(&l, fetch_rx.peer_bad + fetch_tx.peer_bad); ln_c(&l, ')');
    }
    if (NL_CFG_FETCH_NTIME) {
        ln_s(&l, ", time out "); ln_u(&l, st.st.fetch_time_tx); ln_s(&l, " in "); ln_u(&l, st.st.fetch_time_rx);
        ln_s(&l, " dropped "); ln_u(&l, st.st.fetch_time_drop);
    }
#endif
    if (dev.hw_missed || dev.hw_crc_err || dev.rx_bad) {
        ln_s(&l, ", errors: missed "); ln_u(&l, dev.hw_missed); ln_s(&l, " crc "); ln_u(&l, dev.hw_crc_err);
        ln_s(&l, " bad "); ln_u(&l, dev.rx_bad);
    }
    diag_l(&l);
}

/* Is the kernel's IOMMU on (iommu_status.h)? Says what it found either way. */
static bool nl_iommu_gate(void)
{
    struct nl_line l = { .n = 0 };
    struct iommu_status s = iommu_status_read(nl_iommu_base);
    if (iommu_status_on(&s)) {
        ln_s(&l, "netlog: IOMMU on: "); ln_u(&l, s.levels); ln_s(&l, "-level VT-d tables, ");
        ln_u(&l, s.spaces); ln_s(&l, " device address space(s) set up before start");
        diag_l(&l);
        return true;
    }
    diag("netlog: IOMMU IS OFF: the kernel runs without VT-d (it found no DMAR table it can use, or disable_iommu)");
    ln_s(&l, "netlog: nothing confines the DMA of NIC " NL_CFG_PCI " (boot record: ");
    if (!s.record) ln_s(&l, "missing");
    else { ln_u(&l, s.levels); ln_s(&l, " table levels, "); ln_u(&l, s.spaces); ln_s(&l, " address space(s)"); }
    ln_s(&l, "); why: see a debug-kernel image's log");
    diag_l(&l);
    return false;
}

void init(void)
{
    struct nl_line l = { .n = 0 };
    static const uint8_t ip[4] = NL_CFG_IP, gw[4] = NL_CFG_GW, key[32] = NL_CFG_KEY;
    tsc0 = hw_rdtsc();
    tsc_hz = (uint64_t)*(volatile uint32_t *)(nl_tsc_base + 16) * 1000000ull; /* bootinfo: TSC MHz */
    nl_diag_init(nl_diag_base);
    ls = (volatile uint64_t *)(nl_diag_base + LS_STAT_OFF);
    ls_init(ls, NL_STAT_N);
    ls[NL_TX_ROOM_MIN] = IGB_NDESC;
    ls[NL_MAGIC] = LS_MAGIC;
    if (tsc_hz == 0) {
        tsc_hz = 1000000000ull; /* never seen; without a clock every timeout below would be 0 */
        diag("netlog: the kernel reported no TSC frequency, assuming 1 GHz (timeouts are off)");
    }
    ln_s(&l, "netlog: "); ln_ip(&l, ip); ln_c(&l, '/'); ln_u(&l, NL_CFG_PREFIX);
    ln_s(&l, " gw "); ln_ip(&l, gw); ln_s(&l, " udp "); ln_u(&l, NL_CFG_PORT);
    ln_s(&l, ", NIC " NL_CFG_PCI);
    if (NL_CFG_RESET_OWNER) { ln_s(&l, ", dead-man "); ln_u(&l, NL_CFG_DEADMAN_S); ln_s(&l, NL_CFG_RESET_KBD ? " s, reset through the i8042" : " s"); }
    else ln_s(&l, ", reset through the watchdog PD");
    diag_l(&l);
#if NL_CFG_FWD_PORT
    {
        static const uint8_t peer[4] = NL_CFG_PEER;
        pkr_end_init(&fwd_rx, nl_fwd_rx_base);
        pkr_end_init(&fwd_tx, nl_fwd_tx_base);
        ln_s(&l, "netlog: tcp "); ln_u(&l, NL_CFG_FWD_PORT); ln_s(&l, " is passed to the broker PD");
        if (NL_CFG_PEER_PINNED) { ln_s(&l, ", only from "); ln_ip(&l, peer); }
        else ln_s(&l, ", from any address");
        diag_l(&l);
    }
#endif
#if NL_CFG_PUB_PORT
    pkr_end_init(&pub_rx, nl_pub_rx_base);
    pkr_end_init(&pub_tx, nl_pub_tx_base);
    ln_s(&l, "netlog: tcp "); ln_u(&l, NL_CFG_PUB_PORT);
#if NL_CFG_PUB_HTTP_PORT
    ln_s(&l, " and "); ln_u(&l, NL_CFG_PUB_HTTP_PORT);
#endif
    ln_s(&l, " is passed to the edge PD, from any address");
    diag_l(&l);
#endif
#if NL_CFG_FETCH
    pkr_end_init(&fetch_rx, nl_fetch_rx_base);
    pkr_end_init(&fetch_tx, nl_fetch_tx_base);
    ln_s(&l, "netlog: the fetch PD may use tcp "); ln_u(&l, NL_FETCH_LO); ln_s(&l, "..65535 to public addresses and dns");
    if (NL_CFG_FETCH_NTIME) { ln_s(&l, ", udp to "); ln_u(&l, NL_CFG_FETCH_NTIME); ln_s(&l, " pinned time servers"); }
    if (NL_CFG_FETCH_NDEV) ln_s(&l, " - and TEST exceptions to private addresses (a test build)");
    diag_l(&l);
#endif

    dev.regs = (volatile uint8_t *)nl_regs_base;
    dev.cfg = (volatile uint8_t *)nl_ecam_base;
    dev.dma = (uint8_t *)nl_dma_base;
    dev.dma_iova = NL_CFG_IOVA;
    dev.bar0_phys = NL_CFG_BAR0;
    dev.delay_us = delay_us;
    dev.now_us = now_us;
    dev.log = diag;
    dev.dma_fault_test = NL_CFG_SELFTEST_DMA_FAULT;
    /* No IOMMU, no NIC: without VT-d the card's DMA goes to physical addresses (ours are IOVAs: it would
     * read and write other people's memory). Not one register of the card is touched then. */
    bool iommu_on = nl_iommu_gate();
    int err = iommu_on ? igb_init(&dev) : IGB_OK;
    bool dev_ok = iommu_on && err == IGB_OK;

    /* Per-boot secret: RDRAND when the CPU has it, the TSC before and after the device bring-up
     * (whose duration depends on the hardware), the MAC; all keyed with the build's secret. */
    struct { uint64_t tsc0, tsc1, rnd[4]; uint8_t mac[6]; } ent;
    ent.tsc0 = tsc0;
    ent.tsc1 = hw_rdtsc();
    for (int i = 0; i < 4; i++) ent.rnd[i] = hw_boot_id(hw_rdtsc());
    memcpy(ent.mac, dev.mac, 6);
    struct nl_cfg cfg = { .prefix = NL_CFG_PREFIX, .port = NL_CFG_PORT, .gw_mac_pinned = NL_CFG_GW_MAC_PINNED,
                          .gw_mac = NL_CFG_GW_MAC, .fwd_port = NL_CFG_FWD_PORT, .peer_pinned = NL_CFG_PEER_PINNED,
                          .peer = NL_CFG_PEER, .pub_port = NL_CFG_PUB_PORT,
                          .pub_http_port = NL_CFG_PUB_HTTP_PORT,
                          .fetch = NL_CFG_FETCH, .fetch_ndports = NL_CFG_FETCH_NDPORTS, .fetch_ndns = NL_CFG_FETCH_NDNS,
                          .fetch_ndeny = NL_CFG_FETCH_NDENY, .fetch_ndev = NL_CFG_FETCH_NDEV,
                          .fetch_dports = NL_CFG_FETCH_DPORTS, .fetch_dns = NL_CFG_FETCH_DNS,
                          .fetch_deny = NL_CFG_FETCH_DENY, .fetch_dev = NL_CFG_FETCH_DEV,
                          .fetch_ntime = NL_CFG_FETCH_NTIME, .fetch_time = NL_CFG_FETCH_TIME,
                          .fetch_dns_port = NL_CFG_FETCH_DNS_PORT };
    memcpy(cfg.mac, dev.mac, 6);
    memcpy(cfg.ip, ip, 4);
    memcpy(cfg.gw, gw, 4);
    memcpy(cfg.key, key, 32);
    nl_init(&st, &cfg, (const uint8_t *)&ent, sizeof ent, log_read, NULL);
    memset(&ent, 0, sizeof ent);
    memset(&cfg, 0, sizeof cfg);
    /* without the reset port there is a watchdog PD in the image: ending a hung run is its job alone */
    st.deadman_ms = NL_CFG_RESET_OWNER ? (uint64_t)NL_CFG_DEADMAN_S * 1000 : 0;

    if (!iommu_on) {
        diag("netlog: the NIC is NOT started (no network console, no gateway link); reset by the dead-man timer or the console owner only");
    } else if (!dev_ok) {
        ln_s(&l, "netlog: NIC init FAILED: "); ln_s(&l, igb_err_str(err));
        ln_s(&l, " (no network console; reset by the dead-man timer or the console owner only)");
        diag_l(&l);
    } else {
        ln_s(&l, "netlog: MAC "); ln_mac(&l, dev.mac);
        ln_s(&l, dev.is_i350 ? " (I350)" : " (82576)");
        ln_s(&l, ", boot id "); for (int i = 0; i < 8; i++) ln_x(&l, st.boot_id[i], 2);
        ln_s(&l, ", NIC up after "); ln_u(&l, uptime_ms()); ln_s(&l, " ms, waiting for link");
        diag_l(&l);
    }
#if NL_CFG_MSIX
    unsigned irq_kicks = 0, irq_got = 0;
    uint64_t irq_next_ms = 200;
    if (dev_ok) igb_msix_enable(&dev, (volatile uint8_t *)nl_msix_base, 0x30 + NL_CFG_MSIX_VECTOR);
#endif
#if NL_CFG_SELFTEST_DMA_FAULT
    diag("netlog: SELF-TEST dma-fault: receive buffers point outside the IOSpace mapping; nothing can be received");
#endif

    bool link = false, said_client = false, owner_reset = false;
    unsigned speed = 0;
    bool fd = false;
    uint64_t link_next_ms = 0, status_next_ms = 5000, owner_reset_ms = 0, reset_retry_ms = 0;
    unsigned status_lines = 0;
#if NL_CFG_FWD_PORT
    uint64_t fwd_tick_ms = 0;
#endif
#if NL_CFG_PUB_PORT
    uint64_t pub_tick_ms = 0;
#endif
#if NL_CFG_FETCH
    uint64_t fetch_tick_ms = 0;
#endif

    for (;;) {
        /* one rdtsc per iteration: the clock of everything below, and the gap since the last one -
         * the sign that this PD did not get the CPU at its period (linkstat.h) */
        uint64_t t_iter = now_us(), now = t_iter / 1000;
        bool long_gap = false;
        unsigned nrx = 0;
        ls[NL_ITERS]++;
        if (ls_t_prev) {
            uint64_t gap = t_iter - ls_t_prev;
            ls_max(&ls[NL_GAP_MAX], gap);
            if (gap > LS_GAP_NL_US) { ls[NL_GAP_N]++; ls[NL_GAP_US] += gap; long_gap = true; }
        }
        ls_t_prev = t_iter;
        ls_window(dev_ok);
#if NL_CFG_FWD_PORT
        bool fwd_wake = false;
#endif
#if NL_CFG_PUB_PORT
        bool pub_wake = false;
#endif
#if NL_CFG_FETCH
        bool fetch_wake = false;
#endif
        if (dev_ok) {
            if (now >= link_next_ms) {
                link_next_ms = now + LINK_POLL_MS;
                unsigned sp = 0;
                bool f = false, up = igb_link(&dev, &sp, &f);
                if (up != link || (up && (sp != speed || f != fd))) {
                    link = up; speed = sp; fd = f;
                    ((struct nl_diag_hdr *)nl_diag_base)->word = up ? NL_DIAG_LINK_UP : 0; /* the watchdog's first alive waits for it */
                    nl_link(&st, up, now);
                    status_line(link, speed, fd);
                }
            }
            for (int i = 0; i < POLL_BURST; i++) {
                size_t n = igb_rx(&dev, rxbuf, sizeof rxbuf);
                if (!n) break;
                nrx++;
                if (n == (size_t)-1) continue;
                size_t m = nl_rx(&st, rxbuf, n, now, txbuf, NL_FRAME_MAX);
                if (m) igb_tx(&dev, txbuf, m);
#if NL_CFG_FWD_PORT
                if (st.fwd_len) {
                    if (pkr_put_at(&fwd_rx, rxbuf + NL_FWD_OFF, st.fwd_len, stamp32())) { fwd_wake = true; ls[NL_RX_FWD]++; }
                    else fwd_rx_full++; /* the broker is not keeping up: dropped, TCP retransmits */
                }
#endif
#if NL_CFG_PUB_PORT
                if (st.pub_len) {
                    if (pkr_put_at(&pub_rx, rxbuf + NL_FWD_OFF, st.pub_len, stamp32())) pub_wake = true;
                    else pub_rx_full++; /* the edge is not keeping up: dropped, TCP retransmits */
                }
#endif
#if NL_CFG_FETCH
                if (st.fetch_len) {
                    if (pkr_put_at(&fetch_rx, rxbuf + NL_FWD_OFF, st.fetch_len, stamp32())) fetch_wake = true;
                    else fetch_rx_full++; /* the fetch PD is not keeping up: dropped, TCP and DNS retry */
                }
#endif
            }
            ls[NL_RX_FRAMES] += nrx;
            ls_max(&ls[NL_RX_BURST_MAX], nrx);
            if (long_gap && nrx) ls[NL_GAP_RX]++;
            size_t m = nl_tick(&st, now, txbuf, NL_FRAME_MAX);
            if (m) igb_tx(&dev, txbuf, m);
#if NL_CFG_FWD_PORT
            /* the broker's packets: as many as the NIC's transmit ring takes, the rest wait in the ring */
            {
                unsigned room = igb_tx_room(&dev);
                if (room < ls[NL_TX_ROOM_MIN]) ls[NL_TX_ROOM_MIN] = room;
            }
            for (int i = 0; i < POLL_BURST && igb_tx_room(&dev) > 1; i++) {
                uint32_t stamp = 0;
                size_t n = pkr_get_at(&fwd_tx, pktbuf, &stamp);
                if (!n) break;
                uint32_t waited = ls_since32(stamp32(), stamp);
                ls[NL_TX_PKTS]++;
                ls[NL_TX_WAIT_US] += waited;
                ls_max(&ls[NL_TX_WAIT_MAX], waited);
                m = nl_fwd_tx(&st, pktbuf, n, now, txbuf, NL_FRAME_MAX);
                if (m) igb_tx(&dev, txbuf, m);
            }
            ls[NL_RX_RING_FULL] = fwd_rx_full;
#endif
#if NL_CFG_PUB_PORT
            /* the edge's packets: after the broker's (the gateway link is the node's control path) */
            for (int i = 0; i < POLL_BURST && igb_tx_room(&dev) > 1; i++) {
                size_t n = pkr_get_at(&pub_tx, pktbuf, NULL);
                if (!n) break;
                m = nl_pub_tx(&st, pktbuf, n, now, txbuf, NL_FRAME_MAX);
                if (m) igb_tx(&dev, txbuf, m);
            }
#endif
#if NL_CFG_FETCH
            /* the apps' outgoing fetch: last (the link and the entry come first) */
            for (int i = 0; i < POLL_BURST && igb_tx_room(&dev) > 1; i++) {
                size_t n = pkr_get_at(&fetch_tx, pktbuf, NULL);
                if (!n) break;
                m = nl_fetch_tx(&st, pktbuf, n, now, txbuf, NL_FRAME_MAX);
                if (m) igb_tx(&dev, txbuf, m);
            }
#endif
            (void)igb_tx_idle(&dev);
            ls[NL_TX_FULL] = dev.tx_full;

            if (st.have_auth && !said_client) {
                said_client = true;
                ln_s(&l, "netlog: client "); ln_ip(&l, st.last_peer_ip); ln_c(&l, ':'); ln_u(&l, st.last_peer_port);
                ln_s(&l, " authenticated");
                diag_l(&l);
            }
            /* Until a client has shown up, say every 5 s what we see (12 times, then once a minute):
             * on a machine whose only eye is a BMC screenshot this is the whole network debugger. */
            if (!st.have_auth && now >= status_next_ms) {
                status_next_ms = now + (++status_lines < 12 ? 5000 : 60000);
                status_line(link, speed, fd);
            }
#if NL_CFG_MSIX
            {
                seL4_Word badge = 0;
                seL4_Poll(NL_INPUT_CAP, &badge);
                if (badge & (1ull << NL_IRQ_CH)) {
                    irq_got++;
                    microkit_irq_ack(NL_IRQ_CH);
                    igb_msix_rearm(&dev);
                }
                if (irq_kicks < 3 && now >= irq_next_ms) {
                    irq_kicks++;
                    irq_next_ms = now + 100;
                    igb_msix_kick(&dev);
                } else if (irq_kicks == 3 && now >= irq_next_ms) {
                    irq_kicks++;
                    ln_s(&l, "netlog: MSI-X self-test: "); ln_u(&l, irq_got);
                    ln_s(&l, " of 3 interrupts delivered (seL4 vector "); ln_u(&l, NL_CFG_MSIX_VECTOR);
                    ln_s(&l, irq_got == 3 ? "): PASS" : "): FAIL");
                    diag_l(&l);
                }
            }
#endif
        }

#if NL_CFG_FWD_PORT
        /* Wake the broker when packets arrived for it, and every FWD_TICK_MS regardless: our period is its
         * clock tick (TCP timers) and its sign of life, with or without a working NIC. */
        if (fwd_wake || now >= fwd_tick_ms) {
            fwd_tick_ms = now + FWD_TICK_MS;
            microkit_notify(NL_BROKER_CH);
        }
#endif
#if NL_CFG_PUB_PORT
        /* the edge the same way: packets for it, or its 10 ms tick */
        if (pub_wake || now >= pub_tick_ms) {
            pub_tick_ms = now + FWD_TICK_MS;
            microkit_notify(NL_EDGE_CH);
        }
#endif
#if NL_CFG_FETCH
        /* the fetch PD the same way */
        if (fetch_wake || now >= fetch_tick_ms) {
            fetch_tick_ms = now + FWD_TICK_MS;
            microkit_notify(NL_FETCH_CH);
        }
#endif

        /* --- the three ways this PD resets the machine */
        const char *why = NULL;
        if (st.reset_armed && now >= st.reset_at_ms) why = "authenticated client request";
        if (!owner_reset && nl_ring_reset_requested(nl_ring_base)) {
            owner_reset = true;
            owner_reset_ms = now;
        }
        if (owner_reset) {
            /* the console owner is done: go once a recently seen client has read everything */
            uint64_t off = ~0ull, start, end;
            (void)nl_ring_read(nl_ring_base, &off, rxbuf, 0, &start, &end);
            bool client_near = dev_ok && st.have_auth && now - st.last_auth_ms < 10000;
            if (!client_near || st.client_pos >= end || now - owner_reset_ms >= OWNER_RESET_GRACE_MS) {
                why = "end of run, asked by the console owner";
            }
        }
        if (st.deadman_ms && now - (st.have_auth ? st.last_auth_ms : 0) >= st.deadman_ms) {
            why = "dead-man timer: no authenticated client";
        }
        if (why && now >= reset_retry_ms) {
            machine_reset(why, dev_ok);
            reset_retry_ms = uptime_ms() + 5000; /* only reached if the reset did nothing */
        }
        ls_max(&ls[NL_ITER_MAX], now_us() - t_iter);
        seL4_Yield();
    }
}

void notified(microkit_channel ch) { (void)ch; }
