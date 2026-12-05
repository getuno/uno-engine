/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark broker PD, network transport, C half (docs/NET_PHASE2.md, sections 3 and 5): lwIP as a
 * TCP engine over the two packet rings shared with the netlog PD, and the small connection table the
 * Rust half (src/net.rs) drives.
 *
 * This PD never touches the NIC. netlog hands it IPv4 packets that are whole TCP segments for our
 * address and the link port (netlog/proto.c), and sends the packets this PD queues after checking
 * them again. netlog's notification is also the clock tick: it comes at least every 10 ms.
 *
 * Two listeners (docs/DATA_LINK.md section 5): the link port is the gateway's invocation link, the next
 * port its data link to the guardian PD (only when the system has one: bk_rings_guardian). Each
 * connection remembers which listener took it (link); the Rust half keeps one session per link.
 *
 * Connections. At most BK_CONNS at a time. Received data stays in lwIP's pbufs until the Rust half
 * takes it (bk_net_read); only then is the TCP window opened again, so a peer can make us hold one
 * window per connection and no more, and a slow manager slows the gateway down instead of filling
 * memory. A connection that has not authenticated is the first to go when room is needed. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include "x86hw.h"   /* cells/manager: TSC, RDRAND */
#include "fmt.h"     /* netlog: line formatter */
#include "logring.h" /* netlog: the status page format (ours is read by the cell manager) */
#include "linkstat.h" /* netlog: link diagnostics shared with netlog and the cell manager */
#include "pktring.h"
#include "sha256.h"
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/priv/tcp_priv.h" /* tcp_active_pcbs: the half-open connections (half_open_trim) */
#include "link_cfg.h" /* generated per build (linkcfg.py): addresses, port */

#define BK_CONNS 8      /* two listeners (the invocation link and the data link) share them ... */
#define BK_CONNS_PER_LINK (BK_CONNS / 2) /* ... each guaranteed half when the pool is full (on_accept) */
#define BK_HALF_OPEN 16 /* connections that have sent a SYN and not yet completed the handshake */
enum { C_FREE = 0, C_OPEN = 1, C_EOF = 2, C_DEAD = 3 };

/* set by the Microkit tool */
uintptr_t nl_fwd_rx_base = 1, nl_fwd_tx_base = 1, nl_tsc_base = 1, bk_diag_base = 1;
extern uintptr_t bk_in_base, bk_out_base;
uint64_t bk_starts(void); /* broker.c: 1 = the first life of this PD since boot */
bool bk_rings_guardian(uintptr_t *to_gd, uintptr_t *from_gd, uintptr_t *cap); /* broker.c: the guardian PD's rings, if any */
#define BK_DATA_PORT ((uint16_t)(BK_CFG_PORT + 1)) /* the data link's port: netlog forwards both (netlog/proto.c) */
#define RING_AUX 192 /* crates/spark-bmsg OFF_AUX: our heartbeat in bk_in, the manager's boot id in bk_out */

void broker_net_start(void); /* Rust */
void broker_net_poll(void);  /* Rust */

struct conn {
    struct tcp_pcb *pcb;
    struct pbuf *rxq;   /* received, not yet taken by the Rust half */
    uint16_t rx_off;    /* bytes of rxq's first pbuf already taken */
    uint8_t state;
    bool keep;          /* authenticated: never evicted for a newcomer */
    uint8_t link;       /* which listener: 0 the invocation link (BK_CFG_PORT), 1 the data link (BK_DATA_PORT) */
    uint32_t gen;       /* changes every time the slot gets a new connection */
    uint64_t opened_ms;
    uint32_t peer_ip;   /* network byte order */
    uint16_t peer_port;
};
static struct conn conns[BK_CONNS];
static uint32_t gen_next = 1;
static struct netif nif;
static struct pkr_end ring_rx, ring_tx;
static uint64_t tsc0, tsc_hz;
static uint8_t secret[32]; /* per boot: initial sequence numbers, lwIP's random numbers */
static uint64_t rand_ctr;
static uint64_t st_rx_pkts, st_rx_nobuf, st_tx_pkts, st_tx_full, st_evicted, st_refused, st_half_dropped;
/* Link diagnostics (linkstat.h): our table in bk_in's header page, the manager's epoch and notify stamp
 * in bk_out's. Survives a restart of this PD (the page is the manager's; only the window restarts). */
static volatile uint64_t *ls;
static uint64_t ls_epoch_seen, ls_t_prev;
/* the clock shared with netlog and the manager: absolute TSC microseconds */
static uint64_t ls_now(void) { return ls_us(hw_rdtsc(), tsc_hz); }

/* ---------------------------------------------------------------- time, status lines, entropy */
uint64_t bk_now_us(void) { return (hw_rdtsc() - tsc0) / (tsc_hz / 1000000); }
uint64_t bk_now_ms(void) { return (hw_rdtsc() - tsc0) / (tsc_hz / 1000); }
u32_t sys_now(void) { return (u32_t)bk_now_ms(); }

/* One status line for the console owner (the cell manager copies it to its console). */
void bk_diag(const uint8_t *p, size_t n)
{
    nl_diag_write(bk_diag_base, (const char *)p, n);
    nl_diag_write(bk_diag_base, "\n", 1);
}
static void say(struct nl_line *l)
{
    bk_diag((const uint8_t *)l->s, l->n);
    l->n = 0;
}

/* 32 bytes that differ per boot and per call: RDRAND where the CPU has it (the server does), the TSC
 * around it, a counter - hashed. The Rust half mixes the link key in before it uses them for anything. */
void bk_entropy(uint8_t out[32])
{
    struct { uint64_t t0, r[4], t1, ctr; uint8_t prev[32]; } e;
    e.t0 = hw_rdtsc();
    for (int i = 0; i < 4; i++) e.r[i] = hw_boot_id(hw_rdtsc());
    e.t1 = hw_rdtsc();
    e.ctr = rand_ctr++;
    memcpy(e.prev, secret, 32);
    struct sha256 h;
    sha256_init(&h);
    sha256_update(&h, &e, sizeof e);
    sha256_final(&h, out);
    memset(&e, 0, sizeof e);
}

/* The link keys (linkcfg: generated per build, never in git). Only the Rust half's channel code uses them.
 * The shared key of the NNpsk0 handshake: false when this image has none (docs/CONTROL_CHANNEL.md, the
 * last step of the rollout). */
bool bk_link_key(uint8_t out[32])
{
#if BK_CFG_HAS_KEY
    static const uint8_t key[32] = BK_CFG_KEY;
    memcpy(out, key, 32);
    return true;
#else
    (void)out;
    return false;
#endif
}

/* The keys of the KK handshake: the node's static secret and the gateway public keys accepted (the one in
 * use and the next: gateways[2][32]). Returns how many gateway keys there are; 0: an image without them. */
int bk_link_keys(uint8_t node[32], uint8_t *gateways)
{
#if BK_CFG_GW_KEYS > 0
    static const uint8_t secret[32] = BK_CFG_NODE_KEY;
    static const uint8_t pubs[2][32] = BK_CFG_GW_PUBS;
    memcpy(node, secret, 32);
    memcpy(gateways, pubs, sizeof pubs);
    return BK_CFG_GW_KEYS;
#else
    (void)node;
    (void)gateways;
    return 0;
#endif
}

/* The cell manager's boot id: it tells the gateway whether what it uploaded is still there. */
uint64_t bk_boot_id(void) { return *(volatile uint64_t *)(bk_out_base + RING_AUX); }

static bool cpu_has_rdrand(void)
{
    uint32_t a = 1, b, c = 0, d;
    __asm__ volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    (void)b;
    (void)d;
    return (c >> 30) & 1;
}

uint32_t bk_rand32(void)
{
    uint8_t m[12], tag[SHA256_LEN];
    memcpy(m, "rand", 4);
    memcpy(m + 4, &rand_ctr, 8);
    rand_ctr++;
    hmac_sha256(secret, sizeof secret, m, sizeof m, tag);
    uint32_t v;
    memcpy(&v, tag, 4);
    return v;
}

/* RFC 6528: ISN = keyed hash of the connection's addresses and ports + a 4 us clock. */
u32_t bk_tcp_isn(const ip4_addr_t *local_ip, u16_t local_port, const ip4_addr_t *remote_ip, u16_t remote_port)
{
    uint8_t m[12], tag[SHA256_LEN];
    memcpy(m, &local_ip->addr, 4);
    memcpy(m + 4, &remote_ip->addr, 4);
    memcpy(m + 8, &local_port, 2);
    memcpy(m + 10, &remote_port, 2);
    hmac_sha256(secret, sizeof secret, m, sizeof m, tag);
    uint32_t v;
    memcpy(&v, tag, 4);
    return v + (uint32_t)(bk_now_us() >> 2);
}

__attribute__((noreturn)) void bk_fatal(const char *what, const char *detail)
{
    struct nl_line l = { .n = 0 };
    ln_s(&l, "broker: FATAL: "); ln_s(&l, what);
    if (detail) { ln_s(&l, ": "); ln_s(&l, detail); }
    say(&l);
    for (;;) __builtin_trap(); /* stops this PD; the manager sees the heartbeat stop */
}

__attribute__((noreturn)) void bk_lwip_assert(const char *msg, int line, const char *file)
{
    (void)line;
    (void)file;
    bk_fatal("lwIP assertion", msg);
}

/* the two libc functions lwIP references and nothing provides */
int strncmp(const char *a, const char *b, size_t n)
{
    for (; n; n--, a++, b++) {
        if (*a != *b) return (unsigned char)*a < (unsigned char)*b ? -1 : 1;
        if (!*a) break;
    }
    return 0;
}
int atoi(const char *s)
{
    int v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

/* ---------------------------------------------------------------- the interface: IPv4 packets, no link layer */
static uint32_t be32(const uint8_t *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }
/* Link diagnostics: a TCP segment carrying data (or SYN/FIN) with a sequence number below the
 * connection's snd_nxt is one lwIP sends again (its retransmit queue; lwIP keeps no such counter). */
static bool is_rexmit(const uint8_t *b, size_t n)
{
    size_t ihl = (b[0] & 0xf) * 4u;
    if (n < 20 || b[9] != 6 || n < ihl + 20) return false;
    const uint8_t *t = b + ihl;
    size_t doff = (t[12] >> 4) * 4u;
    if (doff < 20 || ihl + doff > n) return false;
    uint32_t len = (uint32_t)(n - ihl - doff) + ((t[13] & 0x03) ? 1 : 0); /* data, or SYN/FIN */
    if (!len) return false;
    uint32_t seq = be32(t + 4), dst = be32(b + 16);
    uint16_t dport = (uint16_t)(t[2] << 8 | t[3]);
    for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next)
        if (pcb->remote_port == dport && ip4_addr_get_u32(ip_2_ip4(&pcb->remote_ip)) == lwip_htonl(dst))
            return TCP_SEQ_LT(seq, pcb->snd_nxt);
    return false;
}
static err_t nif_output(struct netif *n, struct pbuf *p, const ip4_addr_t *dst)
{
    static uint8_t buf[PKR_MAX_PKT];
    (void)n;
    (void)dst; /* the next hop and its MAC are netlog's business */
    if (p->tot_len > PKR_MAX_PKT || pbuf_copy_partial(p, buf, p->tot_len, 0) != p->tot_len) return ERR_IF;
    if (is_rexmit(buf, p->tot_len)) ls[BK_TCP_REXMIT]++;
    if (!pkr_put_at(&ring_tx, buf, p->tot_len, (uint32_t)ls_now())) {
        st_tx_full++;
        ls[BK_TX_FULL] = st_tx_full;
        return ERR_BUF; /* lwIP keeps the segment and sends it again */
    }
    st_tx_pkts++;
    ls[BK_TX_PKTS] = st_tx_pkts;
    return ERR_OK;
}

static err_t nif_init(struct netif *n)
{
    n->name[0] = 's';
    n->name[1] = 'p';
    n->mtu = 1500;
    n->output = nif_output;
    n->flags = NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

/* ---------------------------------------------------------------- connections */
static void conn_drop_rx(struct conn *c)
{
    if (c->rxq) pbuf_free(c->rxq);
    c->rxq = NULL;
    c->rx_off = 0;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    struct conn *c = arg;
    (void)pcb;
    if (!c) {
        if (p) pbuf_free(p);
        return ERR_OK;
    }
    if (!p || err != ERR_OK) { /* the peer closed its side */
        if (p) pbuf_free(p);
        if (c->state == C_OPEN) c->state = C_EOF;
        return ERR_OK;
    }
    if (c->rxq) pbuf_cat(c->rxq, p);
    else c->rxq = p;
    return ERR_OK; /* the window stays shut by these bytes until bk_net_read() takes them */
}

static void on_err(void *arg, err_t err)
{
    struct conn *c = arg;
    (void)err;
    if (!c) return;
    c->pcb = NULL; /* lwIP has already freed it */
    c->state = C_DEAD;
}

void bk_net_close(int i)
{
    if (i < 0 || i >= BK_CONNS) return;
    struct conn *c = &conns[i];
    if (c->pcb) {
        tcp_arg(c->pcb, NULL);
        tcp_recv(c->pcb, NULL);
        tcp_err(c->pcb, NULL);
        tcp_abort(c->pcb);
        c->pcb = NULL;
    }
    conn_drop_rx(c);
    c->state = C_FREE;
    c->keep = false;
}

/* Close in order: what was queued is still sent, then FIN. For a session the broker ends on purpose
 * (its last record says why); everything else is bk_net_close(). */
void bk_net_finish(int i)
{
    if (i < 0 || i >= BK_CONNS) return;
    struct conn *c = &conns[i];
    if (c->pcb) {
        struct tcp_pcb *pcb = c->pcb;
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_err(pcb, NULL);
        tcp_setprio(pcb, 1); /* lwIP may take it for a newcomer while it lingers */
        tcp_output(pcb);
        if (tcp_close(pcb) != ERR_OK) tcp_abort(pcb);
        c->pcb = NULL;
    }
    conn_drop_rx(c);
    c->state = C_FREE;
    c->keep = false;
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    if (err != ERR_OK || !pcb) return ERR_VAL;
    uint8_t link = (uint8_t)(uintptr_t)arg; /* the listener's tag (tcp_arg on the listening pcb) */
    struct conn *c = NULL;
    for (int i = 0; i < BK_CONNS && !c; i++) {
        if (conns[i].state == C_FREE) c = &conns[i];
    }
    if (!c) {
        /* full (docs/DATA_LINK.md section 5.2 (7)): each listener is guaranteed half of the pool, not capped
         * at it - the victim is the oldest unauthenticated connection of the listener holding more of the pool
         * (ties: this one), so eight half-open connections of a scanner on port A always lose to a SYN on
         * port B, and an idle neighbour never limits anybody */
        int mine = 0;
        for (int i = 0; i < BK_CONNS; i++) {
            if (conns[i].link == link) mine++;
        }
        uint8_t victim_link = mine >= BK_CONNS_PER_LINK ? link : (uint8_t)!link;
        for (int i = 0; i < BK_CONNS; i++) {
            if (conns[i].link == victim_link && !conns[i].keep && (!c || conns[i].opened_ms < c->opened_ms)) c = &conns[i];
        }
        if (!c) {
            st_refused++;
            tcp_abort(pcb);
            return ERR_ABRT;
        }
        st_evicted++;
        bk_net_close((int)(c - conns));
    }
    c->pcb = pcb;
    c->state = C_OPEN;
    c->keep = false;
    c->link = link;
    c->gen = gen_next++;
    c->opened_ms = bk_now_ms();
    c->peer_ip = ip4_addr_get_u32(&pcb->remote_ip);
    c->peer_port = pcb->remote_port;
    tcp_arg(pcb, c);
    tcp_recv(pcb, on_recv);
    tcp_err(pcb, on_err);
    tcp_nagle_disable(pcb);
    /* below the listener's priority: when lwIP runs out of connection blocks, a new SYN displaces the
     * oldest connection of this kind, never the authenticated one (bk_net_keep) */
    tcp_setprio(pcb, 1);
    ip_set_option(pcb, SOF_KEEPALIVE);
    pcb->keep_idle = 10000;
    pcb->keep_intvl = 2000;
    pcb->keep_cnt = 3;
    return ERR_OK;
}

/* lwIP has no SYN cookies: a half-open connection holds one of the listener's backlog places until its
 * handshake completes or times out (many seconds), and lwIP drops every SYN that finds the backlog
 * full - so a handful of forged SYNs every few seconds would keep the gateway from ever connecting
 * again. The door is kept open instead: before a SYN goes to lwIP, if the backlog is full, the
 * oldest half-open connection is forgotten (no reset: its address may be forged). An honest
 * handshake takes one round trip and is lost only if BK_HALF_OPEN newer SYNs arrive within it; the
 * gateway then simply connects again. Not a cure for a flood (that is netlog's address pin, or a
 * private network: docs/NET_PHASE2.md section 5.4), but the price of shutting the door is no longer
 * four packets. */
static void half_open_trim(const uint8_t *pkt, size_t len)
{
    size_t hl = (pkt[0] & 15) * 4u;
    if (hl < 20 || len < hl + 20 || (pkt[hl + 13] & 0x12) != 0x02) return; /* not a SYN: nothing new wants a place */
    struct tcp_pcb *oldest = NULL;
    unsigned n = 0;
    for (struct tcp_pcb *p = tcp_active_pcbs; p; p = p->next) {
        if (p->state != SYN_RCVD) continue;
        n++;
        /* lwIP's list has the newest first: the last half-open one in it was created first. (Not the
         * inactivity timer: a repeated SYN refreshes it, so forged entries could be kept "young".) */
        oldest = p;
    }
    if (n >= BK_HALF_OPEN && oldest) {
        st_half_dropped++;
        tcp_abandon(oldest, 0);
    }
}
int bk_net_half_open_max(void) { return BK_HALF_OPEN; }

int bk_net_conns(void) { return BK_CONNS; }
int bk_net_state(int i) { return i >= 0 && i < BK_CONNS ? conns[i].state : C_FREE; }
int bk_net_link(int i) { return i >= 0 && i < BK_CONNS ? conns[i].link : 0; }
uint32_t bk_net_gen(int i) { return i >= 0 && i < BK_CONNS ? conns[i].gen : 0; }
uint64_t bk_net_opened_ms(int i) { return i >= 0 && i < BK_CONNS ? conns[i].opened_ms : 0; }
/* The peer's address (4 bytes, as on the wire) and port. */
void bk_net_peer(int i, uint8_t ip[4], uint16_t *port)
{
    memset(ip, 0, 4);
    *port = 0;
    if (i < 0 || i >= BK_CONNS) return;
    memcpy(ip, &conns[i].peer_ip, 4);
    *port = conns[i].peer_port;
}

/* This connection carries the authenticated session: it is not evicted for newcomers. */
void bk_net_keep(int i)
{
    if (i < 0 || i >= BK_CONNS || !conns[i].pcb) return;
    conns[i].keep = true;
    tcp_setprio(conns[i].pcb, TCP_PRIO_MAX);
}

/* Take up to cap received bytes; the TCP window opens by as much. 0: nothing waiting. */
size_t bk_net_read(int i, uint8_t *dst, size_t cap)
{
    if (i < 0 || i >= BK_CONNS) return 0;
    struct conn *c = &conns[i];
    size_t n = 0;
    while (c->rxq && n < cap) {
        struct pbuf *p = c->rxq;
        size_t k = (size_t)p->len - c->rx_off;
        if (k > cap - n) k = cap - n;
        memcpy(dst + n, (const uint8_t *)p->payload + c->rx_off, k);
        n += k;
        c->rx_off = (uint16_t)(c->rx_off + k);
        if (c->rx_off == p->len) {
            c->rxq = p->next;
            if (c->rxq) pbuf_ref(c->rxq); /* the head's free drops one reference of the rest */
            pbuf_free(p);
            c->rx_off = 0;
        }
    }
    if (n && c->pcb) tcp_recved(c->pcb, (u16_t)n);
    return n;
}

bool bk_net_rx_pending(int i) { return i >= 0 && i < BK_CONNS && conns[i].rxq != NULL; }

size_t bk_net_sndbuf(int i)
{
    if (i < 0 || i >= BK_CONNS || !conns[i].pcb || conns[i].state == C_DEAD) return 0;
    return tcp_sndbuf(conns[i].pcb);
}

/* Queue bytes for sending (copied). Returns n, or 0 if lwIP cannot take them now. */
size_t bk_net_write(int i, const uint8_t *p, size_t n)
{
    if (i < 0 || i >= BK_CONNS || !conns[i].pcb || n == 0 || n > 0xffff) return 0;
    if (n > tcp_sndbuf(conns[i].pcb)) return 0;
    return tcp_write(conns[i].pcb, p, (u16_t)n, TCP_WRITE_FLAG_COPY) == ERR_OK ? n : 0;
}

void bk_net_flush(int i)
{
    if (i >= 0 && i < BK_CONNS && conns[i].pcb) tcp_output(conns[i].pcb);
}

/* ---------------------------------------------------------------- the PD's events */
static uint64_t status_next_ms;

static void status(void)
{
    struct nl_line l = { .n = 0 };
    unsigned open = 0;
    for (int i = 0; i < BK_CONNS; i++) open += conns[i].state != C_FREE;
    ln_s(&l, "broker: +"); ln_u(&l, bk_now_ms() / 1000); ln_s(&l, " s, tcp packets in "); ln_u(&l, st_rx_pkts);
    ln_s(&l, " out "); ln_u(&l, st_tx_pkts); ln_s(&l, ", connections "); ln_u(&l, open);
    if (st_rx_nobuf || st_tx_full || st_evicted || st_refused || st_half_dropped || ring_rx.peer_bad || ring_tx.peer_bad) {
        ln_s(&l, ", dropped in "); ln_u(&l, st_rx_nobuf); ln_s(&l, " out "); ln_u(&l, st_tx_full);
        ln_s(&l, ", evicted "); ln_u(&l, st_evicted); ln_s(&l, " refused "); ln_u(&l, st_refused);
        ln_s(&l, ", half-open forgotten "); ln_u(&l, st_half_dropped);
        ln_s(&l, ", ring errors "); ln_u(&l, ring_rx.peer_bad + ring_tx.peer_bad);
    }
    say(&l);
}

/* netlog signalled (packets, or its 10 ms tick), or the manager did (a frame to send, room in its ring). */
void bk_net_event(void)
{
    static uint8_t buf[PKR_MAX_PKT];
    uint64_t t_ev = ls_now();
    unsigned nrx = 0;
    ls[BK_EVENTS]++;
    if (ls_t_prev) {
        uint64_t gap = t_ev - ls_t_prev;
        ls_max(&ls[BK_GAP_MAX], gap);
        if (gap > LS_GAP_BK_US) { ls[BK_GAP_N]++; ls[BK_GAP_US] += gap; }
    }
    ls_t_prev = t_ev;
    {   /* a new epoch: the manager has read the table, the window maxima start again */
        uint64_t ep = *(volatile uint64_t *)(bk_out_base + LS_EPOCH_OFF);
        if (ep != ls_epoch_seen) {
            ls_epoch_seen = ep;
            ls[BK_GAP_MAX] = ls[BK_EV_MAX] = ls[BK_RX_WAIT_MAX] = ls[BK_RX_BURST_MAX] = ls[BK_WAKE_MAX] = 0;
            ls[BK_EPOCH] = ep;
        }
        /* the manager's notify stamp: how long from its signal to this event */
        volatile uint64_t *stamp = (volatile uint64_t *)(bk_out_base + LS_STAMP_OFF);
        uint64_t s = *stamp;
        if (s) {
            *stamp = 0;
            if (t_ev > s) {
                ls[BK_WAKE_N]++;
                ls[BK_WAKE_US] += t_ev - s;
                ls_max(&ls[BK_WAKE_MAX], t_ev - s);
            }
        }
    }
    for (int i = 0; i < (int)PKR_SLOTS; i++) {
        uint32_t stamp = 0;
        size_t n = pkr_get_at(&ring_rx, buf, &stamp);
        if (!n) break;
        nrx++;
        {
            uint32_t waited = ls_since32((uint32_t)t_ev, stamp);
            ls[BK_RX_WAIT_US] += waited;
            ls_max(&ls[BK_RX_WAIT_MAX], waited);
        }
        struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)n, PBUF_POOL);
        if (!p) {
            st_rx_nobuf++; /* every buffer is held by unread connections: dropped, the peer retransmits */
            continue;
        }
        st_rx_pkts++;
        half_open_trim(buf, n);
        if (pbuf_take(p, buf, (u16_t)n) != ERR_OK || nif.input(p, &nif) != ERR_OK) pbuf_free(p);
    }
    ls[BK_RX_PKTS] += nrx;
    ls_max(&ls[BK_RX_BURST_MAX], nrx);
    ls[BK_RX_NOBUF] = st_rx_nobuf;
    sys_check_timeouts();
    broker_net_poll();
    {
        uint64_t d = ls_now() - t_ev;
        ls[BK_EV_US] += d;
        ls_max(&ls[BK_EV_MAX], d);
    }
    /* heartbeat: the manager restarts this PD when the word stops moving (engine.c) */
    ++*(volatile uint64_t *)(bk_in_base + RING_AUX);
    uint64_t now = bk_now_ms();
    if (now >= status_next_ms) {
        status_next_ms = now + 60000;
        status();
    }
}

void bk_net_init(void)
{
    static const uint8_t ip[4] = BK_CFG_IP, gw[4] = BK_CFG_GW;
    struct nl_line l = { .n = 0 };
    tsc0 = hw_rdtsc();
    tsc_hz = (uint64_t)*(volatile uint32_t *)(nl_tsc_base + 16) * 1000000ull; /* bootinfo: TSC MHz */
    if (tsc_hz == 0) tsc_hz = 1000000000ull;
    if (bk_starts() == 1) nl_diag_init(bk_diag_base); /* later lives carry on writing where the reader is */
    ls = (volatile uint64_t *)(bk_in_base + LS_STAT_OFF);
    if (bk_starts() == 1) { ls_init(ls, BK_STAT_N); ls[BK_MAGIC] = LS_MAGIC; }
    *(volatile uint64_t *)(bk_out_base + LS_STAMP_OFF) = 0; /* a stamp from before a restart of this PD */
    bk_entropy(secret);
    /* "resume": after a restart of this PD netlog's ends of the rings carry on from where they were */
    pkr_consumer_resume(&ring_rx, nl_fwd_rx_base);
    pkr_producer_resume(&ring_tx, nl_fwd_tx_base);

    lwip_init();
    ip4_addr_t a, m, g;
    IP4_ADDR(&a, ip[0], ip[1], ip[2], ip[3]);
    IP4_ADDR(&g, gw[0], gw[1], gw[2], gw[3]);
    ip4_addr_set_u32(&m, PP_HTONL(BK_CFG_PREFIX == 0 ? 0 : 0xffffffffu << (32 - BK_CFG_PREFIX)));
    if (!netif_add(&nif, &a, &m, &g, NULL, nif_init, ip4_input)) bk_fatal("netif_add", NULL);
    netif_set_default(&nif);
    netif_set_up(&nif);

    struct tcp_pcb *lp = tcp_new();
    if (!lp || tcp_bind(lp, IP4_ADDR_ANY, BK_CFG_PORT) != ERR_OK) bk_fatal("tcp_bind", NULL);
    lp = tcp_listen_with_backlog(lp, BK_HALF_OPEN);
    if (!lp) bk_fatal("tcp_listen", NULL);
    tcp_arg(lp, (void *)(uintptr_t)0);
    tcp_accept(lp, on_accept);
    /* the data link's listener, only when the system has a guardian PD to carry it to */
    uintptr_t gd_a, gd_b, gd_cap;
    bool data_link = bk_rings_guardian(&gd_a, &gd_b, &gd_cap);
    if (data_link) {
        struct tcp_pcb *ld = tcp_new();
        if (!ld || tcp_bind(ld, IP4_ADDR_ANY, BK_DATA_PORT) != ERR_OK) bk_fatal("tcp_bind data", NULL);
        ld = tcp_listen_with_backlog(ld, BK_HALF_OPEN);
        if (!ld) bk_fatal("tcp_listen data", NULL);
        tcp_arg(ld, (void *)(uintptr_t)1);
        tcp_accept(ld, on_accept);
    }

    broker_net_start();
    ln_s(&l, "broker: listening on "); ln_ip(&l, ip); ln_s(&l, " tcp "); ln_u(&l, BK_CFG_PORT);
    if (data_link) { ln_s(&l, " and "); ln_u(&l, BK_DATA_PORT); ln_s(&l, " (data link)"); }
    ln_s(&l, cpu_has_rdrand() ? ", session secrets from RDRAND"
                              : ", WARNING: no RDRAND on this CPU - session secrets rest on the TSC and the link key");
    say(&l);
}
