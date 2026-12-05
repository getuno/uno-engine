/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark netlog: the network side without hardware - Ethernet, ARP, IPv4, UDP and the netlog
 * console protocol - as pure functions over byte buffers. The PD (netlog.c) feeds it frames from
 * the NIC; the host test (tests/test_netlog.c) feeds it garbage.
 *
 * On a public address: the only frames ever answered are ARP requests for our own IPv4 address,
 * ICMP echo requests to it (at most 10 a second: the hoster's monitor pings) and UDP datagrams to
 * one port that carry a valid HMAC-SHA256. Everything else is dropped without a reply.
 *
 * Wire format (all integers big-endian), UDP payload:
 *
 *   request, always NL_REQ_LEN = 128 bytes
 *      0  magic "UNL1"      4  type (1 HELLO, 2 READ, 3 RESET)   5  version (1)   6  zero (2)
 *      8  req_id (8)        client's random number, echoed
 *     16  boot_id (8)       the server boot the client talks to (HELLO: ignored)
 *     24  cookie (16)       from the last reply (HELLO: ignored)
 *     40  offset (8)        READ: absolute log position wanted
 *     48  max_len (2)       READ: at most this many bytes (the server caps it at NL_MAX_DATA)
 *     50  zero (46)
 *     96  tag (32)          HMAC-SHA256(key, bytes 0..95)
 *
 *   reply, NL_HDR_LEN + data_len + NL_TAG_LEN bytes (112 without data: never larger than the
 *   request unless the requester proved its address with a cookie)
 *      0  magic "UNL1"      4  type | 0x80     5  version (1)
 *      6  status (2)        0 OK, 1 STALE (boot_id/cookie not valid: take the new ones and retry;
 *                           nothing was read or reset)
 *      8  req_id (8)        from the request
 *     16  boot_id (8)       random per boot
 *     24  cookie (16)       valid for the requester's address and port for 64..128 s
 *     40  log_start (8)     oldest log position still held
 *     48  log_end (8)       position after the newest byte
 *     56  offset (8)        position of data[0] (> requested offset: the bytes between are lost)
 *     64  uptime_ms (8)
 *     72  flags (4)         NL_F_*
 *     76  data_len (2)     78  zero (2)
 *     80  data
 *      .  tag (32)          HMAC-SHA256(key, everything before it)
 *
 * READ and RESET are honoured only with the current boot_id and a cookie issued to the same source
 * address and port in this boot: a recorded RESET is useless after the reset, from another address,
 * and two minutes later. Requests whose tag does not verify are never answered. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NL_REQ_LEN 128
#define NL_HDR_LEN 80
#define NL_TAG_LEN 32
#define NL_COOKIE_LEN 16
#define NL_MAX_DATA 1024
#define NL_FRAME_MAX 1514 /* Ethernet frame without FCS */
#define NL_FRAME_MIN 60   /* shorter frames are padded before transmission */

enum { NL_T_HELLO = 1, NL_T_READ = 2, NL_T_RESET = 3 };
enum { NL_S_OK = 0, NL_S_STALE = 1 };

#define NL_F_LINK 0x1u       /* link is up */
#define NL_F_GW 0x2u         /* the gateway's MAC is known */
#define NL_F_RESETTING 0x4u  /* a reset has been accepted */
#define NL_F_DEADMAN 0x8u    /* the dead-man timer is armed (state.deadman_ms) */

#define NL_COOKIE_EPOCH_MS 65536u
#define NL_RESET_DELAY_MS 200u
#define NL_NEIGH 4

/* docs/FETCH_NODE.md: the fetch PD's local ports (TCP and UDP) are NL_FETCH_LO..65535; no other port of
 * netlog (console, fwd, fwd + 1, pub, pub_http) may lie there (netcfg.py checks). */
#define NL_FETCH_LO 49152u
#define NL_FETCH_DPORTS 8 /* remote TCP ports fetch may connect to, at most */
#define NL_FETCH_DNS 4    /* resolvers */
#define NL_FETCH_DENY 16  /* deny entries (address / prefix) on top of the private ranges */
#define NL_FETCH_DEV 4    /* TESTS ONLY: exceptions to the private ranges */
#define NL_FETCH_TIME 8   /* pinned Roughtime servers (docs/NODE_CLOCK.md) */
#define NL_TIME_PAYLOAD 1024u   /* a Roughtime request or answer, at most */
#define NL_TIME_ANSWER_MS 10000u /* an answer counts only this long after the request */
struct nl_net { uint8_t ip[4]; uint8_t prefix; };
struct nl_hostport { uint8_t ip[4]; uint16_t port; };

/* Console log access: copy up to max bytes starting at *off, see nl_ring_read() in logring.h. */
typedef size_t (*nl_log_read_fn)(void *ctx, uint64_t *off, uint8_t *dst, size_t max, uint64_t *start, uint64_t *end);

struct nl_cfg {
    uint8_t mac[6];
    uint8_t ip[4];
    uint8_t gw[4];
    uint8_t prefix; /* network prefix length, 1..30 */
    uint16_t port;  /* the one UDP port */
    uint8_t key[32];
    bool gw_mac_pinned; /* the gateway's MAC is fixed at build time: ARP replies cannot change it */
    uint8_t gw_mac[6];
    /* Phase 2: TCP segments to this port are handed to the broker PD as IPv4
     * packets instead of being dropped; 0 = no forwarding, phase 1 behaviour exactly. */
    uint16_t fwd_port;
    bool peer_pinned;   /* ... and only from / to this one address (the Spark gateway) */
    uint8_t peer[4];
    /* docs/EDGE_SEL4.md: TCP segments to this port, from any address, are handed to the edge PD the same
     * way (its own pair of rings); 0 = none. Never the same as fwd_port. */
    uint16_t pub_port;
    /* ... and a second one, the plain HTTP port (80; the edge answers it with its HTTPS address); 0 = none.
     * Only with pub_port; never fwd_port, fwd_port + 1 or pub_port. */
    uint16_t pub_http_port;
    /* docs/FETCH_NODE.md: the fetch PD (the apps' outgoing fetch) on a ring pair of its own; false = none.
     * Out: TCP from a local port NL_FETCH_LO.. to one of fetch_dports at a public address (not in the
     * private ranges, not ours, not the gateway's, in no fetch_deny entry), UDP from such a port to a
     * resolver's port 53. In: the answers to exactly that. The SSRF guard of the fetch PD checks the
     * same before it connects: this is the second wall, for a fetch PD that is not what it should be. */
    bool fetch;
    uint8_t fetch_ndports, fetch_ndns, fetch_ndeny, fetch_ndev;
    uint16_t fetch_dports[NL_FETCH_DPORTS];
    uint8_t fetch_dns[NL_FETCH_DNS][4];
    struct nl_net fetch_deny[NL_FETCH_DENY];
    /* TESTS ONLY (netcfg.py fetch_dev_allow=, never in a default build): (address, port) pairs that pass
     * although the address is private - the emulator check's host servers behind slirp's 10.0.2.2. */
    struct nl_hostport fetch_dev[NL_FETCH_DEV];
    /* docs/NODE_CLOCK.md: the pinned time servers (netcfg.py fetch_time=). UDP from a fetch port to exactly
     * one of these ip:port pairs (a public address by the same rule as above) with at most
     * NL_TIME_PAYLOAD bytes; in, only one datagram from that ip:port to that local port within
     * NL_TIME_ANSWER_MS of the request. Nothing else of UDP. */
    uint8_t fetch_ntime;
    struct nl_hostport fetch_time[NL_FETCH_TIME];
    /* TESTS ONLY (netcfg.py fetch_dev_shift=): the resolvers' UDP port; 0 = 53 (every default build). */
    uint16_t fetch_dns_port;
};

/* One time server's outstanding request (the answer netlog lets in). */
struct nl_time_ask {
    bool open;
    uint16_t sport;
    uint64_t t_ms;
};

struct nl_neigh {
    uint8_t ip[4];
    uint8_t mac[6];
    uint8_t state;      /* 0 free, 1 asked, 2 known */
    bool asked;         /* a request of ours is outstanding (replies are accepted only then) */
    uint64_t t_req_ms;  /* when we last asked */
    uint64_t t_seen_ms; /* when it last answered */
};

struct nl_stats {
    uint64_t rx_frames;   /* frames given to nl_rx */
    uint64_t rx_arp_me;   /* ARP requests for our address (answered) */
    uint64_t rx_arp_rep;  /* ARP replies accepted into the cache */
    uint64_t rx_udp_port; /* well-formed UDP datagrams to our port */
    uint64_t rx_auth_ok;  /* ... with a valid tag */
    uint64_t rx_auth_bad; /* ... with a bad tag or malformed request */
    uint64_t rx_dropped;  /* everything else */
    uint64_t tx_replies;
    uint64_t tx_arp;
    uint64_t stale;       /* authenticated requests with an old boot_id/cookie */
    uint64_t gw_mac_mismatch; /* ARP replies for the gateway that disagree with the pinned MAC */
    uint64_t fwd_rx;      /* TCP segments passed to the broker */
    uint64_t fwd_tx;      /* packets of the broker sent */
    uint64_t fwd_tx_bad;  /* packets of the broker refused (not TCP from our address and port, bad length) */
    uint64_t fwd_tx_noarp; /* ... dropped while the next hop's MAC was being asked for */
    uint64_t pub_rx;      /* TCP segments passed to the edge PD (pub_port) */
    uint64_t pub_tx;      /* packets of the edge sent */
    uint64_t pub_tx_bad;  /* packets of the edge refused (not TCP from our address and pub_port, bad length) */
    uint64_t fetch_rx;    /* TCP segments and DNS answers passed to the fetch PD */
    uint64_t fetch_tx;    /* packets of the fetch PD sent */
    uint64_t fetch_tx_bad; /* packets of the fetch PD refused (port, address, protocol, length) */
    uint64_t fetch_time_tx; /* ... of them, requests to a time server */
    uint64_t fetch_time_rx; /* answers of a time server passed to the fetch PD */
    uint64_t fetch_time_drop; /* datagrams from a time server's ip:port not let in (unasked, late, second, too long) */
    uint64_t tx_ping;     /* echo replies sent */
};

struct nl_state {
    struct nl_cfg cfg;
    uint8_t boot_secret[32];
    uint8_t boot_id[8];
    struct nl_neigh gw;
    struct nl_neigh neigh[NL_NEIGH];
    unsigned gw_burst; /* ARP requests still to send after link-up */
    uint64_t gw_next_ms; /* earliest time of the next ARP request for the gateway */
    uint16_t ip_id;
    bool link;
    bool have_auth;        /* a request with this boot's id and a valid cookie has been seen */
    uint64_t last_auth_ms; /* ... and when the last one came (the dead-man timer's reference) */
    uint8_t last_peer_ip[4];
    uint16_t last_peer_port;
    uint64_t client_pos; /* log position after the last range sent to a fresh READ */
    bool reset_armed;
    uint64_t reset_at_ms;
    uint64_t deadman_ms; /* 0 = off; only reported in the flags here, enforced by the PD */
    uint64_t ping_win_ms;  /* echo replies: the current one-second window ... */
    unsigned ping_n;       /* ... and how many were sent in it */
    nl_log_read_fn log_read;
    void *log_ctx;
    struct nl_time_ask time_ask[NL_FETCH_TIME];
    struct nl_stats st;
    /* Set by nl_rx: the frame it was given carries an IPv4 packet for the broker, fwd_len bytes
     * starting NL_FWD_OFF bytes into the frame (0: nothing to forward). */
    size_t fwd_len;
    /* ... the same for the edge PD (pub_port); at most one of the two is set */
    size_t pub_len;
    /* ... and for the fetch PD; at most one of the three is set */
    size_t fetch_len;
};
#define NL_FWD_OFF 14 /* the Ethernet header */

/* entropy: anything unpredictable per boot (RDRAND, TSC samples); mixed with the key into the boot
 * secret and the boot id. */
void nl_init(struct nl_state *s, const struct nl_cfg *cfg, const uint8_t *entropy, size_t entropy_len,
             nl_log_read_fn log_read, void *log_ctx);

/* Link state change (from the driver). Up: (re)announce ourselves and ask for the gateway. */
void nl_link(struct nl_state *s, bool up, uint64_t now_ms);

/* One received frame. May write one frame to send into out (out_cap >= NL_FRAME_MAX); returns its
 * length or 0. frame and out must not overlap. */
size_t nl_rx(struct nl_state *s, const uint8_t *frame, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap);

/* One IPv4 packet the broker wants sent (already copied out of the shared ring). It goes out only if it
 * is a whole, unfragmented TCP packet from our address and the link port (and to the pinned peer, if one
 * is set): the broker cannot use the NIC for anything else. Writes the Ethernet frame to out and returns
 * its length; 0 = refused or dropped. While the next hop's MAC is unknown the packet is dropped and an
 * ARP request is written instead (at most one a second; TCP retransmits). */
size_t nl_fwd_tx(struct nl_state *s, const uint8_t *pkt, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap);
/* The edge PD's packets (pub_port): as nl_fwd_tx, to any address. */
size_t nl_pub_tx(struct nl_state *s, const uint8_t *pkt, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap);

/* The fetch PD's packets: TCP and UDP as the fetch fields of struct nl_cfg say, nothing else. */
size_t nl_fetch_tx(struct nl_state *s, const uint8_t *pkt, size_t len, uint64_t now_ms, uint8_t *out, size_t out_cap);
/* Whether fetch may talk to ip:port over TCP (the rule above; exported for the tests). */
bool nl_fetch_dst_ok(const struct nl_state *s, const uint8_t ip[4], uint16_t port);
/* Which pinned time server ip:port is (0..fetch_ntime-1), -1 = none or not allowed (exported for the tests). */
int nl_fetch_time_slot(const struct nl_state *s, const uint8_t ip[4], uint16_t port);

/* Periodic work (ARP for the gateway, cache ageing). Same output convention as nl_rx. */
size_t nl_tick(struct nl_state *s, uint64_t now_ms, uint8_t *out, size_t out_cap);

/* Client and test side of the wire format. */
void nl_build_request(uint8_t req[NL_REQ_LEN], const uint8_t key[32], uint8_t type, uint64_t req_id,
                      const uint8_t boot_id[8], const uint8_t cookie[NL_COOKIE_LEN], uint64_t offset, uint16_t max_len);
uint16_t nl_inet_checksum(const uint8_t *p, size_t len, uint32_t sum);
