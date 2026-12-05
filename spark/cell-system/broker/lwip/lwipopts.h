/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark broker: lwIP configuration (docs/NET_PHASE2.md, section 3).
 *
 * lwIP here is a TCP engine and nothing more. The netlog PD owns the NIC, ARP and the link layer and
 * hands this PD IPv4 packets that are already known to be unfragmented, option-less TCP segments for
 * our address and the one link port. So: no Ethernet, no ARP, no UDP, no ICMP, no DHCP/DNS, no IPv6, no
 * fragments, no forwarding, one interface, the raw (callback) API without an OS layer. Everything that
 * is not needed is off - on a public address every enabled protocol is attack surface. */
#pragma once

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_NETIF_API 0
#define LWIP_TIMERS 1

#define LWIP_IPV4 1
#define LWIP_IPV6 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_ICMP 0
#define LWIP_RAW 0
#define LWIP_UDP 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_ACD 0
#define LWIP_IGMP 0
#define LWIP_DNS 0
#define LWIP_SNMP 0
#define IP_FORWARD 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define IP_OPTIONS_ALLOWED 0
#define LWIP_BROADCAST_PING 0
#define LWIP_MULTICAST_PING 0
#define LWIP_SINGLE_NETIF 1
#define LWIP_HAVE_LOOPIF 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_NETIF_HOSTNAME 0
#define LWIP_NETIF_STATUS_CALLBACK 0
#define LWIP_NETIF_LINK_CALLBACK 0
#define LWIP_NETIF_TX_SINGLE_PBUF 0
#define LWIP_STATS 0
#define LWIP_PERF 0
#define PPP_SUPPORT 0

/* TCP. No window scaling: the window is at most 64 KiB, which is also what bounds the bytes a peer can
 * make us hold per connection before the broker has taken them. */
#define LWIP_TCP 1
#define TCP_MSS 1460
#define TCP_WND (44 * TCP_MSS)                 /* 64240 */
#define TCP_SND_BUF (32 * TCP_MSS)
#define TCP_SND_QUEUELEN (4 * TCP_SND_BUF / TCP_MSS)
#define TCP_SNDLOWAT (TCP_SND_BUF / 2)
#define TCP_QUEUE_OOSEQ 1
#define TCP_OOSEQ_MAX_BYTES (16 * TCP_MSS)     /* out-of-order data held per connection: bounded */
#define TCP_OOSEQ_MAX_PBUFS 24
#define LWIP_TCP_SACK_OUT 0
#define LWIP_TCP_TIMESTAMPS 0
#define LWIP_WND_SCALE 0
#define TCP_LISTEN_BACKLOG 1
#define TCP_DEFAULT_LISTEN_BACKLOG 4
#define LWIP_TCP_KEEPALIVE 1
#define TCP_MAXRTX 8
#define TCP_SYNMAXRTX 3
#define LWIP_SO_RCVBUF 0
#define LWIP_TCP_PCB_NUM_EXT_ARGS 0
#define LWIP_ALTCP 0
#define LWIP_EVENT_API 0
#define LWIP_CALLBACK_API 1

/* Memory: fixed pools in this PD's .bss, sized for BK_CONNS (net.c) connections. Nothing grows. */
#ifdef BK_HOST_TEST_MALLOC
/* broker/tests/test_net.c, second build: every lwIP object is a malloc of its own, so that the host's
 * sanitizer sees an overrun or a use after free that a pool would hide. Never in the PD. */
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#else
#define MEM_LIBC_MALLOC 0
#define MEMP_MEM_MALLOC 0
#endif
#define MEM_ALIGNMENT 8
#define MEM_SIZE (1024 * 1024)                 /* copies of data queued for sending (tcp_write) */
#define MEMP_NUM_PBUF 64
#define MEMP_NUM_TCP_PCB 24                    /* net.c: BK_CONNS accepted + BK_HALF_OPEN half-open + those closing */
#define MEMP_NUM_TCP_PCB_LISTEN 2                /* the invocation link and, with a guardian PD, the data link (net.c) */
#define MEMP_NUM_TCP_SEG 512
#define MEMP_NUM_SYS_TIMEOUT 8
#define PBUF_POOL_SIZE 512                     /* received packets: 4 x TCP_WND plus the out-of-order queues */
#define PBUF_POOL_BUFSIZE 1536
#define PBUF_LINK_HLEN 0
#define PBUF_LINK_ENCAPSULATION_HLEN 0

/* Checksums in software, all of them (netlog has already checked the IPv4 header once). */
#define CHECKSUM_GEN_IP 1
#define CHECKSUM_GEN_TCP 1
#define CHECKSUM_CHECK_IP 1
#define CHECKSUM_CHECK_TCP 1
#define LWIP_CHECKSUM_ON_COPY 0

/* Initial sequence numbers from a keyed hash of the connection's addresses and ports plus a clock
 * (RFC 6528), not lwIP's predictable counter; prototypes in bk_hooks.h. */
#define LWIP_HOOK_FILENAME "bk_hooks.h"
#define LWIP_HOOK_TCP_ISN bk_tcp_isn
#define LWIP_RANDOMIZE_INITIAL_LOCAL_PORTS 0

#define LWIP_DEBUG 0
