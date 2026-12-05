/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * netmux_core.h — the multiplexer's policy, nothing else (no sDDF, host-tested in nic/test/test_netmux.c):
 * which port runs. The port whose link came up first is active and stays while its link lasts; when it loses
 * the link (or is refused) it gets STANDBY and the port with a link that came up earliest among the others gets
 * RUN. Every change of the network behind the clients bumps `gen` (the clients restart DHCP on it).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define NETMUX_CORE_MAX 4

typedef struct netmux_view {
    uint8_t state; /* NETPORT_* from the port page */
    uint8_t link;
} netmux_view_t;

typedef struct netmux_state {
    unsigned n;
    int active;                          /* the port given RUN; -1: none */
    uint32_t gen;                        /* the clients' network generation */
    uint32_t stamp;                      /* link-up order counter */
    uint32_t order[NETMUX_CORE_MAX];     /* when the port's link came up (stamp), 0: no usable link */
    uint8_t last_state[NETMUX_CORE_MAX];
    uint8_t last_link[NETMUX_CORE_MAX];
    bool running[NETMUX_CORE_MAX];       /* the port says RUNNING: it may take buffers */
    uint32_t tx_dropped;                 /* frames from the clients with no running port */
} netmux_state_t;

typedef struct netmux_change {
    int standby;                         /* a port to send STANDBY to, or -1 */
    int run;                             /* a port to send RUN to, or -1 */
    bool gen_bumped;
    bool log[NETMUX_CORE_MAX];           /* the port's state or link changed: say so */
} netmux_change_t;

void netmux_init(netmux_state_t *s, unsigned n);
netmux_change_t netmux_choose(netmux_state_t *s, const netmux_view_t *v);
const char *netmux_state_name(uint8_t state);
