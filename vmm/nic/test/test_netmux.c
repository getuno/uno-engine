/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host test of the multiplexer's policy (nic/netmux_core.c) and of the bounded seqlock read (netport.h):
 * cc -I.. test_netmux.c ../netmux_core.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../netmux_core.h"
#include "../netport.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

int main(void)
{
    netmux_state_t s;
    netmux_view_t v[2];
    netmux_change_t c;
    /* 0 usb, 1 e1000e; nothing yet */
    netmux_init(&s, 2);
    v[0] = (netmux_view_t){ NETPORT_INIT, 0 };
    v[1] = (netmux_view_t){ NETPORT_DOWN, 0 };
    c = netmux_choose(&s, v);
    CHECK(c.run == -1 && c.standby == -1 && !c.gen_bumped && s.active == -1);
    /* the cable: e1000e up first */
    v[1] = (netmux_view_t){ NETPORT_UP, 1 };
    c = netmux_choose(&s, v);
    CHECK(c.run == 1 && c.gen_bumped && s.gen == 1 && s.active == 1 && c.log[1] && !c.log[0]);
    CHECK(!s.running[1]); /* not before it says RUNNING */
    v[1].state = NETPORT_RUNNING;
    c = netmux_choose(&s, v);
    CHECK(c.run == -1 && !c.gen_bumped && s.running[1]);
    /* the phone comes up second: e1000e stays */
    v[0] = (netmux_view_t){ NETPORT_UP, 1 };
    c = netmux_choose(&s, v);
    CHECK(c.run == -1 && c.standby == -1 && s.active == 1 && !c.gen_bumped);
    /* the cable out: the driver stops itself (DOWN), standby to it, run to usb, one new generation */
    v[1] = (netmux_view_t){ NETPORT_DOWN, 0 };
    c = netmux_choose(&s, v);
    CHECK(c.standby == 1 && c.run == 0 && c.gen_bumped && s.gen == 2 && s.active == 0 && !s.running[1]);
    v[0].state = NETPORT_RUNNING;
    c = netmux_choose(&s, v);
    CHECK(s.running[0] && !c.gen_bumped);
    /* the cable back: usb stays */
    v[1] = (netmux_view_t){ NETPORT_UP, 1 };
    c = netmux_choose(&s, v);
    CHECK(c.run == -1 && s.active == 0);
    /* the phone out: back to e1000e */
    v[0] = (netmux_view_t){ NETPORT_DOWN, 0 };
    c = netmux_choose(&s, v);
    CHECK(c.standby == 0 && c.run == 1 && s.gen == 3);
    /* e1000e refused while active: standby, nobody left */
    v[1] = (netmux_view_t){ NETPORT_REFUSED, 1 };
    c = netmux_choose(&s, v);
    CHECK(c.standby == 1 && c.run == -1 && s.active == -1 && s.gen == 4);
    /* a port that says RUNNING but is not active gets STANDBY */
    netmux_init(&s, 2);
    v[0] = (netmux_view_t){ NETPORT_RUNNING, 1 };
    v[1] = (netmux_view_t){ NETPORT_UP, 1 };
    c = netmux_choose(&s, v); /* both usable at once: the lower index first */
    CHECK(s.active == 0 && c.run == 0);
    netmux_init(&s, 2);
    s.active = -1;
    v[0] = (netmux_view_t){ NETPORT_DOWN, 0 };
    v[1] = (netmux_view_t){ NETPORT_RUNNING, 0 }; /* running without a link: not usable, standby */
    c = netmux_choose(&s, v);
    CHECK(c.standby == 1 && c.run == -1);
    /* the bounded read: the writer mid-write (seq odd, it was preempted by the reader) → 0 after a few copies,
     * the caller's copy untouched; the write finished → 1 and the new contents (27.11: an unbounded loop here
     * starved the writer for good on one core) */
    uno_netport_drv_t page, mine;
    memset(&page, 0, sizeof page);
    memset(&mine, 0, sizeof mine);
    netport_write_begin(&page.seq);
    page.state = NETPORT_UP;
    page.link = 1;
    CHECK(netport_read(&page.seq, &page, &mine, sizeof mine) == 0);
    CHECK(mine.state == 0 && mine.link == 0);
    netport_write_end(&page.seq);
    CHECK(netport_read(&page.seq, &page, &mine, sizeof mine) == 1);
    CHECK(mine.state == NETPORT_UP && mine.link == 1 && mine.seq == 2);
    printf("%s: netmux policy, %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
