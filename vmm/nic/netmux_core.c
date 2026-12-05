/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * netmux_core.c — the multiplexer's policy (netmux_core.h).
 */
#include "netmux_core.h"
#include "netport.h"

void netmux_init(netmux_state_t *s, unsigned n)
{
    *s = (netmux_state_t){ 0 };
    s->n = n > NETMUX_CORE_MAX ? NETMUX_CORE_MAX : n;
    s->active = -1;
}

static bool usable(const netmux_view_t *v)
{
    return v->link && (v->state == NETPORT_UP || v->state == NETPORT_RUNNING);
}

netmux_change_t netmux_choose(netmux_state_t *s, const netmux_view_t *v)
{
    netmux_change_t c = { .standby = -1, .run = -1 };
    for (unsigned i = 0; i < s->n; i++) {
        c.log[i] = v[i].state != s->last_state[i] || v[i].link != s->last_link[i];
        s->last_state[i] = v[i].state;
        s->last_link[i] = v[i].link;
        if (usable(&v[i])) {
            if (s->order[i] == 0) {
                s->order[i] = ++s->stamp;
            }
        } else {
            s->order[i] = 0;
        }
        s->running[i] = v[i].state == NETPORT_RUNNING && (int)i == s->active;
    }
    bool changed = false;
    if (s->active >= 0 && s->order[s->active] == 0) {
        c.standby = s->active;
        s->running[s->active] = false;
        s->active = -1;
        changed = true;
    }
    if (s->active < 0) {
        int best = -1;
        for (unsigned i = 0; i < s->n; i++) {
            if (s->order[i] && (best < 0 || s->order[i] < s->order[best])) {
                best = (int)i;
            }
        }
        if (best >= 0) {
            c.run = best;
            s->active = best;
            changed = true;
        }
    }
    /* a port that runs without being active (a RUN it got before a STANDBY it has not carried out yet) holds
     * buffers: it gets STANDBY again until it says it has stopped */
    for (unsigned i = 0; i < s->n; i++) {
        if ((int)i != s->active && v[i].state == NETPORT_RUNNING && c.standby < 0) {
            c.standby = (int)i;
        }
    }
    if (changed) {
        s->gen++;
        c.gen_bumped = true;
    }
    return c;
}

const char *netmux_state_name(uint8_t state)
{
    switch (state) {
    case NETPORT_INIT: return "starting";
    case NETPORT_ABSENT: return "no device";
    case NETPORT_REFUSED: return "REFUSED";
    case NETPORT_DOWN: return "no link";
    case NETPORT_UP: return "link up";
    case NETPORT_RUNNING: return "running";
    default: return "?";
    }
}
