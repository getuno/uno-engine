/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Supervisor PD with NSLOTS child PDs ("pool of slots", option A).
 * Measures: notification round trip, protected call round trip,
 * restart-of-a-slot latency, and the cost of wiping a slot's memory. */
#include "common.h"

uintptr_t uart_base = 1;
uintptr_t slots_heap_vaddr = 1;   /* slot heaps, mapped RW into the supervisor too */
uintptr_t cmd_vaddr = 1;          /* shared command words, one 4 KiB page per slot */
#ifndef NSLOTS
#define NSLOTS 4
#endif
#define SLOT_HEAP (4u << 20)
#define PINGS 1000
#define RESTARTS 100

static enum { BOOT, PING, PPC, RESTART, DONE } phase = BOOT;
static int ready = 0, count = 0;
static uint64_t t0, t_total, t_min = ~0ull;

static volatile uint64_t *cmd(int s) { return (volatile uint64_t *)(cmd_vaddr + 0x1000 * s); }

static void wipe(int s) {
    volatile uint64_t *p = (volatile uint64_t *)(slots_heap_vaddr + (uintptr_t)SLOT_HEAP * s);
    for (uint64_t i = 0; i < SLOT_HEAP / 8; i++) p[i] = 0;
}

/* Restart a slot from scratch: PC = entry, SP = Microkit's initial stack top.
 * (microkit_pd_restart() only rewrites PC.) */
#define PD_STACK_TOP 0xffffffe000ull
static void restart_slot(int s) {
    seL4_UserContext ctxt = {0};
    ctxt.pc = SLOT_ENTRY;
    ctxt.sp = PD_STACK_TOP;
    seL4_Error err = seL4_TCB_WriteRegisters(BASE_TCB_CAP + s, seL4_True, 0, 2, &ctxt);
    if (err != seL4_NoError) put_s("SUPER: restart failed\n");
}

static void start_restarts(void) {
    phase = RESTART; count = 0; t_total = 0; t_min = ~0ull;
    t0 = now();
    restart_slot(0);
}

void init(void) {
    put_s("SUPER: pool of "); put_u(NSLOTS); put_s(" slot PDs, slot heap ");
    put_u(SLOT_HEAP >> 20); put_s(" MiB each\n");
}

void notified(microkit_channel ch) {
    uint64_t t = now();
    switch (phase) {
    case BOOT:
        if (++ready == NSLOTS) {
            bench("pool_all_slots_ready_since_reset_us", t * 1000000 / freq(), "us");
            /* wipe cost */
            uint64_t w0 = now(); wipe(0); uint64_t w1 = now();
            bench("wipe_slot_heap_4MiB_ns", ticks_to_ns(w1 - w0), "ns");
            phase = PING; count = 0; *cmd(0) = 1; t0 = now(); microkit_notify(0);
        }
        break;
    case PING:
        if (++count < PINGS) { microkit_notify(0); break; }
        bench("notify_roundtrip_avg_ns", ticks_to_ns(t - t0) / PINGS, "ns");
        phase = PPC; *cmd(0) = 2; microkit_notify(0);
        break;
    case PPC:  /* slot notifies after its ppcall benchmark has fully returned */
        start_restarts();
        break;
    case RESTART: {
        uint64_t dt = t - t0; t_total += dt; if (dt < t_min) t_min = dt;
        if (++count < RESTARTS) { t0 = now(); restart_slot(0); break; }
        bench("slot_restart_to_ready_avg_ns", ticks_to_ns(t_total) / RESTARTS, "ns");
        bench("slot_restart_to_ready_min_ns", ticks_to_ns(t_min), "ns");
        /* restart + wipe = what a 'clean slot for the next tenant' costs at minimum */
        uint64_t w0 = now(); wipe(0); restart_slot(0); t0 = w0;
        phase = DONE;
        break;
    }
    case DONE:
        bench("slot_wipe4MiB_plus_restart_ns", ticks_to_ns(t - t0), "ns");
        put_s("SPARK isolation probe done\n");
        break;
    default: break;
    }
}

microkit_msginfo protected(microkit_channel ch, microkit_msginfo msginfo) {
    if (microkit_msginfo_get_label(msginfo) == 2) {
        bench("ppcall_roundtrip_avg_ns", ticks_to_ns(microkit_mr_get(0)), "ns");
    }
    return microkit_msginfo_new(0, 0);
}

seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo) {
    put_s("SUPER: FAULT in slot "); put_u(child);
    put_s(" label "); put_u(microkit_msginfo_get_label(msginfo));
    put_s(" mr0 "); put_u(microkit_mr_get(0)); put_s(" mr1 "); put_u(microkit_mr_get(1));
    put_s(" mr2 "); put_u(microkit_mr_get(2)); put_s(" mr3 "); put_u(microkit_mr_get(3)); put_c('\n');
    return seL4_False;
}
