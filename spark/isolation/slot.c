/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* A tenant slot PD. On every (re)start it reports "ready" to the supervisor.
 * On notification: either echo back (ping-pong) or run a protected-call benchmark. */
#include "common.h"
uintptr_t uart_base = 1;  /* unused here */
#define SUPER 0
#define PPC_ITERS 1000

void init(void) { microkit_notify(SUPER); }

void notified(microkit_channel ch) {
    uint64_t cmd = 0;
    /* command is in a shared word written by the supervisor */
    extern volatile uint64_t *cmd_word_ptr(void);
    cmd = *cmd_word_ptr();
    if (cmd == 1) {               /* ping */
        microkit_notify(SUPER);
    } else if (cmd == 2) {        /* protected procedure call benchmark */
        uint64_t t0 = now();
        for (int i = 0; i < PPC_ITERS; i++) {
            microkit_ppcall(SUPER, microkit_msginfo_new(1, 0));
        }
        uint64_t dt = now() - t0;
        microkit_mr_set(0, dt / PPC_ITERS);
        microkit_ppcall(SUPER, microkit_msginfo_new(2, 1));
        *cmd_word_ptr() = 0;
        microkit_notify(SUPER);
    }
}

uintptr_t cmd_vaddr = 1;
volatile uint64_t *cmd_word_ptr(void) { return (volatile uint64_t *)cmd_vaddr; }
