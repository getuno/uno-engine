/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* seL4 system calls for the Rust cell (libsel4 is header-only here). The cell's only caps are its
 * notification (wait) and a badged endpoint to the manager (signal "ready"). */
#include <stddef.h>
#include <stdint.h>
#include <sel4/sel4.h>
#include "spark_cell_abi.h"

seL4_IPCBuffer *__sel4_ipc_buffer = (seL4_IPCBuffer *)CELL_VA_IPCBUF;

void cell_wait(void) { seL4_Wait(CELL_CAP_NTFN, NULL); }
void cell_signal(void) { seL4_Send(CELL_CAP_MGR, seL4_MessageInfo_new(0, 0, 0, 0)); }

uint64_t cell_now(void)
{
#if defined(__aarch64__)
    uint64_t v;
    __asm__ volatile("isb; mrs %0, cntpct_el0" : "=r"(v));
    return v;
#else
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#endif
}

uint64_t cell_freq(void)
{
#if defined(__aarch64__)
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
#else
    /* x86: the cell cannot read bootinfo; the manager passes the TSC frequency another way. On
     * aarch64 (the bring-up target) this path is unused. */
    return 1000000000ull;
#endif
}
