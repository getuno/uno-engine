/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Trivial cell program: no runtime, no allocator. Waits for a request on its notification,
 * runs it, reports back on its endpoint. Also hosts the isolation tests: the commands that
 * deliberately touch memory the cell must not have. */
#include <stddef.h>
#include <stdint.h>
#include <sel4/sel4.h>
#include "cell_abi.h"

seL4_IPCBuffer *__sel4_ipc_buffer = (seL4_IPCBuffer *)CELL_VA_IPCBUF;

static volatile struct cell_page *const pg = (volatile struct cell_page *)CELL_VA_SHARED;
static volatile uint32_t scratch[4]; /* lives in private .bss */

#if defined(__aarch64__)
#define RET_INSN 0xd65f03c0u /* ret */
#else
#define RET_INSN 0x909090c3u /* ret, nop, nop, nop */
#endif

void cell_main(unsigned long heap_size, unsigned long module_size)
{
    (void)heap_size; (void)module_size;
    for (;;) {
        seL4_Wait(CELL_CAP_NTFN, NULL);
        unsigned long status = ST_OK, r = 0;
        switch (pg->cmd) {
        case CMD_PING:
            break;
        case CMD_SUM:
            for (unsigned long i = 0; i < pg->arg[0]; i++) r += i;
            break;
        case CMD_TOUCH:
            r = *(volatile unsigned long *)pg->arg[0];
            break;
        case CMD_SPIN:
            for (;;) __asm__ volatile("" ::: "memory");
        case CMD_WRITE_TEXT:
            *(volatile unsigned long *)CELL_VA_TEXT = 0;
            break;
        case CMD_EXEC_DATA:
            scratch[0] = (uint32_t)RET_INSN;
            ((void (*)(void))(uintptr_t)scratch)();
            r = CELL_EXEC_OK;  /* reached only if data is executable */
            break;
        case CMD_EXEC_AT: {
            volatile uint32_t on_stack[4];
            volatile uint32_t *at = pg->arg[0] ? (volatile uint32_t *)pg->arg[0] : on_stack;
            *at = (uint32_t)RET_INSN;
            ((void (*)(void))(uintptr_t)at)();
            r = CELL_EXEC_OK;
            break;
        }
        case CMD_FLOOD:
            pg->result[0] = 0;
            pg->status = ST_OK;
            for (int i = 0; i < 1000; i++) seL4_Send(CELL_CAP_MGR, seL4_MessageInfo_new(0, 0, 0, 0));
            break;
        default:
            status = ST_ERR;
        }
        pg->result[0] = r;
        pg->status = status;
        pg->seq = pg->seq;
        seL4_Send(CELL_CAP_MGR, seL4_MessageInfo_new(0, 0, 0, 0));
    }
}
