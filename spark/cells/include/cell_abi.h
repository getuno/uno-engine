/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark cells: the contract between the cell manager and a cell program.
 *
 * A cell is a dynamically created seL4 protection domain: its own VSpace, CSpace,
 * TCB and scheduling context, all retyped from one untyped "arena" that the manager
 * revokes to destroy the cell. Same virtual layout on aarch64 and x86_64. */
#pragma once

/* ------------------------------------------------------------ virtual layout */
#define CELL_VA_TEXT      0x00400000ul  /* shared RX: program text+rodata (+.data load image), 2 MiB pages */
#define CELL_VA_DATA      0x01000000ul  /* private RW, XN: .data + .bss, fresh zeroed frames */
#define CELL_VA_SHARED    0x02000000ul  /* private RW, XN: request/response page, also mapped in the manager */
#define CELL_VA_MODULE    0x03000000ul  /* shared RX: AOT-compiled WASM module (.cwasm), 2 MiB pages */
#define CELL_VA_HEAP      0x04000000ul  /* private RW, XN: heap, 2 MiB pages */
#define CELL_VA_STACK_TOP 0x3e000000ul  /* private RW, XN: stack grows down; page below is unmapped */
#define CELL_VA_IPCBUF    0x3ffff000ul  /* private RW, XN: seL4 IPC buffer */

/* ------------------------------------------------------------ cell CSpace (radix 4, guard 60) */
#define CELL_CAP_NTFN 1  /* own notification, Wait for "request ready" */
#define CELL_CAP_MGR  2  /* badged endpoint to the manager, Send = "response ready" */
#define CELL_CNODE_BITS 4

/* Initial registers: pc = entry, sp = CELL_VA_STACK_TOP, arg0..arg3 below. */
#define CELL_ARG_HEAP_SIZE   0
#define CELL_ARG_MODULE_SIZE 1

#define CELL_EXEC_OK 0xe1ecul  /* result of CMD_EXEC_* when the data was executable */

/* ------------------------------------------------------------ request page */
enum cell_cmd {
    CMD_PING = 1,       /* answer immediately (manager <-> cell switch cost) */
    CMD_SUM = 2,        /* sum 0..arg0 (tiny compute) */
    CMD_TOUCH = 3,      /* load from address arg0 (isolation test: unmapped / foreign) */
    CMD_SPIN = 4,       /* loop forever (budget / watchdog test) */
    CMD_WRITE_TEXT = 5, /* store into own code (W^X test) */
    CMD_EXEC_DATA = 6,  /* jump into own heap/data (W^X test) */
    CMD_FLOOD = 7,      /* answer, then keep sending to the manager (protocol abuse test) */
    CMD_EXEC_AT = 8,    /* write a "ret" at arg0 (0: on own stack) and call it (W^X tests) */
    CMD_WASM_RUN = 16,  /* WASM: fresh instance, call export arg0 ("noop"/"run"/"fib") with arg1 */
    CMD_WASM_STATS = 17,/* WASM: report heap use */
};

enum cell_status { ST_OK = 1, ST_ERR = 2 };

#define CELL_LOG_MAX 512
struct cell_page {
    unsigned long seq;         /* request number, echoed back */
    unsigned long cmd;
    unsigned long arg[4];
    unsigned long status;
    unsigned long result[4];   /* result[0] = value; extra timing in ticks by the cell */
    unsigned long init_ticks;  /* cell-side one-off init cost (runtime + module), 0 if none */
    unsigned long log_len;
    char log[CELL_LOG_MAX];
};
