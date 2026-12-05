/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark cell system (docs/S1D_E2E.md): the contract between the manager and a cell.
 *
 * A cell is a dynamically created seL4 PD. Its virtual layout matches the cells spike
 * (cells/include/cell_abi.h) with one addition: a bundle region mapped read-only, and a larger
 * shared mailbox. The cell runs the real `spark-core` runtime; its only channel to the trusted
 * side is the mailbox page(s) + a notification (wait) + an endpoint (signal "ready").
 *
 * Memory (S1-E, docs §8): every private read-write region — .data/.bss, mailbox, heap, stack — is
 * a reserved window that starts unmapped. A touch faults to the manager, which maps the 64 KiB
 * cluster around it from a fresh, kernel-zeroed pool block charged to the cell's quota. */
#pragma once

/* ---------------------------------------------------------- virtual layout (cell side) */
/* Regions never overlap whatever the artifact size: code and bundle live above 4 GiB. */
#define CELL_VA_TEXT      0x00400000ul    /* shared RX: the cell program (spark-core runtime), 2 MiB pages, <= 12 MiB */
#define CELL_VA_DATA      0x01000000ul    /* private RW XN, on demand: .data + .bss, <= 16 MiB */
#define CELL_VA_MAILBOX   0x02000000ul    /* private RW XN, on demand: manager<->cell mailbox, also mapped in the manager */
#define CELL_VA_HEAP      0x04000000ul    /* private RW XN, on demand: runtime + guest heap, <= CELL_HEAP_MAX */
#define CELL_HEAP_MAX     0x38000000ul    /* 896 MiB: the cap tree holds every frame of the largest quota */
#define CELL_STACK_BYTES  0x00200000ul    /* stack window, on demand; the page below is never mapped */
#define CELL_VA_STACK_TOP 0x7e000000ul    /* private RW XN: stack grows down */
#define CELL_VA_IPCBUF    0x7ffff000ul    /* private RW XN: seL4 IPC buffer (mapped at creation) */
#define CELL_VA_MODULE    0x100000000ul   /* shared RX: the deploy's AOT artifact (.cwasm), <= 1 GiB */
#define CELL_VA_BUNDLE    0x180000000ul   /* shared RO XN: the deploy's file bundle blob, <= 512 MiB */

/* mailbox: one control struct + a byte buffer for one CellIn/CellOut (postcard). */
#define CELL_MAILBOX_BYTES (1u << 20)   /* 1 MiB: fits small bodies and host calls (chunking: later) */
#define CELL_BUF_OFF 64                 /* data starts after the control struct */
#define CELL_BUF_MAX (CELL_MAILBOX_BYTES - CELL_BUF_OFF)

/* CSpace of a cell (radix 4, guard 60): same as the spike. */
#define CELL_CAP_NTFN 1  /* own notification, Wait = "message ready" */
#define CELL_CAP_MGR  2  /* badged endpoint to the manager, Send = "reply ready" */
#define CELL_CNODE_BITS 4

/* Control struct at the start of the mailbox (all little-endian u64). The cell can write any of it
 * at any time: the manager reads `status`, `len` and `flags` once per exchange, bounded, and never
 * trusts the meter fields it writes itself. */
struct cell_ctrl {
    unsigned long seq;
    unsigned long status;  /* enum cell_status */
    unsigned long len;     /* CELL_IN/CELL_OUT: message bytes at CELL_BUF_OFF; CELL_MARK: mark kind */
    unsigned long flags;   /* cell -> manager: CELL_FATAL */
    unsigned long cpu_us;  /* manager -> cell: kernel CPU of this invocation (µs), as of the last tick/mark */
    unsigned long ticks;   /* manager -> cell: budget expiries this invocation (information) */
    unsigned long rsv;
    unsigned long epoch;   /* Wasmtime's epoch counter (external, read in place by compiled code);
                            * the manager advances it on every tick while the cell is stopped */
};

enum cell_status {
    CELL_EMPTY = 0,
    CELL_IN = 1,    /* manager wrote a CellIn of `len` bytes at CELL_BUF_OFF */
    CELL_OUT = 2,   /* cell wrote a CellOut of `len` bytes at CELL_BUF_OFF */
    CELL_MARK = 3,  /* cell asks for an exact CPU reading (len: 0 = invocation start, 1 = guest start) */
};
#define CELL_MARK_BEGIN 0
#define CELL_MARK_GUEST 1
#define CELL_FATAL 1ul  /* the cell runtime panicked: destroy the cell after its Done */
