/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark broker PD (docs/NET_PHASE2.md), C half: the Microkit entry points and the hardware the
 * Rust half (src/lib.rs) reaches through bk_* functions.
 *
 * What this PD can touch, and nothing else: the two message rings shared with the cell manager, its
 * own heap, a channel to the manager, and its transport - the serial line (PL011 on aarch64, a 16550
 * on x86_64), or with SPARK_LINK_NET the two packet rings shared with the netlog PD (net.c). No untyped
 * memory, no scheduling control, no cell's memory or thread, no NIC. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>

#ifndef SPARK_LINK_NET
#define SPARK_LINK_NET 0
#endif
#define MGR_CH 1                  /* our end of the channel to the cell manager (gen_system.py) */
#define GD_CH 3                   /* our end of the channel to the guardian PD (gen_system.py guardian=1; 2 is netlog's) */
#define BK_RING_CAP (2ul << 20)   /* data bytes of each ring; 4 KiB of header before them */

#ifndef SPARK_COM_PORT
#define SPARK_COM_PORT 0x3f8
#endif

/* set by the Microkit tool (setvar_vaddr in the system description) */
uintptr_t bk_heap_base = 1, bk_heap_size = 1;
uintptr_t bk_in_base = 1;   /* broker -> manager */
uintptr_t bk_out_base = 1;  /* manager -> broker */
/* The data link's ring pair to the guardian PD (docs/DATA_LINK.md section 5; owner: the data service).
 * Left at 1 by a system without a guardian PD: then there is no data link and port+1 is not listened on. */
uintptr_t bk_gd_in_base = 1;   /* guardian -> broker */
uintptr_t bk_gd_out_base = 1;  /* broker -> guardian */
uintptr_t uart_base = 1;    /* aarch64: PL011 */

__attribute__((noreturn)) void broker_serial_main(void); /* Rust */

void bk_heap(uintptr_t *base, uintptr_t *size) { *base = bk_heap_base; *size = bk_heap_size; }
void bk_rings(uintptr_t *to_mgr, uintptr_t *from_mgr, uintptr_t *cap)
{
    *to_mgr = bk_in_base;
    *from_mgr = bk_out_base;
    *cap = BK_RING_CAP;
}
void bk_notify_mgr(void) { microkit_notify(MGR_CH); }
/* The guardian PD's rings, if the system has one (gen_system.py guardian=1). */
bool bk_rings_guardian(uintptr_t *to_gd, uintptr_t *from_gd, uintptr_t *cap)
{
    if (bk_gd_in_base <= 1 || bk_gd_out_base <= 1) return false;
    *to_gd = bk_gd_out_base;
    *from_gd = bk_gd_in_base;
    *cap = BK_RING_CAP;
    return true;
}
void bk_notify_guardian(void) { microkit_notify(GD_CH); }

#if SPARK_LINK_NET
/* ---------------------------------------------------------------- network (net.c) */
void bk_net_init(void);
void bk_net_event(void);

/* Restart. The cell manager restarts this PD when its heartbeat stops (a fault, a hang): it puts the
 * thread back at the entry point with the initial stack and nothing else, so our own memory still
 * holds whatever the last life left. The first thing every life does is make it the first life's
 * again, from a copy taken at the first start. The copy is of everything writable the loader put
 * there, .bss included: .bss is not all zeros at the first start (the Microkit tool writes this PD's
 * name and its sets of valid channels into libmicrokit's variables, which live there; a restart that
 * merely zeroed .bss left a broker whose microkit_notify() did nothing). The copy lives in a region of
 * its own (zero-filled by the kernel at boot, which is how the first start is told from a later one);
 * cell-system/Makefile checks at build time that the image fits it. The stack is not in .bss (Microkit
 * maps it separately), so this is safe to do here. */
#define BK_SNAP_SIZE 0x400000ul /* gen_system.py: bk_snap; Makefile: the size check */
#define BK_SNAP_MAGIC 0x70616e735f6b62ull
uintptr_t bk_snap_base = 1;
extern char __data_rel_ro_start[], _bss_end[]; /* microkit.ld: initialised data, then .bss */

static void first_state(void)
{
    struct snap { uint64_t magic, len, starts; uint8_t data[]; } *sn = (struct snap *)bk_snap_base;
    uint8_t *d = (uint8_t *)__data_rel_ro_start;
    size_t n = (size_t)((uint8_t *)_bss_end - d);
    if (sn->magic != BK_SNAP_MAGIC) {
        if (n > BK_SNAP_SIZE - sizeof *sn) for (;;) __builtin_trap();
        for (size_t i = 0; i < n; i++) sn->data[i] = d[i];
        sn->len = n;
        sn->starts = 0;
        sn->magic = BK_SNAP_MAGIC;
    } else {
        if (sn->len != n) for (;;) __builtin_trap();
        for (size_t i = 0; i < n; i++) d[i] = sn->data[i];
    }
    sn->starts++;
}
/* How many times this PD has started since the machine booted (1 = never restarted). */
uint64_t bk_starts(void) { return ((uint64_t *)bk_snap_base)[2]; }

void init(void)
{
    first_state();
    bk_net_init();
}
/* Any channel: netlog (packets, the 10 ms tick), the manager or the guardian (a frame to send, room in a ring). */
void notified(microkit_channel ch)
{
    (void)ch;
    bk_net_event();
}
#else
/* ---------------------------------------------------------------- serial line */
int bk_uart_getc(void)
{
#if defined(CONFIG_ARCH_AARCH64)
    volatile uint32_t *u = (volatile uint32_t *)uart_base;
    if (u[6] & (1 << 4)) return -1;       /* FR.RXFE: receive FIFO empty */
    return (int)(u[0] & 0xff);            /* DR */
#elif defined(CONFIG_ARCH_X86_64)
    if (!(microkit_x86_ioport_read_8(0, SPARK_COM_PORT + 5) & 0x01)) return -1;
    return microkit_x86_ioport_read_8(0, SPARK_COM_PORT);
#else
    return -1;
#endif
}
void bk_uart_putc(uint8_t c)
{
#if defined(CONFIG_ARCH_AARCH64)
    volatile uint32_t *u = (volatile uint32_t *)uart_base;
    while (u[6] & (1 << 5)) {}            /* FR.TXFF: transmit FIFO full */
    u[0] = (uint32_t)c;
#elif defined(CONFIG_ARCH_X86_64)
    while (!(microkit_x86_ioport_read_8(0, SPARK_COM_PORT + 5) & 0x20)) {}
    microkit_x86_ioport_write_8(0, SPARK_COM_PORT, c);
#else
    (void)c;
#endif
}

void init(void)
{
#if defined(CONFIG_ARCH_AARCH64)
    /* Enable the PL011 (UARTEN|TXE|RXE) so QEMU accepts our bytes on a line the silent release
     * kernel never configured; also set 8N1. Cosmetic in QEMU but correct for real hardware. */
    volatile uint32_t *u = (volatile uint32_t *)uart_base;
    u[0x30 / 4] = 0;                              /* CR: disable while configuring */
    u[0x2c / 4] = (1 << 4) | (3 << 5);            /* LCR_H: FIFO on, 8-bit */
    u[0x30 / 4] = (1 << 0) | (1 << 8) | (1 << 9); /* CR: UARTEN|TXE|RXE */
#endif
    broker_serial_main();
}

void notified(microkit_channel ch) { (void)ch; }
#endif
