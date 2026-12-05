/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark: polled 16550 UART behind an x86 I/O port capability (Microkit <ioport>).
 *
 * SPARK_COM_PORT is a build option (cells/Makefile, hello/Makefile): COM1 0x3f8 by default, COM2
 * 0x2f8 on servers whose Serial-over-LAN is wired to the second port. The PD must own the UART's 8
 * registers as <ioport id="SPARK_COM_IOPORT_ID" addr="SPARK_COM_PORT" size="8" />.
 *
 * A release kernel never touches the UART, so com_init() programs it itself (115200 8N1, FIFOs):
 * whatever firmware or GRUB left there (or nothing at all) does not matter. */
#pragma once
#include <stdint.h>
#include <microkit.h>

#ifndef SPARK_COM_PORT
#define SPARK_COM_PORT 0x3f8
#endif
#ifndef SPARK_COM_IOPORT_ID
#define SPARK_COM_IOPORT_ID 0
#endif

#define COM_THR 0 /* transmit holding register (DLAB = 0); divisor latch low (DLAB = 1) */
#define COM_IER 1 /* interrupt enable (DLAB = 0); divisor latch high (DLAB = 1) */
#define COM_FCR 2 /* FIFO control (write) */
#define COM_LCR 3 /* line control */
#define COM_MCR 4 /* modem control */
#define COM_LSR 5 /* line status */
#define COM_LSR_THRE 0x20 /* transmit holding register empty */
#define COM_LSR_TEMT 0x40 /* transmitter (FIFO and shift register) empty */

static inline uint8_t com_in(unsigned reg)
{
    return microkit_x86_ioport_read_8(SPARK_COM_IOPORT_ID, SPARK_COM_PORT + reg);
}
static inline void com_out(unsigned reg, uint8_t v)
{
    microkit_x86_ioport_write_8(SPARK_COM_IOPORT_ID, SPARK_COM_PORT + reg, v);
}

/* Wait (bounded) until everything sent so far has left the shift register. An absent UART reads
 * 0xff, so this never hangs on a machine without one. */
static inline void com_drain(void)
{
    for (unsigned i = 0; i < 1000000 && !(com_in(COM_LSR) & COM_LSR_TEMT); i++) {}
}

/* 115200 baud, 8 data bits, no parity, 1 stop bit, FIFOs on, no interrupts (we poll). Drains first
 * so bytes still in flight from GRUB or a debug kernel are not cut by the divisor change. */
static inline void com_init(void)
{
    com_drain();
    com_out(COM_IER, 0x00);  /* no UART interrupts */
    com_out(COM_LCR, 0x80);  /* DLAB = 1: the next two registers are the divisor latch */
    com_out(COM_THR, 0x01);  /* divisor 1 = 115200 baud (1.8432 MHz / 16 / 1) */
    com_out(COM_IER, 0x00);  /* divisor high byte */
    com_out(COM_LCR, 0x03);  /* DLAB = 0; 8N1 */
    com_out(COM_FCR, 0x07);  /* enable FIFOs, clear receive and transmit FIFOs */
    com_out(COM_MCR, 0x03);  /* DTR + RTS; OUT2 off, so no IRQ reaches the PIC/IOAPIC */
}

static inline void com_putc(char c)
{
    while (!(com_in(COM_LSR) & COM_LSR_THRE)) {}
    com_out(COM_THR, (uint8_t)c);
}
