/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm V13: a keyboard controller (i8042) for one thing — Ctrl+Alt+Del from the manager (uno-ctl
 * POWER action 2, docs/V13_VMM_REPORT.md §2.2). Just enough of the controller and of an AT keyboard
 * for Linux's i8042 and atkbd drivers to attach: self-test, command byte, the keyboard interface, the
 * keyboard's reset / identify / enable commands with their acknowledgements, an output FIFO raised to the
 * guest one byte per IRQ 1. No mouse (the AUX tests fail the way Linux expects of a controller without
 * one). The pulse-output-port command 0xFE is a machine reset request for the VMM.
 * Free of libvmm: the owner registers the two I/O ports and gives the IRQ 1 callback.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define I8042_DATA_PORT 0x60
#define I8042_CMD_PORT 0x64
#define I8042_FIFO 16

/* Raise IRQ 1 (edge). False: the guest has it masked (the controller's byte stays in the FIFO). */
typedef bool (*i8042_irq_fn_t)(void *cookie);

struct i8042 {
    uint8_t fifo[I8042_FIFO];
    unsigned head, len;
    uint8_t cmd_byte;      /* controller command byte: bit 0 keyboard IRQ, bit 4 keyboard disabled, bit 6 translate */
    uint8_t pending_cmd;   /* controller command waiting for its data byte (0x60, 0xD1..0xD4), 0 none */
    uint8_t kbd_pending;   /* keyboard command waiting for its parameter (0xED, 0xF0, 0xF3), 0 none */
    uint8_t scancode_set;
    bool last_was_cmd;     /* status bit 3 */
    bool scanning;         /* keyboard enabled (0xF4) */
    bool reset_request;    /* 0xFE / output port bit 0 low: the guest asks for a machine reset */
    uint64_t irq_masked;   /* IRQ 1 raised while the guest had it masked */
    uint64_t reads, writes;
    i8042_irq_fn_t irq;
    void *cookie;
};

void i8042_init(struct i8042 *k, i8042_irq_fn_t irq, void *cookie);
uint8_t i8042_read(struct i8042 *k, uint16_t port);
void i8042_write(struct i8042 *k, uint16_t port, uint8_t val);

enum i8042_press { I8042_DELIVERED = 0, I8042_NO_DRIVER = 1, I8042_IRQ_MASKED = 2, I8042_FIFO_FULL = 3 };
/* Press and release Ctrl+Alt+Del (set 1: 1D 38 53, D3 B8 9D). Delivered if the guest's keyboard driver
 * is up (port enabled, IRQ 1 on, scanning), the FIFO has room for all six bytes (else FIFO_FULL: the guest
 * does not read its keyboard, nothing is queued) and the first IRQ went through. */
enum i8042_press i8042_ctrl_alt_del(struct i8042 *k);
/* The guest asked for a reset (0xFE); cleared by the call. */
bool i8042_take_reset(struct i8042 *k);
