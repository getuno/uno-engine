/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <string.h>
#include "i8042.h"

#define CTR_KBDINT 0x01
#define CTR_SYSFLAG 0x04
#define CTR_KBDDIS 0x10
#define CTR_XLATE 0x40

#define ACK 0xFA
#define BAT_OK 0xAA

void i8042_init(struct i8042 *k, i8042_irq_fn_t irq, void *cookie)
{
    memset(k, 0, sizeof(*k));
    k->cmd_byte = CTR_KBDDIS | CTR_XLATE | CTR_SYSFLAG;
    k->scancode_set = 2;
    k->irq = irq;
    k->cookie = cookie;
}

static void raise(struct i8042 *k)
{
    if (k->len > 0 && (k->cmd_byte & CTR_KBDINT) && k->irq && !k->irq(k->cookie)) {
        k->irq_masked++;
    }
}

static void push(struct i8042 *k, uint8_t b)
{
    if (k->len == I8042_FIFO) {
        return; /* the guest does not read: drop (a real controller overruns too) */
    }
    k->fifo[(k->head + k->len) % I8042_FIFO] = b;
    k->len++;
    if (k->len == 1) {
        raise(k);
    }
}

static void keyboard_command(struct i8042 *k, uint8_t v)
{
    if (k->kbd_pending) {
        uint8_t cmd = k->kbd_pending;
        k->kbd_pending = 0;
        push(k, ACK);
        if (cmd == 0xF0) {
            if (v == 0) {
                push(k, k->scancode_set);
            } else if (v <= 3) {
                k->scancode_set = v;
            }
        }
        return;
    }
    switch (v) {
    case 0xFF: /* reset: ACK, then the self-test passed */
        k->scanning = false;
        k->scancode_set = 2;
        push(k, ACK);
        push(k, BAT_OK);
        break;
    case 0xF2: /* identify: an MF2 keyboard behind a translating controller */
        push(k, ACK);
        push(k, 0xAB);
        push(k, 0x83);
        break;
    case 0xF4:
        k->scanning = true;
        push(k, ACK);
        break;
    case 0xF5: /* disable + defaults */
        k->scanning = false;
        push(k, ACK);
        break;
    case 0xF6: /* defaults */
        push(k, ACK);
        break;
    case 0xED: /* LEDs */
    case 0xF0: /* scancode set */
    case 0xF3: /* typematic */
        k->kbd_pending = v;
        push(k, ACK);
        break;
    case 0xEE: /* echo */
        push(k, 0xEE);
        break;
    default:
        push(k, ACK);
        break;
    }
}

uint8_t i8042_read(struct i8042 *k, uint16_t port)
{
    k->reads++;
    if (port == I8042_CMD_PORT) {
        /* status: bit 0 output buffer full, bit 2 system flag, bit 3 last write was a command, bit 4 keyboard unlocked */
        return (k->len > 0 ? 0x01 : 0) | (k->cmd_byte & CTR_SYSFLAG) | (k->last_was_cmd ? 0x08 : 0) | 0x10;
    }
    if (k->len == 0) {
        return 0;
    }
    uint8_t b = k->fifo[k->head];
    k->head = (k->head + 1) % I8042_FIFO;
    k->len--;
    raise(k); /* the next byte, one IRQ each */
    return b;
}

void i8042_write(struct i8042 *k, uint16_t port, uint8_t v)
{
    k->writes++;
    if (port == I8042_CMD_PORT) {
        k->last_was_cmd = true;
        k->pending_cmd = 0; /* a new command cancels a parameter still awaited (CBMC: 0xD1, 0xAE, 0x60<-0xF4 used to reset) */
        switch (v) {
        case 0x20: /* read command byte */
            push(k, k->cmd_byte);
            break;
        case 0x60: /* write command byte */
        case 0xD1: /* write output port */
        case 0xD2: /* write keyboard output buffer */
        case 0xD3: /* write mouse output buffer (loopback) */
        case 0xD4: /* write to the mouse */
            k->pending_cmd = v;
            break;
        case 0xA7: /* disable mouse port */
        case 0xA8: /* enable mouse port */
            break;
        case 0xA9: /* test mouse port: 0x01 = clock line stuck low ("no AUX port" to Linux) */
            push(k, 0x01);
            break;
        case 0xAA: /* self-test */
            k->cmd_byte |= CTR_SYSFLAG;
            push(k, 0x55);
            break;
        case 0xAB: /* test keyboard port: fine */
            push(k, 0x00);
            break;
        case 0xAD:
            k->cmd_byte |= CTR_KBDDIS;
            break;
        case 0xAE:
            k->cmd_byte &= ~CTR_KBDDIS;
            break;
        case 0xFE: /* pulse output port bit 0: machine reset */
            k->reset_request = true;
            break;
        default: /* 0xC0 read input port, 0xD0 read output port, 0xF0..0xFD pulses: nothing to say */
            if (v == 0xD0) {
                push(k, 0x01 | 0x02); /* output port: reset line high, A20 on */
            } else if (v == 0xC0) {
                push(k, 0x00);
            }
            break;
        }
        return;
    }
    k->last_was_cmd = false;
    if (k->pending_cmd) {
        uint8_t cmd = k->pending_cmd;
        k->pending_cmd = 0;
        switch (cmd) {
        case 0x60:
            k->cmd_byte = v;
            raise(k); /* an interrupt just enabled with a byte waiting */
            break;
        case 0xD1:
            if (!(v & 0x01)) {
                k->reset_request = true;
            }
            break;
        case 0xD2:
            push(k, v);
            break;
        default: /* 0xD3 loopback, 0xD4 to the mouse: no mouse, no answer (Linux times out, as expected) */
            break;
        }
        return;
    }
    keyboard_command(k, v);
}

enum i8042_press i8042_ctrl_alt_del(struct i8042 *k)
{
    static const uint8_t keys[] = { 0x1D, 0x38, 0x53, 0xD3, 0xB8, 0x9D };
    if ((k->cmd_byte & CTR_KBDDIS) || !(k->cmd_byte & CTR_KBDINT) || !k->scanning) {
        return I8042_NO_DRIVER;
    }
    if (I8042_FIFO - k->len < sizeof(keys)) {
        return I8042_FIFO_FULL; /* the guest is not draining the FIFO: a partial sequence would stick Ctrl+Alt (CBMC) */
    }
    uint64_t masked = k->irq_masked;
    for (unsigned i = 0; i < sizeof(keys); i++) {
        push(k, keys[i]);
    }
    return k->irq_masked != masked ? I8042_IRQ_MASKED : I8042_DELIVERED;
}

bool i8042_take_reset(struct i8042 *k)
{
    bool r = k->reset_request;
    k->reset_request = false;
    return r;
}
