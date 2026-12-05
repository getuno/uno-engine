/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for v13/i8042.c (docs/VERIFICATION_MAP.md §4 (b)3). After i8042_init(), a sequence of
 * KB_STEPS nondeterministic operations: read 0x60 / read 0x64 / write 0x60 v / write 0x64 v (v nondet),
 * i8042_ctrl_alt_del(), i8042_take_reset(); the IRQ callback is either NULL or a stub whose answer (guest
 * has IRQ 1 masked or not) is nondeterministic at every call. After every step:
 *   - the FIFO indices stay inside fifo[] (len <= 16, head < 16); the command latches hold only the
 *     documented values; scancode_set stays 1..3;
 *   - status port: bit 0 (output buffer full) == "the FIFO holds a byte", bit 3 == last write was a command,
 *     bit 2 == command byte's system flag, bit 4 set, bit 5 (AUX) clear; a status read changes nothing;
 *   - a data read returns the oldest byte and removes exactly it, or 0 and nothing when empty;
 *   - reset_request becomes true exactly through 0x64 <- 0xFE or 0x64 <- 0xD1 followed by 0x60 <- v with
 *     bit 0 clear, and i8042_take_reset() returns it once and clears it;
 *   - i8042_ctrl_alt_del(): NO_DRIVER iff the port is disabled, IRQ 1 off in the command byte or the
 *     keyboard not scanning — then the FIFO is untouched; otherwise the bytes appended are, in order, the
 *     documented set-1 sequence 1D 38 53 D3 B8 9D (as many as fit), and IRQ_MASKED iff an IRQ was refused.
 * A second scenario drives the controller the way Linux's i8042/atkbd do (enable port, IRQ on, 0xF4), then
 * types Ctrl+Alt+Del and reads the six bytes back.
 * No OOB, no arithmetic overflow, every loop bounded (--unwinding-assertions) come from CBMC's own checks.
 *
 * -DKB_EXPECT_FAIL adds assertions expected to fail: (1) "DELIVERED implies all six bytes were queued" — it
 * does not hold when the FIFO has fewer than six free slots (i8042.c:86 drops silently, i8042.c:249 still
 * reports I8042_DELIVERED); (2) "a command without a data byte abandons a pending 0x60 / 0xD1..0xD4" — the
 * code keeps the latch (i8042.c:180) until the next 0x60 write (i8042.c:215), so 0xD1, 0xAE, 0xF4 is taken as
 * a machine reset; (3) reachability witnesses.
 */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "../../v13/i8042.h"

#ifndef KB_STEPS
#define KB_STEPS 8
#endif

bool nondet_bool(void);
uint8_t nondet_uint8_t(void);

static unsigned irq_calls, irq_refused;
static bool irq_stub(void *cookie)
{
    (void)cookie;
    irq_calls++;
    bool ok = nondet_bool(); /* false: the guest has IRQ 1 masked */
    if (!ok) {
        irq_refused++;
    }
    return ok;
}

static const uint8_t CAD[6] = { 0x1D, 0x38, 0x53, 0xD3, 0xB8, 0x9D };

static void invariants(const struct i8042 *k)
{
    __CPROVER_assert(k->len <= I8042_FIFO, "inv: FIFO length within the buffer");
    __CPROVER_assert(k->head < I8042_FIFO, "inv: FIFO head within the buffer");
    __CPROVER_assert(k->pending_cmd == 0 || k->pending_cmd == 0x60 || (k->pending_cmd >= 0xD1 && k->pending_cmd <= 0xD4),
                     "inv: controller latch holds only 0x60 / 0xD1..0xD4");
    __CPROVER_assert(k->kbd_pending == 0 || k->kbd_pending == 0xED || k->kbd_pending == 0xF0 || k->kbd_pending == 0xF3,
                     "inv: keyboard latch holds only 0xED / 0xF0 / 0xF3");
    __CPROVER_assert(k->scancode_set >= 1 && k->scancode_set <= 3, "inv: scancode set 1..3");
}

static bool driver_up(const struct i8042 *k)
{
    return !(k->cmd_byte & 0x10) && (k->cmd_byte & 0x01) && k->scanning;
}

static void random_sequence(void)
{
    struct i8042 k;
    bool with_irq = nondet_bool();
    i8042_init(&k, with_irq ? irq_stub : NULL, NULL);
    invariants(&k);
    __CPROVER_assert(k.len == 0 && k.head == 0 && !k.reset_request && !k.scanning, "init: empty, no reset, not scanning");
    __CPROVER_assert(k.cmd_byte == 0x54, "init: keyboard disabled, translate, system flag; IRQ off");

    for (unsigned step = 0; step < KB_STEPS; step++) {
        struct i8042 b = k; /* the state before the step */
        unsigned refused_before = irq_refused;
        uint8_t op = nondet_uint8_t();
        __CPROVER_assume(op < 6);
        if (op == 0) { /* status */
            uint8_t s = i8042_read(&k, I8042_CMD_PORT);
            __CPROVER_assert((s & 0x01) == (b.len > 0 ? 1 : 0), "status: OBF iff the FIFO holds a byte");
            __CPROVER_assert(((s >> 2) & 1) == ((b.cmd_byte >> 2) & 1), "status: bit 2 = system flag of the command byte");
            __CPROVER_assert(((s >> 3) & 1) == (b.last_was_cmd ? 1 : 0), "status: bit 3 = last write was a command");
            __CPROVER_assert((s & 0x10) && !(s & 0x20) && !(s & 0xC2), "status: bit 4 set, AUX / timeout / parity / IBF clear");
            __CPROVER_assert(k.len == b.len && k.head == b.head && memcmp(k.fifo, b.fifo, sizeof(k.fifo)) == 0,
                             "status: reading it changes nothing in the FIFO");
            __CPROVER_assert(k.reads == b.reads + 1 && k.writes == b.writes, "status: counted as a read");
            __CPROVER_assert(k.reset_request == b.reset_request, "status: no reset from a read");
        } else if (op == 1) { /* data */
            uint8_t d = i8042_read(&k, I8042_DATA_PORT);
            if (b.len == 0) {
                __CPROVER_assert(d == 0 && k.len == 0 && k.head == b.head, "data read, empty: 0 and nothing changes");
            } else {
                __CPROVER_assert(d == b.fifo[b.head], "data read: the oldest byte");
                __CPROVER_assert(k.len == b.len - 1 && k.head == (b.head + 1) % I8042_FIFO, "data read: exactly one byte consumed");
            }
            __CPROVER_assert(k.reset_request == b.reset_request, "data read: no reset from a read");
        } else if (op == 2) { /* controller command */
            uint8_t v = nondet_uint8_t();
            i8042_write(&k, I8042_CMD_PORT, v);
            __CPROVER_assert(k.last_was_cmd, "cmd write: status bit 3 set");
            __CPROVER_assert(k.reset_request == (b.reset_request || v == 0xFE), "cmd write: reset request exactly by 0xFE");
            __CPROVER_assert(k.len >= b.len && k.len <= b.len + 1 && k.len <= I8042_FIFO, "cmd write: at most one byte answered");
            __CPROVER_assert(k.head == b.head, "cmd write: nothing consumed");
            /* since 20.10 (fix after the first CBMC run): any command cancels a pending parameter, as on a real 8042 */
            __CPROVER_assert(k.pending_cmd == ((v == 0x60 || (v >= 0xD1 && v <= 0xD4)) ? v : 0),
                             "cmd write: latch set by 0x60 / 0xD1..0xD4, cleared by any other command");
            __CPROVER_assert(k.kbd_pending == b.kbd_pending && k.scanning == b.scanning, "cmd write: keyboard state untouched");
            __CPROVER_assert(v != 0xFE || k.len == b.len, "cmd write 0xFE: no byte produced");
            __CPROVER_assert(k.writes == b.writes + 1 && k.reads == b.reads, "cmd write: counted as a write");
        } else if (op == 3) { /* data port write */
            uint8_t v = nondet_uint8_t();
            i8042_write(&k, I8042_DATA_PORT, v);
            __CPROVER_assert(!k.last_was_cmd, "data write: status bit 3 clear");
            __CPROVER_assert(k.reset_request == (b.reset_request || (b.pending_cmd == 0xD1 && !(v & 1))),
                             "data write: reset request exactly by 0xD1 + output port bit 0 low");
            __CPROVER_assert(k.pending_cmd == 0, "data write: controller latch consumed");
            __CPROVER_assert(k.len >= b.len && k.len <= b.len + 3 && k.len <= I8042_FIFO, "data write: at most three bytes answered");
            __CPROVER_assert(k.head == b.head, "data write: nothing consumed");
            if (b.pending_cmd == 0x60) {
                __CPROVER_assert(k.cmd_byte == v, "data write after 0x60: command byte written verbatim");
            }
            if (b.pending_cmd == 0) {
                __CPROVER_assert(k.len > b.len || b.len == I8042_FIFO, "keyboard command: always answered (ACK / echo) unless the FIFO is full");
            }
        } else if (op == 4) { /* Ctrl+Alt+Del from the manager */
            enum i8042_press r = i8042_ctrl_alt_del(&k);
            __CPROVER_assert(r == I8042_DELIVERED || r == I8042_NO_DRIVER || r == I8042_IRQ_MASKED || r == I8042_FIFO_FULL,
                             "cad: a documented result");
            __CPROVER_assert((r == I8042_NO_DRIVER) == !driver_up(&b), "cad: NO_DRIVER iff port disabled, IRQ off or not scanning");
            __CPROVER_assert((r == I8042_FIFO_FULL) == (driver_up(&b) && I8042_FIFO - b.len < 6),
                             "cad: FIFO_FULL iff the driver is up and fewer than six bytes fit (since 20.10)");
            if (r == I8042_NO_DRIVER || r == I8042_FIFO_FULL) {
                __CPROVER_assert(k.len == b.len && k.head == b.head && memcmp(k.fifo, b.fifo, sizeof(k.fifo)) == 0,
                                 "cad, not typed: FIFO untouched");
                __CPROVER_assert(irq_refused == refused_before, "cad, not typed: no IRQ attempted");
            } else {
                __CPROVER_assert(k.len == b.len + 6, "cad: all six bytes are queued (DELIVERED or IRQ_MASKED)");
                __CPROVER_assert(k.head == b.head, "cad: nothing consumed");
                for (unsigned j = 0; j < 6; j++) {
                    __CPROVER_assert(k.fifo[(b.head + b.len + j) % I8042_FIFO] == CAD[j], "cad: bytes are 1D 38 53 D3 B8 9D in order");
                }
                __CPROVER_assert((r == I8042_IRQ_MASKED) == (irq_refused != refused_before), "cad: IRQ_MASKED iff the guest refused an IRQ");
                __CPROVER_assert(k.irq_masked - b.irq_masked == irq_refused - refused_before, "cad: irq_masked counts the refusals");
            }
            __CPROVER_assert(k.reset_request == b.reset_request, "cad: no reset request");
        } else { /* take_reset */
            bool r = i8042_take_reset(&k);
            __CPROVER_assert(r == b.reset_request, "take_reset: returns the pending request");
            __CPROVER_assert(!k.reset_request, "take_reset: cleared");
            __CPROVER_assert(k.len == b.len && k.head == b.head, "take_reset: FIFO untouched");
        }
        invariants(&k);
        __CPROVER_assert(k.len > 0 || (i8042_read(&k, I8042_CMD_PORT) & 1) == 0, "inv: OBF clear when empty");
        if (!with_irq) {
            __CPROVER_assert(k.irq_masked == 0 && irq_refused == 0, "no IRQ callback: nothing is ever counted as masked");
        }
    }
#ifdef KB_EXPECT_FAIL
    __CPROVER_assert(!(k.reset_request), "REACH: a reset request is reachable");
    __CPROVER_assert(k.len < I8042_FIFO, "REACH: a full FIFO is reachable");
    __CPROVER_assert(!(driver_up(&k)), "REACH: a driver-up state is reachable");
#endif
}

/* The way Linux brings the keyboard up, then Ctrl+Alt+Del is read back byte by byte. */
static void linux_like_scenario(void)
{
    struct i8042 k;
    i8042_init(&k, irq_stub, NULL);
    __CPROVER_assert(i8042_ctrl_alt_del(&k) == I8042_NO_DRIVER, "scenario: no driver right after init");
    i8042_write(&k, I8042_CMD_PORT, 0xAA);                      /* self-test */
    __CPROVER_assert(i8042_read(&k, I8042_DATA_PORT) == 0x55, "scenario: self-test answers 0x55");
    i8042_write(&k, I8042_CMD_PORT, 0xAB);                      /* keyboard port test */
    __CPROVER_assert(i8042_read(&k, I8042_DATA_PORT) == 0x00, "scenario: keyboard port test fine");
    i8042_write(&k, I8042_CMD_PORT, 0xAE);                      /* enable keyboard port */
    i8042_write(&k, I8042_CMD_PORT, 0x60);
    i8042_write(&k, I8042_DATA_PORT, 0x45);                     /* IRQ on, translate, system flag */
    __CPROVER_assert(i8042_ctrl_alt_del(&k) == I8042_NO_DRIVER, "scenario: still no driver (not scanning)");
    i8042_write(&k, I8042_DATA_PORT, 0xFF);                     /* keyboard reset */
    __CPROVER_assert(i8042_read(&k, I8042_DATA_PORT) == 0xFA, "scenario: reset ACK");
    __CPROVER_assert(i8042_read(&k, I8042_DATA_PORT) == 0xAA, "scenario: BAT ok");
    i8042_write(&k, I8042_DATA_PORT, 0xF4);                     /* enable scanning */
    __CPROVER_assert(i8042_read(&k, I8042_DATA_PORT) == 0xFA, "scenario: enable ACK");
    __CPROVER_assert((i8042_read(&k, I8042_CMD_PORT) & 1) == 0, "scenario: FIFO empty before the press");
    __CPROVER_assert(!i8042_take_reset(&k), "scenario: no reset so far");

    unsigned refused_before = irq_refused;
    enum i8042_press r = i8042_ctrl_alt_del(&k);
    __CPROVER_assert(r != I8042_NO_DRIVER, "scenario: the driver is up");
    __CPROVER_assert((r == I8042_IRQ_MASKED) == (irq_refused != refused_before), "scenario: IRQ_MASKED iff the stub refused");
    __CPROVER_assert(k.len == 6, "scenario: six bytes queued");
    for (unsigned j = 0; j < 6; j++) {
        __CPROVER_assert((i8042_read(&k, I8042_CMD_PORT) & 1) == 1, "scenario: OBF while bytes remain");
        __CPROVER_assert(i8042_read(&k, I8042_DATA_PORT) == CAD[j], "scenario: read back 1D 38 53 D3 B8 9D");
    }
    __CPROVER_assert((i8042_read(&k, I8042_CMD_PORT) & 1) == 0, "scenario: OBF clear after the six reads");
    __CPROVER_assert(!i8042_take_reset(&k), "scenario: Ctrl+Alt+Del is not a reset request");

    i8042_write(&k, I8042_CMD_PORT, 0xFE);                      /* the guest pulses the reset line */
    __CPROVER_assert(i8042_take_reset(&k), "scenario: 0xFE is reported once");
    __CPROVER_assert(!i8042_take_reset(&k), "scenario: ... and cleared");
    i8042_write(&k, I8042_CMD_PORT, 0xD1);
    i8042_write(&k, I8042_DATA_PORT, 0x02);                     /* output port: bit 0 low = reset */
    __CPROVER_assert(i8042_take_reset(&k), "scenario: output port bit 0 low is a reset request");
    i8042_write(&k, I8042_CMD_PORT, 0xD1);
    i8042_write(&k, I8042_DATA_PORT, 0x03);                     /* bit 0 high: no reset */
    __CPROVER_assert(!i8042_take_reset(&k), "scenario: output port bit 0 high is not");
}

/* The stale-latch scenario found by the first CBMC run (20.10, fixed the same day): 0xD1 (write output
 * port), then an unrelated command, then the keyboard command 0xF4 (enable scanning; bit 0 clear) — the
 * controller used to take 0xF4 as the output port value and raise a machine reset request. */
static void stale_latch_scenario(void)
{
    struct i8042 k;
    i8042_init(&k, irq_stub, NULL);
    i8042_write(&k, I8042_CMD_PORT, 0xD1);
    i8042_write(&k, I8042_CMD_PORT, 0xAE); /* enable keyboard port: no data byte follows this one */
    i8042_write(&k, I8042_DATA_PORT, 0xF4);
    __CPROVER_assert(!i8042_take_reset(&k), "LATCH: 0xD1, 0xAE, then 0xF4 to the keyboard is not a machine reset");
    __CPROVER_assert(k.scanning, "LATCH: ... and the keyboard is scanning");
}

int main(void)
{
    random_sequence();
    linux_like_scenario();
    stale_latch_scenario();
    return 0;
}
