/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm M1: test payload of a cell — an ordinary libmicrokit program, linked with cell.ld and
 * started by the VM manager at run time. What it does is chosen by cell_config.mode.
 */
#include <stdint.h>
#include <microkit.h>
#include "cell.h"

#define MODE_HELLO 1 /* report, then loop forever */
#define MODE_SPIN 2  /* loop forever */
#define MODE_COUNT 3 /* loop, reporting every so often */
#define MODE_WILD 4  /* write outside the cell's memory (arg picks where) */
#define MODE_RAM 5   /* check that RAM is zero, then fill RAM, .data and .bss with a pattern */
#define MODE_FORK 6  /* F1: arg 0 the source of a fork, arg 1 the fork (docs/F1_FORK_DESIGN.md) */

#define FORK_P0 0x5050505000000000ull /* the source's RAM before the fork */
#define FORK_P1 0x6161616100000000ull /* what the fork writes over all of it */
#define FORK_P2 0x7272727272727272ull /* the one word the source writes after the fork */

__attribute__((section(".cell_config"), used)) volatile struct cell_config cell_config;

#define DATA_INIT 0x1122334455667788ull
static volatile uint64_t data_word = DATA_INIT;
static volatile uint64_t bss_words[2048];

static uint64_t mgr_call(uint64_t op, uint64_t a0, uint64_t a1, uint64_t a2)
{
    microkit_mr_set(0, a0);
    microkit_mr_set(1, a1);
    microkit_mr_set(2, a2);
    return microkit_msginfo_get_label(microkit_ppcall(CELL_CH_MANAGER, microkit_msginfo_new(op, 3)));
}

static uint64_t self_checks(void)
{
    volatile uint64_t on_stack[64];
    uint64_t checks = 0, sum = 0;
    checks |= (cell_config.magic == CELL_MAGIC) << 0;
    checks |= (data_word == DATA_INIT) << 1;
    for (int i = 0; i < 2048; i++) {
        sum |= bss_words[i];
    }
    checks |= (sum == 0) << 2;
    for (int i = 0; i < 64; i++) {
        on_stack[i] = i;
    }
    checks |= (on_stack[63] == 63) << 3;
    return checks;
}

static void dirty_private_data(void)
{
    data_word = ~DATA_INIT;
    for (int i = 0; i < 2048; i++) {
        bss_words[i] = 0xdeadbeef00000000ull + i;
    }
}

static uint64_t ram_sum(volatile uint64_t *ram, uint64_t words)
{
    uint64_t sum = 0;
    for (uint64_t i = 0; i < words; i++) {
        sum += ram[i];
    }
    return sum;
}

static void spin(void)
{
    for (;;) {
        __asm__ volatile("pause");
    }
}

void init(void)
{
    uint64_t checks = self_checks();
    volatile uint64_t *ram = (volatile uint64_t *)cell_config.ram_hva;
    uint64_t ram_words = cell_config.ram_max / 8;

    dirty_private_data();
    switch (cell_config.mode) {
    case MODE_HELLO:
        mgr_call(TEST_OP_HELLO, cell_config.vm_id, checks, 0);
        spin();
        break;
    case MODE_SPIN:
        spin();
        break;
    case MODE_COUNT:
        for (uint64_t n = 1;; n++) {
            for (volatile uint64_t i = 0; i < 200000; i++) {
            }
            mgr_call(TEST_OP_TICK, n, checks, 0);
        }
        break;
    case MODE_WILD: {
        uint64_t target;
        switch (cell_config.arg) {
        case 0: target = 0x10; break;
        case 1: target = (uint64_t)&init; break;                       /* shared, read-only code */
        case 2: target = 0xffffffff80000000ull; break;                 /* the kernel */
        case 3: target = cell_config.ram_hva + cell_config.ram_max; break; /* just past its RAM */
        default: target = 0x4000000000ull; break;                      /* a window the manager uses */
        }
        mgr_call(TEST_OP_HELLO, cell_config.vm_id, checks, target);
        *(volatile uint64_t *)target = 0x5a5a5a5a5a5a5a5aull;
        /* not reached if the write faulted */
        mgr_call(TEST_OP_TICK, 0xbad, 0, 0);
        spin();
        break;
    }
    case MODE_RAM: {
        uint64_t nonzero = 0;
        for (uint64_t i = 0; i < ram_words; i++) {
            nonzero += ram[i] != 0;
        }
        mgr_call(TEST_OP_RAM, nonzero, ram_words * 8, checks);
        for (uint64_t i = 0; i < ram_words; i++) {
            ram[i] = 0xa5a5a5a500000000ull ^ i;
        }
        mgr_call(TEST_OP_RAM, 0, ram_words * 8, checks);
        spin();
        break;
    }
    case MODE_FORK:
        if (cell_config.arg == 0) {
            /* the source: fill RAM and report its sum; the manager forks it then. At tick 16 it
             * writes one word (copy on write) and reports the sum of its own RAM, which the fork's
             * writes must not have changed */
            for (uint64_t i = 0; i < ram_words; i++) {
                ram[i] = FORK_P0 ^ i;
            }
            mgr_call(TEST_OP_RAM, ram_sum(ram, ram_words), ram_words * 8, checks);
            for (uint64_t n = 1;; n++) {
                for (volatile uint64_t i = 0; i < 200000; i++) {
                }
                uint64_t sum = 0;
                if (n == 16) {
                    ram[0] = FORK_P2;
                    sum = ram_sum(ram, ram_words);
                }
                mgr_call(TEST_OP_TICK, n, sum, checks);
            }
        }
        /* the fork: the source's RAM as it was, then all of it overwritten (copy on write) */
        mgr_call(TEST_OP_RAM, ram_sum(ram, ram_words), ram_words * 8, checks);
        for (uint64_t i = 0; i < ram_words; i++) {
            ram[i] = FORK_P1 ^ i;
        }
        mgr_call(TEST_OP_RAM, ram_sum(ram, ram_words), ram_words * 8, checks);
        spin();
        break;
    default:
        break;
    }
}

void notified(microkit_channel ch)
{
}
