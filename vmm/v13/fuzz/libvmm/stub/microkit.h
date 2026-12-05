/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uno-vmm 8.1: a host stand-in for <microkit.h>, for fuzzing libvmm's virtio devices under libFuzzer.
 * The seL4 types come from the real SDK headers (x86_64_generic_svm, debug: CONFIG_DEBUG_BUILD as in the
 * cell VMM we ship); every Microkit call a virtio device makes lands in the harness (fuzz_common.c).
 */
#pragma once

#include <sel4/sel4.h>

typedef unsigned int microkit_channel;
typedef unsigned int microkit_child;
typedef unsigned int microkit_ioport;
typedef seL4_MessageInfo_t microkit_msginfo;

#define MICROKIT_MAX_CHANNELS 62
#define MICROKIT_PD_NAME_LENGTH 64

#define BASE_OUTPUT_NOTIFICATION_CAP 10

extern char microkit_name[MICROKIT_PD_NAME_LENGTH];
extern seL4_Bool microkit_have_signal;
extern seL4_CPtr microkit_signal_cap;
extern seL4_MessageInfo_t microkit_signal_msg;

void fuzz_microkit_notify(microkit_channel ch);
void microkit_dbg_putc(int c);
void microkit_dbg_puts(const char *s);

static inline void microkit_notify(microkit_channel ch)
{
    fuzz_microkit_notify(ch);
}

static inline void microkit_deferred_notify(microkit_channel ch)
{
    fuzz_microkit_notify(ch);
}

static inline void microkit_irq_ack(microkit_channel ch)
{
    (void)ch;
}

static inline void microkit_deferred_irq_ack(microkit_channel ch)
{
    (void)ch;
}

static inline microkit_msginfo microkit_ppcall(microkit_channel ch, microkit_msginfo msginfo)
{
    (void)ch;
    return msginfo;
}
