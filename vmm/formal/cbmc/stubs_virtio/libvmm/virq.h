/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal virq.h stub for CBMC verification of libvmm virtio C files.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

typedef uint32_t irq_routing_info_t;
typedef void (*virq_ack_fn_t)(irq_routing_info_t irq_routing_info, void *cookie);

static inline bool virq_set_level(irq_routing_info_t irq_routing_info, bool level)
{
    (void)irq_routing_info;
    (void)level;
    return true;
}

static inline bool virq_inject(irq_routing_info_t irq_routing_info)
{
    (void)irq_routing_info;
    return true;
}

static inline bool virq_register(irq_routing_info_t irq_routing_info, virq_ack_fn_t ack_fn, void *cookie)
{
    (void)irq_routing_info;
    (void)ack_fn;
    (void)cookie;
    return true;
}
