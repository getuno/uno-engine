/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal fault.h stub for CBMC verification of libvmm src/virtio/pci.c and src/virtio/mmio.c.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <microkit.h>

#ifndef REG_RANGE
#define REG_RANGE(r0, r1) r0 ... ((r1) - 1)
#endif

typedef bool (*vm_fault_handler_t)(size_t vcpu_id, size_t offset, size_t fsr, seL4_UserContext *regs, void *cookie);

static inline bool fault_is_read(size_t fsr)
{
    return (fsr & 1u) != 0;
}

static inline uint32_t fault_get_data(seL4_UserContext *regs, size_t fsr)
{
    (void)fsr;
    return (uint32_t)regs->reg;
}

static inline uint32_t fault_get_data_mask(size_t offset, size_t fsr)
{
    (void)offset;
    switch ((fsr >> 1) & 3u) {
    case 0:
        return 0xffu;
    case 1:
        return 0xffffu;
    default:
        return 0xffffffffu;
    }
}

static inline void fault_emulate_write(seL4_UserContext *regs, size_t offset, size_t fsr, uint32_t val)
{
    (void)offset;
    (void)fsr;
    regs->reg = val;
}

static inline bool fault_register_vm_exception_handler(uintptr_t base, uintptr_t size,
                                                       vm_fault_handler_t handler, void *cookie)
{
    (void)base;
    (void)size;
    (void)handler;
    (void)cookie;
    return true;
}
