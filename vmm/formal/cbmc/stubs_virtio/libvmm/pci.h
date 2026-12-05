/*
 * SPDX-FileCopyrightText: 2026 Uno
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Minimal pci.h stub for CBMC verification of libvmm src/virtio/pci.c and src/virtio/virtio.c.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <libvmm/virq.h>

typedef int pci_dev_handle_t;
#define INVALID_PCI_DEVICE_HANDLE (-1)

#define PCI_COMMAND_MEMORY  0x2
#define PCI_COMMAND_MASTER  0x4
#define PCI_STATUS_CAP_LIST 0x10
#define PCI_CAP_ID_VNDR     0x09

#define PCI_SUB_CLASS(x)  (((x) >> 8) & 0xff)
#define PCI_CLASS_CODE(x) (((x) >> 16) & 0xff)

struct pci_capability_header {
    uint8_t id;
    uint8_t next;
} __attribute__((packed));

typedef struct pci_device_register_data {
    uint16_t vendor_id;
    uint16_t device_id;
    uint16_t command;
    uint16_t status;
    uint8_t revision_id;
    uint8_t subclass;
    uint8_t class_code;
    uint16_t subsystem_vendor_id;
    uint16_t subsystem_device_id;
} pci_device_register_data_t;

typedef bool (*pci_bar_mmio_fault_handler_t)(pci_dev_handle_t handle, uint64_t bar_offset, bool is_read,
                                             int access_width_bytes, uint64_t *data, void *cookie);

static inline bool pci_device_set_irq_status(pci_dev_handle_t handle, bool status)
{
    (void)handle;
    (void)status;
    return true;
}

static inline pci_dev_handle_t pci_register_device(uint16_t bus, uint16_t dev, uint8_t fn,
                                                   pci_device_register_data_t *data)
{
    (void)bus;
    (void)dev;
    (void)fn;
    (void)data;
    return 0;
}

static inline bool pci_register_device_irq(pci_dev_handle_t handle, irq_routing_info_t irq,
                                           virq_ack_fn_t ack, void *cookie)
{
    (void)handle;
    (void)irq;
    (void)ack;
    (void)cookie;
    return true;
}

static inline bool pci_register_device_mmio_bar(pci_dev_handle_t handle, uint8_t bar, uint64_t size,
                                                pci_bar_mmio_fault_handler_t cb, void *cookie)
{
    (void)handle;
    (void)bar;
    (void)size;
    (void)cb;
    (void)cookie;
    return true;
}

static inline bool pci_register_device_capability(pci_dev_handle_t handle, uint8_t id,
                                                  void *cap, size_t len)
{
    (void)handle;
    (void)id;
    (void)cap;
    (void)len;
    return true;
}
