/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbh_null.c — a USB host with no controller: implements usbh.h so that the usbnet PD links and boots in the
 * stand before A's xHCI is in (USBH_OBJS=usbnet/usbh_null.o). Never enumerates anything; the status page says
 * "no USB network adapter". Logs its hardware configuration so the metaprogram's output can be checked.
 */
#include <stdint.h>
#include <string.h>

#include <sddf/util/printf.h>

#include "../../usb/usbh.h"
#include "usbh_config.h"

__attribute__((__section__(".usbh_config"))) usbh_config_t usbh_config;

static const usbh_class_driver_t *drivers[4];
static int ndrivers;

/* The class drivers allocate their buffers at init; with no controller they are never used for DMA. */
static uint8_t pool[64 * 1024] __attribute__((aligned(64)));
static size_t pool_used;

usbh_buf_t usbh_dma_alloc(size_t size)
{
    size = (size + 63) & ~(size_t)63;
    if (pool_used + size > sizeof(pool)) {
        return (usbh_buf_t) { NULL, 0 };
    }
    usbh_buf_t b = { pool + pool_used, (uintptr_t)(pool + pool_used) };
    pool_used += size;
    return b;
}

void usbh_dma_free(usbh_buf_t buf, size_t size)
{
    (void)buf;
    (void)size;
}

int usbh_control(usbh_dev_t dev, const usb_setup_t *setup, usbh_buf_t data, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)setup; (void)data; (void)cb; (void)cookie;
    return USBH_INVALID;
}

int usbh_bulk(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, uint32_t flags, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)ep; (void)data; (void)len; (void)flags; (void)cb; (void)cookie;
    return USBH_INVALID;
}

int usbh_interrupt(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)ep; (void)data; (void)len; (void)cb; (void)cookie;
    return USBH_INVALID;
}

int usbh_cancel(usbh_dev_t dev, uint8_t ep)
{
    (void)dev; (void)ep;
    return USBH_INVALID;
}

int usbh_clear_halt(usbh_dev_t dev, uint8_t ep, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)ep; (void)cb; (void)cookie;
    return USBH_INVALID;
}

uint8_t usbh_dev_speed(usbh_dev_t dev)
{
    (void)dev;
    return 0; /* no device ever appears on the null host */
}

int usbh_set_configuration(usbh_dev_t dev, uint8_t value, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)value; (void)cb; (void)cookie;
    return USBH_INVALID;
}

int usbh_set_interface(usbh_dev_t dev, uint8_t iface, uint8_t alt, usbh_cb_t cb, void *cookie)
{
    (void)dev; (void)iface; (void)alt; (void)cb; (void)cookie;
    return USBH_INVALID;
}

uint16_t usbh_ep_max_packet(usbh_dev_t dev, uint8_t ep)
{
    (void)dev; (void)ep;
    return 0;
}

int usbh_register_class(const usbh_class_driver_t *drv)
{
    if (ndrivers >= (int)(sizeof(drivers) / sizeof(drivers[0]))) {
        return USBH_NO_RESOURCES;
    }
    drivers[ndrivers++] = drv;
    return USBH_OK;
}

void usbh_init(void)
{
    if (memcmp(usbh_config.magic, USBH_CONFIG_MAGIC, USBH_CONFIG_MAGIC_LEN) != 0) {
        sddf_dprintf("USBH|null host: no .usbh_config section (magic mismatch)\n");
        return;
    }
    const volatile uint32_t *cap = (const volatile uint32_t *)(uintptr_t)usbh_config.mmio.vaddr;
    uint32_t caplength_hciversion = usbh_config.mmio.vaddr ? cap[0] : 0;
    sddf_dprintf("USBH|null host (no xHCI driver yet): mmio vaddr 0x%lx paddr 0x%lx size 0x%lx, irq ch %u, "
                 "pci %02x:%02x.%u, cfg port 0x%x; CAPLENGTH/HCIVERSION reads 0x%08x; %d class driver(s)\n",
                 (unsigned long)usbh_config.mmio.vaddr, (unsigned long)usbh_config.mmio.paddr,
                 (unsigned long)usbh_config.mmio.size, usbh_config.irq_ch, usbh_config.pci_bus, usbh_config.pci_dev,
                 usbh_config.pci_fn, usbh_config.pci_cfg_port, caplength_hciversion, ndrivers);
}

void usbh_poll(void)
{
}

bool usbh_polling(void)
{
    return false;
}

bool usbh_notified(unsigned int ch)
{
    if (usbh_config.irq_ch != 0xFF && ch == usbh_config.irq_ch) {
        sddf_dprintf("USBH|null host: interrupt on channel %u (ignored)\n", ch);
        sddf_irq_ack(ch);
        return true;
    }
    return false;
}
