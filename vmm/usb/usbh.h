/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * usbh.h — the USB host interface between the xHCI host controller (usb/xhci.c, executor A) and the USB
 * class drivers (D: CDC-ECM and RNDIS in usbnet/, A: HID keyboard). Proposed by D 26.11.2026 (usbnet/usbh.h
 * at 072e6d5), adopted by A the same day with the amendments marked [A]; the two copies were then merged.
 * Everything the class drivers need from the host is here, and nothing of xHCI (slots, rings, TRBs,
 * contexts) leaks through.
 *
 * [A] Implementation: usb/xhci.c, layout (1) — the library in the class drivers' PD. The PD's meta.py
 * calls usb/meta.py:add_usb_host(sdf, pd, ...) which maps the controller, the DMA pool, the PCI config
 * I/O ports and the interrupt and writes the .usb_driver_config section (usb/usb_sys.h) that usbh_init()
 * reads. The PD also needs the sDDF timer client (.timer_client_config): usbh uses the timer for its
 * timeouts; the class drivers may use the same channel for theirs.
 *
 * Shape: single-threaded and event-driven, as a Microkit PD. Every transfer is asynchronous: submit
 * returns at once, the completion callback runs later from the host's event processing (the xHCI
 * interrupt in the in-PD layout, the response-queue notification in the two-PD layout). Callbacks
 * run with no lock held and may submit new transfers.
 *
 * Two layouts fit the same functions:
 *  (1) in-PD library: xHCI linked into the class driver's PD (xHCI MMIO + MSI/INTx belong to that PD);
 *      usbh_dma_alloc() hands out memory of a DMA region the PD owns. Zero copy possible.
 *  (2) two PDs: xHCI driver PD + class driver PD, joined by a request/response queue pair and a shared
 *      data region (sDDF style, like blk). usbh_*() here are then a thin client over those queues, and
 *      usbh_dma_alloc() allocates in the shared data region. The queue layout is sketched at the end.
 * usbnet/ copies every frame between the net buffers and USB buffers once (RNDIS needs it anyway for its
 * 44-byte header), so it does not care which layout A picks.
 *
 * Enumeration is the host's: reset, address, device descriptor, ALL configuration descriptors (full
 * length), then usbh_class_driver_t.probe() of each registered class driver in registration order
 * until one claims the device. The class driver chooses the configuration (usbh_set_configuration);
 * the host issues SET_CONFIGURATION and configures the endpoints of alternate setting 0 of every
 * interface (xHCI Configure Endpoint), so the class driver never sees endpoint contexts. Alternate
 * settings (CDC-ECM data interface alt 1) go through usbh_set_interface the same way.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A device handle: the xHCI slot id (1..255); 0 is "no device". Valid from probe() until disconnected(). */
typedef uint8_t usbh_dev_t;

/* [A] Device speed, as in probe() and usbh_dev_speed(). */
enum usbh_speed { USBH_SPEED_FULL = 1, USBH_SPEED_LOW = 2, USBH_SPEED_HIGH = 3, USBH_SPEED_SUPER = 4 };

/* [A] Bytes of descriptors kept per device (device descriptor + every configuration). */
#define USBH_DESC_MAX 4096

/* Transfer status in completion callbacks. */
enum usbh_status {
    USBH_OK = 0,
    USBH_STALL = 1,         /* endpoint stalled (control: request refused); bulk/interrupt: usbh_clear_halt */
    USBH_ERROR = 2,         /* transaction error (CRC, timeout on the wire, babble) */
    USBH_DISCONNECTED = 3,  /* the device went away; every pending transfer completes with this */
    USBH_CANCELLED = 4,     /* usbh_cancel() or endpoint reconfiguration */
    USBH_NO_RESOURCES = 5,  /* submit refused: ring full / too many in flight (returned, not called back) */
    USBH_INVALID = 6,       /* bad argument: unknown device, endpoint not in the active configuration */
};

/* status: enum usbh_status; actual: bytes transferred (for IN: received, ends the transfer on a short packet) */
typedef void (*usbh_cb_t)(void *cookie, int status, uint32_t actual);

/* A DMA buffer: the class driver's mapping and the bus address the controller uses. Comes from
 * usbh_dma_alloc() (any layout) or, in layout (1), from any memory the PD knows the paddr of. */
typedef struct usbh_buf {
    void *vaddr;
    uintptr_t paddr;
} usbh_buf_t;

/* The 8-byte setup packet of a control transfer (USB 2.0 §9.3), little-endian as on the wire. */
typedef struct __attribute__((packed)) usb_setup {
    uint8_t bmRequestType;
    uint8_t bRequest;
    uint16_t wValue;
    uint16_t wIndex;
    uint16_t wLength;
} usb_setup_t;


/* [A] Standard USB (chapter 9) constants both sides use; guarded so a class driver's own header may define them. */
#ifndef USB_DIR_IN
#define USB_DIR_IN 0x80
#define USB_TYPE_STANDARD 0x00
#define USB_TYPE_CLASS 0x20
#define USB_TYPE_VENDOR 0x40
#define USB_RECIP_DEVICE 0
#define USB_RECIP_INTERFACE 1
#define USB_RECIP_ENDPOINT 2
#define USB_RECIP_OTHER 3
#define USB_REQ_GET_STATUS 0
#define USB_REQ_CLEAR_FEATURE 1
#define USB_REQ_SET_FEATURE 3
#define USB_REQ_GET_DESCRIPTOR 6
#define USB_REQ_SET_CONFIGURATION 9
#define USB_REQ_GET_INTERFACE 10
#define USB_REQ_SET_INTERFACE 11
#define USB_DT_DEVICE 1
#define USB_DT_CONFIG 2
#define USB_DT_STRING 3
#define USB_DT_INTERFACE 4
#define USB_DT_ENDPOINT 5
#define USB_DT_INTERFACE_ASSOCIATION 11
#endif

/* Flags of usbh_bulk(). */
#define USBH_F_ZLP 0x1 /* OUT: if len is a multiple of the endpoint's wMaxPacketSize, send a zero-length packet
                        * after the data (CDC-ECM frame termination, USB CDC 1.2 §6.3.2). */

/* --- transfers ------------------------------------------------------------------------------------ */

/* Control transfer on endpoint 0. data may be {NULL, 0} when setup->wLength == 0. Direction from
 * setup->bmRequestType bit 7. One control transfer in flight per device is enough for the class
 * drivers here; the host may queue more. [A] Standard SET_CONFIGURATION and SET_INTERFACE are refused
 * here (USBH_INVALID): they go through usbh_set_configuration / usbh_set_interface so the controller's
 * endpoint contexts follow the device. */
int usbh_control(usbh_dev_t dev, const usb_setup_t *setup, usbh_buf_t data, usbh_cb_t cb, void *cookie);

/* Bulk transfer. ep is bEndpointAddress (bit 7 = IN). For IN, len is the buffer size: the transfer
 * completes with actual <= len at a short packet (or a ZLP) or when the buffer is full. The host
 * must allow at least USBH_BULK_IN_FLIGHT transfers in flight per endpoint. */
#define USBH_BULK_IN_FLIGHT 8
int usbh_bulk(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, uint32_t flags, usbh_cb_t cb, void *cookie);

/* One interrupt-IN transfer; the class driver re-arms from the callback (RNDIS RESPONSE_AVAILABLE,
 * CDC NETWORK_CONNECTION, HID reports). The host schedules it at the endpoint's bInterval. */
int usbh_interrupt(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, usbh_cb_t cb, void *cookie);

/* Cancel every transfer in flight on ep (they complete with USBH_CANCELLED before this returns or soon
 * after; the class driver must not reuse the buffers before the callbacks). */
int usbh_cancel(usbh_dev_t dev, uint8_t ep);

/* CLEAR_FEATURE(ENDPOINT_HALT) + xHCI Reset Endpoint / Set TR Dequeue; pending transfers are cancelled. */
int usbh_clear_halt(usbh_dev_t dev, uint8_t ep, usbh_cb_t cb, void *cookie);

/* --- configuration ------------------------------------------------------------------------------- */

/* SET_CONFIGURATION(value) + endpoints of alt 0 of every interface of that configuration. value must be
 * a bConfigurationValue from the descriptors given to probe(). Only from probe()/callbacks, once per
 * device (0 = unconfigure). */
int usbh_set_configuration(usbh_dev_t dev, uint8_t value, usbh_cb_t cb, void *cookie);

/* Endpoints of (iface, alt) replace those of the interface's current alternate setting, then
 * SET_INTERFACE. Pending transfers on the replaced endpoints complete with USBH_CANCELLED. */
int usbh_set_interface(usbh_dev_t dev, uint8_t iface, uint8_t alt, usbh_cb_t cb, void *cookie);

/* wMaxPacketSize of an endpoint in the active configuration (0 if unknown): class drivers need it for
 * short-packet / ZLP decisions. */
uint16_t usbh_ep_max_packet(usbh_dev_t dev, uint8_t ep);

/* [A] enum usbh_speed of the device, 0 if unknown. */
uint8_t usbh_dev_speed(usbh_dev_t dev);

/* --- memory --------------------------------------------------------------------------------------- */

/* DMA-capable memory for transfers; size <= USBH_DMA_MAX_ALLOC, 64-byte aligned, never crossing a 64 KiB
 * boundary (xHCI TRB rule — the host may also split, but the class drivers keep buffers small). Returns
 * vaddr == NULL when exhausted. */
#define USBH_DMA_MAX_ALLOC (16 * 1024)
usbh_buf_t usbh_dma_alloc(size_t size);
void usbh_dma_free(usbh_buf_t buf, size_t size);

/* --- class drivers -------------------------------------------------------------------------------- */

typedef struct usbh_class_driver {
    const char *name;
    /* The host has read the device descriptor and every configuration descriptor in full (cfg[i] is
     * wTotalLength == cfg_len[i] bytes, i < ncfg, in bConfigurationValue order as the device lists them).
     * Return true to claim the device; the class driver then owns it until disconnected(). The buffers
     * stay valid until disconnected(). */
    bool (*probe)(usbh_dev_t dev, const uint8_t *device_desc, const uint8_t *const *cfg, const uint16_t *cfg_len,
                  uint8_t ncfg);   /* the device's speed: usbh_dev_speed(dev) */
    /* The device is gone (or reset by the host). Pending transfers have completed with USBH_DISCONNECTED
     * before this is called. */
    void (*disconnected)(usbh_dev_t dev);
} usbh_class_driver_t;

int usbh_register_class(const usbh_class_driver_t *drv);

/* --- binding into a protection domain ------------------------------------------------------------ */

/* Called once from the PD's init() after the class drivers registered. Layout (1): brings up the xHCI
 * controller from the PD's device resources (MMIO, interrupt) and starts enumeration of the root ports.
 * Layout (2): sets up the client side of the queues. */
void usbh_init(void);

/* Called from the PD's notified(ch) for every channel it does not know itself. Returns true when ch was
 * the host's (the xHCI interrupt or the response-queue channel): completions and attach/detach events
 * have been dispatched to the class drivers before it returns. The deferred IRQ ack is the host's job.
 * [A] The timer channel is not the host's: the PD handles it (false is returned). */
bool usbh_notified(unsigned int ch);

/* [A] Polling (the host's interrupt mode none, e.g. a PD without 0xCF8 next to the NVMe driver, usb_sys.h
 * USB_CFG_IOPORT_NONE): call from the PD's timer tick at the top level (every 10 ms). Clears USBSTS.EINT/PCD and
 * IMAN.IP and dispatches what the event ring holds, as usbh_notified does for an interrupt. A no-op when the host
 * has an interrupt or is not running. */
void usbh_poll(void);
/* true when the host runs without an interrupt and needs usbh_poll (after usbh_init); false: no timer needed */
bool usbh_polling(void);

/* [A] Rules of the single thread: callbacks and probe() run from usbh_init()/usbh_notified() at the top
 * level, never from inside a usbh_*() call. Every usbh_*() may be called from probe() and from callbacks,
 * including usbh_set_configuration/usbh_set_interface/usbh_cancel/usbh_clear_halt (the host serialises its
 * controller commands). Hubs are the host's: class drivers see only the devices behind them. */

/*
 * --- Sketch of the two-PD queue protocol (layout 2), for discussion with A -------------------------------
 *
 * Shared between the xHCI PD and one class-driver PD: a request ring, a response ring (both single
 * producer / single consumer, head/tail uint16 like sddf/network/queue.h), a data region (the class
 * driver's usbh_dma_alloc pool; buffers are passed as offsets), and two notification channels.
 *
 *   struct usbh_req  { uint32_t id; uint8_t op;    // CONTROL, BULK, INTR, SET_CONFIG, SET_IFACE, CLEAR_HALT, CANCEL
 *                      uint8_t dev; uint8_t ep; uint8_t flags; uint32_t len; uint64_t data_off;
 *                      uint8_t setup[8]; }         // setup: CONTROL; value/iface/alt: SET_*
 *   struct usbh_resp { uint32_t id; uint8_t status; uint8_t dev; uint16_t pad; uint32_t actual; }
 *   struct usbh_event{ uint8_t kind;               // ATTACHED (descriptors follow in a per-device page), DETACHED
 *                      uint8_t dev; ... }
 *
 * Attached-device descriptors: the xHCI PD writes device + config descriptors into a per-slot 4 KiB page of
 * the shared region and posts ATTACHED; the class PD probes from there. The client shim turns responses
 * into usbh_cb_t calls. Nothing in usbnet/ depends on which of the two layouts is chosen.
 */
