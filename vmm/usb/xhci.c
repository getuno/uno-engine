/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm USB: xHCI host controller driver, a Microkit protection domain on seL4 (x86_64).
 *
 * What it does (xHCI 1.2, USB 2.0/3.x chapter 9):
 *   - finds the controller in PCI configuration space (I/O ports 0xCF8/0xCFC), checks BAR0 against the
 *     region the system description mapped, enables memory decoding and bus mastering, programs an MSI
 *     (or uses legacy INTx on an IOAPIC pin), takes the controller from the BIOS if it holds it;
 *   - resets the controller, sets up the device context base array, the command ring, one event ring
 *     with one segment and interrupter 0, scratchpad buffers, and runs it;
 *   - watches the root hub ports: USB2 ports are reset, USB3 ports come up by themselves; a connected
 *     device gets a slot, an address (Enable Slot, Address Device), its device descriptor and every
 *     configuration descriptor are read; hubs are configured here and their ports enumerated too;
 *   - offers each device to the registered class drivers (usb/usbh.h: probe() with the raw descriptors),
 *     executes their control, bulk and interrupt transfers on transfer rings, (re)configures the endpoints
 *     in the controller on usbh_set_configuration / usbh_set_interface (Configure Endpoint), reports
 *     completions by callback, recovers halted endpoints (Reset Endpoint + Set TR Dequeue), reports detaches.
 * What it does not do: isochronous transfers, streams, power management, bandwidth checks.
 *
 * Structure: a library in the class drivers' PD (usbh.h layout 1), everything in that single thread.
 * Commands are synchronous (one at a time: cmd_run() polls the event ring until its completion arrives,
 * dispatching whatever else it finds); enumeration is synchronous too (it runs control transfers through
 * xfer_run()). Class-driver transfers are asynchronous: queued on the endpoint's ring, completed from the
 * event ring in usbh_notified(). process_events() never waits and never calls back: it only records what
 * has to be done next (completions, port changes, endpoint recoveries); completions reach the class
 * drivers from run_callbacks() at the top level, so a callback may call any usbh_*() function.
 *
 * DMA memory: a fixed physical pool (usb_drv_config_t.dma_*): rings, contexts, scratchpads, the
 * enumeration buffers, and the heap of usbh_dma_alloc() for the class drivers' buffers. x86 is cache coherent for DMA, so the pool is mapped cached; ordering against the doorbell
 * writes is by mfence (barrier()).
 */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <microkit.h>
#include <os/sddf.h>
#include <sddf/util/printf.h>
#include <sddf/util/util.h>
#include <sddf/timer/config.h>
#include <sddf/timer/client.h>
#include "xhci.h"
#include "usbh.h"
#include "usb_sys.h"

#define LOG(...) sddf_printf("XHCI|" __VA_ARGS__)
#define LOG_ERR(...) sddf_printf("XHCI|ERROR: " __VA_ARGS__)
#ifdef XHCI_DEBUG
#define DBG(...) sddf_printf("XHCI|dbg: " __VA_ARGS__)
#else
#define DBG(...)
#endif

__attribute__((__section__(".usb_driver_config"))) usb_drv_config_t cfg;
extern timer_client_config_t timer_config;   /* the PD defines the .timer_client_config section (usb_test.c, usbnet_driver.c) */

/* ---- limits ------------------------------------------------------------------------------- */
#define MAX_SLOTS 32              /* devices at once (the controller may offer more) */
#define MAX_PORTS 32              /* root hub ports we track */
#define CMD_RING_TRBS 64
#define EVENT_RING_TRBS 256
#define XFER_RING_TRBS 256
#define MAX_TDS 32                /* pending TDs per endpoint */
#define MAX_RINGS 96              /* transfer rings in the pool (EP0 of every slot + endpoints) */
#define ENUM_BUF_SIZE 4096
#define CMD_TIMEOUT_NS (2ull * 1000 * 1000 * 1000)
#define XFER_TIMEOUT_NS (5ull * 1000 * 1000 * 1000)
#define RESET_TIMEOUT_NS (1ull * 1000 * 1000 * 1000)
#define NS_PER_MS 1000000ull

/* ---- state -------------------------------------------------------------------------------- */
typedef struct ring {
    xhci_trb_t *trb;
    uint64_t paddr;
    uint32_t size;      /* TRBs including the link TRB */
    uint32_t enq;
    uint32_t cycle;
    bool in_use;
} ring_t;

typedef struct td {
    usbh_cb_t cb;           /* NULL: the host's own TD (enumeration, hubs) */
    void *cookie;           /* for the host's own: HUB_COOKIE marks a hub status-change TD */
    bool short_seen;
    uint32_t total;         /* data bytes of the TD */
    uint32_t actual;        /* when short_seen: bytes transferred up to the short packet */
    uint64_t last_trb;      /* paddr of the TRB with IOC */
    uint64_t next_trb;      /* dequeue pointer after this TD (for Set TR Dequeue), with DCS in bit 0 */
} td_t;
#define HUB_COOKIE ((void *)1)

typedef struct endpoint {
    bool configured;
    uint8_t dci;
    uint8_t type;           /* EP_TYPE_* */
    uint8_t iface, alt;     /* interface and alternate setting the endpoint belongs to */
    uint16_t max_packet;
    ring_t *ring;
    td_t tds[MAX_TDS];      /* FIFO */
    uint32_t td_head, td_tail;
    bool needs_recovery;    /* halted: Reset Endpoint + Set TR Dequeue at the top level */
    uint8_t recovery_cc;
    int cancelling;         /* >0 while ep_flush() runs: TDs completing now get this usbh status */
} endpoint_t;

typedef struct device {
    bool used;
    uint8_t slot;
    uint8_t root_port;      /* 1-based */
    uint8_t speed;          /* XHCI_SPEED_* */
    uint32_t route;
    uint8_t depth;          /* 0: on a root port */
    uint8_t parent;         /* device index of the hub, 0xFF on a root port */
    uint8_t parent_port;
    const usbh_class_driver_t *drv;   /* the class driver that claimed it, NULL if none */
    uint32_t *in_ctx;       /* input context: ICC + slot + 31 EP contexts */
    uint64_t in_ctx_paddr;
    uint32_t *out_ctx;      /* device context */
    uint64_t out_ctx_paddr;
    endpoint_t eps[32];     /* by DCI, 1..31 */
    uint8_t *desc;          /* = desc_store: device descriptor + every configuration, as read */
    uint16_t desc_len;
    uint8_t desc_store[USBH_DESC_MAX];
    usb_device_descriptor_t dd;
    uint8_t active_config;
    uint8_t alt[16];        /* current alternate setting of interface i */
    /* hub */
    bool is_hub;
    uint8_t hub_ports;
    uint8_t hub_intr_dci;
    uint8_t hub_ep_max;
    uint8_t hub_status[8];  /* interrupt IN buffer (in the DMA pool, see hub_buf) */
    uint8_t *hub_buf;
    uint8_t hub_tt_think;
    uint32_t hub_pending;   /* ports with a change to look at */
    uint8_t children[16];   /* device index per hub port (1-based ports), 0xFF none */
} device_t;

/* a completion waiting to be delivered at the top level */
typedef struct pending_cb {
    usbh_cb_t cb;
    void *cookie;
    int status;
    uint32_t actual;
} pending_cb_t;
#define MAX_PENDING_CB 256

static volatile uint8_t *mmio;
static volatile uint8_t *op;
static volatile uint8_t *rt;
static volatile uint32_t *db;
static uint32_t ctx_size;        /* 32 or 64 */
static uint32_t max_slots, max_ports;
static uint8_t port_major[MAX_PORTS + 1];   /* USB protocol major of each root port */
static uint32_t port_pending;    /* root ports with a status change to look at */
static uint32_t page_size;

static uint64_t *dcbaa;
static uint64_t dcbaa_paddr;
static ring_t cmd_ring;
static xhci_trb_t *evt_ring;
static uint64_t evt_ring_paddr;
static uint32_t evt_deq, evt_cycle;
static xhci_erst_entry_t *erst;
static ring_t rings[MAX_RINGS];
static device_t devs[MAX_SLOTS];
static uint8_t slot_to_dev[256];
static const usbh_class_driver_t *classes[8];
static int nclasses;
static pending_cb_t cbq[MAX_PENDING_CB];
static uint32_t cbq_head, cbq_tail;
static int cmd_depth;            /* >0 while a synchronous command/transfer polls the event ring */
static bool in_callbacks;
static uint8_t *enum_buf;        /* ENUM_BUF_SIZE in the DMA pool */
static uint64_t enum_buf_paddr;
static uint8_t timer_ch;

/* synchronous command / transfer completion */
static struct {
    bool waiting, done;
    uint64_t trb;
    uint32_t status, control;
} sync_wait;

static uint64_t dma_next;        /* bump allocator over the DMA pool (bring-up); the rest is the usbh_dma heap */
static uint64_t heap_base, heap_size;
#define HEAP_UNIT 64
#define DMA_HEAP_MAX (2u << 20)
#define HEAP_MAX_UNITS (DMA_HEAP_MAX / HEAP_UNIT)
static uint8_t heap_map[HEAP_MAX_UNITS / 8];

/* ---- helpers ------------------------------------------------------------------------------ */
static inline void barrier(void)
{
    __asm__ volatile("mfence" ::: "memory");
}

static inline uint32_t rd32(volatile uint8_t *base, uint32_t off)
{
    return *(volatile uint32_t *)(base + off);
}

static inline void wr32(volatile uint8_t *base, uint32_t off, uint32_t v)
{
    *(volatile uint32_t *)(base + off) = v;
}

static inline uint64_t rd64(volatile uint8_t *base, uint32_t off)
{
    return (uint64_t)rd32(base, off) | ((uint64_t)rd32(base, off + 4) << 32);
}

static inline void wr64(volatile uint8_t *base, uint32_t off, uint64_t v)
{
    wr32(base, off, (uint32_t)v);
    wr32(base, off + 4, (uint32_t)(v >> 32));
}

static uint64_t now_ns(void)
{
    return sddf_timer_time_now(timer_ch);
}

static void delay_ms(uint32_t ms)
{
    uint64_t end = now_ns() + (uint64_t)ms * NS_PER_MS;
    while (now_ns() < end) {
    }
}

static void *dma_alloc(uint64_t size, uint64_t align, uint64_t *paddr)
{
    uint64_t v = (dma_next + align - 1) & ~(align - 1);
    if (v + size > cfg.dma_vaddr + cfg.dma_size) {
        LOG_ERR("DMA pool exhausted (%lu bytes, need %lu)\n", (unsigned long)cfg.dma_size, (unsigned long)size);
        return NULL;
    }
    dma_next = v + size;
    uint8_t *p = (uint8_t *)v;
    for (uint64_t i = 0; i < size; i++) {
        p[i] = 0;
    }
    *paddr = v - cfg.dma_vaddr + cfg.dma_paddr;
    return p;
}

static inline uint64_t dma_paddr_of(const void *v)
{
    return (uint64_t)v - cfg.dma_vaddr + cfg.dma_paddr;
}

static inline void *dma_vaddr_of(uint64_t paddr)
{
    return (void *)(paddr - cfg.dma_paddr + cfg.dma_vaddr);
}

/* ---- PCI configuration space -------------------------------------------------------------- */
static uint32_t pci_addr(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off)
{
    return (1u << 31) | ((uint32_t)bus << 16) | ((uint32_t)dev << 11) | ((uint32_t)fn << 8) | (off & 0xFC);
}

static uint32_t pci_read32(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off)
{
    microkit_x86_ioport_write_32(cfg.cfg_ioport, 0xCF8, pci_addr(bus, dev, fn, off));
    return microkit_x86_ioport_read_32(cfg.cfg_ioport, 0xCFC);
}

static uint16_t pci_read16(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off)
{
    return (pci_read32(bus, dev, fn, off) >> ((off & 2) * 8)) & 0xFFFF;
}

static uint8_t pci_read8(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off)
{
    return (pci_read32(bus, dev, fn, off) >> ((off & 3) * 8)) & 0xFF;
}

static void pci_write32(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off, uint32_t v)
{
    microkit_x86_ioport_write_32(cfg.cfg_ioport, 0xCF8, pci_addr(bus, dev, fn, off));
    microkit_x86_ioport_write_32(cfg.cfg_ioport, 0xCFC, v);
}

static void pci_write16(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off, uint16_t v)
{
    microkit_x86_ioport_write_32(cfg.cfg_ioport, 0xCF8, pci_addr(bus, dev, fn, off));
    microkit_x86_ioport_write_16(cfg.cfg_ioport, 0xCFC + (off & 2), v);
}

/* Find a PCI capability by id; 0 if absent */
static uint8_t pci_find_cap(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t id)
{
    if (!(pci_read16(bus, dev, fn, 0x06) & (1 << 4))) {
        return 0;
    }
    uint8_t ptr = pci_read8(bus, dev, fn, 0x34) & 0xFC;
    for (int n = 0; ptr && n < 48; n++) {
        uint8_t cid = pci_read8(bus, dev, fn, ptr);
        if (cid == id) {
            return ptr;
        }
        ptr = pci_read8(bus, dev, fn, ptr + 1) & 0xFC;
    }
    return 0;
}

/* List every xHCI (class 0C/03/30) on bus 0 and the buses behind its bridges; return true if the
 * configured one is among them. */
static bool pci_scan_xhci(void)
{
    bool found = false;
    for (int dev = 0; dev < 32; dev++) {
        for (int fn = 0; fn < 8; fn++) {
            uint32_t id = pci_read32(0, dev, fn, 0);
            if (id == 0xFFFFFFFF) {
                if (fn == 0) {
                    break;
                }
                continue;
            }
            uint32_t cls = pci_read32(0, dev, fn, 0x08) >> 8;
            if (cls == 0x0C0330) {
                uint64_t bar = pci_read32(0, dev, fn, 0x10);
                if ((bar & 0x6) == 0x4) {
                    bar |= (uint64_t)pci_read32(0, dev, fn, 0x14) << 32;
                }
                LOG("xHCI %04x:%04x at 00:%02x.%d BAR0 0x%lx irq line %u\n", id & 0xFFFF, id >> 16, dev, fn,
                    (unsigned long)(bar & ~0xFull), pci_read8(0, dev, fn, 0x3C));
                if (dev == cfg.pci_dev && fn == cfg.pci_func && cfg.pci_bus == 0) {
                    found = true;
                }
            }
            if (fn == 0 && !(pci_read8(0, dev, 0, 0x0E) & 0x80)) {
                break;  /* single function */
            }
        }
    }
    return found;
}

/* ---- rings -------------------------------------------------------------------------------- */
static bool ring_alloc(ring_t *r, uint32_t n, bool chain_link)
{
    r->trb = dma_alloc(n * sizeof(xhci_trb_t), 64, &r->paddr);
    if (!r->trb) {
        return false;
    }
    r->size = n;
    r->enq = 0;
    r->cycle = 1;
    r->trb[n - 1].param = r->paddr;
    r->trb[n - 1].status = 0;
    r->trb[n - 1].control = TRB_TYPE(TRB_LINK) | TRB_TC | (chain_link ? TRB_CH : 0);
    return true;
}

static void ring_reset(ring_t *r)
{
    for (uint32_t i = 0; i + 1 < r->size; i++) {
        r->trb[i].param = 0;
        r->trb[i].status = 0;
        r->trb[i].control = 0;
    }
    r->trb[r->size - 1].control &= ~TRB_CYCLE;
    r->enq = 0;
    r->cycle = 1;
}

static ring_t *ring_get(void)
{
    for (int i = 0; i < MAX_RINGS; i++) {
        if (!rings[i].in_use) {
            if (!rings[i].trb && !ring_alloc(&rings[i], XFER_RING_TRBS, true)) {
                return NULL;
            }
            ring_reset(&rings[i]);
            rings[i].in_use = true;
            return &rings[i];
        }
    }
    LOG_ERR("out of transfer rings\n");
    return NULL;
}

static void ring_put(ring_t *r)
{
    if (r) {
        r->in_use = false;
    }
}

static inline uint32_t ring_free(const ring_t *r)
{
    /* producer only: everything but the link is reusable once consumed; we never queue more than a few
     * TDs ahead of the controller, so treat the whole ring as free (TDs are bounded by MAX_TDS). */
    return r->size - 1;
}

/* Write one TRB at the enqueue pointer, advance over the link TRB; returns the TRB's physical address */
static uint64_t ring_push(ring_t *r, uint64_t param, uint32_t status, uint32_t control)
{
    xhci_trb_t *t = &r->trb[r->enq];
    uint64_t pa = r->paddr + r->enq * sizeof(xhci_trb_t);
    t->param = param;
    t->status = status;
    barrier();
    t->control = (control & ~TRB_CYCLE) | (r->cycle ? TRB_CYCLE : 0);
    r->enq++;
    if (r->enq == r->size - 1) {
        xhci_trb_t *link = &r->trb[r->enq];
        barrier();
        link->control = (link->control & ~TRB_CYCLE) | (r->cycle ? TRB_CYCLE : 0);
        r->cycle ^= 1;
        r->enq = 0;
    }
    return pa;
}

/* Dequeue pointer for Set TR Dequeue after the last pushed TRB: current enqueue position | cycle */
static inline uint64_t ring_enq_ptr(const ring_t *r)
{
    return (r->paddr + r->enq * sizeof(xhci_trb_t)) | (r->cycle ? 1 : 0);
}

/* ---- events ------------------------------------------------------------------------------- */
static void handle_transfer_event(const xhci_trb_t *ev);
static void handle_port_change(uint8_t port);
static void hub_status_completed(device_t *h, uint32_t actual);

static void process_events(void)
{
    for (;;) {
        xhci_trb_t *ev = &evt_ring[evt_deq];
        uint32_t control = ev->control;
        if (((control & TRB_CYCLE) ? 1u : 0u) != evt_cycle) {
            break;
        }
        barrier();
        uint32_t type = TRB_GET_TYPE(control);
        switch (type) {
        case TRB_EV_CMD_COMPLETE:
            if (sync_wait.waiting && ev->param == sync_wait.trb) {
                sync_wait.done = true;
                sync_wait.status = ev->status;
                sync_wait.control = control;
            } else {
                LOG("unexpected command completion for TRB 0x%lx cc %u\n", ev->param, EV_CC(ev->status));
            }
            break;
        case TRB_EV_TRANSFER:
            handle_transfer_event(ev);
            break;
        case TRB_EV_PORT_STATUS: {
            uint8_t port = (ev->param >> 24) & 0xFF;
            if (port >= 1 && port <= MAX_PORTS) {
                port_pending |= 1u << port;
            }
            break;
        }
        case TRB_EV_HOST_CTRL:
            LOG_ERR("host controller event cc %u\n", EV_CC(ev->status));
            break;
        default:
            DBG("event type %u ignored\n", type);
            break;
        }
        evt_deq++;
        if (evt_deq == EVENT_RING_TRBS) {
            evt_deq = 0;
            evt_cycle ^= 1;
        }
    }
    wr64(rt, XHCI_IR(0) + IR_ERDP, (evt_ring_paddr + evt_deq * sizeof(xhci_trb_t)) | ERDP_EHB);
}

/* ---- commands (synchronous) --------------------------------------------------------------- */
/* Returns the completion code; *out_control gets the event's control dword (slot id in 31:24) */
static uint8_t cmd_run(uint64_t param, uint32_t status, uint32_t control, uint32_t *out_control)
{
    uint64_t trb = ring_push(&cmd_ring, param, status, control);
    sync_wait.waiting = true;
    sync_wait.done = false;
    sync_wait.trb = trb;
    cmd_depth++;
    barrier();
    db[0] = 0;
    uint64_t deadline = now_ns() + CMD_TIMEOUT_NS;
    while (!sync_wait.done) {
        process_events();
        if (!sync_wait.done && now_ns() > deadline) {
            sync_wait.waiting = false;
            cmd_depth--;
            uint32_t sts = rd32(op, XHCI_USBSTS);
            LOG_ERR("command type %u timed out (USBSTS 0x%x CRCR 0x%lx)\n", TRB_GET_TYPE(control), sts,
                    rd64(op, XHCI_CRCR));
            if (sts & (USBSTS_HCE | USBSTS_HSE)) {
                /* the controller did fetch (bus master is on) and failed: QEMU sets HCE when its DMA read or write
                 * fails, real ones HSE on a bus error - the DMA memory is not RAM the device can reach (firmware's
                 * reserved memory, 26.11: OVMF with SMM keeps 0x7C00_0000..0x8000_0000) */
                LOG_ERR("the controller stopped on a DMA error (%s): its DMA memory 0x%lx..0x%lx is not RAM it can "
                        "reach - the system's RAM band is not RAM on this machine (manager/sys/ram_band.txt)\n",
                        (sts & USBSTS_HCE) ? "HCE" : "HSE", (unsigned long)cfg.dma_paddr,
                        (unsigned long)(cfg.dma_paddr + cfg.dma_size));
            } else if (cfg.cfg_ioport == USB_CFG_IOPORT_NONE) {
                /* no configuration space here: nobody in this PD could switch Bus Master on; the controller then
                 * never fetches the command ring nor writes the event ring */
                LOG_ERR("the command did not complete: the controller has no bus master (BME) - neither the capDL "
                        "initialiser ('uno: xhci window: ... command' line) nor the firmware switched it on; "
                        "needs 0xCF8 for this PD or an initialiser built with 0002-capdl-pci-window.patch\n");
            }
            return CC_INVALID;
        }
    }
    sync_wait.waiting = false;
    cmd_depth--;
    if (out_control) {
        *out_control = sync_wait.control;
    }
    return EV_CC(sync_wait.status);
}

/* ---- transfers ---------------------------------------------------------------------------- */
static td_t *td_alloc(endpoint_t *ep)
{
    if (ep->td_head - ep->td_tail >= MAX_TDS) {
        return NULL;
    }
    td_t *td = &ep->tds[ep->td_head % MAX_TDS];
    ep->td_head++;
    td->short_seen = false;
    td->actual = 0;
    return td;
}

/* Push the TRBs that move `len` bytes at paddr: the first of type `first_type` (Data stage or Normal),
 * split at 64 KiB boundaries, chained, ISP on all, IOC on the last unless more follows (control: the
 * status stage carries the IOC). Returns the paddr of the last TRB pushed. */
static uint64_t push_data_trbs(ring_t *r, uint64_t paddr, uint32_t len, uint32_t first_type, bool in, bool ioc_last)
{
    uint64_t last = 0;
    uint32_t left = len;
    uint32_t type = first_type;
    while (left) {
        uint32_t chunk = 0x10000 - (paddr & 0xFFFF);
        if (chunk > left) {
            chunk = left;
        }
        left -= chunk;
        /* TD size: packets remaining after this TRB, capped at 31 (we do not know the max packet here: 0 on last) */
        uint32_t tdsize = left ? 1 : 0;
        uint32_t ctl = TRB_TYPE(type) | TRB_ISP | (left ? TRB_CH : (ioc_last ? TRB_IOC : 0));
        if (type == TRB_DATA && in) {
            ctl |= TRB_DIR_IN;
        }
        last = ring_push(r, paddr, TRB_LEN(chunk) | TRB_TD_SIZE(tdsize) | TRB_INTR(0), ctl);
        paddr += chunk;
        type = TRB_NORMAL;
    }
    return last;
}

/* Queue a control TD on EP0 of `d`. Returns the TD or NULL. */
static td_t *queue_control(device_t *d, const uint8_t setup[8], uint64_t data_paddr, uint32_t len,
                           usbh_cb_t cb, void *cookie)
{
    endpoint_t *ep = &d->eps[1];
    td_t *td = td_alloc(ep);
    if (!td) {
        return NULL;
    }
    bool in = setup[0] & USB_DIR_IN;
    uint64_t sp = 0;
    for (int i = 0; i < 8; i++) {
        sp |= (uint64_t)setup[i] << (8 * i);
    }
    uint32_t trt = len ? (in ? TRB_TRT_IN : TRB_TRT_OUT) : TRB_TRT_NONE;
    ring_push(ep->ring, sp, TRB_LEN(8) | TRB_INTR(0), TRB_TYPE(TRB_SETUP) | TRB_IDT | trt);
    if (len) {
        push_data_trbs(ep->ring, data_paddr, len, TRB_DATA, in, false);
    }
    /* status stage: opposite direction of the data, IN when there is none */
    uint32_t sdir = (len && in) ? 0 : TRB_DIR_IN;
    td->last_trb = ring_push(ep->ring, 0, TRB_INTR(0), TRB_TYPE(TRB_STATUS) | sdir | TRB_IOC);
    td->next_trb = ring_enq_ptr(ep->ring);
    td->total = len;
    td->cb = cb;
    td->cookie = cookie;
    barrier();
    db[d->slot] = 1;
    return td;
}

/* Queue a bulk/interrupt TD on endpoint `dci` of `d`; zlp: end an OUT TD with a zero-length packet. */
static td_t *queue_normal(device_t *d, uint8_t dci, uint64_t data_paddr, uint32_t len, bool zlp, usbh_cb_t cb,
                          void *cookie)
{
    endpoint_t *ep = &d->eps[dci];
    td_t *td = td_alloc(ep);
    if (!td) {
        return NULL;
    }
    if (len == 0) {
        /* zero-length packet */
        td->last_trb = ring_push(ep->ring, data_paddr, TRB_INTR(0), TRB_TYPE(TRB_NORMAL) | TRB_IOC);
    } else if (zlp) {
        push_data_trbs(ep->ring, data_paddr, len, TRB_NORMAL, dci & 1, false);
        /* chain the data TRBs to the zero-length one: set CH on the last data TRB */
        uint32_t last = ep->ring->enq ? ep->ring->enq - 1 : ep->ring->size - 2;
        ep->ring->trb[last].control |= TRB_CH;
        td->last_trb = ring_push(ep->ring, data_paddr + len, TRB_INTR(0), TRB_TYPE(TRB_NORMAL) | TRB_IOC);
    } else {
        td->last_trb = push_data_trbs(ep->ring, data_paddr, len, TRB_NORMAL, dci & 1, true);
    }
    td->next_trb = ring_enq_ptr(ep->ring);
    td->total = len;
    td->cb = cb;
    td->cookie = cookie;
    barrier();
    db[d->slot] = dci;
    return td;
}

/* Deliver a completion later, from run_callbacks() at the top level */
static void queue_cb(usbh_cb_t cb, void *cookie, int status, uint32_t actual)
{
    if (cbq_head - cbq_tail >= MAX_PENDING_CB) {
        LOG_ERR("completion queue full, dropping a completion (status %d)\n", status);
        return;
    }
    pending_cb_t *p = &cbq[cbq_head % MAX_PENDING_CB];
    p->cb = cb;
    p->cookie = cookie;
    p->status = status;
    p->actual = actual;
    cbq_head++;
}

static void run_callbacks(void)
{
    if (cmd_depth || in_callbacks) {
        return;
    }
    in_callbacks = true;
    while (cbq_head != cbq_tail) {
        pending_cb_t p = cbq[cbq_tail % MAX_PENDING_CB];
        cbq_tail++;
        p.cb(p.cookie, p.status, p.actual);
    }
    in_callbacks = false;
}

static uint8_t cc_to_status(uint8_t cc)
{
    switch (cc) {
    case CC_SUCCESS:
    case CC_SHORT_PACKET:
        return USBH_OK;
    case CC_STALL:
        return USBH_STALL;
    case CC_STOPPED:
    case CC_STOPPED_LENGTH_INVALID:
        return USBH_CANCELLED;
    default:
        return USBH_ERROR;
    }
}

/* Complete the TD at the head of the endpoint's FIFO */
static void td_complete(device_t *d, endpoint_t *ep, td_t *td, uint8_t cc, uint32_t actual)
{
    ep->td_tail++;
    if (!td->cb) {
        if (td->cookie == HUB_COOKIE) {
            hub_status_completed(d, (cc == CC_SUCCESS || cc == CC_SHORT_PACKET) ? actual : 0);
            return;
        }
        if (sync_wait.waiting && sync_wait.trb == td->last_trb) {
            sync_wait.done = true;
            sync_wait.status = ((uint32_t)cc << 24) | (actual & 0xFFFFFF);
        }
        return;
    }
    queue_cb(td->cb, td->cookie, ep->cancelling ? ep->cancelling : cc_to_status(cc), ep->cancelling ? 0 : actual);
}

static void handle_transfer_event(const xhci_trb_t *ev)
{
    uint8_t slot = TRB_GET_SLOT(ev->control);
    uint8_t dci = TRB_GET_EP(ev->control);
    uint8_t cc = EV_CC(ev->status);
    uint32_t residual = EV_RESIDUAL(ev->status);
    uint8_t di = slot_to_dev[slot];
    if (di == 0xFF || dci == 0 || dci > 31 || !devs[di].used) {
        LOG("transfer event for unknown slot %u dci %u (cc %u)\n", slot, dci, cc);
        return;
    }
    device_t *d = &devs[di];
    endpoint_t *ep = &d->eps[dci];
    if (ep->td_head == ep->td_tail) {
        LOG("transfer event with no TD pending: slot %u dci %u cc %u trb 0x%lx\n", slot, dci, cc, ev->param);
        return;
    }
    td_t *td = &ep->tds[ep->td_tail % MAX_TDS];
    if (ev->param != td->last_trb) {
        /* an intermediate TRB of the TD: a short packet (ISP) or an error in the middle */
        if (cc == CC_SHORT_PACKET || cc == CC_SUCCESS) {
            /* bytes before this TRB: walk the ring from the TD's first data TRB is more than we track;
             * the controller reports the residual of this TRB only. Approximate: total - residual of
             * the whole TD is unknown, so remember the residual and finish at the IOC TRB. */
            td->short_seen = true;
            td->actual = td->total > residual ? td->total - residual : 0;
            return;
        }
        /* an error mid-TD: the endpoint halts; complete now */
        td_complete(d, ep, td, cc, 0);
    } else {
        uint32_t actual;
        if (td->short_seen) {
            actual = td->actual;
        } else if (cc == CC_SUCCESS || cc == CC_SHORT_PACKET) {
            /* for a control TD the IOC TRB is the status stage (length 0): residual is 0 and the data stage
             * either completed in full or raised a short-packet event handled above */
            actual = (ep->type == EP_TYPE_CONTROL) ? td->total : (td->total > residual ? td->total - residual : 0);
        } else {
            actual = 0;
        }
        td_complete(d, ep, td, cc, actual);
    }
    if (cc == CC_STALL || cc == CC_USB_TRANSACTION_ERR || cc == CC_BABBLE || cc == CC_TRB_ERROR) {
        ep->needs_recovery = true;
        ep->recovery_cc = cc;
    }
}

/* Reset Endpoint + Set TR Dequeue past the failed TD (the rest of the FIFO stays valid) */
static void recover_endpoint(device_t *d, endpoint_t *ep)
{
    ep->needs_recovery = false;
    uint8_t cc = cmd_run(0, 0, TRB_TYPE(TRB_RESET_EP) | TRB_SLOT(d->slot) | TRB_EP(ep->dci), NULL);
    if (cc != CC_SUCCESS && cc != CC_CONTEXT_STATE_ERROR) {
        LOG_ERR("slot %u dci %u: Reset Endpoint cc %u\n", d->slot, ep->dci, cc);
    }
    /* dequeue pointer: after the failed TD = the next pending TD's first TRB; if none, the enqueue pointer */
    uint64_t deq;
    if (ep->td_head != ep->td_tail) {
        /* the TD just completed is already popped: its next_trb is where the next one starts */
        td_t *prev = &ep->tds[(ep->td_tail - 1) % MAX_TDS];
        deq = prev->next_trb;
    } else {
        deq = ring_enq_ptr(ep->ring);
    }
    cc = cmd_run(deq, 0, TRB_TYPE(TRB_SET_TR_DEQUEUE) | TRB_SLOT(d->slot) | TRB_EP(ep->dci), NULL);
    if (cc != CC_SUCCESS) {
        LOG_ERR("slot %u dci %u: Set TR Dequeue cc %u\n", d->slot, ep->dci, cc);
    }
    if (ep->td_head != ep->td_tail) {
        barrier();
        db[d->slot] = ep->dci;   /* resume the queued TDs */
    }
    DBG("slot %u dci %u recovered after cc %u\n", d->slot, ep->dci, ep->recovery_cc);
}

/* Synchronous control transfer on EP0 (enumeration, hubs). Returns the completion code; *actual bytes. */
static uint8_t xfer_run(device_t *d, const uint8_t setup[8], uint64_t data_paddr, uint32_t len, uint32_t *actual)
{
    td_t *td = queue_control(d, setup, data_paddr, len, NULL, NULL);
    if (!td) {
        return CC_RESOURCE_ERROR;
    }
    sync_wait.waiting = true;
    sync_wait.done = false;
    sync_wait.trb = td->last_trb;
    cmd_depth++;
    uint64_t deadline = now_ns() + XFER_TIMEOUT_NS;
    while (!sync_wait.done) {
        process_events();
        if (!sync_wait.done && now_ns() > deadline) {
            sync_wait.waiting = false;
            cmd_depth--;
            LOG_ERR("slot %u: control transfer %02x %02x timed out\n", d->slot, setup[0], setup[1]);
            return CC_INVALID;
        }
    }
    sync_wait.waiting = false;
    cmd_depth--;
    if (actual) {
        *actual = EV_RESIDUAL(sync_wait.status);
    }
    endpoint_t *ep = &d->eps[1];
    if (ep->needs_recovery) {
        recover_endpoint(d, ep);
    }
    return EV_CC(sync_wait.status);
}

static uint8_t ctrl_in(device_t *d, uint8_t rtype, uint8_t req, uint16_t val, uint16_t idx, void *buf, uint16_t len,
                       uint32_t *actual)
{
    uint8_t setup[8] = { rtype | USB_DIR_IN, req, val & 0xFF, val >> 8, idx & 0xFF, idx >> 8, len & 0xFF, len >> 8 };
    return xfer_run(d, setup, len ? dma_paddr_of(buf) : 0, len, actual);
}

static uint8_t ctrl_out(device_t *d, uint8_t rtype, uint8_t req, uint16_t val, uint16_t idx)
{
    uint8_t setup[8] = { rtype, req, val & 0xFF, val >> 8, idx & 0xFF, idx >> 8, 0, 0 };
    return xfer_run(d, setup, 0, 0, NULL);
}

/* ---- contexts ----------------------------------------------------------------------------- */
static inline uint32_t *in_icc(device_t *d)
{
    return d->in_ctx;
}

static inline uint32_t *in_slot(device_t *d)
{
    return (uint32_t *)((uint8_t *)d->in_ctx + ctx_size);
}

static inline uint32_t *in_ep(device_t *d, uint8_t dci)
{
    return (uint32_t *)((uint8_t *)d->in_ctx + ctx_size * (1 + dci));
}

static inline uint32_t *out_slot(device_t *d)
{
    return d->out_ctx;
}

static inline uint32_t *out_ep(device_t *d, uint8_t dci)
{
    return (uint32_t *)((uint8_t *)d->out_ctx + ctx_size * dci);
}

static void ctx_clear(uint32_t *c)
{
    for (uint32_t i = 0; i < ctx_size / 4; i++) {
        c[i] = 0;
    }
}

static void in_ctx_clear(device_t *d)
{
    uint8_t *p = (uint8_t *)d->in_ctx;
    for (uint32_t i = 0; i < ctx_size * 33; i++) {
        p[i] = 0;
    }
}

static uint16_t ep0_max_packet(uint8_t speed)
{
    switch (speed) {
    case XHCI_SPEED_LOW:
    case XHCI_SPEED_FULL:
        return 8;
    case XHCI_SPEED_HIGH:
        return 64;
    default:
        return 512;
    }
}

static void fill_ep_ctx(uint32_t *c, uint8_t type, uint16_t max_packet, uint8_t max_burst, uint8_t interval,
                        uint64_t deq, uint16_t avg_trb, uint32_t esit)
{
    ctx_clear(c);
    c[0] = EP_INTERVAL(interval) | ((esit >> 16) << 24);
    c[1] = EP_CERR(type == EP_TYPE_ISOCH_IN || type == EP_TYPE_ISOCH_OUT ? 0 : 3) | EP_TYPE(type)
         | EP_MAX_BURST(max_burst) | EP_MAX_PACKET(max_packet);
    c[2] = (uint32_t)deq;
    c[3] = (uint32_t)(deq >> 32);
    c[4] = EP_AVG_TRB_LEN(avg_trb) | EP_MAX_ESIT_LO(esit & 0xFFFF);
}

/* highest set bit index (0-based), 0 for 0 */
static uint8_t fls32(uint32_t v)
{
    uint8_t n = 0;
    while (v > 1) {
        v >>= 1;
        n++;
    }
    return n;
}

/* xHCI endpoint interval exponent (units of 125 us) from a descriptor */
static uint8_t ep_interval(uint8_t speed, uint8_t attr_type, uint8_t bInterval)
{
    if (speed == XHCI_SPEED_HIGH || speed == XHCI_SPEED_SUPER) {
        if (attr_type == 3 || attr_type == 1) {   /* interrupt, isoch: 2^(bInterval-1) */
            uint8_t i = bInterval ? bInterval - 1 : 0;
            return i > 15 ? 15 : i;
        }
        return 0;
    }
    /* FS/LS: bInterval in frames (1 ms); LS interrupt is at least 8 ms */
    if (attr_type == 3) {
        uint32_t frames = bInterval ? bInterval : 1;
        if (speed == XHCI_SPEED_LOW && frames < 8) {
            frames = 8;
        }
        uint8_t e = fls32(frames) + 3;
        return e > 10 ? 10 : (e < 3 ? 3 : e);
    }
    if (attr_type == 1) {
        return 3;   /* FS isoch: every frame */
    }
    return 0;
}

/* ---- descriptors ---------------------------------------------------------------------------- */
/* Iterate the descriptors of configuration `cfgdesc` (its full wTotalLength bytes). */
typedef struct desc_iter {
    const uint8_t *p, *end;
} desc_iter_t;

static bool desc_next(desc_iter_t *it, const uint8_t **out)
{
    if (it->p + 2 > it->end || it->p[0] < 2 || it->p + it->p[0] > it->end) {
        return false;
    }
    *out = it->p;
    it->p += it->p[0];
    return true;
}

/* The configuration descriptor with bConfigurationValue `value` (0: the first) in the stored descriptors */
static const usb_config_descriptor_t *find_config(device_t *d, uint8_t value)
{
    const uint8_t *p = d->desc + 18, *end = d->desc + d->desc_len;
    while (p + sizeof(usb_config_descriptor_t) <= end) {
        const usb_config_descriptor_t *c = (const usb_config_descriptor_t *)p;
        if (c->bDescriptorType != USB_DT_CONFIG || c->wTotalLength < 9) {
            return NULL;
        }
        if (value == 0 || c->bConfigurationValue == value) {
            return c;
        }
        p += c->wTotalLength;
    }
    return NULL;
}

/* Build the endpoint contexts of the endpoints of interface `iface`, alternate `alt` of config `c`
 * (iface 0xFF: alternate 0 of every interface); sets add flags; returns the highest DCI, 0 if none. */
static uint8_t add_interface_endpoints(device_t *d, const usb_config_descriptor_t *c, uint8_t iface, uint8_t alt,
                                       uint32_t *add_flags, uint8_t *max_dci)
{
    desc_iter_t it = { (const uint8_t *)c + c->bLength, (const uint8_t *)c + c->wTotalLength };
    const uint8_t *p;
    const usb_interface_descriptor_t *cur = NULL;
    bool take = false;
    uint8_t n = 0;
    while (desc_next(&it, &p)) {
        if (p[1] == USB_DT_INTERFACE && p[0] >= 9) {
            cur = (const usb_interface_descriptor_t *)p;
            take = (iface == 0xFF) ? cur->bAlternateSetting == 0 : (cur->bInterfaceNumber == iface && cur->bAlternateSetting == alt);
        } else if (p[1] == USB_DT_ENDPOINT && p[0] >= 7 && take && cur) {
            const usb_endpoint_descriptor_t *e = (const usb_endpoint_descriptor_t *)p;
            uint8_t num = e->bEndpointAddress & 0xF;
            bool in = e->bEndpointAddress & 0x80;
            uint8_t attr = e->bmAttributes & 3;
            if (num == 0 || attr == 0) {
                continue;
            }
            uint8_t dci = num * 2 + (in ? 1 : 0);
            uint8_t type = (attr == 1 ? EP_TYPE_ISOCH_OUT : attr == 2 ? EP_TYPE_BULK_OUT : EP_TYPE_INTR_OUT) + (in ? 4 : 0);
            uint16_t mps = e->wMaxPacketSize & 0x7FF;
            uint8_t burst = 0;
            if (d->speed == XHCI_SPEED_HIGH && attr != 2) {
                burst = (e->wMaxPacketSize >> 11) & 3;
            }
            /* SuperSpeed: the companion descriptor follows */
            if (d->speed >= XHCI_SPEED_SUPER) {
                const uint8_t *q = it.p;
                if (q + 6 <= it.end && q[1] == USB_DT_SS_EP_COMPANION) {
                    burst = ((const usb_ss_ep_companion_t *)q)->bMaxBurst;
                }
            }
            endpoint_t *ep = &d->eps[dci];
            if (!ep->ring) {
                ep->ring = ring_get();
                if (!ep->ring) {
                    return n;
                }
            } else {
                ring_reset(ep->ring);
            }
            ep->td_head = ep->td_tail = 0;
            ep->needs_recovery = false;
            ep->cancelling = 0;
            ep->dci = dci;
            ep->type = type;
            ep->max_packet = mps;
            ep->iface = cur->bInterfaceNumber;
            ep->alt = cur->bAlternateSetting;
            uint32_t esit = (attr == 2) ? 0 : (uint32_t)mps * (burst + 1);
            uint16_t avg = attr == 2 ? 3072 : (attr == 3 ? 1024 : 3072);
            fill_ep_ctx(in_ep(d, dci), type, mps, burst, ep_interval(d->speed, attr, e->bInterval),
                        ep->ring->paddr | 1, avg, esit);
            *add_flags |= 1u << dci;
            if (dci > *max_dci) {
                *max_dci = dci;
            }
            n++;
        }
    }
    return n;
}

/* Cancel the TDs pending on an endpoint (reconfiguration or detach) */
static void ep_cancel_all(device_t *d, endpoint_t *ep, uint8_t status)
{
    while (ep->td_head != ep->td_tail) {
        td_t *td = &ep->tds[ep->td_tail % MAX_TDS];
        ep->td_tail++;
        if (td->cb) {
            queue_cb(td->cb, td->cookie, status, 0);
        }
    }
}

/* Configure Endpoint with the current input context flags; on success the endpoints in drop are gone */
static uint8_t configure_endpoints(device_t *d, uint32_t drop, uint32_t add, uint8_t max_dci, bool hub)
{
    uint32_t *icc = in_icc(d);
    icc[0] = drop & ~1u;
    icc[1] = add | 1u;   /* the slot context is always evaluated */
    uint32_t *sl = in_slot(d);
    uint32_t *osl = out_slot(d);
    /* keep the controller's view of the slot (route, speed, port, address), update the entries count */
    sl[0] = (osl[0] & ~SLOT_CTX_ENTRIES(31)) | SLOT_CTX_ENTRIES(max_dci ? max_dci : 1);
    sl[1] = osl[1];
    sl[2] = osl[2];
    sl[3] = 0;
    if (hub) {
        sl[0] |= SLOT_HUB;
        sl[1] = (sl[1] & 0x00FFFFFF) | SLOT_NUM_PORTS(d->hub_ports);
        if (d->speed == XHCI_SPEED_HIGH) {
            sl[2] = (sl[2] & ~SLOT_TTT(3)) | SLOT_TTT(d->hub_tt_think);
        }
    }
    for (uint8_t dci = 2; dci <= 31; dci++) {
        if (drop & (1u << dci)) {
            endpoint_t *ep = &d->eps[dci];
            ep_cancel_all(d, ep, USBH_CANCELLED);
            if (!(add & (1u << dci))) {
                ctx_clear(in_ep(d, dci));
            }
        }
    }
    uint8_t cc = cmd_run(d->in_ctx_paddr, 0, TRB_TYPE(TRB_CONFIGURE_EP) | TRB_SLOT(d->slot), NULL);
    if (cc != CC_SUCCESS) {
        LOG_ERR("slot %u: Configure Endpoint cc %u (drop 0x%x add 0x%x)\n", d->slot, cc, drop, add);
        return cc;
    }
    for (uint8_t dci = 2; dci <= 31; dci++) {
        endpoint_t *ep = &d->eps[dci];
        if ((drop & (1u << dci)) && !(add & (1u << dci))) {
            ep->configured = false;
            ring_put(ep->ring);
            ep->ring = NULL;
        }
        if (add & (1u << dci)) {
            ep->configured = true;
        }
    }
    return CC_SUCCESS;
}

static uint32_t configured_eps_of(device_t *d, uint8_t iface, bool all)
{
    uint32_t m = 0;
    for (uint8_t dci = 2; dci <= 31; dci++) {
        if (d->eps[dci].configured && (all || d->eps[dci].iface == iface)) {
            m |= 1u << dci;
        }
    }
    return m;
}

static uint8_t max_configured_dci(device_t *d, uint32_t extra)
{
    uint8_t m = 1;
    for (uint8_t dci = 2; dci <= 31; dci++) {
        if (d->eps[dci].configured || (extra & (1u << dci))) {
            m = dci;
        }
    }
    return m;
}

/* SET_CONFIGURATION(value): endpoints of alt 0 of every interface. Returns a completion code. */
static uint8_t set_configuration(device_t *d, uint8_t value)
{
    uint32_t drop = configured_eps_of(d, 0, true);
    uint32_t add = 0;
    uint8_t max_dci = 1;
    if (value) {
        const usb_config_descriptor_t *c = find_config(d, value);
        if (!c) {
            LOG_ERR("slot %u: no configuration %u\n", d->slot, value);
            return CC_PARAMETER_ERROR;
        }
        add_interface_endpoints(d, c, 0xFF, 0, &add, &max_dci);
    }
    uint8_t cc = configure_endpoints(d, drop, add, max_dci, d->is_hub);
    if (cc != CC_SUCCESS) {
        return cc;
    }
    d->active_config = value;
    for (int i = 0; i < 16; i++) {
        d->alt[i] = 0;
    }
    return CC_SUCCESS;
}

static uint8_t set_interface(device_t *d, uint8_t iface, uint8_t alt)
{
    if (!d->active_config || iface >= 16) {
        return CC_CONTEXT_STATE_ERROR;
    }
    const usb_config_descriptor_t *c = find_config(d, d->active_config);
    if (!c) {
        return CC_PARAMETER_ERROR;
    }
    uint32_t drop = configured_eps_of(d, iface, false);
    uint32_t add = 0;
    uint8_t max_dci = 1;
    add_interface_endpoints(d, c, iface, alt, &add, &max_dci);
    uint8_t m2 = max_configured_dci(d, add);
    /* dropped endpoints no longer count */
    uint8_t cc = configure_endpoints(d, drop, add, m2 > max_dci ? m2 : max_dci, d->is_hub);
    if (cc == CC_SUCCESS) {
        d->alt[iface] = alt;
    }
    return cc;
}

/* ---- class drivers ---------------------------------------------------------------------------- */
static void probe_device(device_t *d)
{
    const uint8_t *cfgs[8];
    uint16_t lens[8];
    uint8_t n = 0;
    const uint8_t *p = d->desc + 18, *end = d->desc + d->desc_len;
    while (n < 8 && p + 9 <= end && p[1] == USB_DT_CONFIG) {
        uint16_t total = p[2] | (p[3] << 8);
        if (total < 9 || p + total > end) {
            break;
        }
        cfgs[n] = p;
        lens[n] = total;
        n++;
        p += total;
    }
    for (int i = 0; i < nclasses; i++) {
        if (classes[i]->probe && classes[i]->probe(d->slot, d->desc, cfgs, lens, n)) {
            d->drv = classes[i];
            LOG("dev %u -> class driver %s\n", d->slot, classes[i]->name ? classes[i]->name : "?");
            return;
        }
    }
    LOG("dev %u %04x:%04x: no class driver claims it\n", d->slot, d->dd.idVendor, d->dd.idProduct);
}

/* ---- devices: enumeration and removal ------------------------------------------------------ */
static void device_free(device_t *d);

static device_t *device_alloc(void)
{
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (!devs[i].used) {
            device_t *d = &devs[i];
            d->used = true;
            d->drv = NULL;
            d->parent = 0xFF;
            d->active_config = 0;
            d->is_hub = false;
            d->hub_pending = 0;
            for (int k = 0; k < 16; k++) {
                d->children[k] = 0xFF;
                d->alt[k] = 0;
            }
            for (int k = 0; k < 32; k++) {
                d->eps[k].configured = false;
                d->eps[k].ring = NULL;
                d->eps[k].td_head = d->eps[k].td_tail = 0;
                d->eps[k].needs_recovery = false;
            }
            return d;
        }
    }
    LOG_ERR("no free device slot\n");
    return NULL;
}

static const char *speed_name(uint8_t s)
{
    switch (s) {
    case XHCI_SPEED_LOW: return "low";
    case XHCI_SPEED_FULL: return "full";
    case XHCI_SPEED_HIGH: return "high";
    case XHCI_SPEED_SUPER: return "super";
    default: return "?";
    }
}

static void hub_init(device_t *d);

/* Enumerate a newly connected device. root_port 1-based; parent 0xFF for a root port. */
static device_t *enumerate(uint8_t root_port, uint8_t speed, uint32_t route, uint8_t depth, uint8_t parent, uint8_t parent_port)
{
    device_t *d = device_alloc();
    if (!d) {
        return NULL;
    }
    d->root_port = root_port;
    d->speed = speed;
    d->route = route;
    d->depth = depth;
    d->parent = parent;
    d->parent_port = parent_port;
    d->desc = d->desc_store;
    d->desc_len = 0;

    uint32_t evc = 0;
    uint8_t cc = cmd_run(0, 0, TRB_TYPE(TRB_ENABLE_SLOT), &evc);
    if (cc != CC_SUCCESS) {
        LOG_ERR("port %u: Enable Slot cc %u\n", root_port, cc);
        d->used = false;
        return NULL;
    }
    d->slot = TRB_GET_SLOT(evc);
    slot_to_dev[d->slot] = (uint8_t)(d - devs);
    for (uint32_t i = 0; i < ctx_size * 32 / 4; i++) {
        d->out_ctx[i] = 0;
    }
    dcbaa[d->slot] = d->out_ctx_paddr;

    endpoint_t *ep0 = &d->eps[1];
    ep0->ring = ring_get();
    if (!ep0->ring) {
        device_free(d);
        return NULL;
    }
    ep0->configured = true;
    ep0->dci = 1;
    ep0->type = EP_TYPE_CONTROL;
    ep0->max_packet = ep0_max_packet(speed);

    in_ctx_clear(d);
    in_icc(d)[1] = 0x3;
    uint32_t *sl = in_slot(d);
    sl[0] = SLOT_ROUTE(route) | SLOT_SPEED(speed) | SLOT_CTX_ENTRIES(1);
    sl[1] = SLOT_ROOT_PORT(root_port);
    sl[2] = SLOT_INTR_TARGET(0);
    if (parent != 0xFF && (speed == XHCI_SPEED_LOW || speed == XHCI_SPEED_FULL)) {
        /* behind a hub: the transaction translator is the nearest high-speed hub */
        device_t *h = &devs[parent];
        uint8_t hp = parent_port;
        while (h->speed != XHCI_SPEED_HIGH && h->parent != 0xFF) {
            hp = h->parent_port;
            h = &devs[h->parent];
        }
        if (h->speed == XHCI_SPEED_HIGH) {
            sl[2] |= SLOT_TT_SLOT(h->slot) | SLOT_TT_PORT(hp);
        }
    }
    fill_ep_ctx(in_ep(d, 1), EP_TYPE_CONTROL, ep0->max_packet, 0, 0, ep0->ring->paddr | 1, 8, 0);

    cc = cmd_run(d->in_ctx_paddr, 0, TRB_TYPE(TRB_ADDRESS_DEVICE) | TRB_SLOT(d->slot), NULL);
    if (cc != CC_SUCCESS) {
        LOG_ERR("port %u slot %u: Address Device cc %u\n", root_port, d->slot, cc);
        device_free(d);
        return NULL;
    }
    DBG("slot %u addressed: address %u state %u\n", d->slot, SLOT_GET_ADDR(out_slot(d)[3]), SLOT_GET_STATE(out_slot(d)[3]));

    /* device descriptor: the first 8 bytes tell EP0's max packet for full speed */
    uint32_t actual = 0;
    cc = ctrl_in(d, USB_RECIP_DEVICE, USB_REQ_GET_DESCRIPTOR, USB_DT_DEVICE << 8, 0, enum_buf, 8, &actual);
    if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) {
        LOG_ERR("slot %u: GET_DESCRIPTOR(device, 8) cc %u\n", d->slot, cc);
        device_free(d);
        return NULL;
    }
    if (speed == XHCI_SPEED_FULL && enum_buf[7] != ep0->max_packet) {
        ep0->max_packet = enum_buf[7];
        in_ctx_clear(d);
        in_icc(d)[1] = 1u << 1;
        uint32_t *e = in_ep(d, 1);
        for (uint32_t i = 0; i < ctx_size / 4; i++) {
            e[i] = out_ep(d, 1)[i];
        }
        e[1] = (e[1] & 0xFFFF) | EP_MAX_PACKET(ep0->max_packet);
        cc = cmd_run(d->in_ctx_paddr, 0, TRB_TYPE(TRB_EVALUATE_CTX) | TRB_SLOT(d->slot), NULL);
        if (cc != CC_SUCCESS) {
            LOG_ERR("slot %u: Evaluate Context (EP0 max packet %u) cc %u\n", d->slot, ep0->max_packet, cc);
        }
    }
    cc = ctrl_in(d, USB_RECIP_DEVICE, USB_REQ_GET_DESCRIPTOR, USB_DT_DEVICE << 8, 0, enum_buf, 18, &actual);
    if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) {
        LOG_ERR("slot %u: GET_DESCRIPTOR(device) cc %u\n", d->slot, cc);
        device_free(d);
        return NULL;
    }
    for (int i = 0; i < 18; i++) {
        ((uint8_t *)&d->dd)[i] = enum_buf[i];
        d->desc[i] = enum_buf[i];
    }
    d->desc_len = 18;
    for (uint8_t ci = 0; ci < d->dd.bNumConfigurations && ci < 8; ci++) {
        cc = ctrl_in(d, USB_RECIP_DEVICE, USB_REQ_GET_DESCRIPTOR, (USB_DT_CONFIG << 8) | ci, 0, enum_buf, 9, &actual);
        if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) {
            LOG_ERR("slot %u: GET_DESCRIPTOR(config %u, 9) cc %u\n", d->slot, ci, cc);
            break;
        }
        uint16_t total = enum_buf[2] | (enum_buf[3] << 8);
        if (total < 9) {
            break;
        }
        if (d->desc_len + total > USBH_DESC_MAX) {
            LOG("slot %u: configuration %u (%u bytes) does not fit the descriptor slot, skipped\n", d->slot, ci, total);
            break;
        }
        if (total > ENUM_BUF_SIZE) {
            total = ENUM_BUF_SIZE;
        }
        cc = ctrl_in(d, USB_RECIP_DEVICE, USB_REQ_GET_DESCRIPTOR, (USB_DT_CONFIG << 8) | ci, 0, enum_buf, total, &actual);
        if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) {
            LOG_ERR("slot %u: GET_DESCRIPTOR(config %u, %u) cc %u\n", d->slot, ci, total, cc);
            break;
        }
        for (uint32_t i = 0; i < total; i++) {
            d->desc[d->desc_len + i] = enum_buf[i];
        }
        d->desc_len += total;
    }
    const usb_config_descriptor_t *c0 = find_config(d, 0);
    LOG("dev %u port %u %s%s speed %04x:%04x class %02x/%02x/%02x configs %u ep0 %u, config 1: %u interfaces, %u bytes of descriptors\n",
        d->slot, root_port, depth ? "(hub) " : "", speed_name(speed), d->dd.idVendor, d->dd.idProduct,
        d->dd.bDeviceClass, d->dd.bDeviceSubClass, d->dd.bDeviceProtocol, d->dd.bNumConfigurations, ep0->max_packet,
        c0 ? c0->bNumInterfaces : 0, d->desc_len);

    if (d->dd.bDeviceClass == USB_CLASS_HUB) {
        hub_init(d);
        return d;
    }
    probe_device(d);
    return d;
}

static void device_free(device_t *d)
{
    if (!d->used) {
        return;
    }
    /* children first */
    for (int p = 0; p < 16; p++) {
        if (d->children[p] != 0xFF) {
            device_free(&devs[d->children[p]]);
            d->children[p] = 0xFF;
        }
    }
    for (int dci = 1; dci <= 31; dci++) {
        endpoint_t *ep = &d->eps[dci];
        ep_cancel_all(d, ep, USBH_DISCONNECTED);
        ring_put(ep->ring);
        ep->ring = NULL;
        ep->configured = false;
    }
    if (d->drv) {
        const usbh_class_driver_t *drv = d->drv;
        d->drv = NULL;
        run_callbacks();   /* pending transfers complete with USBH_DISCONNECTED before disconnected() */
        if (drv->disconnected) {
            drv->disconnected(d->slot);
        }
    }
    if (d->slot) {
        uint8_t cc = cmd_run(0, 0, TRB_TYPE(TRB_DISABLE_SLOT) | TRB_SLOT(d->slot), NULL);
        if (cc != CC_SUCCESS) {
            LOG("slot %u: Disable Slot cc %u\n", d->slot, cc);
        }
        dcbaa[d->slot] = 0;
        slot_to_dev[d->slot] = 0xFF;
    }
    LOG("dev %u gone (port %u)\n", d->slot, d->root_port);
    d->slot = 0;
    d->used = false;
}

/* ---- hubs ----------------------------------------------------------------------------------- */
static void hub_post_status(device_t *d)
{
    if (d->hub_intr_dci && d->eps[d->hub_intr_dci].configured) {
        queue_normal(d, d->hub_intr_dci, dma_paddr_of(d->hub_buf), d->hub_ep_max > 8 ? 8 : d->hub_ep_max, false, NULL, HUB_COOKIE);
    }
}

static void hub_init(device_t *d)
{
    d->is_hub = true;
    bool ss = d->speed >= XHCI_SPEED_SUPER;
    uint32_t actual = 0;
    uint8_t cc = ctrl_in(d, USB_TYPE_CLASS | USB_RECIP_DEVICE, USB_REQ_GET_DESCRIPTOR,
                         (ss ? USB_DT_SS_HUB : USB_DT_HUB) << 8, 0, enum_buf, 12, &actual);
    if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) {
        LOG_ERR("hub slot %u: GET_DESCRIPTOR(hub) cc %u\n", d->slot, cc);
        return;
    }
    usb_hub_descriptor_t *h = (usb_hub_descriptor_t *)enum_buf;
    d->hub_ports = h->bNbrPorts > 15 ? 15 : h->bNbrPorts;
    d->hub_tt_think = (h->wHubCharacteristics >> 5) & 3;
    uint8_t pwr_ms = h->bPwrOn2PwrGood * 2;
    /* the hub's interrupt endpoint (status change) */
    const usb_config_descriptor_t *c = find_config(d, 0);
    d->hub_intr_dci = 0;
    if (c) {
        desc_iter_t it = { (const uint8_t *)c + c->bLength, (const uint8_t *)c + c->wTotalLength };
        const uint8_t *p;
        while (desc_next(&it, &p)) {
            if (p[1] == USB_DT_ENDPOINT && (p[2] & 0x80) && (p[3] & 3) == 3) {
                d->hub_intr_dci = (p[2] & 0xF) * 2 + 1;
                d->hub_ep_max = p[4];
                break;
            }
        }
    }
    cc = set_configuration(d, c ? c->bConfigurationValue : 1);
    if (cc != CC_SUCCESS) {
        LOG_ERR("hub slot %u: configure cc %u\n", d->slot, cc);
        return;
    }
    cc = ctrl_out(d, USB_RECIP_DEVICE, USB_REQ_SET_CONFIGURATION, c ? c->bConfigurationValue : 1, 0);
    if (cc != CC_SUCCESS) {
        LOG_ERR("hub slot %u: SET_CONFIGURATION cc %u\n", d->slot, cc);
        return;
    }
    for (uint8_t p = 1; p <= d->hub_ports; p++) {
        ctrl_out(d, USB_TYPE_CLASS | USB_RECIP_OTHER, USB_REQ_SET_FEATURE, HUB_FEATURE_PORT_POWER, p);
    }
    delay_ms(pwr_ms + 20);
    LOG("hub %u: %u ports, %s speed, powered\n", d->slot, d->hub_ports, speed_name(d->speed));
    d->hub_pending = (1u << (d->hub_ports + 1)) - 2;   /* look at every port once */
    hub_post_status(d);
}

static void hub_handle_port(device_t *h, uint8_t p)
{
    uint32_t st = 0, actual = 0;
    uint8_t cc = ctrl_in(h, USB_TYPE_CLASS | USB_RECIP_OTHER, USB_REQ_GET_STATUS, 0, p, enum_buf, 4, &actual);
    if (cc != CC_SUCCESS && cc != CC_SHORT_PACKET) {
        LOG_ERR("hub %u port %u: GET_STATUS cc %u\n", h->slot, p, cc);
        return;
    }
    st = enum_buf[0] | (enum_buf[1] << 8) | (enum_buf[2] << 16) | ((uint32_t)enum_buf[3] << 24);
    if (st & HUB_PORT_CHANGE_CONNECTION) {
        ctrl_out(h, USB_TYPE_CLASS | USB_RECIP_OTHER, USB_REQ_CLEAR_FEATURE, HUB_FEATURE_C_PORT_CONNECTION, p);
    }
    if (st & HUB_PORT_CHANGE_RESET) {
        ctrl_out(h, USB_TYPE_CLASS | USB_RECIP_OTHER, USB_REQ_CLEAR_FEATURE, HUB_FEATURE_C_PORT_RESET, p);
    }
    bool connected = st & HUB_PORT_STATUS_CONNECTION;
    uint8_t child = h->children[p];
    if (!connected) {
        if (child != 0xFF) {
            device_free(&devs[child]);
            h->children[p] = 0xFF;
        }
        return;
    }
    if (child != 0xFF) {
        return;   /* already enumerated */
    }
    /* reset the port, wait for C_PORT_RESET */
    cc = ctrl_out(h, USB_TYPE_CLASS | USB_RECIP_OTHER, USB_REQ_SET_FEATURE, HUB_FEATURE_PORT_RESET, p);
    if (cc != CC_SUCCESS) {
        LOG_ERR("hub %u port %u: PORT_RESET cc %u\n", h->slot, p, cc);
        return;
    }
    uint64_t deadline = now_ns() + RESET_TIMEOUT_NS;
    for (;;) {
        delay_ms(10);
        cc = ctrl_in(h, USB_TYPE_CLASS | USB_RECIP_OTHER, USB_REQ_GET_STATUS, 0, p, enum_buf, 4, &actual);
        st = enum_buf[0] | (enum_buf[1] << 8) | (enum_buf[2] << 16) | ((uint32_t)enum_buf[3] << 24);
        if (cc == CC_SUCCESS && (st & HUB_PORT_CHANGE_RESET)) {
            ctrl_out(h, USB_TYPE_CLASS | USB_RECIP_OTHER, USB_REQ_CLEAR_FEATURE, HUB_FEATURE_C_PORT_RESET, p);
            break;
        }
        if (now_ns() > deadline) {
            LOG_ERR("hub %u port %u: reset did not complete (status 0x%x)\n", h->slot, p, st);
            return;
        }
    }
    delay_ms(10);
    uint8_t speed;
    if (h->speed >= XHCI_SPEED_SUPER) {
        speed = XHCI_SPEED_SUPER;
    } else if (st & HUB_PORT_STATUS_LOW_SPEED) {
        speed = XHCI_SPEED_LOW;
    } else if (st & HUB_PORT_STATUS_HIGH_SPEED) {
        speed = XHCI_SPEED_HIGH;
    } else {
        speed = XHCI_SPEED_FULL;
    }
    uint32_t route = h->route | ((uint32_t)(p > 15 ? 15 : p) << (4 * h->depth));
    device_t *d = enumerate(h->root_port, speed, route, h->depth + 1, (uint8_t)(h - devs), p);
    if (d) {
        h->children[p] = (uint8_t)(d - devs);
    }
}

/* The hub's interrupt IN completed (host TD with HUB_COOKIE): bitmap of changed ports */
static void hub_check_status(device_t *h)
{
    /* called at the top level: look at the ports flagged, then re-post the status request */
    uint32_t pend = h->hub_pending;
    h->hub_pending = 0;
    for (uint8_t p = 1; p <= h->hub_ports; p++) {
        if (pend & (1u << p)) {
            hub_handle_port(h, p);
        }
    }
}

/* ---- root ports ------------------------------------------------------------------------------ */
static void port_clear_changes(uint8_t port, uint32_t bits)
{
    uint32_t v = rd32(op, XHCI_PORTSC(port));
    wr32(op, XHCI_PORTSC(port), (v & PORTSC_RW_MASK) | (bits & PORTSC_CHANGE_BITS));
}

/* device index attached directly to root port `port`, 0xFF if none */
static uint8_t root_device(uint8_t port)
{
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (devs[i].used && devs[i].depth == 0 && devs[i].root_port == port) {
            return (uint8_t)i;
        }
    }
    return 0xFF;
}

static void handle_port_change(uint8_t port)
{
    uint32_t sc = rd32(op, XHCI_PORTSC(port));
    DBG("port %u PORTSC 0x%08x\n", port, sc);
    port_clear_changes(port, sc);
    bool connected = sc & PORTSC_CCS;
    uint8_t di = root_device(port);
    if (!connected) {
        if (di != 0xFF) {
            device_free(&devs[di]);
        }
        return;
    }
    if (di != 0xFF) {
        if (sc & PORTSC_PRC) {
            DBG("port %u: reset change with a device present, ignored\n", port);
        }
        return;
    }
    if (!(sc & PORTSC_PED)) {
        if (port_major[port] == 3) {
            /* a USB3 port enables itself; if it is in polling/compliance we wait for the next change */
            if (PORTSC_PLS(sc) != 0) {
                DBG("port %u (USB3): connected, PLS %u, waiting\n", port, PORTSC_PLS(sc));
                return;
            }
        }
        /* USB2: reset the port */
        wr32(op, XHCI_PORTSC(port), (sc & PORTSC_RW_MASK) | PORTSC_PR);
        uint64_t deadline = now_ns() + RESET_TIMEOUT_NS;
        for (;;) {
            sc = rd32(op, XHCI_PORTSC(port));
            if (sc & PORTSC_PRC) {
                break;
            }
            if (now_ns() > deadline) {
                LOG_ERR("port %u: reset did not complete (PORTSC 0x%08x)\n", port, sc);
                return;
            }
        }
        port_clear_changes(port, PORTSC_PRC);
        if (!(sc & PORTSC_PED)) {
            LOG_ERR("port %u: not enabled after reset (PORTSC 0x%08x)\n", port, sc);
            return;
        }
        delay_ms(10);
    }
    uint8_t speed = PORTSC_SPEED(sc);
    if (speed == 0 || speed > 7) {
        LOG_ERR("port %u: unknown speed id %u\n", port, speed);
        return;
    }
    LOG("port %u: connected, %s speed, enumerating\n", port, speed_name(speed));
    enumerate(port, speed, 0, 0, 0xFF, 0);
}

/* ---- top level work after events --------------------------------------------------------------- */
static void do_pending_work(void)
{
    for (int pass = 0; pass < 4; pass++) {
        bool did = false;
        for (int i = 0; i < MAX_SLOTS; i++) {
            if (!devs[i].used) {
                continue;
            }
            for (int dci = 1; dci <= 31; dci++) {
                if (devs[i].eps[dci].needs_recovery) {
                    recover_endpoint(&devs[i], &devs[i].eps[dci]);
                    did = true;
                }
            }
        }
        while (port_pending) {
            uint8_t port = 0;
            for (uint8_t p = 1; p <= MAX_PORTS; p++) {
                if (port_pending & (1u << p)) {
                    port = p;
                    break;
                }
            }
            port_pending &= ~(1u << port);
            if (port <= max_ports) {
                handle_port_change(port);
            }
            did = true;
        }
        for (int i = 0; i < MAX_SLOTS; i++) {
            if (devs[i].used && devs[i].is_hub && devs[i].hub_pending) {
                hub_check_status(&devs[i]);
                hub_post_status(&devs[i]);
                did = true;
            }
        }
        run_callbacks();
        if (!did) {
            break;
        }
    }
}

/* hub status interrupt completions arrive through td_complete with cb NULL and cookie HUB_COOKIE */
static void hub_status_completed(device_t *h, uint32_t actual)
{
    if (actual == 0) {
        return;
    }
    uint32_t bits = 0;
    for (uint32_t i = 0; i < actual && i < 4; i++) {
        bits |= (uint32_t)h->hub_buf[i] << (8 * i);
    }
    h->hub_pending |= bits & ~1u;
}

/* ---- controller bring-up ----------------------------------------------------------------------- */
static bool wait_bits(volatile uint8_t *base, uint32_t off, uint32_t mask, uint32_t want, uint64_t timeout_ns)
{
    uint64_t deadline = now_ns() + timeout_ns;
    while ((rd32(base, off) & mask) != want) {
        if (now_ns() > deadline) {
            return false;
        }
    }
    return true;
}

static void parse_extended_caps(uint32_t hcc1)
{
    uint32_t off = HCC1_XECP(hcc1) * 4;
    for (int n = 0; off && n < 64; n++) {
        uint32_t d0 = rd32(mmio, off);
        uint8_t id = XECP_ID(d0);
        if (id == XECP_LEGACY) {
            if (d0 & USBLEGSUP_BIOS_OWNED) {
                LOG("BIOS owns the controller, claiming it\n");
                wr32(mmio, off, d0 | USBLEGSUP_OS_OWNED);
                if (!wait_bits(mmio, off, USBLEGSUP_BIOS_OWNED, 0, RESET_TIMEOUT_NS)) {
                    LOG_ERR("BIOS did not release the controller, going on anyway\n");
                }
            } else {
                wr32(mmio, off, d0 | USBLEGSUP_OS_OWNED);
            }
            /* no SMIs: clear the enables (bits 0,4,13,14,15), ack the status bits (29..31) */
            uint32_t ctl = rd32(mmio, off + 4);
            wr32(mmio, off + 4, (ctl & ~0xE033u) | 0xE0000000u);
        } else if (id == XECP_PROTOCOL) {
            uint8_t major = d0 >> 24;
            uint32_t d2 = rd32(mmio, off + 8);
            uint8_t first = d2 & 0xFF, count = (d2 >> 8) & 0xFF;
            for (uint8_t p = first; p < first + count && p <= MAX_PORTS; p++) {
                port_major[p] = major;
            }
            LOG("ports %u..%u: USB %u.%u\n", first, first + count - 1, major, (d0 >> 16) & 0xFF);
        }
        uint32_t next = XECP_NEXT(d0);
        if (!next) {
            break;
        }
        off += next * 4;
    }
}

/* The first device of a class (0xBBSSPP) the way the capDL initialiser walks for a PCI window
 * (manager/patches/rust-sel4/0002-capdl-pci-window.patch, docs/PCI_WINDOW.md): bus 0 device by device, function by
 * function, then the secondary buses of the PCI-PCI bridges met, in that order; an I/O BAR0 does not count. Both
 * walks must land on the same device: change one, change the other. xHCI (0004, UnoPci::find_xhci): the PCH's at
 * 00:14.0 when it is one — Intel from Tiger Lake on has the Thunderbolt/Type-C xHCI at 00:0d.0 first on the walk,
 * the USB-A ports on 00:14.0. */
static bool pci_find_class(uint32_t cls, uint8_t *bus_out, uint8_t *dev_out, uint8_t *fn_out)
{
    if (cls == 0x0C0330 && pci_read32(0, 0x14, 0, 0) != 0xFFFFFFFF && pci_read32(0, 0x14, 0, 0x08) >> 8 == cls
        && !(pci_read32(0, 0x14, 0, 0x10) & 1)) {
        *bus_out = 0;
        *dev_out = 0x14;
        *fn_out = 0;
        return true;
    }
    uint8_t buses[32] = { 0 };
    unsigned n = 1;
    for (unsigned i = 0; i < n; i++) {
        uint8_t bus = buses[i];
        for (int dev = 0; dev < 32; dev++) {
            if (pci_read32(bus, dev, 0, 0) == 0xFFFFFFFF) {
                continue;
            }
            int nfunc = (pci_read8(bus, dev, 0, 0x0E) & 0x80) ? 8 : 1;
            for (int fn = 0; fn < nfunc; fn++) {
                if (pci_read32(bus, dev, fn, 0) == 0xFFFFFFFF) {
                    continue;
                }
                if (pci_read32(bus, dev, fn, 0x08) >> 8 == cls) {
                    if (pci_read32(bus, dev, fn, 0x10) & 1) {
                        continue;
                    }
                    *bus_out = bus;
                    *dev_out = dev;
                    *fn_out = fn;
                    return true;
                }
                if ((pci_read8(bus, dev, fn, 0x0E) & 0x7F) == 1 && n < sizeof buses) {
                    uint8_t sec = pci_read8(bus, dev, fn, 0x19);
                    bool seen = sec == 0;
                    for (unsigned k = 0; k < n; k++) {
                        seen |= buses[k] == sec;
                    }
                    if (!seen) {
                        buses[n++] = sec;
                    }
                }
            }
        }
    }
    return false;
}

/* the controller's PCI address: .usb_driver_config, or (USB_PCI_ANY) the first xHCI class device */
static uint8_t pci_bus, pci_dev, pci_func;

static bool pci_setup(void)
{
    if (cfg.cfg_ioport == USB_CFG_IOPORT_NONE) {
        /* docs/USBNET.md §6, docs/INSTALLER_KEYBOARD.md (change 1): another PD holds 0xCF8. Nothing to find, read
         * or write in configuration space: the window is where the initialiser found the first xHCI (its BAR0),
         * MSE/BME are the initialiser's, and events are polled (usbh_poll from the PD's timer) */
        if (cfg.window != USB_WINDOW_PCI || cfg.irq_mode != USB_IRQ_NONE) {
            LOG_ERR("without 0xCF8 only the PCI window and polling (window %u, irq mode %u): rebuild with window=pci "
                    "irq=none\n", cfg.window, cfg.irq_mode);
            return false;
        }
        pci_bus = pci_dev = pci_func = USB_PCI_ANY;
        LOG("no PCI configuration space: BAR0 from the window (placeholder 0x%lx, %lu KiB), polling\n",
            cfg.mmio_paddr, cfg.mmio_size >> 10);
        return true;
    }
    if (cfg.pci_dev == USB_PCI_ANY) {
        if (!pci_find_class(0x0C0330, &pci_bus, &pci_dev, &pci_func)) {
            LOG_ERR("no xHCI controller (class 0c:03:30) on the PCI bus\n");
            return false;
        }
    } else {
        pci_bus = cfg.pci_bus;
        pci_dev = cfg.pci_dev;
        pci_func = cfg.pci_func;
    }
    uint8_t b = pci_bus, d = pci_dev, f = pci_func;
    uint32_t id = pci_read32(b, d, f, 0);
    uint32_t cls = pci_read32(b, d, f, 0x08) >> 8;
    if (id == 0xFFFFFFFF || cls != 0x0C0330) {
        LOG_ERR("no xHCI at %02x:%02x.%u (id %08x class %06x)\n", b, d, f, id, cls);
        return false;
    }
    uint64_t bar = pci_read32(b, d, f, 0x10);
    bool is64 = (bar & 0x6) == 0x4;
    if (is64) {
        bar |= (uint64_t)pci_read32(b, d, f, 0x14) << 32;
    }
    bar &= ~0xFull;
    LOG("controller %04x:%04x at %02x:%02x.%u, BAR0 0x%lx%s\n", id & 0xFFFF, id >> 16, b, d, f, bar, is64 ? " (64-bit)" : "");
    if (cfg.window == USB_WINDOW_PCI) {
        /* the initialiser created the window's frames at this BAR0 (or left them at the placeholder: then the
         * registers read back wrong and controller_init() refuses) */
        if (bar == 0 || (bar & 0xFFF) != 0) {
            LOG_ERR("BAR0 of %02x:%02x.%u is 0x%lx: unassigned by the firmware, nothing to map\n", b, d, f, bar);
            return false;
        }
        LOG("PCI window: the registers are mapped from BAR0 0x%lx (placeholder 0x%lx, %lu KiB)\n", bar, cfg.mmio_paddr,
            cfg.mmio_size >> 10);
    } else if (bar != cfg.mmio_paddr) {
        LOG_ERR("BAR0 is 0x%lx but the system maps 0x%lx: rebuild with --bar 0x%lx\n", bar, cfg.mmio_paddr, bar);
        return false;
    }
    uint16_t cmd = pci_read16(b, d, f, 0x04);
    cmd |= (1 << 1) | (1 << 2);   /* memory space, bus master */
    if (cfg.irq_mode == USB_IRQ_MSI) {
        cmd |= (1 << 10);         /* INTx disable */
    } else {
        cmd &= ~(1 << 10);
    }
    pci_write16(b, d, f, 0x04, cmd);
    if (cfg.irq_mode == USB_IRQ_MSI) {
        uint8_t cap = pci_find_cap(b, d, f, 0x05);
        if (!cap) {
            LOG_ERR("the controller has no MSI capability: build with USB_IRQ=ioapic:<pin>\n");
            return false;
        }
        uint16_t ctl = pci_read16(b, d, f, cap + 2);
        bool a64 = ctl & (1 << 7);
        pci_write32(b, d, f, cap + 4, 0xFEE00000u);   /* local APIC of CPU 0, physical destination */
        if (a64) {
            pci_write32(b, d, f, cap + 8, 0);
            pci_write16(b, d, f, cap + 12, cfg.msi_vector);
        } else {
            pci_write16(b, d, f, cap + 8, cfg.msi_vector);
        }
        ctl = (ctl & ~(7 << 4)) | 1;   /* one message, enable */
        pci_write16(b, d, f, cap + 2, ctl);
        LOG("MSI enabled: vector 0x%02x (capability at 0x%02x, %s)\n", cfg.msi_vector, cap, a64 ? "64-bit" : "32-bit");
    } else if (cfg.irq_mode == USB_IRQ_IOAPIC) {
        LOG("legacy interrupt: PCI interrupt line %u pin %u\n", pci_read8(b, d, f, 0x3C), pci_read8(b, d, f, 0x3D));
    } else {
        LOG("no interrupt configured: polling only\n");
    }
    return true;
}

static bool controller_init(void)
{
    mmio = (volatile uint8_t *)cfg.mmio_vaddr;
    uint8_t caplen = mmio[XHCI_CAPLENGTH];
    uint16_t version = rd32(mmio, XHCI_CAPLENGTH) >> 16;   /* HCIVERSION; some controllers ignore 16-bit reads */
    uint32_t hcs1 = rd32(mmio, XHCI_HCSPARAMS1), hcs2 = rd32(mmio, XHCI_HCSPARAMS2), hcc1 = rd32(mmio, XHCI_HCCPARAMS1);
    /* what is mapped must be an xHCI capability register set (xHCI 0.90..1.2x, a capability block of 0x20 bytes
     * or more, ports and slots present): with a PCI window the initialiser may have left the frames at the
     * placeholder (no device found, BAR0 unassigned) or another PD's region may hold the address */
    if (version < 0x0090 || version > 0x01FF || caplen < 0x20 || hcs1 == 0xFFFFFFFF || HCS1_MAX_PORTS(hcs1) == 0
        || HCS1_MAX_SLOTS(hcs1) == 0) {
        LOG_ERR("the mapped registers are not an xHCI controller's (HCIVERSION 0x%04x, CAPLENGTH %u, HCSPARAMS1 0x%08x): %s\n",
                version, caplen, hcs1,
                cfg.cfg_ioport == USB_CFG_IOPORT_NONE
                    ? "the initialiser's 'uno: xhci window' lines say where the window went and whether memory space is on"
                : cfg.window == USB_WINDOW_PCI ? "the initialiser's 'uno: xhci window' line says where the window went"
                                               : "the system maps another address than the controller's BAR0");
        return false;
    }
    op = mmio + caplen;
    rt = mmio + (rd32(mmio, XHCI_RTSOFF) & ~0x1Fu);
    db = (volatile uint32_t *)(mmio + (rd32(mmio, XHCI_DBOFF) & ~0x3u));
    ctx_size = (hcc1 & HCC1_CSZ) ? 64 : 32;
    max_slots = HCS1_MAX_SLOTS(hcs1);
    max_ports = HCS1_MAX_PORTS(hcs1);
    if (max_ports > MAX_PORTS) {
        max_ports = MAX_PORTS;
    }
    LOG("xHCI %x.%02x: %u slots, %u ports, %u interrupters, %u-byte contexts, %s, scratchpads %u\n",
        version >> 8, version & 0xFF, max_slots, HCS1_MAX_PORTS(hcs1), HCS1_MAX_INTRS(hcs1), ctx_size,
        (hcc1 & HCC1_AC64) ? "64-bit addressing" : "32-bit addressing", HCS2_MAX_SCRATCHPAD(hcs2));
    if (!(hcc1 & HCC1_AC64) && cfg.dma_paddr + cfg.dma_size > 0x100000000ull) {
        LOG_ERR("32-bit controller and a DMA pool above 4 GiB\n");
        return false;
    }
    parse_extended_caps(hcc1);

    /* stop, reset */
    uint32_t cmd = rd32(op, XHCI_USBCMD);
    if (cmd & USBCMD_RS) {
        wr32(op, XHCI_USBCMD, cmd & ~USBCMD_RS);
        if (!wait_bits(op, XHCI_USBSTS, USBSTS_HCH, USBSTS_HCH, RESET_TIMEOUT_NS)) {
            LOG_ERR("controller did not halt (USBSTS 0x%x)\n", rd32(op, XHCI_USBSTS));
            return false;
        }
    }
    wr32(op, XHCI_USBCMD, USBCMD_HCRST);
    if (!wait_bits(op, XHCI_USBCMD, USBCMD_HCRST, 0, RESET_TIMEOUT_NS)
        || !wait_bits(op, XHCI_USBSTS, USBSTS_CNR, 0, RESET_TIMEOUT_NS)) {
        LOG_ERR("controller reset did not complete (USBCMD 0x%x USBSTS 0x%x)\n", rd32(op, XHCI_USBCMD), rd32(op, XHCI_USBSTS));
        return false;
    }
    page_size = (rd32(op, XHCI_PAGESIZE) & 0xFFFF) << 12;
    if (!page_size) {
        page_size = 4096;
    }

    /* device context base address array (+ scratchpads in entry 0) */
    uint32_t slots_en = max_slots > MAX_SLOTS - 1 ? MAX_SLOTS - 1 : max_slots;
    dcbaa = dma_alloc((slots_en + 1) * 8, 64, &dcbaa_paddr);
    if (!dcbaa) {
        return false;
    }
    uint32_t nsp = HCS2_MAX_SCRATCHPAD(hcs2);
    if (nsp) {
        uint64_t arr_pa;
        uint64_t *arr = dma_alloc(nsp * 8, 64, &arr_pa);
        if (!arr) {
            return false;
        }
        for (uint32_t i = 0; i < nsp; i++) {
            uint64_t pa;
            if (!dma_alloc(page_size, page_size, &pa)) {
                return false;
            }
            arr[i] = pa;
        }
        dcbaa[0] = arr_pa;
    }
    wr32(op, XHCI_CONFIG, slots_en);
    wr64(op, XHCI_DCBAAP, dcbaa_paddr);

    /* command ring */
    if (!ring_alloc(&cmd_ring, CMD_RING_TRBS, false)) {
        return false;
    }
    wr64(op, XHCI_CRCR, cmd_ring.paddr | CRCR_RCS);

    /* event ring: one segment */
    evt_ring = dma_alloc(EVENT_RING_TRBS * sizeof(xhci_trb_t), 64, &evt_ring_paddr);
    uint64_t erst_pa;
    erst = dma_alloc(sizeof(xhci_erst_entry_t), 64, &erst_pa);
    if (!evt_ring || !erst) {
        return false;
    }
    erst[0].base = evt_ring_paddr;
    erst[0].size = EVENT_RING_TRBS;
    evt_deq = 0;
    evt_cycle = 1;
    wr32(rt, XHCI_IR(0) + IR_ERSTSZ, 1);
    wr64(rt, XHCI_IR(0) + IR_ERDP, evt_ring_paddr);
    wr64(rt, XHCI_IR(0) + IR_ERSTBA, erst_pa);
    wr32(rt, XHCI_IR(0) + IR_IMOD, 0);       /* no interrupt moderation */
    wr32(rt, XHCI_IR(0) + IR_IMAN, IMAN_IE | IMAN_IP);

    enum_buf = dma_alloc(ENUM_BUF_SIZE, 64, &enum_buf_paddr);
    if (!enum_buf) {
        return false;
    }
    /* contexts and rings of every device slot are allocated now, so the heap after them is stable */
    for (int i = 0; i < MAX_SLOTS; i++) {
        device_t *d = &devs[i];
        d->in_ctx = dma_alloc(ctx_size * 33, 64, &d->in_ctx_paddr);
        d->out_ctx = dma_alloc(ctx_size * 32, 64, &d->out_ctx_paddr);
        d->hub_buf = dma_alloc(64, 64, &erst_pa);
        if (!d->in_ctx || !d->out_ctx || !d->hub_buf) {
            return false;
        }
    }
    for (int i = 0; i < MAX_RINGS; i++) {
        if (!ring_alloc(&rings[i], XFER_RING_TRBS, true)) {
            return false;
        }
    }
    heap_base = (dma_next + 4095) & ~4095ull;
    heap_size = cfg.dma_vaddr + cfg.dma_size - heap_base;
    if (heap_size > DMA_HEAP_MAX) {
        heap_size = DMA_HEAP_MAX;
    }

    /* run */
    barrier();
    wr32(op, XHCI_USBCMD, USBCMD_RS | USBCMD_INTE | USBCMD_HSEE);
    if (!wait_bits(op, XHCI_USBSTS, USBSTS_HCH, 0, RESET_TIMEOUT_NS)) {
        LOG_ERR("controller did not start (USBSTS 0x%x)\n", rd32(op, XHCI_USBSTS));
        return false;
    }
    LOG("running: USBCMD 0x%x USBSTS 0x%x, DMA pool %lu KiB used of %lu, %lu KiB heap for class drivers\n",
        rd32(op, XHCI_USBCMD), rd32(op, XHCI_USBSTS), (unsigned long)((dma_next - cfg.dma_vaddr) / 1024),
        (unsigned long)(cfg.dma_size / 1024), (unsigned long)(heap_size / 1024));

    /* a no-op command proves the command ring and event ring work */
    uint8_t cc = cmd_run(0, 0, TRB_TYPE(TRB_NOOP_CMD), NULL);
    if (cc != CC_SUCCESS) {
        LOG_ERR("No Op command cc %u\n", cc);
        return false;
    }
    DBG("No Op command completed\n");
    return true;
}

/* ---- usbh.h: the class drivers' API ---------------------------------------------------------- */
static device_t *dev_of(usbh_dev_t dev)
{
    uint8_t di = slot_to_dev[dev];
    if (dev == 0 || di == 0xFF || !devs[di].used || devs[di].slot != dev) {
        return NULL;
    }
    return &devs[di];
}

static inline uint8_t dci_of(uint8_t ep)
{
    return (ep & 0xF) * 2 + ((ep & 0x80) ? 1 : 0);
}

static void setup_bytes(const usb_setup_t *st, uint8_t out[8])
{
    out[0] = st->bmRequestType;
    out[1] = st->bRequest;
    out[2] = st->wValue & 0xFF;
    out[3] = st->wValue >> 8;
    out[4] = st->wIndex & 0xFF;
    out[5] = st->wIndex >> 8;
    out[6] = st->wLength & 0xFF;
    out[7] = st->wLength >> 8;
}

int usbh_control(usbh_dev_t dev, const usb_setup_t *setup, usbh_buf_t data, usbh_cb_t cb, void *cookie)
{
    device_t *d = dev_of(dev);
    if (!d || !setup || !cb) {
        return USBH_INVALID;
    }
    if ((setup->bmRequestType & 0x7F) == (USB_TYPE_STANDARD | USB_RECIP_DEVICE) && setup->bRequest == USB_REQ_SET_CONFIGURATION) {
        return USBH_INVALID;   /* usbh_set_configuration */
    }
    if ((setup->bmRequestType & 0x7F) == (USB_TYPE_STANDARD | USB_RECIP_INTERFACE) && setup->bRequest == USB_REQ_SET_INTERFACE) {
        return USBH_INVALID;   /* usbh_set_interface */
    }
    if (setup->wLength && !data.paddr) {
        return USBH_INVALID;
    }
    uint8_t sb[8];
    setup_bytes(setup, sb);
    return queue_control(d, sb, setup->wLength ? data.paddr : 0, setup->wLength, cb, cookie) ? USBH_OK : USBH_NO_RESOURCES;
}

static int submit_normal(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, bool zlp, usbh_cb_t cb, void *cookie)
{
    device_t *d = dev_of(dev);
    if (!d || !cb || (ep & 0xF) == 0 || (ep & 0x70)) {
        return USBH_INVALID;
    }
    endpoint_t *e = &d->eps[dci_of(ep)];
    if (!e->configured || len > 0x100000 || (len && !data.paddr)) {
        return USBH_INVALID;
    }
    if (zlp && ((ep & 0x80) || len == 0 || e->max_packet == 0 || len % e->max_packet)) {
        zlp = false;
    }
    return queue_normal(d, e->dci, data.paddr, len, zlp, cb, cookie) ? USBH_OK : USBH_NO_RESOURCES;
}

int usbh_bulk(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, uint32_t flags, usbh_cb_t cb, void *cookie)
{
    return submit_normal(dev, ep, data, len, flags & USBH_F_ZLP, cb, cookie);
}

int usbh_interrupt(usbh_dev_t dev, uint8_t ep, usbh_buf_t data, uint32_t len, usbh_cb_t cb, void *cookie)
{
    return submit_normal(dev, ep, data, len, false, cb, cookie);
}

/* Stop (or reset) the endpoint, drop its TDs (completed with `status`), dequeue pointer = enqueue pointer */
static int ep_flush(device_t *d, endpoint_t *e, int status, bool reset)
{
    e->cancelling = status;   /* the controller reports stopped TDs with its own codes; they are cancellations */
    uint8_t cc = cmd_run(0, 0, TRB_TYPE(reset ? TRB_RESET_EP : TRB_STOP_EP) | TRB_SLOT(d->slot) | TRB_EP(e->dci), NULL);
    if (cc != CC_SUCCESS && cc != CC_CONTEXT_STATE_ERROR) {
        LOG_ERR("slot %u dci %u: %s cc %u\n", d->slot, e->dci, reset ? "Reset Endpoint" : "Stop Endpoint", cc);
    }
    process_events();   /* Stopped events of the TDs in flight */
    ep_cancel_all(d, e, status);
    e->cancelling = 0;
    e->needs_recovery = false;
    cc = cmd_run(ring_enq_ptr(e->ring), 0, TRB_TYPE(TRB_SET_TR_DEQUEUE) | TRB_SLOT(d->slot) | TRB_EP(e->dci), NULL);
    if (cc != CC_SUCCESS) {
        LOG_ERR("slot %u dci %u: Set TR Dequeue cc %u\n", d->slot, e->dci, cc);
        return USBH_ERROR;
    }
    return USBH_OK;
}

int usbh_cancel(usbh_dev_t dev, uint8_t ep)
{
    device_t *d = dev_of(dev);
    if (!d || (ep & 0x70)) {
        return USBH_INVALID;
    }
    endpoint_t *e = &d->eps[(ep & 0xF) ? dci_of(ep) : 1];
    if (!e->configured) {
        return USBH_INVALID;
    }
    int r = ep_flush(d, e, USBH_CANCELLED, false);
    run_callbacks();
    return r;
}

int usbh_clear_halt(usbh_dev_t dev, uint8_t ep, usbh_cb_t cb, void *cookie)
{
    device_t *d = dev_of(dev);
    if (!d || !cb || (ep & 0xF) == 0 || (ep & 0x70)) {
        return USBH_INVALID;
    }
    endpoint_t *e = &d->eps[dci_of(ep)];
    if (!e->configured) {
        return USBH_INVALID;
    }
    ep_flush(d, e, USBH_CANCELLED, true);
    uint8_t sb[8] = { USB_RECIP_ENDPOINT, USB_REQ_CLEAR_FEATURE, 0 /* ENDPOINT_HALT */, 0, ep, 0, 0, 0 };
    int r = queue_control(d, sb, 0, 0, cb, cookie) ? USBH_OK : USBH_NO_RESOURCES;
    run_callbacks();
    return r;
}

int usbh_set_configuration(usbh_dev_t dev, uint8_t value, usbh_cb_t cb, void *cookie)
{
    device_t *d = dev_of(dev);
    if (!d || !cb) {
        return USBH_INVALID;
    }
    if (value && !find_config(d, value)) {
        return USBH_INVALID;
    }
    uint8_t cc = set_configuration(d, value);
    if (cc != CC_SUCCESS) {
        run_callbacks();
        return USBH_ERROR;
    }
    uint8_t sb[8] = { USB_RECIP_DEVICE, USB_REQ_SET_CONFIGURATION, value, 0, 0, 0, 0, 0 };
    int r = queue_control(d, sb, 0, 0, cb, cookie) ? USBH_OK : USBH_NO_RESOURCES;
    run_callbacks();
    return r;
}

int usbh_set_interface(usbh_dev_t dev, uint8_t iface, uint8_t alt, usbh_cb_t cb, void *cookie)
{
    device_t *d = dev_of(dev);
    if (!d || !cb || iface >= 16) {
        return USBH_INVALID;
    }
    uint8_t cc = set_interface(d, iface, alt);
    if (cc != CC_SUCCESS) {
        run_callbacks();
        return cc == CC_PARAMETER_ERROR || cc == CC_CONTEXT_STATE_ERROR ? USBH_INVALID : USBH_ERROR;
    }
    uint8_t sb[8] = { USB_RECIP_INTERFACE, USB_REQ_SET_INTERFACE, alt, 0, iface, 0, 0, 0 };
    int r = queue_control(d, sb, 0, 0, cb, cookie) ? USBH_OK : USBH_NO_RESOURCES;
    run_callbacks();
    return r;
}

uint16_t usbh_ep_max_packet(usbh_dev_t dev, uint8_t ep)
{
    device_t *d = dev_of(dev);
    if (!d || (ep & 0x70)) {
        return 0;
    }
    endpoint_t *e = &d->eps[(ep & 0xF) ? dci_of(ep) : 1];
    return e->configured ? e->max_packet : 0;
}

uint8_t usbh_dev_speed(usbh_dev_t dev)
{
    device_t *d = dev_of(dev);
    return d ? d->speed : 0;
}

/* ---- usbh_dma_alloc: first-fit over 64-byte units of the heap, no 64 KiB crossing ---------------- */
static inline bool heap_bit(uint32_t u)
{
    return heap_map[u >> 3] & (1u << (u & 7));
}

/* Weak: a PD with its own DMA pool (usbnet_driver.c) keeps its allocator; the host's rings and contexts never use
 * this heap, only class drivers do. */
__attribute__((weak)) usbh_buf_t usbh_dma_alloc(size_t size)
{
    usbh_buf_t b = { NULL, 0 };
    if (size == 0 || size > USBH_DMA_MAX_ALLOC || !heap_size) {
        return b;
    }
    uint32_t units = (size + HEAP_UNIT - 1) / HEAP_UNIT;
    uint32_t total = heap_size / HEAP_UNIT;
    for (uint32_t u = 0; u + units <= total;) {
        uint64_t va = heap_base + (uint64_t)u * HEAP_UNIT;
        if (((va + size - 1) & ~0xFFFFull) != (va & ~0xFFFFull)) {
            u = ((va | 0xFFFF) + 1 - heap_base) / HEAP_UNIT;   /* skip to the next 64 KiB boundary */
            continue;
        }
        uint32_t k = 0;
        while (k < units && !heap_bit(u + k)) {
            k++;
        }
        if (k == units) {
            for (k = 0; k < units; k++) {
                heap_map[(u + k) >> 3] |= 1u << ((u + k) & 7);
            }
            b.vaddr = (void *)va;
            b.paddr = dma_paddr_of(b.vaddr);
            return b;
        }
        u += k + 1;
    }
    LOG_ERR("usbh_dma_alloc(%lu): heap exhausted\n", (unsigned long)size);
    return b;
}

__attribute__((weak)) void usbh_dma_free(usbh_buf_t buf, size_t size)
{
    uint64_t va = (uint64_t)buf.vaddr;
    if (!buf.vaddr || va < heap_base || va + size > heap_base + heap_size || (va - heap_base) % HEAP_UNIT) {
        return;
    }
    uint32_t u = (va - heap_base) / HEAP_UNIT, units = (size + HEAP_UNIT - 1) / HEAP_UNIT;
    for (uint32_t k = 0; k < units; k++) {
        heap_map[(u + k) >> 3] &= ~(1u << ((u + k) & 7));
    }
}

int usbh_register_class(const usbh_class_driver_t *drv)
{
    if (!drv || nclasses >= (int)(sizeof(classes) / sizeof(classes[0]))) {
        return USBH_NO_RESOURCES;
    }
    classes[nclasses++] = drv;
    return USBH_OK;
}

/* ---- binding into the PD ---------------------------------------------------------------------- */
static bool host_up;        /* the controller runs: usbh_poll may touch it */
static bool poll_err_said;  /* the polled controller error, logged once */

void usbh_init(void)
{
    sddf_printf("XHCI|uno-vmm xHCI host starting\n");
    bool ok = true;
    for (int i = 0; i < USB_DRV_MAGIC_LEN; i++) {
        if (cfg.magic[i] != USB_DRV_MAGIC[i]) {
            ok = false;
        }
    }
    if (!ok || cfg.version != USB_DRV_VERSION) {
        LOG_ERR("bad .usb_driver_config (meta.py and usb_sys.h disagree)\n");
        return;
    }
    if (!timer_config_check_magic(&timer_config)) {
        LOG_ERR("bad .timer_client_config\n");
        return;
    }
    timer_ch = timer_config.driver_id;
    dma_next = cfg.dma_vaddr;
    for (int i = 0; i < 256; i++) {
        slot_to_dev[i] = 0xFF;
    }
    if (cfg.cfg_ioport != USB_CFG_IOPORT_NONE) {
        pci_scan_xhci();
    }
    if (!pci_setup() || !controller_init()) {
        LOG_ERR("driver stopped\n");
        return;
    }
    host_up = true;
    /* devices already connected: every port with CCS */
    for (uint8_t p = 1; p <= max_ports; p++) {
        uint32_t sc = rd32(op, XHCI_PORTSC(p));
        if (sc & (PORTSC_CCS | PORTSC_CHANGE_BITS)) {
            port_pending |= 1u << p;
        }
    }
    do_pending_work();
    unsigned n = 0;
    for (int i = 0; i < MAX_SLOTS; i++) {
        n += devs[i].used ? 1 : 0;
    }
    LOG("init done: %u device(s)\n", n);
}

bool usbh_polling(void)
{
    return host_up && cfg.irq_mode == USB_IRQ_NONE;
}

void usbh_poll(void)
{
    if (!usbh_polling()) {
        return;
    }
    uint32_t sts = rd32(op, XHCI_USBSTS);
    if (sts & (USBSTS_EINT | USBSTS_PCD | USBSTS_HSE | USBSTS_HCE)) {
        wr32(op, XHCI_USBSTS, sts & (USBSTS_EINT | USBSTS_PCD | USBSTS_HSE | USBSTS_HCE));
    }
    if ((sts & (USBSTS_HSE | USBSTS_HCE)) && !poll_err_said) {
        poll_err_said = true;
        LOG_ERR("controller error: USBSTS 0x%x\n", sts);
    }
    uint32_t iman = rd32(rt, XHCI_IR(0) + IR_IMAN);
    if (iman & IMAN_IP) {
        wr32(rt, XHCI_IR(0) + IR_IMAN, iman | IMAN_IP);
    }
    process_events();
    do_pending_work();
}

bool usbh_notified(unsigned int ch)
{
    if (cfg.irq_mode != USB_IRQ_NONE && ch == cfg.irq_channel) {
        uint32_t sts = rd32(op, XHCI_USBSTS);
        if (sts & (USBSTS_EINT | USBSTS_PCD)) {
            wr32(op, XHCI_USBSTS, sts & (USBSTS_EINT | USBSTS_PCD | USBSTS_HSE | USBSTS_HCE));
        }
        if (sts & (USBSTS_HSE | USBSTS_HCE)) {
            LOG_ERR("controller error: USBSTS 0x%x\n", sts);
        }
        uint32_t iman = rd32(rt, XHCI_IR(0) + IR_IMAN);
        if (iman & IMAN_IP) {
            wr32(rt, XHCI_IR(0) + IR_IMAN, iman | IMAN_IP);
        }
        process_events();
        do_pending_work();
        sddf_irq_ack(ch);
        return true;
    }
    return false;
}
