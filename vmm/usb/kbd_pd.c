/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * kbd_pd — the installer's keyboard (docs/INSTALLER_KEYBOARD.md step 2): the PD «kbd» of the M1 system = A's xHCI
 * host (usb/xhci.c) + the HID boot keyboard class driver (usb/hid_kbd.c), next to the NVMe driver. No PCI
 * configuration ports (the NVMe driver owns 0xCF8) and no interrupt: BAR0 comes from the PCI window, the event ring
 * is polled every KBD_POLL_NS from this PD's sDDF timer (usbh_poll). Key presses go to the manager through the
 * one-page ring of usb/kbd_ring.h and a notification; attach/detach update the ring's keyboard count (and notify).
 *
 * .kbd_config (manager/sys/meta.py --kbd): the ring's address here and the channel to the manager.
 */
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>
#include <sddf/timer/client.h>
#include <sddf/timer/config.h>
#include <sddf/util/printf.h>
#include "usbh.h"
#include "hid_kbd.h"
#include "kbd_ring.h"

#define LOG(...) sddf_printf("KBD|" __VA_ARGS__)
#define KBD_POLL_NS 10000000ull /* 10 ms: a keyboard's interrupt endpoint reports at most every 8-10 ms */

__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;   /* xhci.c uses it via extern */

typedef struct kbd_config {
    char magic[8];       /* "unokbd01" */
    uint64_t ring_vaddr; /* usb/kbd_ring.h, rw */
    uint8_t mgr_ch;      /* the channel to the VM manager */
    uint8_t rsvd[7];
} kbd_config_t;
_Static_assert(sizeof(kbd_config_t) == 24, "kbd_config_t: meta.py packs 24 bytes");
__attribute__((__section__(".kbd_config"))) kbd_config_t kbd_config;

static volatile kbd_ring_t *ring;
static uint32_t dropped;
static bool up;

static void publish_count(void)
{
    ring->kbds = hid_kbd_count();
    __atomic_thread_fence(__ATOMIC_RELEASE);
    microkit_notify(kbd_config.mgr_ch);
}

static void on_key(const hid_key_event_t *ev, void *cookie)
{
    (void)cookie;
    if (ev->kind == HID_KBD_ATTACHED || ev->kind == HID_KBD_DETACHED) {
        LOG("keyboard %u %s (%u attached)\n", ev->kbd, ev->kind == HID_KBD_ATTACHED ? "attached" : "detached",
            hid_kbd_count());
        publish_count();
        return;
    }
    if (ev->kind != HID_KBD_KEY || !ev->pressed) {
        return;
    }
    uint32_t head = ring->head, tail = __atomic_load_n(&ring->tail, __ATOMIC_ACQUIRE);
    if (head - tail >= KBD_RING_N) {
        /* the manager is not reading: the oldest event is lost (it reads from head - N) */
        if (dropped++ == 0) {
            LOG("the manager does not read: events are dropped\n");
        }
    }
    volatile kbd_ring_event_t *e = &ring->ev[head % KBD_RING_N];
    e->kind = ev->kind;
    e->kbd = ev->kbd;
    e->usage = ev->usage;
    e->modifiers = ev->modifiers;
    e->pressed = ev->pressed;
    e->caps_lock = ev->caps_lock;
    e->ascii = (uint8_t)ev->ascii;
    e->rsvd = 0;
    e->t_ns = sddf_timer_time_now(timer_config.driver_id);
    __atomic_store_n(&ring->head, head + 1, __ATOMIC_RELEASE);
    microkit_notify(kbd_config.mgr_ch);
}

void init(void)
{
    static const char magic[8] = { 'u', 'n', 'o', 'k', 'b', 'd', '0', '1' };
    for (int i = 0; i < 8; i++) {
        if (kbd_config.magic[i] != magic[i]) {
            LOG("ERROR: bad .kbd_config (meta.py --kbd)\n");
            return;
        }
    }
    if (!timer_config_check_magic(&timer_config)) {
        LOG("ERROR: bad .timer_client_config\n");
        return;
    }
    ring = (volatile kbd_ring_t *)kbd_config.ring_vaddr;
    ring->head = 0;
    ring->kbds = 0;
    __atomic_store_n(&ring->magic, KBD_RING_MAGIC, __ATOMIC_RELEASE);
    LOG("keyboard PD: xHCI by the PCI window, polled every %u ms; manager channel %u\n",
        (unsigned)(KBD_POLL_NS / 1000000), kbd_config.mgr_ch);
    hid_kbd_register(on_key, NULL);
    usbh_init();
    up = true;
    publish_count();
    sddf_timer_set_timeout(timer_config.driver_id, KBD_POLL_NS);
}

void notified(microkit_channel ch)
{
    if (up && ch == timer_config.driver_id) {
        usbh_poll();
        sddf_timer_set_timeout(timer_config.driver_id, KBD_POLL_NS);
        return;
    }
    if (ch == kbd_config.mgr_ch) {
        return; /* the manager has nothing to say yet */
    }
    if (!usbh_notified(ch)) {
        LOG("notification on unknown channel %u\n", ch);
    }
}
