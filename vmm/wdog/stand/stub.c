/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * stub.c — the stand's stand-in for the manager (docs/DEMO_NODE_WATCHDOG.md §3): sends wdog "alive" every 5 s and,
 * per scenario, stops, hangs the system, or asks for a reset. The scenario is the QEMU fw_cfg file opt/uno/wdog:
 * a letter and seconds S ("b30"). Without fw_cfg (hardware) it is "a": alive forever.
 *   a     alive forever
 *   b S   alive for S s, then silent                     -> reset alive_timeout after the last alive
 *   c S   alive for S s, then the PD hog spins forever  -> the same: the stub's loop would go on, but
 *                                                          nothing below hog runs again
 *   d S   alive for S s, then RESET_NOW                  -> reset in ~4.8 s
 *   e     never alive                                    -> reset boot_timeout after wdog armed
 *   h S   alive, MARK_HEALTHY at S, silent at 2 S        -> GRUB: a good boot, then a watchdog reset
 *   m S   alive for S s, then RESET_NOW + maintenance   -> GRUB boots Ubuntu once
 */
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>
#include <sddf/util/printf.h>
#include <sddf/timer/config.h>
#include <sddf/timer/client.h>

#include "../wdog_if.h"

__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;

struct stub_config {
    uint32_t magic;
    uint8_t wdog_ch;
    uint8_t hog_ch;
};
__attribute__((__section__(".wdog_stub_config"))) struct stub_config stub_config;

#define PERIOD_NS 5000000000ull
#define FWCFG_ID 60

static char mode = 'a';
static uint32_t arg_s;
static uint32_t t_s;
static bool silent;
static bool hog_on;

static uint8_t fw_byte(void)
{
    return microkit_x86_ioport_read_8(FWCFG_ID, 0x511);
}

static void fw_select(uint16_t key)
{
    microkit_x86_ioport_write_16(FWCFG_ID, 0x510, key);
}

static uint32_t fw_be(int n)
{
    uint32_t v = 0;
    for (int i = 0; i < n; i++) {
        v = v << 8 | fw_byte();
    }
    return v;
}

/* the scenario from fw_cfg opt/uno/wdog, if QEMU gives one */
static void read_scenario(void)
{
    static const char want[] = "opt/uno/wdog";
    fw_select(0x0000);
    if (fw_byte() != 'Q' || fw_byte() != 'E' || fw_byte() != 'M' || fw_byte() != 'U') {
        sddf_printf("stub: no fw_cfg: scenario a (alive forever)\n");
        return;
    }
    fw_select(0x0019);
    uint32_t n = fw_be(4);
    for (uint32_t i = 0; i < n && i < 64; i++) {
        uint32_t size = fw_be(4);
        uint16_t sel = (uint16_t)fw_be(2);
        (void)fw_be(2);
        char name[56];
        for (int k = 0; k < 56; k++) {
            name[k] = (char)fw_byte();
        }
        bool eq = true;
        for (unsigned k = 0; k < sizeof(want); k++) {
            if (name[k] != want[k]) {
                eq = false;
                break;
            }
        }
        if (!eq) {
            continue;
        }
        fw_select(sel);
        char buf[16] = { 0 };
        for (uint32_t k = 0; k < size && k < sizeof(buf) - 1; k++) {
            buf[k] = (char)fw_byte();
        }
        mode = buf[0];
        for (int k = 1; buf[k] >= '0' && buf[k] <= '9'; k++) {
            arg_s = arg_s * 10 + (uint32_t)(buf[k] - '0');
        }
        return;
    }
}

static void alive(void)
{
    microkit_notify(stub_config.wdog_ch);
}

static void status(void)
{
    microkit_msginfo r = microkit_ppcall(stub_config.wdog_ch, microkit_msginfo_new(WDOG_CMD_STATUS, 0));
    sddf_printf("stub: wdog status r=%u flags 0x%x reset_after %u ms alives %u\n",
                (unsigned)microkit_msginfo_get_label(r), (unsigned)microkit_mr_get(0), (unsigned)microkit_mr_get(1),
                (unsigned)microkit_mr_get(2));
}

static void reset_now(uint32_t flags)
{
    sddf_printf("stub: RESET_NOW flags 0x%x t=%us\n", flags, t_s);
    microkit_mr_set(0, WDOG_RESET_MAGIC);
    microkit_mr_set(1, flags);
    microkit_msginfo r = microkit_ppcall(stub_config.wdog_ch, microkit_msginfo_new(WDOG_CMD_RESET_NOW, 2));
    sddf_printf("stub: RESET_NOW reply %u\n", (unsigned)microkit_msginfo_get_label(r));
}

void init(void)
{
    if (stub_config.magic != 0x42545375) {
        sddf_printf("stub: no config\n");
        return;
    }
    read_scenario();
    sddf_printf("stub: scenario %c %u s\n", mode, arg_s);
    status();
    if (mode != 'e') {
        alive();
        sddf_printf("stub: alive t=0s\n");
    } else {
        sddf_printf("stub: never alive\n");
    }
    sddf_timer_set_timeout(timer_config.driver_id, PERIOD_NS);
}

void notified(microkit_channel ch)
{
    if (ch != timer_config.driver_id || silent) {
        return;
    }
    t_s += (uint32_t)(PERIOD_NS / 1000000000ull);
    bool at = arg_s && t_s >= arg_s;
    switch (mode) {
    case 'c':
        /* the stub keeps its loop: if it ever runs again it says so, and its alives would hold the machine */
        if (at && !hog_on) {
            hog_on = true;
            alive();
            sddf_printf("stub: hog on t=%us (an alive just before)\n", t_s);
            microkit_notify(stub_config.hog_ch);
            sddf_printf("stub: WARN running again after hog on t=%us\n", t_s);
        }
        break;
    case 'b':
    case 'd':
    case 'm':
        if (at) {
            silent = true;
            if (mode == 'b') {
                alive();
                sddf_printf("stub: silent from now t=%us (an alive just before)\n", t_s);
            } else {
                reset_now(mode == 'm' ? WDOG_RESET_MAINTENANCE : 0);
            }
            return;
        }
        break;
    case 'h':
        if (t_s == arg_s) {
            microkit_mr_set(0, WDOG_HEALTHY_MAGIC);
            microkit_msginfo r = microkit_ppcall(stub_config.wdog_ch, microkit_msginfo_new(WDOG_CMD_MARK_HEALTHY, 1));
            sddf_printf("stub: MARK_HEALTHY reply %u t=%us\n", (unsigned)microkit_msginfo_get_label(r), t_s);
        }
        if (t_s >= 2 * arg_s) {
            silent = true;
            alive();
            sddf_printf("stub: silent from now t=%us (an alive just before)\n", t_s);
            return;
        }
        break;
    case 'e':
        sddf_timer_set_timeout(timer_config.driver_id, PERIOD_NS);
        return;
    default:
        break;
    }
    alive();
    if (t_s % 60 == 0) {
        sddf_printf("stub: alive t=%us\n", t_s);
        if (t_s % 300 == 0) {
            status();
        }
    }
    sddf_timer_set_timeout(timer_config.driver_id, PERIOD_NS);
}
