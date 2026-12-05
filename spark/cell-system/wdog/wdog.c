/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * wdog.c — the PD `wdog`: the chipset's hardware watchdog (Intel TCO, version 2: ICH9 of QEMU q35, C610/X99 of the
 * demo node's server) behind one channel to the manager (wdog_if.h). docs/DEMO_NODE_WATCHDOG.md.
 *
 * At start it checks the build's TCO base and RCBA against the chipset (if it has 0xCF8), arms the timer with the
 * boot timeout and waits. Each "alive" notification reloads the timer; the first one switches to the alive timeout.
 * No timer of its own: the TCO counts. So if nothing (the manager, the kernel, every core) delivers an alive for the
 * whole timeout, the chipset resets the machine — wdog does not have to run for that, it only has to NOT run.
 */
#include <stdbool.h>
#include <stdint.h>
#include <microkit.h>

#include "wdog_print.h"

#include "tco.h"
#include "wdog_config.h"
#include "wdog_if.h"

__attribute__((__section__(".wdog_config"))) struct wdog_config wdog_config;

#define CFG wdog_config

static bool armed;
static bool run_timeout;
static bool resetting;
static bool healthy;
static bool verified;
static struct tco_armed arm_info;
static uint32_t alives;
static uint16_t alive_ticks;

/* ---- the chipset through Microkit ------------------------------------------------------------------------------ */

static bool p_in16(void *ctx, uint16_t off, uint16_t *v)
{
    *v = microkit_x86_ioport_read_16(CFG.tco_ioport, CFG.tco_base + off);
    return true;
}

static bool p_out16(void *ctx, uint16_t off, uint16_t v)
{
    microkit_x86_ioport_write_16(CFG.tco_ioport, CFG.tco_base + off, v);
    return true;
}

static volatile uint32_t *gcs_reg(void)
{
    return (volatile uint32_t *)(uintptr_t)(CFG.gcs_page_vaddr + (TCO_GCS_OFF - TCO_GCS_PAGE_OFF));
}

static bool p_gcs_read(void *ctx, uint32_t *v)
{
    *v = *gcs_reg();
    return true;
}

static bool p_gcs_write(void *ctx, uint32_t v)
{
    *gcs_reg() = v;
    return true;
}

static bool p_smi_read(void *ctx, uint32_t *v)
{
    *v = microkit_x86_ioport_read_32(CFG.smi_ioport, CFG.tco_base - TCO_SMI_EN_OFF);
    return true;
}

static bool p_smi_write(void *ctx, uint32_t v)
{
    microkit_x86_ioport_write_32(CFG.smi_ioport, CFG.tco_base - TCO_SMI_EN_OFF, v);
    return true;
}

static struct tco_io io = {
    .in16 = p_in16, .out16 = p_out16, .gcs_read = p_gcs_read, .gcs_write = p_gcs_write,
};

static uint32_t lpc_cfg(uint8_t off)
{
    uint32_t addr = 0x80000000u | (0u << 16) | (31u << 11) | (0u << 8) | (off & 0xfcu);
    microkit_x86_ioport_write_32(CFG.cfg_ioport, 0xCF8, addr);
    return microkit_x86_ioport_read_32(CFG.cfg_ioport, 0xCFC);
}

static bool cmos_write(uint8_t v)
{
    if (CFG.cmos_ioport == WDOG_IOPORT_NONE) {
        return false;
    }
    microkit_x86_ioport_write_8(CFG.cmos_ioport, 0x70, CFG.cmos_index);
    microkit_x86_ioport_write_8(CFG.cmos_ioport, 0x71, v);
    microkit_x86_ioport_write_8(CFG.cmos_ioport, 0x70, CFG.cmos_index);
    return microkit_x86_ioport_read_8(CFG.cmos_ioport, 0x71) == v;
}

static void put_s_tenths(uint32_t ms)
{
    sddf_printf("%u.%u s", ms / 1000, (ms % 1000) / 100);
}

/* ---- start ----------------------------------------------------------------------------------------------------- */

static bool config_ok(void)
{
    if (CFG.magic != WDOG_CFG_MAGIC || CFG.version != WDOG_CFG_VERSION) {
        sddf_printf("wdog: no config (magic 0x%x version %u) - not armed\n", CFG.magic, CFG.version);
        return false;
    }
    if (CFG.tco_ioport == WDOG_IOPORT_NONE || !CFG.gcs_page_vaddr || (CFG.rcba & 0x3fffu) ||
        !tco_ticks_for(CFG.boot_timeout_s) || !tco_ticks_for(CFG.alive_timeout_s)) {
        sddf_printf("wdog: bad config - not armed\n");
        return false;
    }
    if (CFG.cmos_ioport != WDOG_IOPORT_NONE && (CFG.cmos_index < 0x40 || CFG.cmos_index > 0x7f)) {
        sddf_printf("wdog: CMOS index 0x%x outside 0x40..0x7f - not armed\n", CFG.cmos_index);
        return false;
    }
    return true;
}

/* the chipset's own word on where the TCO is; false: do not touch the ports */
static bool chipset_agrees(void)
{
    if (CFG.cfg_ioport == WDOG_IOPORT_NONE) {
        sddf_printf("wdog: no PCI config ports: trusting the build's TCO 0x%x, RCBA 0x%x\n", CFG.tco_base, CFG.rcba);
        return true;
    }
    uint32_t id = lpc_cfg(0);
    uint32_t pm = lpc_cfg(TCO_LPC_PMBASE);
    uint32_t rc = lpc_cfg(TCO_LPC_RCBA);
    uint16_t base;
    uint32_t rcba;
    enum tco_found f = tco_found_v2(pm, rc, &base, &rcba);
    sddf_printf("wdog: LPC 00:1f.0 %04x:%04x PMBASE reg 0x%x RCBA reg 0x%x\n", id & 0xffff, id >> 16, pm, rc);
    if ((id & 0xffff) != 0x8086) {
        sddf_printf("wdog: not armed: 00:1f.0 is not an Intel LPC bridge\n");
        return false;
    }
    if (f == TCO_FOUND_NO_BASE) {
        sddf_printf("wdog: not armed: the firmware left PMBASE unset\n");
        return false;
    }
    if (f == TCO_FOUND_RCBA_OFF) {
        sddf_printf("wdog: not armed: RCBA is off (no GCS, no NO_REBOOT)\n");
        return false;
    }
    sddf_printf("wdog: the chipset has TCO v2 at 0x%x, RCBA 0x%x\n", base, rcba);
    if (base != CFG.tco_base || rcba != CFG.rcba) {
        sddf_printf("wdog: not armed: the build says TCO 0x%x RCBA 0x%x - rebuild with the numbers above\n",
                    CFG.tco_base, CFG.rcba);
        return false;
    }
    verified = true;
    return true;
}

void init(void)
{
    if (CFG.smi_ioport != WDOG_IOPORT_NONE) {
        io.smi_read = p_smi_read;
        io.smi_write = p_smi_write;
    }
    if (!config_ok() || !chipset_agrees()) {
        sddf_printf("wdog: WARN watchdog not armed - a hang needs a power cycle\n");
        return;
    }
    enum tco_err e = tco_arm(&io, CFG.boot_timeout_s, &arm_info);
    if (e != TCO_OK) {
        /* tco_arm left the timer running at its shortest (tco.h): a reset in seconds, and GRUB counts a bad boot */
        sddf_printf("wdog: WARN watchdog not armed: %s - the timer runs out now: reset\n", tco_err_str(e));
        return;
    }
    armed = true;
    alive_ticks = arm_info.first_expiry ? tco_ticks_first(CFG.alive_timeout_s) : tco_ticks_for(CFG.alive_timeout_s);
    sddf_printf("wdog: armed TCO v2 at 0x%x, reset ", CFG.tco_base);
    put_s_tenths(arm_info.reset_after_ms);
    sddf_printf(" without alive (boot); then ");
    put_s_tenths(tco_reset_ms(alive_ticks, arm_info.first_expiry));
    sddf_printf(" after the last alive\n");
    static const char *const smi_s[] = { "unknown (no SMI_EN port)", "was off", "cleared", "LOCKED ON (firmware SMI): timeouts counted to the first expiry, where this firmware resets" };
    sddf_printf("wdog: previous reset by this watchdog: %s; SMI at first expiry: %s\n",
                arm_info.prev_by_watchdog ? "yes" : "no", smi_s[arm_info.smi]);
}

/* ---- alive and commands ---------------------------------------------------------------------------------------- */

void notified(microkit_channel ch)
{
    if (ch != CFG.mgr_ch || !armed || resetting) {
        return;
    }
    alives++;
    if (!run_timeout) {
        enum tco_err e = tco_set_ticks(&io, alive_ticks);
        if (e != TCO_OK) {
            /* the boot value stays: still a watchdog, only a slower one */
            sddf_printf("wdog: WARN alive timeout not set: %s\n", tco_err_str(e));
            (void)tco_kick(&io);
            return;
        }
        run_timeout = true;
        sddf_printf("wdog: first alive: reset ");
        put_s_tenths(tco_reset_ms(alive_ticks, arm_info.first_expiry));
        sddf_printf(" after the last alive\n");
        return;
    }
    (void)tco_kick(&io);
}

static uint32_t status_flags(void)
{
    return (armed ? WDOG_ST_ARMED : 0) | (run_timeout ? WDOG_ST_RUN_TIMEOUT : 0) |
           (arm_info.prev_by_watchdog ? WDOG_ST_PREV_BY_WDOG : 0) | (arm_info.smi == TCO_SMI_LOCKED ? WDOG_ST_SMI_LOCKED : 0) |
           (healthy ? WDOG_ST_HEALTHY : 0) | (resetting ? WDOG_ST_RESETTING : 0) | (verified ? WDOG_ST_VERIFIED : 0);
}

static microkit_msginfo reply(uint32_t r)
{
    return microkit_msginfo_new(r, 0);
}

static microkit_msginfo reset_now(uint32_t flags)
{
    uint32_t r = WDOG_R_OK;
    if (flags & WDOG_RESET_MAINTENANCE) {
        if (cmos_write(WDOG_CMOS_MAINTENANCE)) {
            sddf_printf("wdog: CMOS 0x%x = maintenance: the next boot goes to Ubuntu\n", CFG.cmos_index);
        } else {
            sddf_printf("wdog: WARN maintenance marker not written (no CMOS port or no readback)\n");
            r = WDOG_R_NO_CMOS;
        }
    }
    if (armed && tco_set_ticks(&io, TCO_NOW_TICKS) == TCO_OK) {
        resetting = true;
        sddf_printf("wdog: reset now: the chipset resets in ");
        put_s_tenths(tco_reset_ms(TCO_NOW_TICKS, arm_info.first_expiry));
        sddf_printf("\n");
        return reply(r);
    }
    if (CFG.cfg_ioport != WDOG_IOPORT_NONE) {
        /* Reset Control Register 0xCF9 (in the 0xCF8..0xCFF range): SYS_RST | RST_CPU */
        sddf_printf("wdog: reset now through 0xCF9 (timer not armed)\n");
        microkit_x86_ioport_write_8(CFG.cfg_ioport, 0xCF9, 0x02);
        microkit_x86_ioport_write_8(CFG.cfg_ioport, 0xCF9, 0x06);
    }
    sddf_printf("wdog: WARN reset now: no way to reset\n");
    return reply(WDOG_R_NOT_ARMED);
}

microkit_msginfo protected(microkit_channel ch, microkit_msginfo msginfo)
{
    if (ch != CFG.mgr_ch) {
        return reply(WDOG_R_BAD_CMD);
    }
    switch (microkit_msginfo_get_label(msginfo)) {
    case WDOG_CMD_STATUS:
        microkit_mr_set(0, status_flags());
        microkit_mr_set(1, run_timeout ? tco_reset_ms(alive_ticks, arm_info.first_expiry) : arm_info.reset_after_ms);
        microkit_mr_set(2, alives);
        return microkit_msginfo_new(WDOG_R_OK, 3);
    case WDOG_CMD_RESET_NOW:
        if (microkit_mr_get(0) != WDOG_RESET_MAGIC) {
            return reply(WDOG_R_BAD_MAGIC);
        }
        return reset_now((uint32_t)microkit_mr_get(1));
    case WDOG_CMD_MARK_HEALTHY:
        if (microkit_mr_get(0) != WDOG_HEALTHY_MAGIC) {
            return reply(WDOG_R_BAD_MAGIC);
        }
        if (CFG.cmos_ioport == WDOG_IOPORT_NONE) {
            /* no CMOS ports here (another PD owns 0x70): the healthy state holds, the client writes GRUB's marker */
            if (!healthy) {
                sddf_printf("wdog: healthy (no CMOS ports: the marker for GRUB is the client's to write)\n");
            }
            healthy = true;
            return reply(WDOG_R_NO_CMOS);
        }
        if (!cmos_write(WDOG_CMOS_HEALTHY)) {
            sddf_printf("wdog: WARN healthy marker not written\n");
            return reply(WDOG_R_NO_CMOS);
        }
        if (!healthy) {
            sddf_printf("wdog: CMOS 0x%x = healthy: GRUB will reset its attempt counter\n", CFG.cmos_index);
        }
        healthy = true;
        return reply(WDOG_R_OK);
    default:
        return reply(WDOG_R_BAD_CMD);
    }
}
