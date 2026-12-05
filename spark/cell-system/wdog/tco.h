/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * tco.h — the Intel chipset's hardware watchdog (TCO timer), register logic only: no seL4, no Microkit, so the
 * same file runs in the PD (wdog/wdog.c) and on the host against a model of the chipset (wdog/test/tco_host.c).
 * docs/DEMO_NODE_WATCHDOG.md.
 *
 * Source: Intel C610 Series Chipset and X99 Chipset PCH datasheet (330788): §12.1.13 PMBASE (LPC 00:1f.0 0x40, bits
 * 15:7), §12.1.40 RCBA (0xf0, bits 31:14, bit 0 enable), §10.1.60 GCS (RCBA + 0x3410, bit 5 NO_REBOOT), §12.9.3.7
 * SMI_EN (PMBASE + 0x30, bit 13 TCO_EN), §12.10 TCO I/O registers (PMBASE + 0x60). The ICH9 of QEMU's q35 has the
 * same layout ("TCO version 2"). Not taken from Linux's iTCO_wdt (GPL): the logic is ours, ported from
 * manager/sel4/mgr/src/tco.rs (docs/TCO_WATCHDOG.md, checked on QEMU 26.11).
 *
 * | TCO off | reg      | bits used                                                                 |
 * |---------|----------|---------------------------------------------------------------------------|
 * | 0x00    | TCO_RLD  | write: reload the timer from TCO_TMR                                      |
 * | 0x04    | TCO1_STS | 3 TIMEOUT (first expiry; write 1 to clear)                                |
 * | 0x06    | TCO2_STS | 1 SECOND_TO_STS (the last reset was ours), 2 BOOT_STS (write 1 to clear)  |
 * | 0x08    | TCO1_CNT | 12 TCO_LOCK (TCO_EN of SMI_EN frozen), 11 TMR_HLT, 8 NMI_NOW (write 0)    |
 * | 0x12    | TCO_TMR  | 9..0 value, ticks of ~0.6 s (±1 tick)                                     |
 *
 * The timer counts the value down; the first expiry sets TIMEOUT (and an SMI# if SMI_EN.TCO_EN) and reloads; the
 * second expiry before a TCO_RLD write sets SECOND_TO_STS and, with NO_REBOOT clear, resets the platform (PLTRST#).
 * So the machine resets 2 x value x 0.6 s after the last reload.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define TCO_RLD 0x00
#define TCO_STS1 0x04
#define TCO_STS2 0x06
#define TCO_CNT1 0x08
#define TCO_TMR 0x12
#define TCO_PORTS 0x20 /* the TCO I/O window: 32 ports from the TCO base */

#define TCO_STS1_TIMEOUT (1u << 3)
#define TCO_STS2_SECOND_TO (1u << 1)
#define TCO_STS2_BOOT (1u << 2)
#define TCO_CNT1_LOCK (1u << 12)
#define TCO_CNT1_HLT (1u << 11)
#define TCO_CNT1_NMI_NOW (1u << 8)
#define TCO_GCS_NO_REBOOT (1u << 5)
#define TCO_GCS_OFF 0x3410u     /* GCS in the 16 KiB RCBA block */
#define TCO_GCS_PAGE_OFF 0x3000u /* the PD maps the 4 KiB page RCBA + 0x3000; GCS at +0x410 in it */
#define TCO_SMI_EN_OFF 0x30u    /* SMI_EN = PMBASE + 0x30 = TCO base - 0x30 */
#define TCO_SMI_EN_TCO (1u << 13)
#define TCO_FROM_PMBASE 0x60u

/* LPC bridge 00:1f.0 configuration */
#define TCO_LPC_PMBASE 0x40
#define TCO_LPC_RCBA 0xf0

#define TCO_MIN_TICKS 4u
#define TCO_MAX_TICKS 0x3ffu
#define TCO_MIN_TIMEOUT_S 5u    /* seconds from the last reload to the reset a build may ask for */
#define TCO_MAX_TIMEOUT_S 1200u
#define TCO_NOW_TICKS 4u        /* "reset now": 2 x 4 x 0.6 = 4.8 s */

/* The chipset as the caller reaches it. All but the SMI_EN pair are required; smi_* may be NULL (the PD was given
 * no SMI_EN port: TCO_EN stays as the firmware left it). Each returns false when the access itself failed. */
struct tco_io {
    void *ctx;
    bool (*in16)(void *ctx, uint16_t off, uint16_t *v);
    bool (*out16)(void *ctx, uint16_t off, uint16_t v);
    bool (*gcs_read)(void *ctx, uint32_t *v);
    bool (*gcs_write)(void *ctx, uint32_t v);
    bool (*smi_read)(void *ctx, uint32_t *v);
    bool (*smi_write)(void *ctx, uint32_t v);
};

enum tco_err {
    TCO_OK = 0,
    TCO_E_IO,             /* a port or GCS access failed */
    TCO_E_RANGE,          /* timeout outside TCO_MIN_TIMEOUT_S..TCO_MAX_TIMEOUT_S */
    TCO_E_READBACK,       /* the timer value does not read back: no TCO at this base */
    TCO_E_NOREBOOT_LOCKED,/* NO_REBOOT stays set: the board straps SPKR high (datasheet §10.1.60) */
    TCO_E_HALT_STUCK,     /* TMR_HLT stays set: the timer does not run */
};

const char *tco_err_str(enum tco_err e);

/* SMI# on the first expiry: what arming found and did (SMI_EN.TCO_EN). With TCO_EN set the firmware's SMI handler
 * runs at the first expiry; one that reloads the timer would keep a hung machine up forever. */
enum tco_smi {
    TCO_SMI_UNKNOWN = 0, /* no SMI_EN port */
    TCO_SMI_WAS_OFF,     /* TCO_EN was already 0 */
    TCO_SMI_CLEARED,     /* TCO_EN was 1, cleared */
    TCO_SMI_LOCKED,      /* TCO_EN is 1 and TCO_LOCK freezes it: the firmware's handler sees the first expiry */
};

struct tco_armed {
    uint16_t ticks;
    uint32_t reset_after_ms;   /* from a reload to the reset: 2 x ticks x 600, or ticks x 600 with first_expiry */
    bool first_expiry;         /* SMI locked on: counted for a reset at the FIRST expiry (the firmware's SMI handler
                                * resets there on the demo node, 4.12 hardware test); a firmware that does not
                                * still gets the chipset's reset at the second, after 2 x the timeout */
    bool prev_by_watchdog;     /* SECOND_TO_STS was set: the last reset came from this timer (kept over PLTRST#) */
    enum tco_smi smi;
};

/* Where the chipset says the TCO is (LPC config 0x40 and 0xf0). */
enum tco_found { TCO_FOUND_AT, TCO_FOUND_NO_BASE, TCO_FOUND_RCBA_OFF };
enum tco_found tco_found_v2(uint32_t pmbase_reg, uint32_t rcba_reg, uint16_t *tco_base, uint32_t *rcba);

/* ticks for a reset timeout_s after the last reload, rounded down (never later); 0: out of range */
uint16_t tco_ticks_for(uint32_t timeout_s);
static inline uint32_t tco_reset_after_ms(uint16_t ticks)
{
    return (uint32_t)ticks * 1200u;
}
/* the same when the reset comes at the first expiry (SMI locked on): ticks for timeout_s, at most TCO_MAX_TICKS
 * (613.8 s; a longer timeout is cut to that, never 0 for timeout_s in range); and the time a value gives */
uint16_t tco_ticks_first(uint32_t timeout_s);
static inline uint32_t tco_reset_ms(uint16_t ticks, bool first_expiry)
{
    return (uint32_t)ticks * (first_expiry ? 600u : 1200u);
}

/* stop the timer (TMR_HLT) */
bool tco_halt(const struct tco_io *io);
/* arm: reset timeout_s (rounded down to 1.2 s) after the last reload. On failure the timer is never left halted: GRUB
 * may have armed it before seL4 (uno-vmm hw/demo-node/45_uno_demo), and then it is the node's only watchdog. tco_arm
 * tries, each step on its own, TCO_NOW_TICKS, a reload, NO_REBOOT clear and TMR_HLT clear: the chipset resets in
 * about 2 x TCO_NOW_TICKS (GRUB then counts a failed boot); where a step fails the timer keeps the value it had
 * (cutover review 4.12, P0-3). Where NO_REBOOT is strapped nothing resets - that board has no TCO reset at all. */
enum tco_err tco_arm(const struct tco_io *io, uint32_t timeout_s, struct tco_armed *out);
/* a new value from the next reload on (the timer keeps running); reloads at once */
enum tco_err tco_set_ticks(const struct tco_io *io, uint16_t ticks);
/* reload the timer and clear a first expiry */
bool tco_kick(const struct tco_io *io);
