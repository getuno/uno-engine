/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * tco.c — arming and feeding the Intel TCO timer (tco.h). Order of arming matters: QEMU's ICH9 timer runs from
 * power-on with NO_REBOOT set, so its TIMEOUT is long set; clearing NO_REBOOT first would reset at the next expiry.
 * So: halt, clear the status bits, set the value, reload, SMI_EN.TCO_EN off, and only then clear NO_REBOOT and run.
 */
#include "tco.h"

const char *tco_err_str(enum tco_err e)
{
    switch (e) {
    case TCO_OK:
        return "ok";
    case TCO_E_IO:
        return "port access failed";
    case TCO_E_RANGE:
        return "timeout out of range";
    case TCO_E_READBACK:
        return "timer value does not read back (no TCO at this base?)";
    case TCO_E_NOREBOOT_LOCKED:
        return "NO_REBOOT locked (SPKR strap high)";
    case TCO_E_HALT_STUCK:
        return "timer does not start (TMR_HLT stuck)";
    }
    return "?";
}

enum tco_found tco_found_v2(uint32_t pmbase_reg, uint32_t rcba_reg, uint16_t *tco_base, uint32_t *rcba)
{
    uint32_t pm = pmbase_reg & 0xff80u;
    *tco_base = 0;
    *rcba = 0;
    if (pmbase_reg == UINT32_MAX || pm == 0) {
        return TCO_FOUND_NO_BASE;
    }
    if (rcba_reg == UINT32_MAX || !(rcba_reg & 1u)) {
        return TCO_FOUND_RCBA_OFF;
    }
    *tco_base = (uint16_t)(pm + TCO_FROM_PMBASE);
    *rcba = rcba_reg & 0xffffc000u;
    return TCO_FOUND_AT;
}

uint16_t tco_ticks_for(uint32_t timeout_s)
{
    if (timeout_s < TCO_MIN_TIMEOUT_S || timeout_s > TCO_MAX_TIMEOUT_S) {
        return 0;
    }
    uint32_t t = timeout_s * 10u / 12u;
    if (t < TCO_MIN_TICKS || t > TCO_MAX_TICKS) {
        return 0;
    }
    return (uint16_t)t;
}

uint16_t tco_ticks_first(uint32_t timeout_s)
{
    if (timeout_s < TCO_MIN_TIMEOUT_S || timeout_s > TCO_MAX_TIMEOUT_S) {
        return 0;
    }
    uint32_t t = timeout_s * 10u / 6u;
    return (uint16_t)(t > TCO_MAX_TICKS ? TCO_MAX_TICKS : t);
}

static bool cnt1(const struct tco_io *io, uint16_t *v)
{
    if (!io->in16(io->ctx, TCO_CNT1, v)) {
        return false;
    }
    *v &= (uint16_t)~TCO_CNT1_NMI_NOW; /* writing NMI_NOW=1 toggles it: always write 0 */
    return true;
}

bool tco_halt(const struct tco_io *io)
{
    uint16_t c;
    return cnt1(io, &c) && io->out16(io->ctx, TCO_CNT1, c | TCO_CNT1_HLT);
}

bool tco_kick(const struct tco_io *io)
{
    return io->out16(io->ctx, TCO_RLD, 1) && io->out16(io->ctx, TCO_STS1, TCO_STS1_TIMEOUT);
}

static enum tco_err write_ticks(const struct tco_io *io, uint16_t ticks)
{
    uint16_t tmr;
    if (!io->in16(io->ctx, TCO_TMR, &tmr) ||
        !io->out16(io->ctx, TCO_TMR, (uint16_t)((tmr & ~TCO_MAX_TICKS) | ticks)) ||
        !io->in16(io->ctx, TCO_TMR, &tmr)) {
        return TCO_E_IO;
    }
    return (tmr & TCO_MAX_TICKS) == ticks ? TCO_OK : TCO_E_READBACK;
}

static enum tco_smi smi_off(const struct tco_io *io, enum tco_err *err)
{
    uint32_t smi;
    uint16_t c;
    *err = TCO_OK;
    if (!io->smi_read || !io->smi_write) {
        return TCO_SMI_UNKNOWN;
    }
    if (!io->smi_read(io->ctx, &smi)) {
        *err = TCO_E_IO;
        return TCO_SMI_UNKNOWN;
    }
    if (!(smi & TCO_SMI_EN_TCO)) {
        return TCO_SMI_WAS_OFF;
    }
    if (!cnt1(io, &c)) {
        *err = TCO_E_IO;
        return TCO_SMI_UNKNOWN;
    }
    if (c & TCO_CNT1_LOCK) {
        return TCO_SMI_LOCKED;
    }
    /* read-modify-write: the write-only bits (BIOS_RLS) read 0, so nothing is triggered */
    if (!io->smi_write(io->ctx, smi & ~TCO_SMI_EN_TCO) || !io->smi_read(io->ctx, &smi)) {
        *err = TCO_E_IO;
        return TCO_SMI_UNKNOWN;
    }
    return (smi & TCO_SMI_EN_TCO) ? TCO_SMI_LOCKED : TCO_SMI_CLEARED;
}

static enum tco_err arm_steps(const struct tco_io *io, uint16_t ticks, struct tco_armed *out)
{
    uint16_t sts2, c;
    uint32_t g;
    enum tco_err e;

    /* 1. halt, so nothing below races an expiry */
    if (!tco_halt(io)) {
        return TCO_E_IO;
    }
    /* 2. was the last reset ours? then clear: SECOND_TO_STS before BOOT_STS (datasheet §12.10.5) */
    if (!io->in16(io->ctx, TCO_STS2, &sts2) || !io->out16(io->ctx, TCO_STS1, TCO_STS1_TIMEOUT) ||
        !io->out16(io->ctx, TCO_STS2, TCO_STS2_SECOND_TO) || !io->out16(io->ctx, TCO_STS2, TCO_STS2_BOOT)) {
        return TCO_E_IO;
    }
    out->prev_by_watchdog = (sts2 & TCO_STS2_SECOND_TO) != 0;
    /* 3. the value */
    e = write_ticks(io, ticks);
    if (e != TCO_OK) {
        return e;
    }
    /* 4. reload to the new value */
    if (!io->out16(io->ctx, TCO_RLD, 1)) {
        return TCO_E_IO;
    }
    /* 5. no SMI# at the first expiry, if the firmware lets us */
    out->smi = smi_off(io, &e);
    if (e != TCO_OK) {
        return e;
    }
    /* 6. let the second expiry reset the machine */
    if (!io->gcs_read(io->ctx, &g) || !io->gcs_write(io->ctx, g & ~TCO_GCS_NO_REBOOT) || !io->gcs_read(io->ctx, &g)) {
        return TCO_E_IO;
    }
    if (g & TCO_GCS_NO_REBOOT) {
        return TCO_E_NOREBOOT_LOCKED;
    }
    /* 7. reload once more and run */
    if (!tco_kick(io) || !cnt1(io, &c) || !io->out16(io->ctx, TCO_CNT1, c & (uint16_t)~TCO_CNT1_HLT) || !cnt1(io, &c)) {
        return TCO_E_IO;
    }
    if (c & TCO_CNT1_HLT) {
        return TCO_E_HALT_STUCK;
    }
    out->ticks = ticks;
    out->reset_after_ms = tco_reset_after_ms(ticks);
    return TCO_OK;
}

/* After a failed arm (tco.h): towards a reset, never halted. No step depends on another one having worked. */
static void fail_run(const struct tco_io *io)
{
    uint16_t c;
    uint32_t g;
    (void)write_ticks(io, TCO_NOW_TICKS);
    (void)io->out16(io->ctx, TCO_RLD, 1);
    if (io->gcs_read(io->ctx, &g) && (g & TCO_GCS_NO_REBOOT)) {
        (void)io->gcs_write(io->ctx, g & ~TCO_GCS_NO_REBOOT);
    }
    if (cnt1(io, &c)) {
        (void)io->out16(io->ctx, TCO_CNT1, c & (uint16_t)~TCO_CNT1_HLT);
    }
}

enum tco_err tco_arm(const struct tco_io *io, uint32_t timeout_s, struct tco_armed *out)
{
    uint16_t ticks = tco_ticks_for(timeout_s);
    out->ticks = 0;
    out->reset_after_ms = 0;
    out->prev_by_watchdog = false;
    out->smi = TCO_SMI_UNKNOWN;
    out->first_expiry = false;
    if (!ticks) {
        fail_run(io);
        return TCO_E_RANGE;
    }
    enum tco_err e = arm_steps(io, ticks, out);
    if (e == TCO_OK && out->smi == TCO_SMI_LOCKED) {
        /* the firmware owns the first expiry and (demo node) resets there: count the timeout to that one */
        uint16_t t1 = tco_ticks_first(timeout_s);
        e = tco_set_ticks(io, t1);
        if (e == TCO_OK) {
            out->ticks = t1;
            out->first_expiry = true;
            out->reset_after_ms = tco_reset_ms(t1, true);
        }
    }
    if (e != TCO_OK) {
        out->ticks = 0;
        out->reset_after_ms = 0;
        fail_run(io);
    }
    return e;
}

enum tco_err tco_set_ticks(const struct tco_io *io, uint16_t ticks)
{
    if (ticks < TCO_MIN_TICKS || ticks > TCO_MAX_TICKS) {
        return TCO_E_RANGE;
    }
    enum tco_err e = write_ticks(io, ticks);
    if (e != TCO_OK) {
        return e;
    }
    return tco_kick(io) ? TCO_OK : TCO_E_IO;
}
