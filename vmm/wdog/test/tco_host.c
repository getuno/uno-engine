/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * tco_host.c — wdog/tco.c on the host against a model of the chipset's TCO (datasheet 330788 §12.10, and QEMU's ICH9
 * for the power-on state: timer running, NO_REBOOT set, TIMEOUT long raised). The model lets time pass on every
 * register access when `slow` is set, so a wrong order of arming shows up as a reset. make wdog-host-test.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../tco.h"

static int fails, checks;
#define CHECK(c)                                                                  \
    do {                                                                          \
        checks++;                                                                 \
        if (!(c)) {                                                               \
            fails++;                                                              \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                 \
        }                                                                         \
    } while (0)

struct chip {
    bool present;       /* false: nothing at the base (ports read all ones) */
    uint16_t tmr, counter, sts1, sts2, cnt1;
    int expiries;       /* since the last reload */
    uint32_t gcs, smi_en;
    bool strap;         /* SPKR strap: NO_REBOOT forced */
    bool fw_first;      /* the firmware's SMI handler resets at an expiry while TCO_EN is on (the demo server, 4.12) */
    bool slow;          /* one tick per register access */
    bool reset;
    unsigned resets;
    unsigned fail_io;   /* > 0: the fail_io-th port or GCS access from now fails (once) */
    unsigned long ticks;
};

static void tick(struct chip *c)
{
    c->ticks++;
    if (c->cnt1 & TCO_CNT1_HLT) {
        return;
    }
    if (c->counter > 1) {
        c->counter--;
        return;
    }
    /* expiry; the second one: TIMEOUT "had been (or is currently) set" and no TCO_RLD since (§12.10.5) */
    c->counter = c->tmr;
    bool second = c->expiries >= 1 || (c->sts1 & TCO_STS1_TIMEOUT);
    c->sts1 |= TCO_STS1_TIMEOUT;
    c->expiries++;
    if (c->fw_first && (c->smi_en & TCO_SMI_EN_TCO)) {
        /* SMI# -> the BIOS's handler resets through 0xCF9 (NO_REBOOT does not stop that); no SECOND_TO */
        c->reset = true;
        c->resets++;
        c->cnt1 = TCO_CNT1_HLT;
        return;
    }
    if (second) {
        c->sts2 |= TCO_STS2_SECOND_TO;
        if (!(c->gcs & TCO_GCS_NO_REBOOT) && !c->strap) {
            c->reset = true;
            c->resets++;
            /* PLTRST#: the core well resets, SECOND_TO_STS (RSMRST# well) stays; the timer stops */
            c->cnt1 = TCO_CNT1_HLT;
        }
    }
}

static void slow(struct chip *c)
{
    if (c->slow) {
        tick(c);
    }
}

static void power_on_qemu(struct chip *c)
{
    memset(c, 0, sizeof(*c));
    c->present = true;
    c->tmr = 4;
    c->counter = 4; /* TIMEOUT long raised: the next expiry (<= 4 ticks) is a second one */
    c->sts1 = TCO_STS1_TIMEOUT;
    c->gcs = TCO_GCS_NO_REBOOT;
    c->expiries = 1;
}

static bool io_fails(struct chip *c)
{
    return c->fail_io && --c->fail_io == 0;
}

static bool m_in16(void *ctx, uint16_t off, uint16_t *v)
{
    struct chip *c = ctx;
    slow(c);
    if (io_fails(c)) {
        return false;
    }
    if (!c->present) {
        *v = 0xffff;
        return true;
    }
    switch (off) {
    case TCO_RLD: *v = c->counter; break;
    case TCO_STS1: *v = c->sts1; break;
    case TCO_STS2: *v = c->sts2; break;
    case TCO_CNT1: *v = c->cnt1; break;
    case TCO_TMR: *v = c->tmr; break;
    default: *v = 0; break;
    }
    return true;
}

static bool m_out16(void *ctx, uint16_t off, uint16_t v)
{
    struct chip *c = ctx;
    slow(c);
    if (io_fails(c)) {
        return false;
    }
    if (!c->present) {
        return true;
    }
    switch (off) {
    case TCO_RLD: c->counter = c->tmr; c->expiries = 0; break;
    case TCO_STS1: c->sts1 &= (uint16_t)~v; break;
    case TCO_STS2: c->sts2 &= (uint16_t)~v; break;
    case TCO_CNT1:
        if (v & TCO_CNT1_NMI_NOW) {
            printf("  model: NMI_NOW written as 1\n");
            fails++;
        }
        c->cnt1 = (uint16_t)((v & ~TCO_CNT1_NMI_NOW) | (c->cnt1 & TCO_CNT1_LOCK));
        break;
    case TCO_TMR: if ((v & 0x3ff) >= 2) c->tmr = v & 0x3ff; break;
    default: break;
    }
    return true;
}

static bool m_gcs_read(void *ctx, uint32_t *v)
{
    struct chip *c = ctx;
    slow(c);
    if (io_fails(c)) {
        return false;
    }
    *v = c->gcs | (c->strap ? TCO_GCS_NO_REBOOT : 0);
    return true;
}

static bool m_gcs_write(void *ctx, uint32_t v)
{
    struct chip *c = ctx;
    slow(c);
    if (io_fails(c)) {
        return false;
    }
    c->gcs = v | (c->strap ? TCO_GCS_NO_REBOOT : 0);
    return true;
}

static bool m_smi_read(void *ctx, uint32_t *v)
{
    struct chip *c = ctx;
    *v = c->smi_en;
    return true;
}

static bool m_smi_write(void *ctx, uint32_t v)
{
    struct chip *c = ctx;
    if (c->cnt1 & TCO_CNT1_LOCK) {
        v = (v & ~TCO_SMI_EN_TCO) | (c->smi_en & TCO_SMI_EN_TCO);
    }
    c->smi_en = v;
    return true;
}

static struct tco_io io_for(struct chip *c, bool smi)
{
    struct tco_io io = { c, m_in16, m_out16, m_gcs_read, m_gcs_write, NULL, NULL };
    if (smi) {
        io.smi_read = m_smi_read;
        io.smi_write = m_smi_write;
    }
    return io;
}

static unsigned ticks_to_reset(struct chip *c, unsigned limit)
{
    for (unsigned i = 1; i <= limit; i++) {
        tick(c);
        if (c->reset) {
            return i;
        }
    }
    return 0;
}

static void t_arm_from_power_on(void)
{
    printf("arm from QEMU's power-on state, slow accesses\n");
    struct chip c;
    power_on_qemu(&c);
    c.slow = true;
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 90, &a) == TCO_OK);
    CHECK(!c.reset);
    CHECK(a.ticks == 75 && a.reset_after_ms == 90000);
    CHECK(!(c.gcs & TCO_GCS_NO_REBOOT));
    CHECK(!(c.cnt1 & TCO_CNT1_HLT));
    CHECK(a.smi == TCO_SMI_WAS_OFF);
}

static void t_wrong_order_resets(void)
{
    printf("the model catches the wrong order (NO_REBOOT first)\n");
    struct chip c;
    power_on_qemu(&c);
    c.slow = true;
    struct tco_io io = io_for(&c, false);
    uint32_t g;
    io.gcs_read(&c, &g);
    io.gcs_write(&c, g & ~TCO_GCS_NO_REBOOT);
    CHECK(ticks_to_reset(&c, 2u * c.tmr) > 0 || c.reset);
}

static void t_kicks_hold_and_silence_resets(void)
{
    printf("kicks hold the machine for 200 timeouts; without them it resets at 2 x value\n");
    struct chip c;
    power_on_qemu(&c);
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 90, &a) == TCO_OK);
    for (int i = 0; i < 200 * 4; i++) {
        for (int k = 0; k < a.ticks / 2; k++) { /* a kick every half timeout */
            tick(&c);
        }
        CHECK(tco_kick(&io));
    }
    CHECK(!c.reset);
    unsigned t = ticks_to_reset(&c, 10000);
    printf("  reset %u ticks after the last kick (2 x %u)\n", t, a.ticks);
    CHECK(t == 2u * a.ticks);
    CHECK(c.sts2 & TCO_STS2_SECOND_TO);
}

static void t_set_ticks_and_reset_now(void)
{
    printf("boot timeout -> alive timeout -> reset now\n");
    struct chip c;
    power_on_qemu(&c);
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 300, &a) == TCO_OK);
    CHECK(a.ticks == 250);
    for (int k = 0; k < 100; k++) {
        tick(&c);
    }
    CHECK(tco_set_ticks(&io, tco_ticks_for(60)) == TCO_OK);
    CHECK(c.tmr == 50);
    unsigned t = ticks_to_reset(&c, 10000);
    CHECK(t == 100);
    power_on_qemu(&c);
    CHECK(tco_arm(&io, 60, &a) == TCO_OK);
    CHECK(tco_set_ticks(&io, TCO_NOW_TICKS) == TCO_OK);
    t = ticks_to_reset(&c, 10000);
    printf("  reset now: %u ticks (%.1f s)\n", t, t * 0.6);
    CHECK(t == 2 * TCO_NOW_TICKS);
    CHECK(tco_set_ticks(&io, 1) == TCO_E_RANGE);
}

static void t_strap(void)
{
    printf("NO_REBOOT strapped: reported; the timer runs (never left halted) but cannot reset\n");
    struct chip c;
    power_on_qemu(&c);
    c.strap = true;
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 90, &a) == TCO_E_NOREBOOT_LOCKED);
    CHECK(!(c.cnt1 & TCO_CNT1_HLT));
    CHECK(a.ticks == 0 && a.reset_after_ms == 0);
    CHECK(ticks_to_reset(&c, 1000) == 0);
}

/* Cutover review 4.12, P0-3: GRUB armed the timer before seL4; wdog's own arm then fails at any one access. The
 * timer must never end up halted: it runs to a reset within 2 x TCO_NOW_TICKS (each later access works). */
static void t_failed_arm_resets(void)
{
    printf("GRUB armed, wdog's arm fails at access N: never halted, reset in 2 x TCO_NOW_TICKS\n");
    int failed = 0;
    for (unsigned n = 1; n <= 60; n++) {
        for (int fw = 0; fw <= 1; fw++) {
            struct chip c;
            power_on_qemu(&c);
            struct tco_io io = io_for(&c, true);
            struct tco_armed a;
            if (fw) {
                c.smi_en = TCO_SMI_EN_TCO | 1u;
                c.cnt1 = TCO_CNT1_LOCK;
                c.fw_first = true;
            }
            CHECK(tco_arm(&io, 600, &a) == TCO_OK); /* GRUB's arm */
            for (int k = 0; k < 7; k++) {
                tick(&c);
            }
            c.fail_io = n;
            enum tco_err e = tco_arm(&io, 300, &a);
            bool hit = c.fail_io == 0;
            c.fail_io = 0;
            if (!hit) {
                CHECK(e == TCO_OK); /* n past the last access: nothing failed */
                continue;
            }
            failed++;
            CHECK(e != TCO_OK);
            CHECK(!c.reset);
            CHECK(!(c.cnt1 & TCO_CNT1_HLT));
            unsigned t = ticks_to_reset(&c, 10000);
            if (!(t >= 1 && t <= 2 * TCO_NOW_TICKS)) {
                printf("  access %u (fw_first %d): %s, reset after %u ticks\n", n, fw, tco_err_str(e), t);
            }
            CHECK(t >= 1 && t <= 2 * TCO_NOW_TICKS);
        }
    }
    printf("  %d failed arms checked\n", failed);
    CHECK(failed >= 30);
    /* a timeout out of range: no arm, the same run to a reset */
    struct chip c;
    power_on_qemu(&c);
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 600, &a) == TCO_OK);
    CHECK(tco_arm(&io, 1, &a) == TCO_E_RANGE);
    unsigned t = ticks_to_reset(&c, 10000);
    CHECK(t >= 1 && t <= 2 * TCO_NOW_TICKS);
}

static void t_absent(void)
{
    printf("no TCO at the base: readback error, nothing armed\n");
    struct chip c;
    power_on_qemu(&c);
    c.present = false;
    struct tco_io io = io_for(&c, false);
    struct tco_armed a;
    CHECK(tco_arm(&io, 90, &a) == TCO_E_READBACK);
}

static void t_smi(void)
{
    printf("SMI_EN.TCO_EN: cleared when free, reported when locked\n");
    struct chip c;
    power_on_qemu(&c);
    c.smi_en = TCO_SMI_EN_TCO | 1u;
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 90, &a) == TCO_OK);
    CHECK(a.smi == TCO_SMI_CLEARED);
    CHECK(c.smi_en == 1u);
    power_on_qemu(&c);
    c.smi_en = TCO_SMI_EN_TCO | 1u;
    c.cnt1 = TCO_CNT1_LOCK;
    CHECK(tco_arm(&io, 90, &a) == TCO_OK);
    CHECK(a.smi == TCO_SMI_LOCKED);
    CHECK(c.smi_en & TCO_SMI_EN_TCO);
    CHECK(c.cnt1 & TCO_CNT1_LOCK);
    struct tco_io io2 = io_for(&c, false);
    power_on_qemu(&c);
    CHECK(tco_arm(&io2, 90, &a) == TCO_OK);
    CHECK(a.smi == TCO_SMI_UNKNOWN);
}

static void t_smi_locked_first_expiry(void)
{
    printf("SMI locked on: counted to the first expiry; a firmware resetting there resets at the timeout, one that does not at 2 x\n");
    for (int fw = 1; fw >= 0; fw--) {
        struct chip c;
        power_on_qemu(&c);
        c.smi_en = TCO_SMI_EN_TCO | 1u;
        c.cnt1 = TCO_CNT1_LOCK;
        c.fw_first = fw;
        struct tco_io io = io_for(&c, true);
        struct tco_armed a;
        CHECK(tco_arm(&io, 300, &a) == TCO_OK);
        CHECK(a.smi == TCO_SMI_LOCKED && a.first_expiry);
        CHECK(a.ticks == 500 && a.reset_after_ms == 300000u && c.tmr == 500);
        CHECK(!c.reset);
        /* the first alive: 90 s */
        uint16_t alive = tco_ticks_first(90);
        CHECK(alive == 150 && tco_reset_ms(alive, true) == 90000u);
        CHECK(tco_set_ticks(&io, alive) == TCO_OK);
        for (int i = 0; i < 200 * 2; i++) {
            for (int k = 0; k < alive / 2; k++) {
                tick(&c);
            }
            CHECK(tco_kick(&io));
        }
        CHECK(!c.reset);
        unsigned t = ticks_to_reset(&c, 10000);
        printf("  firmware %s: reset %u ticks after the last kick (value %u)\n", fw ? "resets at the SMI" : "ignores the SMI", t, alive);
        CHECK(t == (fw ? 1u : 2u) * alive);
        CHECK(fw ? !(c.sts2 & TCO_STS2_SECOND_TO) : (c.sts2 & TCO_STS2_SECOND_TO) != 0);
    }
    /* free SMI: unchanged, the second expiry */
    struct chip c;
    power_on_qemu(&c);
    c.smi_en = TCO_SMI_EN_TCO | 1u;
    c.fw_first = true;
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 90, &a) == TCO_OK);
    CHECK(a.smi == TCO_SMI_CLEARED && !a.first_expiry && a.ticks == 75);
    CHECK(ticks_to_reset(&c, 10000) == 150u);
    /* bounds */
    CHECK(tco_ticks_first(4) == 0 && tco_ticks_first(5) == 8 && tco_ticks_first(613) == 1021);
    CHECK(tco_ticks_first(614) == TCO_MAX_TICKS && tco_ticks_first(1200) == TCO_MAX_TICKS && tco_ticks_first(1201) == 0);
}

static void t_prev_by_watchdog(void)
{
    printf("after a watchdog reset the next arming says so\n");
    struct chip c;
    power_on_qemu(&c);
    struct tco_io io = io_for(&c, true);
    struct tco_armed a;
    CHECK(tco_arm(&io, 30, &a) == TCO_OK);
    CHECK(!a.prev_by_watchdog);
    CHECK(ticks_to_reset(&c, 1000) > 0);
    c.reset = false;
    c.gcs = TCO_GCS_NO_REBOOT; /* core well reset: GCS back to the strap default */
    CHECK(tco_arm(&io, 30, &a) == TCO_OK);
    CHECK(a.prev_by_watchdog);
    CHECK(!(c.sts2 & TCO_STS2_SECOND_TO));
}

static void t_found_and_ticks(void)
{
    printf("where the chipset puts the TCO; timeout bounds\n");
    uint16_t b;
    uint32_t r;
    CHECK(tco_found_v2(0x601, 0xfed1c001, &b, &r) == TCO_FOUND_AT && b == 0x660 && r == 0xfed1c000);
    CHECK(tco_found_v2(0x1801, 0xfed1c001, &b, &r) == TCO_FOUND_AT && b == 0x1860);
    CHECK(tco_found_v2(0x1, 0xfed1c001, &b, &r) == TCO_FOUND_NO_BASE);
    CHECK(tco_found_v2(0xffffffff, 0xfed1c001, &b, &r) == TCO_FOUND_NO_BASE);
    CHECK(tco_found_v2(0x601, 0xfed1c000, &b, &r) == TCO_FOUND_RCBA_OFF);
    CHECK(tco_found_v2(0x601, 0xffffffff, &b, &r) == TCO_FOUND_RCBA_OFF);
    CHECK(tco_ticks_for(4) == 0 && tco_ticks_for(1201) == 0);
    CHECK(tco_ticks_for(5) == 4 && tco_ticks_for(90) == 75 && tco_ticks_for(1200) == 1000);
    for (uint32_t s = TCO_MIN_TIMEOUT_S; s <= TCO_MAX_TIMEOUT_S; s++) {
        uint16_t t = tco_ticks_for(s);
        CHECK(t >= TCO_MIN_TICKS && t <= TCO_MAX_TICKS);
        CHECK(tco_reset_after_ms(t) <= s * 1000u && tco_reset_after_ms(t) + 1200u > s * 1000u);
    }
}

int main(void)
{
    t_arm_from_power_on();
    t_wrong_order_resets();
    t_kicks_hold_and_silence_resets();
    t_set_ticks_and_reset_now();
    t_strap();
    t_failed_arm_resets();
    t_absent();
    t_smi();
    t_smi_locked_first_expiry();
    t_prev_by_watchdog();
    t_found_and_ticks();
    printf("wdog tco host: %d checks, %d failed: %s\n", checks, fails, fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
