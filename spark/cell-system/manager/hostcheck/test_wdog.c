/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright 2026, Uno
 *
 * Host check of engine.c watchdog + maintenance CMOS transitions (no Microkit SDK or KVM needed):
 *   make -C cell-system wdog-test
 *
 * Covers the two bugs from a cutover-fix review:
 *   1. maint_before_healthy_keeps_5a_for_grub:
 *      POST /admin/maintenance arrives as the very first TLS handshake before `watchdog: healthy`.
 *      Expects CMOS[0x6c] == 0x5a (NOT overwritten with 0xa5), WDOG_CMD_RESET_NOW sent once,
 *      no WDOG_CMD_MARK_HEALTHY, and GRUB 45_uno_demo decision -> ubuntu.
 *   2. maint_readback_miss_once_then_retry_succeeds:
 *      CMOS[0x6c] readback returns wrong byte once -> no reset on the 1st attempt; on the next
 *      tick (repeated POST / edge status line) readback succeeds -> CMOS[0x6c] == 0x5a,
 *      WDOG_CMD_RESET_NOW sent once, and GRUB 45_uno_demo decision -> ubuntu.
 *   3. maint_after_healthy_writes_5a_and_resets:
 *      Baseline check: healthy node receives POST /admin/maintenance -> CMOS[0x6c] == 0x5a, reset,
 *      GRUB 45_uno_demo decision -> ubuntu.
 *
 * Each case runs in a forked child so function-local static state in wdog_tick()/wdog_maintenance()
 * starts pristine without touching engine.c. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define SPARK_NET 1
#define SPARK_WDOG 1
/* engine.c defines static void kill(int, int), which collides with <signal.h> via <sys/wait.h>. */
#define kill spark_engine_kill
#include "../engine.c"
#undef kill

/* ---- host mocks for Microkit I/O ports, IPC, and shared diag pages */
const uint64_t spark_start_allowance_us = 30000000;

static uint32_t tsc_info[8];
static uint8_t fake_nl_ring[NL_RING_MR_SIZE];
static uint8_t fake_nl_diag[NL_DIAG_MR_SIZE];
static uint8_t fake_eg_diag[NL_DIAG_MR_SIZE];

static uint8_t cmos_sel;
static uint8_t cmos[128];
static int cmos_read_miss_once;

static char con_buf[16384];
static size_t con_len;

static seL4_Word mr_out[4];
static seL4_Word mr_in[4];
static int wdog_alives;
static int wdog_reset_calls;
static int wdog_healthy_calls;
static bool wdog_resetting;
static bool wdog_healthy_seen;

void microkit_notify(microkit_channel ch)
{
    if (ch == WDOG_CH) wdog_alives++;
}

void microkit_mr_set(uint8_t idx, seL4_Word val)
{
    if (idx < 4) mr_out[idx] = val;
}

seL4_Word microkit_mr_get(uint8_t idx)
{
    return idx < 4 ? mr_in[idx] : 0;
}

microkit_msginfo microkit_msginfo_new(seL4_Word label, seL4_Word count)
{
    (void)count;
    return (microkit_msginfo){ { label } };
}

seL4_Word microkit_msginfo_get_label(microkit_msginfo info)
{
    return info.words[0];
}

microkit_msginfo microkit_ppcall(microkit_channel ch, microkit_msginfo info)
{
    if (ch != WDOG_CH) return microkit_msginfo_new(WDOG_R_BAD_CMD, 0);
    seL4_Word cmd = microkit_msginfo_get_label(info);
    if (cmd == WDOG_CMD_STATUS) {
        seL4_Word st_flags = WDOG_ST_ARMED;
        if (wdog_alives > 0) st_flags |= WDOG_ST_RUN_TIMEOUT;
        if (wdog_healthy_seen) st_flags |= WDOG_ST_HEALTHY;
        if (wdog_resetting) st_flags |= WDOG_ST_RESETTING;
        mr_in[0] = st_flags;
        mr_in[1] = 90000;
        mr_in[2] = (seL4_Word)wdog_alives;
        return microkit_msginfo_new(WDOG_R_OK, 3);
    }
    if (cmd == WDOG_CMD_RESET_NOW) {
        if (mr_out[0] != WDOG_RESET_MAGIC) return microkit_msginfo_new(WDOG_R_BAD_MAGIC, 0);
        wdog_reset_calls++;
        wdog_resetting = true;
        return microkit_msginfo_new(WDOG_R_OK, 0);
    }
    if (cmd == WDOG_CMD_MARK_HEALTHY) {
        if (mr_out[0] != WDOG_HEALTHY_MAGIC) return microkit_msginfo_new(WDOG_R_BAD_MAGIC, 0);
        wdog_healthy_calls++;
        wdog_healthy_seen = true;
        return microkit_msginfo_new(WDOG_R_NO_CMOS, 0);
    }
    return microkit_msginfo_new(WDOG_R_BAD_CMD, 0);
}

void microkit_x86_ioport_write_8(seL4_Word id, seL4_Word port, seL4_Word val)
{
    if (id == SPARK_COM_IOPORT_ID) {
        if (port == SPARK_COM_PORT + COM_THR && con_len + 1 < sizeof(con_buf)) {
            con_buf[con_len++] = (char)(val & 0xff);
            con_buf[con_len] = '\0';
        }
        return;
    }
    if (id == WDOG_RTC_IOPORT) {
        if (port == 0x70) cmos_sel = (uint8_t)(val & 0x7f);
        else if (port == 0x71) cmos[cmos_sel] = (uint8_t)(val & 0xff);
    }
}

seL4_Word microkit_x86_ioport_read_8(seL4_Word id, seL4_Word port)
{
    if (id == SPARK_COM_IOPORT_ID && port == SPARK_COM_PORT + COM_LSR)
        return COM_LSR_THRE | COM_LSR_TEMT;
    if (id == WDOG_RTC_IOPORT && port == 0x71) {
        if (cmos_sel == WDOG_CMOS_INDEX && cmos_read_miss_once > 0) {
            cmos_read_miss_once--;
            return 0x00;
        }
        return cmos[cmos_sel];
    }
    return 0;
}

/* Exact decision rule from uno-vmm hw/demo-node/45_uno_demo for uno_mode=sel4. */
static const char *grub_decide_target(uint8_t cmos_byte, int tries_in, int *tries_out)
{
    int tries = tries_in;
    int maint = 0;
    if (cmos_byte == WDOG_CMOS_HEALTHY) {
        tries = 0;
    } else if (cmos_byte == WDOG_CMOS_MAINTENANCE) {
        maint = 1;
        tries = 0;
    }
    if (maint) {
        *tries_out = 0;
        return "ubuntu";
    }
    if (tries >= 3) {
        *tries_out = tries;
        return "ubuntu";
    }
    *tries_out = tries + 1;
    return "sel4";
}

static void init_env(void)
{
    memset(fake_nl_ring, 0, sizeof(fake_nl_ring));
    memset(fake_nl_diag, 0, sizeof(fake_nl_diag));
    memset(fake_eg_diag, 0, sizeof(fake_eg_diag));
    memset(cmos, 0, sizeof(cmos));
    memset(con_buf, 0, sizeof(con_buf));
    con_len = 0;
    cmos_sel = 0;
    cmos_read_miss_once = 0;
    wdog_alives = wdog_reset_calls = wdog_healthy_calls = 0;
    wdog_resetting = wdog_healthy_seen = false;

    /* 1 MHz synthetic TSC freq -> 1 engine "second" = 1e6 ticks (~0.3 ms on a 3 GHz host). */
    tsc_info_base = (uintptr_t)tsc_info;
    tsc_info[4] = 1;

    nl_ring_base = (uintptr_t)fake_nl_ring;
    nl_diag_base = (uintptr_t)fake_nl_diag;
    eg_diag_base = (uintptr_t)fake_eg_diag;
    nl_ring_init(nl_ring_base);

    struct nl_diag_hdr *nl = (struct nl_diag_hdr *)nl_diag_base;
    nl->magic = NL_DIAG_MAGIC;
    nl->word = NL_DIAG_LINK_UP;

    struct nl_diag_hdr *eg = (struct nl_diag_hdr *)eg_diag_base;
    eg->magic = NL_DIAG_MAGIC;
    eg->word = 0; /* 0 TLS handshakes */

    eng_wdog_pack_ok();
}

static void set_eg_handshakes(uint64_t hs)
{
    *(volatile uint64_t *)(eg_diag_base + EG_DIAG_HANDSHAKES_OFF) = hs;
}

static void set_eg_maintenance(bool on)
{
    *(volatile uint64_t *)(eg_diag_base + EG_DIAG_MAINTENANCE_OFF) = on ? EG_DIAG_MAINTENANCE_ASKED : 0;
}

static void advance_one_sec(void)
{
    uint64_t t0 = now(), f = freq();
    while (now() - t0 < f) {}
}

#define EXPECT(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "  FAIL: " fmt "\n", ##__VA_ARGS__); \
        return 1; \
    } \
} while (0)

/* Case 1: POST /admin/maintenance arrives as the very first TLS handshake (before healthy).
 * CMOS[0x6c] must stay 0x5a (not overwritten with 0xa5), wdog must reset, and GRUB must boot Ubuntu. */
static int case_maint_before_healthy(void)
{
    init_env();
    /* Three edge ticks with 0 handshakes -> alives=3, still !healthy. */
    wdog_tick(true);
    advance_one_sec();
    wdog_tick(true);
    advance_one_sec();
    wdog_tick(true);
    EXPECT(strstr(con_buf, "watchdog: not healthy yet: no TLS handshake from outside") != NULL,
           "expected 'not healthy yet' before POST");
    EXPECT(strstr(con_buf, "watchdog: healthy") == NULL, "unexpected healthy before any handshake");

    /* First TLS handshake is POST /admin/maintenance. */
    set_eg_handshakes(1);
    set_eg_maintenance(true);
    advance_one_sec();
    wdog_tick(true);
    /* One more edge tick before the TCO timer expires must also keep CMOS 0x5a. */
    advance_one_sec();
    wdog_tick(true);

    int tries_out = -1;
    const char *grub_next = grub_decide_target(cmos[WDOG_CMOS_INDEX], 1, &tries_out);

    EXPECT(wdog_reset_calls == 1, "expected 1 WDOG_CMD_RESET_NOW call, got %d", wdog_reset_calls);
    EXPECT(cmos[WDOG_CMOS_INDEX] == WDOG_CMOS_MAINTENANCE,
           "CMOS[0x6c] = 0x%02x (expected 0x%02x maintenance; 0xa5 means healthy overwrote maintenance!)",
           cmos[WDOG_CMOS_INDEX], WDOG_CMOS_MAINTENANCE);
    EXPECT(wdog_healthy_calls == 0,
           "WDOG_CMD_MARK_HEALTHY called %d times during maintenance", wdog_healthy_calls);
    EXPECT(strstr(con_buf, "watchdog: healthy") == NULL,
           "console logged 'watchdog: healthy' after maintenance");
    EXPECT(strcmp(grub_next, "ubuntu") == 0 && tries_out == 0,
           "GRUB would boot '%s' (tries=%d), expected 'ubuntu' (tries=0)", grub_next, tries_out);
    return 0;
}

/* Case 2: CMOS[0x6c] readback fails once -> no reset on the first attempt, and a retry
 * (second POST / subsequent edge tick) writes 0x5a, reads it back, resets, and GRUB boots Ubuntu. */
static int case_maint_readback_miss_then_retry(void)
{
    init_env();
    /* Become healthy first. */
    set_eg_handshakes(1);
    for (int i = 0; i < 3; i++) {
        if (i) advance_one_sec();
        wdog_tick(true);
    }
    EXPECT(cmos[WDOG_CMOS_INDEX] == WDOG_CMOS_HEALTHY, "setup failed: expected healthy CMOS 0xa5");
    EXPECT(wdog_reset_calls == 0, "setup failed: unexpected reset");

    /* Inject one CMOS readback miss on 0x6c, then send 1st POST /admin/maintenance. */
    cmos_read_miss_once = 1;
    set_eg_handshakes(2);
    set_eg_maintenance(true);
    advance_one_sec();
    wdog_tick(true);

    EXPECT(strstr(con_buf, "WARN GRUB's CMOS marker did not read back: no reset") != NULL,
           "expected readback WARN on 1st attempt");
    EXPECT(wdog_reset_calls == 0, "must not reset when readback failed (got %d calls)", wdog_reset_calls);

    /* Second POST /admin/maintenance (or next edge status line after retry): readback now succeeds. */
    set_eg_handshakes(3);
    set_eg_maintenance(true);
    advance_one_sec();
    wdog_tick(true);

    int tries_out = -1;
    const char *grub_next = grub_decide_target(cmos[WDOG_CMOS_INDEX], 1, &tries_out);

    EXPECT(wdog_reset_calls == 1,
           "retry after single readback miss did not trigger WDOG_CMD_RESET_NOW (calls=%d)", wdog_reset_calls);
    EXPECT(cmos[WDOG_CMOS_INDEX] == WDOG_CMOS_MAINTENANCE,
           "CMOS[0x6c] = 0x%02x after retry (expected 0x%02x)", cmos[WDOG_CMOS_INDEX], WDOG_CMOS_MAINTENANCE);
    EXPECT(strstr(con_buf, "maintenance: GRUB's CMOS marker = maintenance") != NULL,
           "expected maintenance marker confirmation line on retry");
    EXPECT(strcmp(grub_next, "ubuntu") == 0 && tries_out == 0,
           "GRUB would boot '%s' (tries=%d), expected 'ubuntu' (tries=0)", grub_next, tries_out);
    return 0;
}

/* Case 3: Baseline — healthy node receives POST /admin/maintenance -> CMOS 0x5a, reset, GRUB -> Ubuntu. */
static int case_maint_after_healthy(void)
{
    init_env();
    set_eg_handshakes(1);
    for (int i = 0; i < 3; i++) {
        if (i) advance_one_sec();
        wdog_tick(true);
    }
    EXPECT(cmos[WDOG_CMOS_INDEX] == WDOG_CMOS_HEALTHY, "setup failed: expected healthy CMOS 0xa5");

    set_eg_handshakes(2);
    set_eg_maintenance(true);
    advance_one_sec();
    wdog_tick(true);

    int tries_out = -1;
    const char *grub_next = grub_decide_target(cmos[WDOG_CMOS_INDEX], 1, &tries_out);

    EXPECT(wdog_reset_calls == 1, "expected 1 WDOG_CMD_RESET_NOW call, got %d", wdog_reset_calls);
    EXPECT(cmos[WDOG_CMOS_INDEX] == WDOG_CMOS_MAINTENANCE,
           "CMOS[0x6c] = 0x%02x (expected 0x%02x)", cmos[WDOG_CMOS_INDEX], WDOG_CMOS_MAINTENANCE);
    EXPECT(strcmp(grub_next, "ubuntu") == 0 && tries_out == 0,
           "GRUB would boot '%s' (tries=%d), expected 'ubuntu' (tries=0)", grub_next, tries_out);
    return 0;
}

static int run_isolated(const char *name, int (*fn)(void))
{
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) _exit(fn());
    int st_child = 0;
    if (waitpid(pid, &st_child, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    int ok = WIFEXITED(st_child) && WEXITSTATUS(st_child) == 0;
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    return ok ? 0 : 1;
}

int main(void)
{
    int fails = 0;
    fails += run_isolated("maint_before_healthy_keeps_5a_for_grub", case_maint_before_healthy);
    fails += run_isolated("maint_readback_miss_once_then_retry_succeeds", case_maint_readback_miss_then_retry);
    fails += run_isolated("maint_after_healthy_writes_5a_and_resets", case_maint_after_healthy);
    if (fails) {
        fprintf(stderr, "wdog-test: %d/3 FAILED\n", fails);
        return 1;
    }
    puts("wdog-test: ok (3/3 cases)");
    return 0;
}
