/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm gap 1.1 on hardware (make m1-hw, M1_HW=1 in manager/sys/m1.mk; docs/M1_HW.md): the M1 stand's
 * verdict on the screen of the test server, where a BMC screenshot is the one sure way to read it.
 *
 * Linked into the test controller (controller.elf, Rust: manager/sel4/ctl) with
 *     --wrap=microkit_dbg_putc --wrap=init
 * so the controller's code is the same as on the emulator stand:
 *   - every character the controller prints still goes to the seL4 debug console (serial; COM2 = the
 *     BMC's serial-over-LAN on the test server when GRUB passes debug_port=0x2f8), and the lines that carry the verdict
 *     (CTL|TEST, CTL|TIME, CTL|RESULT, CTL|FAIL) also go to the framebuffer (fb/fbcon.c, 64x24 characters
 *     that survive the BMC's 2:1 reduction);
 *   - the header shows bare metal or NESTED-VIRT (CPUID.1:ECX[31]), the stand, a large
 *     "M1 RUNNING" / "M1 PASS" / "M1 FAIL", the counts and the time since the controller started;
 *   - when the controller's script is over (its init() returns, or it panics) the verdict stays on the
 *     screen for M1HW_AUTORESET_S seconds with a countdown, then the machine is reset (0xCF9, then the
 *     keyboard controller, as x1/hw/reset_pd.c) so the server goes back to Ubuntu without the BMC.
 *     M1HW_AUTORESET_S=0: no reset, the verdict stays.
 * The lines the VMM cells and the manager print do not pass through here (serial only). On the screen,
 * "(emulator)" in the controller's TIME lines (hardcoded in c5.rs) reads "(hardware)" or "(nested KVM)".
 */
#include <stdint.h>
#include <stddef.h>
#include <microkit.h>
#include "fbcon.h"

#ifndef M1HW_FB_VADDR
#error "M1HW_FB_VADDR: where manager/sys/meta.py --hw-fb maps the framebuffer in the controller"
#endif
#ifndef M1HW_FB_WIDTH
#define M1HW_FB_WIDTH 1024
#endif
#ifndef M1HW_FB_HEIGHT
#define M1HW_FB_HEIGHT 768
#endif
#ifndef M1HW_FB_PITCH
#define M1HW_FB_PITCH 4096
#endif
#ifndef M1HW_AUTORESET_S
#define M1HW_AUTORESET_S 0
#endif
#ifndef M1HW_STAND
#define M1HW_STAND "M1"
#endif
/* the controller's I/O port ids (manager/sys/meta.py --hw-reset) */
#define M1HW_IOPORT_CF9 2
#define M1HW_IOPORT_KBD 3

/* libmicrokit's, and the Rust controller's (manager/sel4/ctl/src/lib.rs) */
void __real_microkit_dbg_putc(int c);
void __real_init(void);
/* CtlConfig of manager/sel4/ctl/src/lib.rs, written by manager/sys/meta.py: word 2 the timer channel */
extern volatile uint64_t CTL_CONFIG[];
#define CTL_MAGIC 0x31304c54434f4e55ull /* "UNOCTL01" */
#define CFG_TIMER_CH 2

#define SDDF_TIMER_GET_TIME 0
#define SDDF_TIMER_SET_TIMEOUT 1

static struct fbcon con;
static int screen; /* the console is set up */
static int nested; /* CPUID: under a hypervisor (a rehearsal), not hardware */
static char line[512];
static unsigned len; /* characters of the current line kept */
static unsigned n_pass, n_fail, n_result;
static int failed, finished;
static uint64_t t0;

enum { ROW_TITLE = 0, ROW_BIG = 1, ROW_STATUS = 3, ROW_TOP = 4 };

static void cpuid(uint32_t leaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(0));
}

static int timer_ok(void)
{
    return CTL_CONFIG[0] == CTL_MAGIC;
}

static uint64_t now_ns(void)
{
    if (!timer_ok()) {
        return 0;
    }
    microkit_ppcall((microkit_channel)CTL_CONFIG[CFG_TIMER_CH], microkit_msginfo_new(SDDF_TIMER_GET_TIME, 0));
    return microkit_mr_get(0);
}

/* as Ctl::sleep_ns of the controller: a timeout from the timer driver, then wait for its notification */
static void sleep_ns(uint64_t ns)
{
    if (!timer_ok()) {
        return;
    }
    uint64_t deadline = now_ns() + ns;
    for (int i = 0; i < 100000; i++) {
        uint64_t t = now_ns();
        if (t >= deadline) {
            return;
        }
        microkit_mr_set(0, deadline - t);
        microkit_ppcall((microkit_channel)CTL_CONFIG[CFG_TIMER_CH], microkit_msginfo_new(SDDF_TIMER_SET_TIMEOUT, 1));
        seL4_Word badge;
        seL4_Recv(1 /* INPUT_CAP */, &badge, 4 /* REPLY_CAP */);
    }
}

static void puts_real(const char *s)
{
    while (*s) {
        __real_microkit_dbg_putc(*s++);
    }
}

static char *put_u(char *p, uint64_t v)
{
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n) {
        *p++ = tmp[--n];
    }
    return p;
}

/* the screen's geometry line for COM2 (screen_init builds it) */
static char announce[256];

static char *put_s(char *p, const char *s)
{
    while (*s) {
        *p++ = *s++;
    }
    return p;
}

static void status(const char *extra)
{
    if (!screen) {
        return;
    }
    char buf[96];
    char *p = buf;
    p = put_s(p, "tests ");
    p = put_u(p, n_pass);
    p = put_s(p, " PASS, ");
    p = put_u(p, n_fail);
    p = put_s(p, " FAIL; t=");
    p = put_u(p, (now_ns() - t0) / 1000000000ull);
    p = put_s(p, "s");
    if (extra) {
        p = put_s(p, "  ");
        p = put_s(p, extra);
    }
    *p = 0;
    fbcon_write_at(&con, ROW_STATUS, 0, buf, failed ? FBCON_BAD : FBCON_BRIGHT, 1);
}

static void verdict(void)
{
    if (!screen) {
        return;
    }
    if (!finished) {
        fbcon_big_at(&con, ROW_BIG, 0, "M1 RUNNING", FBCON_BRIGHT, 1);
    } else if (!failed && n_result) {
        fbcon_big_at(&con, ROW_BIG, 0, "M1 PASS", FBCON_GOOD, 1);
    } else {
        fbcon_big_at(&con, ROW_BIG, 0, "M1 FAIL", FBCON_BAD, 1);
    }
}

/* The framebuffer's geometry. Built for the dynamic window (M1HW_FB_DYNAMIC, meta.py --hw-fb dynamic; docs/USB_BOOT.md
 * §2): from the page the capDL initialiser filled with the bootinfo's framebuffer chunk (seL4_BootInfoHeader id 4, then
 * seL4_X86_BootInfo_fb_t), whose frames the initialiser put at the framebuffer's address, 2 MiB-aligned down: the
 * screen starts at that offset inside the window and ends with the window. All zero (the boot loader passed no
 * framebuffer, the frames stayed at the placeholder) or not 32-bit direct colour: the built-in 1024x768 geometry. */
struct fbinfo {
    uint64_t id, len; /* seL4_BootInfoHeader: two words; len counts the header (38 here) */
    uint64_t addr;
    uint32_t pitch, width, height;
    uint8_t bpp, type;
} __attribute__((packed));

static const char *fb_geometry(void **base, uint32_t *width, uint32_t *height, uint32_t *pitch)
{
    *base = (void *)M1HW_FB_VADDR;
    *width = M1HW_FB_WIDTH;
    *height = M1HW_FB_HEIGHT;
    *pitch = M1HW_FB_PITCH;
#ifdef M1HW_FB_DYNAMIC
    const volatile struct fbinfo *fi = (const volatile struct fbinfo *)M1HW_FBINFO_VADDR;
    if (fi->id != 4 || fi->len < sizeof(*fi)) {
        return "no framebuffer in the bootinfo: built-in";
    }
    if (fi->bpp != 32 || fi->type != 1 || !fi->width || !fi->height || fi->pitch < fi->width * 4u) {
        return "the bootinfo framebuffer is not 32-bit direct colour: built-in";
    }
    uint64_t off = fi->addr & (M1HW_FB_FRAME - 1);
    uint64_t rows = (M1HW_FB_WINDOW - off) / fi->pitch;
    if (rows < 32) {
        return "the bootinfo framebuffer does not fit the window: built-in";
    }
    *base = (void *)(M1HW_FB_VADDR + off);
    *width = fi->width;
    *height = rows < fi->height ? (uint32_t)rows : fi->height;
    *pitch = fi->pitch;
    return "bootinfo";
#else
    return "built-in";
#endif
}

static void screen_init(void)
{
    uint32_t a, b, c, d;
    cpuid(1, &a, &b, &c, &d);
    nested = (c >> 31) & 1;
    void *base;
    uint32_t width, height, pitch;
    const char *how = fb_geometry(&base, &width, &height, &pitch);
    /* a cell is 16x32 pixels (64 columns on 1024x768; the BMC's 512x384 screenshot reads them back); double on a sharp
     * laptop screen */
    uint32_t scale = width >= 2048 ? 4 : 2;
    int bad = fbcon_init(&con, base, width, height, pitch, scale);
    {
        char *p = put_s(announce, "CTL|HW: screen ");
        p = put_u(p, width);
        p = put_s(p, "x");
        p = put_u(p, height);
        p = put_s(p, " pitch ");
        p = put_u(p, pitch);
        p = put_s(p, " scale ");
        p = put_u(p, scale);
        p = put_s(p, " at window+");
        p = put_u(p, (uint64_t)(uintptr_t)base - M1HW_FB_VADDR);
        p = put_s(p, " (");
        p = put_s(p, how);
        p = put_s(p, bad ? "): unusable, no screen\n" : ")\n");
        *p = 0;
    }
    puts_real(announce);
    if (bad) {
        return;
    }
    /* fewer scrolls: every scrolled row is a redraw of uncached device memory */
    con.scroll_step = 4;
    screen = 1;
    fbcon_write_at(&con, ROW_TITLE, 0, "UNO " M1HW_STAND " VT-x ", FBCON_TITLE, 1);
    /* right-aligned (64 columns on 1024x768) */
    fbcon_write_at(&con, ROW_TITLE, nested ? con.cols - 26 : con.cols - 10, nested ? "NESTED-VIRT (not hardware)" : "BARE-METAL",
                   nested ? FBCON_BAD : FBCON_GOOD, 0);
    fbcon_set_top(&con, ROW_TOP);
    verdict();
    status("waiting for the manager");
}

static int starts(const char *s, const char *prefix)
{
    while (*prefix) {
        if (*s++ != *prefix++) {
            return 0;
        }
    }
    return 1;
}

static int ends(const char *s, unsigned n, const char *suffix)
{
    unsigned k = 0;
    while (suffix[k]) {
        k++;
    }
    if (n < k) {
        return 0;
    }
    for (unsigned i = 0; i < k; i++) {
        if (s[n - k + i] != suffix[i]) {
            return 0;
        }
    }
    return 1;
}

static int contains(const char *s, const char *needle)
{
    for (; *s; s++) {
        if (starts(s, needle)) {
            return 1;
        }
    }
    return 0;
}

static void screen_line(const char *s, enum fbcon_attr attr)
{
    if (!screen) {
        return;
    }
    fbcon_set_attr(&con, attr);
    while (*s) {
        if (starts(s, "(emulator)")) {
            fbcon_puts(&con, nested ? "(nested KVM)" : "(hardware)");
            s += 10;
            continue;
        }
        fbcon_putc(&con, *s++);
    }
    fbcon_putc(&con, '\n');
    fbcon_set_attr(&con, FBCON_NORMAL);
}

static void hold_and_reset(void);

static void end_of_line(void)
{
    line[len] = 0;
    const char *s = line + 4; /* without "CTL|" */
    if (!starts(line, "CTL|")) {
        return;
    }
    if (starts(s, "TEST ")) {
        int pass = ends(line, len, ": PASS");
        if (pass) {
            n_pass++;
        } else {
            n_fail++;
            failed = 1;
        }
        screen_line(s, pass ? FBCON_NORMAL : FBCON_BAD);
    } else if (starts(s, "RESULT ")) {
        /* a verdict is "RESULT <suite>: PASS|FAIL (...)"; the other RESULT lines are measurements (churn, garbage,
         * flood, vm over uno-ctl, passthrough): shown, never a failure. Before 26.11 they counted as failures, so
         * every controller run with them ended "M1 FAIL" on the screen (the installer stick, the TCO stand). */
        int pass = contains(s, ": PASS");
        int fail = contains(s, ": FAIL");
        if (pass || fail) {
            n_result++;
        }
        if (fail) {
            failed = 1;
        }
        screen_line(s, fail ? FBCON_BAD : pass ? FBCON_GOOD : FBCON_NORMAL);
    } else if (starts(s, "TIME ")) {
        screen_line(s, FBCON_DIM);
    } else if (starts(s, "FAIL")) {
        failed = 1;
        n_fail++;
        screen_line(s, FBCON_BAD);
        if (starts(s, "FAIL: panic")) {
            /* the panic handler faults right after this line: the end of the script */
            hold_and_reset();
        }
    } else {
        return;
    }
    verdict();
    status(NULL);
}

void __wrap_microkit_dbg_putc(int c)
{
    __real_microkit_dbg_putc(c);
    if (c == '\n') {
        end_of_line();
        len = 0;
    } else if (c != '\r' && len < sizeof(line) - 1) {
        line[len++] = (char)c; /* a longer line is cut on the screen, never on the serial console */
    }
}

static void reset_machine(void)
{
    microkit_x86_ioport_write_8(M1HW_IOPORT_CF9, 0xcf9, 0x02);
    microkit_x86_ioport_write_8(M1HW_IOPORT_CF9, 0xcf9, 0x06);
    sleep_ns(1000000000ull);
    microkit_x86_ioport_write_8(M1HW_IOPORT_CF9, 0xcf9, 0x0a);
    microkit_x86_ioport_write_8(M1HW_IOPORT_CF9, 0xcf9, 0x0e);
    sleep_ns(1000000000ull);
    microkit_x86_ioport_write_8(M1HW_IOPORT_KBD, 0x64, 0xfe);
    sleep_ns(1000000000ull);
}

static void hold_and_reset(void)
{
    if (finished) {
        return;
    }
    finished = 1;
    verdict();
    microkit_dbg_puts(failed || !n_result ? "CTL|HW: verdict on the screen: M1 FAIL\n" : "CTL|HW: verdict on the screen: M1 PASS\n");
    if (M1HW_AUTORESET_S == 0) {
        status("no autoreset: reset through the BMC");
        return;
    }
    microkit_dbg_puts("CTL|HW: the machine resets itself in " );
    char buf[24];
    *put_u(buf, M1HW_AUTORESET_S) = 0;
    microkit_dbg_puts(buf);
    microkit_dbg_puts(" s\n");
    for (uint64_t left = M1HW_AUTORESET_S; left > 0; left--) {
        char msg[32];
        char *p = put_s(msg, "RESET IN ");
        p = put_u(p, left);
        p = put_s(p, " s");
        *p = 0;
        status(msg);
        sleep_ns(1000000000ull);
    }
    status("RESET NOW");
    microkit_dbg_puts("CTL|HW: reset (0xCF9)\n");
    reset_machine();
    status("RESET FAILED: reset through the BMC");
    microkit_dbg_puts("CTL|HW: RESET FAILED\n");
}

void __wrap_init(void)
{
    /* the timer driver (priority 254) and the manager (200) have started before this PD (150) runs */
    t0 = now_ns();
    screen_init();
    __real_init();
    hold_and_reset();
}
