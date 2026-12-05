/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * uno-vmm gap 1.1 on hardware, stand 64 (make m1-hw M1HW_TESTS=64; M1_HW=1 with M1_SVM=1 in
 * manager/sys/m1.mk; docs/M1_HW.md): the verdict of the service VM's stand on the test server's screen.
 *
 * Stand 32's verdict is the controller's (manager/sys/ctl_hw.c). Stand 64 has no controller: its verdict
 * is what the service VM's guest prints (UCTL|TEST, UCTL|RESULT svm / engine). Those lines reach the
 * manager in the hardware build only: the service VM's VMM (svm/svm_vmm.c, -DSVM_HW_SCREEN) hands every
 * console line with "UCTL|" to the manager (VMM_OP_CONSOLE, allowed for the service VM's cell with the
 * manager's cargo feature hw-screen), which prints it as "VM256| ..." like any VM's console line.
 *
 * Linked into the manager (vm_manager.elf, Rust: manager/sel4/mgr) with --wrap=microkit_dbg_putc, so
 * the manager's code is unchanged apart from that feature:
 *   - every character the manager prints still goes to the seL4 debug console (COM2 = the BMC's SOL when
 *     GRUB passes debug_port=0x2f8); the verdict lines also go to the framebuffer (fb/fbcon.c, 64x24):
 *     the guest's UCTL|TEST / UCTL|TIME / UCTL|FAIL, the VMs' UNO_DISK|TEST, the manager's MGR|TEST,
 *     MGR|FAIL, MGR|PANIC (without the "VMn| " and kernel time prefixes);
 *   - the header shows bare metal or NESTED-VIRT (CPUID.1:ECX[31]), the stand, a large
 *     "M1 RUNNING" / "M1 PASS" / "M1 FAIL", the counts, the time since the manager started, and
 *     the RESULT lines on rows of their own (they never scroll away);
 *   - when the stand is over (M1HW_RESULTS RESULT lines, or the service VM's "/tmp after the engine"
 *     line, or a manager panic) the verdict stays on the screen for M1HW_AUTORESET_S seconds with a
 *     countdown, then the machine is reset (0xCF9, then the keyboard controller, as ctl_hw.c). The
 *     manager waits inside the print of that line: nothing else runs on the stand after its verdict.
 * "M1 PASS": M1HW_RESULTS RESULT lines that all say PASS, and no TEST or FAIL line failed.
 * The kernel's own messages (faults) never pass through here: serial only.
 */
#include <stdint.h>
#include <stddef.h>
#include <microkit.h>
#include "fbcon.h"

#ifndef M1HW_FB_VADDR
#error "M1HW_FB_VADDR: where manager/sys/meta.py --hw-fb maps the framebuffer in the manager"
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
/* RESULT lines of a complete run: svm and engine (stand 64 without CELLALL) */
#ifndef M1HW_RESULTS
#define M1HW_RESULTS 2
#endif
/* the manager's I/O port ids (manager/sys/meta.py --hw-reset; 0 and 1 are PCI configuration and the RTC) */
#define M1HW_IOPORT_CF9 2
#define M1HW_IOPORT_KBD 3

/* libmicrokit's */
void __real_microkit_dbg_putc(int c);
/* MgrConfig of manager/sel4/mgr/src/cfg.rs, written by manager/sys/meta.py: word 23 the timer channel */
extern volatile uint64_t MGR_CONFIG[];
#define MGR_MAGIC 0x313052474d4f4e55ull /* "UNOMGR01" */
#define CFG_TIMER_CH 23

#define SDDF_TIMER_GET_TIME 0

static struct fbcon con;
static int started, screen; /* screen_init done; the console is set up */
static int nested;          /* CPUID: under a hypervisor (a rehearsal), not hardware */
static char line[512];
static unsigned len;
static unsigned n_pass, n_fail, n_result;
static int failed, finished;
static uint64_t t0;
/* the VMM start line stays the last of R5's wakes: frozen once R5's summary is out (the FORK64 child's start after it
 * is a different measure: it waits for its source) */
static int vstart_frozen;
/* docs/TSC_BARE_METAL.md (hw5): TSC ticks of the manager's prints on COM2 and on the screen (parsing and drawing), read
 * by the manager's "vmm wake" line (src/dbg.rs vstart, mgr_hw_console_tsc) */
static uint64_t com2_tsc, screen_tsc;

/* ROW_WAKE: R5's "UCTL|TIME r5 wake:" (three rows) and "UCTL|TIME r5 meta:" (two), pinned like the RESULT lines: the
 * numbers of the comparison with Firecracker (docs/X1_G1_HW.md p. 1, 2) stay on the screen to the end */
enum { ROW_TITLE = 0, ROW_BIG = 1, ROW_STATUS = 3, ROW_RESULT = 4, ROW_WAKE = 4 + M1HW_RESULTS, ROW_WAKE_N = 3,
       ROW_META = ROW_WAKE + ROW_WAKE_N, ROW_META_N = 2, ROW_PARTS = ROW_META + ROW_META_N, ROW_PARTS_N = 4,
       ROW_REST = ROW_PARTS + ROW_PARTS_N, ROW_REST_N = 2, ROW_TSC = ROW_REST + ROW_REST_N, ROW_TSC_N = 1,
       ROW_CPU = ROW_TSC + ROW_TSC_N, ROW_CPU_N = 1, ROW_VSTART = ROW_CPU + ROW_CPU_N, ROW_VSTART_N = 2,
       ROW_TOP = ROW_VSTART + ROW_VSTART_N + 1 };

static void cpuid(uint32_t leaf, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d)
{
    __asm__ volatile("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(0));
}

static int timer_ok(void)
{
    return MGR_CONFIG[0] == MGR_MAGIC && MGR_CONFIG[CFG_TIMER_CH] < 62;
}

/* The timer driver's time. The manager may be in the middle of anything when it prints: its message
 * registers in the IPC buffer are kept as they were. */
static uint64_t now_ns(void)
{
    if (!timer_ok()) {
        return 0;
    }
    seL4_Word mr[4];
    for (int i = 0; i < 4; i++) {
        mr[i] = seL4_GetMR(i);
    }
    microkit_ppcall((microkit_channel)MGR_CONFIG[CFG_TIMER_CH], microkit_msginfo_new(SDDF_TIMER_GET_TIME, 0));
    uint64_t t = seL4_GetMR(0);
    for (int i = 0; i < 4; i++) {
        seL4_SetMR(i, mr[i]);
    }
    return t;
}

static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return (uint64_t)hi << 32 | lo;
}

/* Only after the verdict, when nothing else has to run: the manager spins on the timer (or, without
 * it, on the TSC at no more than 4 GHz: never shorter than asked). */
static void sleep_ns(uint64_t ns)
{
    if (!timer_ok()) {
        uint64_t end = rdtsc() + ns * 4;
        while (rdtsc() < end) {
        }
        return;
    }
    uint64_t deadline = now_ns() + ns;
    while (now_ns() < deadline) {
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

/* the screen's geometry line for COM2 (screen_init builds it: printed at the end of the manager's first line, whose first character started the screen) */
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

#ifndef M1HW_AUTORESET_FAIL_S
#define M1HW_AUTORESET_FAIL_S M1HW_AUTORESET_S
#endif

static int verdict_pass(void)
{
    return !failed && n_result >= M1HW_RESULTS;
}

static void verdict(void)
{
    if (!screen) {
        return;
    }
    if (!finished) {
        fbcon_big_at(&con, ROW_BIG, 0, "M1 RUNNING", FBCON_BRIGHT, 1);
    } else if (verdict_pass()) {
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
    t0 = now_ns();
    void *base;
    uint32_t width, height, pitch;
    const char *how = fb_geometry(&base, &width, &height, &pitch);
    /* a cell is 16x32 pixels (64 columns on 1024x768; the BMC's 512x384 screenshot reads them back); double on a sharp
     * laptop screen */
    uint32_t scale = width >= 2048 ? 4 : 2;
    int bad = fbcon_init(&con, base, width, height, pitch, scale);
    {
        char *p = put_s(announce, "MGR|HW: screen ");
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
    for (int i = 0; i < M1HW_RESULTS; i++) {
        fbcon_write_at(&con, ROW_RESULT + i, 0, "RESULT ...", FBCON_DIM, 1);
    }
    fbcon_write_at(&con, ROW_WAKE, 0, "r5 wake ...", FBCON_DIM, 1);
    fbcon_write_at(&con, ROW_META, 0, "r5 meta ...", FBCON_DIM, 1);
    fbcon_set_top(&con, ROW_TOP);
    verdict();
    status("the service VM is starting");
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

static int ends(const char *s, const char *suffix)
{
    unsigned n = 0, k = 0;
    while (s[n]) {
        n++;
    }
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

static const char *find(const char *s, const char *needle)
{
    for (; *s; s++) {
        if (starts(s, needle)) {
            return s;
        }
    }
    return NULL;
}

/* "(emulator)" in the guest's TIME and INFO lines is this machine */
static void screen_text(const char *s)
{
    while (*s) {
        if (starts(s, "(emulator)")) {
            fbcon_puts(&con, nested ? "(nested KVM)" : "(hardware)");
            s += 10;
            continue;
        }
        fbcon_putc(&con, *s++);
    }
}

static void screen_line(const char *s, enum fbcon_attr attr)
{
    if (!screen) {
        return;
    }
    fbcon_set_attr(&con, attr);
    screen_text(s);
    fbcon_putc(&con, '\n');
    fbcon_set_attr(&con, FBCON_NORMAL);
}

/* `s` on `rows` fixed rows from `row` on, wrapped at the screen's width, "(emulator)" said as in screen_text */
static void pin_line(uint32_t row, uint32_t rows, const char *s, enum fbcon_attr attr)
{
    if (!screen) {
        return;
    }
    static char buf[sizeof(line) + 16]; /* static: this runs inside the manager's print, on its small stack */
    unsigned n = 0;
    while (*s && n < sizeof(buf) - 16) {
        if (starts(s, "(emulator)")) {
            const char *w = nested ? "(nested KVM)" : "(hardware)";
            while (*w) {
                buf[n++] = *w++;
            }
            s += 10;
            continue;
        }
        buf[n++] = *s++;
    }
    buf[n] = 0;
    unsigned at = 0;
    for (uint32_t r = 0; r < rows; r++) {
        static char part[128];
        unsigned k = 0;
        while (k < con.cols && k < sizeof(part) - 1 && at < n) {
            part[k++] = buf[at++];
        }
        part[k] = 0;
        fbcon_write_at(&con, row + r, 0, part, attr, 1);
    }
}

static void hold_and_reset(void);

/* A TEST line: PASS, SKIP (not counted) or anything else (FAIL) */
static void test_line(const char *s)
{
    if (ends(s, ": PASS")) {
        n_pass++;
        screen_line(s, FBCON_NORMAL);
    } else if (find(s, ": SKIP")) {
        screen_line(s, FBCON_DIM);
    } else {
        n_fail++;
        failed = 1;
        screen_line(s, FBCON_BAD);
    }
}

static void end_of_line(void)
{
    line[len] = 0;
    if (announce[0]) {
        puts_real(announce);
        announce[0] = 0;
    }
    const char *s;
    int end = 0;
    /* the manager's TSC calibration (selftest.rs): the cells' VMMs take this rate instead of measuring their own
     * (docs/TSC_FROM_MANAGER.md); bare metal 23.11: 2.16 s from RESUME to the VMM's plug, as long as libvmm's own
     * measurement on a CPU without CPUID leaf 0x15 (E5-1650 v3) */
    if (starts(line, "MGR|INFO: TSC ") && !starts(line, "MGR|INFO: TSC tolerance")) {
        pin_line(ROW_TSC, ROW_TSC_N, line + 9, FBCON_BRIGHT);
    } else if (starts(line, "MGR|WARN: no TSC rate")) {
        pin_line(ROW_TSC, ROW_TSC_N, line + 9, FBCON_BAD);
    } else if (starts(line, "MGR|INFO: CPU core clock")) {
        /* docs/TSC_BARE_METAL.md: seL4 leaves the core at the firmware's P-state; libvmm's busy loop scales with it */
        pin_line(ROW_CPU, ROW_CPU_N, line + 9, FBCON_BRIGHT);
    } else if (starts(line, "MGR|TIME vmm wake") && !vstart_frozen) {
        /* the last RESTOREd VMM's wake as the manager saw it (src/dbg.rs vstart): from the RESTORE command its first call,
         * its first RAM request, RESTORED and RUN; the manager's own time meanwhile (COM2, screen), the service VM's
         * calls. Its start line ("vmm start": RAM, timer calls) goes to COM2 only: hw5 had it, 0 timer calls */
        pin_line(ROW_VSTART, ROW_VSTART_N, line + 9, FBCON_BRIGHT);
    }
    if ((s = find(line, "UCTL|")) != NULL) {
        s += 5;
        if (starts(s, "TEST ")) {
            test_line(s);
        } else if (starts(s, "RESULT ")) {
            int pass = find(s, ": PASS") != NULL;
            if (!pass) {
                failed = 1;
            }
            if (screen && n_result < M1HW_RESULTS) {
                fbcon_write_at(&con, ROW_RESULT + n_result, 0, s, pass ? FBCON_GOOD : FBCON_BAD, 1);
            }
            n_result++;
            screen_line(s, pass ? FBCON_GOOD : FBCON_BAD);
            end = n_result >= M1HW_RESULTS;
        } else if (starts(s, "BENCH = ")) {
            /* the per-client bench's image (M1S_BENCH, docs/BENCH_PER_CLIENT.md): its summary lines, each in the next
             * row of the wake's rows (the bench image runs no R5), so every number stays on the screen to the end */
            static uint32_t bench_row;
            if (bench_row < ROW_TSC - ROW_WAKE) {
                pin_line(ROW_WAKE + bench_row++, 1, s + 8, FBCON_BRIGHT);
            }
            screen_line(s, FBCON_DIM);
        } else if (starts(s, "BENCH ")) {
            screen_line(s, FBCON_DIM);
        } else if (starts(s, "TIME ")) {
            /* "r5 wake:" in its rows; the breakdown ("r5 wake parts:", "r5 wake restore:", M1S_WAKE_TRACE) in rows of
             * its own below "r5 meta", so it neither overwrites the first reply's p50/p90/max nor scrolls away
             * (bare metal 23.11: SOL gave no COM2, the 2.2 s after RESUME could not be taken apart) */
            if (starts(s, "TIME r5 wake parts:")) {
                pin_line(ROW_PARTS, ROW_PARTS_N, s + 5, FBCON_BRIGHT);
            } else if (starts(s, "TIME r5 wake restore:")) {
                pin_line(ROW_REST, ROW_REST_N, s + 5, FBCON_BRIGHT);
                vstart_frozen = 1;
            } else if (starts(s, "TIME r5 wake:")) {
                pin_line(ROW_WAKE, ROW_WAKE_N, s + 5, FBCON_BRIGHT);
            } else if (starts(s, "TIME r5 meta:")) {
                pin_line(ROW_META, ROW_META_N, s + 5, FBCON_BRIGHT);
            }
            screen_line(s, FBCON_DIM);
        } else if (starts(s, "FAIL")) {
            failed = 1;
            n_fail++;
            screen_line(s, FBCON_BAD);
        } else if (M1HW_RESULTS == 2 && starts(s, "INFO: /tmp after the engine")) {
            /* svm_init's line after the engine's checks: the end even if the engine printed no RESULT; only when
             * nothing runs after the engine (no CELLALL, FORK64 or node stand: they print RESULT lines of their own) */
            end = 1;
        } else {
            return;
        }
    } else if ((s = find(line, "UNO_DISK|TEST ")) != NULL) {
        test_line(s);
    } else if (starts(line, "MGR|TEST ")) {
        test_line(line);
    } else if (starts(line, "MGR|FAIL") || starts(line, "MGR|PANIC")) {
        failed = 1;
        n_fail++;
        screen_line(line, FBCON_BAD);
        /* the panic handler faults right after this line */
        end = starts(line, "MGR|PANIC");
    } else {
        return;
    }
    verdict();
    status(NULL);
    if (end) {
        hold_and_reset();
    }
}

void mgr_hw_console_tsc(uint64_t *com2, uint64_t *scr)
{
    *com2 = com2_tsc;
    *scr = screen_tsc;
}

void __wrap_microkit_dbg_putc(int c)
{
    uint64_t t = rdtsc();
    __real_microkit_dbg_putc(c);
    uint64_t t1 = rdtsc();
    com2_tsc += t1 - t;
    if (!started) {
        /* the manager's first character: the timer driver (priority 254) has started before it (200) */
        started = 1;
        screen_init();
    }
    if (finished) {
        return;
    }
    if (c == '\n') {
        end_of_line(); /* hold_and_reset() never comes back: its time is not counted */
        len = 0;
    } else if (c != '\r' && len < sizeof(line) - 1) {
        line[len++] = (char)c; /* a longer line is cut on the screen, never on the serial console */
    }
    screen_tsc += rdtsc() - t1;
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
    puts_real(verdict_pass() ? "MGR|HW: verdict on the screen: M1 PASS\n" : "MGR|HW: verdict on the screen: M1 FAIL\n");
    /* M1HW_AUTORESET_FAIL_S (default M1HW_AUTORESET_S): the delay after a FAIL. 0 for a machine nobody sees (the bench
     * image on a server without a BMC): a FAIL stays like a hang until the boot loader's watchdog resets the machine, so
     * a reset before the watchdog's timeout says PASS. */
    const uint64_t reset_s = verdict_pass() ? M1HW_AUTORESET_S : M1HW_AUTORESET_FAIL_S;
    if (reset_s == 0) {
        status("no autoreset: reset through the BMC");
        puts_real("MGR|HW: no autoreset, the manager stops here\n");
        for (;;) {
            seL4_Yield();
        }
    }
    char buf[24];
    *put_u(buf, reset_s) = 0;
    puts_real("MGR|HW: the machine resets itself in ");
    puts_real(buf);
    puts_real(" s\n");
    for (uint64_t left = reset_s; left > 0; left--) {
        char msg[32];
        char *p = put_s(msg, "RESET IN ");
        p = put_u(p, left);
        p = put_s(p, " s");
        *p = 0;
        status(msg);
        sleep_ns(1000000000ull);
    }
    status("RESET NOW");
    puts_real("MGR|HW: reset (0xCF9)\n");
    reset_machine();
    status("RESET FAILED: reset through the BMC");
    puts_real("MGR|HW: RESET FAILED\n");
    for (;;) {
        seL4_Yield();
    }
}
