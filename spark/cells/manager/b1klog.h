/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Uno Spark, hardware batch 1: the kernel's own boot log on the screen (questions 1 and 5).
 *
 * A release kernel prints nothing, a debug kernel prints to a serial port nobody can read on the test
 * server. The debug-log kernel (cells/patches/debug/sel4-debug-0001-boot-log-window.patch, built by
 * cells/scripts/make-dbglog-kernel.sh; never a product kernel) also keeps its output in a window of
 * physical RAM that GRUB hides from it (cutmem): { u64 magic "UNOKLOG1"; u64 length; text }. This PD
 * maps the window read-only (cells/system/gen_system.py klog=) and turns it into report pages:
 *   - the lines that answer the batch's questions (timer mode and ratio, APIC, DMAR/IOMMU/RMRR);
 *   - then the rest of the log, as far as the pages go.
 * The facts are also parsed into numbers for the data block (k_* fields). */
#pragma once
#include "b1.h"

uintptr_t klog_base = 1; /* Microkit setvar_vaddr */
#define KLOG_MAGIC 0x31474f4c4b4f4e55ull
#define KLOG_MAX 262144   /* = the kernel's early buffer: a server with many CPUs and buses prints a lot */
static char kl[KLOG_MAX + 1];
#define KL_DMA_SHOWN 3  /* fault lines copied to page K1 (2 rows each); the first 2 also go to the data block */
#ifndef KL_DMA_LINE
#define KL_DMA_LINE "IOMMU: DMA "
#endif
static unsigned kl_n;

static bool kl_has(const char *line, unsigned n, const char *needle)
{
    for (unsigned i = 0; i < n; i++) {
        unsigned j = 0;
        while (needle[j] && i + j < n && line[i + j] == needle[j]) j++;
        if (!needle[j]) return true;
    }
    return false;
}
/* The number after the first `needle` in the whole log; `found` says whether there was one. */
static uint64_t kl_num(const char *needle, bool *found)
{
    *found = false;
    for (unsigned i = 0; i < kl_n; i++) {
        unsigned j = 0;
        while (needle[j] && i + j < kl_n && kl[i + j] == needle[j]) j++;
        if (needle[j]) continue;
        uint64_t v = 0;
        unsigned k = i + j;
        if (k + 1 < kl_n && kl[k] == '0' && kl[k + 1] == 'x') {
            for (k += 2; k < kl_n; k++) {
                char c = kl[k];
                int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
                if (d < 0) break;
                v = v * 16 + (unsigned)d;
            }
        } else {
            for (; k < kl_n && kl[k] >= '0' && kl[k] <= '9'; k++) v = v * 10 + (unsigned)(kl[k] - '0');
        }
        *found = true;
        return v;
    }
    return 0;
}
static unsigned kl_count(const char *needle)
{
    unsigned c = 0;
    for (unsigned i = 0; i < kl_n; i++) {
        unsigned j = 0;
        while (needle[j] && i + j < kl_n && kl[i + j] == needle[j]) j++;
        if (!needle[j]) c++;
    }
    return c;
}
/* The hexadecimal number after `needle` within kl[from..to); 0 if there is none. */
static uint64_t kl_hex_in(unsigned from, unsigned to, const char *needle, unsigned *after)
{
    for (unsigned i = from; i < to; i++) {
        unsigned j = 0;
        while (needle[j] && i + j < to && kl[i + j] == needle[j]) j++;
        if (needle[j]) continue;
        uint64_t v = 0;
        unsigned k = i + j;
        for (; k < to; k++) {
            char c = kl[k];
            int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (d < 0) break;
            v = v * 16 + (unsigned)d;
        }
        if (after) *after = k;
        return v;
    }
    if (after) *after = to;
    return 0;
}
static bool kl_key(const char *line, unsigned n)
{
    static const char *const key[] = { "TSC", "Apic Khz", "APIC: timer", "LVT_TIMER", "IOMMU", "RMRR", "DMAR", "VTD",
                                       "Boot config", "IOAPIC", "CPU(s) detected", "SKIM", 0 };
    for (int i = 0; key[i]; i++) if (kl_has(line, n, key[i])) return true;
    return false;
}
static bool kl_boring(const char *line, unsigned n)
{
    /* per-CPU and per-PCI-bus lines (one context table for each of the 256 buses): counted, not shown */
    return kl_has(line, n, "MADT_APIC") || kl_has(line, n, "MADT_x2APIC") || kl_has(line, n, "vaddr=") ||
           kl_has(line, n, "Create VTD context table") || n == 0;
}
/* One log line as report rows (64 columns each, at most 2 rows). */
static void kl_rows(const char *line, unsigned n)
{
    char row[B1_COLS + 1];
    for (unsigned at = 0, r = 0; at < n && r < 2; at += B1_COLS, r++) {
        unsigned m = n - at > B1_COLS ? B1_COLS : n - at;
        for (unsigned i = 0; i < m; i++) row[i] = line[at + i] == '\t' ? ' ' : line[at + i];
        row[m] = 0;
        b1_row(row);
    }
}
static bool kl_page_full(void) { return b1()->n_rows[b1()->n_pages - 1] >= B1_ROWS - 1; }

static void b1_klog_pages(void)
{
    const volatile uint64_t *w = (const volatile uint64_t *)klog_base;
    struct fb_str b = { .n = 0 };
    if (klog_base <= 1 || w[0] != KLOG_MAGIC) {
        b1_page("K. KERNEL BOOT LOG (questions 1, 5)");
        b1_row("no kernel log in the RAM window: this is not the debug-log");
        b1_row("kernel, or GRUB did not hide the window (cutmem).");
        b1_verdict(0, "Q1/Q5 kernel log window is empty");
        b1_set(B1_k_log_bytes, 0);
        return;
    }
    uint64_t len = w[1];
    kl_n = len > KLOG_MAX ? KLOG_MAX : (unsigned)len;
    const volatile char *t = (const volatile char *)(klog_base + 16);
    for (unsigned i = 0; i < kl_n; i++) kl[i] = t[i] == '\r' ? ' ' : t[i];
#ifdef SPARK_B1_SELFTEST_DMA
    {   /* rehearsal only (never for the server): QEMU's IOMMU has nothing to complain about, so the fault
         * lines' path to page K1 and to the k_dma_* fields is checked on two made-up run-time lines, the
         * first one starting in the middle of a user-level line */
        static const char fake[] =
            "\nCELLMGR says IOMMU: DMA write page fault from 0xd0 (bus: 0x0/dev: 0x1a/fun: 0x0) on address 0x1:7ba5a000"
            " with reason code 0x5\n"
            "IOMMU: DMA read page fault from 0xe8 (bus: 0x0/dev: 0x1d/fun: 0x0) on address 0x0:7ba60000"
            " with reason code 0x6\n";
        for (unsigned i = 0; fake[i] && kl_n < KLOG_MAX; i++) kl[kl_n++] = fake[i];
    }
#endif
    /* A debug kernel also prints what user level prints (this manager's own console) and, later, its own
     * run-time messages: DMA faults the IOMMU blocked are counted over everything, the pages show the boot
     * log only - up to and including "Booting all finished". */
    unsigned dma_faults = kl_count(KL_DMA_LINE);
    /* Who faulted: the kernel's own lines, "IOMMU: DMA write page fault from 0x<source id> (bus: ../dev: ../
     * fun: ..) on address 0x<high>:<low> with reason code 0x<n>". A run-time one is printed from the IOMMU's
     * interrupt and can start in the middle of a user-level line, so they are searched by text, not by line. */
    struct { unsigned at, n; } dma[KL_DMA_SHOWN];
    unsigned n_dma = 0;
    for (unsigned i = 0; i < kl_n && n_dma < KL_DMA_SHOWN; i++) {
        unsigned j = 0;
        while (KL_DMA_LINE[j] && i + j < kl_n && kl[i + j] == KL_DMA_LINE[j]) j++;
        if (KL_DMA_LINE[j]) continue;
        unsigned e = i;
        while (e < kl_n && kl[e] != '\n') e++;
        dma[n_dma].at = i; dma[n_dma].n = e - i; n_dma++;
        i = e;
    }
    static const char boot_end[] = "Booting all finished, dropped to user space";
    bool complete = false;
    for (unsigned i = 0; i + sizeof(boot_end) - 1 <= kl_n; i++) {
        unsigned j = 0;
        while (j < sizeof(boot_end) - 1 && kl[i + j] == boot_end[j]) j++;
        if (j == sizeof(boot_end) - 1) { kl_n = i + j; complete = true; break; }
    }
    if (!complete) b1_verdict(0, "kernel log has no end-of-boot line: truncated?");
    b1_set(B1_k_log_bytes, kl_n);
    unsigned dma_boot = kl_count(KL_DMA_LINE); /* kl_n now ends with the boot log */
    b1_set(B1_k_dma_boot_faults, dma_boot);
    for (unsigned d = 0; d < n_dma && d < 2; d++) {
        unsigned to = dma[d].at + dma[d].n, p = to;
        uint64_t src = kl_hex_in(dma[d].at, to, " from 0x", 0);
        uint64_t hi = kl_hex_in(dma[d].at, to, " on address 0x", &p), lo = kl_hex_in(p, to, ":", 0);
        b1_set(d ? B1_k_dma_f2_src : B1_k_dma_f1_src, src);
        b1_set(d ? B1_k_dma_f2_pfn : B1_k_dma_f1_pfn, (hi << 20) | (lo >> 12));
        b1_set(d ? B1_k_dma_f2_reason : B1_k_dma_f1_reason, kl_hex_in(dma[d].at, to, " reason code 0x", 0));
    }

    /* the facts */
    bool f, f2;
    uint64_t mhz = kl_num("TSC-deadline timer, TSC Mhz ", &f), khz = kl_num("Apic Khz ", &f2), ratio = 0;
    unsigned mode = f ? 1 : f2 ? 2 : 0;
    if (mode == 2) { bool g; mhz = kl_num(", TSC Mhz ", &g); ratio = kl_num(", ratio ", &g); }
    b1_set(B1_k_timer_mode, mode); b1_set(B1_k_tsc_mhz, mhz);
    if (mode == 2) { b1_set(B1_k_apic_khz, khz); b1_set(B1_k_apic_ratio, ratio); }
    unsigned enabled = kl_count("enabling... enabled"), rmrr = kl_count("registering RMRR entry");
    bool dis = kl_count("disabling IOMMU support") > 0, lv;
    uint64_t levels = kl_num("IOMMU: Using ", &lv);
    b1_set(B1_k_iommu_enabled, enabled); b1_set(B1_k_rmrr, rmrr); b1_set(B1_k_iopt_levels, lv ? levels : 0);
    b1_set(B1_k_iommus, kl_count(": enabling..."));
    b1_set(B1_k_mem_regions, kl_count("Adding physical memory region"));
    b1_set(B1_k_dma_faults, dma_faults);
    unsigned ctx_tables = kl_count("Create VTD context table");
    b1_set(B1_k_vtd_ctx_tables, ctx_tables);

    b1_page("K1. KERNEL SAYS: TIMER, APIC, VT-D (Q1, Q5)");
    b.n = 0; fs_s(&b, "timer: ");
    if (mode == 1) { fs_s(&b, "TSC-DEADLINE, TSC "); fs_u(&b, mhz); fs_s(&b, " MHz (no APIC ratio); bootinfo ");
                     fs_u(&b, b1_get(B1_tsc_mhz)); fs_s(&b, " MHz"); }
    else if (mode == 2) { fs_s(&b, "APIC ONE-SHOT, APIC "); fs_u(&b, khz); fs_s(&b, " kHz, TSC "); fs_u(&b, mhz); fs_s(&b, " MHz, ratio ");
                          fs_u(&b, ratio); fs_s(&b, "/256"); }
    else fs_s(&b, "NOT FOUND in the log");
    b1_row(b.s);
    b.n = 0; fs_s(&b, "VT-d: "); fs_u(&b, enabled); fs_s(&b, " IOMMU enabled, "); fs_u(&b, rmrr); fs_s(&b, " RMRR device(s), ");
    if (lv) { fs_u(&b, levels); fs_s(&b, " PT levels"); } else fs_s(&b, "no IOMMU in use");
    if (dis) fs_s(&b, " - DISABLED BY KERNEL");
    b1_row(b.s);
    b.n = 0; fs_s(&b, "VT-d: "); fs_u(&b, ctx_tables); fs_s(&b, " context tables (one per PCI bus), DMA faults so far ");
    fs_u(&b, dma_faults);
    b1_row(b.s);
    if (n_dma) {
        b.n = 0; fs_s(&b, "the first "); fs_u(&b, n_dma); fs_s(&b, " DMA fault line(s); "); fs_u(&b, dma_boot);
        fs_s(&b, " of all "); fs_u(&b, dma_faults); fs_s(&b, " during boot:");
        b1_row(b.s);
        for (unsigned d = 0; d < n_dma; d++) kl_rows(&kl[dma[d].at], dma[d].n);
    }
    b1_row("---- kernel lines ----");
    unsigned total = 0, more = 0;
    for (unsigned i = 0, s0 = 0; i <= kl_n; i++) {
        if (i < kl_n && kl[i] != '\n') continue;
        const char *line = &kl[s0]; unsigned n = i - s0; s0 = i + 1;
        total++;
        if (!kl_key(line, n) || kl_boring(line, n)) continue;
        if (kl_page_full()) { if (b1()->n_pages >= B1_PAGES - 4) { more++; continue; } b1_page("K1 (continued). KERNEL: TIMER, APIC, VT-D"); }
        kl_rows(line, n);
    }
    /* the rest of the log, in order */
    b1_page("K2. KERNEL BOOT LOG, the other lines");
    for (unsigned i = 0, s0 = 0; i <= kl_n; i++) {
        if (i < kl_n && kl[i] != '\n') continue;
        const char *line = &kl[s0]; unsigned n = i - s0; s0 = i + 1;
        if (kl_key(line, n) || kl_boring(line, n)) continue;
        if (kl_page_full()) { if (b1()->n_pages >= B1_PAGES) { more++; continue; } b1_page("K2 (continued). KERNEL BOOT LOG"); }
        kl_rows(line, n);
    }
    if (more) { b.n = 0; fs_s(&b, "... "); fs_u(&b, more); fs_s(&b, " more line(s) not shown"); b1_row(b.s); }
    put_s("B1 klog: "); put_u(len); put_s(" bytes, "); put_u(total); put_s(" lines, timer mode "); put_u(mode);
    put_s(" (1 = TSC-deadline, 2 = APIC one-shot), IOMMUs enabled "); put_u(enabled); put_s(", RMRR devices "); put_u(rmrr);
    put_s(dis ? ", IOMMU DISABLED BY THE KERNEL\n" : "\n");

    b.n = 0; fs_s(&b, "Q1 kernel timer: ");
    fs_s(&b, mode == 1 ? "TSC-deadline, TSC " : mode == 2 ? "APIC one-shot, TSC " : "not found");
    if (mode) { fs_u(&b, mhz); fs_s(&b, " MHz"); }
    if (mode == 2) { fs_s(&b, ", ratio "); fs_u(&b, ratio); fs_s(&b, "/256"); }
    b1_verdict(mode ? -1 : 0, b.s);
    b.n = 0; fs_s(&b, "Q5 VT-d: "); fs_u(&b, enabled); fs_s(&b, " IOMMU enabled, "); fs_u(&b, rmrr); fs_s(&b, " RMRR dev");
    if (dis) fs_s(&b, ", KERNEL DISABLED IOMMU");
    b1_verdict(dis ? 0 : -1, b.s);
}
