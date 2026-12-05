/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm D2: ACPI VM generation ID (vmgenid.h). Built into the snapshot VMMs (S2 on VT-x, S1 on SVM)
 * with -DUNO_D2_VMGENID.
 *
 * Test hooks (one at a time, scripts/d2/mutants.sh):
 *   D2_MUTANT_KEEP_GUID  a restore does nothing to the ID: old ID, no notification (a VMM without D2,
 *                        or one that forgot it) - the defect the device exists for
 *   D2_MUTANT_KEEP_GUID_NOTIFY  old ID, but the notification goes: the guest's driver sees no change
 *                        and does not reseed
 *   D2_MUTANT_NO_NOTIFY  a new ID, but the guest is not told: it learns of it only at the next
 *                        notification, i.e. its RNG goes on as in the snapshot
 *   D2_TEST_NO_ENTROPY   the CPU "has" neither RDSEED nor RDRAND: every restore must be refused
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <libvmm/guest_ram.h>
#include <libvmm/arch/x86_64/fault.h>
#include <libvmm/arch/x86_64/ioports.h>
#include "vmgenid.h"

#define PAGE_4K 0x1000ull

/* Linux boot protocol, zero page (libvmm src/arch/x86_64/linux.c) */
#define ZERO_PAGE_E820_ENTRIES_OFFSET 0x1e8
#define ZERO_PAGE_E820_TABLE_OFFSET   0x2d0
#define E820_MAX_ENTRIES_ZEROPAGE     128
#define E820_TYPE_RAM      1
#define E820_TYPE_RESERVED 2

struct d2_e820_entry {
    uint64_t addr;
    uint64_t size;
    uint32_t type;
} __attribute__((packed));

/* Behind the ID in its page (the guest never writes there: reserved, and its driver maps 16 bytes):
 * a mark and the page's own address, written at boot, so that a restore can tell a snapshot of a guest
 * with this device from one of a guest without it (whose page there is ordinary RAM in use). */
#define D2_MARK_OFF 16
#define D2_MARK_GPA_OFF 32
static const char d2_mark[16] = { 'U', 'N', 'O', '-', 'D', '2', '-', 'V', 'M', 'G', 'E', 'N', 'I', 'D', '-', '1' };

struct d2_vmgenid_stats d2_vmgenid_stats;
static uint8_t next_guid[D2_VMGENID_SIZE];
static bool next_ready;
static const char *next_source;

/* ---- entropy: RDSEED, else RDRAND (both: CF = 1 when the value is good) ---- */

static void d2_cpuid(uint32_t leaf, uint32_t sub, uint32_t r[4])
{
    __asm__ volatile("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(sub));
}

static bool has_rdseed(void)
{
    uint32_t r[4];
    d2_cpuid(0, 0, r);
    if (r[0] < 7) {
        return false;
    }
    d2_cpuid(7, 0, r);
    return r[1] & (1u << 18);
}

static bool has_rdrand(void)
{
    uint32_t r[4];
    d2_cpuid(1, 0, r);
    return r[2] & (1u << 30);
}

/* A "good" value that is all zeros or all ones is a broken generator, not luck (2^-63): AMD Zen 2
 * RDRAND gave all ones with CF = 1 after a resume, Zen 5 RDSEED zeros with CF = 1. Retried as a failure. */
static bool plausible(uint64_t v)
{
    return v != 0 && v != ~0ull;
}

static bool rdseed64(uint64_t *v)
{
    /* RDSEED may run dry for a moment under load: retry, with a pause (Intel DRNG guide) */
    for (int i = 0; i < 128; i++) {
        unsigned char ok;
        __asm__ volatile("rdseed %0; setc %1" : "=r"(*v), "=qm"(ok) : : "cc");
        if (ok && plausible(*v)) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

static bool rdrand64(uint64_t *v)
{
    for (int i = 0; i < 10; i++) {
        unsigned char ok;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(*v), "=qm"(ok) : : "cc");
        if (ok && plausible(*v)) {
            return true;
        }
    }
    return false;
}

static bool draw_guid(uint8_t out[D2_VMGENID_SIZE], const char **source)
{
#if defined(D2_TEST_NO_ENTROPY)
    (void)out;
    *source = "none (D2_TEST_NO_ENTROPY)";
    return false;
#else
    uint64_t w[2];
    bool seed = has_rdseed();
    if (seed && rdseed64(&w[0]) && rdseed64(&w[1])) {
        *source = "rdseed";
    } else if (has_rdrand() && rdrand64(&w[0]) && rdrand64(&w[1])) {
        *source = "rdrand";
    } else {
        *source = "none";
        return false;
    }
    if (w[0] == w[1]) { /* a generator stuck on one value */
        *source = "stuck";
        return false;
    }
    memcpy(out, w, D2_VMGENID_SIZE);
    memset(w, 0, sizeof(w));
    /* a random (version 4, RFC 9562) UUID: 122 random bits */
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    return true;
#endif
}

static void hex(const uint8_t *b, char *s)
{
    static const char d[] = "0123456789abcdef";
    for (int i = 0; i < D2_VMGENID_SIZE; i++) {
        s[2 * i] = d[b[i] >> 4];
        s[2 * i + 1] = d[b[i] & 0xf];
    }
    s[2 * D2_VMGENID_SIZE] = 0;
}

/* ---- the ADDR ports: read-only, the guest-physical address of the ID ---- */

static bool addr_port_access(size_t vcpu_id, uint16_t port_offset, size_t qualification, seL4_VCPUContext *vctx,
                             void *cookie)
{
    if (pio_fault_is_string_op(qualification)) {
        LOG_VMM_ERR("UNO_D2 VMGENID: string I/O on the ADDR ports is not supported\n");
        return false;
    }
    if (!pio_fault_is_read(qualification)) {
        /* the guest cannot move the ID: writes are dropped (and counted) */
        d2_vmgenid_stats.port_writes++;
        return true;
    }
    uint64_t v = port_offset < 8 ? d2_vmgenid_stats.gpa >> (8 * port_offset) : 0;
    if (port_offset == 0) {
        d2_vmgenid_stats.addr_reads++;
    }
    return pio_emulate_read(qualification, vctx, (uint32_t)v);
}

bool d2_vmgenid_init(uint64_t page_gpa)
{
    if (page_gpa & (PAGE_4K - 1)) {
        LOG_VMM_ERR("UNO_D2 VMGENID: page 0x%lx not 4 KiB aligned\n", page_gpa);
        return false;
    }
    if (!gpa_to_hva(page_gpa, PAGE_4K)) {
        LOG_VMM_ERR("UNO_D2 VMGENID: page 0x%lx is not guest RAM\n", page_gpa);
        return false;
    }
    d2_vmgenid_stats.gpa = page_gpa;
#if defined(D2_MUTANT_KEEP_GUID)
    LOG_VMM("UNO_D2 MUTANT KEEP_GUID: a restore keeps the old VM generation ID, no notification\n");
#elif defined(D2_MUTANT_KEEP_GUID_NOTIFY)
    LOG_VMM("UNO_D2 MUTANT KEEP_GUID_NOTIFY: a restore keeps the old VM generation ID, notifies anyway\n");
#elif defined(D2_MUTANT_NO_NOTIFY)
    LOG_VMM("UNO_D2 MUTANT NO_NOTIFY: a restore does not notify the guest of its new ID\n");
#elif defined(D2_TEST_NO_ENTROPY)
    LOG_VMM("UNO_D2 TEST NO_ENTROPY: RDSEED/RDRAND treated as absent\n");
#endif
    if (!fault_register_pio_exception_handler(D2_VMGENID_PIO_ADDR, D2_VMGENID_PIO_LEN, addr_port_access, NULL)) {
        LOG_VMM_ERR("UNO_D2 VMGENID: cannot register I/O ports 0x%x\n", D2_VMGENID_PIO_ADDR);
        return false;
    }
    if (!virq_register(X86_IOAPIC_IRQ_ROUTE(0, D2_VMGENID_IOAPIC_PIN), NULL, NULL)) {
        LOG_VMM_ERR("UNO_D2 VMGENID: cannot register IOAPIC pin %d\n", D2_VMGENID_IOAPIC_PIN);
        return false;
    }
    return true;
}

/* Take [gpa, gpa + 4 KiB) out of the RAM entries of the E820 map and add it as reserved. */
static bool e820_reserve(uint8_t *zero_page, uint64_t gpa)
{
    uint8_t *n = zero_page + ZERO_PAGE_E820_ENTRIES_OFFSET;
    struct d2_e820_entry *t = (struct d2_e820_entry *)(zero_page + ZERO_PAGE_E820_TABLE_OFFSET);
    uint64_t lo = gpa, hi = gpa + PAGE_4K;
    int found = 0;
    for (int i = 0, cnt = *n; i < cnt; i++) {
        uint64_t s = t[i].addr, e = t[i].addr + t[i].size;
        if (t[i].type != E820_TYPE_RAM || hi <= s || lo >= e) {
            continue;
        }
        if (lo < s || hi > e) {
            LOG_VMM_ERR("UNO_D2 VMGENID: page 0x%lx straddles E820 entry [0x%lx..0x%lx)\n", gpa, s, e);
            return false;
        }
        found++;
        if (lo == s) {
            t[i].addr = hi;
            t[i].size = e - hi;
        } else if (hi == e) {
            t[i].size = lo - s;
        } else {
            if (*n + 1 >= E820_MAX_ENTRIES_ZEROPAGE) {
                return false;
            }
            t[i].size = lo - s;
            t[*n] = (struct d2_e820_entry) { .addr = hi, .size = e - hi, .type = E820_TYPE_RAM };
            (*n)++;
        }
    }
    if (found != 1 || *n + 1 >= E820_MAX_ENTRIES_ZEROPAGE) {
        LOG_VMM_ERR("UNO_D2 VMGENID: page 0x%lx in %d RAM entries of the E820 map (%u entries)\n", gpa, found, *n);
        return false;
    }
    t[*n] = (struct d2_e820_entry) { .addr = lo, .size = PAGE_4K, .type = E820_TYPE_RESERVED };
    (*n)++;
    return true;
}

bool d2_vmgenid_boot(uint64_t zero_page_gpa)
{
    uint8_t *zp = gpa_to_hva(zero_page_gpa, PAGE_4K);
    uint8_t *page = gpa_to_hva(d2_vmgenid_stats.gpa, PAGE_4K);
    if (!zp || !page) {
        LOG_VMM_ERR("UNO_D2 VMGENID: zero page 0x%lx or ID page not in guest RAM\n", zero_page_gpa);
        return false;
    }
    if (!e820_reserve(zp, d2_vmgenid_stats.gpa)) {
        return false;
    }
    const char *src;
    if (!draw_guid(d2_vmgenid_stats.guid, &src)) {
        LOG_VMM_ERR("UNO_D2 VMGENID: no entropy for the first ID (RDSEED/RDRAND: %s)\n", src);
        return false;
    }
    d2_vmgenid_stats.source = src;
    memset(page, 0, PAGE_4K);
    memcpy(page, d2_vmgenid_stats.guid, D2_VMGENID_SIZE);
    memcpy(page + D2_MARK_OFF, d2_mark, sizeof(d2_mark));
    memcpy(page + D2_MARK_GPA_OFF, &d2_vmgenid_stats.gpa, sizeof(uint64_t));
    char h[2 * D2_VMGENID_SIZE + 1];
    hex(d2_vmgenid_stats.guid, h);
    LOG_VMM("UNO_D2 VMGENID boot guid=%s gpa=0x%lx src=%s (E820: page reserved)\n", h, d2_vmgenid_stats.gpa, src);
    return true;
}

bool d2_vmgenid_prepare(void)
{
    next_ready = draw_guid(next_guid, &next_source);
    if (next_ready && !memcmp(next_guid, d2_vmgenid_stats.guid, D2_VMGENID_SIZE)) {
        next_ready = false; /* the same ID as this VMM's last one: a stuck generator */
        next_source = "stuck";
    }
    if (!next_ready) {
        LOG_VMM_ERR("UNO_D2 VMGENID: no entropy for a new VM generation ID (RDSEED/RDRAND: %s): the restore "
                    "is refused\n", next_source);
    }
    return next_ready;
}

bool d2_vmgenid_commit(void)
{
    if (!next_ready) {
        LOG_VMM_ERR("UNO_D2 VMGENID: commit without a prepared ID\n");
        return false;
    }
    next_ready = false;
    /* the whole page, as at boot: the mark and its address behind the ID are read too (lazy restore: gpa_to_hva
     * loads every page of what it is asked for, gap 5.1 step 4) */
    uint8_t *id = gpa_to_hva(d2_vmgenid_stats.gpa, PAGE_4K);
    if (!id) {
        LOG_VMM_ERR("UNO_D2 VMGENID: ID page 0x%lx not accessible\n", d2_vmgenid_stats.gpa);
        return false;
    }
    uint64_t mark_gpa;
    memcpy(&mark_gpa, id + D2_MARK_GPA_OFF, sizeof(mark_gpa));
    if (memcmp(id + D2_MARK_OFF, d2_mark, sizeof(d2_mark)) || mark_gpa != d2_vmgenid_stats.gpa) {
        /* a snapshot of a guest that booted without this device (or with its ID elsewhere): the page is
         * the guest's own RAM, nothing is written there; the guest would not learn of a new ID either */
        LOG_VMM_ERR("UNO_D2 VMGENID: the snapshot has no VM generation ID at 0x%lx (a guest booted without "
                    "D2?): not woken\n", d2_vmgenid_stats.gpa);
        return false;
    }
    char prev[2 * D2_VMGENID_SIZE + 1], now[2 * D2_VMGENID_SIZE + 1];
    hex(id, prev);
#if !defined(D2_MUTANT_KEEP_GUID) && !defined(D2_MUTANT_KEEP_GUID_NOTIFY)
    memcpy(id, next_guid, D2_VMGENID_SIZE);
#endif
    memcpy(d2_vmgenid_stats.guid, id, D2_VMGENID_SIZE);
    memset(next_guid, 0, sizeof(next_guid));
    d2_vmgenid_stats.source = next_source;
    d2_vmgenid_stats.generations++;
    hex(id, now);
#if defined(D2_MUTANT_NO_NOTIFY) || defined(D2_MUTANT_KEEP_GUID)
    bool delivered = false;
#else
    /* edge (GED0 _CRS): assert + deassert; false if the guest has the pin masked (no GED driver yet) */
    bool delivered = virq_inject(X86_IOAPIC_IRQ_ROUTE(0, D2_VMGENID_IOAPIC_PIN));
#endif
    if (delivered) {
        d2_vmgenid_stats.notified++;
    } else {
        d2_vmgenid_stats.not_delivered++;
    }
    LOG_VMM("UNO_D2 VMGENID gen=%lu guid=%s prev=%s gpa=0x%lx notify=%s src=%s\n", d2_vmgenid_stats.generations, now,
            prev, d2_vmgenid_stats.gpa, delivered ? "delivered" : "not-delivered", next_source);
    /* not delivered (the guest has the pin masked: no GED driver): the ID is in place anyway, the guest
     * reads it at its next notification; the line above says so */
    return true;
}

void d2_vmgenid_print(void)
{
    char h[2 * D2_VMGENID_SIZE + 1];
    hex(d2_vmgenid_stats.guid, h);
    LOG_VMM("UNO_D2 VMGENID STATS guid=%s gpa=0x%lx generations=%lu notified=%lu not_delivered=%lu addr_reads=%lu "
            "port_writes=%lu\n", h, d2_vmgenid_stats.gpa, d2_vmgenid_stats.generations, d2_vmgenid_stats.notified,
            d2_vmgenid_stats.not_delivered, d2_vmgenid_stats.addr_reads, d2_vmgenid_stats.port_writes);
}
