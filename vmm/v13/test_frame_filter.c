/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host test of v13/frame_filter.c (make v13-filter-test: gcc on the build host, no VMM). Prints one
 * line per case and "V13 FILTER: PASS" or "V13 FILTER: FAIL n".
 */
#include <stdio.h>
#include <string.h>
#include "frame_filter.h"

static const uint8_t GUEST_MAC[6] = { 0x02, 0x00, 0x0a, 0x00, 0x00, 0x02 };
static const uint8_t GOLDEN_MAC[6] = { 0x02, 0x00, 0x0a, 0x00, 0x00, 0x01 };
static const uint8_t ANY_MAC[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
static const uint8_t GUEST_IP[4] = { 10, 0, 0, 2 };
static const uint8_t GOLDEN_IP[4] = { 10, 0, 0, 1 };
static const uint8_t MMDS_IP[4] = { 169, 254, 169, 254 };
static const uint8_t GW_IP[4] = { 10, 0, 0, 254 };
static const uint8_t ZERO4[4];
static const uint8_t ZERO6[6];

static int failed, cases;

static size_t eth(uint8_t *b, const uint8_t *src, uint16_t type)
{
    memset(b, 0xff, 6);
    memcpy(b + 6, src, 6);
    b[12] = type >> 8;
    b[13] = type & 0xff;
    return 14;
}

static size_t arp(uint8_t *b, const uint8_t *smac, const uint8_t *sip, const uint8_t *tip)
{
    size_t n = eth(b, smac, 0x0806);
    static const uint8_t hdr[8] = { 0, 1, 0x08, 0x00, 6, 4, 0, 1 };
    memcpy(b + n, hdr, 8);
    memcpy(b + n + 8, smac, 6);
    memcpy(b + n + 14, sip, 4);
    memset(b + n + 18, 0, 6);
    memcpy(b + n + 24, tip, 4);
    return n + 28;
}

static size_t ip4(uint8_t *b, const uint8_t *smac, const uint8_t *sip, const uint8_t *dip)
{
    size_t n = eth(b, smac, 0x0800);
    memset(b + n, 0, 20);
    b[n] = 0x45;
    b[n + 9] = 17; /* UDP */
    memcpy(b + n + 12, sip, 4);
    memcpy(b + n + 16, dip, 4);
    return n + 20 + 8;
}

static void expect(const char *name, struct frame_filter *f, const uint8_t *frame, size_t len, enum frame_filter_drop want)
{
    enum frame_filter_drop got = frame_filter_check(f, frame, len);
    cases++;
    if (got != want) {
        failed++;
    }
    printf("  %-58s %s (%d, want %d)\n", name, got == want ? "ok" : "FAIL", got, want);
}

int main(void)
{
    uint8_t b[128];
    struct frame_filter f;
    memset(&f, 0, sizeof(f));

    printf("unarmed (CREATE with zero addresses):\n");
    frame_filter_set(&f, ZERO6, ZERO4);
    expect("ARP from golden passes", &f, b, arp(b, GOLDEN_MAC, GOLDEN_IP, MMDS_IP), FF_PASS);
    expect("IPv4 golden -> MMDS passes", &f, b, ip4(b, GOLDEN_MAC, GOLDEN_IP, MMDS_IP), FF_PASS);
    expect("IPv4 golden -> gateway refused (question 1: no gateway)", &f, b, ip4(b, GOLDEN_MAC, GOLDEN_IP, GW_IP), FF_NOT_MMDS);
    expect("IPv4 golden -> elsewhere refused", &f, b, ip4(b, GOLDEN_MAC, GOLDEN_IP, GUEST_IP), FF_NOT_MMDS);
    expect("IPv6 refused", &f, b, eth(b, GOLDEN_MAC, 0x86dd) + 40, FF_ETHERTYPE);
    expect("short frame refused", &f, b, 10, FF_SHORT);

    printf("half armed (MAC only):\n");
    frame_filter_set(&f, GUEST_MAC, ZERO4);
    expect("IPv4 from guest MAC -> MMDS passes", &f, b, ip4(b, GUEST_MAC, GOLDEN_IP, MMDS_IP), FF_PASS);
    expect("IPv4 from guest MAC -> elsewhere refused (IPv4 half not armed)", &f, b, ip4(b, GUEST_MAC, GUEST_IP, GW_IP), FF_NOT_MMDS);
    expect("IPv4 from another MAC refused", &f, b, ip4(b, GOLDEN_MAC, GUEST_IP, MMDS_IP), FF_SRC_MAC);
    expect("ARP with another sender MAC refused", &f, b, arp(b, ANY_MAC, GUEST_IP, GW_IP), FF_SRC_MAC);

    printf("armed (SET_GUEST_ADDR):\n");
    frame_filter_set(&f, GUEST_MAC, GUEST_IP);
    expect("IPv4 guest -> anywhere passes", &f, b, ip4(b, GUEST_MAC, GUEST_IP, GW_IP), FF_PASS);
    expect("IPv4 guest -> MMDS passes", &f, b, ip4(b, GUEST_MAC, GUEST_IP, MMDS_IP), FF_PASS);
    expect("ARP about the guest passes", &f, b, arp(b, GUEST_MAC, GUEST_IP, GW_IP), FF_PASS);
    expect("ARP probe (sender 0.0.0.0) passes", &f, b, arp(b, GUEST_MAC, ZERO4, GUEST_IP), FF_PASS);
    expect("IPv4 with golden source refused", &f, b, ip4(b, GUEST_MAC, GOLDEN_IP, MMDS_IP), FF_SRC_IP4);
    expect("IPv4 from golden MAC refused", &f, b, ip4(b, GOLDEN_MAC, GUEST_IP, GW_IP), FF_SRC_MAC);
    expect("ARP with golden sender IP refused", &f, b, arp(b, GUEST_MAC, GOLDEN_IP, GW_IP), FF_SRC_IP4);
    expect("ARP with golden sender MAC refused", &f, b, arp(b, GOLDEN_MAC, GUEST_IP, GW_IP), FF_SRC_MAC);
    expect("truncated ARP refused", &f, b, (arp(b, GUEST_MAC, GUEST_IP, GW_IP), 14 + 20), FF_SHORT);
    expect("non-Ethernet ARP refused", &f, b, (arp(b, GUEST_MAC, GUEST_IP, GW_IP), b[15] = 6, 42), FF_ETHERTYPE);

    printf("disarmed again (SET_GUEST_ADDR with zeros):\n");
    frame_filter_set(&f, ZERO6, ZERO4);
    expect("IPv4 anywhere -> gateway refused", &f, b, ip4(b, GUEST_MAC, GUEST_IP, GW_IP), FF_NOT_MMDS);
    expect("IPv4 -> MMDS passes", &f, b, ip4(b, GUEST_MAC, GUEST_IP, MMDS_IP), FF_PASS);

    printf("counters: passed %llu dropped %llu\n", (unsigned long long)f.passed, (unsigned long long)f.dropped);
    if (f.passed + f.dropped != (uint64_t)cases) {
        failed++;
    }
    printf("V13 FILTER: %s%s\n", failed ? "FAIL " : "PASS", failed ? "" : "");
    if (failed) {
        printf("%d of %d cases failed\n", failed, cases);
    }
    return failed != 0;
}
