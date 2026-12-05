/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * CBMC harness for d1/identity_args.h — the pure part of the clone-identity C code (docs/CLONE_IDENTITY.md §6,
 * docs/VERIFICATION_MAP.md §4 (b)3). The header is included directly: it has no dependencies, so what is verified
 * is the current source. Five properties, each on all inputs within the bounds stated:
 *   1. MAC round trip: uno_format_mac then uno_parse_mac gives back any 6 bytes, consuming 17 characters.
 *   2. MAC grammar: on any 17-character string (NUL at [17]) uno_parse_mac succeeds exactly when the string is
 *      xx:xx:xx:xx:xx:xx with hex digits of either case (spec_mac(), written independently from the wording of
 *      s1/client_vmm.c's R command and UNO_CTL §5.5); on failure the output bytes are untouched; on success the
 *      bytes are the spec's; no read past the NUL (the string is a malloc'd object of exactly 18 bytes).
 *   3. Argument rule: uno_identity_args_ok() equals the UNO_CTL §5.5 sentence on identity_mask / guest_mac for
 *      every mask and MAC.
 *   4. Outcome: uno_identity_outcome() respects proto.rs's validation of IDENTITY_DONE / STATS — code <= 2,
 *      applied is a subset of mask, code == APPLIED exactly when applied == mask — plus: a silent agent never
 *      yields UNSUPPORTED, an agent that closed or answered never yields NO_AGENT, the VMM's own bits are never
 *      lost, a DONE exit frame's bits (within the mask) are counted, a negative code counts as nothing.
 *   5. Hex: uno_parse_hex32() reads back what a formatter wrote (1..8 digits, with and without 0x) consuming
 *      exactly those characters, refuses an empty / non-hex start and a 9th digit, reads a bare "0x" as 0.
 *   6. UXI2 rule (19.11, CLONE_IDENTITY §6.4): uno_identity_args2_ok() equals spec_args2_ok() — the sentence of
 *      §6.4 on mask / MAC / IPv4 / prefix, written bit by bit — for every mask, MAC, address and prefix; on masks
 *      without bit 4 and empty IPv4 fields it agrees with uno_identity_args_ok() (UXI2 changes nothing for UXI1).
 *   7. Outcome for UXI2 masks (bits 0..4): property 4's invariants with mask up to 0x1F.
 *
 * -DID_EXPECT_FAIL adds three assertions that must fail (REACH): the APPLIED outcome, a valid MAC string and a
 * valid UXI2 request with bit 4 are reachable — the harness is not vacuous.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <assert.h>
#include "../../d1/identity_args.h"

uint8_t nondet_uint8_t(void);
uint32_t nondet_uint32_t(void);
int32_t nondet_int32_t(void);
char nondet_char(void);
unsigned nondet_unsigned(void);
bool nondet_bool(void);

/* ---- independent specifications ---- */

static int spec_hex(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + c - 'a';
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + c - 'A';
    }
    return -1;
}

/* s[0..16]: "hh:hh:hh:hh:hh:hh"; writes the bytes when true */
static bool spec_mac(const char *s, uint8_t out[6])
{
    for (int i = 0; i < 6; i++) {
        int hi = spec_hex(s[3 * i]);
        int lo = spec_hex(s[3 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        if (i < 5 && s[3 * i + 2] != ':') {
            return false;
        }
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    return true;
}

/* UNO_CTL §5.5: identity_mask != 0; bits 4+ clear; bit 0 set <=> guest_mac non-zero; non-zero guest_mac unicast */
static bool spec_args_ok(uint32_t mask, const uint8_t mac[6])
{
    bool nonzero = mac[0] || mac[1] || mac[2] || mac[3] || mac[4] || mac[5];
    if (mask == 0) {
        return false;
    }
    if (mask > 0xF) {
        return false;
    }
    if ((mask & 1) && !nonzero) {
        return false;
    }
    if (!(mask & 1) && nonzero) {
        return false;
    }
    if (nonzero && (mac[0] & 1)) {
        return false;
    }
    return true;
}

/* CLONE_IDENTITY §6.4: an IPv4 host address — prefix 1..32; first octet not 0, not 127, below 224; with prefix
 * <= 30 the address modulo 2^(32 - prefix) (its host part) neither 0 nor 2^(32 - prefix) - 1 */
static bool spec_ip_ok(const uint8_t ip[4], uint8_t prefix)
{
    if (prefix == 0 || prefix > 32) {
        return false;
    }
    if (ip[0] == 0 || ip[0] == 127 || ip[0] >= 224) {
        return false;
    }
    if (prefix > 30) {
        return true;
    }
    /* no loop (the harness runs at --unwind 20): the host part through a 64-bit mask, the address as a sum */
    uint64_t word = ip[0] * 16777216ull + ip[1] * 65536ull + ip[2] * 256ull + ip[3];
    uint64_t host_mask = (1ull << (32 - prefix)) - 1;
    uint64_t host = word % (host_mask + 1);
    return host != 0 && host != host_mask;
}

/* §6.4: mask != 0; bits 5+ clear; bit 0 <=> MAC non-zero, a non-zero MAC unicast; bit 4 <=> IPv4 fields given:
 * with it a host address and its prefix (spec_ip_ok), without it address 0.0.0.0 and prefix 0 */
static bool spec_args2_ok(uint32_t mask, const uint8_t mac[6], const uint8_t ip[4], uint8_t prefix)
{
    bool mac_nonzero = mac[0] || mac[1] || mac[2] || mac[3] || mac[4] || mac[5];
    bool ip_nonzero = ip[0] || ip[1] || ip[2] || ip[3];
    if (mask == 0 || mask > 0x1F) {
        return false;
    }
    if (((mask & 1) != 0) != mac_nonzero) {
        return false;
    }
    if (mac_nonzero && (mac[0] & 1)) {
        return false;
    }
    if (mask & 0x10) {
        return spec_ip_ok(ip, prefix);
    }
    return !ip_nonzero && prefix == 0;
}

int main(void)
{
    /* ---- 1. round trip ---- */
    {
        uint8_t mac[6], back[6];
        for (int i = 0; i < 6; i++) {
            mac[i] = nondet_uint8_t();
        }
        char str[18];
        uno_format_mac(str, mac);
        assert(str[17] == 0);
        assert(uno_parse_mac(str, back) == 17);
        for (int i = 0; i < 6; i++) {
            assert(back[i] == mac[i]);
        }
    }

    /* ---- 2. grammar, no overrun ---- */
    {
        char *s = malloc(18);
        __CPROVER_assume(s != NULL);
        for (int i = 0; i < 17; i++) {
            s[i] = nondet_char();
        }
        s[17] = 0;
        uint8_t got[6] = { 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5 }, want[6];
        bool ok = spec_mac(s, want);
        size_t n = uno_parse_mac(s, got);
        assert(n == 0 || n == 17);
        assert((n == 17) == ok);
        for (int i = 0; i < 6; i++) {
            assert(ok ? got[i] == want[i] : got[i] == 0xA5);
        }
#ifdef ID_EXPECT_FAIL
        assert(n != 17 && "REACH: a valid MAC string exists");
#endif
        free(s);
    }

    /* ---- 3. argument rule ---- */
    {
        uint32_t mask = nondet_uint32_t();
        uint8_t mac[6];
        for (int i = 0; i < 6; i++) {
            mac[i] = nondet_uint8_t();
        }
        assert(uno_identity_args_ok(mask, mac) == spec_args_ok(mask, mac));
    }

    /* ---- 4. outcome ---- */
    {
        uint32_t mask = nondet_uint32_t();
        __CPROVER_assume(mask != 0 && mask <= UNO_IDENTITY_MASK_KNOWN); /* a mask RESTORE accepted */
        uint32_t vmm = nondet_uint32_t();
        unsigned r = nondet_unsigned();
        __CPROVER_assume(r <= UNO_AGENT_SILENT);
        enum uno_agent_result result = (enum uno_agent_result)r;
        int32_t kind = nondet_int32_t(), code = nondet_int32_t();
        uint32_t applied = 0xFFFFFFFFu;
        uint16_t c = uno_identity_outcome(mask, vmm, result, kind, code, &applied);
        /* proto.rs: IDENTITY_DONE / STATS validation */
        assert(c <= UNO_IDENTITY_DONE_UNSUPPORTED);
        assert((applied & ~mask) == 0);
        assert((c == UNO_IDENTITY_DONE_APPLIED) == (applied == mask));
        /* CLONE_IDENTITY §6.1 item 4 */
        assert(result != UNO_AGENT_SILENT || c != UNO_IDENTITY_DONE_UNSUPPORTED);
        assert(result == UNO_AGENT_SILENT || c != UNO_IDENTITY_DONE_NO_AGENT);
        assert((applied & vmm & mask) == (vmm & mask)); /* the VMM's own bits are never lost */
        if (result == UNO_AGENT_EXIT && kind == UNO_UXID_KIND_DONE && code > 0) {
            uint32_t bits = (uint32_t)code;
            assert((applied & bits & mask) == (bits & mask)); /* the agent's bits count */
            assert(applied == ((vmm | bits) & mask));
        } else {
            assert(applied == (vmm & mask)); /* nothing from an agent that did not say DONE (or said garbage) */
        }
#ifdef ID_EXPECT_FAIL
        assert(c != UNO_IDENTITY_DONE_APPLIED && "REACH: the APPLIED outcome exists");
#endif
    }

    /* ---- 5. hex ---- */
    {
        uint32_t v = nondet_uint32_t();
        bool prefix = nondet_bool();
        bool upper = nondet_bool();
        char buf[12];
        size_t len = 0;
        if (prefix) {
            buf[len++] = '0';
            buf[len++] = upper ? 'X' : 'x';
        }
        /* the shortest representation: 1..8 digits, no leading zeros except for 0 itself */
        int digits = 1;
        for (uint32_t t = v; t >= 16; t >>= 4) {
            digits++;
        }
        for (int i = digits - 1; i >= 0; i--) {
            unsigned d = (v >> (4 * i)) & 15;
            buf[len++] = d < 10 ? (char)('0' + d) : (char)((upper ? 'A' : 'a') + d - 10);
        }
        buf[len] = nondet_char();
        __CPROVER_assume(spec_hex(buf[len]) < 0); /* whatever follows is not a digit */
        buf[len + 1] = 0;
        uint32_t got = 0;
        assert(uno_parse_hex32(buf, &got) == len);
        assert(got == v);
        /* refusals */
        char bad[3] = { nondet_char(), nondet_char(), 0 };
        __CPROVER_assume(spec_hex(bad[0]) < 0);
        uint32_t unchanged = 0x12345678;
        assert(uno_parse_hex32(bad, &unchanged) == 0);
        assert(unchanged == 0x12345678);
        char nine[12] = "123456789";
        assert(uno_parse_hex32(nine, &unchanged) == 0);
        assert(unchanged == 0x12345678);
        /* "0x" with nothing after it is the number 0, one character (the caller sees the 'x') */
        char pfx[4] = { '0', 'x', nondet_char(), 0 };
        __CPROVER_assume(spec_hex(pfx[2]) < 0);
        assert(uno_parse_hex32(pfx, &unchanged) == 1);
        assert(unchanged == 0);
    }

    /* ---- 6. UXI2 rule ---- */
    {
        uint32_t mask = nondet_uint32_t();
        uint8_t mac[6], ip[4];
        for (int i = 0; i < 6; i++) {
            mac[i] = nondet_uint8_t();
        }
        for (int i = 0; i < 4; i++) {
            ip[i] = nondet_uint8_t();
        }
        uint8_t prefix = nondet_uint8_t();
        bool ok = uno_identity_args2_ok(mask, mac, ip, prefix);
        assert(ok == spec_args2_ok(mask, mac, ip, prefix));
        if (!(mask & UNO_IDENTITY_IPV4) && !ip[0] && !ip[1] && !ip[2] && !ip[3] && prefix == 0 && mask != 0) {
            assert(ok == uno_identity_args_ok(mask, mac)); /* UXI1's rule unchanged */
        }
#ifdef ID_EXPECT_FAIL
        assert(!(ok && (mask & UNO_IDENTITY_IPV4) && (mask & UNO_IDENTITY_MAC)) && "REACH: a valid UXI2 with MAC + IPv4");
#endif
    }

    /* ---- 7. outcome on UXI2 masks ---- */
    {
        uint32_t mask = nondet_uint32_t();
        __CPROVER_assume(mask != 0 && mask <= UNO_IDENTITY_MASK_KNOWN2);
        uint32_t vmm = nondet_uint32_t();
        unsigned r = nondet_unsigned();
        __CPROVER_assume(r <= UNO_AGENT_SILENT);
        enum uno_agent_result result = (enum uno_agent_result)r;
        int32_t kind = nondet_int32_t(), code = nondet_int32_t();
        uint32_t applied = 0xFFFFFFFFu;
        uint16_t c = uno_identity_outcome(mask, vmm, result, kind, code, &applied);
        assert(c <= UNO_IDENTITY_DONE_UNSUPPORTED);
        assert((applied & ~mask) == 0);
        assert((c == UNO_IDENTITY_DONE_APPLIED) == (applied == mask));
        assert(result != UNO_AGENT_SILENT || c != UNO_IDENTITY_DONE_UNSUPPORTED);
        assert(result == UNO_AGENT_SILENT || c != UNO_IDENTITY_DONE_NO_AGENT);
        assert((applied & vmm & mask) == (vmm & mask));
    }
    return 0;
}
