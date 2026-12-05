/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm I1: the identity arguments of a clone (docs/CLONE_IDENTITY.md §6, docs/UNO_CTL.md §5.5) — pure
 * functions shared by the VMM (d1/devices.c, s1/client_vmm.c), the guest agent (d1/guest/uno-agent.c) and the
 * CBMC harness (formal/cbmc/harness_identity_args.c, which proves the rules below on all inputs). Nothing here
 * depends on anything but <stdint.h> / <stdbool.h> / <stddef.h>: it compiles in the VMM, in a static Linux
 * binary and under CBMC alike.
 *
 * Status 21.10.2026: written without a stand; checked with gcc -fsyntax-only and CBMC only (CLONE_IDENTITY §9).
 * 19.11.2026: UXI2 (bit 4, IPv4; uno_ipv4_args_ok, uno_identity_args2_ok) for FORK in cells (§6.4) — gcc only so far;
 * its CBMC properties are in the same harness (6, 7), not run yet (no CBMC on the dev machine).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RESTORE.identity_mask (UNO_CTL §5.5) = proto.rs IDENTITY_* */
#define UNO_IDENTITY_MAC 0x1u
#define UNO_IDENTITY_MACHINE_ID 0x2u
#define UNO_IDENTITY_DHCP 0x4u
#define UNO_IDENTITY_SSH_HOST_KEYS 0x8u
#define UNO_IDENTITY_MASK_KNOWN 0xFu
/* UXI2 only (CLONE_IDENTITY §6.4, FORK in seL4 cells): bit 4, a static IPv4 address for the guest's interface. Not
 * a RESTORE bit (UNO_CTL §5.5 knows 0..3): the cell VMM asks for it after a FORK, with the address the FORK gave. */
#define UNO_IDENTITY_IPV4 0x10u
#define UNO_IDENTITY_MASK_KNOWN2 0x1Fu

/* IDENTITY_DONE.code (UNO_CTL §5.8) = proto.rs IDENTITY_DONE_* */
#define UNO_IDENTITY_DONE_APPLIED 0u
#define UNO_IDENTITY_DONE_NO_AGENT 1u
#define UNO_IDENTITY_DONE_UNSUPPORTED 2u

/* The guest agent's exit frame for a UXI1 request (CLONE_IDENTITY §6.2): kind */
#define UNO_UXID_KIND_DONE 0
#define UNO_UXID_KIND_UNSUPPORTED 4

/* How the agent's session ended, as the VMM saw it */
enum uno_agent_result {
    UNO_AGENT_EXIT = 0,   /* an exit frame arrived: agent_kind / agent_code are its contents */
    UNO_AGENT_CLOSED = 1, /* the connection closed without an exit frame (an agent that does not know UXI1) */
    UNO_AGENT_SILENT = 2, /* refused, no answer in time, aborted: no agent was reached */
};

static inline bool uno_mac_is_zero(const uint8_t mac[6])
{
    uint8_t acc = 0;
    for (int i = 0; i < 6; i++) {
        acc |= mac[i];
    }
    return acc == 0;
}

/* bit 0 of the first byte clear: not a group address */
static inline bool uno_mac_is_unicast(const uint8_t mac[6])
{
    return (mac[0] & 1u) == 0;
}

/* UNO_CTL §5.5, RESTORE with FRESH_IDENTITY: identity_mask is not 0 and has bits 0..3 only; bit 0 (MAC) is set
 * exactly when guest_mac is not zero; a non-zero guest_mac is unicast. The same rule is applied by the manager
 * (proto.rs), by the VMM before it talks to the agent, and by the agent before it touches anything. */
static inline bool uno_identity_args_ok(uint32_t mask, const uint8_t mac[6])
{
    if (mask == 0 || (mask & ~UNO_IDENTITY_MASK_KNOWN) != 0) {
        return false;
    }
    bool have_mac = !uno_mac_is_zero(mac);
    if (((mask & UNO_IDENTITY_MAC) != 0) != have_mac) {
        return false;
    }
    return !have_mac || uno_mac_is_unicast(mac);
}

static inline uint32_t uno_ip4_word(const uint8_t ip4[4])
{
    return (uint32_t)ip4[0] << 24 | (uint32_t)ip4[1] << 16 | (uint32_t)ip4[2] << 8 | ip4[3];
}

/* UXI2's IPv4 fields (CLONE_IDENTITY §6.4): with bit 4 an address a host may have — prefix 1..32; not 0.0.0.0/8,
 * not loopback 127/8, not multicast or reserved (224 and up); for prefix <= 30 its host part neither all zeros
 * (the network) nor all ones (the broadcast) — and without bit 4 all zeros (ip4 0.0.0.0, prefix 0). */
static inline bool uno_ipv4_args_ok(bool want, const uint8_t ip4[4], uint8_t prefix)
{
    uint32_t a = uno_ip4_word(ip4);
    if (!want) {
        return a == 0 && prefix == 0;
    }
    if (prefix < 1 || prefix > 32) {
        return false;
    }
    if (ip4[0] == 0 || ip4[0] == 127 || ip4[0] >= 224) {
        return false;
    }
    if (prefix <= 30) {
        uint32_t host = 0xFFFFFFFFu >> prefix;
        if ((a & host) == 0 || (a & host) == host) {
            return false;
        }
    }
    return true;
}

/* UXI2 (CLONE_IDENTITY §6.4): the rule of uno_identity_args_ok() for bits 0..3 (bit 0 <=> a non-zero, unicast MAC),
 * bit 4 allowed too and set exactly when the IPv4 fields carry an address (uno_ipv4_args_ok); no bit above 4. A UXI1
 * request still goes through uno_identity_args_ok() alone: bit 4 has no place in it. */
static inline bool uno_identity_args2_ok(uint32_t mask, const uint8_t mac[6], const uint8_t ip4[4], uint8_t prefix)
{
    if (mask == 0 || (mask & ~UNO_IDENTITY_MASK_KNOWN2) != 0) {
        return false;
    }
    if (!uno_ipv4_args_ok((mask & UNO_IDENTITY_IPV4) != 0, ip4, prefix)) {
        return false;
    }
    uint32_t low = mask & UNO_IDENTITY_MASK_KNOWN;
    if (low == 0) {
        /* IPv4 alone: no MAC either */
        return uno_mac_is_zero(mac);
    }
    return uno_identity_args_ok(low, mac);
}

static inline int uno_hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* "xx:xx:xx:xx:xx:xx" (hex digits of either case) at the start of `s`: 17 characters consumed and `mac` filled,
 * or 0 and `mac` untouched. Never reads past the first NUL. */
static inline size_t uno_parse_mac(const char *s, uint8_t mac[6])
{
    uint8_t out[6];
    for (int i = 0; i < 6; i++) {
        int hi = uno_hex_digit(s[3 * i]);
        if (hi < 0) {
            return 0;
        }
        int lo = uno_hex_digit(s[3 * i + 1]);
        if (lo < 0) {
            return 0;
        }
        if (i < 5 && s[3 * i + 2] != ':') {
            return 0;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    for (int i = 0; i < 6; i++) {
        mac[i] = out[i];
    }
    return 17;
}

/* `out` gets "xx:xx:xx:xx:xx:xx" in lower case and a NUL: 18 bytes */
static inline void uno_format_mac(char out[18], const uint8_t mac[6])
{
    static const char d[] = "0123456789abcdef";
    for (int i = 0; i < 6; i++) {
        out[3 * i] = d[mac[i] >> 4];
        out[3 * i + 1] = d[mac[i] & 15];
        out[3 * i + 2] = i < 5 ? ':' : 0;
    }
}

/* An unsigned hex number of 1..8 digits, optionally after "0x" / "0X", at the start of `s`: characters consumed
 * (digits and prefix), or 0 when there is no digit or more than 8. "0x" with no digit after it is the number 0
 * (1 character; the caller then sees the 'x'). Never reads past the first NUL. */
static inline size_t uno_parse_hex32(const char *s, uint32_t *v)
{
    size_t n = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X') && uno_hex_digit(s[2]) >= 0) {
        n = 2;
    }
    uint32_t acc = 0;
    int digits = 0;
    while (digits < 9 && uno_hex_digit(s[n]) >= 0) {
        acc = acc << 4 | (uint32_t)uno_hex_digit(s[n]);
        n++;
        digits++;
    }
    if (digits == 0 || digits > 8) {
        return 0;
    }
    *v = acc;
    return n;
}

/* The outcome of an identity change (CLONE_IDENTITY §6.1 item 4) as IDENTITY_DONE wants it (UNO_CTL §5.8):
 *   mask         what RESTORE asked for (valid per uno_identity_args_ok);
 *   vmm_applied  bits the VMM applied itself (UNO_IDENTITY_MAC when the device's MAC was changed on restore);
 *   result       how the agent's session ended; for UNO_AGENT_EXIT, agent_kind / agent_code are the exit frame
 *                (kind 0: code = the bits the agent applied).
 * Returns the code, writes `*applied` (always a subset of mask). The protocol's invariant (proto.rs, STATS and
 * IDENTITY_DONE validation): code == APPLIED exactly when applied == mask — so a request the VMM alone could
 * satisfy (mask = MAC only) is APPLIED even when no agent answered; NO_AGENT is for a silent agent with work
 * left, UNSUPPORTED for an agent that answered (or closed the connection) but did not do everything. */
static inline uint16_t uno_identity_outcome(uint32_t mask, uint32_t vmm_applied, enum uno_agent_result result,
                                            int32_t agent_kind, int32_t agent_code, uint32_t *applied)
{
    uint32_t a = vmm_applied & mask;
    if (result == UNO_AGENT_EXIT && agent_kind == UNO_UXID_KIND_DONE && agent_code > 0) {
        a |= (uint32_t)agent_code & mask; /* a negative code is garbage: nothing applied */
    }
    *applied = a;
    if (a == mask) {
        return UNO_IDENTITY_DONE_APPLIED;
    }
    return result == UNO_AGENT_SILENT ? UNO_IDENTITY_DONE_NO_AGENT : UNO_IDENTITY_DONE_UNSUPPORTED;
}
