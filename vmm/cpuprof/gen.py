#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm: CPU profiles of the guest (docs/SNAPSHOT_CPU_PROFILE.md) from text to C.

A profile is everything the guest's virtual CPU reports about itself: the CPUID leaves and the
"identity" MSRs (platform ID, microcode revision, MISC_ENABLE ...). It is named and versioned
(`intel-bdw-v1`): the name ends in -v<version>, a profile file never changes once a snapshot may
exist - a change is a new version next to the old one. The VMM answers every CPUID of the guest from
the profile (cpuprof/cpu_profile.c); the host is only checked to have every feature the profile
promises ("the host covers the profile"), at the start of a VM and before a snapshot is restored.

Profile file (cpuprof/profiles/<name>.profile; '#' starts a comment):
  name        <name>-v<N>        e.g. intel-bdw-v1
  version     <N>
  host_vendor GenuineIntel | AuthenticAMD    the hosts it is for (CPUID 0 of the host must say so)
  brand       <text>             CPUID 0x80000002-4 (at most 47 characters)
  xcr0        <mask>             XSAVE features of the guest (= the seL4 kernel's XSAVE feature set)
  xsave_size  <bytes>            standard-format XSAVE area for xcr0 (CPUID 0xD.0 EBX = ECX)
  xsave <component> <offset> <size>      one line per bit of xcr0 (standard format, not compacted)
  cpuid <leaf> <subleaf> <eax> <ebx> <ecx> <edx>
  msr <index> <value> ro|wi      ro: a write is #GP; wi: a write is accepted and ignored
A leaf that is not listed reads as zeros (subleaf 0 for leaves without subleaves). Filled by the VMM,
not by the profile (and so must be 0 in it): leaf 1 EBX[31:16] (APIC ID, logical processors), leaf 1
ECX bit 27 (OSXSAVE = the guest's CR4), leaf 1 EDX bit 28 (HTT, several VCPUs), leaf 4 EAX[31:14]
(cores sharing), leaves 0xB (topology), 0x15 and 0x16 (TSC frequency), 0x80000002-4 (from brand);
leaf 0x80000001 EDX bit 11 (SYSCALL) reads 0 outside 64-bit mode.

The profile hash is the 64-bit hash of scripts/s1/s1fmt.py (= s1_hash() of the VMM) over the binary
profile (struct cpu_profile of cpuprof/cpu_profile.h); the VMM recomputes it at start and refuses to run
if it differs from the one generated here. The snapshot header carries name, version and hash.

Usage: gen.py [--out cpu_profiles_gen.c] [--list] [profile files ...]   (default: cpuprof/profiles/*)
"""
import argparse
import glob
import os
import re
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "s1"))
import s1fmt  # noqa: E402

MAX_XSAVE, MAX_LEAVES, MAX_MSRS = 8, 48, 8
HASH_SEED = 0x43505531  # 'CPU1'
VENDORS = {"GenuineIntel": 1, "AuthenticAMD": 2}
MSR_FLAGS = {"ro": 1, "wi": 2}
DYNAMIC_LEAVES = {0xB, 0x15, 0x16, 0x80000002, 0x80000003, 0x80000004}
# struct cpu_profile (cpu_profile.h), little-endian, no padding (every field naturally aligned)
LAYOUT = struct.Struct("<32sIIQIIII" + "IIII" * MAX_XSAVE + "6I" * MAX_LEAVES + "IIQ" * MAX_MSRS)
assert LAYOUT.size == 1472
HERE = os.path.dirname(os.path.abspath(__file__))


class Bad(Exception):
    pass


def parse(path):
    p = dict(xsave=[], leaves={}, msrs={}, file=os.path.basename(path))
    for n, raw in enumerate(open(path), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, rest = line.partition(" ")
        rest = rest.strip()
        try:
            if key in ("name", "host_vendor"):
                p[key] = rest
            elif key == "brand":
                p[key] = rest
            elif key in ("version", "xcr0", "xsave_size"):
                p[key] = int(rest, 0)
            elif key == "xsave":
                c, o, s = (int(x, 0) for x in rest.split())
                p["xsave"].append((c, o, s))
            elif key == "cpuid":
                v = [int(x, 0) for x in rest.split()]
                if len(v) != 6:
                    raise ValueError("6 numbers")
                if (v[0], v[1]) in p["leaves"]:
                    raise Bad("%s:%d: leaf 0x%x.%d twice" % (path, n, v[0], v[1]))
                p["leaves"][(v[0], v[1])] = tuple(v[2:])
            elif key == "msr":
                i, val, acc = rest.split()
                if int(i, 0) in p["msrs"] or acc not in MSR_FLAGS:
                    raise ValueError("msr twice or access not ro/wi")
                p["msrs"][int(i, 0)] = (int(val, 0), MSR_FLAGS[acc])
            else:
                raise ValueError("unknown key %r" % key)
        except (ValueError, KeyError) as e:
            raise Bad("%s:%d: %s" % (path, n, e))
    check(p, path)
    return p


def check(p, path):
    def bad(msg):
        raise Bad("%s: %s" % (path, msg))
    for k in ("name", "version", "host_vendor", "brand", "xcr0", "xsave_size"):
        if k not in p:
            bad("no %s" % k)
    m = re.fullmatch(r"[a-z][a-z0-9]*(-[a-z0-9]+)*-v(\d+)", p["name"])
    if not m or int(m.group(2)) != p["version"] or len(p["name"]) > 31:
        bad("name %r: <family>-v<version> (version %d), at most 31 characters" % (p["name"], p["version"]))
    if os.path.basename(path) != p["name"] + ".profile":
        bad("file name must be %s.profile" % p["name"])
    if p["host_vendor"] not in VENDORS:
        bad("host_vendor %r" % p["host_vendor"])
    if len(p["brand"]) > 47:
        bad("brand longer than 47 characters")
    L = p["leaves"]
    for (leaf, sub) in L:
        if leaf in DYNAMIC_LEAVES:
            bad("leaf 0x%x is filled by the VMM, not by the profile" % leaf)
    if (0, 0) not in L or L[(0, 0)][0] < 0xD:
        bad("leaf 0 missing or max basic leaf < 0xd")
    if (0x80000000, 0) not in L or L[(0x80000000, 0)][0] < 0x80000004:
        bad("leaf 0x80000000 missing or max extended leaf < 0x80000004 (brand string)")
    l1 = L.get((1, 0))
    if not l1:
        bad("no leaf 1")
    if l1[1] >> 16 or l1[2] & (1 << 27) or l1[3] & (1 << 28):
        bad("leaf 1: EBX[31:16], ECX bit 27 (OSXSAVE) and EDX bit 28 (HTT) are the VMM's, must be 0")
    for (leaf, sub), v in L.items():
        if leaf == 4 and v[0] >> 14:
            bad("leaf 4.%d EAX[31:14] (cores / threads sharing) is the VMM's, must be 0" % sub)
    # XSAVE: xcr0, the components, leaf 0xD, leaf 1 ECX.XSAVE
    x = p["xcr0"]
    comps = {c: (o, s) for c, o, s in p["xsave"]}
    if len(comps) != len(p["xsave"]) or set(comps) != {b for b in range(64) if x >> b & 1}:
        bad("one xsave line per bit of xcr0 0x%x" % x)
    if x & 3 != 3 or comps[0] != (0, 160) or comps[1] != (160, 256):
        bad("xcr0 needs x87 and SSE at their standard places (0 0 160, 1 160 256)")
    end = max([576] + [o + s for c, (o, s) in comps.items() if c >= 2])
    if p["xsave_size"] != end:
        bad("xsave_size %d, the components end at %d" % (p["xsave_size"], end))
    d0 = L.get((0xD, 0))
    if not d0 or d0[0] != x & 0xffffffff or d0[3] != x >> 32 or d0[1] != end or d0[2] != end:
        bad("leaf 0xD.0 must be xcr0 low, xsave_size, xsave_size, xcr0 high")
    for c, (o, s) in comps.items():
        if c >= 2 and L.get((0xD, c), (0, 0))[:2] != (s, o):
            bad("leaf 0xD.%d must say size %d, offset %d" % (c, s, o))
    if not l1[2] & (1 << 26):
        bad("leaf 1 ECX: XSAVE (bit 26) must be set")
    if len(L) + 3 > MAX_LEAVES or len(p["msrs"]) > MAX_MSRS or len(comps) > MAX_XSAVE:
        bad("too many leaves / MSRs / xsave components")


def leaves_with_brand(p):
    L = dict(p["leaves"])
    b = p["brand"].encode().ljust(48, b"\0")
    for i in range(3):
        L[(0x80000002 + i, 0)] = struct.unpack_from("<4I", b, 16 * i)
    return sorted(L.items())


def binary(p):
    """struct cpu_profile, as the VMM has it in memory."""
    leaves = leaves_with_brand(p)
    xs = sorted(p["xsave"])
    msrs = sorted(p["msrs"].items())
    vals = [p["name"].encode(), p["version"], VENDORS[p["host_vendor"]], p["xcr0"], p["xsave_size"],
            len(xs), len(leaves), len(msrs)]
    for i in range(MAX_XSAVE):
        vals += list(xs[i]) + [0] if i < len(xs) else [0, 0, 0, 0]
    for i in range(MAX_LEAVES):
        vals += [leaves[i][0][0], leaves[i][0][1]] + list(leaves[i][1]) if i < len(leaves) else [0] * 6
    for i in range(MAX_MSRS):
        vals += [msrs[i][0], msrs[i][1][1], msrs[i][1][0]] if i < len(msrs) else [0, 0, 0]
    return LAYOUT.pack(*vals)


def profile_hash(p):
    return s1fmt.s1_hash(binary(p), HASH_SEED)


def load(paths=None):
    paths = paths or sorted(glob.glob(os.path.join(HERE, "profiles", "*.profile")))
    ps = [parse(f) for f in paths]
    names = [p["name"] for p in ps]
    if len(set(names)) != len(names):
        raise Bad("profile names not unique")
    return ps


def c_source(ps):
    out = ["/* Generated by cpuprof/gen.py from %s: do not edit. */" % ", ".join("cpuprof/profiles/" + p["file"] for p in ps),
           '#include "cpu_profile.h"', "",
           "const struct cpu_profile cpu_profiles[] = {"]
    for p in ps:
        leaves = leaves_with_brand(p)
        xs = sorted(p["xsave"])
        msrs = sorted(p["msrs"].items())
        out.append("    {")
        out.append('        .name = "%s", .version = %d, .host_vendor = %d, .xcr0 = 0x%xull, .xsave_size = %d,'
                   % (p["name"], p["version"], VENDORS[p["host_vendor"]], p["xcr0"], p["xsave_size"]))
        out.append("        .num_xsave = %d, .num_leaves = %d, .num_msrs = %d," % (len(xs), len(leaves), len(msrs)))
        out.append("        .xsave = { %s }," % ", ".join("{ %d, %d, %d, 0 }" % c for c in xs))
        out.append("        .leaves = {")
        for (leaf, sub), v in leaves:
            out.append("            { 0x%08x, %d, 0x%08x, 0x%08x, 0x%08x, 0x%08x }," % ((leaf, sub) + tuple(v)))
        out.append("        },")
        out.append("        .msrs = { %s }," % ", ".join("{ 0x%x, %d, 0x%xull }" % (i, f, v) for i, (v, f) in msrs))
        out.append("    },")
    out.append("};")
    out.append("const uint64_t cpu_profile_hashes[] = { %s };" % ", ".join("0x%016xull" % profile_hash(p) for p in ps))
    out.append("const unsigned cpu_profiles_num = %d;" % len(ps))
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args()
    try:
        ps = load(a.files)
    except Bad as e:
        print("cpuprof: %s" % e, file=sys.stderr)
        return 1
    if a.out:
        src = c_source(ps)
        if not os.path.exists(a.out) or open(a.out).read() != src:
            with open(a.out, "w") as f:
                f.write(src)
    if a.list or not a.out:
        for p in ps:
            print("%-16s v%d  host %-12s  hash %016x  xcr0 0x%x  xsave %d  %d leaves  %d MSRs"
                  % (p["name"], p["version"], p["host_vendor"], profile_hash(p), p["xcr0"], p["xsave_size"],
                     len(p["leaves"]) + 3, len(p["msrs"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
