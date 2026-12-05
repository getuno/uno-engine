#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm B3: what the guests saw, checked after a run of the B3 stand (make b3-check / b3-time).

The guests' agent (manager/sys/b3agent.c) prints "B3G[mN] ..." lines through the guest's printk,
which reach the console in their own time, so the step file does not follow them; this script reads
the whole console log instead.
  checks (default), mode 0 = the guest with the load, 1 = the stubborn one, 2 = the one without the
  virtio-mem driver:
  - mode 0: the load ran ("LOAD ok passes=N") and never found a wrong word ("LOAD FAIL"); the new
    memory was used and read back ("USE ... ok"), at least half of it from the plugged memory;
    MemTotal grew by at least --min-grow MiB above the lowest it was seen at and came back to it
    (the agent may start after the first growth: the lowest is the boot RAM once it shrinks back);
    back at that lowest MemTotal after all the cycles, MemFree is at most --max-drift MiB below where it
    was the first time (the agent's last MEMDRIFT line; a guest kernel that does not give back the memmap
    of removed memory loses 2 MiB per 128 MiB, 12 MiB per 512 <-> 1280 MiB cycle);
  - mode 1: the agent took the memory and kept it ("HOLD ... written ok"), some of it plugged;
  - mode 2: booted without the driver and MemTotal never changed;
  - no B3G line says FAIL.
  --big BOOT_MIB (make b3-big, gap 4.3): only the guest of mode 0, created with BOOT_MIB of boot RAM: as above,
    and its agent saw all of it ("BOOTRAM ... : ok": System RAM of /proc/iomem and MemTotal against the boot RAM,
    the part above 3 GiB at 4 GiB) and, with RAM from 4 GiB, wrote it and read it back ("BOOTRAM ... from the
    Normal zone ...: ok": at least half of what the Normal zone, that RAM, had free was used);
  --timings, mode 3: MemTotal grew by at least --min-grow MiB less one Linux memory block (128 MiB: the
    agent may sample while the last one goes online) above the lowest it was seen at (the agent may
    start after the first growth); the VMM's times are listed.
Usage: console_check.py <console.log> [--timings | --big BOOT_MIB] [--min-grow MiB]; prints a verdict line first,
exit status 0 = PASS.
"""
import argparse
import re

ap = argparse.ArgumentParser()
ap.add_argument("log")
ap.add_argument("--timings", action="store_true")
ap.add_argument("--min-grow", type=int, default=1024)
ap.add_argument("--max-drift", type=int, default=16)
ap.add_argument("--big", type=int, default=0, help="boot MiB of the one guest (mode 0) of make b3-big")
a = ap.parse_args()
text = open(a.log, "rb").read().decode("utf-8", "replace")


def up(mode):
    m = re.search(r"B3G\[m%d\] agent up: MemTotal (\d+) MiB[^\n]*virtio-mem driver (\w+)" % mode, text)
    return (int(m.group(1)), m.group(2)) if m else (None, None)


def totals(mode):
    return [int(x) for x in re.findall(r"B3G\[m%d\] MEMTOTAL (\d+) MiB" % mode, text)]


fails = re.findall(r"B3G\[m\d\][^\n]*FAIL[^\n]*", text)
vmm = re.findall(r"B3 MEM (\d+) MiB plugged = requested: guest RAM (\d+) MiB, (\d+) us after", text)
problems = []
notes = []
if a.timings:
    t0, drv = up(3)
    tt = totals(3)
    if t0 is None or drv != "yes":
        problems.append("mode 3: agent not up or no driver (%s, %s)" % (t0, drv))
    elif not tt or max(tt) - min([t0] + tt) < a.min_grow - 128:
        problems.append("mode 3: MemTotal grew by %s MiB, expected >= %d" % (
            max(tt) - min([t0] + tt) if tt else 0, a.min_grow - 128))
    else:
        notes.append("mode 3: MemTotal %d MiB when the agent started, between %d and %d MiB" % (
            t0, min([t0] + tt), max(tt)))
else:
    t0, drv = up(0)
    tt = totals(0)
    loads = [int(x) for x in re.findall(r"B3G\[m0\] LOAD ok passes=(\d+)", text)]
    uses = re.findall(r"B3G\[m0\] USE (\d+) MiB [^\n]*?, (\d+) MiB of it from the plugged memory[^\n]*: ok in (\d+) ms",
                      text)
    uses = [u for u in uses if int(u[1]) * 2 >= int(u[0]) > 0]
    if t0 is None or drv != "yes":
        problems.append("mode 0: agent not up or no driver (%s, %s)" % (t0, drv))
    else:
        lo, hi = min([t0] + tt), max([t0] + tt)
        if hi - lo < a.min_grow:
            problems.append("mode 0: MemTotal grew by %d MiB, expected >= %d" % (hi - lo, a.min_grow))
        backs = sum(1 for i in range(1, len(tt)) if tt[i] == lo and tt[i - 1] > lo)
        if lo not in tt:
            problems.append("mode 0: MemTotal never came back down to %d MiB" % lo)
        notes.append("mode 0: MemTotal %d MiB when the agent started, between %d and %d MiB, %d changes seen, back down "
                     "to %d MiB %d times" % (t0, lo, hi, len(tt), lo, backs + (1 if tt and tt[0] == lo else 0)))
    drifts = re.findall(r"B3G\[m0\] MEMDRIFT at MemTotal (\d+) MiB[^:\n]*:([^\n]*)", text)
    vdrifts = re.findall(r"B3G\[m0\] VMDRIFT at MemTotal \d+ MiB[^:\n]*:([^\n]*)", text)
    if not drifts:
        problems.append("mode 0: no MEMDRIFT line (MemTotal never back at its lowest twice)")
    else:
        m = re.search(r"MemFree ([+-]\d+)", drifts[-1][1])
        free = int(m.group(1)) if m else 0
        if free < -a.max_drift:
            problems.append("mode 0: MemFree %d MiB after %d returns to %s MiB MemTotal (more than %d MiB lost)"
                            % (free, len(drifts), drifts[-1][0], a.max_drift))
        notes.append("MemFree back at %s MiB MemTotal: %+d MiB after %d returns (vmstat:%s)"
                     % (drifts[-1][0], free, len(drifts), vdrifts[-1].strip() and " " + vdrifts[-1].strip()
                        if vdrifts else " -"))
    if not loads:
        problems.append("mode 0: the load never reported")
    else:
        notes.append("load: %d passes of 64 MiB written and checked" % max(loads))
    if not uses:
        problems.append("mode 0: the new memory was never used and read back (half of it from the plugged memory)")
    else:
        notes.append("new memory used and read back: %s" % ", ".join("%s MiB (%s plugged)" % (u[0], u[1]) for u in uses))
    if a.big:
        boot = re.search(r"B3G\[m0\] BOOTRAM System RAM (\d+) MiB \((\d+) MiB from 4 GiB\) of (\d+) MiB[^\n]*"
                         r"MemTotal (\d+) MiB: (\w+)", text)
        if not boot or boot.group(5) != "ok" or int(boot.group(3)) != a.big:
            problems.append("mode 0: the boot RAM check %s (expected %d MiB)" % (boot.group(0) if boot else "missing", a.big))
        else:
            notes.append("boot RAM: System RAM %s MiB (%s MiB from 4 GiB) of %s MiB, MemTotal %s MiB" % boot.groups()[:4])
        wrote = re.search(r"B3G\[m0\] BOOTRAM (\d+) MiB written and read back, (\d+) MiB of it from the Normal zone"
                          r"[^\n]*: (\w+)(?: in (\d+)(?:\r?\n(?:VM0\| )?(\d*))? ms)?", text)  # the console may break the line
        if boot and int(boot.group(2)) > 0:
            if not wrote or wrote.group(3) != "ok":
                problems.append("mode 0: the RAM from 4 GiB was not written and read back (%s)"
                                % (wrote.group(0) if wrote else "no line"))
            else:
                notes.append("RAM from 4 GiB: %s MiB written and read back (%s MiB from the Normal zone) in %s ms"
                             % (wrote.group(1), wrote.group(2), (wrote.group(4) or "?") + (wrote.group(5) or "")))
    hold = re.search(r"B3G\[m1\] HOLD (\d+) MiB of MemTotal (\d+) MiB kept for good, (\d+) MiB of it from the plugged "
                     r"memory \(written ok", text)
    n0, ndrv = up(2)
    if a.big:
        pass  # one guest, mode 0
    elif not hold or int(hold.group(3)) == 0:
        problems.append("mode 1: the stubborn agent did not take its memory")
    else:
        notes.append("stubborn: %s of %s MiB kept, %s MiB of it plugged" % hold.groups())
    if a.big:
        pass
    elif n0 is None or ndrv != "no" or totals(2):
        problems.append("mode 2: agent %s, driver %s, MemTotal changes %s" % (n0, ndrv, totals(2)))
    else:
        notes.append("no driver: MemTotal %d MiB throughout" % n0)
if fails:
    problems.append("%d B3G lines say FAIL" % len(fails))
# Call Traces: only the guest kernel's "page allocation failure" of the virtio-mem worker (a guest that
# will not give memory back; scripts/m1/run.py --allow-virtio-mem-alloc-warn) is allowed
traces = [m.start() for m in re.finditer(r"Call Trace", text)]
allowed = [t for t in traces if "page allocation failure" in text[max(0, t - 600):t]
           and "virtio_mem_run_wq" in text[max(0, t - 600):t]]
if len(allowed) < len(traces):
    problems.append("%d Call Trace(s) other than virtio-mem's page allocation failure" % (len(traces) - len(allowed)))
if allowed:
    notes.append("%d virtio-mem 'page allocation failure' warning(s) in the guest (a guest that keeps its memory)"
                 % len(allowed))
ok = not problems
print("B3 CONSOLE %s: %s; the VMM saw the requested size reached %d times (QEMU TCG, not hardware)" % (
    "PASS" if ok else "FAIL", "; ".join(notes), len(vmm)))
for p in problems:
    print("  problem:", p)
for f in fails[:10]:
    print("  fail line:", f)
if a.timings:
    for plugged, ram, us in vmm:
        print("  VMM: %s MiB plugged (guest RAM %s MiB) %.1f ms after the command" % (plugged, ram, int(us) / 1000))
raise SystemExit(0 if ok else 1)
