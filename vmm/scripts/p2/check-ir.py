#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm P2: after `make p2-msix-run`, check from the console log (seL4, VMM, guest, and QEMU's trace of
the AMD IOMMU's interrupt remapping refusals) that

  1. the IOMMU refused an interrupt while the VMM had the device send a vector issued to another source
     (the HPET's IOAPIC pin) and while it sent a vector issued to nobody - at least one refusal in each
     window (the guest's request was waiting, so the device did send);
  2. outside those windows the IOMMU refused nothing (every interrupt of the device carried an issued
     vector: the device only ever sent what the VMM wrote into the real table);
  3. no interrupt reached seL4 without a handler or was undelivered ("Received disabled IRQ",
     "Undelivered IRQ", "Received IRQ ... above"), and the VMM got no interrupt for an entry the guest
     does not have.

QEMU 11.1.2 traces a refusal as amdvi_ir_target_abort (no remapping entry for the vector) or amdvi_ir_err.
Usage: check-ir.py <run log>. Exit 0 = PASS.
"""
import re
import sys

log = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
# The trace goes to QEMU's stderr, the console to stdout: one pipe, so a trace line can land in the
# middle of a console line. Split trace records out of wherever they are.
TRACE = re.compile(r"amdvi_ir_(?:target_abort|err)\b[^\n]*")
MARK = re.compile(r"P1MSI\|test: real entry \d+ (now sends vector 0x([0-9a-f]{2})|sends its own host vector)")

events = []  # (position, kind, detail)
for m in TRACE.finditer(log):
    events.append((m.start(), "refused", m.group(0)))
for m in MARK.finditer(log):
    events.append((m.start(), "mark", m.group(2) or "own"))
events.sort()

window = None
refused = {}
outside = []
for _, kind, detail in events:
    if kind == "mark":
        window = None if detail == "own" else detail
        refused.setdefault(window, 0) if window else None
    elif window:
        refused[window] += 1
    else:
        outside.append(detail)

ok = True
for vec, what in (("9b", "a vector issued to another source (HPET pin)"), ("8a", "a vector issued to nobody")):
    n = refused.get(vec)
    if n is None:
        print(f"[p2] FAIL: the test never made the device send vector 0x{vec}")
        ok = False
    elif n == 0:
        print(f"[p2] FAIL: device sent {what} 0x{vec}: the IOMMU refused nothing")
        ok = False
    else:
        print(f"[p2] device sent {what} 0x{vec}: the IOMMU refused it {n} time(s)")
if outside:
    print(f"[p2] FAIL: {len(outside)} interrupt(s) refused outside the test windows, first: {outside[0]}")
    ok = False
else:
    print("[p2] outside the test windows the IOMMU refused no interrupt: the device sent only issued vectors")
bad = re.findall(r"Received disabled IRQ: \d+|Undelivered IRQ: \d+|Received IRQ \d+, which is above[^\n]*|"
                 r"P1MSI\|interrupt on host vector[^\n]*", log)
if bad:
    print(f"[p2] FAIL: {len(bad)} stray interrupt(s), first: {bad[0]}")
    ok = False
else:
    print("[p2] no interrupt reached seL4 without a handler, none went undelivered")
print("[p2] interrupt remapping check: " + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
