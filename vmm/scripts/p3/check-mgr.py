#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm P3: after `make p3-mgr-run` (Intel VT-x + VT-d stand), check the console log:

  1. the device was given 10 times (A, C and eight more VMs); while a VM had it, the IOMMU logged no
     record for it; after each kill at least one refused DMA (VT-d DMA_NO_DOMAIN, charged to that VM);
  2. every guest checked the disk: sha256 matched, and each one found the previous VM's tag before
     writing its own (the same physical device, handed over 9 times);
  3. interrupts came by MSI-X only, through remapping entries the manager issued for 00:07.0;
  4. the host disk image holds the last VM's bytes at 1 MiB.

Usage: check-mgr.py <run log> <disk image> [expected cycles, default 10]. Exit 0 = PASS.
"""
import re
import sys

log = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
disk = sys.argv[2]
cycles = int(sys.argv[3]) if len(sys.argv) > 3 else 10
ok = True


def fail(msg):
    global ok
    ok = False
    print("[p3] FAIL: " + msg)


ev = []
for m in re.finditer(r"MGR\|IOMMU event (\d+) \((\w+)\) device 00:07\.0[^\n]*", log):
    ev.append((m.start(), "fault", m.group(0)))
for m in re.finditer(r"MGR\|DEV 00:07\.0 given to the VM", log):
    ev.append((m.start(), "given", ""))
for m in re.finditer(r"MGR\|DEV 00:07\.0 of the killed VM in slot \d+ silenced", log):
    ev.append((m.start(), "silenced", ""))
ev.sort()
owned = False
windows = []  # [records while owned, refused DMA records after the kill]
for _, kind, text in ev:
    if kind == "given":
        owned = True
        windows.append([0, 0])
    elif kind == "silenced":
        owned = False
    elif windows:
        if owned:
            windows[-1][0] += 1
        elif "DMA_NO_DOMAIN" in text and "killed VM" in text:
            windows[-1][1] += 1
if len(windows) != cycles:
    fail(f"expected the device to be given {cycles} times, saw {len(windows)}")
for i, (during, after) in enumerate(windows):
    if during:
        fail(f"VM #{i + 1}: {during} IOMMU records while it had the device")
    if not after:
        fail(f"VM #{i + 1}: no refused DMA after the kill")
print(f"[p3] device given {len(windows)} times; IOMMU records while owned: {sum(w[0] for w in windows)}; "
      f"refused DMA after each kill: {[w[1] for w in windows]}")

tags = re.findall(r"P2G disk ok: tag \[(UNO_P2_[0-9a-f]+)\] sha256", log)
before = re.findall(r"P2G disk before: \[([^\]]*)", log)
bad = re.findall(r"P2G disk BAD", log)
irqs = re.findall(r"P2G interrupts: (\d+) MSI-X vectors, queue (\d+) by MSI-X, (\d+) by INTx", log)
if bad or len(tags) != cycles or len(before) != cycles:
    fail(f"expected {cycles} guests with a good disk check, saw {len(tags)} ok, {len(bad)} bad, {len(before)} before-reads")
else:
    chain = sum(1 for i in range(1, cycles) if len(before[i]) >= 12 and tags[i - 1].startswith(before[i]))
    print(f"[p3] disk hand-overs where the next VM found the previous VM's tag: {chain} of {cycles - 1}")
    if chain != cycles - 1:
        fail("a VM did not find the previous VM's bytes on the device")
if len(irqs) != cycles or any(int(n) < 1 or int(q) < 1 or int(x) != 0 for n, q, x in irqs):
    fail(f"interrupts not by MSI-X only: {irqs}")
else:
    print(f"[p3] interrupts by MSI-X in all {cycles} guests, 0 by INTx")
issued = re.findall(r"MGR\|DEV 00:07\.0 MSI-X entry \d+ of the VM in slot \d+: host vector (0x[0-9a-f]+) issued \(remapping entry on\)", log)
if not issued:
    fail("no remapping entry issued for the device")
if tags:
    with open(disk, "rb") as f:
        f.seek(1 << 20)
        got = f.read(1 << 20)
    exp = ((tags[-1] + "\n").encode() * (1048576 // (len(tags[-1]) + 1) + 1))[: 1 << 20]
    if got != exp:
        fail("the disk image does not hold the last VM's bytes at 1 MiB")
    else:
        print("[p3] host side: the last VM's bytes are in the disk image")
print("[p3] manager passthrough check (VT-d): " + ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
