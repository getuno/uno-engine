#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Gap 4.1 (docs/GUEST_KERNEL_41.md): what the product guest kernel showed under the cell VMM, from the stand's
console log (make M1S_G41=1 m1-sel4-run runs this after the steps).

  scripts/guest41/check_log.py out/m1s/run.log [--tests M1S_TESTS]

The guests' init (manager/sys/guest_init, uno_g41=1) prints UNO_G41|TEST lines at every boot and after a restore; the
plain VMM (CELL_VMGENID) prints UNO_D2 VMGENID lines. Verdict PASS when:
  - no UNO_G41 line says FAIL, and every guest boot of the probe (TEST kernel) says PASS;
  - each boot check passed at least once: kernel, ACPI power button, vmgenid device, clock without /dev/ptp0, Docker basics;
  - the VMM gave a VM generation ID at boot at least once;
  - with the service VM (M1S_TESTS bit 64): a VM whose disk and network are virtio-pci functions 00:05.0 and 00:04.0;
  - with restores (bits 32 or 64): a RESTORE gave a new ID (guid != prev) that reached the guest (notify=delivered), and
    a restored guest's kernel reseeded its RNG (TEST vmgenid ... virtual machine fork).
"""
import argparse
import re
import sys

# label, the TEST name in the guest's line, a piece of its text
BOOT_CHECKS = [
    ("kernel", "kernel", "the VM runs the product guest kernel"),
    ("ACPI power button", "ACPI", "the power button"),
    ("vmgenid device", "vmgenid", "the VM generation ID device"),
    ("clock without /dev/ptp0", "clock", "no /dev/ptp0"),
    ("Docker basics", "Docker basics", "overlayfs"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--tests", type=int, default=0, help="M1S_TESTS of the run")
    a = ap.parse_args()
    text = open(a.log, "rb").read().decode("utf-8", "replace")
    tests = re.findall(r"UNO_G41\|TEST ([^:\n]+): (.*?): (PASS|FAIL)\r?$", text, re.M)
    infos = re.findall(r"UNO_G41\|INFO (.*?)\r?$", text, re.M)
    fails = [t for t in tests if t[2] == "FAIL"]
    ok = True
    res = []

    def check(name, cond, detail):
        nonlocal ok
        ok = ok and cond
        res.append("G41|TEST %s (%s): %s" % (name, detail, "PASS" if cond else "FAIL"))

    check("no UNO_G41 check failed", not fails, "%d checks, %d FAIL" % (len(tests), len(fails)))
    for f in fails[:10]:
        res.append("G41|INFO failed: %s: %s" % (f[0], f[1]))
    for label, name, key in BOOT_CHECKS:
        n = sum(1 for t in tests if t[0] == name and key in t[1] and t[2] == "PASS")
        check("boot check: " + label, n > 0, "%d PASS" % n)
    boots = len(re.findall(r"UNO_G41\|TEST kernel:", text))
    check("every probed boot ran the product kernel", boots > 0 and all(
        t[2] == "PASS" for t in tests if t[0] == "kernel"), "%d boots" % boots)
    gen_boot = len(re.findall(r"UNO_D2 VMGENID boot guid=[0-9a-f]{32}", text))
    check("the VMM gave a VM generation ID at boot", gen_boot > 0, "%d boots with an ID" % gen_boot)
    if a.tests & 64:
        both = [t for t in tests if t[0] == "virtio-pci" and t[2] == "PASS"
                and "vda on 0000:00:05.0" in t[1] and "eth0 on 0000:00:04.0" in t[1]]
        check("disk and network on virtio-pci", bool(both),
              "%d VMs with vda on 00:05.0 and eth0 on 00:04.0, all virtio on PCI, none on virtio-mmio" % len(both))
    if a.tests & (32 | 64):
        gens = re.findall(r"UNO_D2 VMGENID gen=(\d+) guid=([0-9a-f]{32}) prev=([0-9a-f]{32}) gpa=\S+ notify=(\S+)", text)
        new = [g for g in gens if g[1] != g[2]]
        same = [g for g in gens if g[1] == g[2]]
        delivered = [g for g in new if g[3] == "delivered"]
        check("a RESTORE gives a new VM generation ID", bool(new) and not same,
              "%d restores, %d with a new ID, %d with the old one, %d delivered to the guest" % (
                  len(gens), len(new), len(same), len(delivered)))
        check("the restored guest is told", bool(delivered), "%d notifications delivered" % len(delivered))
        reseed = [t for t in tests if t[0] == "vmgenid" and "virtual machine fork" in t[1] and t[2] == "PASS"]
        check("a restored guest's kernel reseeds its RNG", bool(reseed), "%d reseeds reported by guests" % len(reseed))
    for i in infos[:3]:
        res.append("G41|INFO " + i)
    clock = [t[1] for t in tests if t[0] == "clock"][:1]
    if clock:
        res.append("G41|INFO clock: " + clock[0])
    res.append("G41|RESULT %s" % ("PASS" if ok else "FAIL"))
    print("\n".join(res))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
