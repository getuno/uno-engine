#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Repeat `make <target>` N times and print min/median/max of every step time (host wall clock
from QEMU launch). Usage: python3 -I scripts/bench.py N target[:CONFIG] [target[:CONFIG] ...]
e.g. python3 -I scripts/bench.py 5 v0-run v0-run:release v0-run-simple v0-run-simple:release
QEMU TCG on a development machine: these are emulator numbers, not hardware.
"""
import json
import os
import statistics
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def result_file(target, config):
    sfx = "" if config == "debug" else "-" + config
    kind = "simple" if target == "v0-run-simple" else "virtio"
    return os.path.join(ROOT, "out", "v0", "run-%s%s.json" % (kind, sfx))


def main():
    n = int(sys.argv[1])
    for spec in sys.argv[2:]:
        target, _, config = spec.partition(":")
        config = config or "debug"
        runs = []
        loads = []
        for i in range(n):
            loads.append(os.getloadavg()[0])
            r = subprocess.run(["make", "-s", target, "CONFIG=" + config], cwd=ROOT,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with open(result_file(target, config)) as f:
                res = json.load(f)
            if r.returncode != 0 or not res["ok"]:
                print("%s %s run %d FAILED: %s" % (target, config, i, res.get("reason")))
                continue
            runs.append({t["step"]: t["t_s"] for t in res["timings"]})
        print("\n%s CONFIG=%s: %d/%d runs passed (QEMU TCG, not hardware); host load avg before runs: %s"
              % (target, config, len(runs), n, " ".join("%.1f" % x for x in loads)))
        if not runs:
            continue
        print("  %-36s %8s %8s %8s" % ("step (s from QEMU launch)", "min", "median", "max"))
        for step in runs[0]:
            v = [r[step] for r in runs if step in r]
            print("  %-36s %8.2f %8.2f %8.2f" % (step, min(v), statistics.median(v), max(v)))


if __name__ == "__main__":
    main()
