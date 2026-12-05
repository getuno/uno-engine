#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the S0 suites several times and print a median table (markdown).

Usage: python3 -I scripts/bench.py [runs]
Needs: make native / make CONFIG=release RUNTIME=wasmtime already built.
"""
import os, re, statistics, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS = int(sys.argv[1]) if len(sys.argv) > 1 else 5
GUEST = "guest/hello/target/wasm32-unknown-unknown/release/spark_guest_hello.wasm"

TARGETS = {
    "macOS native (M3)": ["./target/release/spark-native", GUEST, "build/native/code.cwasm", "build/native/code_fuel.cwasm"],
    "seL4 release, QEMU TCG": ["scripts/run-qemu.sh", "build/qemu_virt_aarch64-release-wasmtime/loader.img", "90", "BENCH total_since_reset_us"],
}

def run(cmd):
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True).stdout
    vals = {}
    for m in re.finditer(r"^BENCH (\S+) (\d+) (\S+)", out, re.M):
        vals[m.group(1)] = (int(m.group(2)), m.group(3))
    w = re.search(r"host wall time from qemu launch to marker/stop: ([\d.]+) s", out)
    if w:
        vals["host_wall_qemu_to_done_ms"] = (int(float(w.group(1)) * 1000), "ms")
    i = re.search(r"init reached (\d+) us after machine reset", out)
    if i:
        vals["pd_init_since_reset_us"] = (int(i.group(1)), "us")
    return vals

results = {}
for name, cmd in TARGETS.items():
    runs = [run(cmd) for _ in range(RUNS)]
    keys = sorted({k for r in runs for k in r})
    results[name] = {k: (statistics.median([r[k][0] for r in runs if k in r]),
                         next(r[k][1] for r in runs if k in r)) for k in keys}

names = list(TARGETS)
keys = sorted({k for n in names for k in results[n]})
print(f"| metric (median of {RUNS} runs) | " + " | ".join(names) + " | QEMU/native |")
print("|---|" + "---|" * (len(names) + 1))
for k in keys:
    row = []
    for n in names:
        v = results[n].get(k)
        row.append(f"{v[0]:,.0f} {v[1]}" if v else "—")
    a, b = results[names[0]].get(k), results[names[1]].get(k)
    ratio = f"x{b[0]/a[0]:.1f}" if a and b and a[0] else ""
    print(f"| {k} | " + " | ".join(row) + f" | {ratio} |")
