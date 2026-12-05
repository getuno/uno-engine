#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Median over runs of every BENCH line (the 'avg' field if present). Usage: summarize.py log1 log2 ..."""
import re, sys, statistics
vals = {}
for path in sys.argv[1:]:
    for line in open(path, errors="replace"):
        m = re.match(r"BENCH (\S+) (?:avg (\d+) min (\d+) max (\d+) ns \(n=(\d+)\)|(\d+) (\S+))", line.strip())
        if not m:
            continue
        name = m.group(1)
        if m.group(2):
            vals.setdefault(name, []).append((int(m.group(2)), int(m.group(3)), int(m.group(4)), "ns"))
        else:
            vals.setdefault(name, []).append((int(m.group(6)), None, None, m.group(7)))
for name, v in vals.items():
    med = statistics.median(x[0] for x in v)
    mins = [x[1] for x in v if x[1] is not None]
    unit = v[0][3]
    extra = f" (min {min(mins)})" if mins else ""
    print(f"{name}\t{med:.0f} {unit}{extra}\truns={len(v)}")
