#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Catch a silent node in a QEMU series (GAPS D6, chunk 7 of 10.11: after reset 91 the whole node went
quiet 10 s after boot, the netlog PD's 5-second line included, until the harness gave up).

Watches the newest serial log under WORK/img/*/serial.log. When it has not grown for --quiet seconds
while QEMU's QMP socket answers, it asks QEMU for every vCPU's registers a few times (`info registers
-a`, `info cpus`) and writes them to --out: the instruction pointer says which code spins (map it with
the ELFs' symbols: `nm -n <pd>.elf`). One probe per silence; a new line in the log arms it again.

    scripts/fnd-silent-probe.py --work ~/.cache/uno-vmm-build/fnd-d6b/qemu --out ~/.cache/uno-vmm-build/fnd-d6b/logs
Stops when WORK/../stop exists.
"""
import argparse
import glob
import json
import os
import socket
import time


def hmp(sock, line):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(sock)
    f = s.makefile("rwb")
    json.loads(f.readline())
    out = None
    for c in ({"execute": "qmp_capabilities"}, {"execute": "human-monitor-command", "arguments": {"command-line": line}}):
        f.write(json.dumps(c).encode() + b"\n")
        f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                break
        out = r.get("return", r.get("error"))
    s.close()
    return out if isinstance(out, str) else json.dumps(out)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--work", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--quiet", type=int, default=60)
    p.add_argument("--samples", type=int, default=6)
    a = p.parse_args()
    sock = os.path.join(a.work, "qmp.sock")
    stop = os.path.join(os.path.dirname(a.work.rstrip("/")), "stop")
    armed = True
    while not os.path.exists(stop):
        time.sleep(5)
        logs = glob.glob(os.path.join(a.work, "img", "*", "serial.log"))
        if not logs:
            continue
        log = max(logs, key=os.path.getmtime)
        quiet = time.time() - os.path.getmtime(log)
        if quiet < a.quiet:
            armed = True
            continue
        if not armed:
            continue
        try:
            first = hmp(sock, "info cpus")
        except OSError:
            continue  # no QEMU now (between chunks)
        armed = False
        path = os.path.join(a.out, "silent-regs-%s.txt" % time.strftime("%H%M%S", time.gmtime()))
        with open(path, "w") as f:
            f.write("serial %s quiet %.0f s\n%s\n" % (log, quiet, first))
            for i in range(a.samples):
                try:
                    f.write("--- sample %d at %s\n%s\n" % (i, time.strftime("%H:%M:%S", time.gmtime()), hmp(sock, "info registers -a")))
                except OSError as e:
                    f.write("--- sample %d: %s\n" % (i, e))
                f.flush()
                time.sleep(1)
        print("%s silent %.0f s: registers in %s" % (time.strftime("%H:%M", time.gmtime()), quiet, path), flush=True)


if __name__ == "__main__":
    main()
