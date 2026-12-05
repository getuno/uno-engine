#!/usr/bin/env python3
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The wdog stand on QEMU q35 (ICH9: TCO version 2), docs/DEMO_NODE_WATCHDOG.md §3.

Boots out/wdog (seL4 + HPET timer + wdog + manager stub + hog) with -kernel/-initrd, the scenario in fw_cfg
opt/uno/wdog, and watches two things as they come: the serial log (wdog's and the stub's lines) and QEMU's QMP
events. A reset by the TCO is the QMP event WATCHDOG (QEMU's ich9_tco.c calls watchdog_perform_action at the second
expiry with NO_REBOOT clear); a triple fault or 0xCF9 would be a RESET without it. QEMU is left to reboot: the run
also checks that the machine comes back (wdog arms again on the second boot).

Scenarios (the stub's letters, wdog/stand/stub.c):
  d    RESET_NOW at 20 s                     -> WATCHDOG 3..8 s after the call
  b    silent at 30 s (an alive just before) -> WATCHDOG alive_timeout (-1.8 / +3 s) after it
  c    hog at 30 s (an alive just before)    -> the same, and the stub never runs again
  ctl  b with the chipset's NO_REBOOT strap (-global ICH9-LPC.noreboot=true): NO reset for alive_timeout + 15 s
  e    never alive                           -> WATCHDOG boot_timeout after "wdog: armed"
  a    alive every 5 s                       -> no reset for --a-s seconds (default 660)

PASS/FAIL on the last line; exit code 0 only for PASS. One JSON line per run goes to --results.
"""
import argparse
import fcntl
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ARMED = re.compile(r"wdog: armed TCO v2 at (0x[0-9a-f]+), reset (\d+)\.(\d) s without alive \(boot\)")
NOT_ARMED = re.compile(r"wdog: WARN watchdog not armed(.*)")
PREV = re.compile(r"wdog: previous reset by this watchdog: (yes|no); SMI at first expiry: (.*)")
FIRST = re.compile(r"wdog: first alive: reset (\d+)\.(\d) s after the last alive")
SILENT = re.compile(r"stub: silent from now t=(\d+)s")
HOG_ON = re.compile(r"stub: hog on t=(\d+)s")
HOG_SPIN = "hog: spinning forever"
STUB_AGAIN = "stub: WARN running again"
RESET_NOW = re.compile(r"stub: RESET_NOW flags")
RESET_IN = re.compile(r"wdog: reset now: the chipset resets in")
STUB_ALIVE = re.compile(r"stub: alive t=(\d+)s")
CHIPSET = re.compile(r"wdog: the chipset has TCO v2 at (0x[0-9a-f]+), RCBA (0x[0-9a-f]+)")

SCN = {"d": "d20", "b": "b30", "c": "c30", "ctl": "b30", "e": "e", "a": "a"}


class Qmp:
    def __init__(self, path, deadline):
        self.sock, self.buf = None, b""
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(path)
                self.sock = s
                break
            except OSError:
                time.sleep(0.1)
        if not self.sock:
            raise RuntimeError("no QMP socket")
        self.sock.settimeout(5)
        self._line()  # greeting
        self.sock.sendall(b'{"execute": "qmp_capabilities"}\n')
        self.sock.setblocking(False)

    def _line(self):
        while b"\n" not in self.buf:
            self.buf += self.sock.recv(4096)
        line, self.buf = self.buf.split(b"\n", 1)
        return line

    def events(self):
        out = []
        try:
            while True:
                d = self.sock.recv(65536)
                if not d:
                    break
                self.buf += d
        except (BlockingIOError, OSError):
            pass
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if "event" in m:
                out.append(m)
        return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--scenario", required=True, choices=sorted(SCN))
    ap.add_argument("--alive-s", type=int, default=90, help="the build's alive timeout")
    ap.add_argument("--boot-s", type=int, default=300, help="the build's boot timeout")
    ap.add_argument("--a-s", type=int, default=660, help="scenario a: seconds without a reset")
    ap.add_argument("--accel", default="kvm")
    ap.add_argument("--work", required=True)
    ap.add_argument("--results", default="")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    a = ap.parse_args()

    os.makedirs(a.work, exist_ok=True)
    lock = open(os.path.join(tempfile.gettempdir(), "uno-vmm-x1-qemu.%d.lock" % os.getuid()), "w")
    t_lock = time.time()
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except OSError:
            if time.time() - t_lock > 1800:
                raise SystemExit("[wdog] QEMU lock %s busy for 30 min" % lock.name)
            time.sleep(5)
    serial, qmp_path = os.path.join(a.work, "serial.log"), os.path.join(a.work, "qmp.sock")
    for f in (serial, qmp_path):
        if os.path.exists(f):
            os.remove(f)
    control = a.scenario == "ctl"
    # the TCO reset in ticks of ~0.6 s ±1 tick (datasheet): the reset comes 2 x ticks x 0.6 s after the last reload
    ticks = a.alive_s * 10 // 12
    alive_ms = ticks * 1200
    boot_ms = (a.boot_s * 10 // 12) * 1200
    budget = {"d": 120, "b": 60 + alive_ms / 1000 + 60, "c": 60 + alive_ms / 1000 + 60,
              "ctl": 60 + alive_ms / 1000 + 30, "e": 60 + boot_ms / 1000 + 60, "a": 60 + a.a_s}[a.scenario]
    qemu = [a.qemu, "-machine", "q35", "-accel", a.accel, "-cpu", "host" if a.accel == "kvm" else "qemu64",
            "-smp", "1", "-m", "1G", "-display", "none", "-vga", "none", "-nic", "none",
            "-global", "ICH9-LPC.noreboot=%s" % ("true" if control else "false"),
            "-kernel", a.kernel, "-initrd", a.img,
            "-fw_cfg", "name=opt/uno/wdog,string=%s" % SCN[a.scenario],
            "-serial", "file:%s" % serial, "-qmp", "unix:%s,server=on,wait=off" % qmp_path]
    print("[wdog] %s: %s" % (a.scenario, " ".join(qemu)), flush=True)
    t0 = time.time()
    proc = subprocess.Popen(["timeout", "-k", "5", str(int(budget) + 120)] + qemu, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    qmp = Qmp(qmp_path, t0 + 20)
    ev = {"boots": 0, "watchdog": [], "resets": []}
    pos, buf = 0, ""
    verdict, why = None, ""

    def log(now, s):
        print("[wdog] %7.1f s  %s" % (now - t0, s), flush=True)

    try:
        while verdict is None:
            now = time.time()
            for m in qmp.events():
                if m["event"] == "WATCHDOG":
                    ev["watchdog"].append(now)
                    log(now, "QMP WATCHDOG %s" % json.dumps(m.get("data")))
                elif m["event"] == "RESET":
                    ev["resets"].append(now)
                    log(now, "QMP RESET %s" % json.dumps(m.get("data")))
            if os.path.exists(serial):
                with open(serial, "rb") as f:
                    f.seek(pos)
                    chunk = f.read()
                pos += len(chunk)
                buf += chunk.decode("utf-8", "replace")
                *lines, buf = buf.split("\n")
                for l in lines:
                    l = l.strip()
                    if not (l.startswith("wdog:") or l.startswith("stub:") or l.startswith("hog:")):
                        continue
                    m = ARMED.search(l)
                    if m:
                        ev["boots"] += 1
                        ev.setdefault("armed", []).append(now)
                    if NOT_ARMED.search(l):
                        verdict, why = "FAIL", "not armed: " + l
                    m = PREV.search(l)
                    if m:
                        ev.setdefault("prev", []).append(m.group(1))
                        ev["smi"] = m.group(2)
                    m = CHIPSET.search(l)
                    if m:
                        ev["chipset"] = (m.group(1), m.group(2))
                    if FIRST.search(l) and "first" not in ev:
                        ev["first"] = now
                    if SILENT.search(l) and "mark" not in ev:
                        ev["mark"] = now
                    if HOG_ON.search(l) and "mark" not in ev:
                        ev["mark"] = now
                    if RESET_NOW.search(l) and "mark" not in ev:
                        ev["mark"] = now
                    if HOG_SPIN in l:
                        ev["hog_spin"] = True
                    if STUB_AGAIN in l and not ev["watchdog"]:
                        ev["stub_again"] = True
                    # the stub running again in the same boot (before any reset), not the next boot's stub
                    if STUB_ALIVE.search(l) and "mark" in ev and a.scenario == "c" and not ev["watchdog"]:
                        ev["stub_again"] = True
                    log(now, l)
            exited = proc.poll() is not None
            s = a.scenario
            wd = ev["watchdog"]
            if verdict is None and s in ("b", "c", "d", "e") and wd:
                if s == "e":
                    ref, lo, hi = ev.get("armed", [None])[0], boot_ms / 1000 - 1.8, boot_ms / 1000 + 3
                elif s == "d":
                    ref, lo, hi = ev.get("mark"), 3.0, 8.0
                else:
                    ref, lo, hi = ev.get("mark"), alive_ms / 1000 - 1.8, alive_ms / 1000 + 3
                if ref is None:
                    verdict, why = "FAIL", "WATCHDOG before the scenario's mark"
                else:
                    dt = wd[0] - ref
                    ev["dt"] = round(dt, 1)
                    ev["window"] = [round(lo, 1), round(hi, 1)]
                    if not lo <= dt <= hi:
                        verdict, why = "FAIL", "reset %.1f s after the mark, outside %.1f..%.1f s" % (dt, lo, hi)
                    elif s == "c" and (not ev.get("hog_spin") or ev.get("stub_again")):
                        verdict, why = "FAIL", "hog did not hang the system (spin %s, stub again %s)" % (
                            ev.get("hog_spin"), ev.get("stub_again"))
                    elif ev["boots"] >= 2:
                        verdict, why = "PASS", "TCO reset %.1f s after the mark (window %.1f..%.1f s); the machine came back" % (dt, lo, hi)
                    elif now - wd[0] > 60:
                        verdict, why = "FAIL", "reset on time (%.1f s) but no second boot within 60 s" % dt
            if verdict is None and s in ("a", "ctl") and (wd or ev["resets"]):
                verdict, why = "FAIL", "a reset in scenario %s (WATCHDOG %d, RESET %d)" % (s, len(wd), len(ev["resets"]))
            if verdict is None and s == "a" and "first" in ev and now - ev["first"] >= a.a_s:
                verdict, why = "PASS", "alive every 5 s: no reset for %.0f s (%.1f x the alive timeout)" % (
                    now - ev["first"], (now - ev["first"]) / (alive_ms / 1000))
            if verdict is None and s == "ctl" and "mark" in ev and now - ev["mark"] >= alive_ms / 1000 + 15:
                verdict, why = "PASS", "control (NO_REBOOT strap): no reset %.0f s after the stub went silent" % (now - ev["mark"])
            if verdict is None and ev["resets"] and not wd and s not in ("a", "ctl"):
                verdict, why = "FAIL", "a reset without the WATCHDOG event (not the TCO)"
            if verdict is None and exited:
                verdict, why = "FAIL", "QEMU exited (rc %s)" % proc.returncode
            if verdict is None and now - t0 > budget:
                verdict, why = "FAIL", "no result in %.0f s" % budget
            if verdict is None:
                time.sleep(0.1)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
    res = {"scenario": a.scenario, "verdict": verdict, "why": why, "dt": ev.get("dt"), "window": ev.get("window"),
           "boots": ev["boots"], "prev_by_watchdog": ev.get("prev"), "smi": ev.get("smi"), "chipset": ev.get("chipset"),
           "alive_ms": alive_ms, "boot_ms": boot_ms, "accel": a.accel, "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if a.results:
        with open(a.results, "a") as f:
            f.write(json.dumps(res) + "\n")
    print("[wdog] %s %s: %s" % (verdict, a.scenario, why), flush=True)
    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
