#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright 2026, Uno
#
# When does the demo node's watchdog reset it? (docs/DEMO_NODE.md §2.8.) The
# image (demo-img.sh img with WDOG=0x660; WDOG_TEST=1 for short limits) in the machine of uno-vmm's
# scripts/wdog/spark_img_reset.py: q35 + intel-iommu + igb behind the second root port, KVM,
# -global ICH9-LPC.noreboot=false (the TCO's second expiry resets) and -no-reboot (a reset ends QEMU: QMP WATCHDOG +
# SHUTDOWN guest-reset). The console goes to a file and is always read: alive stops only by the manager's rules.
# The edge's public port is forwarded to 127.0.0.1 only. A "visitor" is one TLS handshake (the edge counts it).
#
#   wdog_scenarios.py DIR SCENARIO [--test-limits] [--port P] [--cpus C] [--limit S] [--every S] [--hold S]
# Scenarios (the manager's limits: engine.c before wdog_tick; --test-limits = SPARK_WDOG_TEST=1's):
#   pack      the boot pack refused (an image with a broken pack): no alive at all, reset <= 300 s after wdog arms
#   noroute   the link is up, nobody ever reaches the node (as a wrong gateway or MAC): reset <= UNPROVEN + 90 s
#             after the first alive, not before UNPROVEN
#   quiet     visitors until healthy, then none: reset <= QUIET + 90 s after the last handshake, not before QUIET
#   linkdown  a visitor every --every s; --hold s after healthy the NIC's link goes down (QMP set_link):
#             reset <= LINK_DOWN + 90 s after it, not before LINK_DOWN
#   monitor   a visitor every --every s (60) for --hold s (7200): no reset
#   maint     visitors until healthy; POST /admin/maintenance without the token (404, no reset in 30 s), then with
#             the emulator's token: the manager's marker line and a reset within 30 s
import argparse
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

LIMITS = {False: dict(unproven=600, down=180, quiet=1800), True: dict(unproven=60, down=20, quiet=120)}
BOOT_S, ALIVE_S, SLACK_S = 300, 90, 10


class Machine:
    def __init__(self, d, work, port, cpus, qemu, accel="kvm"):
        cfg = json.load(open(os.path.join(d, "netlog.json")))
        os.makedirs(work, exist_ok=True)
        # QMP's socket path must be under 108 bytes: a private directory of its own in /tmp
        self.serial, qmp = os.path.join(work, "serial.log"), os.path.join(tempfile.mkdtemp(prefix="wdq"), "qmp")
        if os.path.exists(self.serial):
            os.remove(self.serial)
        net = "user,id=n0,hostfwd=tcp:127.0.0.1:%d-10.0.2.15:%s" % (port, cfg["pub"])
        # TCG (a host without KVM, e.g. in Docker): netlog/check.py's CPU; the TCO counts in the machine's time
        cpu = ("host,host-phys-bits-limit=35" if accel == "kvm" else
               "qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave,+rdrand,+sse3,+ssse3,+sse4.1,+sse4.2,phys-bits=35")
        q = ["nice", "-n", "10", "taskset", "-c", cpus, qemu,
             "-machine", "q35", "-accel", accel, "-cpu", cpu, "-m", "4G", "-smp", "1",
             "-global", "q35-pcihost.pci-hole64-size=%d" % (1 << 30), "-global", "ICH9-LPC.noreboot=false",
             # -no-shutdown: after the reset QEMU stops instead of exiting, so GRUB's CMOS byte can still be read
             "-display", "none", "-no-reboot", "-no-shutdown", "-device", "intel-iommu", "-monitor", "none",
             "-serial", "file:" + self.serial, "-qmp", "unix:%s,server=on,wait=off" % qmp,
             "-device", "pcie-root-port,id=rp1,bus=pcie.0,chassis=1,addr=0x1c.0,multifunction=on",
             "-device", "pcie-root-port,id=rp2,bus=pcie.0,chassis=2,addr=0x1c.1",
             "-netdev", net, "-device", "igb,id=nic0,netdev=n0,bus=rp2,mac=52:54:00:12:34:56",
             "-kernel", os.path.join(d, "sel4_32.elf"), "-initrd", os.path.join(d, "loader.img")]
        self.t0 = time.monotonic()
        self.proc = subprocess.Popen(q, stdout=open(os.path.join(work, "qemu.log"), "w"), stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL)
        self.ev, self.lines, self.pos, self.buf, self.ret = [], [], 0, b"", []
        self.port = port
        self.qf, self.lock = None, threading.Lock()
        threading.Thread(target=self._qmp, args=(qmp,), daemon=True).start()

    def t(self):
        return time.monotonic() - self.t0

    def _qmp(self, path):
        s = socket.socket(socket.AF_UNIX)
        for _ in range(200):
            try:
                s.connect(path)
                break
            except OSError:
                time.sleep(0.1)
        f = s.makefile("rw")
        f.readline()
        f.write('{"execute":"qmp_capabilities"}\n')
        f.flush()
        self.qf = f
        for l in f:
            m = json.loads(l)
            if "event" in m:
                self.ev.append((self.t(), m["event"], m.get("data", {})))
            elif "return" in m or "error" in m:
                self.ret.append(m)

    def qmp(self, cmd, **args):
        with self.lock:
            self.qf.write(json.dumps({"execute": cmd, "arguments": args}) + "\n")
            self.qf.flush()

    def cmos(self, index=0x6c):
        """One CMOS byte through the HMP's port commands (the machine stopped after its reset): None if unread."""
        try:
            n = len(self.ret)
            self.qmp("human-monitor-command", **{"command-line": "o /b 0x70 %#x" % index})
            self.qmp("human-monitor-command", **{"command-line": "i /b 0x71"})
            end = time.monotonic() + 5
            while len(self.ret) < n + 2 and time.monotonic() < end:
                time.sleep(0.05)
            out = str(self.ret[n + 1].get("return", "")) if len(self.ret) >= n + 2 else ""
            m = re.findall(r"0x([0-9a-fA-F]+)", out)
            return int(m[-1], 16) if m else None
        except (OSError, AttributeError, IndexError):
            return None

    def poll(self):
        """New console lines, each with the time it was seen."""
        try:
            with open(self.serial, "rb") as f:
                f.seek(self.pos)
                d = f.read()
        except FileNotFoundError:
            d = b""
        self.pos += len(d)
        self.buf += d
        while b"\n" in self.buf:
            l, self.buf = self.buf.split(b"\n", 1)
            self.lines.append((self.t(), l.decode("utf-8", "replace").rstrip("\r")))

    def seen(self, pat):
        return next((t for t, l in self.lines if re.search(pat, l)), None)

    def reset_at(self):
        w = next((e[0] for e in self.ev if e[1] == "WATCHDOG"), None)
        s = next((e for e in self.ev if e[1] == "SHUTDOWN"), None)
        return w, s

    def ended(self):
        return self.proc.poll() is not None or any(e[1] == "SHUTDOWN" for e in self.ev)

    def wait(self, seconds, every=0.0, visit=None):
        """Read the console for this long (or until QEMU ends), with a visit every `every` s."""
        end, nxt = self.t() + seconds, 0.0
        while self.t() < end and not self.ended():
            self.poll()
            if visit and every and self.t() >= nxt:
                nxt = self.t() + every
                visit()
            time.sleep(0.2)
        self.poll()

    def stop(self):
        self.cmos_6c = self.cmos() if self.proc.poll() is None and any(e[1] == "SHUTDOWN" for e in self.ev) else None
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        self.poll()


def tls(port, req=None, timeout=10):
    """One TLS handshake with the edge (its test certificate: not checked, this is the emulator on 127.0.0.1),
    optionally a request; the status code or None."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname="spark.test") as t:
                if req is None:
                    return 0
                t.sendall(req)
                d = b""
                while b"\r\n" not in d:
                    c = t.recv(4096)
                    if not c:
                        break
                    d += c
                m = re.match(rb"HTTP/1\.1 (\d+)", d)
                return int(m.group(1)) if m else None
    except (OSError, ssl.SSLError):
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("scenario", choices=["pack", "noroute", "quiet", "linkdown", "monitor", "maint", "maintfirst"])
    ap.add_argument("--test-limits", action="store_true", help="the image is SPARK_WDOG_TEST=1's")
    ap.add_argument("--port", type=int, default=41640)
    ap.add_argument("--cpus", default="0-1")
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--accel", default="kvm", choices=["kvm", "tcg"])
    ap.add_argument("--healthy-s", type=float, default=240, help="visitors at most this long until healthy")
    ap.add_argument("--every", type=float, default=None, help="seconds between visitors")
    ap.add_argument("--hold", type=float, default=None, help="linkdown: s after healthy; monitor: run length")
    ap.add_argument("--token", default="demo-admin", help="maint: the emulator image's admin token")
    a = ap.parse_args()
    L = LIMITS[a.test_limits]
    every = a.every or (20 if a.test_limits else 60)
    work = os.path.join(a.dir, "wdog-" + a.scenario)
    m = Machine(a.dir, work, a.port, a.cpus, a.qemu, a.accel)
    visits = []

    def visit():
        r = tls(a.port)
        visits.append((m.t(), r))

    checks, note = [], []
    sc = a.scenario
    try:
        if sc == "pack":
            m.wait(BOOT_S + 120)
        elif sc == "maintfirst":
            # maintenance asked before healthy (a review finding): >= 3 alives, no handshake yet; the POST's
            # own handshake is the first, so the tick that sees the flag also sees handshakes 1
            end = m.t() + a.healthy_s
            while m.t() < end and not m.ended() and m.seen(r"not healthy yet: no TLS handshake") is None:
                m.wait(1)
            hdr = "POST /admin/maintenance HTTP/1.1\r\nHost: spark.test\r\nAuthorization: Bearer %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            good = tls(a.port, (hdr % a.token).encode())
            note.append("maintenance asked at %.1f s (status %s), first handshake of the boot" % (m.t(), good))
            checks.append(("with the token: 200", good == 200, "status %s" % good))
            m.wait(60)
        elif sc == "noroute":
            m.wait(L["unproven"] + ALIVE_S + 120)
        else:
            # visitors until healthy (the first comes once the edge listens)
            end = m.t() + a.healthy_s
            while m.t() < end and not m.ended() and m.seen(r"watchdog: healthy") is None:
                m.wait(every, every, visit)
            if m.seen(r"watchdog: healthy") is None:
                checks.append(("healthy with visitors", False, "no healthy line in %.0f s" % a.healthy_s))
            elif sc == "quiet":
                m.wait(L["quiet"] + ALIVE_S + 120)
            elif sc == "linkdown":
                m.wait(a.hold if a.hold is not None else 60, every, visit)
                down = m.t()
                m.qmp("set_link", name="nic0", up=False)
                note.append("link down at %.1f s" % down)
                m.wait(L["down"] + ALIVE_S + 120, every, visit)
            elif sc == "monitor":
                m.wait(a.hold if a.hold is not None else 7200, every, visit)
            elif sc == "maint":
                hdr = "POST /admin/maintenance HTTP/1.1\r\nHost: spark.test\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n"
                bad = tls(a.port, (hdr % "").encode())
                bad_at = m.t()
                m.wait(30, every, visit)
                checks.append(("without the token: 404", bad == 404, "status %s" % bad))
                checks.append(("without the token: no reset in 30 s", m.reset_at()[1] is None, ""))
                good = tls(a.port, (hdr % ("Authorization: Bearer %s\r\n" % a.token)).encode())
                good_at = m.t()
                note.append("404 at %.1f s, maintenance asked at %.1f s (status %s)" % (bad_at, good_at, good))
                checks.append(("with the token: 200", good == 200, "status %s" % good))
                m.wait(60, every, visit)
    finally:
        m.stop()

    first = m.seen(r"watchdog: first alive")
    healthy = m.seen(r"watchdog: healthy")
    # wdog's own lines may not reach the console (its prints are its own): then the first console line (seL4 runs)
    armed = m.seen(r"wdog: armed")
    since_boot = armed if armed is not None else (m.lines[0][0] if m.lines else None)
    wdev, sev = m.reset_at()
    hs = [t for t, r in visits if r == 0]
    print("scenario %s (%s), limits %s%s; ran %.1f s, QEMU exit %s" % (sc, a.accel, L, " (test)" if a.test_limits else "", m.t(),
                                                                  m.proc.returncode))
    print("wdog first line %s, first alive %s, healthy %s; handshakes %d/%d, last at %s" % tuple(
        ["%.1f s" % x if x is not None else "-" for x in (armed, first, healthy)] + [len(hs), len(visits)] +
        ["%.1f s" % hs[-1] if hs else "-"]))
    for n in note:
        print("  " + n)
    for t, l in m.lines:
        if re.search(r"watchdog|maintenance|\bwdog\b", l):
            print("  %7.1f | %s" % (t, l[:150]))
    for e in m.ev:
        print("  QMP %.1f s %s %s" % e)
    reset = wdev if (wdev is not None and sev is not None and sev[2].get("reason") == "guest-reset") else None
    if sev is not None and reset is None:
        checks.append(("a reset only by the watchdog", False, "SHUTDOWN %s without WATCHDOG" % sev[2]))

    def within(name, since, lo, hi):
        if reset is None or since is None:
            checks.append((name, False, "no reset" if reset is None else "no start time"))
            return
        dt = reset - since
        checks.append((name, lo <= dt <= hi, "reset %.1f s after (expected %d..%d s)" % (dt, lo, hi)))

    if sc == "pack":
        checks.append(("no alive at all", first is None, "first alive at %s" % first))
        checks.append(("the pack's refusal said", m.seen(r"watchdog: no alive: the boot pack was refused") is not None, ""))
        within("reset after wdog's start" if armed is not None else "reset after the first console line", since_boot, 0,
               BOOT_S + SLACK_S)
    elif sc == "noroute":
        within("reset after the first alive", first, L["unproven"], L["unproven"] + ALIVE_S + SLACK_S)
        checks.append(("never healthy", healthy is None, ""))
    elif sc == "quiet" and healthy is not None:
        within("reset after the last handshake", hs[-1] if hs else None, L["quiet"], L["quiet"] + ALIVE_S + SLACK_S)
    elif sc == "linkdown" and healthy is not None:
        down = float(note[0].split()[3])
        within("reset after the link went down", down, L["down"], L["down"] + ALIVE_S + SLACK_S)
    elif sc == "monitor" and healthy is not None:
        checks.append(("no reset", sev is None, "reset at %s" % (sev and "%.1f s" % sev[0])))
    elif sc in ("maint", "maintfirst") and (healthy is not None or sc == "maintfirst"):
        mk = m.seen(r"maintenance: GRUB's CMOS marker = maintenance")
        checks.append(("the marker read back (manager's line)", mk is not None, ""))
        within("reset after the marker", mk, 0, 30)
        if sc == "maintfirst":
            hl = [t for t, l in m.lines if "watchdog: healthy" in l]
            checks.append(("no healthy line (no 0xa5 over 0x5a)", not hl, "healthy at %s" % hl))
        checks.append(("CMOS 0x6c after the reset = 0x5a (GRUB boots Ubuntu)", m.cmos_6c == 0x5a,
                       "read %s" % (hex(m.cmos_6c) if m.cmos_6c is not None else None)))
    ok = bool(checks) and all(c[1] for c in checks)
    for n, good, why in checks:
        print("%s %s %s" % ("PASS" if good else "FAIL", n, ("(" + why + ")") if why else ""))
    print("VERDICT: %s" % ("PASS" if ok else "FAIL"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
