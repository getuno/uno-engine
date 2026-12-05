#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for QEMU + the D1 stand, to dry-run scripts/lif/measure_a.py where there is no QEMU
(the dev machine outside the Docker stand). Prints the console lines the D1 VMM and the guest would print, answers
Ctrl-] E / I commands and the measurement's shell commands. Timing is made up (seconds, not minutes).

    python3 -I scripts/lif/measure_a.py --qemu scripts/lif/fake_qemu.py --mkdisk /bin/true \
        --img x --kernel x --disk /tmp/x --out /tmp/lif-fake --runs 2 --reboots 1 --exec-n 3
"""
import os
import re
import select
import sys
import time

ESC = 0x1d
out = sys.stdout.buffer


def say(s):
    out.write(s.encode() if isinstance(s, str) else s)
    out.flush()


class Guest:
    def __init__(self):
        self.boot = 0
        self.power_on()

    def power_on(self):
        self.boot += 1
        self.t = time.monotonic()
        self.agent_at = self.t + 1.5
        self.banner_done = self.login_done = False
        self.logged_in = False
        say("UNO_D1 EVENT power_on boot=%d\n" % self.boot)

    def tick(self):
        now = time.monotonic()
        if not self.banner_done and now > self.t + 0.5:
            self.banner_done = True
            say("Linux version 7.1.0-fake (gcc) #1 SMP\n")
        if not self.login_done and now > self.t + 2.0:
            self.login_done = True
            say("\nbuildroot login: ")

    def agent_ready(self):
        return time.monotonic() > self.agent_at


def fnv(b):
    h = 0xcbf29ce484222325
    for x in b:
        h = ((h ^ x) * 0x100000001b3) & 0xffffffffffffffff
    return "%016x" % h


def exec_answer(g, line):
    m = re.match(r"\s*(\d+)\s+(\d+)\s+(.*)$", line)
    eid, _, cmd = int(m.group(1)), int(m.group(2)), m.group(3)
    if not g.banner_done:
        say("UNO_D1 EXEC id=%d result=busy (no session or connection free, or no driver)\n" % eid)
        return
    if not g.agent_ready():
        say("UNO_D1 EXEC id=%d result=refused code=0 out_len=0 out_fnv=%s err_len=0 err_fnv=%s ms=12 run_us=0 head=-\n"
            % (eid, fnv(b""), fnv(b"")))
        return
    if cmd == "true":
        body = b""
    elif cmd.startswith("uname"):
        body = b"Linux buildroot 7.1.0-fake #1 SMP x86_64 GNU/Linux\n"
    elif "65536" in cmd:
        body = b"\0" * 65536
    else:
        body = b"?\n"
    time.sleep(0.05 + len(body) / 1e6)
    say("UNO_D1 EXEC id=%d result=exit code=0 out_len=%d out_fnv=%s err_len=0 err_fnv=%s ms=%d run_us=%d head=%s\n"
        % (eid, len(body), fnv(body), fnv(b""), 130 + len(body) // 1000, 900 + len(body) // 100, body[:8].hex() or "-"))


def shell(g, line):
    if not g.logged_in:
        if line.strip() == "root":
            g.logged_in = True
            say("\n# ")
        else:
            say("\nbuildroot login: ")
        return
    if line.startswith("reboot"):
        say("UNO_D1 EVENT guest_shutdown code=2 kind=reboot source=\"acpi\" boot=%d\n" % g.boot)
        say("UNO_D1 EVENT machine_reset ms=12 \n")
        g.power_on()
        return
    m = re.match(r"printf '@@B%s@@\\n' (\d+); (.*); printf '\\n@@E%s@@ %s\\n' \d+ \$\?$", line)
    if not m:
        say("sh: %s: not found\n# " % line[:20])
        return
    n, cmd = m.group(1), m.group(2)
    say("@@B%s@@\n" % n)
    if "meminfo" in cmd:
        say("MT=249856\nMF=201000\nMA=215000\nAGENT_RSS=312\nPROCS=41\nUP=%.2f\n" % (time.monotonic() - g.t))
    elif cmd.startswith("uname -r"):
        say("7.1.0-fake\n")
    say("\n@@E%s@@ 0\n# " % n)


def main():
    g = Guest()
    buf = b""
    mode = None  # None: to the guest shell; "E"/"I"/...: a VMM command line
    fd = sys.stdin.fileno()
    while True:
        g.tick()
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            return
        for b in chunk:
            if b == ESC:
                mode = "esc"
                continue
            if mode == "esc":
                c = chr(b)
                if c in "EKMI":
                    mode = c
                    buf = b""
                else:
                    mode = None
                    if c == "S":
                        say("UNO_D1 STATS boots=%d poweroffs=0 reboots=0 resets=0 off=0\n" % g.boot)
                continue
            if mode in ("E", "I", "K", "M"):
                if b == 0x0a:
                    line = buf.decode(errors="replace")
                    if mode == "E":
                        exec_answer(g, line)
                    elif mode == "I":
                        time.sleep(0.2)
                        say("UNO_ID DONE code=0 applied=0xe ms=7500 result=exit agent_kind=0 agent_code=14 out_len=0 err_len=120\n")
                    mode = None
                    buf = b""
                else:
                    buf += bytes([b])
                continue
            # the guest's serial
            if b == 0x0a:
                shell(g, buf.decode(errors="replace"))
                buf = b""
            else:
                buf += bytes([b])


if __name__ == "__main__":
    main()
