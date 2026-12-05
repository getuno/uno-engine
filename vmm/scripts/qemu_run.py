#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot a Microkit loader.img in qemu-system-aarch64 (TCG) and drive the guest console.

Run with `python3 -I scripts/qemu_run.py ...` (stdlib only).

The console is a plain pipe (-serial mon:stdio). The script waits for expected strings, sends
input, records host wall-clock time for each step from the moment QEMU is launched, stops QEMU
at the end or on timeout, and exits non-zero if any step failed.

Steps are a JSON list: [{"expect": "...", "send": "...", "name": "...", "timeout": s}, ...]
 - "expect":  regex to wait for in the output printed after the previous step matched
 - "send":    text to type into the console once "expect" matched (optional)
 - "name":    label for the timing table (optional)
 - "timeout": per-step limit in seconds (optional; the global --timeout always applies)
In "expect" and "send", {TOKEN} is replaced by a fresh random token and {HTTP_PORT} by the port
of the host HTTP server (--http), which answers every GET with "UNO_V0_HTTP_{TOKEN}".
--post-cmd runs after QEMU is stopped, with TOKEN in its environment; it must exit 0.
"""
import argparse
import http.server
import json
import os
import platform
import random
import re
import secrets
import select
import signal
import subprocess
import sys
import threading
import time

HOST = "Apple M3" if sys.platform == "darwin" else platform.system() + " " + platform.machine()
FATAL = re.compile(rb"(Kernel panic|MON\|ERROR|KERNEL PANIC|seL4 root server abort|"
                   rb"Unhandled fault|VMM\|ERROR|LDR\|ERROR|BUG: |Oops)")


def _listen(handler):
    """127.0.0.1 HTTP server. Port 0 (any) unless UNO_VMM_PORT_RANGE=lo-hi is set (shared server:
    only that range is ours); then a free port is picked from the range."""
    rng = os.environ.get("UNO_VMM_PORT_RANGE")
    if not rng:
        return http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    lo, hi = (int(x) for x in rng.split("-"))
    ports = list(range(lo, hi + 1))
    random.shuffle(ports)
    for port in ports[:200]:
        try:
            return http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
        except OSError:
            continue
    raise SystemExit("no free port in UNO_VMM_PORT_RANGE=" + rng)


def start_http(token):
    body = ("UNO_V0_HTTP_%s\n" % token).encode()

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = _listen(H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--steps", required=True, help="JSON file with steps")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--log", required=True)
    ap.add_argument("--result", help="write timings as JSON here")
    ap.add_argument("--mem", default="2G")
    ap.add_argument("--cpu", default="cortex-a53")
    ap.add_argument("--machine", default="virt,virtualization=on")
    ap.add_argument("--http", action="store_true", help="serve a token over HTTP on 127.0.0.1")
    ap.add_argument("--post-cmd", help="shell command run after QEMU stops (gets $TOKEN)")
    ap.add_argument("qemu_extra", nargs="*", help="extra QEMU args (after --)")
    a = ap.parse_args()

    token = secrets.token_hex(8)
    srv = start_http(token) if a.http else None
    subst = {"{TOKEN}": token, "{HTTP_PORT}": str(srv.server_address[1]) if srv else "0"}

    def fill(s):
        for k, v in subst.items():
            s = s.replace(k, v)
        return s

    with open(a.steps) as f:
        steps = json.load(f)

    cmd = ["qemu-system-aarch64", "-machine", a.machine, "-accel", "tcg", "-cpu", a.cpu,
           "-m", "size=" + a.mem, "-nographic", "-serial", "mon:stdio",
           "-device", "loader,file=%s,addr=0x70000000,cpu-num=0" % a.img] + a.qemu_extra

    t0 = time.monotonic()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, bufsize=0, start_new_session=True)
    out = bytearray()
    pos = 0          # search position: output after the previous match
    timings = []
    ok = True
    reason = ""
    log = open(a.log, "wb")

    def pump(deadline):
        """Read whatever QEMU printed until deadline; return False if QEMU exited."""
        rem = max(0.0, deadline - time.monotonic())
        r, _, _ = select.select([p.stdout], [], [], min(rem, 0.05))
        if r:
            chunk = os.read(p.stdout.fileno(), 65536)
            if not chunk:
                return False
            out.extend(chunk)
            log.write(chunk)
            log.flush()
        return p.poll() is None or bool(r)

    hard_deadline = t0 + a.timeout
    try:
        for i, st in enumerate(steps):
            name = st.get("name", st["expect"])
            rx = re.compile(fill(st["expect"]).encode())
            step_deadline = min(hard_deadline, time.monotonic() + st.get("timeout", a.timeout))
            matched = None
            while time.monotonic() < step_deadline:
                m = rx.search(bytes(out[pos:]))
                if m:
                    matched = m
                    break
                fm = FATAL.search(bytes(out))
                if fm:
                    reason = "fatal marker in output: %r" % fm.group(0).decode(errors="replace")
                    break
                if not pump(step_deadline):
                    reason = "QEMU exited (code %s)" % p.poll()
                    break
            if not matched:
                ok = False
                reason = reason or "timeout waiting for %r (step %d)" % (st["expect"], i)
                break
            t = time.monotonic() - t0
            timings.append({"step": name, "t_s": round(t, 3)})
            print("[qemu_run] %8.3f s  %s" % (t, name), file=sys.stderr, flush=True)
            pos += matched.end()
            if "send" in st:
                for ch in fill(st["send"]).encode():
                    # type at ~500 chars/s: the console RX path has small buffers
                    p.stdin.write(bytes([ch]))
                    p.stdin.flush()
                    t_end = time.monotonic() + 0.002
                    while time.monotonic() < t_end:
                        pump(t_end)
    finally:
        end = time.monotonic() + 0.3
        while time.monotonic() < end and pump(end):
            pass
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        log.close()
        if srv:
            srv.shutdown()

    if ok and a.post_cmd:
        r = subprocess.run(a.post_cmd, shell=True, env=dict(os.environ, TOKEN=token))
        if r.returncode != 0:
            ok = False
            reason = "post-cmd failed (exit %d): %s" % (r.returncode, a.post_cmd)
        else:
            print("[qemu_run] post-cmd OK", file=sys.stderr)

    res = {"ok": ok, "reason": reason, "timings": timings, "token": token,
           "note": "QEMU TCG emulation on %s host, NOT hardware" % HOST}
    if a.result:
        with open(a.result, "w") as f:
            json.dump(res, f, indent=1)
    print("[qemu_run] %s %s" % ("PASS" if ok else "FAIL", reason), file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
