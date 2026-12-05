#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm V5a: boot a Microkit x86_64 image (seL4 + AMD SVM) in qemu-system-x86_64 TCG with an
emulated AMD CPU (-cpu EPYC,+svm,+npt) and drive the guest console.

Derived from scripts/qemu_run.py (V0, aarch64); the console handling and step format are the
same. QEMU gets the 32-bit seL4 ELF as -kernel and the Microkit image as -initrd (multiboot).

Run with `python3 -I scripts/qemu_run.py ...` (stdlib only).

The console is a plain pipe (-serial mon:stdio). The script waits for expected strings, sends
input, records host wall-clock time for each step from the moment QEMU is launched, stops QEMU
at the end or on timeout, and exits non-zero if any step failed.

Steps are a JSON list: [{"expect": "...", "send": "...", "name": "...", "timeout": s}, ...]
 - "expect":  regex to wait for in the output printed after the previous step matched
 - "send":    text to type into the console once "expect" matched (optional)
 - "name":    label for the timing table (optional)
 - "timeout": per-step limit in seconds (optional; the global --timeout always applies)
 - "keys":    QEMU key names ("s t e r e t ret", "esc", "alt+shift"; QMP send-key, qcode names) pressed one by one on QEMU's
              keyboards (a usb-kbd from the extra args) once "expect" matched (optional; adds -qmp next to --log)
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
import socket
import select
import signal
import subprocess
import sys
import threading
import time

HOST = "Apple M3" if sys.platform == "darwin" else platform.system() + " " + platform.machine()
FATAL = re.compile(rb"(Kernel panic|MON\|ERROR|KERNEL PANIC|seL4 root server abort|"
                   rb"Unhandled fault|VCPU will not be resumed|LDR\|ERROR|BUG: |Oops|"
                   rb"guest shut down|general protection fault|Call Trace|SNAPSHOT SELFTEST FAIL)")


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
    ap.add_argument("--kernel", required=True, help="sel4_32.elf")
    ap.add_argument("--steps", required=True, help="JSON file with steps")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--log", required=True)
    ap.add_argument("--result", help="write timings as JSON here")
    ap.add_argument("--mem", default="2G")
    ap.add_argument("--cpu", default="EPYC,+svm,+npt")
    ap.add_argument("--machine", default="pc")
    ap.add_argument("--accel", default="tcg", help="tcg (default) or kvm (uno-vmm P3: VT-x stand, nested)")
    ap.add_argument("--qemu", default="qemu-system-x86_64", help="QEMU binary (P3: build/qemu-vtd)")
    ap.add_argument("--tcg-thread", choices=("single", "multi"),
                    help="QEMU TCG threading (default: QEMU's; multi for x86 with -smp)")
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

    accel = "tcg" + (",thread=" + a.tcg_thread if a.tcg_thread else "") if a.accel == "tcg" else a.accel
    cmd = [a.qemu, "-machine", a.machine, "-accel", accel, "-cpu", a.cpu,
           "-m", "size=" + a.mem, "-nographic", "-serial", "mon:stdio", "-vga", "none",
           "-kernel", a.kernel, "-initrd", a.img] + a.qemu_extra
    qmp_path = None
    if any("keys" in st for st in steps):
        qmp_path = a.log + ".qmp"
        if os.path.exists(qmp_path):
            os.unlink(qmp_path)
        cmd += ["-qmp", "unix:%s,server=on,wait=off" % qmp_path]
    qmp_f = [None]

    def qmp(command):
        """One QMP command (dict) and its reply; connect and negotiate on first use (as scripts/x1/run_x86.py)."""
        if qmp_f[0] is None:
            sk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sk.settimeout(10)
            sk.connect(qmp_path)
            f = sk.makefile("rwb", buffering=0)
            json.loads(f.readline())  # greeting
            f.write(json.dumps({"execute": "qmp_capabilities"}).encode() + b"\n")
            while True:
                r = json.loads(f.readline())
                if "return" in r or "error" in r:
                    break
            qmp_f[0] = f
        f = qmp_f[0]
        f.write(json.dumps(command).encode() + b"\n")
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                return r
    print("[run_amd] " + " ".join(cmd), file=sys.stderr, flush=True)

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
            if "keys" in st:
                for key in st["keys"].split():
                    # "alt+shift": one send-key with both, pressed in order and released together
                    r = qmp({"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": k}
                                                                           for k in key.split("+")],
                                                                  "hold-time": 60}})
                    if "error" in r:
                        ok, reason = False, "send-key %s: %s" % (key, json.dumps(r["error"]))
                        break
                    # ~4 keys/s: the keyboard PD polls every 10 ms, the manager drains its ring every 250 ms
                    t_end = time.monotonic() + 0.25
                    while time.monotonic() < t_end:
                        pump(t_end)
                if not ok:
                    break
                print("[qemu_run]           keys %s" % st["keys"], file=sys.stderr, flush=True)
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
           "note": ("QEMU TCG emulation (CPU %s) on %s host, NOT hardware" % (a.cpu, HOST) if a.accel == "tcg" else
                    "QEMU %s, nested virtualisation (CPU %s) on %s host, NOT hardware" % (a.accel.upper(), a.cpu, HOST))}
    if a.result:
        with open(a.result, "w") as f:
            json.dump(res, f, indent=1)
    print("[qemu_run] %s %s" % ("PASS" if ok else "FAIL", reason), file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
