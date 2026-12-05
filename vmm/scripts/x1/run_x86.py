#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm X1 / G1: boot a Microkit x86_64 image (seL4 + Intel VT-x) in qemu-system-x86_64 and
drive the console. Default accelerator is KVM with nested virtualisation (-accel kvm -cpu
host,+vmx): seL4 runs as a KVM guest and gets the host CPU's real VT-x/EPT, nested. That is how
VT-x code is debugged before bare metal (QEMU TCG does not emulate VT-x). --accel tcg is there
for images that need no VT-x.

Derived from scripts/v5/run_amd.py (which stays TCG-only and unchanged); the console handling
and step format are the same. QEMU gets the 32-bit seL4 ELF as -kernel and the Microkit image as
-initrd (multiboot). Only user-mode networking, no host devices.

Run with `python3 -I scripts/x1/run_x86.py ...` (stdlib only).

--collect PREFIX: every console line that starts with PREFIX is taken as one JSON object (the
text after the prefix) and stored in the result file under "records" (benchmark output).
Everything measured here is NESTED virtualisation, not hardware; the result note says so.

The console is a plain pipe (-serial mon:stdio). The script waits for expected strings, sends
input, records host wall-clock time for each step from the moment QEMU is launched, stops QEMU
at the end or on timeout, and exits non-zero if any step failed.

Steps are a JSON list: [{"expect": "...", "send": "...", "name": "...", "timeout": s}, ...]
 - "expect":  regex to wait for in the output printed after the previous step matched
 - "send":    text to type into the console once "expect" matched (optional)
 - "name":    label for the timing table (optional)
 - "timeout": per-step limit in seconds (optional; the global --timeout always applies)
 - "qmp":     a QMP command object ({"execute": ..., "arguments": {...}}) sent to QEMU's monitor after
              "expect" matched and "send" was typed (hot-plug: device_del / device_add). When any step
              has one, QEMU gets -qmp on a unix socket next to the log file.
In "expect" and "send", {TOKEN} is replaced by a fresh random token and {HTTP_PORT} by the port
of the host HTTP server (--http), which answers every GET with "UNO_V0_HTTP_{TOKEN}".
--post-cmd runs after QEMU is stopped, with TOKEN in its environment; it must exit 0.
"""
import argparse
import fcntl
import http.server
import json
import os
import platform
import random
import re
import secrets
import select
import socket
import signal
import subprocess
import sys
import tempfile
import threading
import time

HOST = platform.system() + " " + platform.machine()
FATAL = re.compile(rb"(Kernel panic|MON\|ERROR|KERNEL PANIC|seL4 root server abort|"
                   rb"Unhandled fault|VCPU will not be resumed|LDR\|ERROR|BUG: |Oops|"
                   rb"guest shut down|general protection fault|Call Trace|G1 FATAL)")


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


def host_cpu():
    try:
        with open("/proc/cpuinfo") as f:
            for l in f:
                if l.startswith("model name"):
                    return l.split(":", 1)[1].strip()
    except OSError:
        pass
    return HOST


def kvm_preflight():
    """Nested VT-x needs /dev/kvm (group kvm) and kvm_intel.nested=Y. Nothing is changed here."""
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise SystemExit("[run_x86] no read/write access to /dev/kvm (is the user in group kvm?)")
    try:
        with open("/sys/module/kvm_intel/parameters/nested") as f:
            nested = f.read().strip()
    except OSError:
        raise SystemExit("[run_x86] kvm_intel is not loaded: this runner needs an Intel host with VT-x")
    if nested not in ("Y", "1"):
        raise SystemExit("[run_x86] kvm_intel.nested=%s: nested VT-x is off on this host" % nested)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--kernel", required=True, help="sel4_32.elf")
    ap.add_argument("--steps", required=True, help="JSON file with steps")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--log", required=True)
    ap.add_argument("--result", help="write timings as JSON here")
    ap.add_argument("--mem", default="2G")
    ap.add_argument("--accel", default="kvm", choices=["kvm", "tcg"])
    ap.add_argument("--cpu", default="host,+vmx")
    ap.add_argument("--smp", default="1")
    ap.add_argument("--collect", help="console lines with this prefix carry one JSON record each")
    ap.add_argument("--machine", default="pc")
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

    if a.accel == "kvm":
        kvm_preflight()
    # One QEMU of this stream at a time (shared server): a lock file, released when we exit.
    lock = open(os.path.join(tempfile.gettempdir(), "uno-vmm-x1-qemu.%d.lock" % os.getuid()), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("[run_x86] another run_x86.py is running (one QEMU at a time)")

    cmd = ["qemu-system-x86_64", "-machine", a.machine, "-accel", a.accel, "-cpu", a.cpu, "-smp", a.smp,
           "-m", "size=" + a.mem, "-nographic", "-serial", "mon:stdio", "-vga", "none",
           "-kernel", a.kernel, "-initrd", a.img] + a.qemu_extra
    qmp_path = None
    if any("qmp" in st for st in steps):
        qmp_path = a.log + ".qmp"
        if os.path.exists(qmp_path):
            os.unlink(qmp_path)
        cmd += ["-qmp", "unix:%s,server=on,wait=off" % qmp_path]
    qmp_sock = [None]

    def qmp(command):
        """Send one QMP command (dict) and return its reply; connect and negotiate on first use."""
        if qmp_sock[0] is None:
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
            qmp_sock[0] = f
        f = qmp_sock[0]
        f.write(json.dumps(command).encode() + b"\n")
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                return r
    print("[run_x86] " + " ".join(cmd), file=sys.stderr, flush=True)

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
            if "qmp" in st:
                r = qmp(st["qmp"])
                print("[qemu_run]           qmp %s -> %s" % (st["qmp"].get("execute"), json.dumps(r)[:120]),
                      file=sys.stderr, flush=True)
                if "error" in r:
                    ok = False
                    reason = "qmp %s failed: %s" % (st["qmp"].get("execute"), json.dumps(r["error"]))
                    break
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

    records = []
    if a.collect:
        pfx = a.collect.encode()
        for line in bytes(out).split(b"\n"):
            i = line.find(pfx)
            if i < 0:
                continue
            try:
                records.append(json.loads(line[i + len(pfx):].decode(errors="replace").strip()))
            except ValueError:
                ok = False
                reason = reason or "unparsable %s line: %r" % (a.collect, line[:120])
    if a.accel == "kvm":
        note = ("nested KVM, NOT hardware: seL4 ran as a KVM guest (QEMU -accel kvm -cpu %s) on %s; "
                "VT-x/EPT are the host's, nested" % (a.cpu, host_cpu()))
    else:
        note = "QEMU TCG emulation (-cpu %s) on %s host, NOT hardware" % (a.cpu, HOST)
    res = {"ok": ok, "reason": reason, "timings": timings, "token": token, "accel": a.accel,
           "environment": "nested-kvm" if a.accel == "kvm" else "tcg", "host_cpu": host_cpu(), "note": note}
    if a.collect:
        res["records"] = records
    if a.result:
        with open(a.result, "w") as f:
            json.dump(res, f, indent=1)
    print("[qemu_run] %s %s" % ("PASS" if ok else "FAIL", reason), file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
