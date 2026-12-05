#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm V2: end-to-end check of snapshot / restore of a running Linux guest on seL4 (QEMU TCG).

Run with `python3 -I scripts/v2/snap_run.py ...` (stdlib only; `make v2-snap-run` does it).
`--negative-fpu N`: negative control, in-place cycles WITHOUT restoring the guest FPU/SIMD state.

Instance A (fresh boot):
  1. log in; start a counter process (integer, +1 every 0.2 s) and a floating-point process (awk:
     x += 0.25 per step, prints "n x"; x == n/4 must hold, so lost FPU/SIMD state shows up);
     write a token to the disk.
  2. sleep+wake in place, three ways (snapshot to file, guest destroyed, restored):
       Ctrl-] s  eager from the file;  Ctrl-] w  eager from the RAM store (file read into VMM
       memory first, like the page cache);  Ctrl-] z  lazy from the RAM store (a page is loaded
       and mapped on the guest's first touch).
     A command typed together with the wake request must answer.
  3. hibernate (Ctrl-] h): snapshot to file, QEMU powers off; the disk is cloned (APFS clonefile,
     like the reflink copy on the node).
Instance B (new QEMU, same image): restore=<file> (eager) -> the same processes keep running.
Instance C (new QEMU): restore-lazy=<file> from the same file on a second disk clone.
After every wake: shell answers, same counter PID alive and continuing from where it was, FP
invariant holds, ping to the host gateway, a NEW TCP connection (HTTP GET to a server on the
Mac), disk read (old token, after dropping the page cache) and write (checked from the host).

All timings are QEMU TCG emulation on a development machine, NOT hardware.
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
import shutil
import signal
import subprocess
import sys
import threading
import time

HOST = "Apple M3" if sys.platform == "darwin" else platform.system() + " " + platform.machine()
FATAL = re.compile(rb"(Kernel panic|MON\|ERROR|KERNEL PANIC|seL4 root server abort|Unhandled fault|"
                   rb"VMM\|ERROR|LDR\|ERROR|BUG: |Oops|rcu: INFO|Call trace:)")


class Fail(Exception):
    pass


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
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = ("UNO_V2_HTTP_%s_%s\n" % (token, self.path.strip("/"))).encode()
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


class Qemu:
    def __init__(self, name, img, disk, semihost_args, log_path, cwd):
        self.name = name
        cmd = ["qemu-system-aarch64", "-machine", "virt,virtualization=on,secure=off", "-accel", "tcg",
               "-cpu", "cortex-a53", "-m", "size=2G", "-nographic", "-serial", "mon:stdio",
               "-semihosting-config", "enable=on,target=native,userspace=on," +
               ",".join("arg=" + a for a in ["uno-vmm"] + semihost_args),
               "-device", "loader,file=%s,addr=0x70000000,cpu-num=0" % img,
               "-global", "virtio-mmio.force-legacy=false",
               "-drive", "file=%s,format=raw,if=none,id=hd" % disk,
               "-device", "virtio-blk-device,drive=hd,bus=virtio-mmio-bus.1",
               "-device", "virtio-net-device,netdev=netdev0,bus=virtio-mmio-bus.0",
               "-netdev", "user,id=netdev0"]
        self.t0 = time.monotonic()
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  bufsize=0, start_new_session=True, cwd=cwd)
        self.out = bytearray()
        self.pos = 0
        self.log = open(log_path, "wb")
        self.timings = []

    def pump(self, deadline):
        rem = max(0.0, deadline - time.monotonic())
        r, _, _ = select.select([self.p.stdout], [], [], min(rem, 0.05))
        if r:
            chunk = os.read(self.p.stdout.fileno(), 65536)
            if not chunk:
                return False
            self.out.extend(chunk)
            self.log.write(chunk)
            self.log.flush()
        return self.p.poll() is None or bool(r)

    def expect(self, rx, timeout, name=None):
        rx = re.compile(rx.encode() if isinstance(rx, str) else rx)
        deadline = time.monotonic() + timeout
        eof = False
        open_ended = rx.pattern.endswith((b"*)", b"+)", b"*", b"+"))
        while True:
            buf = bytes(self.out[self.pos:])
            m = rx.search(buf)
            # A pattern that ends in an open-ended group (\d+, \w*, ...) can match a line that is cut
            # short ("ALIVE=" before the "y", "C0=3" before the "4"); which reads split a line depends on
            # host speed. When such a match reaches the end of what we have read, wait for more output
            # (a line is always followed by CR LF); accept at once only if QEMU is gone or the deadline is up.
            pending = bool(m and m.end() == len(buf) and open_ended and not eof and time.monotonic() < deadline)
            if pending:
                m = None
            if m:
                self.pos += m.end()
                t = time.monotonic() - self.t0
                if name:
                    self.timings.append({"step": name, "t_s": round(t, 3)})
                    print("[snap_run] %-2s %8.3f s  %s" % (self.name, t, name), file=sys.stderr, flush=True)
                return m
            fm = FATAL.search(bytes(self.out))
            if fm:
                raise Fail("%s: fatal marker in output: %r" % (self.name, fm.group(0).decode(errors="replace")))
            if time.monotonic() >= deadline:
                raise Fail("%s: timeout waiting for %r (%s)" % (self.name, rx.pattern, name))
            if not self.pump(deadline):
                if pending:
                    eof = True
                    continue
                raise Fail("%s: QEMU exited (code %s) waiting for %r" % (self.name, self.p.poll(), rx.pattern))

    def send(self, text):
        for ch in text.encode():
            # ~500 chars/s: the console RX path has small buffers
            self.p.stdin.write(bytes([ch]))
            self.p.stdin.flush()
            end = time.monotonic() + 0.002
            while time.monotonic() < end:
                self.pump(end)

    def cmd(self, line, expect, timeout=30, name=None):
        self.send(line + "\n")
        return self.expect(expect, timeout, name)

    def wait_exit(self, timeout):
        deadline = time.monotonic() + timeout
        while self.p.poll() is None and time.monotonic() < deadline:
            self.pump(deadline)
        while self.pump(time.monotonic() + 0.1):
            pass
        return self.p.poll()

    def stop(self):
        end = time.monotonic() + 0.3
        while time.monotonic() < end and self.pump(end):
            pass
        if self.p.poll() is None:
            try:
                os.killpg(self.p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
                self.p.wait()
        self.log.close()

    def vmm_lines(self):
        return [l for l in bytes(self.out).decode(errors="replace").splitlines() if "UNO_SNAP" in l]


def parse_vmm(lines):
    """Pick the VMM's own measurements (CNTPCT, i.e. host time under TCG) out of its log lines."""
    r = {}
    for l in lines:
        m = re.search(r"saved: stop (\d+) us, capture (\d+) us, write (\d+) ms \((\d+) of (\d+) pages, (\d+) KiB\)", l)
        if m:
            r.update(stop_us=int(m[1]), capture_us=int(m[2]), save_write_ms=int(m[3]), pages_saved=int(m[4]),
                     pages_total=int(m[5]), file_kib=int(m[6]))
        m = re.search(r"restored: header\+state (\d+) us, RAM (\d+) ms \((\d+) pages, (\d+) KiB\), "
                      r"vCPU\+devices (\d+) us, total (\d+) ms", l)
        if m:
            r.update(restore_state_us=int(m[1]), restore_ram_ms=int(m[2]), restore_pages=int(m[3]),
                     restore_read_kib=int(m[4]), restore_vcpu_dev_us=int(m[5]), restore_total_ms=int(m[6]))
        m = re.search(r"first guest output (\d+) us after resume, (\d+) us after restore start, (\d+) pages "
                      r"loaded on demand so far \((\d+) guest faults \+ (\d+) VMM accesses\)", l)
        if m:
            r.update(first_output_after_resume_us=int(m[1]), first_output_after_restore_start_us=int(m[2]),
                     pages_loaded_before_first_output=int(m[3]), guest_faults_before_first_output=int(m[4]),
                     vmm_touches_before_first_output=int(m[5]))
        m = re.search(r"store: snapshot file read into RAM in (\d+) ms \((\d+) KiB\)", l)
        if m:
            r.update(store_load_ms=int(m[1]), store_kib=int(m[2]))
        m = re.search(r"guest RAM unmapped from stage-2 in (\d+) ms", l)
        if m:
            r.update(unmap_ms=int(m[1]))
        m = re.search(r"VM RAM mapped: (\d+) pages, (\d+) page tables, (\d+) ms", l)
        if m:
            r.update(vm_ram_map_pages=int(m[1]), vm_ram_map_ms=int(m[3]))
        m = re.search(r"lazy: loaded the remaining (\d+) pages \((\d+) by guest faults, (\d+) by VMM", l)
        if m:
            r.update(lazy_remaining_pages=int(m[1]), lazy_faults_total=int(m[2]), lazy_vmm_touches_total=int(m[3]))
        m = re.search(r"QEMU TCG workaround: waited (\d+) ms", l)
        if m:
            r.update(qemu_counter_wait_ms=int(m[1]))
        m = re.search(r"lazy: (\d+) pages loaded on demand", l)
        if m:
            r.update(lazy_pages_loaded=int(m[1]))
    return r


class Guest:
    """Checks on the guest side, shared by all instances."""

    def __init__(self, q, tok, port, state):
        self.q, self.tok, self.port, self.st = q, tok, port, state

    def counter(self, tag):
        m = self.q.cmd("echo %s=$(cat /tmp/cnt) PID=$(cat /tmp/cnt.pid) ALIVE=$(kill -0 $(cat /tmp/cnt.pid) && echo y)" % tag,
                       r"%s=(\d+) PID=(\d+) ALIVE=(\w*)" % tag, name="counter " + tag)
        n, pid, alive = int(m[1]), int(m[2]), m[3].decode()
        if pid != self.st["pid"] or alive != "y":
            raise Fail("counter process gone: pid %d alive=%r (expected %d)" % (pid, alive, self.st["pid"]))
        return n

    def fp(self, tag):
        m = self.q.cmd("echo %s $(tail -n 1 /tmp/fp) FPALIVE=$(kill -0 $(cat /tmp/fp.pid) && echo y) "
                       "SIMD=$(wc -c < /tmp/fpc) BAD=$(grep -c BAD /tmp/fpc) SIMDALIVE=$(kill -0 $(cat /tmp/fpc.pid) && echo y)"
                       % tag, r"%s (\d+) ([0-9.]+) FPALIVE=(\w*) SIMD=(\d+) BAD=(\d+) SIMDALIVE=(\w*)" % tag,
                       name="fp " + tag)
        n, x = int(m[1]), float(m[2])
        if m[3].decode() != "y" or abs(x * 4 - n) > 1e-6:
            raise Fail("floating-point process broken: n=%d x=%s alive=%s (x must be n/4)" % (n, x, m[3]))
        if m[5] != b"0" or m[6].decode() != "y":
            raise Fail("SIMD-register process (fpcheck) broken: BAD=%s alive=%s" % (m[5], m[6]))
        self.st.setdefault("simd_progress", []).append(int(m[4]))
        return n

    def network_and_disk(self, tag):
        q = self.q
        q.cmd("ping -c 2 -W 3 10.0.2.2 >/dev/null && echo PING_OK_$((40+2))", r"PING_OK_42", 40, "ping after " + tag)
        q.cmd("wget -q -T 10 -O - http://10.0.2.2:%d/%s" % (self.port, tag),
              r"UNO_V2_HTTP_%s_%s" % (self.tok, tag), 40, "new HTTP connection after " + tag)
        # disk: old file after dropping the page cache (really read through virtio-blk), new file
        q.cmd("sync; echo 3 > /proc/sys/vm/drop_caches; cat /mnt/a.txt; echo D_$((1+1))_%s > /mnt/%s.txt && sync && "
              "echo 3 > /proc/sys/vm/drop_caches && cat /mnt/%s.txt" % (self.tok, tag, tag),
              r"UNO_V2_DISK_A_%s[\s\S]*D_2_%s" % (self.tok, self.tok), 40, "disk read+write after " + tag)


def wake_cycle(g, key, tag, res):
    """Sleep+wake in place: request together with a command; the answer proves the guest is back."""
    q = g.q
    c0 = g.counter("C0_" + tag)
    f0 = g.fp("F0_" + tag)
    t_send = time.monotonic()
    q.send("\x1d" + key + "echo PONG_%s_$((6*7))\n" % tag)
    q.expect(r"UNO_SNAP saved", 300, "snapshot saved (" + tag + ")")
    q.expect(r"UNO_SNAP guest resumed", 300, "restored (" + tag + ")")
    t_resumed = time.monotonic()
    q.expect(r"PONG_%s_42" % tag, 60, "first answer after wake (" + tag + ")")
    t_answer = time.monotonic()
    c1 = g.counter("C1_" + tag)
    if not (c0 <= c1 <= c0 + 25):
        raise Fail("counter did not continue from where it was: %d -> %d" % (c0, c1))
    f1 = g.fp("F1_" + tag)
    if f1 < f0:
        raise Fail("FP process went back: %d -> %d" % (f0, f1))
    g.network_and_disk(tag)
    time.sleep(1.0)
    c2 = g.counter("C2_" + tag)
    if c2 <= c1:
        raise Fail("counter stopped after wake: %d -> %d" % (c1, c2))
    lines = q.vmm_lines()
    start = max(i for i, l in enumerate(lines) if "UNO_SNAP request" in l)
    vm = parse_vmm(lines[start:])
    for l in lines[start:]:
        m = re.search(r"UNO_SNAP file (\S+)", l)
        if m and os.path.exists(m[1]):
            os.remove(m[1])  # checked by this restore; keep only the hibernation file on disk
    res[tag] = dict(vm, counter=[c0, c1, c2], fp_steps=[f0, f1],
                    host_request_to_resumed_s=round(t_resumed - t_send, 3),
                    host_resumed_to_answer_s=round(t_answer - t_resumed, 3))


def negative_fpu(a):
    out = os.path.abspath(a.out)
    run = os.path.join(out, "run-negative")
    shutil.rmtree(run, ignore_errors=True)
    os.makedirs(run)
    disk = os.path.join(run, "disk.img")
    subprocess.run([os.path.join(a.sddf, "tools", "mkvirtdisk"), disk, "1", "512", a.disk_size, "GPT"],
                   check=True, stdout=subprocess.DEVNULL)
    q = Qemu("N", os.path.abspath(a.img), disk, ["debug-skip-fpu", "snapfile=" + os.path.join(run, "snap")],
             os.path.join(run, "n.log"), run)
    broken_at = None
    try:
        q.expect(r"login: ", a.timeout, "N: login")
        q.send("root\n")
        q.expect(r"# ", 30)
        q.cmd("(/root/fpcheck > /tmp/fpc; echo EXIT=$? >> /tmp/fpc) & sleep 2; echo GO$((1+1))", r"GO2", 30)
        for i in range(a.negative_fpu):
            q.send("\x1ds")
            q.expect(r"UNO_SNAP guest resumed", 300, "N: cycle %d without FPU restore" % (i + 1))
            m = q.cmd("sleep 2; echo BAD=$(grep -c BAD /tmp/fpc)", r"BAD=(\d+)", 60)
            for f in os.listdir(run):
                if f.startswith("snap."):
                    os.remove(os.path.join(run, f))
            if m[1] != b"0":
                broken_at = i + 1
                break
    finally:
        q.stop()
    caps = [l for l in q.vmm_lines() if "captured vCPU" in l]
    res = {"note": "negative control, QEMU TCG", "cycles_run": broken_at or a.negative_fpu,
           "simd_process_broken_at_cycle": broken_at, "captures": caps}
    with open(os.path.join(out, "snap-negative-fpu.json"), "w") as f:
        json.dump(res, f, indent=1)
    print("[snap_run] negative control: %s" % ("SIMD-register process broken at cycle %d without FPU restore"
                                                % broken_at if broken_at else "not broken in %d cycles" % a.negative_fpu),
          file=sys.stderr)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sddf", required=True)
    ap.add_argument("--disk-size", default="16777216")
    ap.add_argument("--timeout", type=float, default=240)
    ap.add_argument("--no-lazy", action="store_true", help="skip the lazy restore cycle and instance C")
    ap.add_argument("--negative-fpu", type=int, metavar="N",
                    help="negative control: up to N in-place cycles WITHOUT restoring the guest FPU/SIMD state "
                         "(what stock seL4 allows); reports whether the SIMD-register process breaks")
    a = ap.parse_args()
    if a.negative_fpu:
        return negative_fpu(a)

    out = os.path.abspath(a.out)
    run = os.path.join(out, "run")
    shutil.rmtree(run, ignore_errors=True)
    os.makedirs(run)
    tok = secrets.token_hex(6)
    srv = start_http(tok)
    port = srv.server_address[1]
    disk = os.path.join(run, "disk-a.img")
    subprocess.run([os.path.join(a.sddf, "tools", "mkvirtdisk"), disk, "1", "512", a.disk_size, "GPT"],
                   check=True, stdout=subprocess.DEVNULL)
    img = os.path.abspath(a.img)
    res = {"note": "QEMU TCG emulation on %s host, NOT hardware" % HOST, "token": tok}
    ok, reason = True, ""
    q = None
    lazy = not a.no_lazy
    try:
        # ---- instance A: boot, workload, wake cycles, hibernate ----
        q = Qemu("A", img, disk, ["snapfile=" + os.path.join(run, "snap-a")], os.path.join(run, "a.log"), run)
        q.expect(r"login: ", a.timeout, "A: login prompt (fresh boot)")
        q.send("root\n")
        q.expect(r"# ", 30, "A: shell")
        st = {}
        g = Guest(q, tok, port, st)
        m = q.cmd("(i=0; while :; do i=$((i+1)); echo $i > /tmp/cnt; sleep 0.2; done) & echo $! > /tmp/cnt.pid; "
                  "echo CPID=$(cat /tmp/cnt.pid)", r"CPID=(\d+)", name="A: counter started")
        st["pid"] = int(m[1])
        q.cmd("nice -n 19 awk 'BEGIN{x=0.0; n=0; while(1){x+=0.25; n++; if(n%20000==0){printf \"%d %.2f\\n\", n, x >> "
              "\"/tmp/fp\"; fflush(\"/tmp/fp\")}}}' & echo $! > /tmp/fp.pid; sleep 3; echo FPID=$(cat /tmp/fp.pid)",
              r"FPID=(\d+)", name="A: FP process started")
        q.cmd("(/root/fpcheck > /tmp/fpc; echo EXIT=$? >> /tmp/fpc) & sleep 0.2; pidof fpcheck > /tmp/fpc.pid; "
              "echo SPID=$(cat /tmp/fpc.pid)", r"SPID=(\d+)", name="A: SIMD-register process started")
        q.cmd("echo UNO_V2_DISK_A_''%s > /mnt/a.txt && sync && cat /mnt/a.txt" % tok,
              r"UNO_V2_DISK_A_%s" % tok, name="A: disk token written")
        g.fp("F_A")
        cycles = [("s", "eager"), ("w", "warm")] + ([("z", "lazy")] if lazy else [])
        for key, tag in cycles:
            wake_cycle(g, key, tag, res)
        cnt_hib = g.counter("C_HIB")
        q.send("\x1dh")
        q.expect(r"UNO_SNAP hibernated", 300, "A: hibernated to file")
        rc = q.wait_exit(30)
        if rc != 0:
            raise Fail("instance A: QEMU exit code %s after hibernate" % rc)
        lines = q.vmm_lines()
        res["hibernate"] = parse_vmm(lines[max(i for i, l in enumerate(lines) if "UNO_SNAP request" in l):])
        res["A_boot"] = parse_vmm(lines[:3])
        res["A_timings"] = q.timings
        q.stop()
        q = None
        snapfile = os.path.join(run, "snap-a.%d" % len(cycles))
        if not os.path.exists(snapfile):
            raise Fail("no snapshot file %s" % snapfile)
        res["snapshot_file_bytes"] = os.path.getsize(snapfile)
        # the disk as it was at hibernation, cloned for each new instance (reflink on APFS)
        for d in ("disk-b.img", "disk-c.img"):
            # macOS: cp -c = APFS clonefile; Linux: cp --reflink=auto (a plain copy if the fs has no reflink)
            subprocess.run(["cp", "-c" if sys.platform == "darwin" else "--reflink=auto", disk, os.path.join(run, d)], check=True)

        # ---- instances B (eager) and C (lazy): restore in a NEW QEMU ----
        for name, mode in (("B", "restore"), ("C", "restore-lazy"))[: 2 if lazy else 1]:
            d = os.path.join(run, "disk-%s.img" % name.lower())
            # qemu-counter-wait: QEMU TCG cannot fire the virtual timer with a "negative" CNTVOFF
            # (this new system's counter is behind the guest's); the VMM waits, outside the wake time.
            q = Qemu(name, img, d, ["qemu-counter-wait", "%s=%s" % (mode, snapfile),
                                    "snapfile=" + os.path.join(run, "snap-" + name.lower())],
                     os.path.join(run, name.lower() + ".log"), run)
            t0 = time.monotonic()
            q.expect(r"UNO_SNAP guest resumed from", a.timeout, "%s: guest resumed from file (%s)" % (name, mode))
            t_res = time.monotonic()
            q.send("echo PONG_%s_$((6*7))\n" % name)
            q.expect(r"PONG_%s_42" % name, 60, "%s: first answer" % name)
            t_ans = time.monotonic()
            g = Guest(q, tok, port, st)
            c1 = g.counter("C1_" + name)
            if not (cnt_hib <= c1 <= cnt_hib + 25):
                raise Fail("%s: counter did not continue from the hibernated value: %d -> %d" % (name, cnt_hib, c1))
            g.fp("F1_" + name)
            g.network_and_disk(name.lower())
            time.sleep(1.0)
            c2 = g.counter("C2_" + name)
            if c2 <= c1:
                raise Fail("%s: counter stopped: %d -> %d" % (name, c1, c2))
            q.cmd("sync && echo SYNCED_$((3+4))", r"SYNCED_7", 30)
            res[name] = dict(parse_vmm(q.vmm_lines()), counter=[cnt_hib, c1, c2],
                             host_qemu_start_to_resumed_s=round(t_res - t0, 3),
                             host_note="QEMU start to resumed includes seL4 boot and the QEMU counter wait",
                             host_resumed_to_answer_s=round(t_ans - t_res, 3), timings=q.timings)
            q.stop()
            q = None
            # the disk of that instance, seen from the host
            for f, want in (("a.txt", "UNO_V2_DISK_A_" + tok), ("%s.txt" % name.lower(), "D_2_" + tok)):
                r = subprocess.run("MTOOLS_SKIP_CHECK=1 mtype -i '%s@@1M' ::/%s" % (d, f), shell=True,
                                   capture_output=True, text=True)
                if want not in r.stdout:
                    raise Fail("%s: host does not see %s in %s on the disk (%r)" % (name, want, f, r.stdout[:80]))
            print("[snap_run] %s: disk checked from the host" % name, file=sys.stderr)
    except Fail as e:
        ok, reason = False, str(e)
    finally:
        if q:
            q.stop()
        srv.shutdown()

    res.update(ok=ok, reason=reason)
    if ok:  # keep the logs; the hibernation file (~110 MB) and disk clones only matter for a failure
        for f in os.listdir(run):
            if f.endswith(".img") or f.startswith("snap-"):
                os.remove(os.path.join(run, f))
    with open(os.path.join(out, "snap-run.json"), "w") as f:
        json.dump(res, f, indent=1)
    print("[snap_run] %s %s" % ("PASS" if ok else "FAIL", reason), file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
