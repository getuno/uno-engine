#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""fnd-crash on the QEMU stand (M1_SPEC §18 "Failures", owner: §18 acceptance): the guardian PD and the
Storage PD of a cell system image take ops over the data link, the machine gets `system_reset` at a
random moment, and scripts/fnd-crash.py checks every space after each reset.

    scripts/fnd-crash-qemu.sh --image wt/fnd-ds/cell-system/out/x86_64_generic-release-net-guardian-store \\
        --work ~/.cache/uno-vmm-build/fnd-accept/qemu --chunk 1 -- --crashes 100 --seed 1

- The image is copied into WORK/img once (the stand's own NVMe disk WORK/disk.img, --disk-mib, made
  blank on first use; it persists across chunks, so the journal grows over the whole series).
- On a host without QEMU, through scripts/fnd-crash-qemu.sh (the stand's container spark-stand:1; everything - QEMU,
  bridge, keeper, fnd-crash - runs inside it, ports are the container's own). Where there is no docker
  (the hardware server's Ubuntu): this script itself, `--accel kvm`, QEMU from PATH (docs/HW_STAGE_B_SPLIT.md).
- QEMU as cell-system/scripts/netcheck.py starts it (same machine, ports, NVMe), except: no
  `-no-reboot` and a QMP socket instead of `-monitor none`, so `system_reset` reboots the machine.
  Taken under ~/spark-qemu.lock for one chunk; between chunks the lock is free.
- The copy's keeper (`uno-repl-recv serve`, WORK/keeper, key file --keeper-key) runs for the whole
  series: the default durability is node+copy.
- examples/fndbridge gives fnd-crash host N's HTTP; the run is `--workload insert --permit-all`
  (builtin inserts: ops in cells are not on the image).
- Chunk K uses the space prefix `bank:q{K}c` (spaces of earlier chunks stay on the disk).

    scripts/fnd-crash-qemu.py reset --qmp SOCK       (what fnd-crash's --crash-cmd calls)
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "cell-system", "scripts"))


def qmp(sock, cmd):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(sock)
    f = s.makefile("rwb")
    json.loads(f.readline())  # greeting
    for c in ({"execute": "qmp_capabilities"}, {"execute": cmd}):
        f.write(json.dumps(c).encode() + b"\n")
        f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                break
        if "error" in r:
            raise SystemExit(f"qmp {c['execute']}: {r['error']}")
    s.close()


def watch_events(sock, path):
    """Every QMP event of the machine with the time (RESET carries guest=true when the guest reset itself)."""
    for _ in range(100):
        try:
            s = socket.socket(socket.AF_UNIX)
            s.connect(sock)
            break
        except OSError:
            time.sleep(0.1)
    else:
        return
    f = s.makefile("rwb")
    f.readline()
    f.write(b'{"execute": "qmp_capabilities"}\n')
    f.flush()
    with open(path, "a") as out:
        for line in f:
            r = json.loads(line)
            if "event" in r:
                out.write(json.dumps({"t": time.strftime("%H:%M:%S", time.gmtime()), "event": r["event"], "data": r.get("data")}) + "\n")
                out.flush()


def guest_resets(path):
    """QMP resets: `host` asked by us; every one is followed within a second by the guest's own reset
    (the boot path), so a guest reset counts as `unasked` only when no host reset came just before it."""
    r = {"host": 0, "guest": 0, "unasked": [], "panic": 0}
    if not os.path.exists(path):
        return r
    last_host = None
    for line in open(path):
        e = json.loads(line)
        h, m, sec = (int(x) for x in e["t"].split(":"))
        t = h * 3600 + m * 60 + sec
        if e["event"] == "RESET":
            if (e.get("data") or {}).get("guest"):
                r["guest"] += 1
                if last_host is None or not (0 <= t - last_host <= 3):
                    r["unasked"].append(e["t"])
                last_host = None
            else:
                r["host"] += 1
                last_host = t
        elif e["event"] == "GUEST_PANICKED":
            r["panic"] += 1
    return r


def others_qemu():
    out = subprocess.run(["pgrep", "-fa", "qemu-system"], capture_output=True, text=True).stdout
    return [l for l in out.splitlines() if l.strip() and "fnd-tools" not in l]


def wait_port(port, seconds):
    end = time.time() + seconds
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def run(a, rest):
    import netcheck  # noqa: E402
    import check as nlcheck  # noqa: E402  (netcheck put netlog/ on the path)

    work = os.path.abspath(a.work)
    img = os.path.join(work, "img")
    os.makedirs(work, exist_ok=True)
    if not os.path.isdir(img):
        shutil.copytree(a.image, img, ignore=shutil.ignore_patterns("netcheck-*"))
        print(f"[fnd-qemu] image copied: {a.image} -> {img}", flush=True)
    disk = os.path.join(work, "disk.img")
    if not os.path.exists(disk):
        import re
        name = re.search(r'partition_name="([^"]*)"', open(os.path.join(img, "blk", "fragment.xml")).read())
        netcheck.gpt_disk(disk, a.disk_mib, name.group(1) if name else "uno-fnd")
        print(f"[fnd-qemu] new disk {disk}: {a.disk_mib} MiB, blank partition", flush=True)
    os.environ["NETCHECK_DISK"] = disk

    # in the container the wrapper looked at the host; FND_QEMU_ALONGSIDE=1: a native run next to another user's QEMU
    # (the hardware server's Ubuntu under KVM, scripts/stand/d6-series.sh NATIVE=1; docs/HW_STAGE_B_SPLIT.md)
    busy = [] if a.in_container or os.environ.get("FND_QEMU_ALONGSIDE") == "1" else others_qemu()
    if busy:
        raise SystemExit("another QEMU runs on this machine, not starting:\n" + "\n".join(busy))
    lock = netcheck.qemu_lock()
    procs = []
    log = open(os.path.join(work, f"chunk{a.chunk}.log"), "a")
    try:
        keeper_dir = os.path.join(work, "keeper")
        os.makedirs(keeper_dir, exist_ok=True)
        if a.keeper_key:
            k = subprocess.Popen([os.path.join(a.bin, "uno-repl-recv"), "serve", "--dir", keeper_dir, "--addr", a.keeper_addr,
                                  "--key-file", a.keeper_key, "--quiet"], stdout=log, stderr=subprocess.STDOUT)
            procs.append(k)

        sock = os.path.join(work, "qmp.sock")
        if os.path.exists(sock):
            os.remove(sock)
        evsock = os.path.join(work, "qmp-events.sock")
        if os.path.exists(evsock):
            os.remove(evsock)
        real_popen = nlcheck.subprocess.Popen

        def popen(q, *args, **kw):
            if q and q[0].startswith("qemu-system"):
                q = [x for x in q if x != "-no-reboot"]
                i = q.index("-monitor")
                q[i:i + 2] = ["-qmp", f"unix:{sock},server=on,wait=off", "-qmp", f"unix:{evsock},server=on,wait=off"]
            return real_popen(q, *args, **kw)

        nlcheck.subprocess.Popen = popen
        try:
            qrun, _ = netcheck.start(img, f"crash{a.chunk}", {"port": a.port, "accel": a.accel, "timeout": 0})
        finally:
            nlcheck.subprocess.Popen = real_popen
        events = os.path.join(work, f"qmp-events-chunk{a.chunk}.log")
        threading.Thread(target=watch_events, args=(evsock, events), daemon=True).start()
        if not netcheck.wait_listening(qrun, 300):
            raise SystemExit("the broker never listened:\n" + netcheck.tail(qrun.serial_text()))
        print(f"[fnd-qemu] chunk {a.chunk}: system up after {time.monotonic() - qrun.t0:.1f} s", flush=True)

        env = dict(os.environ, SPARK_CELL_DATA=f"link:127.0.0.1:{a.port + 3}", SPARK_LINK_KEY=os.path.join(img, "link.key"),
                   FNDBRIDGE_ADDR=f"127.0.0.1:{a.bridge_port}", FNDBRIDGE_KINDS="bank", FNDBRIDGE_TIMEOUT_S=str(a.op_timeout))
        if a.keeper_key:
            env["SPARK_REPL_LOCAL"] = a.keeper_addr
        b = subprocess.Popen([os.path.join(a.bin, "examples", "fndbridge")], env=env, stdout=log, stderr=subprocess.STDOUT)
        procs.append(b)
        if not wait_port(a.bridge_port, 30):
            raise SystemExit("fndbridge did not listen")

        cmd = [sys.executable, os.path.join(HERE, "fnd-crash.py"), "--backend", "cmd", "--base", f"http://127.0.0.1:{a.bridge_port}/v1",
               "--crash-cmd", f"{sys.executable} {os.path.abspath(__file__)} reset --qmp {sock}",
               "--serve", os.path.join(a.bin, "uno-foundation-serve"), "--ticket", os.path.join(a.bin, "uno-ticket"),
               "--work", os.path.join(work, f"chunk{a.chunk}"), "--prefix", f"bank:q{a.chunk}t{time.strftime('%H%M', time.gmtime())}c",
               "--workload", "insert", "--permit-all", "--no-log", "--timeout", str(a.op_timeout + 10), "--ready-timeout", "600"] + rest
        print("[fnd-qemu] " + " ".join(cmd), flush=True)
        crash = subprocess.Popen(cmd)
        died = []

        def qemu_watch():
            # QEMU itself can die (10.11, chunk 7: QEMU 8.2.2 SIGSEGV in address_space_map - NVMe DMA racing a
            # system_reset). The node then looks silent and fnd-crash waits its whole ready timeout; say so and stop.
            rc_q = qrun.proc.wait()
            if crash.poll() is None:
                died.append(rc_q)
                if os.path.exists("core"):  # QEMU's cwd is the repo: keep the dump with the chunk, not in the tree
                    shutil.move("core", os.path.join(work, f"qemu-core-chunk{a.chunk}"))
                print(f"[fnd-qemu] chunk {a.chunk}: QEMU DIED (exit {rc_q}{', signal ' + str(-rc_q) if rc_q < 0 else ''}) - "
                      "an emulator failure, not the node's; stopping the chunk", flush=True)
                crash.terminate()

        threading.Thread(target=qemu_watch, daemon=True).start()
        rc = crash.wait()
        if died:
            rc = 3
        resets = guest_resets(events)
        print(f"[fnd-qemu] chunk {a.chunk}: QEMU events: {resets['host']} resets asked over QMP, {resets['guest']} by the guest, "
              f"UNASKED (the machine reset itself): {len(resets['unasked'])} {resets['unasked'][:10]}, {resets['panic']} guest panics (log {events})", flush=True)
        print(f"[fnd-qemu] chunk {a.chunk}: fnd-crash exit {rc}; console tail:\n" + netcheck.tail(qrun.serial_text(), 8), flush=True)
        qrun.close()
        return rc
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
        try:
            qrun.close()
        except Exception:
            pass
        if lock:
            lock.close()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "reset":
        p = argparse.ArgumentParser()
        p.add_argument("cmd")
        p.add_argument("--qmp", required=True)
        qmp(p.parse_args().qmp, "system_reset")
        return 0
    argv = sys.argv[1:]
    rest = []
    if "--" in argv:
        i = argv.index("--")
        argv, rest = argv[:i], argv[i + 1:]
    C = os.path.expanduser("~/.cache/uno-vmm-build/fnd-accept")
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--bin", default=os.path.join(os.environ.get("CARGO_TARGET_DIR", os.path.join(C, "target")), "release"))
    p.add_argument("--chunk", type=int, required=True)
    p.add_argument("--disk-mib", type=int, default=1024)
    p.add_argument("--port", type=int, default=41500)
    p.add_argument("--bridge-port", type=int, default=8795)
    p.add_argument("--accel", default=os.environ.get("QEMU_ACCEL", "tcg"))
    p.add_argument("--op-timeout", type=int, default=60)
    p.add_argument("--keeper-key", help="the copy's keeper key file (uno-repl-recv --key-file); none: no keeper, durability degrades to node")
    p.add_argument("--keeper-addr", default="127.0.0.1:8791")
    p.add_argument("--in-container", action="store_true", help="started by fnd-crash-qemu.sh (QEMU only in Docker)")
    return run(p.parse_args(argv), rest)


if __name__ == "__main__":
    sys.exit(main())
