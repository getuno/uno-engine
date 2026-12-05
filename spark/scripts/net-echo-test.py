#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Boot an image with virtio-net (QEMU user net), wait for a marker, then do TCP request/response
round trips from the host and report latency. Usage:
  python3 -I scripts/net-echo-test.py <loader.img> <marker> <guest_ip> <guest_port> <payload> [n]
"""
import os, socket, subprocess, sys, tempfile, time

img, marker, gip, gport, payload = sys.argv[1:6]
payload = payload.encode().decode("unicode_escape")  # allow \r\n in the argument
n = int(sys.argv[6]) if len(sys.argv) > 6 else 50
hport = 18000 + int(gport) % 1000
log = tempfile.NamedTemporaryFile(delete=False, suffix=".log")
cmd = ["qemu-system-aarch64", "-machine", "virt,virtualization=on", "-cpu", "cortex-a53", "-m", "size=2G",
       "-serial", "mon:stdio", "-nographic", "-display", "none",
       "-device", f"loader,file={img},addr=0x70000000,cpu-num=0",
       "-global", "virtio-mmio.force-legacy=false",
       "-device", "virtio-net-device,netdev=netdev0,bus=virtio-mmio-bus.0",
       "-netdev", f"user,id=netdev0,hostfwd=tcp:127.0.0.1:{hport}-{gip}:{gport}"]
t_launch = time.time()
q = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
try:
    deadline = time.time() + 60
    while time.time() < deadline:
        if marker.encode() in open(log.name, "rb").read():
            break
        time.sleep(0.05)
    else:
        print("marker not seen"); raise SystemExit(1)
    t_ready = time.time()
    print(f"guest ready (marker seen) {t_ready - t_launch:.3f} s after QEMU launch")
    lat = []
    first = None
    for i in range(n):
        t0 = time.time()
        s = socket.create_connection(("127.0.0.1", hport), timeout=10)
        s.sendall(payload.encode() if payload.endswith("\r\n\r\n") else payload.encode() + b"\n")
        data = b""
        s.settimeout(10)
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if not payload.startswith("GET") and payload.encode() in data:
                    break  # echo: got our bytes back; HTTP: read until the server closes
        except socket.timeout:
            pass
        s.close()
        lat.append(time.time() - t0)
        if first is None:
            first = data
    lat_ms = sorted(x * 1000 for x in lat)
    print("first response:", first[:300])
    print(f"connect+request+response over {n} runs: median {lat_ms[len(lat_ms)//2]:.2f} ms, "
          f"p90 {lat_ms[int(len(lat_ms)*0.9)]:.2f} ms, min {lat_ms[0]:.2f} ms (QEMU TCG + slirp, host loopback)")
finally:
    q.terminate(); q.wait()
    out = open(log.name, "rb").read().decode(errors="replace")
    os.unlink(log.name)
    tail = [l for l in out.splitlines() if not l.startswith("LDR")][-12:]
    print("--- guest log tail ---"); print("\n".join(tail))
