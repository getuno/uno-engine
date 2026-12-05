#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Uno Spark netlog: end-to-end checks in QEMU (q35 + intel-iommu + igb at PCI 02:00.0, as on the server).

  check.py user  DIR [--expect hello|spike]   QEMU user networking, UDP 127.0.0.1:PORT forwarded to the
                                              guest; netlog/client.py reads the whole console log, the log
                                              is checked, RESET must end QEMU
  check.py wire  DIR                          this script is the wire (QEMU -netdev socket): it plays
                                              the gateway and a client outside the subnet with the
                                              hardware layout's example addresses, sends garbage, forged and
                                              replayed packets, tries to poison the ARP cache, then
                                              resets. The image must be built with the hardware
                                              addresses (make net-wire-check does that)
  check.py ownerreset DIR                     cells spike built with SPARK_NET=1 and an end-of-run reset
                                              (SPARK_FB): the client only reads; the manager asks netlog
                                              for the reset, which must come after the client has the tail
  check.py b1net DIR                          batch-1 spike (SPARK_B1=1) with SPARK_NET=1: the watchdog PD owns
                                              the reset ports. A client's RESET mid-run must go through
                                              it; without one the run ends the batch's way and the client
                                              has the whole log
  check.py deadman DIR                        nobody talks to it: netlog must reset the machine itself
  check.py dmafault DIR                       image built with SPARK_NET_SELFTEST=dma-fault on a debug
                                              kernel: the kernel must report IOMMU faults for the NIC
                                              and nothing may be received
  check.py msix  DIR                          image built with SPARK_NET_MSIX: the self-test line
  check.py noiommu DIR                        the kernel runs WITHOUT an IOMMU (NETCHECK_IOMMU=none: the machine
                                              has none; or it has one and NETCHECK_QEMU_EXTRA makes the
                                              kernel drop it): netlog must say so, must not start the NIC -
                                              not one frame on the wire - and the dead-man timer must reset
                                              the machine (image built with SPARK_NET_DEADMAN_S)

DIR holds sel4_32.elf, loader.img, netlog.key and netlog.json (hello/ or cells/ build with SPARK_NET=1).
Environment: NETCHECK_IOMMU=intel-iommu,aw-bits=48 replaces the IOMMU device (the 4-level check), =none
leaves it out; NETCHECK_QEMU_EXTRA="-append disable_iommu" adds QEMU arguments (noiommu mode only);
NETCHECK_KERNEL_SAYS=<regex> (noiommu mode): the debug kernel's log must have this line;
QEMU_MEM=12G gives the machine more than its 2 GiB (an image with a large guardian heap, docs/HW_STAGE_B_SPLIT.md);
above 2 GiB the CPU gets 35 address bits and a 1 GiB 64-bit PCI hole, so the NVMe's BAR0 stays put (machine_args).
Options: --accel tcg|kvm (default $QEMU_ACCEL or tcg), --port N (host UDP port, default 41100; wire
mode also uses N+1 and N+2), --timeout S, --keep (leave the logs in DIR/netcheck-<mode>/).
Exit 0 = PASS. Every QEMU started here is killed on the way out.
"""
import hashlib
import hmac
import json
import os
import random
import re
import select
import shlex
import socket
import struct
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "netlog"))
import client as nl  # noqa: E402  (netlog/client.py: the client and the wire format)

NIC_MAC = "52:54:00:12:34:56"
BCAST = b"\xff" * 6


def die(msg):
    sys.stderr.write("check.py: %s\n" % msg)
    sys.exit(2)


MEM_DEFAULT = "2G"
PHYS_BITS = 35            # SeaBIOS pads the 64-bit window from 36 address bits on (see machine_args)
HOLE64 = 1 << 30          # the 64-bit PCI hole QEMU reserves above RAM with that limit (q35's default is 32 GiB)
MIB = 1 << 20


def mem_bytes(mem):
    """QEMU's -m size ("2G", "512M", "2048" = MiB, "size=12G") in bytes."""
    m = re.fullmatch(r"(?:size=)?(\d+)([KMGT]?)i?B?", mem.strip(), re.I)
    if not m:
        die("QEMU_MEM=%s: want a size such as 2G, 12G or 4096M" % mem)
    unit = {"": MIB, "K": 1 << 10, "M": MIB, "G": 1 << 30, "T": 1 << 40}[m.group(2).upper()]
    return int(m.group(1)) * unit


def machine_args(cpu, mem):
    """(cpu, extra QEMU args) for a machine with `mem` of RAM. Up to 2 GiB: unchanged (the machine every result so far
    ran on). Above 2 GiB q35 puts the RAM past 2 GiB at 4 GiB, and SeaBIOS 1.16 (the stand's QEMU 8.2.2) then moves
    every 64-bit BAR - the NVMe's at 00:04.0 - to the top of the CPU's physical address space when the CPU has 36 or
    more address bits (KVM's -cpu host on a Xeon with 46 bits: BAR0 0x380000000000). The image maps BAR0 at a fixed
    address (cell-system/Makefile SPARK_NVME_BAR0 = 0xfea10000, where SeaBIOS puts it on the 2 GiB machine), the NVMe
    driver refuses the mismatch ("BAR0 ... but the mapped region is 0xfea10000: not starting"), and storage, guardian
    and everything waiting for them never come up: the gateway sees a silent link (12.11, image h2, 4-8 GiB). With 35
    address bits SeaBIOS leaves the BARs where the 2 GiB machine has them; the 64-bit PCI hole shrinks to 1 GiB so
    QEMU's address space (RAM from 4 GiB on + the hole) fits in the 32 GiB those bits give: up to 29 GiB of RAM.
    A QEMU_CPU that names its own phys-bits is left alone."""
    size = mem_bytes(mem)
    if size <= 2 << 30 or "phys-bits" in cpu:
        return cpu, []
    top = (4 << 30) + size - (2 << 30) + HOLE64
    if top > 1 << PHYS_BITS:
        die("QEMU_MEM=%s: more than %d GiB of RAM does not fit %d address bits, and with more bits SeaBIOS moves the "
            "NVMe's BAR0 away from the image's SPARK_NVME_BAR0" % (mem, ((1 << PHYS_BITS) - HOLE64 - (2 << 30)) >> 30, PHYS_BITS))
    bits = "host-phys-bits-limit=%d" % PHYS_BITS if cpu.split(",")[0] == "host" else "phys-bits=%d" % PHYS_BITS
    return cpu + "," + bits, ["-global", "q35-pcihost.pci-hole64-size=%d" % HOLE64]


class Run:
    """One QEMU with the server's PCI layout: the NIC behind the second of two root ports = 02:00.0."""

    def __init__(self, d, mode, accel, netdev, timeout, extra=()):
        self.dir = d
        for f in ("sel4_32.elf", "loader.img", "netlog.key", "netlog.json"):
            if not os.path.isfile(os.path.join(d, f)):
                die("%s missing in %s (build with SPARK_NET=1)" % (f, d))
        self.cfg = json.load(open(os.path.join(d, "netlog.json")))
        self.work = os.path.join(d, "netcheck-" + mode)
        os.makedirs(self.work, exist_ok=True)
        self.serial = os.path.join(self.work, "serial.log")
        for f in (self.serial,):
            if os.path.exists(f):
                os.remove(f)
        cpu = "host" if accel == "kvm" else "qemu64,+fsgsbase,+pdpe1gb,+xsaveopt,+xsave"
        cpu = os.environ.get("QEMU_CPU", cpu)
        mem = os.environ.get("QEMU_MEM") or MEM_DEFAULT
        cpu, big = machine_args(cpu, mem)
        iommu = os.environ.get("NETCHECK_IOMMU", "intel-iommu")
        if (iommu == "none" or os.environ.get("NETCHECK_QEMU_EXTRA")) and mode != "noiommu":
            die("NETCHECK_IOMMU=none and NETCHECK_QEMU_EXTRA are for the noiommu mode only")
        q = ["qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu, "-m", mem, "-smp", "1",
             "-display", "none", "-no-reboot"] + big + ([] if iommu == "none" else ["-device", iommu]) + [
             "-serial", "file:" + self.serial, "-monitor", "none",
             "-device", "pcie-root-port,id=rp1,bus=pcie.0,chassis=1,addr=0x1c.0,multifunction=on",
             "-device", "pcie-root-port,id=rp2,bus=pcie.0,chassis=2,addr=0x1c.1",
             "-netdev", netdev, "-device", "igb,netdev=n0,bus=rp2,mac=" + NIC_MAC,
             "-kernel", os.path.join(d, "sel4_32.elf"), "-initrd", os.path.join(d, "loader.img")]
        q += list(extra)  # the caller's devices (cell-system/scripts/netcheck.py: the NVMe of a SPARK_STORAGE=1 image)
        q += shlex.split(os.environ.get("NETCHECK_QEMU_EXTRA", ""))
        if os.environ.get("NETCHECK_RTC"):
            # TESTS ONLY (GAPS D5): the server's clock wrong on purpose, e.g. NETCHECK_RTC=2026-11-10T02:00:00
            q += ["-rtc", "base=" + os.environ["NETCHECK_RTC"]]
        self.iommu = iommu + (" + " + os.environ["NETCHECK_QEMU_EXTRA"] if os.environ.get("NETCHECK_QEMU_EXTRA") else "")
        self.qlog = open(os.path.join(self.work, "qemu.log"), "w")
        self.t0 = time.monotonic()
        self.deadline = self.t0 + timeout
        self.proc = subprocess.Popen(q, stdout=self.qlog, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.accel, self.cpu = accel, cpu

    def serial_text(self):
        try:
            return open(self.serial, "rb").read().decode("utf-8", "replace").replace("\r", "")
        except OSError:
            return ""

    def wait_exit(self, seconds):
        """True if QEMU ended by itself (the guest reset the machine: -no-reboot turns that into exit)."""
        try:
            self.proc.wait(seconds)
            return True
        except subprocess.TimeoutExpired:
            return False

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.qlog.close()

    def left(self):
        return max(0.0, self.deadline - time.monotonic())


def result(name, checks, run, extra=""):
    ok = all(c[1] for c in checks)
    for what, good, detail in checks:
        print("  %s %s%s" % ("ok  " if good else "FAIL", what, (": " + detail) if detail else ""))
    if extra:
        print(extra)
    print("NETCHECK %s (%s, cpu %s): %s  [%d/%d checks, %.1f s, logs %s]"
          % (name, run.accel, run.cpu, "PASS" if ok else "FAIL", sum(1 for c in checks if c[1]), len(checks),
             time.monotonic() - run.t0, run.work))
    return 0 if ok else 1


# ----------------------------------------------------------------------------- user networking

def mode_user(d, o):
    port = o["port"]
    # no restrict=on: QEMU's user networking then drops every UDP datagram from the guest, the replies
    # of a forwarded port included. The guest never opens a connection itself (ARP is all it sends unasked).
    run = Run(d, "user", o["accel"],
              "user,id=n0,hostfwd=udp:127.0.0.1:%d-%s:%s" % (port, "10.0.2.15", "41100"), o["timeout"])
    checks = []
    netlog_out = os.path.join(run.work, "netlog.out")
    if os.path.exists(netlog_out):
        os.remove(netlog_out)
    marker = {"hello": "netlog: client .* authenticated", "spike": "CELLS SPIKE DONE"}[o["expect"]]
    try:
        if run.cfg["ip"] != "10.0.2.15" or run.cfg["gw"] != "10.0.2.2":
            die("user mode needs an image built with the default (QEMU) addresses")
        cmd = [sys.executable, "-I", os.path.join(ROOT, "netlog", "client.py"), "--host", "127.0.0.1", "--port", str(port),
               "--key-file", os.path.join(d, "netlog.key"), "--follow", "--until", marker,
               "--timeout", str(int(run.left())), "--out", netlog_out, "--reset", "-v"]
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=run.left() + 30)
        except subprocess.TimeoutExpired as e:
            r = subprocess.CompletedProcess(cmd, 124, e.stdout or b"", (e.stderr or b"") + b"\ncheck.py: netlog/client.py did not finish in time\n")
        err = r.stderr.decode("utf-8", "replace")
        open(os.path.join(run.work, "netlog.err"), "w").write(err)
        log = r.stdout.decode("utf-8", "replace")
        checks.append(("netlog/client.py read the log up to '%s' and reset the machine" % marker, r.returncode == 0,
                       "exit %d; %s" % (r.returncode, err.strip().splitlines()[-1] if err.strip() else "")))
        checks.append(("the server stopped answering after RESET", "reset confirmed" in err, ""))
        checks.append(("QEMU ended by itself after the reset (port 0xcf9)", run.wait_exit(15), ""))
        serial = run.serial_text()
        on = re.search(r"netlog: IOMMU on: .*", serial)
        checks.append(("netlog saw the IOMMU on before it touched the NIC", on is not None, on.group(0) if on else ""))
        if o["expect"] == "hello":
            checks.append(("'hello, world' came over the network", "hello, world" in log, ""))
            checks.append(("netlog reported link up at 1000 Mb/s full duplex", re.search(r"netlog: \+[0-9.]+ s link up 1000 Mb/s full", log) is not None, ""))
        else:
            npass, nfail = log.count("ISOLATION PASS"), log.count("ISOLATION FAIL")
            checks.append(("isolation tests in the log read over the network: 13 passed, 0 failed",
                           npass == 13 and nfail == 0, "%d passed, %d failed" % (npass, nfail)))
        # the network copy must be the console itself: every line of it is in the serial log, in order
        pos, missing = 0, None
        for line in log.splitlines():
            i = serial.find(line, pos)
            if i < 0:
                missing = line
                break
            pos = i + len(line)
        checks.append(("every line read over the network is on the serial console, in the same order (%d lines, %d bytes)"
                       % (len(log.splitlines()), len(log)), missing is None and len(log) > 0, repr(missing) if missing else ""))
        if "CONFIG_PRINTING" not in serial and "Boot config" not in serial:
            # release kernel: the serial port carries only what the console owner printed
            body = serial[:serial.find("netlog: resetting")] if "netlog: resetting" in serial else serial
            checks.append(("nothing on the serial console is missing from the network log (release kernel)",
                           body.strip() == log.strip()[:len(body.strip())] and len(log.strip()) >= len(body.strip()) - 200,
                           "serial %d bytes, network %d bytes" % (len(body), len(log))))
        tail = "\n".join("  | " + l for l in log.splitlines() if l.startswith("netlog:") or "CELLMGR summary" in l or "hello" in l)
        return result("user/" + o["expect"], checks, run, tail)
    finally:
        run.close()


# ----------------------------------------------------------------------------- the wire

def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def ip4(s):
    return socket.inet_aton(s)


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def eth(dst, src, etype, payload):
    f = dst + src + struct.pack("!H", etype) + payload
    return f + b"\0" * max(0, 60 - len(f))


def arp(op, sha, spa, tha, tpa):
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sha + spa + tha + tpa


def udp_ip(src, dst, sport, dport, payload, ihl_extra=b"", frag=0, proto=17, bad_ip_csum=False, bad_udp_csum=False, ttl=64):
    ulen = 8 + len(payload)
    u = struct.pack("!HHHH", sport, dport, ulen, 0) + payload
    c = csum(src + dst + struct.pack("!BBH", 0, 17, ulen) + u) or 0xffff
    if bad_udp_csum:
        c ^= 0x5555
    u = u[:6] + struct.pack("!H", c) + u[8:]
    ihl = 5 + len(ihl_extra) // 4
    h = struct.pack("!BBHHHBBH", 0x40 | ihl, 0, ihl * 4 + ulen, 0x1234, frag, ttl, proto, 0) + src + dst + ihl_extra
    c = csum(h)
    if bad_ip_csum:
        c ^= 0x1111
    return h[:10] + struct.pack("!H", c) + h[12:] + u


class Wire:
    def __init__(self, port):
        self.tx = ("127.0.0.1", port + 2)                 # QEMU listens here
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", port + 1))              # QEMU sends here
        self.seen = []

    def send(self, frame):
        self.s.sendto(frame, self.tx)

    def recv(self, timeout):
        r, _, _ = select.select([self.s], [], [], timeout)
        if not r:
            return None
        f = self.s.recvfrom(4096)[0]
        self.seen.append(f)
        return f

    def collect(self, seconds):
        out, end = [], time.monotonic() + seconds
        while True:
            f = self.recv(max(0.0, end - time.monotonic()))
            if f is None:
                return out
            out.append(f)

    def expect(self, pred, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            f = self.recv(end - time.monotonic())
            if f is not None and pred(f):
                return f
        return None


def mode_wire(d, o):
    port = o["port"]
    w = Wire(port)
    run = Run(d, "wire", o["accel"], "socket,id=n0,udp=127.0.0.1:%d,localaddr=127.0.0.1:%d" % (port + 1, port + 2), o["timeout"])
    cfg = run.cfg
    key = bytes.fromhex(open(os.path.join(d, "netlog.key")).read().strip())
    me, gw, nport = ip4(cfg["ip"]), ip4(cfg["gw"]), int(cfg["port"])
    nic = mac(NIC_MAC)
    gw_mac = mac(cfg["gw_mac"]) if cfg["gw_mac"] else mac("02:00:00:00:00:01")
    evil_mac = mac("02:66:66:66:66:66")
    client_ip, client_port = ip4("198.51.100.18"), 40123     # a client behind NAT: outside the subnet
    cl = nl.Client("127.0.0.1", 9, key)                        # only used to build and check payloads
    checks = []
    rng = random.Random(20261009)

    def is_arp(f, op, spa=None, tpa=None):
        return (len(f) >= 42 and f[12:14] == b"\x08\x06" and struct.unpack("!H", f[20:22])[0] == op
                and (spa is None or f[28:32] == spa) and (tpa is None or f[38:42] == tpa))

    def ask(rtype, offset=0, max_len=0, sport=client_port, src=client_ip, via=None, mangle=None, timeout=3.0):
        """One request from the outside client through the gateway; returns (reply, frame) or (None, None)."""
        req_id, pkt = cl._request(rtype, offset, max_len)
        if mangle:
            pkt = mangle(pkt)
        w.send(eth(nic, via or gw_mac, 0x0800, udp_ip(src, me, sport, nport, pkt)))
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            f = w.recv(end - time.monotonic())
            if f is None or len(f) < 42 or f[12:14] != b"\x08\x00" or f[23] != 17:
                continue
            tot = struct.unpack("!H", f[16:18])[0]
            ulen = struct.unpack("!H", f[38:40])[0]
            r = cl._check(f[42:14 + tot], rtype, req_id)
            if r is None:
                continue
            ok_hdrs = (f[0:6] == (via or gw_mac) and f[6:12] == nic and f[26:30] == me and f[30:34] == src
                       and struct.unpack("!HH", f[34:38]) == (nport, sport) and ulen == tot - 20
                       and csum(f[14:34]) == 0 and csum(me + src + struct.pack("!BBH", 0, 17, ulen) + f[34:14 + tot]) == 0)
            r.frame_ok = ok_hdrs
            cl.boot_id, cl.cookie = r.boot_id, r.cookie
            return r, f
        return None, None

    try:
        # 1. link up -> the NIC asks for the gateway: proves reset, MAC, rings, link, TX through the IOMMU
        f = w.expect(lambda f: is_arp(f, 1, spa=me, tpa=gw), min(60.0, run.left()))
        checks.append(("ARP request for the gateway %s from %s after link-up" % (cfg["gw"], cfg["ip"]),
                       f is not None and f[0:6] == BCAST and f[6:12] == nic and f[22:28] == nic, ""))
        if f is None:
            return result("wire", checks, run, "  serial tail:\n" + run.serial_text()[-1500:])
        w.send(eth(nic, gw_mac, 0x0806, arp(2, gw_mac, gw, nic, me)))
        # 2. ARP: answers for its own address only
        w.send(eth(BCAST, gw_mac, 0x0806, arp(1, gw_mac, gw, bytes(6), me)))
        f = w.expect(lambda f: is_arp(f, 2, spa=me, tpa=gw), 3.0)
        checks.append(("ARP reply for its own address", f is not None and f[0:6] == gw_mac and f[22:28] == nic, ""))
        w.collect(0.3)
        other = ip4(cfg["ip"])[:3] + bytes([ip4(cfg["ip"])[3] ^ 1])
        w.send(eth(BCAST, gw_mac, 0x0806, arp(1, gw_mac, gw, bytes(6), other)))
        got = [f for f in w.collect(0.7) if is_arp(f, 2)]
        checks.append(("no ARP reply for a neighbour's address", not got, "%d replies" % len(got)))

        # 3. the client outside the subnet, through the gateway
        r, f = ask(nl.T_HELLO)
        checks.append(("HELLO from 198.51.100.18 answered through the gateway's MAC, headers and checksums right",
                       r is not None and r.frame_ok and r.status == nl.S_OK, "" if r else "no reply"))
        if r is None:
            return result("wire", checks, run, "  serial tail:\n" + run.serial_text()[-1500:])
        checks.append(("HELLO reply (%d bytes) is not larger than the request (%d)" % (nl.HDR_LEN + nl.TAG_LEN, nl.REQ_LEN),
                       len(f) <= 60 or struct.unpack("!H", f[38:40])[0] - 8 <= nl.REQ_LEN, ""))
        log, pos = b"", r.log_start
        for _ in range(400):
            r, f = ask(nl.T_READ, pos, nl.MAX_DATA)
            if r is None or r.status != nl.S_OK:
                break
            log += r.data
            pos = r.offset + len(r.data)
            if pos >= r.log_end and b"authenticated" in log:
                break
            if pos >= r.log_end:
                time.sleep(0.1)
        text = log.decode("utf-8", "replace")
        checks.append(("the console log read from outside the subnet", "hello, world" in text and " s link up " in text,
                       "%d bytes" % len(log)))
        boot_id, cookie = cl.boot_id, cl.cookie

        # 4. silence: nothing below may produce a single frame
        w.collect(0.5)
        base = cl._request(nl.T_READ, 0, 1024)[1]
        good = udp_ip(client_ip, me, client_port, nport, base)
        quiet = [
            ("valid request with one bit of the tag flipped", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base[:-1] + bytes([base[-1] ^ 1])))),
            ("valid request with one bit of the body flipped", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base[:41] + bytes([base[41] ^ 0x80]) + base[42:]))),
            ("request signed with another key", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base[:-32] + hmac.new(bytes(32), base[:-32], hashlib.sha256).digest()))),
            ("request truncated by one byte", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base[:-1]))),
            ("request one byte too long", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base + b"\0"))),
            ("valid request to another UDP port", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport + 1, base))),
            ("valid request with a bad IP header checksum", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base, bad_ip_csum=True))),
            ("valid request with a bad UDP checksum", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base, bad_udp_csum=True))),
            ("valid request with IP options", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base, ihl_extra=b"\x01\x01\x01\x01"))),
            ("valid request as a first fragment (MF)", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base, frag=0x2000))),
            ("valid request as a later fragment", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, base, frag=0x0010))),
            ("valid request to the broadcast IP", eth(BCAST, gw_mac, 0x0800, udp_ip(client_ip, ip4("255.255.255.255"), client_port, nport, base))),
            ("valid request to another host's IP", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, other, client_port, nport, base))),
            ("valid request in a VLAN tag", nic + gw_mac + b"\x81\x00\x00\x05\x08\x00" + good),
            ("ICMP echo request", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, 0, 0, b"\x08\x00\xf7\xff\0\0\0\0", proto=1))),
            ("TCP SYN to the port", eth(nic, gw_mac, 0x0800, udp_ip(client_ip, me, client_port, nport, b"\0" * 12, proto=6))),
            ("IPv6 neighbour solicitation", eth(mac("33:33:00:00:00:01"), gw_mac, 0x86dd, b"\x60" + b"\0" * 60)),
            ("ARP reply nobody asked for", eth(nic, evil_mac, 0x0806, arp(2, evil_mac, other, nic, me))),
            ("ARP request with our own address as sender", eth(BCAST, evil_mac, 0x0806, arp(1, evil_mac, me, bytes(6), me))),
            ("runt frame (10 bytes)", nic + gw_mac[:4]),
            ("IP header cut short", eth(nic, gw_mac, 0x0800, good[:12])[:26]),
            ("UDP length larger than the packet", eth(nic, gw_mac, 0x0800, good[:24] + struct.pack("!H", 2000) + good[26:])),
        ]
        bad = []
        for name, frame in quiet:
            w.send(frame)
            # (the NIC's own periodic ARP request for the gateway is not an answer to anything)
            got = [f for f in w.collect(0.25) if not is_arp(f, 1, spa=me, tpa=gw)]
            if got:
                bad.append("%s -> %d frame(s): %s" % (name, len(got), got[0][:48].hex()))
        checks.append(("%d kinds of malformed, misdirected and forged packets: no reply to any" % len(quiet), not bad, "; ".join(bad)))
        n_rand, n_same = 3000, 0
        for i in range(n_rand):
            kind = rng.randrange(4)
            if kind == 0:      # pure noise of any length
                frame = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 1515)))
            elif kind == 1:    # noise behind a correct Ethernet header
                frame = nic + gw_mac + rng.choice([b"\x08\x00", b"\x08\x06"]) + bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 1500)))
            else:              # a valid frame with 1..8 random bytes changed
                orig = eth(nic, gw_mac, 0x0800, good)
                b = bytearray(orig)
                for _ in range(rng.randrange(1, 9)):
                    b[rng.randrange(14, len(b))] = rng.getrandbits(8)
                frame = bytes(b[:rng.randrange(14, len(b) + 1)]) if kind == 3 else bytes(b)
                if frame == orig:
                    # A random byte equals the one it replaces once in 256 times, which leaves the valid READ
                    # request itself - and that one is answered, rightly. (It made this check fail in about
                    # one run in ten, when the frame was not lost to the ring overflow of this flood.)
                    n_same += 1
                    frame = frame[:-1] + bytes([frame[-1] ^ 1])
            w.send(frame)
            if i % 50 == 49:
                time.sleep(0.02)   # stay within the 63-frame ring between two polls of the PD
        got = [f for f in w.collect(1.0) if not is_arp(f, 1, spa=me, tpa=gw)]
        checks.append(("%d random and mutated frames (%d of the mutations left the valid request intact and were changed once more): no reply, and ..."
                       % (n_rand, n_same), not got,
                       "%d frames came back%s" % (len(got), "".join("; %d bytes %s" % (len(f), f[:80].hex()) for f in got[:3]))))
        r, f = ask(nl.T_HELLO)
        checks.append(("... the console still answers afterwards (same boot)", r is not None and r.boot_id == boot_id, ""))

        # 5. RESET must not be replayable or forgeable
        cl.boot_id, cl.cookie = boot_id, cookie
        r, f = ask(nl.T_RESET, sport=client_port + 1)       # the cookie belongs to another source port
        checks.append(("RESET with a cookie issued to another port: refused (STALE)", r is not None and r.status == nl.S_STALE and not r.flags & nl.F_RESETTING, ""))
        cl.boot_id, cl.cookie = boot_id, cookie
        r, f = ask(nl.T_RESET, src=ip4("198.51.100.19"))   # ... another source address
        checks.append(("RESET with a cookie issued to another address: refused (STALE)", r is not None and r.status == nl.S_STALE and not r.flags & nl.F_RESETTING, ""))
        cl.boot_id, cl.cookie = bytes(8), cookie
        r, f = ask(nl.T_RESET)                              # ... recorded in an earlier boot
        checks.append(("RESET with another boot id: refused (STALE)", r is not None and r.status == nl.S_STALE and not r.flags & nl.F_RESETTING, ""))
        cl.boot_id, cl.cookie = boot_id, bytes(16)
        r, f = ask(nl.T_RESET)
        checks.append(("RESET without a cookie: refused (STALE)", r is not None and r.status == nl.S_STALE and not r.flags & nl.F_RESETTING, ""))
        time.sleep(0.5)
        checks.append(("the machine is still running after the four refused RESETs", run.proc.poll() is None, ""))

        # 6. ARP poisoning: an attacker on the segment claims to be the gateway
        if cfg["gw_mac"]:
            for _ in range(3):
                w.send(eth(nic, evil_mac, 0x0806, arp(2, evil_mac, gw, nic, me)))
                w.send(eth(BCAST, evil_mac, 0x0806, arp(1, evil_mac, gw, bytes(6), me)))
            w.collect(0.5)
            cl.boot_id, cl.cookie = boot_id, cookie
            r, f = ask(nl.T_HELLO)
            checks.append(("after forged ARP for the gateway the reply still goes to the pinned gateway MAC", r is not None and r.frame_ok, ""))

        # 7. the real RESET
        cl.boot_id, cl.cookie = boot_id, cookie
        r, f = ask(nl.T_HELLO)
        r, f = ask(nl.T_RESET)
        checks.append(("RESET with this boot's id and a fresh cookie: accepted", r is not None and r.status == nl.S_OK and bool(r.flags & nl.F_RESETTING), ""))
        checks.append(("QEMU ended by itself after the reset", run.wait_exit(15), ""))
        tail = "\n".join("  | " + l for l in text.splitlines() if l.startswith("netlog:"))
        return result("wire", checks, run, tail)
    finally:
        run.close()


# ----------------------------------------------------------------------------- the rest

def mode_ownerreset(d, o):
    port = o["port"]
    run = Run(d, "ownerreset", o["accel"], "user,id=n0,hostfwd=udp:127.0.0.1:%d-10.0.2.15:41100" % port, o["timeout"])
    try:
        cmd = [sys.executable, "-I", os.path.join(ROOT, "netlog", "client.py"), "--host", "127.0.0.1", "--port", str(port),
               "--key-file", os.path.join(d, "netlog.key"), "--follow", "--until", "CELLMGR summary: .*\n",
               "--timeout", str(int(run.left())), "-v"]
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=run.left() + 30)
        except subprocess.TimeoutExpired as e:
            r = subprocess.CompletedProcess(cmd, 124, e.stdout or b"", e.stderr or b"")
        log = r.stdout.decode("utf-8", "replace")
        gone = run.wait_exit(20)
        s = run.serial_text()
        npass, nfail = log.count("ISOLATION PASS"), log.count("ISOLATION FAIL")
        return result("ownerreset", [
            ("the client (reading only) got the log up to the manager's summary line", r.returncode == 0 and "CELLMGR summary: isolation tests 13 passed, 0 failed" in log,
             "exit %d, %d bytes, %d passed, %d failed" % (r.returncode, len(log), npass, nfail)),
            ("QEMU ended by itself: netlog reset the machine for the manager", gone, ""),
            ("the manager's fallback (keyboard controller) was not needed", "trying the keyboard controller" not in s, ""),
        ], run, "\n".join("  | " + l for l in s.splitlines() if l.startswith("netlog:") or "CELLMGR summary" in l or "SPARK" in l))
    finally:
        run.close()


def mode_b1net(d, o):
    """The batch's watchdog PD and the network console in one image: the watchdog owns the reset ports."""
    port = o["port"]
    key = os.path.join(d, "netlog.key")
    cfg = json.load(open(os.path.join(d, "netlog.json")))
    if cfg.get("reset") != "watchdog":
        die("the image was not built with SPARK_B1=1 SPARK_NET=1 (netlog reset=watchdog)")
    checks = []

    def netlog_py(until, timeout, reset):
        cmd = [sys.executable, "-I", os.path.join(ROOT, "netlog", "client.py"), "--host", "127.0.0.1", "--port", str(port),
               "--key-file", key, "--follow", "--until", until, "--timeout", str(int(timeout)), "-v"] + (["--reset"] if reset else [])
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 40)
        except subprocess.TimeoutExpired as e:
            r = subprocess.CompletedProcess(cmd, 124, e.stdout or b"", e.stderr or b"")
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")

    # 1. a client's RESET in the middle of the run goes netlog -> request page -> watchdog -> port 0xcf9
    run = Run(d, "b1net-reset", o["accel"], "user,id=n0,hostfwd=udp:127.0.0.1:%d-10.0.2.15:41100" % port, o["timeout"])
    try:
        rc, log, err = netlog_py("CELLMGR: ", min(120, run.left()), True)
        gone = run.wait_exit(15)
        s1 = run.serial_text()
        checks.append(("RESET from the network client while the batch runs: accepted, the server stops answering",
                       rc == 0 and "reset confirmed" in err, "netlog/client.py exit %d" % rc))
        checks.append(("QEMU ended by itself: the watchdog PD did the reset for netlog", gone, ""))
        checks.append(("... in the middle of the run (no final page yet)", "B1 FINAL" not in s1, ""))
    finally:
        run.close()
    # 2. nobody orders a reset: the run ends the batch's way (manager -> watchdog), the client has the whole log
    run = Run(d, "b1net-run", o["accel"], "user,id=n0,hostfwd=udp:127.0.0.1:%d-10.0.2.15:41100" % port, o["timeout"])
    try:
        rc, log, err = netlog_py("B1 RESET requested", run.left(), False)
        gone = run.wait_exit(30)
        s2 = run.serial_text()
        npass, nfail = log.count("ISOLATION PASS"), log.count("ISOLATION FAIL")
        final = re.search(r"B1 FINAL (PASS|FAIL)", log)
        checks.append(("the whole batch run read over the network up to the manager's reset request", rc == 0 and final is not None,
                       "netlog/client.py exit %d, %d bytes, %s" % (rc, len(log), final.group(0) if final else "no B1 FINAL line")))
        checks.append(("isolation tests in that log: 13 passed, 0 failed", npass == 13 and nfail == 0, "%d passed, %d failed" % (npass, nfail)))
        checks.append(("netlog says it has no reset port of its own", "reset through the watchdog PD" in log, ""))
        checks.append(("QEMU ended by itself: the watchdog PD reset the machine at the manager's request", gone, ""))
        checks.append(("no dead-man reset and no failed reset on the way",
                       "dead-man" not in s2 and "RESET FAILED" not in s2 and "did NOT reset" not in s2, ""))
        tail = "\n".join("  | " + l for l in s2.splitlines() if l.startswith("netlog:") or l.startswith("B1 "))
        return result("b1net", checks, run, tail)
    finally:
        run.close()


def mode_deadman(d, o):
    run = Run(d, "deadman", o["accel"], "user,id=n0,restrict=on", o["timeout"])  # nobody can reach it
    try:
        n = int(run.cfg["deadman"])
        if not n:
            die("the image was built with SPARK_NET_DEADMAN_S=0")
        gone = run.wait_exit(min(run.left(), n + 60))
        took = time.monotonic() - run.t0
        s = run.serial_text()
        return result("deadman", [
            ("QEMU ended by itself with nobody talking to it (dead-man %d s)" % n, gone, "after %.1f s" % took),
            ("not before the timer", took >= n, "%.1f s" % took),
            ("hello printed netlog's reason before the reset", "netlog: resetting the machine (dead-man timer" in s, ""),
        ], run, "\n".join("  | " + l for l in s.splitlines() if l.startswith("netlog:")))
    finally:
        run.close()


def mode_noiommu(d, o):
    port = o["port"]
    w = Wire(port)
    run = Run(d, "noiommu", o["accel"], "socket,id=n0,udp=127.0.0.1:%d,localaddr=127.0.0.1:%d" % (port + 1, port + 2), o["timeout"])
    try:
        cfg = run.cfg
        n = int(cfg["deadman"])
        if not n:
            die("the image was built with SPARK_NET_DEADMAN_S=0")
        me, gw = ip4(cfg["ip"]), ip4(cfg["gw"])
        gw_mac = mac("02:00:00:00:00:01")
        # a started NIC asks for its gateway within a second and answers ARP; this one must do neither
        quiet = min(run.left(), max(5.0, n / 2))
        end = time.monotonic() + quiet
        while time.monotonic() < end:
            w.send(eth(BCAST, gw_mac, 0x0806, arp(1, gw_mac, gw, bytes(6), me)))
            w.collect(0.25)
        gone = run.wait_exit(min(run.left(), n + 60))
        took = time.monotonic() - run.t0
        s = run.serial_text()
        off = re.search(r"netlog: IOMMU IS OFF.*", s)
        why = re.search(r"ACPI: .*disabling IOMMU support|Boot config: disable_iommu = true", s)  # the kernel's own line (debug kernel)
        checks = [
            ("netlog said that the IOMMU is off", off is not None, off.group(0) if off else ""),
            ("netlog said that it does not start the NIC", "netlog: the NIC is NOT started" in s, ""),
            ("netlog never got to the NIC: no MAC line, no link line", "netlog: MAC " not in s and " s link " not in s, ""),
            ("not one frame left the NIC in %.0f s, ARP requests for its address unanswered" % quiet, not w.seen, "%d frames" % len(w.seen)),
            ("the rest of the system ran: 'hello, world' is on the console", "hello, world" in s, ""),
            ("the dead-man timer reset the machine (%d s): QEMU ended by itself" % n,
             gone and "netlog: resetting the machine (dead-man timer" in s, "after %.1f s" % took),
        ]
        want = os.environ.get("NETCHECK_KERNEL_SAYS")
        if want:
            got = re.search(want, s)
            checks.append(("the kernel's own log says why (debug kernel)", got is not None, got.group(0) if got else "no line matches " + want))
        extra = "  machine: %s%s\n" % (run.iommu, ("; kernel: " + why.group(0).strip()) if why else "")
        return result("noiommu", checks, run, extra + "\n".join("  | " + l for l in s.splitlines() if l.startswith("netlog:")))
    finally:
        run.close()


def mode_dmafault(d, o):
    port = o["port"]
    w = Wire(port)
    run = Run(d, "dmafault", o["accel"], "socket,id=n0,udp=127.0.0.1:%d,localaddr=127.0.0.1:%d" % (port + 1, port + 2), o["timeout"])
    try:
        cfg = run.cfg
        if cfg["selftest"] != "dma-fault":
            die("the image was not built with SPARK_NET_SELFTEST=dma-fault")
        me, gw, nic = ip4(cfg["ip"]), ip4(cfg["gw"]), mac(NIC_MAC)
        gw_mac = mac("02:00:00:00:00:01")
        f = w.expect(lambda f: len(f) >= 42 and f[12:14] == b"\x08\x06" and f[28:32] == me, min(60.0, run.left()))
        checks = [("transmit still works (ARP request seen): the TX buffers are mapped", f is not None, "")]
        for _ in range(20):
            w.send(eth(BCAST, gw_mac, 0x0806, arp(1, gw_mac, gw, bytes(6), me)))
            time.sleep(0.05)
        got = [f for f in w.collect(1.5) if len(f) >= 42 and f[12:14] == b"\x08\x06" and struct.unpack("!H", f[20:22])[0] == 2]
        checks.append(("nothing was received: no ARP reply to 20 requests", not got, "%d replies" % len(got)))
        s = run.serial_text()
        faults = re.findall(r"IOMMU: DMA (?:read|write) page fault from 0x200 .*", s)
        checks.append(("the kernel reported IOMMU faults for device 02:00.0 (debug kernel)", len(faults) > 0,
                       "%d fault lines; first: %s" % (len(faults), faults[0] if faults else "-")))
        return result("dmafault", checks, run)
    finally:
        run.close()


def mode_msix(d, o):
    run = Run(d, "msix", o["accel"], "user,id=n0,restrict=on", o["timeout"])
    try:
        if not run.cfg["msix"]:
            die("the image was not built with SPARK_NET_MSIX")
        line = None
        while run.left() > 0 and run.proc.poll() is None:
            m = re.search(r"netlog: MSI-X self-test: .*", run.serial_text())
            if m:
                line = m.group(0)
                break
            time.sleep(0.2)
        return result("msix", [("3 of 3 MSI-X interrupts reached the PD through <irq pcidev=...>",
                                bool(line) and line.endswith("PASS"), line or "no self-test line")], run)
    finally:
        run.close()


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[0] not in ("user", "wire", "ownerreset", "b1net", "deadman", "dmafault", "msix", "noiommu"):
        sys.stderr.write(__doc__)
        sys.exit(2)
    o = {"accel": os.environ.get("QEMU_ACCEL", "tcg"), "port": "41100", "timeout": "300", "expect": "hello", "keep": False}
    i = 2
    while i < len(a):
        if a[i] == "--keep":
            o["keep"] = True
        elif a[i][2:] in o and a[i].startswith("--") and i + 1 < len(a):
            o[a[i][2:]] = a[i + 1]
            i += 1
        else:
            die("bad option %s" % a[i])
        i += 1
    o["port"], o["timeout"] = int(o["port"]), int(o["timeout"])
    if o["accel"] not in ("tcg", "kvm") or o["expect"] not in ("hello", "spike"):
        die("--accel tcg|kvm, --expect hello|spike")
    if not 41000 <= o["port"] <= 41997:
        die("--port must be in 41000..41997 (the stand's range for test sockets)")
    d = os.path.abspath(a[1])
    sys.exit({"user": mode_user, "wire": mode_wire, "ownerreset": mode_ownerreset, "b1net": mode_b1net, "deadman": mode_deadman, "dmafault": mode_dmafault, "msix": mode_msix, "noiommu": mode_noiommu}[a[0]](d, o))


if __name__ == "__main__":
    main()
