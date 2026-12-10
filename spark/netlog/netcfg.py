#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Uno Spark netlog: build-time configuration of the network console PD.

  netcfg.py json OUT.json key=value ...   validate the options, write them as JSON
  netcfg.py header CFG.json               print netlog_cfg.h (creates the key file if it is missing)
  netcfg.py key KEYFILE                   create a key file (32 random bytes, hex, mode 600) if missing
  netcfg.py fetch-header CFG.json        print fetch_cfg.h for the fetch PD (needs fetch=1)
  netcfg.py link-header CFG.json KEYFILE [node=NODEKEY gw=GWPUB]
                                          print link_cfg.h for the broker PD (phase 2: needs fwd=PORT);
                                          KEYFILE is the gateway link key (the shared key of the NNpsk0
                                          handshake), created if it is missing; "-": an image without it.
                                          node= and gw= (docs/CONTROL_CHANNEL.md 3.5): the keys of the KK
                                          handshake - NODEKEY is the node's own static key (a key file,
                                          created if missing), GWPUB a file with the gateway's public key
                                          (64 hex digits on a line; a second line: its next key)
  netcfg.py pub KEYFILE                   print the public half of a KK key file (64 hex digits): what the
                                          other side is given. X25519, as spark-link computes it

Imported by hello/gen_system.py and cells/system/gen_system.py: system(cfg) returns the pieces
of the Microkit system description.

Options (defaults: QEMU q35 with SeaBIOS, igb behind two root ports, user networking):
  ip=10.0.2.15 prefix=24 gw=10.0.2.2   static IPv4 configuration
  gw_mac=                              pin the gateway's MAC (aa:bb:cc:dd:ee:ff); empty: learn it by ARP
  port=41100                           the one UDP port
  pci=02:00.0                          bus:device.function of the NIC (hex, as lspci prints it)
  bar0=0xfe600000                      physical address of the NIC's BAR0 (registers)
  ecam=0xb0000000                      base of the PCI MMCONFIG area (ACPI MCFG table)
  deadman=0                            seconds without an authenticated client before netlog resets
                                       the machine itself; 0 = never
  key=PATH                             file with the HMAC key (64 hex digits); created if missing
  msix=                                physical address of BAR3 (MSI-X table): run the MSI-X self-test
  selftest=                            dma-fault: receive buffers outside the IOSpace mapping
  iova=0x10000000 domain=16            where the DMA window sits in the NIC's IOSpace; VT-d domain id
  reset=own                            who owns the reset port 0xcf9 in this image: own = netlog itself;
                                       kbd = netlog itself, but through the i8042 (port 0x64, pulse 0xFE):
                                       for images where another PD holds the PCI configuration ports
                                       [0xcf8,0xcfc), which cover 0xcf9 (the NVMe driver of SPARK_STORAGE=1);
                                       watchdog = the batch's watchdog PD (cells/manager/b1wdog.c) - netlog
                                       then asks it through a shared page and has no dead-man timer
  fwd=                                 phase 2: this TCP port belongs to the broker PD -
                                       segments for it are handed over as IPv4 packets, the broker's packets
                                       from it are sent. Empty: no forwarding, netlog as in phase 1
  peer=                                with fwd: the one IPv4 address TCP is accepted from and sent to (the
                                       Spark gateway); empty: any address
  pub=                                 docs/EDGE_SEL4.md: this TCP port (443) belongs to the edge PD, from any
                                       address, on a pair of rings of its own. Empty: none
  pub_http=                            with pub: a second TCP port of the edge PD on the same rings, the plain
                                       HTTP one (80): the edge answers it with its HTTPS address. Empty: none
  fetch=                               docs/FETCH_NODE.md: 1 = the image has the fetch PD (the apps' outgoing
                                       fetch), on a ring pair of its own: TCP from ports 49152..65535 to
                                       fetch_ports of public addresses, UDP from them to fetch_dns port 53.
                                       Every other port above must then lie below 49152. Empty: none
  fetch_dns=                           with fetch: the resolvers, comma separated (at most 4; QEMU: 10.0.2.3)
  fetch_ports=80,443,8080,8443         with fetch: the remote TCP ports (at most 8)
  fetch_deny=                          with fetch: networks fetch may never reach on top of the private ranges,
                                       our address, the gateway and UNO_INFRA_DENY (a.b.c.d or a.b.c.d/n,
                                       at most 14)
  fetch_dev_allow=                     TESTS ONLY, never in a default build: ip:port pairs fetch may reach
                                       although the address is private (the emulator check's host servers)
  fetch_dev_shift=                     TESTS ONLY, with fetch_dev_allow: those servers listen at port + N and the
                                       resolvers at 53 + N (a stand host without root, where 53/80/443 are
                                       not a user's). The fetch PD still checks the pairs as named and dials
                                       the shifted port; netlog passes the shifted ones. Empty: none (every
                                       default build: its headers are as without this option)
  fetch_time=                          with fetch: docs/NODE_CLOCK.md, the pinned Roughtime servers, comma
                                       separated name:ip:port:version:base64key (at most 8; cell-system's
                                       SPARK_TIME_SERVERS). UDP from a fetch port to exactly these ip:port
                                       pairs, requests and the one answer each, nothing else. Empty: none
"""
import base64
import binascii
import ipaddress
import json
import os
import re
import secrets
import sys

DEFAULTS = {
    "ip": "10.0.2.15", "prefix": "24", "gw": "10.0.2.2", "gw_mac": "", "port": "41100",
    "pci": "02:00.0", "bar0": "0xfe600000", "ecam": "0xb0000000", "deadman": "0", "key": "",
    "msix": "", "selftest": "", "iova": "0x10000000", "domain": "16", "reset": "own", "fwd": "", "peer": "",
    "pub": "", "pub_http": "", "fetch": "", "fetch_dns": "", "fetch_ports": "80,443,8080,8443", "fetch_deny": "",
    "fetch_dev_allow": "", "fetch_dev_shift": "", "fetch_time": "",
}
# fetch/core/src/guard.rs UNO_INFRA_DENY: the build's SPARK_INFRA_DENY (the operator's own infrastructure, the same
# list as the gateway's): always denied to fetch, fetch_deny comes on top
UNO_INFRA_DENY = [x.strip() for x in os.environ.get("SPARK_INFRA_DENY", "").split(",") if x.strip()]
FETCH_LO = 49152         # proto.h NL_FETCH_LO
FETCH_MAX = {"fetch_dns": 4, "fetch_ports": 8, "fetch_deny": 16, "fetch_dev_allow": 4, "fetch_time": 8}  # proto.h NL_FETCH_*
# crates/uno-roughtime/src/servers.rs Version: the wire versions a pinned server may speak
TIME_VERSIONS = ("1", "0x8000000c", "0x8000000b")
REGS_SIZE = 0x20000      # igb.h IGB_REGS_SIZE
DMA_SIZE = 0x42000       # igb.h IGB_DMA_SIZE
RING_SIZE = 0x101000     # logring.h NL_RING_MR_SIZE
DIAG_SIZE = 0x2000       # logring.h NL_DIAG_MR_SIZE
PKR_SIZE = 0x81000       # pktring.h PKR_MR_SIZE
NETLOG_BROKER_CH = 2     # netlog.c NL_BROKER_CH; the broker's end has the same id (broker/net.c)
NETLOG_EDGE_CH = 3       # netlog.c NL_EDGE_CH; the edge's end has the same id (edge/pd/edge.c)
NETLOG_FETCH_CH = 4      # netlog.c NL_FETCH_CH; the fetch PD's end has the same id (fetch/pd/fetch.c)
MSIX_VECTOR = 20         # seL4 user interrupt number of the MSI-X self-test (CPU vector 0x30 + 20)
# where the console owner (hello, the cell manager) sees the two shared areas
OWNER_RING_VADDR, OWNER_DIAG_VADDR = 0x7c000000, 0x7c200000
# where a PD that must not start without an IOMMU (the cell manager) sees the initialiser's record
GATE_IOMMU_VADDR = 0x7c800000


def die(msg):
    sys.exit("netcfg.py: " + msg)


def parse(args):
    c = dict(DEFAULTS)
    for a in args:
        k, sep, v = a.partition("=")
        if not sep or k not in DEFAULTS:
            die("unknown option '%s'" % a)
        c[k] = v
    try:
        ip, gw = ipaddress.IPv4Address(c["ip"]), ipaddress.IPv4Address(c["gw"])
        prefix = int(c["prefix"])
        if not 1 <= prefix <= 30:
            raise ValueError("prefix must be 1..30")
        net = ipaddress.IPv4Network("%s/%d" % (ip, prefix), strict=False)
        if gw not in net or gw == ip:
            raise ValueError("the gateway must be another address in %s" % net)
        if ip in (net.network_address, net.broadcast_address) or ip.is_multicast or ip.is_loopback:
            raise ValueError("%s is not a usable host address in %s" % (ip, net))
        if not 1 <= int(c["port"]) <= 65535:
            raise ValueError("port must be 1..65535")
        if int(c["deadman"]) < 0:
            raise ValueError("deadman must be >= 0")
        for k in ("bar0", "ecam", "iova"):
            v = int(c[k], 0)
            if v % 0x1000 or not v:
                raise ValueError("%s must be a non-zero multiple of 4 KiB" % k)
        if c["msix"] and (int(c["msix"], 0) % 0x1000 or not int(c["msix"], 0)):
            raise ValueError("msix must be a multiple of 4 KiB")
        iova = int(c["iova"], 0)
        # 3-level IOSpace as the tool builds it; keep clear of the MSI window 0xfee00000..0xfeefffff
        if iova + DMA_SIZE > 1 << 39 or (iova < 0xfef00000 and iova + DMA_SIZE > 0xfee00000):
            raise ValueError("iova window must lie below 2^39 and outside 0xfee00000..0xfeefffff")
        if not 1 <= int(c["domain"]) <= 0xffff:
            raise ValueError("domain must be 1..65535")
        if c["fwd"] and (not 1 <= int(c["fwd"]) <= 65534 or int(c["fwd"]) in (int(c["port"]), int(c["port"]) - 1)):
            raise ValueError("fwd must be a TCP port 1..65534 (fwd+1 is the data link's: neither may be the console's number)")
        if c["pub"] and (not 1 <= int(c["pub"]) <= 65535 or int(c["pub"]) in (int(c["port"]), int(c["fwd"] or 0), int(c["fwd"] or 0) + 1 if c["fwd"] else 0)):
            raise ValueError("pub must be a TCP port 1..65535, not the console's, not fwd and not fwd+1")
        if c["pub_http"] and (not c["pub"] or not 1 <= int(c["pub_http"]) <= 65535
                              or int(c["pub_http"]) in (int(c["port"]), int(c["pub"]), int(c["fwd"] or 0), int(c["fwd"] or 0) + 1 if c["fwd"] else 0)):
            raise ValueError("pub_http needs pub and must be a TCP port 1..65535, not the console's, pub, fwd or fwd+1")
        if c["peer"]:
            peer = ipaddress.IPv4Address(c["peer"])
            if not c["fwd"]:
                raise ValueError("peer needs fwd")
            if peer == ip or peer.is_multicast or peer.is_loopback or peer.is_unspecified:
                raise ValueError("peer %s is not a usable remote address" % peer)
        fetch_check(c, ip, gw)
    except ValueError as e:
        die(str(e))
    if not re.fullmatch(r"[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", c["pci"]) or int(c["pci"][3:5], 16) > 31:
        die("pci must look like 02:00.0 (hex bus:device.function)")
    if c["gw_mac"] and not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", c["gw_mac"]):
        die("gw_mac must look like 02:00:00:00:00:01 (lower case)")
    if c["gw_mac"] and int(c["gw_mac"][:2], 16) & 1:
        die("gw_mac must be a unicast address")
    if c["reset"] not in ("own", "kbd", "watchdog"):
        die("reset must be own, kbd or watchdog")
    if c["reset"] == "watchdog" and int(c["deadman"]):
        die("deadman must be 0 with reset=watchdog: the watchdog PD is what ends a hung run there")
    if c["selftest"] not in ("", "dma-fault"):
        die("selftest must be empty or dma-fault")
    if not c["key"]:
        die("key=PATH is required")
    c["key"] = os.path.abspath(c["key"])
    return c


def items(v):
    return [x.strip() for x in v.split(",") if x.strip()]


def fetch_lists(c):
    """The fetch options parsed: (resolvers, ports, deny [(ip, prefix)], dev [(ip, port)])."""
    dns = [ipaddress.IPv4Address(x) for x in items(c["fetch_dns"])]
    ports = [int(x) for x in items(c["fetch_ports"])]
    deny = [ipaddress.IPv4Network(x, strict=False) for x in UNO_INFRA_DENY + items(c["fetch_deny"])]
    dev = []
    for x in items(c["fetch_dev_allow"]):
        a, sep, p = x.rpartition(":")
        if not sep:
            raise ValueError("fetch_dev_allow entries are ip:port, not %r" % x)
        dev.append((ipaddress.IPv4Address(a), int(p)))
    return dns, ports, deny, dev


def time_servers(c):
    """fetch_time parsed: [(name, ip, port)], each entry checked as crates/uno-roughtime parse_servers does."""
    out = []
    for x in items(c["fetch_time"]):
        f = x.split(":")
        if len(f) != 5:
            raise ValueError("fetch_time entries are name:ip:port:version:base64key, not %r" % x)
        name, a, p, ver, key = f
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", name):
            raise ValueError("fetch_time: bad server name %r" % name)
        if not re.fullmatch(r"[0-9]{1,5}", p) or not 1 <= int(p) <= 65535:
            raise ValueError("fetch_time %s: bad port %r" % (name, p))
        if ver not in TIME_VERSIONS:
            raise ValueError("fetch_time %s: version must be one of %s" % (name, ", ".join(TIME_VERSIONS)))
        try:
            k = base64.b64decode(key, validate=True)
        except (binascii.Error, ValueError):
            k = b""
        if len(k) != 32:
            raise ValueError("fetch_time %s: the key must be 32 bytes in base64" % name)
        out.append((name, ipaddress.IPv4Address(a), int(p), k))
    if len({n for n, _, _, _ in out}) != len(out) or len({(a, p) for _, a, p, _ in out}) != len(out) \
            or len({k for _, _, _, k in out}) != len(out):
        raise ValueError("fetch_time: every server needs its own name, address and key")
    return [(n, a, p) for n, a, p, _ in out]


def v4_public(a):
    """netlog proto.c v4_private() negated, 1:1 with fetch/core guard.rs and spark-gw fetch.rs v4_public().
    Not ipaddress's is_global: that calls multicast 224/4 and 192.0.0.9, 192.0.0.10 global."""
    o = a.packed
    return not (o[0] == 0 or o[0] == 10 or o[0] == 127 or (o[0] == 100 and (o[1] & 0xc0) == 64)
                or (o[0] == 169 and o[1] == 254) or (o[0] == 172 and (o[1] & 0xf0) == 16) or (o[0] == 192 and o[1] == 168)
                or (o[0] == 192 and o[1] == 0 and o[2] == 0) or (o[0] == 192 and o[1] == 0 and o[2] == 2)
                or (o[0] == 198 and (o[1] & 0xfe) == 18) or (o[0] == 198 and o[1] == 51 and o[2] == 100)
                or (o[0] == 203 and o[1] == 0 and o[2] == 113) or o[0] >= 224)


def fetch_check(c, ip, gw):
    if c["fetch"] not in ("", "1"):
        raise ValueError("fetch must be empty or 1")
    if not c["fetch"]:
        if c["fetch_dns"] or c["fetch_deny"] or c["fetch_dev_allow"] or c["fetch_dev_shift"] or c["fetch_time"]:
            raise ValueError("fetch_dns, fetch_deny, fetch_dev_allow, fetch_dev_shift and fetch_time need fetch=1")
        return
    for k, n in FETCH_MAX.items():
        if len(items(c[k])) + (len(UNO_INFRA_DENY) if k == "fetch_deny" else 0) > n:
            raise ValueError("%s: at most %d entries" % (k, n))
    dns, ports, deny, dev = fetch_lists(c)
    if not dns:
        raise ValueError("fetch needs fetch_dns (QEMU: 10.0.2.3)")
    for r in dns:
        if r == ip or r.is_multicast or r.is_unspecified or r.is_loopback:
            raise ValueError("fetch_dns %s is not a usable resolver" % r)
    if not ports or any(not 1 <= p <= 65535 for p in ports):
        raise ValueError("fetch_ports must be TCP ports 1..65535")
    for a, p in dev:
        if not 1 <= p <= 65535 or a == ip or a.is_unspecified or a.is_multicast:
            raise ValueError("fetch_dev_allow %s:%d is not a usable test exception" % (a, p))
    if c["fetch_dev_shift"]:
        shift = int(c["fetch_dev_shift"])
        if not dev:
            raise ValueError("fetch_dev_shift needs fetch_dev_allow (it moves only those test pairs)")
        if not 1 <= shift or 53 + shift > 65535 or any(p + shift > 65535 for _, p in dev):
            raise ValueError("fetch_dev_shift %d: the shifted ports must stay 1..65535" % shift)
    for name, a, p in time_servers(c):
        # the same wall as netlog's fetch_public(): a time server must be a public address fetch may reach
        if not v4_public(a) or a in (ip, gw) or any(a in n for n in deny):
            raise ValueError("fetch_time %s: %s is not a public address fetch may reach" % (name, a))
    own = [("port", c["port"]), ("pub", c["pub"]), ("pub_http", c["pub_http"]), ("fwd", c["fwd"])]
    if c["fwd"]:
        own.append(("fwd+1", str(int(c["fwd"]) + 1)))
    for k, v in own:
        if v and int(v) >= FETCH_LO:
            raise ValueError("with fetch, %s must be below %d (the fetch PD's ports are %d..65535)" % (k, FETCH_LO, FETCH_LO))


def ensure_key(path):
    """The HMAC key: 32 random bytes as 64 hex digits, readable by the owner only. Never in git."""
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32) + "\n")
    text = open(path).read().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        die("%s is not a key file (64 hex digits)" % path)
    if os.stat(path).st_mode & 0o077:
        die("%s must not be readable by group or others (chmod 600)" % path)
    return bytes.fromhex(text)


def pci_bdf(c):
    return int(c["pci"][0:2], 16), int(c["pci"][3:5], 16), int(c["pci"][6], 16)


def header(c):
    key = ensure_key(c["key"])

    def arr(b):
        return "{ " + ", ".join("0x%02x" % x for x in b) + " }"
    gw_mac = bytes.fromhex(c["gw_mac"].replace(":", "")) if c["gw_mac"] else bytes(6)
    return "\n".join([
        "/* Generated by netlog/netcfg.py for this build - contains the console's HMAC key: never commit. */",
        "#pragma once",
        "#define NL_CFG_IP %s" % arr(ipaddress.IPv4Address(c["ip"]).packed),
        "#define NL_CFG_GW %s" % arr(ipaddress.IPv4Address(c["gw"]).packed),
        "#define NL_CFG_PREFIX %d" % int(c["prefix"]),
        "#define NL_CFG_PORT %d" % int(c["port"]),
        "#define NL_CFG_GW_MAC_PINNED %d" % (1 if c["gw_mac"] else 0),
        "#define NL_CFG_GW_MAC %s" % arr(gw_mac),
        '#define NL_CFG_PCI "%s"' % c["pci"],
        "#define NL_CFG_BAR0 %#xull" % int(c["bar0"], 0),
        "#define NL_CFG_IOVA %#xull" % int(c["iova"], 0),
        "#define NL_CFG_DEADMAN_S %d" % int(c["deadman"]),
        "#define NL_CFG_MSIX %d" % (1 if c["msix"] else 0),
        "#define NL_CFG_MSIX_VECTOR %d" % MSIX_VECTOR,
        "#define NL_CFG_SELFTEST_DMA_FAULT %d" % (1 if c["selftest"] == "dma-fault" else 0),
        "#define NL_CFG_RESET_OWNER %d" % (1 if c["reset"] in ("own", "kbd") else 0),
        "#define NL_CFG_RESET_KBD %d" % (1 if c["reset"] == "kbd" else 0),
        "#define NL_CFG_FWD_PORT %d" % (int(c["fwd"]) if c["fwd"] else 0),
        "#define NL_CFG_PEER_PINNED %d" % (1 if c["peer"] else 0),
        "#define NL_CFG_PUB_PORT %d" % (int(c["pub"]) if c["pub"] else 0),
        "#define NL_CFG_PUB_HTTP_PORT %d" % (int(c["pub_http"]) if c["pub_http"] else 0),
        "#define NL_CFG_PEER %s" % arr(ipaddress.IPv4Address(c["peer"] or "0.0.0.0").packed),
    ] + fetch_defines(c, "NL_CFG_FETCH", wire=True) + [
        "#define NL_CFG_KEY %s" % arr(key),
        "",
    ])


def fetch_defines(c, pre, wire=False):
    """The fetch options as C initialisers (netlog's struct nl_cfg fields and the fetch PD's config).
    wire (netlog): the test pairs at the ports packets carry, i.e. shifted by fetch_dev_shift; the fetch PD
    gets them as named, and the shift."""
    dns, ports, deny, dev = fetch_lists(c) if c["fetch"] else ([], [], [], [])
    shift = int(c["fetch_dev_shift"]) if c["fetch"] and c["fetch_dev_shift"] else 0
    if wire:
        dev = [(a, p + shift) for a, p in dev]
    tim = time_servers(c) if c["fetch"] else []

    def lst(xs):
        return "{ " + (", ".join(xs) if xs else "0") + " }"

    def ip4(a):
        return "{ " + ", ".join(str(x) for x in a.packed) + " }"
    return [
        "#define %s %d" % (pre, 1 if c["fetch"] else 0),
        "#define %s_NDNS %d" % (pre, len(dns)),
        "#define %s_DNS %s" % (pre, lst([ip4(a) for a in dns])),
        "#define %s_NDPORTS %d" % (pre, len(ports)),
        "#define %s_DPORTS %s" % (pre, lst([str(p) for p in ports])),
        "#define %s_NDENY %d" % (pre, len(deny)),
        "#define %s_DENY %s" % (pre, lst(["{ %s, %d }" % (ip4(n.network_address), n.prefixlen) for n in deny])),
        "/* TESTS ONLY (fetch_dev_allow): private ip:port pairs fetch may reach; 0 in every default build */",
        "#define %s_NDEV %d" % (pre, len(dev)),
        "#define %s_DEV %s" % (pre, lst(["{ %s, %d }" % (ip4(a), p) for a, p in dev])),
        "/* docs/NODE_CLOCK.md: the pinned Roughtime servers (fetch_time), ip:port only - the keys are the manager's */",
        "#define %s_NTIME %d" % (pre, len(tim)),
        "#define %s_TIME %s" % (pre, lst(["{ %s, %d }" % (ip4(a), p) for _, a, p in tim])),
    ] + ([] if not shift else [
        # TESTS ONLY (fetch_dev_shift): only such a build has these lines (C defaults: 53, no shift)
        "#define %s_DNS_PORT %d" % (pre, 53 + shift) if wire else "#define %s_DEV_SHIFT %d" % (pre, shift),
    ])


def fetch_header(c):
    """fetch_cfg.h of the fetch PD (fetch/pd/fetch.c): the addresses and the fetch options netlog has -
    one source, so that the PD's guard and netlog's rules are the same. No key in it."""
    if not c["fetch"]:
        die("fetch-header needs fetch=1 in the configuration")

    def arr(b):
        return "{ " + ", ".join("0x%02x" % x for x in b) + " }"
    return "\n".join([
        "/* Generated by netlog/netcfg.py for this build. */",
        "#pragma once",
        "#define FT_CFG_IP %s" % arr(ipaddress.IPv4Address(c["ip"]).packed),
        "#define FT_CFG_GW %s" % arr(ipaddress.IPv4Address(c["gw"]).packed),
        "#define FT_CFG_PREFIX %d" % int(c["prefix"]),
    ] + fetch_defines(c, "FT_CFG_FETCH") + [""])


def system(c):
    """Pieces of the system description: (top-level elements, the netlog PD, maps for the console owner's
    PD, maps for the watchdog PD - empty unless the watchdog owns the reset port)."""
    bus, dev, fn = pci_bdf(c)
    ecam_page = int(c["ecam"], 0) + (bus << 20 | dev << 15 | fn << 12)
    top = [
        '<!-- netlog: console over UDP on the Intel I350/82576 at PCI %s (netlog/) -->' % c["pci"],
        '<memory_region name="nl_regs" size="%#x" phys_addr="%#x" />' % (REGS_SIZE, int(c["bar0"], 0)),
        '<memory_region name="nl_ecam" size="0x1000" phys_addr="%#x" />' % ecam_page,
        '<memory_region name="nl_dma" size="%#x" page_size="0x1000" />' % DMA_SIZE,
        '<memory_region name="nl_ring" size="%#x" page_size="0x1000" />' % RING_SIZE,
        '<memory_region name="nl_diag" size="%#x" page_size="0x1000" />' % DIAG_SIZE,
        '<memory_region name="nl_tsc" prefill_bootinfo="x86_tsc_freq" />',
        # Does the kernel run with an IOMMU? Written by the capDL initialiser (netlog/iommu_status.h): netlog
        # reads it before it touches the NIC; with this region the system starts even without an IOMMU -
        # without the IO address space below - so that it can say so instead of hanging before the first PD.
        '<memory_region name="nl_iommu" prefill_bootinfo="x86_iommu_status" />',
    ]
    if c["msix"]:
        top.append('<memory_region name="nl_msix" size="0x1000" phys_addr="%#x" />' % int(c["msix"], 0))
    top += [
        # The only memory the NIC can reach: without this element every DMA of the device faults.
        '<io_address_space name="nl_nic" peripheral_id="%s" domain_id="%d">' % (c["pci"], int(c["domain"])),
        '    <iomap mr="nl_dma" iovaddr="%#x" perms="rw" />' % int(c["iova"], 0),
        '</io_address_space>',
    ]
    pd = [
        # Above every manager and cell, bounded budget: polls once per period, see netlog.c. One below the
        # batch's watchdog PD (254), which must never wait for it.
        '<protection_domain name="netlog" priority="253" budget="250" period="1000" stack_size="0x4000">',
        '    <program_image path="netlog.elf" />',
        '    <map mr="nl_regs" vaddr="0x10000000" perms="rw" cached="false" setvar_vaddr="nl_regs_base" />',
        '    <map mr="nl_ecam" vaddr="0x10100000" perms="rw" cached="false" setvar_vaddr="nl_ecam_base" />',
        '    <map mr="nl_dma" vaddr="0x20000000" perms="rw" setvar_vaddr="nl_dma_base" />',
        '    <map mr="nl_ring" vaddr="0x30000000" perms="r" setvar_vaddr="nl_ring_base" />',
        '    <map mr="nl_diag" vaddr="0x31000000" perms="rw" setvar_vaddr="nl_diag_base" />',
        '    <map mr="nl_tsc" vaddr="0x32000000" perms="r" setvar_vaddr="nl_tsc_base" />',
        '    <map mr="nl_iommu" vaddr="0x32100000" perms="r" setvar_vaddr="nl_iommu_base" />',
    ]
    watchdog = []
    if c["reset"] == "own":
        pd.append('    <ioport id="1" addr="0xcf9" size="1" />')
    elif c["reset"] == "kbd":
        # x86hw.h: ioport id 2 is the 8042; 0xcf9 belongs to whoever holds the PCI configuration ports
        pd.append('    <ioport id="2" addr="0x64" size="1" />')
    else:
        # an I/O port has one owner: here it is the watchdog, and this page is how netlog asks it
        top.append('<memory_region name="nl_reset" size="0x1000" page_size="0x1000" />')
        pd.append('    <map mr="nl_reset" vaddr="0x33000000" perms="rw" setvar_vaddr="nl_reset_base" />')
        watchdog.append('<map mr="nl_reset" vaddr="0x7c400000" perms="r" setvar_vaddr="nl_reset_base" />')
    if c["msix"]:
        pd.append('    <map mr="nl_msix" vaddr="0x10200000" perms="rw" cached="false" setvar_vaddr="nl_msix_base" />')
        pd.append('    <irq id="1" pcidev="%s" handle="0" vector="%d" />' % (c["pci"], MSIX_VECTOR))
    pd.append('</protection_domain>')
    owner = [
        '<map mr="nl_ring" vaddr="%#x" perms="rw" setvar_vaddr="nl_ring_base" />' % OWNER_RING_VADDR,
        '<map mr="nl_diag" vaddr="%#x" perms="r" setvar_vaddr="nl_diag_base" />' % OWNER_DIAG_VADDR,
    ]
    return top, pd, owner, watchdog


def iommu_gate_map(symbol):
    """The map element for a PD that checks the IOMMU itself (netlog/iommu_status.h): the record, read-only."""
    return '<map mr="nl_iommu" vaddr="%#x" perms="r" setvar_vaddr="%s" />' % (GATE_IOMMU_VADDR, symbol)


def x25519_public(secret):
    """The X25519 public key of a 32-byte secret (RFC 7748: the Montgomery ladder over the base point 9).
    Plain Python integers - not constant time: for the build machine, where the secret is in a file anyway."""
    p, a24 = 2 ** 255 - 19, 121665
    k = bytearray(secret)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % p, (x2 - z2) % p
        aa, bb = a * a % p, b * b % p
        e = (aa - bb) % p
        da, cb = (x3 - z3) * a % p, (x3 + z3) * b % p
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + a24 * e) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def link_public(keyfile):
    """The public half of a KK key file. The arithmetic is checked against RFC 7748 (section 6.1) on every
    call: a wrong public key would only show as a gateway that cannot connect."""
    vector = ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
              "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    if x25519_public(bytes.fromhex(vector[0])).hex() != vector[1]:
        die("x25519: the RFC 7748 vector fails")
    return x25519_public(ensure_key(os.path.abspath(keyfile)))


def read_pubs(path):
    """The gateway's public keys: 64 hex digits on a line, at most two (the one in use and the next);
    empty lines and lines starting with # are skipped."""
    keys = []
    for line in open(path).read().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not re.fullmatch(r"[0-9a-fA-F]{64}", line):
            die("%s: a line that is not a public key (64 hex digits)" % path)
        keys.append(bytes.fromhex(line))
    if not 1 <= len(keys) <= 2:
        die("%s: %d public keys - want 1 or 2 (the gateway's key in use and its next one)" % (path, len(keys)))
    if len(set(keys)) != len(keys):
        die("%s: the same public key twice" % path)
    return keys


def link_header(c, keyfile, node=None, gw=None):
    """link_cfg.h of the broker PD (cell-system/broker/net.c): the same addresses netlog has, the link
    port and the link key (its own file, not the console's key)."""
    if not c["fwd"]:
        die("link-header needs fwd=PORT in the configuration")
    if (node is None) != (gw is None):
        die("link-header: node= and gw= go together")
    if keyfile == "-" and gw is None:
        die("link-header: an image without the shared key needs node= and gw= (no gateway could connect)")
    if keyfile == "-" and not c["peer"]:
        # Not fatal: the emulator stand builds such images. On hardware it is required.
        sys.stderr.write(
            "WARNING: an image with the link's keys only (no shared key) and no peer= (SPARK_LINK_PEER): its link\n"
            "         port is open to any address, and strangers who flood it can keep the gateway out after a\n"
            "         boot (docs/CONTROL_CHANNEL.md section 3.3). An image for hardware needs SPARK_LINK_PEER.\n")
    console = open(c["key"]).read().strip() if os.path.exists(c["key"]) else None

    def arr(b):
        return "{ " + ", ".join("0x%02x" % x for x in b) + " }"
    lines = [
        "/* Generated by netlog/netcfg.py for this build - contains the gateway link keys: never commit. */",
        "#pragma once",
    ]
    key = None
    if keyfile == "-":
        lines.append("#define BK_CFG_HAS_KEY 0")
    else:
        key = ensure_key(os.path.abspath(keyfile))
        if console == key.hex():
            die("the link key and the console key must be different files with different keys")
        lines += ["#define BK_CFG_HAS_KEY 1", "#define BK_CFG_KEY %s" % arr(key)]
    if gw is None:
        lines.append("#define BK_CFG_GW_KEYS 0")
    else:
        secret = ensure_key(os.path.abspath(node))
        if secret == key or console == secret.hex():
            die("the node's link key, the shared link key and the console key must be different files with different keys")
        ours = link_public(node)
        pubs = read_pubs(gw)
        if ours in pubs:
            die("%s holds the node's own public key: it must be the gateway's" % gw)
        lines += [
            "#define BK_CFG_GW_KEYS %d" % len(pubs),
            "#define BK_CFG_NODE_KEY %s" % arr(secret),
            "#define BK_CFG_GW_PUBS { %s }" % ", ".join(arr(k) for k in (pubs + [bytes(32)])[:2]),
        ]
    return "\n".join(lines + [
        "#define BK_CFG_IP %s" % arr(ipaddress.IPv4Address(c["ip"]).packed),
        "#define BK_CFG_GW %s" % arr(ipaddress.IPv4Address(c["gw"]).packed),
        "#define BK_CFG_PREFIX %d" % int(c["prefix"]),
        "#define BK_CFG_PORT %d" % int(c["fwd"]),
        "",
    ])


def fwd_system(c):
    """Phase 2, when fwd is set: (top-level elements, maps to add to the netlog PD, maps for the broker PD,
    the netlog <-> broker channel). The two packet rings are the broker's whole view of the network."""
    if not c["fwd"]:
        return [], [], [], []
    top = [
        '<!-- netlog <-> broker: IPv4 packets of TCP port %s (netlog/pktring.h) -->' % c["fwd"],
        '<memory_region name="nl_fwd_rx" size="%#x" page_size="0x1000" />' % PKR_SIZE,
        '<memory_region name="nl_fwd_tx" size="%#x" page_size="0x1000" />' % PKR_SIZE,
    ]
    netlog = [
        '    <map mr="nl_fwd_rx" vaddr="0x34000000" perms="rw" setvar_vaddr="nl_fwd_rx_base" />',
        '    <map mr="nl_fwd_tx" vaddr="0x34100000" perms="rw" setvar_vaddr="nl_fwd_tx_base" />',
    ]
    broker = [
        '<map mr="nl_fwd_rx" vaddr="0x31000000" perms="rw" setvar_vaddr="nl_fwd_rx_base" />',
        '<map mr="nl_fwd_tx" vaddr="0x31100000" perms="rw" setvar_vaddr="nl_fwd_tx_base" />',
        '<map mr="nl_tsc" vaddr="0x32000000" perms="r" setvar_vaddr="nl_tsc_base" />',
    ]
    channel = [
        '<channel>',
        '    <end pd="netlog" id="%d" />' % NETLOG_BROKER_CH,
        '    <end pd="broker" id="%d" />' % NETLOG_BROKER_CH,
        '</channel>',
    ]
    return top, netlog, broker, channel


def pub_system(c, peer="edge"):
    """docs/EDGE_SEL4.md, when pub is set: (top-level elements, maps to add to the netlog PD, maps for the edge
    PD, the netlog <-> edge channel) - as fwd_system, a ring pair of its own."""
    if not c["pub"]:
        return [], [], [], []
    top = [
        '<!-- netlog <-> %s: IPv4 packets of TCP port %s, any address (netlog/pktring.h) -->' % (peer, c["pub"]),
        '<memory_region name="nl_pub_rx" size="%#x" page_size="0x1000" />' % PKR_SIZE,
        '<memory_region name="nl_pub_tx" size="%#x" page_size="0x1000" />' % PKR_SIZE,
    ]
    netlog = [
        '    <map mr="nl_pub_rx" vaddr="0x34200000" perms="rw" setvar_vaddr="nl_pub_rx_base" />',
        '    <map mr="nl_pub_tx" vaddr="0x34300000" perms="rw" setvar_vaddr="nl_pub_tx_base" />',
    ]
    edge = [
        '<map mr="nl_pub_rx" vaddr="0x31000000" perms="rw" setvar_vaddr="nl_pub_rx_base" />',
        '<map mr="nl_pub_tx" vaddr="0x31100000" perms="rw" setvar_vaddr="nl_pub_tx_base" />',
        '<map mr="nl_tsc" vaddr="0x32000000" perms="r" setvar_vaddr="nl_tsc_base" />',
    ]
    channel = [
        '<channel>',
        '    <end pd="netlog" id="%d" />' % NETLOG_EDGE_CH,
        '    <end pd="%s" id="%d" />' % (peer, NETLOG_EDGE_CH),
        '</channel>',
    ]
    return top, netlog, edge, channel


def fetch_system(c, peer="fetch"):
    """docs/FETCH_NODE.md, when fetch is set: (top-level elements, maps to add to the netlog PD, maps for the
    fetch PD, the netlog <-> fetch channel) - as pub_system, a ring pair of its own."""
    if not c["fetch"]:
        return [], [], [], []
    top = [
        '<!-- netlog <-> %s: IPv4 packets of the apps\' outgoing fetch, TCP and DNS (netlog/pktring.h) -->' % peer,
        '<memory_region name="nl_fetch_rx" size="%#x" page_size="0x1000" />' % PKR_SIZE,
        '<memory_region name="nl_fetch_tx" size="%#x" page_size="0x1000" />' % PKR_SIZE,
    ]
    netlog = [
        '    <map mr="nl_fetch_rx" vaddr="0x34400000" perms="rw" setvar_vaddr="nl_fetch_rx_base" />',
        '    <map mr="nl_fetch_tx" vaddr="0x34500000" perms="rw" setvar_vaddr="nl_fetch_tx_base" />',
    ]
    pd = [
        '<map mr="nl_fetch_rx" vaddr="0x31000000" perms="rw" setvar_vaddr="nl_fetch_rx_base" />',
        '<map mr="nl_fetch_tx" vaddr="0x31100000" perms="rw" setvar_vaddr="nl_fetch_tx_base" />',
        '<map mr="nl_tsc" vaddr="0x32000000" perms="r" setvar_vaddr="nl_tsc_base" />',
    ]
    channel = [
        '<channel>',
        '    <end pd="netlog" id="%d" />' % NETLOG_FETCH_CH,
        '    <end pd="%s" id="%d" />' % (peer, NETLOG_FETCH_CH),
        '</channel>',
    ]
    return top, netlog, pd, channel


# TESTS ONLY options: in netlog.json only when set, so that a default build's file is as before them
OPTIONAL = {"fetch_dev_shift"}


def load(path):
    c = json.load(open(path))
    for k in OPTIONAL:
        c.setdefault(k, DEFAULTS[k])
    if set(c) != set(DEFAULTS):
        die("%s is not a netcfg.py configuration" % path)
    return c


def main():
    a = sys.argv[1:]
    if len(a) >= 2 and a[0] == "json":
        c = parse(a[2:])
        text = json.dumps({k: v for k, v in c.items() if k not in OPTIONAL or v}, indent=1, sort_keys=True) + "\n"
        try:
            if open(a[1]).read() == text:
                return  # unchanged: keep the timestamp, nothing rebuilds
        except OSError:
            pass
        open(a[1], "w").write(text)
    elif len(a) == 2 and a[0] == "header":
        sys.stdout.write(header(load(a[1])))
    elif len(a) == 2 and a[0] == "fetch-header":
        sys.stdout.write(fetch_header(load(a[1])))
    elif len(a) == 3 and a[0] == "link-header":
        sys.stdout.write(link_header(load(a[1]), a[2]))
    elif len(a) == 5 and a[0] == "link-header" and sorted(x.split("=")[0] for x in a[3:]) == ["gw", "node"]:
        kv = dict(x.split("=", 1) for x in a[3:])
        sys.stdout.write(link_header(load(a[1]), a[2], kv["node"], kv["gw"]))
    elif len(a) == 2 and a[0] == "pub":
        print(link_public(a[1]).hex())
    elif len(a) == 2 and a[0] == "key":
        ensure_key(os.path.abspath(a[1]))
    else:
        sys.stderr.write(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
