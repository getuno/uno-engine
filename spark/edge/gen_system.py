#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Uno Spark edge image (docs/EDGE_SEL4.md): the netlog PD (NIC, ARP, console over UDP) and the edge PD,
which gets netlog's packet rings for the public TCP port (netcfg pub=PORT, 443) - TCP, TLS and HTTP in Rust.
Usage: gen_system.py NETLOG_JSON [HEAP_MIB] > edge.system   (the edge PD's heap, default 168: edge/core heap_for its 512
sockets; edge/Makefile SPARK_EDGE_HEAP_MIB)"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netlog"))
import netcfg  # noqa: E402

c = netcfg.load(sys.argv[1])
heap = int(sys.argv[2]) if len(sys.argv) > 2 else 168
if not (96 <= heap <= 256 and heap % 2 == 0):
    sys.exit("gen_system.py: HEAP_MIB=%d: use an even number of MiB, 96..256" % heap)
if not c["pub"] or c["reset"] != "own":
    sys.exit("gen_system.py: the netlog configuration must have pub=PORT and reset=own")
top, netlog_pd, owner, _ = netcfg.system(c)
ftop, fnetlog, fedge, ch = netcfg.pub_system(c)
netlog_pd[-1:-1] = fnetlog
out = ['<?xml version="1.0" encoding="UTF-8"?>', '<system>']
out += ["    " + l for l in top + ftop]
out.append('    <memory_region name="edge_heap" size="%#x" page_size="0x200000" />' % (heap << 20))  # the PD takes its size (setvar_size)
out += ["    " + l for l in netlog_pd]
# Below netlog (253), above where cells will be (100). Owns COM1 for its status lines (the console of this
# image); the console over UDP stays netlog's own.
out += [
    '    <protection_domain name="edge" priority="150" stack_size="0x40000">',
    '        <program_image path="edge.elf" />',
    '        <map mr="edge_heap" vaddr="0x40000000" perms="rw" setvar_vaddr="edge_heap_base" setvar_size="edge_heap_size" />',
    '        <ioport id="0" addr="0x3f8" size="8" />',
]
out += ["        " + l for l in fedge + owner]
out.append('    </protection_domain>')
out += ["    " + l for l in ch]
out.append('</system>')
print("\n".join(out))
