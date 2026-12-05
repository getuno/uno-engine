#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
"""Uno Spark: hello.system for x86_64 - the hello PD owns the console 16550 at COM_PORT.
Usage: gen_system.py <com_port> [fb=PHYS,SIZE] [net=CFG.json]   (0x3f8 = COM1, 0x2f8 = COM2; other
boards use hello.system). fb: also the framebuffer (SIZE = stride * height) and the kernel's
framebuffer record, as for the cell manager (cells/system/gen_system.py, cells/manager/fbcon.h).
net: also the netlog PD (console over UDP) with the configuration written by netlog/netcfg.py."""
import os
import sys

port = int(sys.argv[1], 0)
if port not in (0x3f8, 0x2f8, 0x3e8, 0x2e8):
    sys.exit("gen_system.py: %#x is not a standard COM port" % port)
extra = ""
mrs = ""
pds = ""
opt = dict(a.split("=", 1) for a in sys.argv[2:])
if set(opt) - {"fb", "net"}:
    sys.exit("gen_system.py: unknown option(s) %s" % sorted(set(opt) - {"fb", "net"}))
if "fb" in opt:
    base, size = (int(x, 0) for x in opt["fb"].split(","))
    page = 0x200000 if base % 0x200000 == 0 else 0x1000
    size = (size + page - 1) // page * page
    mrs = ('    <memory_region name="fb" size="%#x" page_size="%#x" phys_addr="%#x" />\n'
           '    <memory_region name="fbinfo" prefill_bootinfo="x86_framebuffer" />\n' % (size, page, base))
    extra = ('\n        <map mr="fb" vaddr="0x40000000" perms="rw" cached="false" setvar_vaddr="fb_base" />'
             '\n        <map mr="fbinfo" vaddr="0x41000000" perms="r" setvar_vaddr="fbinfo_base" />')
if "net" in opt:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netlog"))
    import netcfg
    top, pd, owner, watchdog = netcfg.system(netcfg.load(opt["net"]))
    if watchdog:
        sys.exit("gen_system.py: hello has no watchdog PD: build netlog with reset=own")
    mrs += "".join("    %s\n" % l for l in top)
    pds = "".join("    %s\n" % l for l in pd)
    extra += "".join("\n        " + l for l in owner)
print('''<?xml version="1.0" encoding="UTF-8"?>
<!--
 Copyright 2021, Breakaway Consulting Pty. Ltd.

 SPDX-License-Identifier: BSD-2-Clause
-->
<system>
%s    <protection_domain name="hello">
        <program_image path="hello.elf" />
        <ioport id="0" addr="%#x" size="8" />%s
    </protection_domain>
%s</system>''' % (mrs, port, extra, pds))
