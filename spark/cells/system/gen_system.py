#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate cells.system: one cell-manager PD that owns untyped memory (patched Microkit <cspace>).
Usage: gen_system.py <aarch64|x86_64> <uart|nouart> <wasm|nowasm> [com=PORT] [bb=PHYS,SIZE] [fb=PHYS,SIZE] [b1=ROLE] [klog=PHYS,SIZE] [net=CFG.json]
  com=PORT        x86_64: I/O port base of the console 16550 (release builds), default 0x3f8 (COM1)
  bb=PHYS,SIZE    x86_64: black box (hw/BLACKBOX.md) - this physical RAM window, uncached
  fb=PHYS,SIZE    x86_64: framebuffer console (cells/manager/fbcon.h) - SIZE = stride * height bytes
                  of the framebuffer at PHYS, uncached, plus the kernel's framebuffer bootinfo record
  b1=ROLE         x86_64, with fb: hardware batch 1 (cells/manager/b1.h) - a 64 KiB report region shared with
                  the watchdog PD b1wdog.elf, which also maps the screen and owns the reset ports.
                  ROLE: only (this manager shows the report)
  klog=PHYS,SIZE  x86_64: the kernel boot log window of the debug-log kernel (cells/patches/debug/), read-only
  net=CFG.json    x86_64: the netlog PD (console over UDP, netlog/) with the configuration written by
                  netlog/netcfg.py; the manager gets the console ring and netlog's status page
Who resets the machine - one owner of the reset ports per image (an I/O port range can be issued only
once), everybody else asks it through shared memory:
  b1                the watchdog PD (0xcf9 and 0x64); the manager asks by state B1_ST_RESET, netlog (if
                    present) through its request page, and netlog's own dead-man timer is off
  net without b1    netlog (0xcf9); the manager asks through the console ring and keeps 0x64 as a fallback
  bb or fb only     the manager itself (0xcf9 and 0x64, cells/manager/x86hw.h)"""
import os
import sys
arch, uart, wasm = sys.argv[1], sys.argv[2] == "uart", sys.argv[3] == "wasm"
opt = dict(a.split("=", 1) for a in sys.argv[4:])
if set(opt) - {"com", "bb", "fb", "b1", "klog", "net"}:
    sys.exit("gen_system.py: unknown option(s) %s" % sorted(set(opt) - {"com", "bb", "fb", "b1", "klog", "net"}))
b1 = opt.get("b1")
klog = tuple(int(x, 0) for x in opt["klog"].split(",")) if "klog" in opt else None
if b1 and (b1 not in ("only",) or "fb" not in opt or "bb" in opt):
    sys.exit("gen_system.py: b1=only needs fb and no bb")
if klog and (klog[0] % 0x200000 or klog[1] % 0x200000 or not klog[1]):
    sys.exit("gen_system.py: klog phys/size must be 2 MiB multiples")
com_port = int(opt.get("com", "0x3f8"), 0)
bb = tuple(int(x, 0) for x in opt["bb"].split(",")) if "bb" in opt else None
fb = tuple(int(x, 0) for x in opt["fb"].split(",")) if "fb" in opt else None
LARGE, SMALL = 0x200000, 0x1000
if com_port not in (0x3f8, 0x2f8, 0x3e8, 0x2e8):
    sys.exit("gen_system.py: com_port %#x is not a standard COM port" % com_port)
net = opt.get("net")
if (bb or fb or net) and arch != "x86_64":
    sys.exit("gen_system.py: the black box, the framebuffer console and the network console are x86_64-only")
if bb and (bb[0] % LARGE or bb[1] % LARGE or not bb[1]):
    sys.exit("gen_system.py: black box phys/size must be 2 MiB multiples")
if fb and (fb[0] % SMALL or not fb[1]):
    sys.exit("gen_system.py: framebuffer base must be 4 KiB aligned")
mr, mp = [], []
mr.append('<memory_region name="triv_elf" prefill_path="cell_trivial.elf" page_size="0x1000" />')
mp.append('<map mr="triv_elf" vaddr="0x10000000" perms="r" setvar_vaddr="triv_elf" setvar_prefill_size="triv_elf_size" />')
if wasm:
    mr.append('<memory_region name="wasm_elf" prefill_path="cell_wasm.elf" page_size="0x1000" />')
    mr.append('<memory_region name="module" prefill_path="module.cwasm" page_size="0x1000" />')
    mp.append('<map mr="wasm_elf" vaddr="0x20000000" perms="r" setvar_vaddr="wasm_elf" setvar_prefill_size="wasm_elf_size" />')
    mp.append('<map mr="module" vaddr="0x30000000" perms="r" setvar_vaddr="module_cwasm" setvar_prefill_size="module_cwasm_size" />')
if uart and arch == "aarch64":
    mr.append('<memory_region name="uart" size="0x1000" phys_addr="0x9000000" />')
    mp.append('<map mr="uart" vaddr="0x40000000" perms="rw" cached="false" setvar_vaddr="uart_base" />')
if uart and arch == "x86_64":
    mp.append('<ioport id="0" addr="%#x" size="8" />' % com_port)
if arch == "x86_64":
    mr.append('<memory_region name="tsc" prefill_bootinfo="x86_tsc_freq" />')
    mp.append('<map mr="tsc" vaddr="0x60000000" perms="r" setvar_vaddr="tsc_info_base" />')
if bb:
    # Physical window outside seL4's RAM (GRUB cutmem): device frames, 2 MiB pages, uncached,
    # read/write without execute.
    mr.append('<memory_region name="bbox" size="%#x" page_size="0x200000" phys_addr="%#x" />' % (bb[1], bb[0]))
    mp.append('<map mr="bbox" vaddr="0x70000000" perms="rw" cached="false" setvar_vaddr="bbox_base" />')
if fb:
    # Linear framebuffer (a PCI BAR: device frames), 2 MiB pages if the base allows it; the size is
    # rounded up the same way in cells/manager/fbcon.h (FB_MAP_SIZE).
    page = LARGE if fb[0] % LARGE == 0 else SMALL
    size = (fb[1] + page - 1) // page * page
    mr.append('<memory_region name="fb" size="%#x" page_size="%#x" phys_addr="%#x" />' % (size, page, fb[0]))
    mp.append('<map mr="fb" vaddr="0x78000000" perms="rw" cached="false" setvar_vaddr="fb_base" />')
    mr.append('<memory_region name="fbinfo" prefill_bootinfo="x86_framebuffer" />')
    mp.append('<map mr="fbinfo" vaddr="0x61000000" perms="r" setvar_vaddr="fbinfo_base" />')
RESET_PORTS = ['<ioport id="1" addr="0xcf9" size="1" />', '<ioport id="2" addr="0x64" size="1" />']
if (bb or fb) and not b1:
    # end of the run: machine reset (ids must match cells/manager/x86hw.h)
    mp += RESET_PORTS if not net else RESET_PORTS[1:]   # with net: 0xcf9 is netlog's, the manager keeps 0x64
wd = []
if b1:
    mr.append('<memory_region name="b1" size="0x10000" page_size="0x1000" />')
    mp.append('<map mr="b1" vaddr="0x62000000" perms="rw" setvar_vaddr="b1_base" />')
    wd = ['<map mr="b1" vaddr="0x62000000" perms="rw" setvar_vaddr="b1_base" />',
          '<map mr="tsc" vaddr="0x60000000" perms="r" setvar_vaddr="tsc_info_base" />',
          '<map mr="fb" vaddr="0x78000000" perms="rw" cached="false" setvar_vaddr="fb_base" />',
          '<map mr="fbinfo" vaddr="0x61000000" perms="r" setvar_vaddr="fbinfo_base" />'] + RESET_PORTS
if klog:
    # Physical window outside seL4's RAM (GRUB cutmem) that the debug-log kernel writes its boot log to.
    mr.append('<memory_region name="klog" size="%#x" page_size="0x200000" phys_addr="%#x" />' % (klog[1], klog[0]))
    # cached, like the kernel's own mapping of this RAM: two views of one page with different cache types are
    # not guaranteed to agree on real hardware
    mp.append('<map mr="klog" vaddr="0x74000000" perms="r" setvar_vaddr="klog_base" />')
net_pd = []
if net:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "netlog"))
    import netcfg
    ncfg = netcfg.load(net)
    # One owner of the reset ports per image: the watchdog if there is one, else netlog, else the manager.
    if (ncfg["reset"] == "watchdog") != bool(b1):
        sys.exit("gen_system.py: netlog's reset=%s does not fit an image %s the b1 watchdog" % (ncfg["reset"], "with" if b1 else "without"))
    top, net_pd, owner, watchdog = netcfg.system(ncfg)
    mr += top
    mp += owner
    wd += watchdog
print('<?xml version="1.0" encoding="UTF-8"?>')
print('<!-- Uno Spark cells spike: the cell manager creates cells (PDs) at run time from its untyped. -->')
print('<system>')
for m in mr:
    print('    ' + m)
if wd:
    # The watchdog: above everything; its loop yields its budget away at once, the 50 ms are for showing the
    # report itself when a step hangs (cells/manager/b1wdog.c).
    print('    <protection_domain name="b1wdog" priority="254" budget="50000" period="250000">')
    print('        <program_image path="b1wdog.elf" />')
    for m in wd:
        print('        ' + m)
    print('    </protection_domain>')
print('    <protection_domain name="cellmgr" priority="200" stack_size="0x10000">')
print('        <program_image path="cellmgr.elf" />')
for m in mp:
    print('        ' + m)
print('''        <cspace>
            <cap_cnode slot="1" size_bits="17" />
            <cap_untyped slot="2" size_bits="29" />
            <cap_untyped slot="3" size_bits="24" />
            <cap_asid_pool slot="4" />
            <cap_sched_control slot="5" />
            <cap_tcb slot="6" pd="cellmgr" />
        </cspace>
    </protection_domain>''')
for l in net_pd:
    print('    ' + l)
print('</system>')
