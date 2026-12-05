#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate cells-system.system: the cell manager PD (patched Microkit <cspace>: untyped, ASID,
SchedControl, TCB; the cell program ELF, a heap) and the broker PD, which owns the transport to the
gateway and nothing else (docs/NET_PHASE2.md): the manager gets fixed-format messages from it over
two shared rings and a channel. Cells are created at run time from the manager's untyped. Usage:
  gen_system.py <aarch64|x86_64> [com_port] [store=BITS] [b1=FB_PHYS,FB_BYTES] [net=CFG.json] [fb=FB_PHYS,FB_BYTES]
    store=BITS: the manager's artifact storage untyped is 2^BITS bytes (28..32, default 28)
    com_port (x86_64): I/O port of the 16550, default 0x3f8 = COM1
    net=...  (x86_64): the gateway is reached over TCP on the Intel NIC (docs/NET_PHASE2.md): adds the netlog PD
             (owner of the NIC, console over UDP, reset; configuration written by netlog/netcfg.py with fwd=PORT)
             and gives the broker the two packet rings instead of the serial line. The COM port then is the
             manager's text console, which also goes to netlog's ring
    edge=1   (with net): the edge PD (docs/EDGE_CELLS.md) - TCP, TLS and HTTP of the public port (netcfg pub=443)
             in Rust, requests straight to the manager over a ring pair of its own (channel edge 4 <-> cellmgr 58)
    edge_heap_mib=N  (with edge=1): the edge PD's heap, MiB (default 168: edge/core heap_for its 512 sockets)
    fetch=1  (with edge=1): the fetch PD (docs/FETCH_NODE.md) - the outgoing fetch of the entry's requests (netcfg
             fetch=1): netlog's third packet ring pair (channel 4 both ends) and a message ring pair to the manager
             (channel fetch 5 <-> cellmgr 57)
    guardian=1: (with net=) the guardian PD of the data service (crates/uno-guardian-pd, docs/DATA_LINK.md): a
             second ring pair broker <-> guardian and a channel; the broker then listens on fwd+1 too
    blk=DIR: (with guardian=1) the guardian's disk (docs/DATA_LINK.md section 5.2): DIR/fragment.xml, written by
             foundation/nvme/meta.py --fragment (sdfgen), is spliced in - the sDDF blk subsystem (NVMe driver, blk_virt,
             timer driver), the Storage PD, the NVMe's IO address space, the guardian's fnd-log ring maps, channels
    b1=...   (x86_64): hardware batch 1 (cells/manager/b1.h, manager/src/bench.rs) - the manager drives itself:
             the screen (linear framebuffer at FB_PHYS, FB_BYTES = stride * height), the report region shared with
             the watchdog PD b1wdog.elf (which owns the reset ports), and the bench module module.cwasm.
             No gateway, hence no broker: the COM port is the manager's text console, as before."""
import os
import re
import sys

arch = sys.argv[1]
args = [a for a in sys.argv[2:] if not a.startswith(("b1=", "net=", "fb=", "store=", "edge=", "edge_heap_mib=", "guardian=", "blk=", "fetch=", "pack=", "wdog="))]
edge = "edge=1" in sys.argv[2:]
# the edge PD's heap (Makefile SPARK_EDGE_HEAP_MIB, edge/core heap_for: 168 MiB for its 512 sockets); the PD
# takes its size from the system file (setvar_size). Below 0x50000000, where its ring to the manager is mapped.
edge_heap = [int(a[14:]) for a in sys.argv[2:] if a.startswith("edge_heap_mib=")]
edge_heap = edge_heap[0] if edge_heap else 168
if not (96 <= edge_heap <= 256 and edge_heap % 2 == 0):
    sys.exit("gen_system.py: edge_heap_mib=%d: use an even number of MiB, 96..256" % edge_heap)
fetch = "fetch=1" in sys.argv[2:]
# wdog=FILE: the node's watchdog PD (Makefile SPARK_WDOG, wdog/wdog_cfg.py): its fragment (memory region, PD, the channel
# with cellmgr 56) goes in as written. cellmgr's 56 must stay free of the system's own channels (57..60 below).
wdog = [a[5:] for a in sys.argv[2:] if a.startswith("wdog=")]
wdog = [l for l in open(wdog[0]).read().splitlines() if l.strip() and not l.lstrip().startswith("<!--")] if wdog else []
if wdog and not edge:
    sys.exit("gen_system.py: wdog= needs edge=1 (the edge's status lines are the manager's alive)")
store = [a[6:] for a in sys.argv[2:] if a.startswith("store=")]
store_bits = int(store[0]) if store else 28   # the manager's artifact storage untyped (Makefile STORE_BITS)
if not 28 <= store_bits <= 32:
    sys.exit("gen_system.py: store=%d: use 28..32" % store_bits)
fbcon = [a for a in sys.argv[2:] if a.startswith("fb=")]
fbcon = tuple(int(x, 0) for x in fbcon[0][3:].split(",")) if fbcon else None
b1 = [a for a in sys.argv[2:] if a.startswith("b1=")]
b1 = tuple(int(x, 0) for x in b1[0][3:].split(",")) if b1 else None
net = [a[4:] for a in sys.argv[2:] if a.startswith("net=")]
net = net[0] if net else None
if net and (arch != "x86_64" or b1):
    sys.exit("gen_system.py: net is x86_64-only and not for batch images")
if edge and not net:
    sys.exit("gen_system.py: edge=1 needs net=")
if fetch and not edge:
    sys.exit("gen_system.py: fetch=1 needs edge=1 (it serves the entry's requests)")
if fbcon and not net:
    sys.exit("gen_system.py: fb= is for net images (batch images get the screen with b1=)")
# guardian=1: the guardian PD of the data service and the broker's second line to it (docs/DATA_LINK.md
# section 5). Owner of these blocks: the data service (foundation); the engine's PDs are not renamed.
guardian = [a for a in sys.argv[2:] if a.startswith("guardian=")]
guardian = bool(guardian) and guardian[0] != "guardian=0"
if guardian and not net:
    sys.exit("gen_system.py: guardian=1 needs net= (the data link is the gateway's second TCP connection)")
# blk=DIR: the Storage PD and the NVMe blk subsystem for the guardian (docs/DATA_LINK.md section 5.2). Owner: the
# data service (foundation). Nothing is written here by hand: foundation/nvme/meta.py --fragment renders the sDDF
# system with sdfgen and takes it apart into DIR/fragment.xml; the config sections of its ELFs match that rendering.
blk = [a[4:] for a in sys.argv[2:] if a.startswith("blk=")]
if blk and not guardian:
    sys.exit("gen_system.py: blk= needs guardian=1 (the Storage PD serves the guardian)")
com_port = int(args[0], 0) if args else 0x3f8
if b1 and arch != "x86_64":
    sys.exit("gen_system.py: b1 is x86_64-only")
if com_port not in (0x3f8, 0x2f8, 0x3e8, 0x2e8):
    sys.exit("gen_system.py: com_port %#x is not a standard COM port" % com_port)
mr, mp, bp = [], [], []   # memory regions; maps of the manager; maps of the broker
BK_RING = 0x1000 + 0x200000  # crates/spark-bmsg: 4 KiB of positions, 2 MiB of data (BK_RING_CAP in engine.c, broker.c)

# Cell program (the spark-core cell runtime), prefilled read-only; staged into cells at run time.
mr.append('<memory_region name="cell_elf" prefill_path="cell.elf" page_size="0x1000" />')
mp.append('<map mr="cell_elf" vaddr="0x10000000" perms="r" setvar_vaddr="cell_elf" setvar_prefill_size="cell_elf_size" />')

# pack=FILE: the demo node's boot pack (docs/DEMO_NODE.md section 2.2, manager/src/pack.rs), prefilled read-only in
# 2 MiB pages. Not in the manager's ELF: 4 KiB frames of a 200 MiB section ran the CapDL initializer out of root
# CNode slots (2^17) - the kernel stops silently in a release image. FILE is found on microkit's --search-path.
pack = [a[5:] for a in sys.argv[2:] if a.startswith("pack=")]
if pack:
    if not net:
        sys.exit("gen_system.py: pack= is for the node without a gateway (net=)")
    mr.append('<memory_region name="demo_pack" prefill_path="%s" page_size="0x200000" />' % pack[0])
    mp.append('<map mr="demo_pack" vaddr="0x20000000" perms="r" setvar_vaddr="spark_demo_pack_vaddr" '
              'setvar_prefill_size="spark_demo_pack_size" />')

# Manager heap (allocator for spark-proto/postcard/staging).
mr.append('<memory_region name="mgr_heap" size="0x2000000" />')   # 32 MiB
mp.append('<map mr="mgr_heap" vaddr="0x50000000" perms="rw" setvar_vaddr="mgr_heap_base" setvar_size="mgr_heap_size" />')

# The serial line (the release kernel is silent, the line is ours): the binary transport to the gateway,
# owned by the broker; in a batch image (no gateway, no broker) the manager's text console.
line = bp if not (b1 or net) else mp
if arch == "aarch64":
    mr.append('<memory_region name="uart" size="0x1000" phys_addr="0x9000000" />')
    line.append('<map mr="uart" vaddr="0x40000000" perms="rw" cached="false" setvar_vaddr="uart_base" />')
else:
    line.append('<ioport id="0" addr="%#x" size="8" />' % com_port)
    mr.append('<memory_region name="tsc" prefill_bootinfo="x86_tsc_freq" />')
    mp.append('<map mr="tsc" vaddr="0x60000000" perms="r" setvar_vaddr="tsc_info_base" />')
    # The node's clock (GAPS D5, crates/uno-clock): the manager reads the CMOS RTC at boot and publishes the
    # offset over the TSC on this page; the guardian and the edge map it read-only. Owner: the manager.
    mp.append('<ioport id="3" addr="0x70" size="2" />')
    mr.append('<memory_region name="clock" size="0x1000" page_size="0x1000" />')
    mp.append('<map mr="clock" vaddr="0x66000000" perms="rw" setvar_vaddr="clock_page_base" />')

if not b1:
    # Broker <-> manager: one ring per direction. Both PDs map both read-write; neither trusts what the
    # other writes there (positions are checked, messages copied out before use).
    mr.append('<memory_region name="bk_in" size="%#x" page_size="0x1000" />' % BK_RING)    # broker -> manager
    mr.append('<memory_region name="bk_out" size="%#x" page_size="0x1000" />' % BK_RING)   # manager -> broker
    mr.append('<memory_region name="bk_heap" size="0x4000000" page_size="0x200000" />')   # 64 MiB: frames up to 16 MiB
    mp.append('<map mr="bk_in" vaddr="0x64000000" perms="rw" setvar_vaddr="bk_in_base" />')
    mp.append('<map mr="bk_out" vaddr="0x64400000" perms="rw" setvar_vaddr="bk_out_base" />')
    bp.append('<map mr="bk_in" vaddr="0x30000000" perms="rw" setvar_vaddr="bk_in_base" />')
    bp.append('<map mr="bk_out" vaddr="0x30400000" perms="rw" setvar_vaddr="bk_out_base" />')
    bp.append('<map mr="bk_heap" vaddr="0x50000000" perms="rw" setvar_vaddr="bk_heap_base" setvar_size="bk_heap_size" />')

# Broker <-> guardian (docs/DATA_LINK.md section 5): the data link's ring pair, the same shape as bk_in/bk_out;
# the guardian's heap; the TSC for its clock. Owner: the data service.
gp = []
blk_pds, blk_ch = [], []
if guardian:
    mr.append('<memory_region name="gd_in" size="%#x" page_size="0x1000" />' % BK_RING)    # guardian -> broker
    mr.append('<memory_region name="gd_out" size="%#x" page_size="0x1000" />' % BK_RING)   # broker -> guardian
    # The views in memory (M1_SPEC section 13.7, they grow with the history: ~1.2 KB a batch) + a checkpoint's copies
    # of the view (~3 x the snapshot while it is assembled whole) + the policy module's instances (section 5.2 (3): up
    # to 9 x 4 MiB). 128 MiB panicked at ~21 300 batches (GAPS D6, emulator): 256 until the checkpoint streams.
    # The guardian derives its data ceiling from this size (docs/M6_LITE.md "The node's ceiling"): with the module
    # and a copy, 256 MiB leave ~105 MiB for the view; past it writes that grow the data get 507, reads go on.
    gd_heap_mib = int(os.environ.get("SPARK_GUARDIAN_HEAP_MIB", "256"))
    mr.append('<memory_region name="gd_heap" size="%#x" page_size="0x200000" />' % (gd_heap_mib << 20))
    bp.append('<map mr="gd_in" vaddr="0x30800000" perms="rw" setvar_vaddr="bk_gd_in_base" />')
    bp.append('<map mr="gd_out" vaddr="0x30c00000" perms="rw" setvar_vaddr="bk_gd_out_base" />')
    gp.append('<map mr="gd_out" vaddr="0x40000000" perms="rw" setvar_vaddr="bk_from_broker_base" />')
    gp.append('<map mr="gd_in" vaddr="0x40400000" perms="rw" setvar_vaddr="bk_to_broker_base" />')
    gp.append('<map mr="gd_heap" vaddr="0x60000000" perms="rw" setvar_vaddr="heap_base" setvar_size="heap_size" />')
    # Guardian <-> manager (docs/DATA_LINK.md section 5.2 (6)): the data service's ops run in a cell outside the guardian
    # PD (K_OP_RUN, the invocation's frames back on this pair; later the local Space* route). The same shape as
    # bk_in/bk_out; neither side trusts the other's positions. Owner: the engine (manager/engine.c GUARDIAN_CH 59 and
    # gm_*_base, manager/src/lib.rs); the guardian's two symbols are the data service's (crates/uno-guardian-pd).
    mr.append('<memory_region name="gm_in" size="%#x" page_size="0x1000" />' % BK_RING)    # guardian -> manager
    mr.append('<memory_region name="gm_out" size="%#x" page_size="0x1000" />' % BK_RING)   # manager -> guardian
    mp.append('<map mr="gm_in" vaddr="0x64800000" perms="rw" setvar_vaddr="gm_in_base" />')
    mp.append('<map mr="gm_out" vaddr="0x64c00000" perms="rw" setvar_vaddr="gm_out_base" />')
    gp.append('<map mr="gm_out" vaddr="0x40800000" perms="rw" setvar_vaddr="bk_from_manager_base" />')
    gp.append('<map mr="gm_in" vaddr="0x40c00000" perms="rw" setvar_vaddr="bk_to_manager_base" />')
    gp.append('<map mr="tsc" vaddr="0x41000000" perms="r" setvar_vaddr="tsc_info_base" />')
    if arch != "aarch64":
        gp.append('<map mr="clock" vaddr="0x41200000" perms="r" setvar_vaddr="clock_page_base" />')   # the node's time (GAPS D5)
if blk:
    import xml.etree.ElementTree as ET
    frag = ET.parse(os.path.join(blk[0], "fragment.xml")).getroot()

    def lines(parent, level):
        out = []
        for e in list(parent):
            e.tail = None
            ET.indent(e, space="    ", level=level)   # nested elements end up at the depth they will be printed at
            out.append(ET.tostring(e, encoding="unicode").strip())
        return out
    # memory regions (fixed physical addresses: the NVMe's identity-mapped DMA) and the IO address space (the engine's
    # domain 17) go with the other regions; the guardian gets its two fnd-log ring maps; the PDs and channels follow
    # the guardian PD below. The driver's IOMMU status map reuses netlog's nl_iommu region (net= is a given here).
    mr += ['<!-- blk: the Storage PD and the NVMe (foundation/nvme/meta.py, fragment mode; docs/DATA_LINK.md section 5.2) -->']
    blk_mr = lines(frag.find("memory_regions"), 1) + lines(frag.find("io_address_spaces"), 1)
    mr += blk_mr
    gp += lines(frag.find("guardian_maps"), 2)
    blk_pds = lines(frag.find("protection_domains"), 1)
    blk_ch = lines(frag.find("channels"), 1)

    def check_blk(mr_all, pd_names):
        # Engine's review (z5db): sdfgen names the fragment's regions and PDs itself and hands DMA regions physical
        # addresses from paddr_top down without seeing this system; a clash would be a riddle from microkit, so fail here.
        # (1) no region or PD name twice; (2) the guardian's channel ids from the fragment are not its broker channel 1
        # (BROKER_CH in crates/uno-guardian-pd); (3) fixed physical ranges do not overlap.
        mr_all = [m for m in mr_all if m not in blk_mr]   # the system's own regions; the fragment's are checked from the tree
        own = [re.search(r'name="([^"]+)"', m).group(1) for m in mr_all if m.startswith('<memory_region')]
        frag_mr = [e.get("name") for e in frag.find("memory_regions")]
        dup = sorted(set(own) & set(frag_mr))
        if dup or len(set(frag_mr)) != len(frag_mr):
            sys.exit("gen_system: blk= memory region names clash with the system's: %s" % (dup or frag_mr))
        frag_pd = [e.get("name") for e in frag.find("protection_domains")]
        dup = sorted(set(pd_names) & set(frag_pd))
        if dup:
            sys.exit("gen_system: blk= protection domain names clash with the system's: %s" % dup)
        for ch in frag.find("channels"):
            for end in ch:
                if end.get("pd") == "guardian" and end.get("id") in ("1", "2"):
                    sys.exit("gen_system: blk= channel uses the guardian's broker (1) or manager (2) channel id")
                if end.get("pd") not in frag_pd + ["guardian"]:
                    sys.exit("gen_system: blk= channel refers to an unknown PD %r" % end.get("pd"))
        ranges = []
        for m in mr_all:
            if m.startswith('<memory_region') and 'phys_addr=' in m:
                a = re.search(r'name="([^"]+)".*?size="([^"]+)".*?phys_addr="([^"]+)"', m)
                if a:
                    ranges.append((a.group(1), int(a.group(3), 0), int(a.group(3), 0) + int(a.group(2), 0)))
        for e in frag.find("memory_regions"):
            if e.get("phys_addr"):
                ranges.append((e.get("name"), int(e.get("phys_addr"), 0), int(e.get("phys_addr"), 0) + int(e.get("size"), 0)))
        ranges.sort(key=lambda r: r[1])
        for a, b in zip(ranges, ranges[1:]):
            if b[1] < a[2]:
                sys.exit("gen_system: fixed physical ranges overlap: %s [%#x,%#x) and %s [%#x,%#x)" % (a + b))

net_pd, net_ch = [], []
if net:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "netlog"))
    import netcfg
    ncfg = netcfg.load(net)
    if not ncfg["fwd"] or ncfg["reset"] not in ("own", "kbd"):
        sys.exit("gen_system.py: the netlog configuration must have fwd=PORT and reset=own or reset=kbd")
    if blk and ncfg["reset"] != "kbd" and any(int(e.get("addr"), 0) <= 0xcf9 < int(e.get("addr"), 0) + int(e.get("size"), 0)
                                                for e in frag.iter("ioport")):
        # seL4 wants disjoint I/O port ranges: a driver on the legacy PCI configuration ports [0xcf8,0xcfc) covers the
        # reset register (foundation/nvme/meta.py without --pci-ecam); the stand's driver reads its ECAM page instead
        sys.exit("gen_system.py: with blk= a PD of the fragment holds an I/O port range over 0xcf9 (the legacy PCI configuration "
                 "ports): build netlog with reset=kbd (SPARK_NET_RESET=kbd), or the NVMe driver with meta.py --pci-ecam")
    top, net_pd, owner, _ = netcfg.system(ncfg)
    ftop, fnetlog, fbroker, net_ch = netcfg.fwd_system(ncfg)
    mr += top + ftop
    mp += owner                 # the manager is the console owner: netlog serves its ring over UDP
    # the manager checks for itself that the kernel runs with an IOMMU and does not start without one
    mp.append(netcfg.iommu_gate_map("iommu_status_base"))
    net_pd[-1:-1] = fnetlog     # before the closing tag of the netlog PD
    bp += fbroker
    # the broker's status lines, copied to the console by the manager (same format as netlog's page)
    mr.append('<memory_region name="bk_diag" size="%#x" page_size="0x1000" />' % netcfg.DIAG_SIZE)
    bp.append('<map mr="bk_diag" vaddr="0x33000000" perms="rw" setvar_vaddr="bk_diag_base" />')
    mp.append('<map mr="bk_diag" vaddr="0x7c400000" perms="r" setvar_vaddr="bk_diag_base" />')
    # the broker's copy of its initial data: what it starts from again when the manager restarts it
    mr.append('<memory_region name="bk_snap" size="0x400000" page_size="0x1000" />')    # BK_SNAP_SIZE in broker.c
    if edge:
        if not ncfg["pub"]:
            sys.exit("gen_system.py: edge=1: the netlog configuration must have pub=PORT")
        ptop, pnetlog, pedge, pch = netcfg.pub_system(ncfg)
        mr += ptop
        net_pd[-1:-1] = pnetlog
        net_ch += pch
        # edge <-> manager: one ring per direction, as the broker's (crates/spark-bmsg); its status page
        mr.append('<memory_region name="eg_in" size="%#x" page_size="0x1000" />' % BK_RING)    # edge -> manager
        mr.append('<memory_region name="eg_out" size="%#x" page_size="0x1000" />' % BK_RING)   # manager -> edge
        mr.append('<memory_region name="eg_diag" size="%#x" page_size="0x1000" />' % netcfg.DIAG_SIZE)
        mr.append('<memory_region name="edge_heap" size="%#x" page_size="0x200000" />' % (edge_heap << 20))  # edge_heap_mib=
        mp.append('<map mr="eg_in" vaddr="0x65000000" perms="rw" setvar_vaddr="eg_in_base" />')
        mp.append('<map mr="eg_out" vaddr="0x65400000" perms="rw" setvar_vaddr="eg_out_base" />')
        mp.append('<map mr="eg_diag" vaddr="0x7c600000" perms="r" setvar_vaddr="eg_diag_base" />')
        edge_maps = pedge + [
            '<map mr="edge_heap" vaddr="0x40000000" perms="rw" setvar_vaddr="edge_heap_base" setvar_size="edge_heap_size" />',
            '<map mr="eg_in" vaddr="0x50000000" perms="rw" setvar_vaddr="eg_in_base" />',
            '<map mr="eg_out" vaddr="0x50400000" perms="rw" setvar_vaddr="eg_out_base" />',
            '<map mr="eg_diag" vaddr="0x51000000" perms="rw" setvar_vaddr="eg_diag_base" />',
            '<map mr="clock" vaddr="0x52000000" perms="r" setvar_vaddr="clock_page_base" />',   # the node's time (GAPS D5)
        ]
    if fetch:
        if not ncfg["fetch"]:
            sys.exit("gen_system.py: fetch=1: the netlog configuration must have fetch=1")
        ftop2, fnetlog2, fpd, fch = netcfg.fetch_system(ncfg)
        mr += ftop2
        net_pd[-1:-1] = fnetlog2
        net_ch += fch
        # manager <-> fetch PD: one ring per direction (crates/spark-bmsg); its status page; its heap
        mr.append('<memory_region name="ft_in" size="%#x" page_size="0x1000" />' % BK_RING)    # fetch -> manager
        mr.append('<memory_region name="ft_out" size="%#x" page_size="0x1000" />' % BK_RING)   # manager -> fetch
        mr.append('<memory_region name="ft_diag" size="%#x" page_size="0x1000" />' % netcfg.DIAG_SIZE)
        mr.append('<memory_region name="ft_heap" size="0x4000000" page_size="0x1000" />')     # HEAP_SIZE in fetch/pd/rs
        mp.append('<map mr="ft_in" vaddr="0x65800000" perms="rw" setvar_vaddr="ft_in_base" />')
        mp.append('<map mr="ft_out" vaddr="0x65c00000" perms="rw" setvar_vaddr="ft_out_base" />')
        mp.append('<map mr="ft_diag" vaddr="0x7c700000" perms="r" setvar_vaddr="ft_diag_base" />')
        fetch_maps = fpd + [
            '<map mr="ft_heap" vaddr="0x40000000" perms="rw" setvar_vaddr="ft_heap_base" />',
            '<map mr="ft_in" vaddr="0x50000000" perms="rw" setvar_vaddr="ft_in_base" />',
            '<map mr="ft_out" vaddr="0x50400000" perms="rw" setvar_vaddr="ft_out_base" />',
            '<map mr="ft_diag" vaddr="0x51000000" perms="rw" setvar_vaddr="ft_diag_base" />',
        ]
        # The node's time page (GAPS D5, crates/uno-clock), the manager's, read-only: the fetch PD's wall clock for
        # certificate checks. Mapped where the image has it (the region comes with the node's clock).
        if any('name="clock"' in m for m in mr):
            fetch_maps.append('<map mr="clock" vaddr="0x52000000" perms="r" setvar_vaddr="clock_page_base" />')
    bp.append('<map mr="bk_snap" vaddr="0x33400000" perms="rw" setvar_vaddr="bk_snap_base" />')
    if fbcon:
        # hardware images: the manager's console is also drawn on the screen (cells/manager/fbcon.h) - the
        # one thing a BMC screenshot shows if the network does not come up
        page = 0x200000 if fbcon[0] % 0x200000 == 0 else 0x1000      # same rule as fbcon.h FB_MAP_SIZE
        size = (fbcon[1] + page - 1) // page * page
        mr.append('<memory_region name="fb" size="%#x" page_size="%#x" phys_addr="%#x" />' % (size, page, fbcon[0]))
        mr.append('<memory_region name="fbinfo" prefill_bootinfo="x86_framebuffer" />')
        mp.append('<map mr="fb" vaddr="0x78000000" perms="rw" cached="false" setvar_vaddr="fb_base" />')
        mp.append('<map mr="fbinfo" vaddr="0x61000000" perms="r" setvar_vaddr="fbinfo_base" />')

wd = []
if b1:
    page = 0x200000 if b1[0] % 0x200000 == 0 else 0x1000      # same rule as cells/manager/fbcon.h FB_MAP_SIZE
    size = (b1[1] + page - 1) // page * page
    mr.append('<memory_region name="fb" size="%#x" page_size="%#x" phys_addr="%#x" />' % (size, page, b1[0]))
    mr.append('<memory_region name="fbinfo" prefill_bootinfo="x86_framebuffer" />')
    mr.append('<memory_region name="b1" size="0x10000" page_size="0x1000" />')
    mr.append('<memory_region name="module" prefill_path="module.cwasm" page_size="0x1000" />')
    shared = ['<map mr="b1" vaddr="0x62000000" perms="rw" setvar_vaddr="b1_base" />',
              '<map mr="fb" vaddr="0x78000000" perms="rw" cached="false" setvar_vaddr="fb_base" />',
              '<map mr="fbinfo" vaddr="0x61000000" perms="r" setvar_vaddr="fbinfo_base" />']
    mp += shared
    mp.append('<map mr="module" vaddr="0x30000000" perms="r" setvar_vaddr="module_cwasm" setvar_prefill_size="module_cwasm_size" />')
    wd = shared + ['<map mr="tsc" vaddr="0x60000000" perms="r" setvar_vaddr="tsc_info_base" />',
                   '<ioport id="1" addr="0xcf9" size="1" />', '<ioport id="2" addr="0x64" size="1" />']

# The guardian's and the Storage PD's console on the release kernel (GAPS D6): microkit_dbg_puts is silent there, so
# their lines also go to a status page each (foundation/nvme/fnd_storage_shim.c), which the manager copies to its
# console like netlog's (cell-system/manager/engine.c console_poll).
if net and guardian:
    mr.append('<memory_region name="gd_diag" size="%#x" page_size="0x1000" />' % netcfg.DIAG_SIZE)
    gp.append('<map mr="gd_diag" vaddr="0x43000000" perms="rw" setvar_vaddr="fnd_diag_base" />')
    mp.append('<map mr="gd_diag" vaddr="0x7ca00000" perms="r" setvar_vaddr="gd_diag_base" />')
if net and blk:
    mr.append('<memory_region name="st_diag" size="%#x" page_size="0x1000" />' % netcfg.DIAG_SIZE)
    mp.append('<map mr="st_diag" vaddr="0x7cb00000" perms="r" setvar_vaddr="st_diag_base" />')
    st_map = '<map mr="st_diag" vaddr="0x43000000" perms="rw" setvar_vaddr="fnd_diag_base" />'
    for i, l in enumerate(blk_pds):
        if l.startswith('<protection_domain name="storage"'):
            at = l.rindex('</protection_domain>')
            blk_pds[i] = l[:at] + '    ' + st_map + '\n' + l[at:]
            break
    else:
        sys.exit("gen_system: blk= fragment has no protection domain named storage")

if blk:
    check_blk([m for m in mr if not m.startswith('<!--')],
              ["cellmgr", "broker"] + (["edge"] if edge else []) + (["fetch"] if fetch else []) + (["guardian"] if guardian else []) + (["b1wdog"] if wd else []) + (["netlog"] if net else []))

print('<?xml version="1.0" encoding="UTF-8"?>')
print('<!-- Uno Spark cell system: cell manager PD + broker PD + dynamically created cells. -->')
print('<system>')
for m in mr:
    print('    ' + m)
if wd:
    print('    <protection_domain name="b1wdog" priority="254" budget="50000" period="250000">')
    print('        <program_image path="b1wdog.elf" />')
    for m in wd:
        print('        ' + m)
    print('    </protection_domain>')
print('    <protection_domain name="cellmgr" priority="200" stack_size="0x40000">')
print('        <program_image path="manager.elf" />')
for m in mp:
    print('        ' + m)
print('''        <cspace>
            <cap_cnode slot="1" size_bits="18" />
            <cap_untyped slot="2" size_bits="29" />
            <cap_untyped slot="3" size_bits="%d" />
            <cap_asid_pool slot="4" />
            <cap_sched_control slot="5" />
            <cap_tcb slot="6" pd="cellmgr" />%s
        </cspace>
    </protection_domain>''' % (store_bits, '\n            <cap_tcb slot="7" pd="broker" />' if net else ''))
if not b1:
    # On the serial line the broker polls, so it runs below every cell (cells are at 100): it gets the CPU
    # when the manager and the cells wait. On the network it is driven by netlog's notifications and runs
    # above the cells (TCP answers while a cell computes) and below the manager (it cannot hold the manager
    # up). No <cspace>: nothing but its mappings, its port and its channels. On the network the manager
    # holds the broker's TCB (slot 7 above, S_BROKER_TCB in engine.c): it restarts a broker that died.
    print('    <protection_domain name="broker" priority="%d" stack_size="0x10000">' % (190 if net else 50))
    print('        <program_image path="broker.elf" />')
    for m in bp:
        print('        ' + m)
    print('    </protection_domain>')
    # ids: BROKER_CH in manager/engine.c, MGR_CH in broker/broker.c
    print('    <channel>')
    print('        <end pd="broker" id="1" />')
    print('        <end pd="cellmgr" id="60" />')
    print('    </channel>')
if edge:
    # Above the cells (100: TLS and new connections go on while a cell computes), below the broker (190) and
    # the manager (200). No COM port (the manager's console shows its lines), no rights but its maps.
    print('    <protection_domain name="edge" priority="150" stack_size="0x40000">')
    print('        <program_image path="edge.elf" />')
    for m in edge_maps:
        print('        ' + m)
    print('    </protection_domain>')
    # ids: EDGE_CH in manager/engine.c, the manager's channel in edge/pd/edge.c
    print('    <channel>')
    print('        <end pd="edge" id="4" />')
    print('        <end pd="cellmgr" id="58" />')
    print('    </channel>')
if fetch:
    # Above the cells (100), just below the edge (150: the entry stays responsive while handshakes run here),
    # below the broker and the manager. No COM port, no rights but its maps (no NIC: netlog's rings only).
    print('    <protection_domain name="fetch" priority="140" stack_size="0x40000">')
    print('        <program_image path="fetch.elf" />')
    for m in fetch_maps:
        print('        ' + m)
    print('    </protection_domain>')
    # ids: FETCH_CH in manager/engine.c, CH_CELLS in fetch/pd/fetch.c
    print('    <channel>')
    print('        <end pd="fetch" id="5" />')
    print('        <end pd="cellmgr" id="57" />')
    print('    </channel>')
if guardian:
    # The guardian PD (docs/DATA_LINK.md section 5): below the broker (190), above the cells (100) - it answers the
    # gateway's space calls while cells compute and cannot hold the broker up. No <cspace>: its rings, its heap, the
    # clock and one channel. Ids: GD_CH in broker/broker.c, BROKER_CH in crates/uno-guardian-pd.
    print('    <protection_domain name="guardian" priority="180" stack_size="0x40000">')
    print('        <program_image path="guardian.elf" />')
    for m in gp:
        print('        ' + m)
    print('    </protection_domain>')
    print('    <channel>')
    print('        <end pd="broker" id="3" />')
    print('        <end pd="guardian" id="1" />')
    print('    </channel>')
    # ids: GUARDIAN_CH in manager/engine.c, MANAGER_CH in crates/uno-guardian-pd (section 5.2 (6))
    print('    <channel>')
    print('        <end pd="cellmgr" id="59" />')
    print('        <end pd="guardian" id="2" />')
    print('    </channel>')
    # the Storage PD and the blk subsystem (blk=): their channel to the guardian is id 7 on both ends (FND_GUARDIAN_CH
    # in crates/uno-guardian-pd, FND_STORAGE_CH in crates/uno-storage-pd-microkit)
    for l in blk_pds + blk_ch:
        print('    ' + l)
for l in net_pd + net_ch:
    print('    ' + l)
for l in wdog:
    print('    ' + l)
print('</system>')
