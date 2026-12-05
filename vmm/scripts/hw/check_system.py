#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Static checks of a hardware variant against the limits of the test server, before anything
is booted. The rehearsal in QEMU cannot show these (QEMU has one IOAPIC, the server has two and
our kernel knows only the first: an IOAPIC interrupt that works in QEMU does not on the server).

  --system <Microkit .system file>   no <irq> element of any kind (IOAPIC or MSI: this variant
                                     has no host interrupts); no <ioport> other than the two
                                     one-byte ports a build with HW_AUTORESET_S > 0 uses to reset
                                     the machine (0xCF9 and 0x64); the only regions at fixed
                                     physical addresses are the framebuffer and the HPET
  --kernel-config <gen_config.h>     the kernel options the server needs: xAPIC (x2APIC is
                                     disabled by the BIOS), one IOAPIC known, IOMMU support on
                                     (DMAR is present), VT-x on, no SVM
  --root-task-sources <files>        for the G1 root task (no system description): the sources
                                     never ask for an interrupt and take no I/O ports besides
                                     COM1 and the two of the machine reset. One exception, only
                                     with a kernel with CONFIG_VTD_INTREMAP (--kernel-config) and
                                     only inside "#ifdef CONFIG_VTD_INTREMAP" blocks (the IR
                                     selfcheck of g1/bench.c, docs/HW_BATCH_2.md): IOAPIC 0 pin 2
                                     (ISA IRQ 0, the PIT, on the first IOAPIC: the one the kernel
                                     knows) and the PIT ports 0x40..0x43. Without that kernel
                                     option those blocks are not compiled and are not looked at.
  --vendor intel|amd | --amd         the machine the image is for (default intel: everything above, with
                                     exactly its old output). With amd (docs/HW_PACKAGE.md B2) the
                                     --kernel-config rules change, the rest does not:
                                       required on : CONFIG_X86_SVM, and the umbrella options it sits
                                                     on: CONFIG_VTX, CONFIG_X86_64_VTX_64BIT_GUESTS
                                                     (kernel-patches/svm/0003: KernelX86SVM DEPENDS
                                                     KernelVTX, so "VT-x off" is NOT what an SVM
                                                     kernel looks like), plus XAPIC, IRQ_IOAPIC, MCS,
                                                     multiboot2 header as for intel
                                       required off: CONFIG_X2APIC (the kernel is xAPIC-only), the
                                                     Intel CONFIG_VTD_INTREMAP; CONFIG_IOMMU without
                                                     CONFIG_AMD_VI (that is the VT-d backend, there is
                                                     no DMAR on an AMD board)
                                       shown        : X86_SVM_DEADLINE, X86_SVM_TSC_RATIO, AMD_VI_IRT_TABLES
                                     Every message of an amd run starts with "[amd]".
  --iommu required|forbidden|any     the IOMMU the image is meant to use. intel: default required (the
                                     old rule, CONFIG_IOMMU on). amd: default any; required means
                                     CONFIG_IOMMU + CONFIG_AMD_VI on (a1-amdvi), forbidden means both off.
Exit status 1 and a message for every violation.
"""
import argparse
import re
import sys
import xml.etree.ElementTree as ET


def split_ifdef(src, macro):
    """(the source without its "#ifdef macro" ... "#endif" blocks, the text of those blocks). Nested
    #if/#endif inside a block are followed; such a block must not have an #else/#elif of its own."""
    out, blk = [], []
    depth = 0
    for line in src.splitlines(keepends=True):
        t = line.strip()
        if depth == 0:
            if re.match(r"#\s*ifdef\s+%s\b" % macro, t) or re.match(r"#\s*if\s+defined\(%s\)\s*$" % macro, t):
                depth = 1
                blk.append(line)
            else:
                out.append(line)
            continue
        blk.append(line)
        if re.match(r"#\s*if", t):
            depth += 1
        elif re.match(r"#\s*endif", t):
            depth -= 1
        elif depth == 1 and re.match(r"#\s*(else|elif)", t):
            raise SystemExit("check_system: #else inside an #ifdef %s block is not supported" % macro)
    return "".join(out), "".join(blk)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--system")
    ap.add_argument("--fb-paddr")
    ap.add_argument("--hpet-paddr", default="0xfed00000")
    ap.add_argument("--kernel-config")
    ap.add_argument("--root-task-sources", nargs="*")
    ap.add_argument("--vendor", choices=["intel", "amd"], default="intel")
    ap.add_argument("--amd", dest="vendor", action="store_const", const="amd", help="same as --vendor amd")
    ap.add_argument("--iommu", choices=["required", "forbidden", "any"])
    a = ap.parse_args()
    amd = a.vendor == "amd"
    # every message of an amd run says so; an intel run prints what it always printed
    tag = "[amd] " if amd else ""
    bad = []
    done = []

    if a.system:
        root = ET.parse(a.system).getroot()
        irqs = list(root.iter("irq"))
        for e in irqs:
            bad.append("%s: <irq %s>: this variant must not use host interrupts" % (a.system, e.attrib))
        # exactly the ports of the machine reset (x1/hw/vmm_hw.c, hold_and_reset), one byte each
        reset_ports = {0xcf9: "reset control register", 0x64: "keyboard controller command port"}
        ioports = list(root.iter("ioport"))
        for e in ioports:
            try:
                addr, size = int(e.attrib.get("addr", ""), 0), int(e.attrib.get("size", ""), 0)
            except ValueError:
                addr, size = None, None
            if addr not in reset_ports or size != 1:
                bad.append("%s: <ioport %s>: the only I/O ports that may be handed out are 0xcf9 and 0x64, one "
                           "byte each (machine reset)" % (a.system, e.attrib))
        # Not vendor-specific, so the same in both modes: the reset ports are the PC chipset's (CF9h and the
        # 8042 are on AMD FCHs too), the HPET base 0xfed00000 is the architectural default on both
        # vendors, "no <irq>" is a property of the variant. The framebuffer address is board-specific
        # (0xfa000000 is the ASPEED of the Intel reference machine): an AMD run must pass its own --fb-paddr.
        allowed = {}
        if a.fb_paddr:
            allowed[int(a.fb_paddr, 0)] = "framebuffer"
        allowed[int(a.hpet_paddr, 0)] = "HPET"
        fixed = []
        for e in root.iter("memory_region"):
            if "phys_addr" in e.attrib:
                p = int(e.attrib["phys_addr"], 0)
                fixed.append("%s at %#x" % (e.attrib["name"], p))
                if p not in allowed:
                    bad.append("%s: region %s at fixed physical address %#x (only the framebuffer and the HPET "
                               "may be)" % (a.system, e.attrib["name"], p))
        pds = [e.attrib["name"] for e in root.iter("protection_domain")]
        vms = len(list(root.iter("virtual_machine")))
        done.append("%s: %d protection domains, %d virtual machines, 0 <irq>, %s; fixed physical regions: %s"
                    % (a.system.split("/")[-1], len(pds), vms,
                       "%d <ioport> (machine reset: 0xcf9, 0x64)" % len(ioports) if ioports else "0 <ioport>",
                       ", ".join(fixed) or "none"))

    if a.kernel_config:
        cfg = open(a.kernel_config).read()

        def on(name):
            return re.search(r"^#define %s\b" % name, cfg, re.M) is not None

        def val(name):
            m = re.search(r"^#define %s\s+(\S+)" % name, cfg, re.M)
            return m.group(1) if m else None

        want_on = ["CONFIG_XAPIC", "CONFIG_IRQ_IOAPIC", "CONFIG_IOMMU", "CONFIG_VTX", "CONFIG_X86_64_VTX_64BIT_GUESTS",
                   "CONFIG_KERNEL_MCS", "CONFIG_MULTIBOOT2_HEADER"]
        want_off = ["CONFIG_X2APIC", "CONFIG_X86_SVM"]
        iommu_txt = "IOMMU support"
        if amd:
            # CONFIG_VTX and CONFIG_IOMMU stay on in an SVM / AMD-Vi kernel: they are the umbrella options
            # (KernelX86SVM DEPENDS KernelVTX, KernelAMDVi DEPENDS KernelIOMMU), the vendor shows in
            # CONFIG_X86_SVM and CONFIG_AMD_VI. The Intel rule "no SVM" turns into "SVM".
            want_on = ["CONFIG_XAPIC", "CONFIG_IRQ_IOAPIC", "CONFIG_VTX", "CONFIG_X86_64_VTX_64BIT_GUESTS",
                       "CONFIG_X86_SVM", "CONFIG_KERNEL_MCS", "CONFIG_MULTIBOOT2_HEADER"]
            want_off = ["CONFIG_VTD_INTREMAP"]
        elif a.iommu in ("any", "forbidden"):
            want_on.remove("CONFIG_IOMMU")
            if a.iommu == "forbidden":
                want_off.append("CONFIG_IOMMU")
            iommu_txt = "IOMMU %s" % ("not required" if a.iommu == "any" else "off")
        for n in want_on:
            if not on(n):
                bad.append("%s: %s must be set for the test server" % (a.kernel_config, n))
        for n in want_off:
            if on(n):
                bad.append("%s: %s must not be set for the test server" % (a.kernel_config, n))
        if amd:
            if on("CONFIG_X2APIC"):
                bad.append("%s: CONFIG_X2APIC must not be set: our kernel is xAPIC-only (AMD_VI_DESIGN.md). Note the "
                           "other direction: a Zen 4 BIOS may force x2APIC (APIC mode / more than 255 threads) and "
                           "then this kernel does not boot at all; that cannot be seen here, check it in the BIOS "
                           "before the window" % a.kernel_config)
            iommu, vi = on("CONFIG_IOMMU"), on("CONFIG_AMD_VI")
            want = a.iommu or "any"
            if iommu and not vi:
                bad.append("%s: CONFIG_IOMMU without CONFIG_AMD_VI is the VT-d backend; an AMD board has no DMAR "
                           "(use KernelAMDVi, or no IOMMU at all)" % a.kernel_config)
            elif vi and not iommu:
                bad.append("%s: CONFIG_AMD_VI without CONFIG_IOMMU (inconsistent gen_config.h)" % a.kernel_config)
            elif want == "required" and not vi:
                bad.append("%s: --iommu required: CONFIG_IOMMU and CONFIG_AMD_VI must be set for an image that "
                           "uses the IOMMU" % a.kernel_config)
            elif want == "forbidden" and vi:
                bad.append("%s: --iommu forbidden: CONFIG_IOMMU and CONFIG_AMD_VI must not be set" % a.kernel_config)
            extras = ", ".join(n for n in ("CONFIG_X86_SVM_DEADLINE", "CONFIG_X86_SVM_TSC_RATIO") if on(n)) or "none"
            done.append("kernel: xAPIC, SVM (umbrella VT-x options on, 64-bit guests), MCS, multiboot2 header; no x2APIC "
                        "(BIOS x2APIC not checkable here), no VT-d backend, no VTD_INTREMAP; AMD-Vi %s%s; SVM options: "
                        "%s; MAX_NUM_IOAPIC=%s, MAX_NUM_NODES=%s, %s" % (
                            "on" if vi else "off", ", AMD_VI_IRT_TABLES=%s" % (val("CONFIG_AMD_VI_IRT_TABLES") or "default") if vi else "",
                            extras, val("CONFIG_MAX_NUM_IOAPIC"), val("CONFIG_MAX_NUM_NODES"),
                            "debug" if on("CONFIG_DEBUG_BUILD") else "release"))
        else:
            done.append("kernel: xAPIC, %s, VT-x (64-bit guests), MCS, multiboot2 header; no x2APIC, no SVM; "
                        "MAX_NUM_IOAPIC=%s, MAX_NUM_NODES=%s, %s" % (
                            iommu_txt, val("CONFIG_MAX_NUM_IOAPIC"), val("CONFIG_MAX_NUM_NODES"),
                            "debug" if on("CONFIG_DEBUG_BUILD") else "release"))

    ports_seen = set()
    intremap = a.kernel_config is not None and re.search(
        r"^#define CONFIG_VTD_INTREMAP\b", open(a.kernel_config).read(), re.M) is not None
    ir_used = []
    for f in a.root_task_sources or []:
        src, ir_src = split_ifdef(open(f).read(), "CONFIG_VTD_INTREMAP")
        if intremap and ir_src:
            # the IR selfcheck (g1/bench.c): IOAPIC 0 pin IR_PIN (= 2, the PIT) and the PIT ports only
            pin = re.search(r"^#define IR_PIN\s+(\w+)", ir_src, re.M)
            for m in re.finditer(r"seL4_IRQControl\w*|seL4_CapIRQControl|seL4_IRQHandler\w*", ir_src):
                if m.group(0) not in ("seL4_CapIRQControl", "seL4_IRQControl_GetIOAPIC", "seL4_IRQHandler_SetNotification",
                                      "seL4_IRQHandler_Ack", "seL4_IRQHandler_Clear"):
                    bad.append("%s: IR selfcheck uses %s" % (f, m.group(0)))
            for m in re.finditer(r"seL4_IRQControl_GetIOAPIC\((?:[^,]*,){4}\s*(\w+)\s*,\s*(\w+)\s*,", ir_src):
                if m.group(1) != "0" or m.group(2) != "IR_PIN" or not pin or pin.group(1) != "2":
                    bad.append("%s: IR selfcheck: GetIOAPIC(%s, %s): only IOAPIC 0 pin 2 (the PIT) is allowed"
                               % (f, m.group(1), m.group(2)))
                else:
                    ir_used.append("IOAPIC 0 pin 2")
            for m in re.finditer(r"seL4_X86_IOPortControl_Issue\(\s*\w+\s*,\s*(\w+)\s*,\s*(\w+)", ir_src):
                if (m.group(1), m.group(2)) != ("0x40", "0x43"):
                    bad.append("%s: IR selfcheck takes I/O ports %s..%s: only the PIT (0x40..0x43)"
                               % (f, m.group(1), m.group(2)))
                else:
                    ir_used.append("PIT ports 0x40..0x43")
        for m in re.finditer(r"seL4_IRQControl\w*|seL4_CapIRQControl|seL4_IRQHandler\w*", src):
            bad.append("%s: uses %s: the root task must not ask for interrupts" % (f, m.group(0)))
        # I/O ports the root task may take: COM1 (its UART output, nobody listens on the server)
        # and the two one-byte ports of the machine reset (HW_AUTORESET_S)
        allowed_ports = {(0x3f8, 0x3ff), (0xcf9, 0xcf9), (0x64, 0x64)}
        for m in re.finditer(r"seL4_X86_IOPortControl_Issue\(\s*\w+\s*,\s*(\w+)\s*,\s*(\w+)", src):
            try:
                rng = (int(m.group(1), 0), int(m.group(2), 0))
            except ValueError:
                rng = None
            if rng not in allowed_ports:
                bad.append("%s: takes I/O ports %s..%s: only COM1 (0x3f8..0x3ff) and the reset ports 0xcf9 and 0x64 "
                           "are allowed" % (f, m.group(1), m.group(2)))
            else:
                ports_seen.add(rng)
    if a.root_task_sources:
        done.append("root task sources (%d files): no IRQControl / IRQHandler use; I/O ports: %s" % (
            len(a.root_task_sources), ", ".join("%#x..%#x" % r for r in sorted(ports_seen)) or "none"))
        if ir_used:
            done.append("IR selfcheck (kernel with CONFIG_VTD_INTREMAP), the one exception: %s"
                        % ", ".join(sorted(set(ir_used))))

    for d in done:
        print("[check_system] ok: %s%s" % (tag, d))
    for b in bad:
        print("[check_system] VIOLATION: %s%s" % (tag, b))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
