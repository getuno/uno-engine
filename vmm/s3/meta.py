# Copyright 2025, UNSW
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm S3: snapshots of a guest with several VCPUs on Intel VT-x (docs/S3_REPORT.md). The X2
# system (x2/meta.py: --vcpus VCPUs, a VMM thread per VCPU, spread over host cores with
# --vcpu-cpus; Microkit tool patch x2/patches/microkit) with S1's snapshot parts (s1/meta.py): the
# VMM maps guest RAM into its VM itself (cap_vm_vspace, cap_mr_frames, cap_untyped; Microkit tool
# patch s1/patches/microkit) and the snapshot store (QEMU ivshmem-plain BAR2, 512 MiB at
# 0xC000_0000), with which the BIOS places the virtio BARs at 0xE000_0000 / 0xE000_4000.
# Below, X2's description.
# uno-vmm X2: the V5a system (v5/meta.py: Linux VM in CLIENT_VMM on AMD SVM, virtio console/blk/net
# served by sDDF drivers, HPET timer driver) with a guest that has --vcpus VCPUs. The Microkit
# tool patched by uno-vmm (x2/patches/microkit) gives every VCPU after the first a thread of its
# own in the VMM's address space; with --vcpu-cpus the threads are spread over host cores.
import argparse
from typing import Optional
from board import BOARDS, add_x86_hpet
from sdfgen import SystemDescription, Sddf, DeviceTree, Vmm
from importlib.metadata import version

assert version("sdfgen").split(".")[1] == "35", "Unexpected sdfgen version"

X86_BOARDS = ("x86_64_generic_vtx", "x86_64_generic_svm")

ProtectionDomain = SystemDescription.ProtectionDomain
VirtualMachine = SystemDescription.VirtualMachine
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
Channel = SystemDescription.Channel
IrqIoapic = SystemDescription.IrqIoapic


# @billn very hacky, resolve properly once PCI driver is merged in sDDF
# these need to match what the driver hardcoded
VIRTIO_NET_VQUEUES_PADDR = 0x7A00_0000
VIRTIO_BLK_VQUEUES_PADDR = 0x5FDF_0000
VIRTIO_BLK_DATA_PADDR = 0x5FFF_0000
# these need to match what QEMU sets up, check readme for more info
VIRTIO_NET_PCI_BAR_PADDR = 0xE000_0000
VIRTIO_NET_PCI_IRQ = 10
VIRTIO_BLK_PCI_BAR_PADDR = 0xE000_4000
VIRTIO_BLK_PCI_IRQ = 11


def x86_virtio_net(eth_driver):
    hw_net_rings = SystemDescription.MemoryRegion(
        sdf, "hw_net_rings", 0x10000, paddr=VIRTIO_NET_VQUEUES_PADDR
    )
    sdf.add_mr(hw_net_rings)
    hw_net_rings_map = SystemDescription.Map(hw_net_rings, 0x7000_0000, "rw", cached=False)
    eth_driver.add_map(hw_net_rings_map)

    virtio_net_regs = SystemDescription.MemoryRegion(
        sdf, "virtio_net_regs", 0x4000, paddr=VIRTIO_NET_PCI_BAR_PADDR
    )
    sdf.add_mr(virtio_net_regs)
    virtio_net_regs_map = SystemDescription.Map(
        virtio_net_regs, 0x6000_0000, "rw", cached=False
    )
    eth_driver.add_map(virtio_net_regs_map)

    virtio_net_irq = IrqIoapic(
        ioapic_id=0,
        pin=VIRTIO_NET_PCI_IRQ,
        vector=1,
        id=16,
        trigger=IrqIoapic.Trigger.LEVEL,
        polarity=IrqIoapic.Polarity.ACTIVELOW,
    )
    eth_driver.add_irq(virtio_net_irq)


def x86_virtio_blk(blk_driver):
    blk_requests_mr = SystemDescription.MemoryRegion(
        sdf, "virtio_requests", 0x10000, paddr=VIRTIO_BLK_VQUEUES_PADDR
    )
    sdf.add_mr(blk_requests_mr)
    blk_requests_map = SystemDescription.Map(blk_requests_mr, 0x2020_0000, "rw", cached=False)
    blk_driver.add_map(blk_requests_map)

    blk_virtio_metadata_mr = SystemDescription.MemoryRegion(
        sdf, "virtio_metadata", 0x10000, paddr=VIRTIO_BLK_DATA_PADDR
    )
    sdf.add_mr(blk_virtio_metadata_mr)
    blk_virtio_metadata_map = SystemDescription.Map(
        blk_virtio_metadata_mr, 0x2021_0000, "rw"
    )
    blk_driver.add_map(blk_virtio_metadata_map)

    virtio_blk_regs = SystemDescription.MemoryRegion(
        sdf, "virtio_blk_regs", 0x4000, paddr=VIRTIO_BLK_PCI_BAR_PADDR
    )
    sdf.add_mr(virtio_blk_regs)
    virtio_blk_regs_map = SystemDescription.Map(
        virtio_blk_regs, 0x6000_0000, "rw", cached=False
    )
    blk_driver.add_map(virtio_blk_regs_map)

    virtio_blk_irq = IrqIoapic(
        ioapic_id=0,
        pin=VIRTIO_BLK_PCI_IRQ,
        vector=2,
        id=17,
        trigger=IrqIoapic.Trigger.LEVEL,
        polarity=IrqIoapic.Polarity.ACTIVELOW,
    )
    blk_driver.add_irq(virtio_blk_irq)


def x86_serial(serial_driver):
    serial_port = SystemDescription.IoPort(0x3F8, 8, 0)
    serial_driver.add_ioport(serial_port)
    serial_irq = SystemDescription.IrqIoapic(0, 4, 0, id=1)
    serial_driver.add_irq(serial_irq)


def generate(
    sdf_file: str,
    output_dir: str,
    dtb: Optional[DeviceTree],
    client_dtb: Optional[DeviceTree],
):
    # Client VM
    # We build the VMM with LLVM UBSAN to detect UB which can use more than the default amount of
    # stack space.
    vmm_client0 = ProtectionDomain(
        "CLIENT_VMM", "client_vmm.elf", priority=0, stack_size=0x4000, cpu=args.vmm_cpu
    )
    vcpu_cpus = [int(c) for c in args.vcpu_cpus.split(",")] if args.vcpu_cpus else []
    vm_client0 = VirtualMachine(
        "client_linux",
        [
            VirtualMachine.Vcpu(id=i, cpu=(args.vcpu0_cpu if i == 0 else
                                          vcpu_cpus[i % len(vcpu_cpus)] if vcpu_cpus else None))
            for i in range(args.vcpus)
        ],
    )
    client0 = Vmm(sdf, vmm_client0, vm_client0, client_dtb)
    sdf.add_pd(vmm_client0)

    # Serial subsystem
    serial_driver = ProtectionDomain("serial_driver", "serial_driver.elf", priority=200)
    serial_virt_tx = ProtectionDomain(
        "serial_virt_tx", "serial_virt_tx.elf", priority=199
    )
    # Increase the stack size as running with UBSAN uses more stack space than normal.
    serial_virt_rx = ProtectionDomain(
        "serial_virt_rx", "serial_virt_rx.elf", priority=199, stack_size=0x2000
    )

    serial_node = None
    if board.arch != SystemDescription.Arch.X86_64:
        serial_node = dtb.node(board.serial)
        assert serial_node is not None

    serial_system = Sddf.Serial(
        sdf,
        serial_node,
        serial_driver,
        serial_virt_tx,
        virt_rx=serial_virt_rx,
        enable_color=False,
    )
    serial_system.add_client(vmm_client0)

    pds = [
        serial_driver,
        serial_virt_tx,
        serial_virt_rx,
    ]
    for pd in pds:
        sdf.add_pd(pd)

    # Net subsystem
    net_node = None
    if board.arch != SystemDescription.Arch.X86_64:
        net_node = dtb.node(board.ethernet)
        assert net_node is not None

    eth_driver = ProtectionDomain(
        "eth_driver", "eth_driver.elf", priority=101, budget=100, period=400
    )
    net_virt_tx = ProtectionDomain(
        "net_virt_tx", "network_virt_tx.elf", priority=100, budget=20000
    )
    net_virt_rx = ProtectionDomain("net_virt_rx", "network_virt_rx.elf", priority=99)
    net_system = Sddf.Net(sdf, net_node, eth_driver, net_virt_tx, net_virt_rx)
    client0_net_copier = ProtectionDomain(
        "client0_net_copier", "network_copy.elf", priority=98, budget=20000
    )

    pds = [
        eth_driver,
        net_virt_rx,
        net_virt_tx,
        client0_net_copier,
    ]
    for pd in pds:
        sdf.add_pd(pd)

    net_system.add_client_with_copier(vmm_client0, client0_net_copier)

    # Block subsystem
    blk_driver = ProtectionDomain("blk_driver", "blk_driver.elf", priority=200)
    blk_virt = ProtectionDomain(
        "blk_virt", "blk_virt.elf", priority=199, stack_size=0x2000
    )

    blk_node = None
    if board.arch != SystemDescription.Arch.X86_64:
        blk_node = dtb.node(board.blk)
        assert blk_node is not None

    blk_system = Sddf.Blk(sdf, blk_node, blk_driver, blk_virt)
    partition = int(args.partition) if args.partition else board.partition
    blk_system.add_client(vmm_client0, partition=partition)
    pds = [blk_driver, blk_virt]
    for pd in pds:
        sdf.add_pd(pd)

    # Timer subsystem (Maaxboard specific as its blk driver needs a timer)
    if board.name == "maaxboard":
        timer_node = dtb.node(board.timer)
        assert timer_node is not None

        timer_driver = ProtectionDomain(
            "timer_driver", "timer_driver.elf", priority=210
        )
        timer_system = Sddf.Timer(sdf, timer_node, timer_driver)

        timer_system.add_client(blk_driver)
        sdf.add_pd(timer_driver)

        assert timer_system.connect()
        assert timer_system.serialise_config(output_dir)

    # x86 specific stuff
    elif board.name in X86_BOARDS:
        x86_serial(serial_driver)
        x86_virtio_net(eth_driver)
        x86_virtio_blk(blk_driver)

        guest_ram_mr = MemoryRegion(sdf, name="guest_ram", size=0x1000_0000)
        sdf.add_mr(guest_ram_mr)
        vmm_client0.add_map(Map(guest_ram_mr, vaddr=0x20000000, perms="rw"))
        vm_client0.add_map(Map(guest_ram_mr, vaddr=0x0, perms="rwx"))

        timer_driver = ProtectionDomain(
            "timer_driver", "timer_driver.elf", priority=254
        )
        timer_system = Sddf.Timer(sdf, None, timer_driver)
        timer_system.add_client(vmm_client0)
        sdf.add_pd(timer_driver)
        add_x86_hpet(sdf, timer_driver)
        assert timer_system.connect()
        assert timer_system.serialise_config(output_dir)

    assert serial_system.connect()
    assert serial_system.serialise_config(output_dir)
    assert blk_system.connect()
    assert blk_system.serialise_config(output_dir)
    assert net_system.connect()
    assert net_system.serialise_config(output_dir)
    assert client0.connect()
    assert client0.serialise_config(output_dir)

    text = sdf.render()
    if args.drivers_cpu is not None:
        # debugging (docs/SMP_MULTICORE_REPORT.md 6.1): every PD but the VMM on this host core
        import re
        text = re.sub(r'<protection_domain name="(?!CLIENT_VMM")([^"]*)"', r'<protection_domain name="\1" cpu="%d"'
                      % args.drivers_cpu, text)
    with open(f"{output_dir}/{sdf_file}", "w+") as f:
        f.write(vmm_owns_guest_ram(text))


# --- uno-vmm S1: the VMM owns the NPT mapping of guest RAM; the snapshot store ------------------
# Must match s1/npt.h (slots, CNode size) and s1/client_vmm.c (store size, setvar).
S1_STORE_PADDR = 0xC000_0000
S1_STORE_SIZE = 0x2000_0000
S1_STORE_VADDR = 0x1_0000_0000


def vmm_owns_guest_ram(xml: str) -> str:
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml)
    vmm = root.find("protection_domain[@name='CLIENT_VMM']")
    vm = vmm.find("virtual_machine")
    ram_maps = [m for m in vm.findall("map") if m.get("mr").startswith("guest_ram")]
    assert len(ram_maps) == 1, "expected one guest RAM mapping in the VM"
    ram_mr = ram_maps[0].get("mr")
    vm.remove(ram_maps[0])
    mr = root.find("memory_region[@name='%s']" % ram_mr)
    mr.set("page_size", "0x1000")
    store = ET.Element("memory_region", {"name": "s1_store", "size": hex(S1_STORE_SIZE),
                                         "phys_addr": hex(S1_STORE_PADDR), "page_size": "0x200000"})
    root.insert(list(root).index(mr) + 1, store)
    m = ET.Element("map", {"mr": "s1_store", "vaddr": hex(S1_STORE_VADDR), "perms": "rw",
                           "setvar_vaddr": "s1_store_vaddr"})
    vmm.insert(list(vmm).index(vm), m)
    cspace = ET.SubElement(vmm, "cspace")
    ET.SubElement(cspace, "cap_vm_vspace", {"slot": "1"})
    ET.SubElement(cspace, "cap_mr_frames", {"mr": ram_mr, "slot": "2", "size_bits": "17"})
    ET.SubElement(cspace, "cap_untyped", {"slot": "3", "size_bits": "20"})
    ET.indent(root, space="    ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"



if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dtb", required=False)
    parser.add_argument("--client-dtb", required=False)
    parser.add_argument("--sddf", required=True)
    parser.add_argument("--board", required=True, choices=[b.name for b in BOARDS])
    parser.add_argument("--output", required=True)
    parser.add_argument("--sdf", required=True)
    parser.add_argument("--partition")
    parser.add_argument("--vcpus", type=int, default=4, help="number of VCPUs of the guest (possible)")
    parser.add_argument("--vcpu-cpus", help="host cores for VCPU 1.. (comma separated, used round robin)")
    parser.add_argument("--drivers-cpu", type=int, default=None,
                        help="host core for every PD but the VMM (debugging)")
    parser.add_argument("--vmm-cpu", type=int, default=None,
                        help="host core for the VMM PD's main thread (default: 0)")
    parser.add_argument("--vcpu0-cpu", type=int, default=None,
                        help="host core for the thread of VCPU 0 (default: the PD's core)")

    args = parser.parse_args()

    board = next(filter(lambda b: b.name == args.board, BOARDS))

    paddr_top = board.paddr_top
    if board.name in X86_BOARDS:
        # We don't use the value from sDDF common files so that we have
        # freedom to move memory regions around.
        paddr_top = 0x5000_0000

    sdf = SystemDescription(board.arch, paddr_top)

    sddf = Sddf(args.sddf)

    dtb = None
    client_dtb = None
    if board.arch != SystemDescription.Arch.X86_64:
        if args.dtb is None or args.client_dtb is None:
            print("--dtb and --client-dtb must be provided for non x86 targets")

        with open(args.dtb, "rb") as f:
            dtb = DeviceTree(f.read())

        with open(args.client_dtb, "rb") as f:
            client_dtb = DeviceTree(f.read())

    generate(args.sdf, args.output, dtb, client_dtb)
