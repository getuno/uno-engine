# Copyright 2025, UNSW
# SPDX-License-Identifier: BSD-2-Clause
import argparse
from dataclasses import dataclass
from board import BOARDS
from sdfgen import SystemDescription, Sddf, DeviceTree, Vmm
from importlib.metadata import version
from typing import Optional

assert version('sdfgen').split(".")[1] == "35", "Unexpected sdfgen version"

ProtectionDomain = SystemDescription.ProtectionDomain
VirtualMachine = SystemDescription.VirtualMachine
MemoryRegion = SystemDescription.MemoryRegion
Map = SystemDescription.Map
Channel = SystemDescription.Channel

@dataclass
class GuestConfig:
    serial: Optional[str] = None
    blk: Optional[str] = None
    ethernet: Optional[str] = None

guest_configs: dict[str, GuestConfig] = {
        "qemu_virt_aarch64": GuestConfig(
            serial="virtio-console@130000",
            blk="virtio-blk@150000",
            ethernet="virtio-net@160000",
        ),
        "maaxboard": GuestConfig(
            serial="virtio-console@130000",
            blk="virtio-blk@150000",
            ethernet="virtio-net@160000",
        ),
}

def generate(sdf_file: str, output_dir: str, dtb: DeviceTree, client_dtb: DeviceTree):
    # Client VM
    # We build the VMM with LLVM UBSAN to detect UB which can use more than the default amount of
    # stack space.
    vmm_client0 = ProtectionDomain("CLIENT_VMM", "client_vmm.elf", priority=100, stack_size=0x4000)
    vm_client0 = VirtualMachine("client_linux", [VirtualMachine.Vcpu(id=0)])
    client0 = Vmm(sdf, vmm_client0, vm_client0, client_dtb)
    sdf.add_pd(vmm_client0)

    # Serial subsystem
    serial_driver = ProtectionDomain("serial_driver", "serial_driver.elf", priority=200)
    serial_virt_tx = ProtectionDomain("serial_virt_tx", "serial_virt_tx.elf", priority=199)
    # Increase the stack size as running with UBSAN uses more stack space than normal.
    serial_virt_rx = ProtectionDomain("serial_virt_rx", "serial_virt_rx.elf",
                                      priority=199, stack_size=0x2000)
    serial_node = dtb.node(board.serial)
    assert serial_node is not None
    guest_serial_node = client_dtb.node(guest_configs[board.name].serial)
    assert guest_serial_node is not None

    serial_system = Sddf.Serial(sdf, serial_node, serial_driver,
                                serial_virt_tx, virt_rx=serial_virt_rx, enable_color=False)
    client0.add_virtio_mmio_console(guest_serial_node, serial_system)

    pds = [
        serial_driver,
        serial_virt_tx,
        serial_virt_rx,
    ]
    for pd in pds:
        sdf.add_pd(pd)

    # Net subsystem
    net_node = dtb.node(board.ethernet)
    assert net_node is not None
    guest_net_node = client_dtb.node(guest_configs[board.name].ethernet)
    assert guest_net_node is not None

    eth_driver = ProtectionDomain("eth_driver", "eth_driver.elf",
                                  priority=101, budget=100, period=400)
    net_virt_tx = ProtectionDomain("net_virt_tx", "network_virt_tx.elf", priority=100, budget=20000)
    net_virt_rx = ProtectionDomain("net_virt_rx", "network_virt_rx.elf", priority=99)
    net_system = Sddf.Net(sdf, net_node, eth_driver, net_virt_tx, net_virt_rx)
    client0_net_copier = ProtectionDomain(
        "client0_net_copier", "network_copy.elf", priority=98, budget=20000)

    pds = [
        eth_driver,
        net_virt_rx,
        net_virt_tx,
        client0_net_copier,
    ]
    for pd in pds:
        sdf.add_pd(pd)

    client0.add_virtio_mmio_net(guest_net_node, net_system, copier=client0_net_copier, vswitch=False)

    # Block subsystem
    blk_driver = ProtectionDomain("blk_driver", "blk_driver.elf", priority=200)
    blk_virt = ProtectionDomain("blk_virt", "blk_virt.elf", priority=199, stack_size=0x2000)

    blk_node = dtb.node(board.blk)
    assert blk_node is not None
    guest_blk_node = client_dtb.node(guest_configs[board.name].blk)
    assert guest_blk_node is not None

    blk_system = Sddf.Blk(sdf, blk_node, blk_driver, blk_virt)
    partition = int(args.partition) if args.partition else board.partition
    client0.add_virtio_mmio_blk(guest_blk_node, blk_system, partition=partition)
    pds = [
        blk_driver,
        blk_virt
    ]
    for pd in pds:
        sdf.add_pd(pd)

    # Timer subsystem (Maaxboard specific as its blk driver needs a timer)
    if board.name == "maaxboard":
        timer_node = dtb.node(board.timer)
        assert timer_node is not None

        timer_driver = ProtectionDomain("timer_driver", "timer_driver.elf", priority=210)
        timer_system = Sddf.Timer(sdf, timer_node, timer_driver)

        timer_system.add_client(blk_driver)
        sdf.add_pd(timer_driver)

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

    with open(f"{output_dir}/{sdf_file}", "w+") as f:
        f.write(vmm_owns_guest_ram(sdf.render()))


# --- uno-vmm V2: the VMM owns the stage-2 mapping of guest RAM (lazy restore of snapshots) -------
# sdfgen maps guest RAM into the VM itself; for lazy restore the VMM must be able to unmap pages and
# map them on the guest's first touch. So: guest RAM in 4 KiB frames, not mapped into the VM by the
# system description; the VMM gets the VM's stage-2 root, caps to the guest RAM frames and an untyped
# for stage-2 page tables (Microkit tool patch v2/microkit-patches). Plus a VMM-only snapshot store
# (stands for the node's page cache holding the snapshot). Must match v2/snap/stage2.h.
UNO_SNAP_STORE_VADDR = 0x60000000
UNO_SNAP_STORE_SIZE = 0x10200000  # 256 MiB of guest RAM + 2 MiB for header, state and bitmap


def vmm_owns_guest_ram(xml: str) -> str:
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml)
    vmm = root.find("protection_domain[@name='CLIENT_VMM']")
    vm = vmm.find("virtual_machine")
    ram_maps = [m for m in vm.findall("map") if m.get("mr").startswith("guest_ram_")]
    assert len(ram_maps) == 1, "expected one guest RAM mapping in the VM"
    ram_mr = ram_maps[0].get("mr")
    vm.remove(ram_maps[0])
    mr = root.find("memory_region[@name='%s']" % ram_mr)
    mr.set("page_size", "0x1000")
    store = ET.Element("memory_region", {"name": "uno_snap_store", "size": hex(UNO_SNAP_STORE_SIZE),
                                         "page_size": "0x200000"})
    root.insert(list(root).index(mr) + 1, store)
    m = ET.Element("map", {"mr": "uno_snap_store", "vaddr": hex(UNO_SNAP_STORE_VADDR), "perms": "rw",
                           "setvar_vaddr": "uno_snap_store_vaddr"})
    vmm.insert(list(vmm).index(vm), m)
    cspace = ET.SubElement(vmm, "cspace")
    ET.SubElement(cspace, "cap_vm_vspace", {"slot": "1"})
    ET.SubElement(cspace, "cap_mr_frames", {"mr": ram_mr, "slot": "2", "size_bits": "17"})
    ET.SubElement(cspace, "cap_untyped", {"slot": "3", "size_bits": "20"})
    ET.indent(root, space="    ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("--dtb", required=True)
    parser.add_argument("--client-dtb", required=True)
    parser.add_argument("--sddf", required=True)
    parser.add_argument("--board", required=True, choices=[b.name for b in BOARDS])
    parser.add_argument("--output", required=True)
    parser.add_argument("--sdf", required=True)
    parser.add_argument("--partition")

    args = parser.parse_args()

    board = next(filter(lambda b: b.name == args.board, BOARDS))

    sdf = SystemDescription(board.arch, board.paddr_top)

    sddf = Sddf(args.sddf)

    with open(args.dtb, "rb") as f:
        dtb = DeviceTree(f.read())

    with open(args.client_dtb, "rb") as f:
        client_dtb = DeviceTree(f.read())

    generate(args.sdf, args.output, dtb, client_dtb)
