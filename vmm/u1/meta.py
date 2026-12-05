# Copyright 2025, UNSW
# Copyright 2026, Uno (uno-vmm)
# SPDX-License-Identifier: BSD-2-Clause
#
# uno-vmm U1 (docs/U1_UNIFIED_VMM.md): the S1 system (s1/meta.py: V5a + the VMM owns the NPT mapping of
# guest RAM, slots 1/2/3 of the VMM's cspace; the snapshot store, ivshmem BAR2 at 0xC000_0000) plus the
# hot-plug memory of D1's virtio-mem (d1/meta.py) in slots 4 (frame caps) and 5 (untyped), mapped into
# the VMM at U1_HOTPLUG_VADDR above the store. Must match d1/memplug.h with -DMEMPLUG_SLOT_FRAMES=4
# -DMEMPLUG_SLOT_UNTYPED=5 -DMEMPLUG_VADDR=0x140000000ul (u1/u1.mk).
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "s1"))
import meta as s1meta  # noqa: E402  (s1/meta.py)

U1_HOTPLUG_SIZE = 0x1000_0000      # 256 MiB = 128 blocks of 2 MiB (d1/memplug.h MEMPLUG_SIZE)
U1_HOTPLUG_VADDR = 0x1_4000_0000   # in the VMM: the store is 0x1_0000_0000 + 512 MiB
U1_FRAMES_CNODE_BITS = 8           # 1 + 128 frame caps, then the NPT tables memplug creates
_s1_vmm_owns_guest_ram = s1meta.vmm_owns_guest_ram


def u1_system(xml: str) -> str:
    import xml.etree.ElementTree as ET
    root = ET.fromstring(_s1_vmm_owns_guest_ram(xml))
    vmm = root.find("protection_domain[@name='CLIENT_VMM']")
    vm = vmm.find("virtual_machine")
    store = root.find("memory_region[@name='s1_store']")
    hp = ET.Element("memory_region", {"name": "d1_hotplug", "size": hex(U1_HOTPLUG_SIZE), "page_size": "0x200000"})
    root.insert(list(root).index(store) + 1, hp)
    m = ET.Element("map", {"mr": "d1_hotplug", "vaddr": hex(U1_HOTPLUG_VADDR), "perms": "rw"})
    vmm.insert(list(vmm).index(vm), m)
    cspace = vmm.find("cspace")
    ET.SubElement(cspace, "cap_mr_frames", {"mr": "d1_hotplug", "slot": "4", "size_bits": str(U1_FRAMES_CNODE_BITS)})
    ET.SubElement(cspace, "cap_untyped", {"slot": "5", "size_bits": "16"})
    ET.indent(root, space="    ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


if __name__ == "__main__":
    # s1meta.generate() renders through the module-level name vmm_owns_guest_ram: ours instead
    s1meta.vmm_owns_guest_ram = u1_system
    parser = s1meta.argparse.ArgumentParser()
    parser.add_argument("--dtb", required=False)
    parser.add_argument("--client-dtb", required=False)
    parser.add_argument("--sddf", required=True)
    parser.add_argument("--board", required=True, choices=[b.name for b in s1meta.BOARDS])
    parser.add_argument("--output", required=True)
    parser.add_argument("--sdf", required=True)
    parser.add_argument("--partition")
    s1meta.args = args = parser.parse_args()
    s1meta.board = board = next(filter(lambda b: b.name == args.board, s1meta.BOARDS))
    assert board.name in s1meta.X86_BOARDS, "U1 is x86 only"
    s1meta.sdf = s1meta.SystemDescription(board.arch, 0x5000_0000)
    s1meta.sddf = s1meta.Sddf(args.sddf)
    s1meta.generate(args.sdf, args.output, None, None)
