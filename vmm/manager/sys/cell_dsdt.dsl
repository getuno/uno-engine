// Copyright 2026, UNSW
// Copyright 2026, Uno (uno-vmm)
// SPDX-License-Identifier: BSD-2-Clause
//
// uno-vmm V13: the DSDT of the cell VMMs (manager/sys/cell_vmm.c; IMAGE_VMM and IMAGE_VMM_SMP) = libvmm
// d2e3716 examples/virtio_pci/client_vm/x86_64/virtio_pci_dsdt.dsl with (docs/V13_VMM_REPORT.md §2.2)
//  - \_S5 as in d1/dsdt.dsl: Linux gets an ACPI power-off (SLP_TYP 5; d1/patches/libvmm/0001 notices it),
//  - \_SB.PWRB   a control-method power button (PNP0C0C): Linux's acpi_button makes an input device of it,
//  - \_SB.GED1   a Generic Event Device on GSI 20 (edge): the VMM pulses it for uno-ctl POWER action 1,
//                _EVT notifies PWRB (0x80 = button pressed) — the same route as D2's vmgenid (GED0, GSI 19),
//  - \_SB.KBD    the keyboard controller (PNP0303, ports 0x60/0x64, IRQ 1; v13/i8042.c) for action 2,
//  - with CELL_VMGENID (gap 4.1): \_SB.VGEN and \_SB.GED0 of D2's vmgenid (at the end).
//  - the PCI window at 3 GiB (0xC0000000; libvmm's is at 1 GiB): guest RAM up to 3 GiB below it, the rest from
//    4 GiB (gap 4.3; cell_vmm.c built with -DCELL_PCI_HIGH, manager/sys/m1.mk).
// The virtio-mem VMM (IMAGE_VMM_MEM) has d1/dsdt.dsl with the same additions; the SMP VMM (IMAGE_VMM_SMP) libvmm's
// DSDT with the window moved the same way (manager/sys/cell_smp.mk).

DefinitionBlock ("", "DSDT", 2, "libvmm", "libvmm", 0x1)
{
    // S5 (soft off): SLP_TYP for PM1a_CNT and PM1b_CNT, two reserved
    Name (\_S5, Package (0x04) { 0x05, 0x05, Zero, Zero })

    Scope (\_SB)
    {
        Device (PCI0)
        {
            // PCI root bridge
            Name (_HID, EisaId ("PNP0A03"))
            // Compatible with PCIe root
            Name (_CID, EisaId ("PNP0A08"))
            Name (_UID, One)
            // PCI segment and base bus number 0
            Name (_SEG, Zero)
            Name (_BBN, Zero)

            Name (_CRS, ResourceTemplate ()
            {
                // Bus numbers this root bridge owns
                WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode,
                    0x0000,         // Granularity
                    0x0000,         // Min
                    0x0000,         // Max
                    0x0000,         // Translation
                    0x0001          // Length
                )

                // Prefetchable MMIO window
                QWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed, Cacheable, ReadWrite,
                    0x0000000000000000, // Granularity
                    0xC0000000, // Min
                    0xC007ffff, // Max
                    0x0000000000000000, // Translation
                    0x80000  // Length
                )
            })
        }

        // Power button (control method): pressed = Notify 0x80 from GED1
        Device (PWRB)
        {
            Name (_HID, EisaId ("PNP0C0C"))
            Name (_UID, Zero)
            Method (_STA, 0, NotSerialized)
            {
                Return (0x0B)
            }
        }

        // Generic Event Device: GSI 20, edge; the VMM injects it on uno-ctl POWER action 1
        Device (GED1)
        {
            Name (_HID, "ACPI0013")
            Name (_UID, One)
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, )
                {
                    20
                }
            })

            Method (_EVT, 1, Serialized)
            {
                If (Arg0 == 20)
                {
                    Notify (\_SB.PWRB, 0x80)
                }
            }
        }

        // Keyboard controller (v13/i8042.c): uno-ctl POWER action 2 is Ctrl+Alt+Del on it
        Device (KBD)
        {
            Name (_HID, EisaId ("PNP0303"))
            Name (_CID, EisaId ("PNP030B"))
            Name (_UID, Zero)
            Method (_STA, 0, NotSerialized)
            {
                Return (0x0F)
            }
            Name (_CRS, ResourceTemplate ()
            {
                IO (Decode16, 0x0060, 0x0060, 0x01, 0x01)
                IO (Decode16, 0x0064, 0x0064, 0x01, 0x01)
                IRQNoFlags () {1}
            })
        }
    }

    Scope(\_SB) {
        Scope(PCI0) {
            // PCI Routing Table
            Method(_PRT, 0) {
                Return (Package() {
                    // Virtio console:
                    // Device 0x3, function 0, INTA -> GSI 9
                    Package() { 0x00030000, 0, 0, 9 },
                    // Virtio net:
                    // Device 0x4, function 0, INTA -> GSI 10
                    Package() { 0x00040000, 0, 0, 10 },
                    // Virtio blk:
                    // Device 0x5, function 0, INTA -> GSI 11
                    Package() { 0x00050000, 0, 0, 11 },
#ifdef CELL_VSOCK
                    // CLONE_IDENTITY §6.4 (iasl -DCELL_VSOCK, manager/sys/m1.mk M1_VSOCK=1): virtio-vsock as in
                    // d1/dsdt.dsl (d1/devices.c VSOCK_PCI_DEVICE_SLOT, VSOCK_PCI_IOAPIC_PIN): device 0x6, INTA -> GSI 16
                    Package() { 0x00060000, 0, 0, 16 },
#endif
#ifdef CELL_VMEM_SLOT
                    // CELLALL (iasl -DCELL_VMEM_SLOT, manager/sys/cell_all.mk): virtio-mem as in d1/dsdt.dsl
                    // (cell_vmm.c VMEM_PCI_SLOT, VMEM_IOAPIC_PIN): device 0x7, INTA -> GSI 17
                    Package() { 0x00070000, 0, 0, 17 },
#endif
                })
            }
        }
    }

#ifdef CELL_VMGENID
    // Gap 4.1 (iasl -DCELL_VMGENID, M1S_G41=1): D2's VM generation ID (d2/dsdt.dsl, d2/vmgenid.c) — \_SB.VGEN with ADDR
    // from the VMM's ports 0x618/0x61C, and \_SB.GED0 on GSI 19 (edge) whose _EVT notifies VGEN after a RESTORE
    Scope (\_SB)
    {
        // VM generation ID (Microsoft "Virtual Machine Generation ID", as QEMU's vmgenid device)
        Device (VGEN)
        {
            Name (_HID, "UNOV0001")
            Name (_CID, "VM_GEN_COUNTER")
            Name (_DDN, "VM_GEN_COUNTER")
            Name (_UID, Zero)

            OperationRegion (VGIO, SystemIO, 0x0618, 0x08)
            Field (VGIO, DWordAcc, NoLock, Preserve)
            {
                VGLO, 32,
                VGHI, 32
            }

            Method (_STA, 0, NotSerialized)
            {
                Return (0x0F)
            }

            // Package of two integers: low and high 32 bits of the ID's guest-physical address
            Method (ADDR, 0, Serialized)
            {
                Local0 = Package (0x02) { Zero, Zero }
                Local0 [Zero] = VGLO
                Local0 [One] = VGHI
                Return (Local0)
            }
        }

        // Generic Event Device: the VMM's "the ID changed" interrupt
        Device (GED0)
        {
            Name (_HID, "ACPI0013")
            Name (_UID, Zero)
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, )
                {
                    19
                }
            })

            Method (_EVT, 1, Serialized)
            {
                If (Arg0 == 19)
                {
                    Notify (\_SB.VGEN, 0x80)
                }
            }
        }
    }
#endif
}
