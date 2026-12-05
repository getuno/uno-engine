// Copyright 2026, UNSW
// Copyright 2026, Uno (uno-vmm)
// SPDX-License-Identifier: BSD-2-Clause
//
// uno-vmm D2: libvmm's DSDT for the virtio_pci example (examples/virtio_pci/client_vm/x86_64/
// virtio_pci_dsdt.dsl: PCI root, _PRT for console/net/blk on GSI 9/10/11) plus the VM generation ID
// device (d2/vmgenid.h, docs/D2_REPORT.md):
//   \_SB.VGEN  the "VM_GEN_COUNTER" device of Linux's vmgenid driver; ADDR returns the guest-physical
//              address of the 16-byte ID, read from the VMM's I/O ports 0x618 (low) and 0x61C (high)
//   \_SB.GED0  Generic Event Device on GSI 19 (edge, active high): the VMM pulses it after a new ID,
//              _EVT notifies VGEN (0x80), the driver reseeds the guest's RNG if the ID changed
// Port and pin: D2_VMGENID_PIO_ADDR and D2_VMGENID_IOAPIC_PIN of d2/vmgenid.h.

DefinitionBlock ("", "DSDT", 2, "libvmm", "libvmm", 0x1)
{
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
                    0x40000000, // Min
                    0x4007ffff, // Max
                    0x0000000000000000, // Translation
                    0x80000  // Length
                )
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
                })
            }
        }
    }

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
}
