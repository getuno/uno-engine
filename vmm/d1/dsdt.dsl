// Copyright 2026, UNSW
// Copyright 2026, Uno (uno-vmm)
// SPDX-License-Identifier: BSD-2-Clause
//
// uno-vmm D1: the DSDT of libvmm d2e3716 examples/virtio_pci/client_vm/x86_64/virtio_pci_dsdt.dsl
// with
//  - \_S5: SLP_TYP 5 for PM1a/PM1b. Without it Linux has no ACPI power-off (pm_power_off stays
//    unset) and `poweroff` ends in a halt loop: the VM "hangs". Must match ACPI_S5_SLP_TYP in
//    libvmm's acpi.h (d1/patches/libvmm/0001).
//  - interrupt routing for the D1 devices (slots and pins must match d1/client_vmm.c): vsock in
//    slot 6, virtio-mem in slot 7, virtio-rng in slot 8. IOAPIC pins 16+ (13-15 belong to the HPET).
//  - V13 (uno-ctl POWER, docs/V13_VMM_REPORT.md §2.2; the same as manager/sys/cell_dsdt.dsl): a power
//    button PWRB (PNP0C0C) notified by the Generic Event Device GED1 on GSI 20 (edge; the VMM pulses it),
//    and the keyboard controller KBD (PNP0303, ports 0x60/0x64, IRQ 1; v13/i8042.c). A VMM that does not
//    drive them (d1/client_vmm.c) leaves them idle: the GED is never pulsed, the ports read as nothing.
//  - built with -DCELL_VMEM_PCI_HIGH (manager/sys/cell_mem.mk): the PCI window at 3 GiB instead of 1 GiB, so that
//    the VM manager's virtio-mem VMM can boot its guest with more than 1 GiB (the AML without it is unchanged).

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
#ifdef CELL_VMEM_PCI_HIGH
                    // the virtio-mem VMM of the VM manager (manager/sys/cell_mem.mk, cell.h CELL_VMEM_*):
                    // at 3 GiB, above the boot RAM's low part (gap 4.3)
                    0xC0000000, // Min
                    0xC007ffff, // Max
#else
                    0x40000000, // Min
                    0x4007ffff, // Max
#endif
                    0x0000000000000000, // Translation
                    0x80000  // Length
                )
            })
        }

        // V13: power button (control method), pressed = Notify 0x80 from GED1
        Device (PWRB)
        {
            Name (_HID, EisaId ("PNP0C0C"))
            Name (_UID, Zero)
            Method (_STA, 0, NotSerialized)
            {
                Return (0x0B)
            }
        }

        // V13: Generic Event Device on GSI 20, edge (D2's vmgenid GED0 is on 19)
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

        // V13: keyboard controller (v13/i8042.c)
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
                    // Virtio console: device 0x3, INTA -> GSI 9
                    Package() { 0x00030000, 0, 0, 9 },
                    // Virtio net: device 0x4, INTA -> GSI 10
                    Package() { 0x00040000, 0, 0, 10 },
                    // Virtio blk: device 0x5, INTA -> GSI 11
                    Package() { 0x00050000, 0, 0, 11 },
                    // Virtio vsock: device 0x6, INTA -> GSI 16
                    Package() { 0x00060000, 0, 0, 16 },
                    // Virtio mem: device 0x7, INTA -> GSI 17
                    Package() { 0x00070000, 0, 0, 17 },
                    // Virtio rng: device 0x8, INTA -> GSI 18
                    Package() { 0x00080000, 0, 0, 18 },
                })
            }
        }
    }
}
