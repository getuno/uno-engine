// Copyright 2026, UNSW
// Copyright 2026, Uno (uno-vmm)
// SPDX-License-Identifier: BSD-2-Clause
//
// uno-vmm 2.2: the DSDT of the service VM (svm/svm_vmm.c) = libvmm d2e3716 virtio_pci_dsdt.dsl's PCI root
// (no devices on it) plus the uno-ctl device (docs/UNO_CTL_DRIVER.md §2): _HID UNOC0001, one fixed
// memory resource (request page, response page, register page, R5: snapshot headers) and one edge interrupt. Numbers come
// from svm/uctl_dev.h through the iasl preprocessor.
#include "uctl_dev.h"

DefinitionBlock ("", "DSDT", 2, "libvmm", "libvmm", 0x1)
{
    Name (\_S5, Package (0x04) { 0x05, 0x05, Zero, Zero })

    Scope (\_SB)
    {
        Device (PCI0)
        {
            Name (_HID, EisaId ("PNP0A03"))
            Name (_CID, EisaId ("PNP0A08"))
            Name (_UID, One)
            Name (_SEG, Zero)
            Name (_BBN, Zero)
            Name (_CRS, ResourceTemplate ()
            {
                WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode,
                    0x0000, 0x0000, 0x0000, 0x0000, 0x0001)
                QWordMemory (ResourceProducer, PosDecode, MinFixed, MaxFixed, Cacheable, ReadWrite,
                    0x0000000000000000, 0x40000000, 0x4007ffff, 0x0000000000000000, 0x80000)
            })
        }

        // uno-ctl: the window of the VM manager (svm/uctl_dev.h)
        Device (UCTL)
        {
            Name (_HID, "UNOC0001")
            Name (_UID, Zero)
            Method (_STA, 0, NotSerialized)
            {
                Return (0x0F)
            }
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, UCTL_DEV_GPA, UCTL_DEV_SIZE)
                Interrupt (ResourceConsumer, Edge, ActiveHigh, Exclusive, ,, )
                {
                    UCTL_DEV_GSI
                }
            })
        }
    }
}
