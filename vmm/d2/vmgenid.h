/*
 * Copyright 2026, Uno (uno-vmm)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/*
 * uno-vmm D2: the ACPI "Virtual Machine Generation ID" device (vmgenid) of a guest that wakes from a
 * snapshot (docs/D2_REPORT.md). Every restore of a snapshot - in a new instance (clone, wake after
 * hibernate) or in place - gives the guest a new 128-bit generation ID and tells it so; Linux (driver
 * drivers/virt/vmgenid.c, CONFIG_VMGENID) then mixes the ID into its RNG and reseeds the CRNG at once
 * ("crng reseeded due to virtual machine fork"), so two guests woken from one snapshot do not hand out
 * the same "random" keys, nonces and tokens.
 *
 * What the guest sees (d2/dsdt.dsl):
 *  - \_SB.VGEN, _HID "UNOV0001", _CID "VM_GEN_COUNTER" (what the Linux driver matches); its method ADDR
 *    returns the guest-physical address of the 16-byte ID, which it reads from the I/O ports
 *    D2_VMGENID_PIO_ADDR (low 32 bits) and +4 (high 32 bits) of the VMM;
 *  - the ID is at the start of a 4 KiB page of guest RAM that the E820 map marks reserved (the
 *    second-to-last page of the first RAM region); being guest RAM, it is in every snapshot like any
 *    other page. Behind the ID: a mark and the page's address, so that a snapshot of a guest booted
 *    without the device is refused rather than written into;
 *  - \_SB.GED0, a Generic Event Device (ACPI0013) with IOAPIC GSI D2_VMGENID_IOAPIC_PIN, edge, active
 *    high: the VMM pulses the pin after writing a new ID, the GED's _EVT method does
 *    Notify (\_SB.VGEN, 0x80), the driver compares the ID with the one it knew and reseeds if it changed.
 *    (libvmm's FADT has no GPE block, so the usual \_GPE._Exx path of QEMU is not available.)
 *
 * The ID comes from RDSEED (RDRAND if the CPU has no RDSEED) of the host CPU, as a random (version 4)
 * UUID. No entropy -> no new ID -> the restore is refused (d2_vmgenid_prepare() before the restore
 * touches anything): a woken copy that keeps its old ID would be the very defect this device prevents.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#define D2_VMGENID_IOAPIC_PIN 19     /* d2/dsdt.dsl: GED0 _CRS; 16-18 are D1's vsock, virtio-mem, rng */
#define D2_VMGENID_PIO_ADDR   0x618  /* d2/dsdt.dsl: VGIO; 0x610 is D1's ACPI reset register */
#define D2_VMGENID_PIO_LEN    8
#define D2_VMGENID_SIZE       16

struct d2_vmgenid_stats {
    uint64_t gpa;            /* the ID's guest-physical address */
    uint64_t generations;    /* new IDs given since this VMM started (the boot one not counted) */
    uint64_t notified;       /* notifications delivered to the guest's IOAPIC */
    uint64_t not_delivered;  /* the pin was masked (no driver) or not registered */
    uint64_t addr_reads;     /* ADDR evaluations by the guest (port reads, low + high count once each) */
    uint64_t port_writes;    /* writes to the ADDR ports (ignored) */
    uint8_t guid[D2_VMGENID_SIZE];
    const char *source;      /* "rdseed" or "rdrand" */
};
extern struct d2_vmgenid_stats d2_vmgenid_stats;

/* At every VMM start, before the guest runs (boot or restore): the ID lives at the start of the guest
 * page `page_gpa` (4 KiB aligned, inside guest RAM); registers the ADDR ports and the IOAPIC pin. */
bool d2_vmgenid_init(uint64_t page_gpa);

/* A fresh boot (after linux_setup_images()): reserve the page in the E820 map of the zero page at
 * `zero_page_gpa` and write the first ID. */
bool d2_vmgenid_boot(uint64_t zero_page_gpa);

/* Before a restore: draw the next ID. false (no RDSEED/RDRAND, or the CPU gave nothing): the restore
 * must not happen. */
bool d2_vmgenid_prepare(void);

/* After a successful restore, before the VCPU runs again: write the prepared ID into the guest page
 * and notify the guest. Prints one line:
 *   UNO_D2 VMGENID gen=<n> guid=<32 hex> prev=<32 hex> gpa=0x... notify=delivered|not-delivered src=<rdseed|rdrand>
 * (not-delivered: the guest has no GED driver; the ID is in place anyway.) Returns false - the guest
 * must not run - when the snapshot is not of a guest with this device: the page has no mark of
 * d2_vmgenid_boot() (it is then the guest's own RAM, nothing is written), or nothing was prepared. */
bool d2_vmgenid_commit(void);

/* One line with the counters: UNO_D2 VMGENID STATS ... */
void d2_vmgenid_print(void);
