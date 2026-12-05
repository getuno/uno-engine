/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * files_config.h — the usb PD's .usb_files_config section (docs/V4_USB_FILES.md): what the system's metaprogram
 * (manager/sys/meta.py --files <GUID>) tells the PD about the stick's UNO-FILES partition. The GUID is the partition's
 * unique GUID as hw/mkusb.sh set it (sgdisk -u 2:<GUID>, from UNO_FILES_GUID of the variant's variant.conf — the same
 * value the Makefile gave meta.py), in the on-disk byte order of the GPT entry; the LBA guard (usb/lba_guard.h) arms
 * only on a Basic Data partition with exactly this GUID. Without the magic (a system built without --files) the PD
 * does not look for the partition at all. The channel and the region are the broker's request page (step 5); none
 * yet: channel 0xFF, region 0/0.
 */
#pragma once

#include <stdint.h>

#define USB_FILES_CONFIG_MAGIC "unofil01"

typedef struct usb_files_config {
    char magic[8];         /* "unofil01" */
    uint8_t guid[16];      /* the partition's unique GUID, GPT on-disk byte order */
    uint8_t broker_ch;     /* the channel to the broker (0xFF: none) */
    uint8_t rsvd[7];
    uint64_t region_vaddr; /* the request page + data in this PD (0: none) */
    uint64_t region_size;
} usb_files_config_t;

_Static_assert(sizeof(usb_files_config_t) == 48, "usb_files_config_t: meta.py packs 48 bytes");
