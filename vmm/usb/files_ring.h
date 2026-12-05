/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * files_ring.h — UFL1, the files ring between Spark's broker and the usb PD (docs/V4_USB_FILES.md step 5, "Interface with
 * Spark"). THE SOURCE OF TRUTH IS SPARK'S cell-system/broker/ufl1.h (../spark/; not in this release): this header repeats its layout and
 * numbers byte for byte so that the usb PD (usb/files.c) can be built from this tree alone; a change there is a change
 * here, and the static asserts below are the ones from there. Adopted as-is on 3.12.
 *
 * One shared region (manager/sys/meta.py --files-broker: "files_ring", 4 KiB of header + 4 MiB of data; the broker's map
 * carries setvar bk_files_base, the usb PD's address is in .usb_files_config), one notification channel (the broker's
 * end is BK_FILES_CH = 6, the usb PD's end is in .usb_files_config too). Numbers little-endian. One request at a time.
 * Every field has one writer:
 *
 *   usb PD (at start)   magic, version                  — without the magic the broker takes the channel as off
 *   usb PD              state, free_kib, off_reason     — what the stick is (written before resp_seq; and on a change)
 *   the broker          req_type, req_len, req_name, the data; req_seq LAST (release)   — a request
 *   usb PD              resp_status, resp_name; resp_seq LAST (release), = req_seq        — its answer
 *
 * The usb PD never writes the broker's fields, and reads the request and the data only between req_seq != resp_seq and
 * its own resp_seq write. Notifications: the broker → usb PD after req_seq; usb PD → the broker after resp_seq and when
 * state / free_kib / off_reason change (the broker also looks on its 10 ms tick). The usb PD answers every request,
 * however late — one it finds in the ring after a restart of its own gets status UFL1_E_IO. req_name is the name with
 * the extension ("base.txt"); the extension must agree with req_type.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define UFL1_MAGIC 0x314c4655u /* "UFL1" */
#define UFL1_VERSION 1u

#define UFL1_HDR_SIZE 4096u             /* the header; the data follows */
#define UFL1_DATA_MAX (4u << 20)        /* the longest file */
#define UFL1_SIZE (UFL1_HDR_SIZE + UFL1_DATA_MAX)
#define UFL1_BOOT_BUDGET (32u << 20)    /* the usb PD writes at most this much in one boot (status 6 after it) */

#define UFL1_NAME_MAX 40u               /* [A-Za-z0-9_-]{1,40} before the extension */
#define UFL1_REQ_NAME 48u               /* name + ".html" + NUL fits */
#define UFL1_RESP_NAME 64u              /* the name as written: the usb PD adds -2, -3... when the name is taken */

/* state */
#define UFL1_ST_READY 0x1u              /* UNO-FILES found, the LBA guard is on: files can be written */
#define UFL1_ST_FULL 0x2u               /* no room on UNO-FILES */
#define UFL1_ST_BUDGET 0x4u             /* this boot's budget is spent */

/* off_reason, when UFL1_ST_READY is not set */
enum { UFL1_OFF_NONE = 0, UFL1_OFF_NO_STICK = 1, UFL1_OFF_BAD_FS = 2, UFL1_OFF_UAS_4K = 3, UFL1_OFF_OTHER = 4 };

/* req_type */
enum { UFL1_T_TXT = 1, UFL1_T_HTML = 2, UFL1_T_PNG = 3 };

/* resp_status */
enum {
    UFL1_OK = 0,
    UFL1_E_OFF = 1,       /* see off_reason */
    UFL1_E_FULL = 2,
    UFL1_E_TOO_BIG = 3,   /* over UFL1_DATA_MAX */
    UFL1_E_NAME = 4,
    UFL1_E_IO = 5,
    UFL1_E_BUDGET = 6,
    UFL1_E_BUSY = 7,
};

/* The broker's end of the notification channel to the usb PD (meta.py --files-broker gives b_id=BK_FILES_CH). */
#ifndef BK_FILES_CH
#define BK_FILES_CH 6
#endif

struct ufl1_hdr {
    uint32_t magic;       /*   0 */
    uint32_t version;     /*   4 */
    uint32_t state;       /*   8 */
    uint32_t free_kib;    /*  12 */
    uint32_t off_reason;  /*  16 */
    uint8_t rsvd0[44];
    uint32_t req_seq;     /*  64 */
    uint32_t req_type;    /*  68 */
    uint32_t req_len;     /*  72 */
    char req_name[UFL1_REQ_NAME];   /*  76 */
    uint8_t rsvd1[4];
    uint32_t resp_seq;    /* 128 */
    uint32_t resp_status; /* 132 */
    char resp_name[UFL1_RESP_NAME]; /* 136 */
};
_Static_assert(offsetof(struct ufl1_hdr, state) == 8 && offsetof(struct ufl1_hdr, free_kib) == 12 && offsetof(struct ufl1_hdr, off_reason) == 16, "UFL1: the stick's state at 8, 12, 16");
_Static_assert(offsetof(struct ufl1_hdr, req_seq) == 64 && offsetof(struct ufl1_hdr, req_type) == 68 && offsetof(struct ufl1_hdr, req_len) == 72 && offsetof(struct ufl1_hdr, req_name) == 76, "UFL1: the request at 64");
_Static_assert(offsetof(struct ufl1_hdr, resp_seq) == 128 && offsetof(struct ufl1_hdr, resp_status) == 132 && offsetof(struct ufl1_hdr, resp_name) == 136, "UFL1: the answer at 128");
_Static_assert(sizeof(struct ufl1_hdr) == 200 && sizeof(struct ufl1_hdr) <= UFL1_HDR_SIZE, "UFL1: the header is within its 4 KiB");
_Static_assert(UFL1_NAME_MAX + 5 + 1 <= UFL1_REQ_NAME, "UFL1: a name with .html and NUL fits req_name");
