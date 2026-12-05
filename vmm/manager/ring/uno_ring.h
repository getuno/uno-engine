/*
 * Copyright 2026, Uno (uno-vmm)
 * SPDX-License-Identifier: MIT
 *
 * The ring window of a VM's disk or network (docs/RING_CONTRACT_1110.md §2), as the VMM of a cell (C)
 * sees it. The source of truth is the crate uno-ring (manager/ring/src/lib.rs), which the manager and the
 * backend in the service VM use; every number here is checked against it with the prefix UNO_RING_
 * removed (scripts/m1/check-consts.py --strip UNO_RING_, in the M1 build and make m1-test).
 */
#ifndef UNO_RING_H
#define UNO_RING_H

#define UNO_RING_WINDOW 0x400000
#define UNO_RING_HEADER_OFF 0x0
#define UNO_RING_INFO_OFF 0x1000
#define UNO_RING_QUEUES_OFF 0x4000
#define UNO_RING_DATA_OFF 0x100000
#define UNO_RING_DATA_SIZE 0x300000

#define UNO_RING_VERSION 1
#define UNO_RING_KIND_DISK 1
#define UNO_RING_KIND_NET 2
#define UNO_RING_HDR_MAGIC 0
#define UNO_RING_HDR_VERSION 8
#define UNO_RING_HDR_KIND 12
#define UNO_RING_HDR_SLOT 16
#define UNO_RING_HDR_WINDOW 20
#define UNO_RING_HDR_VM_ID 24
#define UNO_RING_HDR_INCARNATION 32
/* the fence on pause (§4): u32 words after the manager's header; PLUGGED written by the VMM of the cell
 * (non-zero: it takes no new virtio requests), IN_FLIGHT by the backend (requests taken, not yet answered) */
#define UNO_RING_HDR_PLUGGED 40
#define UNO_RING_HDR_IN_FLIGHT 44

/* sDDF blk queues: blk_req_queue_t at BLK_REQ_Q_OFF, blk_resp_queue_t at BLK_RESP_Q_OFF, BLK_QUEUE_CAP places */
#define UNO_RING_BLOCK 4096
#define UNO_RING_BLK_QUEUE_CAP 1024
#define UNO_RING_BLK_REQ_SIZE 32
#define UNO_RING_BLK_RESP_SIZE 12
#define UNO_RING_BLK_REQ_Q_OFF 0x4000
#define UNO_RING_BLK_RESP_Q_OFF 0xD000
/* blk_storage_info_t at INFO_OFF */
#define UNO_RING_INFO_READY 65
#define UNO_RING_INFO_CAPACITY 80
#define UNO_RING_INFO_SIZE 88

/* R4, the network window: four sDDF net_queue_t (tail u16 @0, head u16 @2, consumer_signalled u32 @4,
 * net_buff_desc_t of 16 bytes from @8), NET_QUEUE_CAP places each; the VMM owns NET_BUFFERS buffers of
 * NET_BUF bytes per direction in the rx and tx data areas; descriptors hold offsets in their area */
#define UNO_RING_NET_QUEUE_CAP 512
#define UNO_RING_NET_BUF 2048
#define UNO_RING_NET_BUFFERS 512
#define UNO_RING_NET_DESC_SIZE 16
#define UNO_RING_NET_Q_TAIL 0
#define UNO_RING_NET_Q_HEAD 2
#define UNO_RING_NET_Q_SIGNALLED 4
#define UNO_RING_NET_Q_ENTRIES 8
#define UNO_RING_NET_RX_FREE_OFF 0x4000
#define UNO_RING_NET_RX_ACTIVE_OFF 0x8000
#define UNO_RING_NET_TX_FREE_OFF 0xC000
#define UNO_RING_NET_TX_ACTIVE_OFF 0x10000
#define UNO_RING_NET_RX_DATA_OFF 0x100000
#define UNO_RING_NET_RX_DATA_SIZE 0x180000
#define UNO_RING_NET_TX_DATA_OFF 0x280000
#define UNO_RING_NET_TX_DATA_SIZE 0x180000
#define UNO_RING_NET_MTU 1500
#define UNO_RING_NET_FRAME_MAX 1514
#define UNO_RING_NET_FRAME_MIN 14
/* the network's info page at INFO_OFF (the backend's): ready u32 @0 (written last), MTU u32 @4, its MAC @8 */
#define UNO_RING_NET_INFO_READY 0
#define UNO_RING_NET_INFO_MTU 4
#define UNO_RING_NET_INFO_MAC 8
#define UNO_RING_NET_INFO_SIZE 16
/* the VMM's counters in the header (u32, diagnostics): frames the V13 filter dropped, of them by MAC, by IPv4 */
#define UNO_RING_NET_HDR_DROPPED 48
#define UNO_RING_NET_HDR_DROPPED_MAC 52
#define UNO_RING_NET_HDR_DROPPED_IP 56

#endif
