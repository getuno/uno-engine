#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""uno-vmm 8.1: write the small seed inputs of the libvmm harnesses (seeds/blk, seeds/net): a driver that
brings the device up, a few well-formed requests or frames, kicks, and an honest server answering."""
import os, struct, sys
here = os.path.dirname(os.path.abspath(__file__))
def put(kind, name, b):
    os.makedirs(os.path.join(here, 'seeds', kind), exist_ok=True)
    open(os.path.join(here, 'seeds', kind, name), 'wb').write(bytes(b))

# blk ops: 3 setup, 4 request, 6 notify, 7 honest server, 9 hostile resp, 10 hostile indices
SETUP = [3, 1]
def req(shape, sector, *segs):
    b = [4, shape]
    b += [sector] if not shape & 0x40 else list(struct.pack('<Q', sector))
    for s in segs:
        b.append(s)
    return b
NOTIFY = [6, 0]
def honest(k, st=0):
    return [7, k, st]
put('blk', 'read', [0] + SETUP + req(0x04 | 0, 8, 7) + NOTIFY + honest(4))
put('blk', 'write_aligned', [0] + SETUP + req(0x04 | 1, 8, 7) + NOTIFY + honest(4))
put('blk', 'write_rmw', [0] + SETUP + req(0x04 | 1, 9, 0) + req(0x04 | 1, 10, 0) + NOTIFY + honest(4) + honest(4) + honest(4))
put('blk', 'flush_getid', [0] + SETUP + req(2, 0) + req(3, 0) + NOTIFY + honest(4))
put('blk', 'indirect_multi', [0] + SETUP + req(0x10 | 0x08 | 0, 0, 1, 2) + NOTIFY + honest(8))
put('blk', 'ro_write', [1] + SETUP + req(0x04 | 1, 8, 7) + NOTIFY + honest(4))
# op 12: one request with a body past the data region (3 MiB): the VMM sends it in chunks
put('blk', 'big_read', [0] + SETUP + [12, 0, 8, 0, 0x40, 0x1f] + NOTIFY + honest(1) * 7)
put('blk', 'big_write_unaligned', [0] + SETUP + [12, 1, 9, 0, 0x40, 0x1f] + NOTIFY + honest(1) * 14)
put('blk', 'hostile', [0] + SETUP + req(0x04, 8, 7) + NOTIFY + [9, 2, 0, 1, 0, 0] + [10, 0x13, 5, 0, 0, 0, 9, 0, 0, 0, 1])

# net ops: 3 setup, 4 rx chain, 5 tx chain, 7 notify, 8 honest server, 10 hostile desc, 11 hostile indices
NSETUP = [3, 1, 2]
def tx_frame(n):
    f = [0] * 12 + [0xff] * 6 + [2, 0, 0, 0, 0, 7, 0x08, 0x00] + [0x45] + [0] * 20
    return [5, 0, n, len(f)] + f
put('net', 'tx', NSETUP + tx_frame(10) + [7, 1] + [8, 0])
put('net', 'rx', NSETUP + [4, 0] + [4, 0] + [7, 0] + [8, 2, 60, 0, 100, 0])
put('net', 'both', NSETUP + [4, 4] + tx_frame(20) + [7, 1, 7, 0] + [8, 1, 200, 0] + [8, 0])
put('net', 'hostile', NSETUP + [4, 0] + [7, 0] + [10, 0x08, 0, 1, 0xff, 0xff] + [11, 0x2d, 0, 0, 0xff, 0x0f])

# ---- regression inputs (regress/): each one a bug found by reading or fuzzing; with the fixes
# (v13/patches/libvmm/0006-0008) replay.sh runs them all without a crash, a timeout or a VMM assert ----
def reg(kind, name, b):
    os.makedirs(os.path.join(here, 'regress', kind), exist_ok=True)
    open(os.path.join(here, 'regress', kind, name), 'wb').write(bytes(b))
def bar_w(off, val):
    return [1] + list(struct.pack('<I', val)) + list(struct.pack('<H', off))
def bar_r(off):
    return [2] + list(struct.pack('<H', off))
# F1: a device-config write past virtio_blk_config lands in the VMM's request bookkeeping (reqsbk)
reg('blk', 'f1-devcfg-write-past-config', [0] + bar_w(0x2000 + 0x200, 0x41414141))
# F1b: a device-config read past virtio_blk_config shows the guest the VMM's memory (an in-flight request's
# data-cell pointer into the ring window)
reg('blk', 'f1b-devcfg-read-past-config', [0] + SETUP + req(0x04, 8, 7) + NOTIFY + bar_r(0x2000 + 80 + 32))
# F2: queue_sel is not checked on Q_ENABLE / Q_SIZE read: vqs[5].ready = 1 inside reqsbk, vqs[2^28] far away
reg('blk', 'f2-queue-select-past-vqs', [0] + bar_w(0x16, 5) + bar_w(0x1c, 1))
reg('blk', 'f2b-queue-select-far', [0] + bar_w(0x16, 0x10000000) + bar_w(0x1c, 1))
# F3: an unknown request type is answered but never popped: the VMM loops for ever
reg('blk', 'f3-unknown-type-loops', [0] + SETUP + [4, 0x80] + list(struct.pack('<I', 11)) + [0] + NOTIFY)
# F4: a kick before the rings are set: avail ring GPA 0 is not RAM -> NULL dereference
reg('blk', 'f4-kick-without-rings', [0] + NOTIFY)
# F5: guest-driven asserts (debug build: the VMM traps): a read with no body, a body not a multiple of 512,
# a reset with requests in the queue
reg('blk', 'f5a-read-without-body', [0] + SETUP + [4, 0x00, 8] + NOTIFY)
reg('blk', 'f5b-body-not-sectors', [0] + SETUP + [4, 0x24, 8, 0, 100, 0] + NOTIFY)
reg('blk', 'f5c-reset-in-flight', [0] + SETUP + req(0x04, 8, 7) + NOTIFY + bar_w(0x14, 0))
# F6: the server answers an id the VMM holds back (RMW_QUEUEING, never sent): assert(false) in the VMM
reg('blk', 'f6-server-answers-queued-id', [0] + SETUP + req(0x05, 9, 0) + req(0x05, 10, 0) + NOTIFY
    + [9, 2, 0, 0, 0, 1])
# net
# F4: kick of queue 2 (neither RX nor TX) with only RX set up: process_tx() on the TX queue without rings
reg('net', 'f4-kick-queue-2', [3, 1, 0] + [7, 2])
# F4b: an RX chain the guest pointed outside its RAM: NULL dereference when a frame arrives
reg('net', 'f4b-rx-chain-outside-ram', NSETUP + [4, 0] + [12, 0, 0, 1] + list(struct.pack('<Q', 0xdead0000))
    + list(struct.pack('<I', 2000)) + [2, 0, 0, 0] + [7, 0] + [8, 1, 60, 0])
reg('net', 'f2-queue-select-past-vqs', bar_w(0x16, 5) + bar_w(0x1c, 1))
# F1c: F1 used as a write primitive: an unaligned write is in its read phase (RMW_READING, id 0); the guest
# rewrites reqsbk[0].sddf_data_cell_base through the device config (offset 80 + 32) to 0x414141414000; the
# server answers the read; the VMM copies the guest's sector to that address
reg('blk', 'f1c-devcfg-write-to-any-address', [0] + SETUP + req(0x05, 9, 0) + NOTIFY
    + bar_w(0x2000 + 112, 0x41414000) + bar_w(0x2000 + 116, 0x4141) + honest(1))
def rewrite_desc(idx, addr, length, flags, nxt):
    return [11, idx, 1] + list(struct.pack('<QIHH', addr, length, flags, nxt))
# F5d: a flush with a body: the server answers it and the VMM takes the body for a read or write chunk
# still to send: assert in dispatch_request
reg('blk', 'f5d-flush-with-body', [0] + SETUP + req(0x04 | 2, 0, 7) + NOTIFY + honest(1))
# F5e: an aligned write whose data descriptor is not in RAM: assert on the copy into the data region
reg('blk', 'f5e-write-data-outside-ram', [0] + SETUP + req(0x05, 8, 7) + rewrite_desc(1, 0xdead0000, 4096, 3, 2)
    + NOTIFY)
# F5f: a read whose data descriptor the guest moves out of RAM after sending it: assert on the copy back
reg('blk', 'f5f-read-moved-outside-ram', [0] + SETUP + req(0x04, 8, 7) + NOTIFY
    + rewrite_desc(1, 0xdead0000, 4096, 3, 2) + honest(1))
# F5g: a reset with a read at the server, then the server answers it (with the fix: the answer is dropped)
reg('blk', 'f5g-reset-then-server-answers', [0] + SETUP + req(0x04, 8, 7) + NOTIFY + bar_w(0x14, 0) + honest(1))
# F6b: the server moves the head of the request queue so it looks full, then answers the read phase of an
# unaligned write: assert(!err) on queueing the write phase
reg('blk', 'f6b-server-fills-request-queue', [0] + SETUP + req(0x05, 9, 0) + NOTIFY
    + [10, 0x01] + list(struct.pack('<I', (1 - 1024) & 0xffffffff)) + [9, 2, 0, 0, 0, 0])
# F6c: the server answers an id never used (state 0, not INVALID: patch 0003's check lets it through)
reg('blk', 'f6c-server-answers-unused-id', [0] + SETUP + [9, 2, 0, 0, 0, 7])
