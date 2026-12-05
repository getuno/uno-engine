#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Rust -> LLBC (Charon) -> Lean (Aeneas) for the pure functions of manager/ring (crate uno-ring),
# into UnoRing/Types.lean and UnoRing/Funs.lean. The product crate is read as it is (no copy).
# UnoRing/FunsExternal.lean (models of core functions) is hand-written and kept.
# ~5 s with everything installed; the first run installs the Charon-pinned nightly (~1.6 GB, ~5 min).
set -e
A=$(cd "$(dirname "$0")/.." && pwd); . "$A/env.sh"
R=$(cd "$A/../../manager/ring" && pwd)
mkdir -p "$A/llbc"
SF=""
# The second and third lines are what manager/ring-blk calls beyond the first: its extraction
# (ring-blk/UnoRingBlk) is linked to these definitions in ring-blk/UnoRingBlk/FunsExternal.lean.
for f in ring_gen_next ring_live ring_owner ring_board_offset \
         blk_next blk_req_offset blk_resp_offset blk_resp_room blk_take blk_quiesced blk_io blk_check \
         net_queued net_room net_entry_offset \
         blk_resp blk_refuse_status header_check \
         DATA_OFF DATA_SIZE KIND_DISK HDR_PLUGGED HDR_IN_FLIGHT BLOCK BLK_QUEUE_CAP \
         BLK_REQ_Q_OFF BLK_RESP_Q_OFF BLK_Q_HEAD BLK_Q_TAIL BLK_RESP_OK BLK_RESP_ERR_IO; do
  SF="$SF --start-from uno_ring::$f"
done
run_charon "$R" "$A/llbc/uno_ring.llbc" $SF
run_aeneas "$A/llbc/uno_ring.llbc" "$A/uno-ring/UnoRing"
