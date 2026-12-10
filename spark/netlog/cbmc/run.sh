#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Run CBMC bounded model checking on netlog/proto.c (Border B6).
# Usage:
#   CBMC_BIN=/path/to/cbmc/bin netlog/cbmc/run.sh
#   (defaults to PATH: cbmc, goto-cc, goto-instrument)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
NETLOG="$(cd "$HERE/.." && pwd)"
CBMC="${CBMC:-${CBMC_BIN:+$CBMC_BIN/}cbmc}"
GOTO_CC="${GOTO_CC:-${CBMC_BIN:+$CBMC_BIN/}goto-cc}"
GOTO_INSTR="${GOTO_INSTR:-${CBMC_BIN:+$CBMC_BIN/}goto-instrument}"

UB_FLAGS=(
    --slice-formula
    --bounds-check
    --pointer-check
    --pointer-overflow-check
    --signed-overflow-check
    --div-by-zero-check
    --undefined-shift-check
    --unwinding-assertions
)

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "=== CBMC version ==="
"$CBMC" --version

echo ""
echo "=== [1/4] nl_fetch_dst_ok + nl_fetch_time_slot ==="
"$CBMC" -I"$NETLOG" "${UB_FLAGS[@]}" --sat-solver cadical --unwind 20 \
    "$HERE/harness_nl_fetch_dst_ok.c" "$NETLOG/proto.c" "$HERE/sha256_stub.c"

echo ""
echo "=== [2/4] nl_inet_checksum (0..1514 bytes, real implementation) ==="
"$CBMC" -I"$NETLOG" "${UB_FLAGS[@]}" --sat-solver cadical --unwind 760 \
    "$HERE/harness_checksum.c" "$NETLOG/proto.c" "$HERE/sha256_stub.c"

echo ""
echo "=== [3/4] nl_fetch_tx (0..1500 byte IPv4 packets) ==="
"$CBMC" -I"$NETLOG" "${UB_FLAGS[@]}" --sat-solver cadical --unwind 20 \
    "$HERE/harness_nl_fetch_tx.c" "$NETLOG/proto.c" "$HERE/sha256_stub.c"

echo ""
echo "=== [4/4] nl_rx (0..1514 byte Ethernet frames, modular checksum stub) ==="
"$GOTO_CC" -D__CPROVER__ -I"$NETLOG" \
    "$HERE/harness_nl_rx.c" "$NETLOG/proto.c" "$HERE/sha256_stub.c" -o "$TMPDIR/nl_rx.gb"
"$GOTO_INSTR" --replace-calls nl_inet_checksum:cbmc_checksum_stub --drop-unused-functions \
    "$TMPDIR/nl_rx.gb" "$TMPDIR/nl_rx_inst.gb"
"$CBMC" "${UB_FLAGS[@]}" --unwind 20 "$TMPDIR/nl_rx_inst.gb"
