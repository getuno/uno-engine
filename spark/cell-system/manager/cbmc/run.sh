#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Run CBMC bounded model checking on the cell manager's accounting (cell-system/manager/engine.c):
# the memory quota and block pool, and the CPU backstop.
# Usage:
#   CBMC_BIN=/path/to/cbmc/bin cell-system/manager/cbmc/run.sh [mem|cpu|region]   (default: all)
#   (defaults to PATH: cbmc; N_OP / N_EV set the bounds, CBMC_FLAGS adds options)
#
# The harnesses include a copy of engine.c in which exactly three array sizes are shrunk, and
# nothing else changes: POOL_MAX 8192 -> 8 (the block arrays), MAX_CELLS 256 -> 2 (the cell table)
# and a cell's heap_map 224 words -> 1 (the bitmap of its mapped heap clusters). Why: CBMC copies
# such arrays whole at every branch merge and every access to a cell chosen by a symbolic index
# (the 256-entry table is about 1 MB), and runs out of memory. The harnesses use two cells, at most
# 8 blocks, and map no heap cluster, so no index they reach changes; an index past a shrunk end
# would be reported by --bounds-check, never hidden. The script stops if engine.c no longer has
# those three lines, or if the copy differs from engine.c anywhere else.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
MGR="$(cd "$HERE/.." && pwd)"
CS="$(cd "$MGR/.." && pwd)"
CBMC="${CBMC:-${CBMC_BIN:+$CBMC_BIN/}cbmc}"
WHICH="${1:-all}"

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

sed -e 's/^#define POOL_MAX 8192$/#define POOL_MAX 8/' \
    -e 's/^#define MAX_CELLS 256$/#define MAX_CELLS 2/' \
    -e 's/^\(    uint64_t heap_map\)\[(CELL_HEAP_MAX >> BLK_BITS) \/ 64\];/\1[1];/' \
    "$MGR/engine.c" > "$OUT/engine_model.c"
changed="$(diff "$MGR/engine.c" "$OUT/engine_model.c" | grep -c '^[<>]' || true)"
if [ "$changed" != 6 ]; then
    echo "engine.c changed: expected exactly the POOL_MAX, MAX_CELLS and heap_map lines to shrink ($changed diff lines)" >&2
    exit 1
fi

# The memory harness checks blk_take, obj_new and cell_destroy, and stands for every caller: that
# holds while these are the only places that take or give back a block (and the pool's fill at
# start, cell_create's reset of a free slot). Count every write to the pool, the chains and nblk.
expect() {  # expect <count> <regex> <what>
    local n
    n="$(grep -cE "$2" "$MGR/engine.c" || true)"
    if [ "$n" != "$1" ]; then
        echo "engine.c: $3: $n places, expected $1 (the memory harness no longer covers every caller)" >&2
        exit 1
    fi
}
expect 3 '(\+\+|--)pool_nfree|pool_nfree(\+\+|--)|pool_nfree *[-+]?= ' 'writes of pool_nfree (blk_take, cell_destroy, start)'
expect 2 'pool_free\[[^]]*\] *= ' 'writes of pool_free (cell_destroy, start)'
expect 1 'blk_next\[[^]]*\] *= ' 'writes of blk_next (blk_take)'
expect 3 'blk_head *= ' 'writes of blk_head (blk_take, cell_destroy, cell_create)'
expect 2 'nblk(\+\+|--)|(\+\+|--)[a-z_>.-]*nblk|nblk *[-+]?= ' 'writes of nblk (blk_take, cell_destroy)'
expect 1 'memset\(c, 0' 'resets of a cell slot (cell_create)'

INC=(-DSYS_UT_BITS=28 -DZERO_AUDIT=0 -I"$OUT" -I"$MGR" -I"$MGR/hostcheck" -I"$CS/include"
     -I"$CS/../cells/manager" -I"$CS/../netlog" -I"$HERE")
CHECKS=(--bounds-check --pointer-check --pointer-overflow-check --signed-overflow-check
        --div-by-zero-check --undefined-shift-check --unwinding-assertions)

echo "=== CBMC version ==="
"$CBMC" --version

if [ "$WHICH" = all ] || [ "$WHICH" = mem ]; then
    echo ""
    n_op="${N_OP:-4}"
    echo "=== [mem] memory quota and block pool: two hostile cells, $n_op steps ==="
    "$CBMC" "${INC[@]}" -DN_OP="$n_op" "${CHECKS[@]}" --sat-solver cadical ${CBMC_FLAGS:-} \
        --unwind 9 --unwindset blk_take.0:3,main.2:$((n_op + 1)) \
        "$HERE/harness_mem_quota.c" || fail=1
fi

if [ "$WHICH" = all ] || [ "$WHICH" = cpu ]; then
    # Two runs: the base (from the invocation's begin, N_EV events) and the step (from any state of
    # the accounting, one event). Together: every run, of any number of events.
    n_ev="${N_EV:-1}"
    for step in base step; do
        echo ""
        echo "=== [cpu:$step] CPU backstop: a hostile cell, $n_ev kernel event(s) from $([ $step = base ] && echo the begin || echo any state) ==="
        "$CBMC" "${INC[@]}" -DN_EV="$n_ev" $([ $step = step ] && echo -DFROM_ANY_STATE) "${CHECKS[@]}" --sat-solver cadical ${CBMC_FLAGS:-} \
            --unwind 9 --unwindset blk_take.0:3,cell_map_only.1:5,map_cluster.2:17 \
            "$HERE/harness_cpu_backstop.c" || fail=1
    done
fi
if [ "$WHICH" = all ] || [ "$WHICH" = region ]; then
    echo ""
    echo "=== [region] artifact store bookkeeping (region.h), up to 4 regions ==="
    "$CBMC" -I"$MGR" "${CHECKS[@]}" --unsigned-overflow-check --sat-solver cadical ${CBMC_FLAGS:-} \
        --unwind 6 "$HERE/harness_region.c" || fail=1
fi
exit "${fail:-0}"

