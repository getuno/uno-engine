#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# Repeatability of the G1 self-check K2 (g1/bench.c, selfcheck_k2; kernel-patches/vtx/0016): build the
# G1 kernel and the benchmark with only its self-checks once, run it K2_REPEAT times (default 20) under
# QEMU+KVM with nested VT-x. A run passes when selfcheck_k2 says "ok":true and the benchmark reaches
# "G1 BENCH DONE" (every later self-check ran: the kernel was intact after the failed entries).
# Nested KVM, NOT hardware.
# Usage: k2-repeat.sh [config] [nodes] [deadline 0/1]     (defaults: release 2 0; one QEMU at a time)
set -u
CFG=${1:-release}
NODES=${2:-2}
DL=${3:-0}
N=${K2_REPEAT:-20}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
var=$CFG; [ "$NODES" = 1 ] || var=$var-smp$NODES; [ "$DL" = 1 ] && var=$var-dl
make -C "$ROOT" -s JOBS="${JOBS:-4}" g1-bench G1_CONFIG="$CFG" G1_NODES="$NODES" G1_DEADLINE="$DL" \
  G1_CFLAGS=-DG1_SELFCHECK_ONLY >/dev/null 2>&1 || { echo "[k2-repeat] build FAILED"; exit 1; }
D=$ROOT/out/g1/k2-repeat-$var
mkdir -p "$D"
pass=0
i=1
while [ "$i" -le "$N" ]; do
  make -C "$ROOT" -s g1-bench-run G1_CONFIG="$CFG" G1_NODES="$NODES" G1_DEADLINE="$DL" G1_TIMEOUT=180 >/dev/null 2>&1
  cp "$ROOT/out/g1/run-$var.log" "$D/run$i.log"
  rec=$(grep -a -o 'G1|{"bench":"selfcheck_k2".*' "$D/run$i.log" | head -1)
  if echo "$rec" | grep -q '"ok":true' && grep -a -q 'G1 BENCH DONE' "$D/run$i.log"; then
    r=PASS; pass=$((pass + 1))
  else
    r=FAIL
  fi
  echo "K2REPEAT $var run $i/$N $r  $(echo "$rec" | grep -o '"info":{"n":[0-9]*,"ok":[0-9]*' | head -1) $(echo "$rec" | grep -o '"ctl":{"n":[0-9]*,"ok":[0-9]*' | head -1) $(echo "$rec" | grep -o '"neighbour_ops":[0-9]*,"neighbour_errors":[0-9]*')"
  i=$((i + 1))
done
echo "[k2-repeat] $var: $pass of $N passed (nested KVM, not hardware)"
[ "$pass" = "$N" ]
