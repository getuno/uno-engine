#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# D1 verification on a Linux build host (docs/D1_REPORT.md): builds and runs the D1 stand D1_RUNS times
# (all parts: power, vsock, mem), then, unless D1_REGRESS=0, the stands built on the same base once
# each (S1 snapshots, X2 SMP guest, M1 manager on seL4) to show D1 did not break them.
#
#   scripts/d1/verify.sh [OUT_DIR]          default out/d1/verify; summary in OUT_DIR/summary.txt
#   D1_RUNS=3 D1_REGRESS=0 JOBS=4 scripts/d1/verify.sh
#
# Long (TCG): one D1 run ~15 min; the regressions ~1 h together. Start it with nohup and poll the
# summary. Everything is QEMU TCG emulation, NOT hardware.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
OUT=${1:-$ROOT/out/d1/verify}
RUNS=${D1_RUNS:-1}
REGRESS=${D1_REGRESS:-1}
J=${JOBS:-4}
export UNO_VMM_PORT_RANGE=${UNO_VMM_PORT_RANGE:-42000-42299}
mkdir -p "$OUT"
S=$OUT/summary.txt
: > "$S"
fails=0
step() { # name command...
  name=$1; shift
  t0=$(date +%s)
  if "$@" > "$OUT/$name.log" 2>&1; then r=PASS; else r=FAIL; fails=$((fails + 1)); fi
  echo "$(date -u +%H:%M:%S) $name $r $(( $(date +%s) - t0 )) s" | tee -a "$S"
}
echo "D1 verify: $(git rev-parse --short HEAD) $(date -u '+%F %T UTC'), runs=$RUNS regress=$REGRESS" | tee -a "$S"
step d1-build nice -n 10 make JOBS="$J" d1
echo "guest kernel sha256 $(cat build/d1/linux/bzImage.sha256)" | tee -a "$S"
i=1
while [ "$i" -le "$RUNS" ]; do
  step "d1-run-$i" nice -n 10 make d1-run
  cp out/d1/run/result.json "$OUT/d1-run-$i.json" 2>/dev/null
  cp out/d1/run/d1.log "$OUT/d1-run-$i.console.log" 2>/dev/null
  grep -a '^\[d1\]' "$OUT/d1-run-$i.log" | grep -E 'reboot [0-9]|poweroff:|big output|vsock:|mem .*->|hot-plugged|mem:|PASS|FAIL' \
    | sed "s/^/  [$i] /" >> "$S"
  i=$((i + 1))
done
if [ "$REGRESS" = 1 ]; then
  step s1-build nice -n 10 make JOBS="$J" s1
  step s1-run nice -n 10 make s1-run
  step x2-smp-build nice -n 10 make JOBS="$J" x2-smp
  step x2-smp-run nice -n 10 make x2-smp-run
  step m1-sel4-build nice -n 10 make JOBS="$J" m1-sel4
  step m1-sel4-run nice -n 10 make m1-sel4-run
fi
if [ $fails -eq 0 ]; then echo "D1 VERIFY: PASS" | tee -a "$S"; else echo "D1 VERIFY: FAIL ($fails steps)" | tee -a "$S"; exit 1; fi
