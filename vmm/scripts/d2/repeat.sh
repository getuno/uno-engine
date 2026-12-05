#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# D2: the scenario (make d2$P-run) N times in a row, each in out/d2$P/run-rep<i>; one line per run and a
# summary "[d2-repeat] <plat> PASS n/N" (+ how many runs had two guests with the same first random bytes).
# Usage: D2_PLAT= (S2) | -s1 (S1, SVM, TCG) | -s3 (S3, VT-x, 2 VCPUs)  D2_REPEAT=10  scripts/d2/repeat.sh
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
P=${D2_PLAT:-}
N=${D2_REPEAT:-10}
case $P in "") plat="S2 VT-x (QEMU+KVM nested)";; -s1) plat="S1 SVM (QEMU TCG)";; -s3) plat="S3 VT-x 2 VCPUs (QEMU+KVM nested)";; *) echo "D2_PLAT=$P?"; exit 2;; esac
ok=0
for i in $(seq 1 "$N"); do
  rm -rf "$ROOT/out/d2$P/run-rep$i"
  make -C "$ROOT" --no-print-directory "d2$P-run" D2_TAG="-rep$i" D2_PORTS="${D2_PORTS:-42950-42999}" > "$ROOT/out/d2$P/rep$i.log" 2>&1
  r=$?
  res=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print('wall=%ss ids=%d identical_random=%d' % (d['wall_s'], len(set(d['guids'].values())), len(d['identical_random_pairs'])))" \
        "$ROOT/out/d2$P/run-rep$i/result.json" 2>/dev/null || echo "no result.json")
  if [ $r = 0 ]; then ok=$((ok + 1)); echo "[d2-repeat] $i/$N PASS $res"; else
    echo "[d2-repeat] $i/$N FAIL $res: $(grep -a '^\[d2\] FAIL' "$ROOT/out/d2$P/rep$i.log" | tail -1 | cut -c1-300)"; fi
done
echo "[d2-repeat] $plat: PASS $ok/$N (emulator, not hardware)"
[ $ok = "$N" ]
