#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S5 mutants (docs/SNAPSHOT_CPU_PROFILE.md step 3): S1 VMMs (TCG, nested SVM) that get guest TSC scaling wrong.
# make s5-svm with S5_FACTORS=1.3 (no refusal tests) must FAIL with each:
#   NO_TSC_RATIO        -DS5_MUTANT_NO_TSC_RATIO: the VMM scales its guest time, the kernel is never told the
#                       ratio (s1/snapshot.c): the guest's TSC runs at the host's rate
#   DL_NO_RATIO         -DLIBVMM_MUTANT_TSC_DEADLINE_NO_RATIO: the deadline passed with VMEnter ignores the ratio
#                       (s5/patches/libvmm): the guest's timers fire at the wrong host time
# The mutant images go to out/s1/s5-mutants/<name>; the build directory is shared with make s1: run make s1 again
# afterwards before other S1 work. Usage: mutants.sh   (QEMU TCG: emulator)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$ROOT/out/s1/s5-mutants
mkdir -p "$OUT"
rc=0
for m in NO_TSC_RATIO:-DS5_MUTANT_NO_TSC_RATIO DL_NO_RATIO:-DLIBVMM_MUTANT_TSC_DEADLINE_NO_RATIO; do
  name=${m%%:*}; flag=${m#*:}
  o=$OUT/$name
  mkdir -p "$o"
  if ! make -C "$ROOT" --no-print-directory s1 "S1_CFLAGS=$flag" S1_OUT="$o" JOBS="${JOBS:-4}" > "$OUT/$name.build.log" 2>&1; then
    echo "[s5-mutants] $name: build FAILED ($OUT/$name.build.log)"; rc=1; continue
  fi
  make -C "$ROOT" --no-print-directory s5-svm S1_OUT="$o" S5_FACTORS=1.3 S5_TIMEOUT=2400 S5_RUN_ARGS=--tsc-no-neg \
    > "$OUT/$name.run.log" 2>&1
  r=$?
  why=$(grep -a '^\[s1\] FAIL' "$OUT/$name.run.log" | tail -1 | cut -c1-300)
  if [ "$name" = NO_TSC_RATIO ] && ! grep -aq "UNO_S1 MUTANT: TSC ratio not written" "$o"/tsc/T1-*.log 2>/dev/null; then
    echo "[s5-mutants] $name: the mutant VMM did not run"; rc=1; continue
  fi
  if [ $r != 0 ] && [ -n "$why" ]; then
    echo "[s5-mutants] $name: caught  $why"
  else
    echo "[s5-mutants] $name: NOT caught"; rc=1
  fi
done
[ $rc = 0 ] && echo "[s5-mutants] PASS" || echo "[s5-mutants] FAIL"
exit $rc
