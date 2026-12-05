#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# D2 mutants (docs/D2_REPORT.md): VMMs with a broken VM generation ID, each its own image
# (make d2 D2_VARIANT=<name> D2_CFLAGS=-D<flag>, out/d2-<name>); the normal image in out/d2 is not touched.
#   KEEP_GUID   a restore does nothing to the ID (old ID, no notification)  -> make d2-run must FAIL
#   KEEP_GUID_NOTIFY  old ID, the notification still goes                  -> make d2-run must FAIL
#   NO_NOTIFY   a new ID, but no GED interrupt                              -> make d2-run must FAIL
#   NO_ENTROPY  RDSEED/RDRAND treated as absent (D2_TEST_NO_ENTROPY): every wake must be refused and the
#               guest must not boot -> d2_run.py refuse must PASS (needs a snapshot of the normal image:
#               out/d2/run/snap-running.bin of a make d2-run)
# The line "identical first random reads" of a run says whether two guests woken from one snapshot handed
# out the same /dev/urandom bytes (the defect itself); KEEP_GUID and NO_NOTIFY must show at least one such
# pair. KEEP_GUID_NOTIFY usually does not (the interrupt and the ACPI work it causes shift the guest's RNG
# calls in a timing-dependent way - no protection, but not identical bytes): it is caught by the ID and
# the missing reseed.
# Usage: mutants.sh   (D2_MUTANTS="KEEP_GUID ..." to choose; D2_PLAT=-s1 for the S1 stand, SVM under
# QEMU TCG; default S2, VT-x under QEMU + KVM nested; both emulator)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
MUTANTS=${D2_MUTANTS:-KEEP_GUID KEEP_GUID_NOTIFY NO_NOTIFY NO_ENTROPY}
P=${D2_PLAT:-}
SNAP=${D2_REFUSE_SNAPSHOT:-$ROOT/out/d2$P/run/snap-running.bin}
OUT=$ROOT/out/d2$P-mutants
mkdir -p "$OUT"
rc=0
for m in $MUTANTS; do
  v=mut-$(echo "$m" | tr 'A-Z_' 'a-z-')
  if [ "$m" = NO_ENTROPY ]; then f=-DD2_TEST_NO_ENTROPY; else f=-DD2_MUTANT_$m; fi
  if ! make -C "$ROOT" --no-print-directory d2$P D2_VARIANT="$v" "D2_CFLAGS=$f" JOBS="${JOBS:-4}" > "$OUT/$m.build.log" 2>&1; then
    echo "[d2-mutants] $m: build FAILED ($OUT/$m.build.log)"; rc=1; continue
  fi
  if [ "$m" = NO_ENTROPY ]; then
    rm -rf "$ROOT/out/d2$P-$v/refuse"
    [ -f "$SNAP" ] || { echo "[d2-mutants] $m: no snapshot $SNAP (run make d2$P-run first)"; rc=1; continue; }
    make -C "$ROOT" --no-print-directory d2$P-refuse D2_VARIANT="$v" D2_PORTS="${D2_PORTS:-42950-42999}" \
      D2_SNAPSHOT="$SNAP" D2_TIMEOUT=${D2_MUT_TIMEOUT:-900} > "$OUT/$m.run.log" 2>&1
    r=$?
    grep -rqa "UNO_D2 TEST NO_ENTROPY" "$ROOT/out/d2$P-$v/refuse" 2>/dev/null || { echo "[d2-mutants] $m: the test VMM did not run"; rc=1; continue; }
    if [ $r = 0 ]; then
      echo "[d2-mutants] $m: refused as it must (no wake, no boot without entropy)"
    else
      echo "[d2-mutants] $m: NOT refused: $(grep -a '^\[d2\] FAIL' "$OUT/$m.run.log" | tail -1 | cut -c1-300)"; rc=1
    fi
    continue
  fi
  rm -rf "$ROOT/out/d2$P-$v/run"
  make -C "$ROOT" --no-print-directory d2$P-run D2_VARIANT="$v" D2_PORTS="${D2_PORTS:-42950-42999}" D2_TIMEOUT=${D2_MUT_TIMEOUT:-1500} \
    > "$OUT/$m.run.log" 2>&1
  r=$?
  grep -rqa "UNO_D2 MUTANT $m:" "$ROOT/out/d2$P-$v/run" 2>/dev/null || { echo "[d2-mutants] $m: the mutant VMM did not run"; rc=1; continue; }
  why=$(grep -a '^\[d2\] FAIL' "$OUT/$m.run.log" | tail -1 | cut -c1-300)
  same=$(grep -a '^\[d2\] identical first random reads' "$OUT/$m.run.log" | tail -1 | cut -c1-300)
  pairs=$(echo "$same" | sed -n 's/.*reads: \([0-9]*\) pair.*/\1/p')
  if [ $r != 0 ] && [ -n "$why" ]; then
    echo "[d2-mutants] $m: caught  $why"
    echo "[d2-mutants] $m: $same"
    # without a notification the guest's RNG must visibly repeat itself: proof that the run sees the defect
    case $m in KEEP_GUID|NO_NOTIFY)
      if [ "${pairs:-0}" -lt 1 ]; then echo "[d2-mutants] $m: but no two guests gave the same random bytes"; rc=1; fi;;
    esac
  else
    echo "[d2-mutants] $m: NOT caught"; rc=1
  fi
done
[ $rc = 0 ] && echo "[d2-mutants] PASS" || echo "[d2-mutants] FAIL"
exit $rc
