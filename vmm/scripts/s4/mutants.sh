#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S4 mutant: a VMM whose restore does not check that the host covers the snapshot's CPU profile
# (s1/snapshot_profile.c, -DS4_MUTANT_NO_COVERAGE). The CPU profile negative tests (s1_run.py negative
# --neg-profile-only) must FAIL with it: a snapshot whose profile the host lacks (a profile bit hidden by
# the test override, a smaller XSAVE area, intel-skx-v1 on the Broadwell server) would be restored.
# Needs the snapshot an s2-run left: $(S2_OUT)/run/snap-A.bin, disk-A-snap.img (make s2 s2-run first).
# The mutant image goes to out/s2/mutants/S4_NO_COVERAGE; the normal image in out/s2 is not touched (the
# build directory is shared: run make s2 again afterwards before other S2 work).
# Usage: mutants.sh     (QEMU + KVM nested VT-x: emulator)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BASE=${S2_OUT_BASE:-$ROOT/out/s2}
SRC=$BASE/run${S2_TAG:-}
OUT=$BASE/mutants
m=S4_NO_COVERAGE
o=$OUT/$m
mkdir -p "$o/run"
for f in snap-A.bin disk-A-snap.img; do
  [ -f "$SRC/$f" ] || { echo "[s4-mutants] no $SRC/$f: run make s2-run first"; exit 1; }
  cp --reflink=auto --sparse=always "$SRC/$f" "$o/run/$f"
done
if ! make -C "$ROOT" --no-print-directory s2 "S2_CFLAGS=-DS4_MUTANT_NO_COVERAGE" S2_OUT="$o" JOBS="${JOBS:-4}" \
    > "$OUT/$m.build.log" 2>&1; then
  echo "[s4-mutants] $m: build FAILED ($OUT/$m.build.log)"; exit 1
fi
make -C "$ROOT" --no-print-directory s2-neg-profile S2_OUT="$o" > "$OUT/$m.run.log" 2>&1
r=$?
grep -q "UNO_S1 MUTANT S4_NO_COVERAGE" "$o"/run/negative-*.log 2>/dev/null || {
  echo "[s4-mutants] $m: the mutant VMM did not run"; echo "[s4-mutants] FAIL"; exit 1; }
why=$(grep -a '^\[s1\] FAIL' "$OUT/$m.run.log" | tail -1 | cut -c1-300)
if [ $r != 0 ] && [ -n "$why" ]; then
  echo "[s4-mutants] $m: caught  $why"
  echo "[s4-mutants] PASS"
  exit 0
fi
echo "[s4-mutants] $m: NOT caught"
echo "[s4-mutants] FAIL"
exit 1
