#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S2 mutants: VMMs that leave one part of the VCPU state out of the restore (s2/snapshot.c,
# -DS2_MUTANT_<name>: the part keeps what the stopped or freshly started VCPU has). With each,
# make s2-run must FAIL; a mutant the run does not catch is reported (exit 1 unless listed in
# S2_MUTANTS_WEAK: parts whose loss the Linux workload does not necessarily show, docs/S2_REPORT.md).
# Each mutant image goes to out/s2/mutants/<name>; the normal image in out/s2 is not touched.
# With S2_DEADLINE=1 (the default, S3: guest deadlines on VMEnter) one more: DL_NO_TSC_OFFSET, libvmm
# passes the guest's deadline to the kernel without subtracting the TSC offset (s2/patches/libvmm/0002).
# Usage: mutants.sh     (S2_MUTANTS="NO_FPU ..." to choose; QEMU+KVM nested, emulator)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DL=${S2_DEADLINE:-1}
MUTANTS=${S2_MUTANTS:-NO_FPU NO_KGSBASE NO_TSC_OFFSET NO_CR2$([ "$DL" = 1 ] && echo " DL_NO_TSC_OFFSET")}
# NO_CR2: the guest's CR2 matters only between a page fault and the read of CR2 at the start of its
# handler (a few instructions); a snapshot taken there is too rare for any workload to show it.
WEAK=${S2_MUTANTS_WEAK:-NO_CR2}
OUT=${S2_OUT_BASE:-$ROOT/out/s2}/mutants
mkdir -p "$OUT"
rc=0
for m in $MUTANTS; do
  o=$OUT/$m
  f=-DS2_MUTANT_$m
  [ "$m" = DL_NO_TSC_OFFSET ] && f="$f -DLIBVMM_MUTANT_VMX_DEADLINE_NO_TSC_OFFSET"
  if ! make -C "$ROOT" --no-print-directory s2 "S2_CFLAGS=$f" S2_DEADLINE="$DL" S2_OUT="$o" JOBS="${JOBS:-4}" > "$OUT/$m.build.log" 2>&1; then
    echo "[s2-mutants] $m: build FAILED ($OUT/$m.build.log)"; rc=1; continue
  fi
  make -C "$ROOT" --no-print-directory s2-run S2_DEADLINE="$DL" S2_OUT="$o" S2_TIMEOUT="${S2_MUTANT_TIMEOUT:-1500}" > "$OUT/$m.run.log" 2>&1
  r=$?
  grep -q "UNO_S1 MUTANT" "$o"/run/*.log 2>/dev/null || { echo "[s2-mutants] $m: the mutant VMM did not run"; rc=1; continue; }
  why=$(grep -a '^\[s1\] FAIL' "$OUT/$m.run.log" | tail -1 | cut -c1-300)
  if [ $r != 0 ] && [ -n "$why" ]; then
    echo "[s2-mutants] $m: caught  $why"
  else
    case " $WEAK " in
      *" $m "*) echo "[s2-mutants] $m: NOT caught (known weak: listed in S2_MUTANTS_WEAK)";;
      *) echo "[s2-mutants] $m: NOT caught"; rc=1;;
    esac
  fi
done
[ $rc = 0 ] && echo "[s2-mutants] PASS" || echo "[s2-mutants] FAIL"
exit $rc
