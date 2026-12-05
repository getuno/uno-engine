#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S3 mutants: VMMs that lose one new part of a snapshot of a guest with several VCPUs on restore
# (s3/snapshot.c, -DS3_MUTANT_<name>; each hits the last VCPU, which is a secondary CPU of the guest):
#   LOST_VCPU         its registers (VMCS, GPRs, FPU, MSRs) are not written back
#   NO_LAPIC          its local APIC keeps what the stopped or fresh VM had
#   TSC_ONE           its TSC offset is not written (the guest's TSC differs between CPUs)
#   NO_SMP            the SMP state of every VCPU (started, waiting for a SIPI, allowed, pending
#                     INIT/SIPI/NMI) keeps what the stopped or fresh VM had
#   DL_NO_TSC_OFFSET  libvmm passes the guest's deadline to the kernel without subtracting the TSC
#                     offset (-DLIBVMM_MUTANT_VMX_DEADLINE_NO_TSC_OFFSET), now with several VCPUs
# With each, make s3-run must FAIL. Images go to out/s3/<config>/mutants/<name>; the normal image
# is not touched.
# Usage: mutants.sh     (S3_MUTANTS="NO_LAPIC ..." to choose; S3_VCPUS, S3_NODES; QEMU+KVM nested, emulator)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
N=${S3_VCPUS:-2}
M=${S3_NODES:-$N}
MUTANTS=${S3_MUTANTS:-LOST_VCPU NO_LAPIC TSC_ONE NO_SMP DL_NO_TSC_OFFSET}
OUT=${S3_OUT_BASE:-$ROOT/out/s3/v${N}n${M}}/mutants
mkdir -p "$OUT"
rc=0
for m in $MUTANTS; do
  o=$OUT/$m
  f=-DS3_MUTANT_$m
  [ "$m" = DL_NO_TSC_OFFSET ] && f="$f -DLIBVMM_MUTANT_VMX_DEADLINE_NO_TSC_OFFSET"
  if ! make -C "$ROOT" --no-print-directory s3 "S3_CFLAGS=$f" S3_VCPUS="$N" S3_NODES="$M" S3_OUT="$o" JOBS="${JOBS:-4}" \
       > "$OUT/$m.build.log" 2>&1; then
    echo "[s3-mutants] $m: build FAILED ($OUT/$m.build.log)"; rc=1; continue
  fi
  make -C "$ROOT" --no-print-directory s3-run S3_VCPUS="$N" S3_NODES="$M" S3_OUT="$o" \
       S3_TIMEOUT="${S3_MUTANT_TIMEOUT:-1500}" > "$OUT/$m.run.log" 2>&1
  r=$?
  grep -q "UNO_S1 MUTANT" "$o"/run/*.log 2>/dev/null || { echo "[s3-mutants] $m: the mutant VMM did not run"; rc=1; continue; }
  why=$(grep -a '^\[s1\] FAIL' "$OUT/$m.run.log" | tail -1 | cut -c1-300)
  if [ $r != 0 ] && [ -n "$why" ]; then
    echo "[s3-mutants] $m: caught  $why"
  else
    echo "[s3-mutants] $m: NOT caught"; rc=1
  fi
done
[ $rc = 0 ] && echo "[s3-mutants] PASS" || echo "[s3-mutants] FAIL"
exit $rc
