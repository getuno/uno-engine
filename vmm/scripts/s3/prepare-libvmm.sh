#!/bin/sh
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
# S3: libvmm + sDDF for snapshots of guests with several VCPUs on Intel VT-x, in build/s3/libvmm.
#   = the X2-vmx tree (X2_WITH_X1=1 scripts/x2/prepare-libvmm.sh: V5a + x1 + x2 + x2 VMX patches;
#     one VMM thread per VCPU, guest deadlines on VMEnter x1/0009)
#   + s3/patches/libvmm: 0001 device and time state for snapshots (S1's s1/0001 for several VCPUs:
#     a local APIC per VCPU, the guest deadline less the TSC offset), 0002 S2's VMX VCPU state,
#     TSC offsetting and EPT violation hook (s2/0001 on the SMP tree: the VCPU of the calling thread),
#     0003 pause every VCPU thread, work on the parked ones, resume them together (smp.c).
# Usage: prepare-libvmm.sh [dest]
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${1:-$ROOT/build/s3/libvmm}
X2_WITH_X1=1 "$ROOT/scripts/x2/prepare-libvmm.sh" "$DEST"
n=0
for p in "$ROOT"/s3/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q -3 --committer-date-is-author-date "$p"
  n=$((n + 1))
done
# uno-vmm S4: CPU profile hooks (s4/patches/libvmm; used by the VMMs that link cpuprof/, weak otherwise)
for p in "$ROOT"/s4/patches/libvmm/*.patch; do
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q -3 --committer-date-is-author-date "$p"
  n=$((n + 1))
done
# uno-vmm S5: guest TSC scaling (s5/patches/libvmm/s3; scaled guest TSC, deadlines back in host ticks)
for p in "$ROOT"/s5/patches/libvmm/s3/*.patch; do
  [ -f "$p" ] || continue
  git -C "$DEST" -c user.name=uno-vmm -c user.email=build@uno-vmm.invalid am -q -3 --committer-date-is-author-date "$p"
  n=$((n + 1))
done
echo "[s3-libvmm] $DEST: + $n s3/s4/s5 patches -> $(git -C "$DEST" rev-parse --short HEAD)"
